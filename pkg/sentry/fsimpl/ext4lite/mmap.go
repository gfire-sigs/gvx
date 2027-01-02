// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ext4lite

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"

	"z.gfire.dev/gvx/internal/xsys/unix"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

const (
	chunkShift = chunkcache.ChunkShift
	chunkSize  = chunkcache.ChunkSize
)

type cacheChunk = chunkcache.Chunk

// fileData is the mapped-page cache of a regular file. The cache exists only
// while a mapping exists. The engine stays the source of truth for read and
// write system calls. Those calls write through to the engine and to the
// chunks that exist. A read first writes back the dirty chunks that it
// overlaps.
//
// Lock order: the inode write mutex wmu comes first, then the cache MapsMu,
// then the cache DataMu, then the node mutex n.mu. A write-back runs with
// DataMu held, so it never takes wmu. The callers that write back take wmu
// before they call into the cache. A memory-manager call that drops a mapping
// takes MapsMu and DataMu without wmu, so the write-back checks the size under
// n.mu for every run of pages it writes.
// +stateify savable
type fileData struct {
	chunkcache.Cache `state:"nosave"`
	ino              *inode
	mappings         struct{} `state:".(memmap.MappingSet)"`
	writableMaps     struct{} `state:".(int)"`
	wbErrErrno       struct{} `state:".(int32)"`
}

func (c *fileData) init(ino *inode) {
	c.ino = ino
	c.Init(c)
}

func (c *fileData) saveMappings() memmap.MappingSet {
	return c.Mappings
}

func (c *fileData) loadMappings(_ context.Context, m memmap.MappingSet) {
	c.Mappings = m
}

func (c *fileData) saveWritableMaps() int {
	return c.WritableMaps
}

func (c *fileData) loadWritableMaps(_ context.Context, w int) {
	c.WritableMaps = w
}

func (c *fileData) saveWbErrErrno() int32 {
	if c.WBErr == nil {
		return 0
	}
	var le *gverrors.Error
	if errors.As(toLinuxErr(c.WBErr), &le) {
		return int32(le.Errno())
	}
	return int32(linuxerr.EIO.Errno())
}

func (c *fileData) loadWbErrErrno(_ context.Context, errno int32) {
	if errno != 0 {
		c.WBErr = linuxerr.ErrorFromUnix(unix.Errno(errno))
	}
}

func (c *fileData) afterLoad(context.Context) {
	c.Init(c)
	c.MapsMu.Lock()
	c.DataMu.Lock()
	c.RecountWritableLocked()
	c.DataMu.Unlock()
	c.MapsMu.Unlock()
	if !c.Mappings.IsEmpty() || c.WritableMaps > 0 {
		c.Chunks = make(map[uint64]*cacheChunk)
		c.Active.Store(true)
	}
}

// InvalidateUnsavable runs with the memory manager's mapping lock held.
// Leave a budget-blocked chunk dirty for PrepareSave, which can commit a
// batch and retry without that lock. Other writeback errors still veto save.
func (c *fileData) InvalidateUnsavable(gvcontext.Context) error {
	prior := c.TakeWritebackErr()
	err := c.FlushRange(0, ^uint64(0))
	if err == errTreeBudget {
		return toLinuxErr(prior)
	}
	return toLinuxErr(errors.Join(prior, err))
}

// dropForSave invalidates active translations and releases every cached chunk
// after PrepareSave flushed dirty pages to the volume.
func (c *fileData) dropForSave() {
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	hadMappings := !c.Mappings.IsEmpty()
	c.DataMu.Lock()
	var dropped []*cacheChunk
	for _, ch := range c.Chunks {
		dropped = append(dropped, ch)
	}
	if hadMappings || c.WritableMaps > 0 {
		c.Chunks = make(map[uint64]*cacheChunk)
		c.Active.Store(true)
	} else {
		c.Chunks = nil
		c.Active.Store(false)
	}
	c.ino.n.retained.Store(false)
	c.DataMu.Unlock()
	if hadMappings {
		c.Mappings.InvalidateAll(memmap.InvalidateOpts{})
	}
	for _, ch := range dropped {
		ch.Release()
	}
}

func (c *fileData) ChunkMemory() chunkcache.ChunkMemory { return c.ino.fs.vol.chunkMemory() }
func (c *fileData) FileSizeLocked() uint64              { return c.fileSize() }
func (c *fileData) TranslateError(err error) error      { return toLinuxErr(err) }
func (c *fileData) DropBackendLocked() {
	if c.ino.n != nil {
		c.ino.n.retained.Store(false)
	}
}
func (c *fileData) MayUseHugepages() bool { return false }

func (c *fileData) CanTranslateLocked(_ bool) error {
	if c.Chunks == nil {
		return linuxerr.ENODEV
	}
	return nil
}

func (c *fileData) PrepareAddMappingLocked() error {
	if c.Chunks == nil {
		c.Chunks = make(map[uint64]*cacheChunk)
		c.Active.Store(true)
	}
	return nil
}

func (c *fileData) ReadChunkAtLocked(dst []byte, off int64) error {
	_, err := c.ino.n.readAt(dst, off)
	return err
}

// fileSize returns the size of the file in bytes.
func (c *fileData) fileSize() uint64 {
	n := c.ino.n
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.size
}

// RetainWritebackLocked lets unmap keep dirty pages that could not obtain
// journal space. Unmap cannot flush the journal while holding mapping locks.
func (c *fileData) RetainWritebackLocked(err error) bool {
	if !errors.Is(err, errTreeBudget) {
		return false
	}
	if err != errTreeBudget {
		// Report a real I/O error even when a later chunk had to wait
		// for the journal. The dirty cache must survive both failures.
		c.WBErr = errors.Join(c.WBErr, err)
	}
	c.ino.n.retained.Store(true)
	return true
}

// release drops the cache when the inode dies. A flush takes the write mutex
// first, as every other write-back does.
func (c *fileData) release(flush bool) error {
	var err error
	if flush {
		c.ino.wmu.Lock()
		err = c.SyncData()
		c.ino.wmu.Unlock()
	}
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	c.DropLocked()
	return err
}

// flushMapped writes back the dirty pages of the mapping that overlap [start,
// end). It takes the write mutex first, so a truncate, a punch, or an
// allocation cannot run between the write-back and its size check. The caller
// holds no lock of the inode.
func (i *inode) flushMapped(start, end uint64) error {
	if err := i.flushMappedOnce(start, end); err != errTreeBudget {
		return err
	}
	// A flush waits for gated writers, which may be waiting for wmu or a
	// mapping lock. Retry only after dropping them.
	if err := i.fs.v.sync(); err != nil {
		return err
	}
	return i.flushMappedOnce(start, end)
}

func (i *inode) flushMappedOnce(start, end uint64) error {
	c := &i.data
	if !c.Active.Load() {
		return nil
	}
	i.wmu.Lock()
	defer i.wmu.Unlock()
	if !i.n.retained.Load() {
		return c.FlushRange(start, end)
	}
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	// Retained chunks no longer have to overlap a mapping or the caller's
	// byte range. Drain them before allowing the inode cache to evict them.
	if err := c.FlushLocked(0, ^uint64(0)); err != nil {
		return err
	}
	if c.Mappings.IsEmpty() {
		c.DropLocked()
	} else {
		i.n.retained.Store(false)
	}
	return nil
}

// FlushLocked writes the dirty chunks that overlap [start, end) to the engine.
// The caller holds DataMu.
func (c *fileData) FlushLocked(start, end uint64) error {
	if len(c.Chunks) == 0 {
		return nil
	}
	var dirty []uint64
	for idx, ch := range c.Chunks {
		if base := idx << chunkShift; ch.Dirty && base < end && base+chunkSize > start {
			dirty = append(dirty, idx)
		}
	}
	if len(dirty) == 0 {
		return nil
	}
	// In file order, the blocks that a hole receives join one extent.
	slices.Sort(dirty)
	var errs []error
	var budgetErr error
	wrote := false
	cur := make([]byte, chunkSize)
	for _, idx := range dirty {
		ch := c.Chunks[idx]
		if err := c.writeChunkLocked(ch, idx<<chunkShift, cur, &wrote); err != nil {
			if err == errTreeBudget {
				budgetErr = err
				break
			}
			errs = append(errs, err)
			continue
		}
		ch.Dirty = c.WritableMaps > 0
	}
	if wrote {
		c.ino.touchMCtime()
	}
	return joinCleanup(budgetErr, errors.Join(errs...))
}

// writeChunkLocked writes the pages of ch whose bytes differ from the file. Its
// base is the file offset of the chunk. A page that matches the file costs no
// write, and the times of the file stay as they are for it. One write covers
// adjacent pages that differ, because each write updates the extents of the
// file. The caller supplies cur, a buffer of chunkSize bytes.
func (c *fileData) writeChunkLocked(ch *cacheChunk, base uint64, cur []byte, wrote *bool) error {
	n := c.ino.n
	k, readErr := n.readAt(cur[:chunkSize], int64(base))
	if readErr == io.EOF {
		return nil
	}
	if readErr != nil {
		// Compare only complete pages before a failed read.
		k -= k % blockSize
	}
	differs := func(off int) bool {
		end := min(off+blockSize, k)
		return !bytes.Equal(cur[off:end], ch.Buf[off:end])
	}
	most := chunkSize
	for off := 0; off < k; {
		if !differs(off) {
			off += blockSize
			continue
		}
		start := off
		// A partial EOF block may need zeroing before the data write. Do
		// that only after the preceding full pages have reached the disk.
		for off += blockSize; off+blockSize <= k && off-start < most && differs(off); off += blockSize {
		}
		for end := min(off, k); start < end; {
			w, err := n.writeBackAt(ch.Buf[start:end], int64(base)+int64(start))
			if w > 0 {
				*wrote = true
			}
			if err != nil {
				// After allocation rollback, let each page claim its own
				// metadata first. Never retry host or cleanup errors.
				if w == 0 && end-start > blockSize && allocationFull(err) {
					most = blockSize
					off = start
					break
				}
				return joinCleanup(err, readErr)
			}
			if w == 0 {
				return readErr // Truncated past the remaining pages.
			}
			start += w
		}
	}
	return readErr
}

// writeThrough copies bytes that a system call wrote to the engine into the
// chunks that exist, so mapped pages observe them.
func (c *fileData) writeThrough(oldSize uint64, off int64, p []byte) {
	if !c.Active.Load() {
		return
	}
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	if uint64(off) > oldSize {
		c.ZeroLocked(oldSize, uint64(off))
	}
	c.CopyThroughLocked(off, p)
}

// truncated adjusts the cache after the engine changed the file size from old
// to size.
func (c *fileData) truncated(old, size uint64) {
	if !c.Active.Load() {
		return
	}
	if size >= old {
		c.DataMu.Lock()
		c.ZeroLocked(old, size)
		c.DataMu.Unlock()
		return
	}
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	dropped := c.ShrinkLocked(size)
	c.DataMu.Unlock()
	c.InvalidateShrink(size, dropped)
}

func isZero(p []byte) bool {
	for _, b := range p {
		if b != 0 {
			return false
		}
	}
	return true
}
