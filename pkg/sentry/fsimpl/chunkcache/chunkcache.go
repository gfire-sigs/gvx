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

// Package chunkcache provides the shared 64 KiB page-chunk cache and VFS2
// helpers used by hostfs and ext4lite.
package chunkcache

import (
	stdcontext "context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// ChunkShift is the log2 of the cache granule. The granule is a multiple of
	// every host page size and of the 4 KiB guest page size.
	ChunkShift = 16

	// ChunkSize is the byte size of one cached chunk.
	ChunkSize = 1 << ChunkShift

	// ChunkAlign is the alignment of a chunk in host memory.
	ChunkAlign = 16 << 10

	// MaxReadahead bounds how much of a mapping one Translate call loads.
	MaxReadahead = 64 << 10

	// WideFault is how far a fault on a Cache with WideFaults loads ahead, and
	// how far it maps loaded chunks on each side.
	WideFault = 256 << 10
)

// ChunkMemory supplies the memory for the chunks of mapped files. A platform
// that runs guest code in another process maps guest pages by file descriptor,
// so it cannot use Go heap memory.
type ChunkMemory interface {
	memmap.File

	// AllocateChunk returns a zeroed range of length bytes. The caller holds
	// one reference, which it drops with DecRef.
	AllocateChunk(length uint64) (memmap.FileRange, error)
}

type chunkMemoryBox struct {
	m ChunkMemory
}

// ChunkMemoryHolder stores a ChunkMemory reference atomically.
//
// +stateify savable
type ChunkMemoryHolder struct {
	ptr atomic.Pointer[chunkMemoryBox] `state:"nosave"`
}

// Set stores mem as the active ChunkMemory.
func (h *ChunkMemoryHolder) Set(mem ChunkMemory) {
	h.ptr.Store(&chunkMemoryBox{m: mem})
}

// Get returns the active ChunkMemory, or nil.
func (h *ChunkMemoryHolder) Get() ChunkMemory {
	if b := h.ptr.Load(); b != nil {
		return b.m
	}
	return nil
}

// Chunk holds one 64 KiB cached slice of a regular file.
type Chunk struct {
	Buf   []byte
	Dirty bool

	// Mem and FR locate the chunk in shared memory. They are zero when Buf is
	// Go heap memory.
	Mem ChunkMemory
	FR  memmap.FileRange

	// hostWritten reports a write into Buf to the memory file, or is nil. A
	// platform that runs guest code from copies of memory-file pages needs the
	// report, because a write through Buf passes no mapping of the guest.
	hostWritten func(memmap.FileRange)
}

// hostWriteNoter is implemented by a memory file whose platform watches writes
// of the Sentry.
type hostWriteNoter interface {
	NoteHostWrite(fr memmap.FileRange)
}

// NoteWrite reports that the Sentry changed Buf[lo:hi]. A caller that writes
// Buf itself calls it after the write.
func (ch *Chunk) NoteWrite(lo, hi int) {
	if ch.hostWritten != nil && hi > lo {
		ch.hostWritten(memmap.FileRange{Start: ch.FR.Start + uint64(lo), End: ch.FR.Start + uint64(hi)})
	}
}

// Release returns shared memory to its owner. The memory stays valid for the
// mappings that still hold a reference.
func (ch *Chunk) Release() {
	if ch.Mem != nil {
		ch.Mem.DecRef(ch.FR)
		ch.Mem = nil
		ch.hostWritten = nil
	}
}

// NewChunk allocates the memory of one chunk. With ChunkMemory, the chunk
// lives in a memory file, which a platform can map into a guest process by
// file descriptor. Without it, the chunk lives on the Go heap.
//
// A memory file maps its pages into the Sentry in large slices, such as the
// 1 GiB slices of pgalloc. A range that crosses the end of a slice maps to
// two blocks, and Buf must be one block. NewChunk keeps such a range allocated
// while it allocates again, so the next range cannot cross that end. It frees the
// skipped ranges before it returns.
func NewChunk(mem ChunkMemory) (*Chunk, error) {
	if mem == nil {
		return &Chunk{Buf: newChunkBuf()}, nil
	}
	var skipped []memmap.FileRange
	defer func() {
		for _, fr := range skipped {
			mem.DecRef(fr)
		}
	}()
	for {
		fr, err := mem.AllocateChunk(ChunkSize)
		if err != nil {
			return nil, err
		}
		bs, err := mem.MapInternal(fr, hostarch.ReadWrite)
		if err != nil {
			mem.DecRef(fr)
			return nil, err
		}
		if bs.NumBytes() != ChunkSize {
			mem.DecRef(fr)
			return nil, fmt.Errorf("chunkcache: the chunk memory maps %d bytes, want %d", bs.NumBytes(), ChunkSize)
		}
		if bs.NumBlocks() != 1 {
			skipped = append(skipped, fr)
			continue
		}
		ch := &Chunk{Buf: bs.Head().ToSlice(), Mem: mem, FR: fr}
		if n, ok := mem.(hostWriteNoter); ok {
			ch.hostWritten = n.NoteHostWrite
		}
		return ch, nil
	}
}

// newChunkBuf allocates one chunk aligned to ChunkAlign. Go heap memory never
// moves, so slices handed to platforms stay valid for the chunk lifetime.
func newChunkBuf() []byte {
	raw := make([]byte, ChunkSize+ChunkAlign)
	skip := (ChunkAlign - int(uintptr(unsafe.Pointer(&raw[0]))%ChunkAlign)) % ChunkAlign
	return raw[skip : skip+ChunkSize : skip+ChunkSize]
}

// MaxFillRange bounds optional readahead to MaxReadahead while covering required.
func MaxFillRange(required, optional memmap.MappableRange) memmap.MappableRange {
	if required.Length() >= MaxReadahead {
		return required
	}
	if optional.Length() <= MaxReadahead {
		return optional
	}
	optional.Start = required.Start
	if optional.Length() <= MaxReadahead {
		return optional
	}
	optional.End = optional.Start + MaxReadahead
	return optional
}

// Translations describes where the pages of mr live. Heap chunks form one
// translation through heapFile. Chunks in shared memory need one translation
// each because the allocator places chunks apart. Every chunk in mr must exist
// before calling Translations.
func Translations(chunks map[uint64]*Chunk, mr memmap.MappableRange, perms hostarch.AccessType, heapFile memmap.File) []memmap.Translation {
	if chunks[mr.Start>>ChunkShift].Mem == nil {
		return []memmap.Translation{{
			Source: mr,
			File:   heapFile,
			Offset: mr.Start,
			Perms:  perms,
		}}
	}
	var ts []memmap.Translation
	for off := mr.Start; off < mr.End; {
		idx := off >> ChunkShift
		ch := chunks[idx]
		base := idx << ChunkShift
		end := min(mr.End, base+ChunkSize)
		ts = append(ts, memmap.Translation{
			Source: memmap.MappableRange{Start: off, End: end},
			File:   ch.Mem,
			Offset: ch.FR.Start + (off - base),
			Perms:  perms,
		})
		off = end
	}
	return ts
}

// ReadAtToBlocks reads from readAt at off into dsts and returns the number of
// bytes read, the updated offset, and any error.
func ReadAtToBlocks(dsts safemem.BlockSeq, off int64, readAt func(p []byte, off int64) (int, error)) (uint64, int64, error) {
	var done uint64
	var scratch []byte
	for ; !dsts.IsEmpty(); dsts = dsts.Tail() {
		dst := dsts.Head()
		var n int
		var err error
		if !dst.NeedSafecopy() {
			n, err = readAt(dst.ToSlice(), off)
		} else {
			if len(scratch) < dst.Len() {
				scratch = make([]byte, dst.Len())
			}
			var rn int
			rn, err = readAt(scratch[:dst.Len()], off)
			var werr error
			n, werr = safemem.Copy(dst, safemem.BlockFromSafeSlice(scratch[:rn]))
			if werr != nil {
				err = werr
			}
		}
		off += int64(n)
		done += uint64(n)
		if n != dst.Len() {
			if err == nil && done > 0 {
				err = io.EOF
			}
			return done, off, err
		}
	}
	return done, off, nil
}

// SeekRegular computes the new file offset for a regular file description.
func SeekRegular(curOff, offset int64, whence int32, fileSize func() (int64, error)) (int64, error) {
	return fsutilx.SeekRegular(curOff, offset, whence, fileSize)
}

// DirCursor tracks the snapshot and offset of an open directory description.
//
// +stateify savable
type DirCursor struct {
	mu       sync.Mutex `state:"nosave"`
	snapshot []vfs.Dirent
	loaded   bool
	off      int64
}

// IterDirents iterates over the directory snapshot, calling load on the first
// read or after a rewind to offset zero.
func (c *DirCursor) IterDirents(cb vfs.IterDirentsCallback, load func() ([]vfs.Dirent, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded {
		snap, err := load()
		if err != nil {
			return err
		}
		c.snapshot = snap
		c.loaded = true
	}
	for c.off < int64(len(c.snapshot)) {
		if err := cb.Handle(c.snapshot[c.off]); err != nil {
			return err
		}
		c.off++
	}
	return nil
}

// SeekDir updates the directory offset and clears the cached snapshot when
// rewound to offset zero.
func (c *DirCursor) SeekDir(offset int64, whence int32) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var newOff int64
	switch whence {
	case linux.SEEK_SET:
		newOff = offset
	case linux.SEEK_CUR:
		newOff = c.off + offset
	default:
		return 0, linuxerr.EINVAL
	}
	if newOff < 0 {
		return 0, linuxerr.EINVAL
	}
	if newOff == 0 {
		c.loaded = false
		c.snapshot = nil
	}
	c.off = newOff
	return newOff, nil
}

// TryIncRef increments refs when the current count is positive.
func TryIncRef(refs *atomicbitops.Int64) bool {
	for {
		r := refs.Load()
		if r <= 0 {
			return false
		}
		if refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

// CheckXattrPrefix accepts the user, trusted, and security extended attribute
// namespaces and rejects all other prefixes with EOPNOTSUPP.
func CheckXattrPrefix(name string) error {
	return fsutilx.CheckXattrPrefix(name)
}

// FilterXattrList filters extended attribute names for a caller with creds and
// validates that the null-terminated list fits within size when size is non-zero.
func FilterXattrList(all []string, creds *auth.Credentials, size uint64) ([]string, error) {
	return fsutilx.FilterXattrList(all, creds, size)
}

// OpenSpecial opens a FIFO, character device, or block device node and returns
// ENXIO for sockets or unknown file types.
func OpenSpecial(ctx context.Context, rp *vfs.ResolvingPath, d *vfs.Dentry, opts *vfs.OpenOptions, mode uint32, p *pipe.VFSPipe, locks *vfs.FileLocks, major, minor uint32) (*vfs.FileDescription, error) {
	switch mode & linux.S_IFMT {
	case linux.S_IFIFO:
		return p.Open(ctx, rp.Mount(), d, opts.Flags, locks)
	case linux.S_IFCHR, linux.S_IFBLK:
		kind := vfs.CharDevice
		if mode&linux.S_IFMT == linux.S_IFBLK {
			kind = vfs.BlockDevice
		}
		return rp.VirtualFilesystem().OpenDeviceSpecialFile(ctx, rp.Mount(), d, kind, major, minor, opts)
	default:
		return nil, linuxerr.ENXIO
	}
}

// CacheBackend provides the filesystem-specific callbacks for a mapped-page cache.
type CacheBackend interface {
	ChunkMemory() ChunkMemory
	FileSizeLocked() uint64
	CanTranslateLocked(write bool) error
	PrepareAddMappingLocked() error
	ReadChunkAtLocked(dst []byte, off int64) error
	FlushLocked(start, end uint64) error
	DropBackendLocked()
	TranslateError(err error) error
}

// Cache holds the mapped-page chunks and mapping state of a regular file.
//
// +stateify savable
type Cache struct {
	backend CacheBackend `state:"nosave"`

	Active atomic.Bool `state:"nosave"`

	// MapsMu protects Mappings. Lock order: MapsMu, then DataMu.
	MapsMu   sync.Mutex `state:"nosave"`
	Mappings memmap.MappingSet

	// DataMu protects the fields below.
	DataMu       sync.Mutex        `state:"nosave"`
	Chunks       map[uint64]*Chunk `state:"nosave"`
	WritableMaps int
	WBErr        error `state:"nosave"`

	// WideFaults lets one fault load and map up to WideFault bytes. Set it
	// before the first mapping.
	WideFaults bool `state:"nosave"`

	mf dataMemmapFile
}

func (c *Cache) beforeSave() {
	if len(c.Chunks) != 0 {
		panic("chunkcache: Cache saved with live chunks; call FlushAndDropLocked in PrepareSave")
	}
}

func (c *Cache) afterLoad(stdcontext.Context) {
	c.mf.cache = c
}

// Init binds the cache to b.
func (c *Cache) Init(b CacheBackend) {
	c.backend = b
	c.mf.cache = c
}

// DropLocked frees every chunk and releases backend state.
func (c *Cache) DropLocked() {
	for _, ch := range c.Chunks {
		ch.Release()
	}
	c.Chunks = nil
	c.Active.Store(false)
	c.backend.DropBackendLocked()
}

// FlushAndDropLocked writes back dirty chunks, invalidates active MMU
// mappings, and releases every chunk allocation from the backing MemoryFile.
// Call it during PrepareSave with MapsMu and DataMu held.
//
// +checklocks:c.MapsMu
// +checklocks:c.DataMu
func (c *Cache) FlushAndDropLocked() error {
	if c.backend != nil && (c.Active.Load() || len(c.Chunks) > 0) {
		flushErr := c.backend.FlushLocked(0, math.MaxUint64)
		if err := errors.Join(c.WBErr, flushErr); err != nil {
			c.WBErr = err
			return err
		}
	} else if c.WBErr != nil {
		return c.WBErr
	}
	c.WBErr = nil
	if !c.Mappings.IsEmpty() {
		c.DataMu.Unlock()
		c.Mappings.InvalidateAll(memmap.InvalidateOpts{})
		c.DataMu.Lock()
	}
	if c.backend != nil {
		c.DropLocked()
	} else {
		for _, ch := range c.Chunks {
			ch.Release()
		}
		c.Chunks = nil
		c.Active.Store(false)
	}
	return nil
}

// RearmMappedLocked binds b to the restored cache and activates chunk storage
// when active mappings exist. Call it during CompleteRestore with MapsMu and
// DataMu held after restoring the backing MemoryFile and file handle.
//
// +checklocks:c.MapsMu
// +checklocks:c.DataMu
func (c *Cache) RearmMappedLocked(b CacheBackend) error {
	c.Init(b)
	c.RecountWritableLocked()
	if c.Mappings.IsEmpty() {
		return nil
	}
	if err := c.backend.PrepareAddMappingLocked(); err != nil {
		return err
	}
	if c.Chunks == nil {
		c.Chunks = make(map[uint64]*Chunk)
	}
	c.Active.Store(true)
	if err := c.backend.CanTranslateLocked(c.WritableMaps > 0); err != nil {
		c.DropLocked()
		return err
	}
	return nil
}

// TakeWritebackErr returns and clears any deferred write-back failure.
func (c *Cache) TakeWritebackErr() error {
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	err := c.WBErr
	c.WBErr = nil
	return err
}

// NoteWritebackErr records a write-back failure for the next fsync or close.
func (c *Cache) NoteWritebackErr(err error) {
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	c.WBErr = errors.Join(c.WBErr, err)
}

// SyncData writes back every dirty chunk and returns any deferred write-back error.
func (c *Cache) SyncData() error {
	if !c.Active.Load() {
		return c.TakeWritebackErr()
	}
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	err := errors.Join(c.WBErr, c.backend.FlushLocked(0, math.MaxUint64))
	c.WBErr = nil
	return err
}

// FlushRange writes back dirty chunks that overlap [start, end).
func (c *Cache) FlushRange(start, end uint64) error {
	if !c.Active.Load() {
		return nil
	}
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	return c.backend.FlushLocked(start, end)
}

// CopyThroughLocked copies p at off into any cached chunks that already exist.
func (c *Cache) CopyThroughLocked(off int64, p []byte) {
	for len(p) > 0 {
		idx := uint64(off) >> ChunkShift
		within := int(uint64(off) & (ChunkSize - 1))
		n := min(len(p), ChunkSize-within)
		if ch, ok := c.Chunks[idx]; ok {
			copy(ch.Buf[within:within+n], p[:n])
			ch.NoteWrite(within, within+n)
		}
		off += int64(n)
		p = p[n:]
	}
}

// ZeroLocked clears the cached bytes in [start, end).
func (c *Cache) ZeroLocked(start, end uint64) {
	if end <= start {
		return
	}
	for idx := start >> ChunkShift; idx <= (end-1)>>ChunkShift; idx++ {
		ch, ok := c.Chunks[idx]
		if !ok {
			continue
		}
		base := idx << ChunkShift
		lo := max(start, base) - base
		hi := min(end, base+ChunkSize) - base
		clear(ch.Buf[lo:hi])
		ch.NoteWrite(int(lo), int(hi))
	}
}

// Punched clears the cached bytes of a range that fallocate turned into a hole.
func (c *Cache) Punched(off, length uint64) {
	if !c.Active.Load() {
		return
	}
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	c.ZeroLocked(off, off+length)
}

// ShrinkLocked removes chunks at or beyond size and clears any tail bytes.
func (c *Cache) ShrinkLocked(size uint64) []*Chunk {
	var dropped []*Chunk
	for idx, ch := range c.Chunks {
		base := idx << ChunkShift
		switch {
		case base >= size:
			dropped = append(dropped, ch)
			delete(c.Chunks, idx)
		case base+ChunkSize > size:
			clear(ch.Buf[size-base:])
			ch.NoteWrite(int(size-base), ChunkSize)
		}
	}
	return dropped
}

// InvalidateShrink invalidates mappings beyond size and releases dropped chunks.
// It also removes private copies of pages beyond size. A copy can hold pages
// that the guest never wrote, and an access beyond the end must fail.
func (c *Cache) InvalidateShrink(size uint64, dropped []*Chunk) {
	if pgend, ok := hostarch.PageRoundUp(size); ok {
		c.Mappings.Invalidate(memmap.MappableRange{Start: pgend, End: math.MaxUint64}, memmap.InvalidateOpts{InvalidatePrivate: true})
	}
	for _, ch := range dropped {
		ch.Release()
	}
}

// ShiftFrom runs change, which moves the bytes of the file from start on, such
// as a collapse or an insert of a range. It keeps the cache coherent with the
// move. The caller holds the lock that orders writers of the backend.
//
// Under MapsMu and DataMu the call writes back the dirty chunks of the range,
// runs change, and then reloads the cache. No store through a mapping and no
// write-back of a removed mapping falls between the write-back and the change.
// A chunk that starts at or after start is dropped. The chunk that straddles
// start stays, because mappings of its lower pages still use it: the call
// clears its bytes from start on and loads them again from the backend. Then the
// mappings from the page of start on are invalidated together with their private
// copies, as on Linux, and they load the new bytes at their next access. When change fails, the cache keeps its chunks.
func (c *Cache) ShiftFrom(start uint64, change func() error) error {
	if !c.Active.Load() {
		return change()
	}
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	if err := c.backend.FlushLocked(start, math.MaxUint64); err != nil {
		c.DataMu.Unlock()
		return err
	}
	if err := change(); err != nil {
		c.DataMu.Unlock()
		return err
	}
	var dropped []*Chunk
	var refill error
	for idx, ch := range c.Chunks {
		base := idx << ChunkShift
		switch {
		case base >= start:
			dropped = append(dropped, ch)
			delete(c.Chunks, idx)
		case base+ChunkSize > start:
			tail := ch.Buf[start-base:]
			clear(tail)
			if err := c.backend.ReadChunkAtLocked(tail, int64(start)); err != nil && !errors.Is(err, io.EOF) {
				refill = errors.Join(refill, err)
			}
		}
	}
	c.DataMu.Unlock()
	pgstart := hostarch.PageRoundDown(start)
	c.Mappings.Invalidate(memmap.MappableRange{Start: pgstart, End: math.MaxUint64}, memmap.InvalidateOpts{InvalidatePrivate: true})
	for _, ch := range dropped {
		ch.Release()
	}
	return refill
}

// ChunkLocked returns the chunk at idx, loading it from the backend when absent.
func (c *Cache) ChunkLocked(idx uint64) (*Chunk, error) {
	if ch, ok := c.Chunks[idx]; ok {
		return ch, nil
	}
	if err := c.backend.CanTranslateLocked(false); err != nil {
		return nil, err
	}
	ch, err := NewChunk(c.backend.ChunkMemory())
	if err != nil {
		return nil, err
	}
	if err := c.backend.ReadChunkAtLocked(ch.Buf, int64(idx<<ChunkShift)); err != nil && !errors.Is(err, io.EOF) {
		ch.Release()
		return nil, err
	}
	c.Chunks[idx] = ch
	return ch, nil
}

// writablePages returns the page count represented by ar so WritableMaps stays
// conserved when mm splits or merges VMAs without calling AddMapping.
func writablePages(ar hostarch.AddrRange) int {
	n := ar.Length()
	if n == 0 {
		return 0
	}
	pages := int(n >> hostarch.PageShift)
	if pages == 0 {
		return 1
	}
	return pages
}

// RecountWritableLocked recomputes WritableMaps from c.Mappings so restored
// checkpoints always use the page-counted invariant.
//
// +checklocks:c.MapsMu
// +checklocks:c.DataMu
func (c *Cache) RecountWritableLocked() {
	total := 0
	for seg := c.Mappings.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		for m := range seg.Value() {
			if m.Writable {
				total += writablePages(m.AddrRange)
			}
		}
	}
	c.WritableMaps = total
}

// AddMappingLocked inserts a mapping and updates WritableMaps while the caller
// already holds MapsMu and DataMu.
//
// +checklocks:c.MapsMu
// +checklocks:c.DataMu
func (c *Cache) AddMappingLocked(ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	c.Mappings.AddMapping(ms, ar, offset, writable)
	if writable {
		c.WritableMaps += writablePages(ar)
	}
}

// AddMapping implements memmap.Mappable.AddMapping.
func (c *Cache) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	if err := c.backend.PrepareAddMappingLocked(); err != nil {
		return c.backend.TranslateError(err)
	}
	c.AddMappingLocked(ms, ar, offset, writable)
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (c *Cache) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.Mappings.RemoveMapping(ms, ar, offset, writable)
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	if writable {
		c.WritableMaps = max(c.WritableMaps-writablePages(ar), 0)
	}
	if err := c.backend.FlushLocked(0, math.MaxUint64); err != nil {
		c.WBErr = errors.Join(c.WBErr, err)
	}
	if c.Mappings.IsEmpty() {
		c.DropLocked()
	}
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (c *Cache) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return c.AddMapping(ctx, ms, dstAR, offset, writable)
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (c *Cache) InvalidateUnsavable(ctx context.Context) error {
	return c.backend.TranslateError(c.SyncData())
}

// MarkDirtyLocked flags the chunks that overlap [start, end) as dirty.
func (c *Cache) MarkDirtyLocked(start, end uint64) {
	for idx := start >> ChunkShift; idx <= (end-1)>>ChunkShift; idx++ {
		if ch, ok := c.Chunks[idx]; ok {
			ch.Dirty = true
		}
	}
}

// Translate implements memmap.Mappable.Translate.
func (c *Cache) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	if err := c.backend.CanTranslateLocked(at.Write); err != nil {
		return nil, &memmap.BusError{Err: err}
	}
	pgend, ok := hostarch.PageRoundUp(c.backend.FileSizeLocked())
	if !ok {
		return nil, &memmap.BusError{Err: linuxerr.EFBIG}
	}
	var beyondEOF bool
	if required.End > pgend {
		if required.Start >= pgend {
			return nil, &memmap.BusError{Err: io.EOF}
		}
		beyondEOF = true
		required.End = pgend
	}
	if optional.End > pgend {
		optional.End = pgend
	}
	mr := c.fillRangeLocked(required, optional)
	for idx := mr.Start >> ChunkShift; idx <= (mr.End-1)>>ChunkShift; idx++ {
		if _, err := c.ChunkLocked(idx); err != nil {
			if idx<<ChunkShift < required.End {
				return nil, &memmap.BusError{Err: c.backend.TranslateError(err)}
			}
			mr.End = idx << ChunkShift
			break
		}
	}
	if c.WideFaults {
		mr = c.mapRangeLocked(required, mr, optional, at.Write)
	}
	perms := hostarch.ReadExecute
	if at.Write {
		c.MarkDirtyLocked(mr.Start, mr.End)
		perms.Write = true
	}
	ts := Translations(c.Chunks, mr, perms, &c.mf)
	if c.WideFaults {
		ts = joinTranslations(ts)
	}
	if beyondEOF {
		return ts, &memmap.BusError{Err: io.EOF}
	}
	return ts, nil
}

// fillRangeLocked returns the range that a fault on required loads. It reads
// ahead only when the chunk before the fault is loaded, which a guest that
// reads in order causes. A guest that reads far apart loads one chunk.
//
// +checklocks:c.DataMu
func (c *Cache) fillRangeLocked(required, optional memmap.MappableRange) memmap.MappableRange {
	if !c.WideFaults {
		return MaxFillRange(required, optional)
	}
	first := required.Start >> ChunkShift
	ahead := uint64(ChunkSize)
	if first > 0 && c.Chunks[first-1] != nil {
		ahead = WideFault
	}
	return memmap.MappableRange{
		Start: required.Start,
		End:   max(required.End, min(optional.End, first<<ChunkShift+ahead)),
	}
}

// mapRangeLocked returns the range that a fault on required maps. loaded is the
// range that the fault loaded, and it starts at required.Start.
//
// The result covers required and grows over neighboring loaded chunks, up to
// WideFault bytes on each side. Every translation must overlap required, so
// the range grows only while the chunks are adjacent in their memory file. A
// write fault grows only over dirty chunks: it makes no other chunk dirty.
//
// +checklocks:c.DataMu
func (c *Cache) mapRangeLocked(required, loaded, optional memmap.MappableRange, write bool) memmap.MappableRange {
	mr := memmap.MappableRange{Start: required.Start, End: min(required.End, loaded.End)}
	lo := max(optional.Start, mr.Start-min(mr.Start, WideFault))
	hi := min(optional.End, mr.End+WideFault)
	first, last := mr.Start>>ChunkShift, (mr.End-1)>>ChunkShift
	for last<<ChunkShift+ChunkSize < hi && c.joinsLocked(last, last+1, last+1, write) {
		last++
	}
	for first<<ChunkShift > lo && c.joinsLocked(first-1, first, first-1, write) {
		first--
	}
	mr.Start = max(lo, first<<ChunkShift)
	mr.End = min(hi, last<<ChunkShift+ChunkSize)
	return mr
}

// joinsLocked reports whether the loaded chunks a and a+1 == b are one range of
// their memory file, and whether a fault may map the chunk added.
//
// +checklocks:c.DataMu
func (c *Cache) joinsLocked(a, b, added uint64, write bool) bool {
	ca, cb := c.Chunks[a], c.Chunks[b]
	if ca == nil || cb == nil || (write && !c.Chunks[added].Dirty) {
		return false
	}
	return adjacent(ca, cb)
}

// adjacent reports whether b follows a in the memory file of both. Heap chunks
// are always adjacent, because the cache itself is their file.
func adjacent(a, b *Chunk) bool {
	return a.Mem == b.Mem && (a.Mem == nil || a.FR.End == b.FR.Start)
}

// joinTranslations joins each translation to the one before it when both are one
// range of the same file.
func joinTranslations(ts []memmap.Translation) []memmap.Translation {
	out := ts[:min(len(ts), 1)]
	for _, t := range ts[len(out):] {
		if last := &out[len(out)-1]; last.File == t.File && last.Offset+last.Source.Length() == t.Offset {
			last.Source.End = t.Source.End
			continue
		}
		out = append(out, t)
	}
	return out
}

// dataMemmapFile exposes the chunks of a Cache as a memmap.File.
//
// +stateify savable
type dataMemmapFile struct {
	memmap.DefaultMemoryType
	memmap.NoBufferedIOFallback

	cache *Cache
}

// IncRef implements memmap.File.IncRef.
func (mf *dataMemmapFile) IncRef(fr memmap.FileRange, memCgID uint32) {}

// DecRef implements memmap.File.DecRef.
func (mf *dataMemmapFile) DecRef(fr memmap.FileRange) {}

// MapInternal implements memmap.File.MapInternal.
func (mf *dataMemmapFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	c := mf.cache
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	if fr.Length() == 0 {
		return safemem.BlockSeq{}, nil
	}
	var blocks []safemem.Block
	for off := fr.Start; off < fr.End; {
		idx := off >> ChunkShift
		ch, err := c.ChunkLocked(idx)
		if err != nil {
			return safemem.BlockSeq{}, &memmap.BusError{Err: c.backend.TranslateError(err)}
		}
		base := idx << ChunkShift
		end := min(fr.End-base, ChunkSize)
		blocks = append(blocks, safemem.BlockFromSafeSlice(ch.Buf[off-base:end]))
		off = base + end
	}
	if at.Write {
		c.MarkDirtyLocked(fr.Start, fr.End)
	}
	return safemem.BlockSeqFromSlice(blocks), nil
}

// DataFD implements memmap.File.DataFD.
func (mf *dataMemmapFile) DataFD(fr memmap.FileRange) (int, error) {
	return -1, linuxerr.ENODEV
}

// FD implements memmap.File.FD.
func (mf *dataMemmapFile) FD() int {
	return -1
}
