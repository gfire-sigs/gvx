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

// Package binder connects the binder core to the Sentry. The core keeps all
// protocol state. This package moves bytes between guest memory and the core.
package binder

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

// maxBufferSize is the largest buffer of one process.
const maxBufferSize = 4 << 20

var (
	_ memmap.Mappable = (*bufferMap)(nil)
	_ bcore.Memory    = (*bufferMap)(nil)
)

// hostWriteNoter is implemented by a memory file whose platform watches the
// writes of the Sentry. The darwin build of pgalloc does not have the method,
// so the assertion fails there.
type hostWriteNoter interface {
	NoteHostWrite(fr memmap.FileRange)
}

// bufferMap is the buffer of one binder process. The core reads and writes it
// through bcore.Memory, and the guest maps it through memmap.Mappable.
//
// Linux does not copy this map on fork. The Sentry does, so AddMapping can
// see a second address space. Only the first address space sets the base.
type bufferMap struct {
	memmap.MappableNoHugepages

	proc *bcore.Proc
	// mu serializes configure and the mapping callbacks. It is taken before
	// the domain lock of proc. WriteAt and ReadAt do not take it.
	mu sync.Mutex
	// AddMapping sets mf, fr, and size before SetBuffer. release sets size to 0.
	mf   *pgalloc.MemoryFile
	fr   memmap.FileRange
	size uint64
	// ms is the first address space, or nil.
	// +checklocks:mu
	ms memmap.MappingSpace
	// base is the user address of offset 0. It is valid when ms is not nil.
	// +checklocks:mu
	base hostarch.Addr
}

// configure checks the options of a mapping. It allocates nothing and commits
// nothing, because mmap can still fail after this call. The first AddMapping
// allocates the memory.
func (b *bufferMap) configure(fd *vfs.FileDescription, opts *memmap.MMapOpts) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size != 0 {
		return linuxerr.EBUSY
	}
	if opts.Perms.Write {
		return linuxerr.EPERM
	}
	if opts.Length == 0 || opts.Offset != 0 {
		return linuxerr.EINVAL
	}
	// The guest cannot write or execute the buffer through a mapping.
	opts.MaxPerms.Write = false
	opts.MaxPerms.Execute = false
	return vfs.GenericConfigureMMap(fd, b, opts)
}

// release drops the memory of the buffer. A second call does nothing.
func (b *bufferMap) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size == 0 {
		return
	}
	b.mf.DecRef(b.fr)
	b.size = 0
}

// span returns the file range of n bytes at off in the buffer. It returns
// EFAULT when the bytes do not all fit. It cannot overflow.
func (b *bufferMap) span(off, n uint64) (memmap.FileRange, error) {
	if off > b.size || n > b.size-off {
		return memmap.FileRange{}, linuxerr.EFAULT
	}
	start := b.fr.Start + off
	return memmap.FileRange{Start: start, End: start + n}, nil
}

// WriteAt implements bcore.Memory.WriteAt. The core calls it with the domain
// lock held, so it must not take mu. It reads mf, fr, and size without mu,
// because AddMapping sets them before SetBuffer publishes them, and release
// runs only when no other user is left.
func (b *bufferMap) WriteAt(off uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	fr, err := b.span(off, uint64(len(p)))
	if err != nil {
		return err
	}
	// Map with read access. Write access would report the range before the
	// store. This call reports it after the store.
	ims, err := b.mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		return err
	}
	n, err := safemem.CopySeq(ims, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(p)))
	if err != nil {
		return err
	}
	if n != uint64(len(p)) {
		return linuxerr.EFAULT
	}
	// An engine that runs guest pages from copies must see the bytes, so the
	// note comes after the store.
	if noter, ok := any(b.mf).(hostWriteNoter); ok {
		noter.NoteHostWrite(fr)
	}
	return nil
}

// ReadAt implements bcore.Memory.ReadAt. The locking is the same as for
// WriteAt. A read does not note a host write.
func (b *bufferMap) ReadAt(off uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	fr, err := b.span(off, uint64(len(p)))
	if err != nil {
		return err
	}
	ims, err := b.mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		return err
	}
	n, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(p)), ims)
	if err != nil {
		return err
	}
	if n != uint64(len(p)) {
		return linuxerr.EFAULT
	}
	return nil
}

// AddMapping implements memmap.Mappable.AddMapping. The first call allocates
// the memory, sets the buffer of proc, and sets the base. A concurrent second
// mapping in the same address space fails with EBUSY; a forked child mapping
// in another address space does nothing.
func (b *bufferMap) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ms != nil {
		if ms == b.ms {
			return linuxerr.EBUSY
		}
		return nil
	}
	size := min(uint64(ar.Length()), maxBufferSize)
	mf := pgalloc.MemoryFileFromContext(ctx)
	if mf == nil {
		return linuxerr.ENOMEM
	}
	fr, err := mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: pgalloc.MemoryCgroupIDFromContext(ctx)})
	if err != nil {
		return err
	}
	b.mf, b.fr, b.size = mf, fr, size
	if err := b.proc.SetBuffer(size, b); err != nil {
		// Free the memory and clear the fields, so that no later call uses it.
		mf.DecRef(fr)
		b.mf, b.fr, b.size = nil, memmap.FileRange{}, 0
		return err
	}
	b.ms = ms
	b.base = ar.Start
	b.proc.SetBase(uint64(b.base))
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping. Only the removal of
// the range that holds the base clears it. A removal in another space, or of
// a range that was moved, does not.
func (b *bufferMap) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ms == nil || ms != b.ms || ar.Start != b.base {
		return
	}
	b.proc.ClearBase()
}

// CopyMapping implements memmap.Mappable.CopyMapping. A moved mapping of the
// first address space at offset 0 moves the base.
func (b *bufferMap) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ms == nil || ms != b.ms || offset != 0 {
		return nil
	}
	b.base = dstAR.Start
	b.proc.SetBase(uint64(b.base))
	return nil
}

// Translate implements memmap.Mappable.Translate. It works like Shm.Translate,
// but the guest gets only read access. A write or an execute gives EFAULT, and
// so does a required range that starts at or past the end of the buffer.
func (b *bufferMap) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if at.Write || at.Execute || required.Start >= b.size {
		return nil, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	var err error
	if required.End > b.size {
		err = &memmap.BusError{Err: linuxerr.EFAULT}
	}
	if source := optional.Intersect(memmap.MappableRange{Start: 0, End: b.size}); source.Length() != 0 {
		return []memmap.Translation{
			{
				Source: source,
				File:   b.mf,
				Offset: b.fr.Start + source.Start,
				Perms:  hostarch.Read,
			},
		}, err
	}
	return nil, err
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable. The
// buffer has no translation to drop before a save.
func (b *bufferMap) InvalidateUnsavable(ctx context.Context) error {
	return nil
}
