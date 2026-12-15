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

package iouring

import (
	"fmt"
	"math"
	"os"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	sqeByteSize   = 64
	cqeByteSize   = 16
	sqIdxByteSize = 4
)

// hostAllocAlign returns the host page size when it is a power-of-two multiple
// of hostarch.PageSize, so shared io_uring MemoryFile regions map directly on
// 16 KiB hosts instead of falling back to read-only composite copies.
func hostAllocAlign() uint64 {
	hp := uint64(os.Getpagesize())
	pageSize := uint64(hostarch.PageSize)
	if hp < pageSize || hp&(hp-1) != 0 {
		return pageSize
	}
	return hp
}

// allocateHostAligned allocates a contiguous MemoryFile range of at least
// minBytes, rounded up and aligned to hostAllocAlign().
func allocateHostAligned(mf *pgalloc.MemoryFile, minBytes uint64, opts pgalloc.AllocOpts) (memmap.FileRange, error) {
	align := hostAllocAlign()
	if minBytes == 0 {
		minBytes = align
	}
	if minBytes > math.MaxUint64-(align-1) {
		return memmap.FileRange{}, linuxerr.EOVERFLOW
	}
	size := (minBytes + align - 1) &^ (align - 1)
	if align <= uint64(hostarch.PageSize) {
		return mf.Allocate(size, opts)
	}
	return mf.AllocateAligned(size, align, opts)
}

type hostWriteNoter interface {
	NoteHostWrite(fr memmap.FileRange)
}

// regionMappable maps one immutable MemoryFile range for guest mmap(2).
// Translate reads only immutable fields because callers hold mm.mappingMu.
// AddMapping and CopyMapping forbid mapping growth past the ring region,
// matching Linux VM_DONTEXPAND on io_uring VMAs.
//
// +stateify savable
type regionMappable struct {
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	mf *pgalloc.MemoryFile `state:"nosave"`
	fr memmap.FileRange

	// size is the guest-visible region length, rounded up to hostarch.PageSize.
	// fr may extend past size to host page alignment; guest mappings never do.
	size uint64
}

// guestLen returns the length that bounds guest mappings of m. A zero,
// oversized, or unaligned size falls back to the whole allocation.
func (m *regionMappable) guestLen() uint64 {
	if m.size == 0 || m.size > m.fr.Length() || m.size&(uint64(hostarch.PageSize)-1) != 0 {
		return m.fr.Length()
	}
	return m.size
}

// AddMapping implements memmap.Mappable.AddMapping. It rejects ranges beyond
// the guest-visible ring region, blocking in-place mremap(2) expansion.
func (m *regionMappable) AddMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, _ bool) error {
	length := uint64(ar.Length())
	if limit := m.guestLen(); offset > limit || length > limit-offset {
		return linuxerr.EFAULT
	}
	return nil
}

// CopyMapping implements memmap.Mappable.CopyMapping. It forbids growth during
// moving mremap(2) calls, matching Linux VM_DONTEXPAND.
func (m *regionMappable) CopyMapping(_ context.Context, _ memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, _ bool) error {
	if dstAR.Length() > srcAR.Length() {
		return linuxerr.EFAULT
	}
	length := uint64(dstAR.Length())
	if limit := m.guestLen(); offset > limit || length > limit-offset {
		return linuxerr.EFAULT
	}
	return nil
}

// Translate implements memmap.Mappable.Translate. It rejects a required range
// past guestLen and clamps optional to guestLen so host-alignment padding is
// never exposed.
func (m *regionMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, _ hostarch.AccessType) ([]memmap.Translation, error) {
	limit := m.guestLen()
	if required.End > limit {
		return nil, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	mf := m.mf
	if mf == nil {
		mf = pgalloc.MemoryFileFromContext(ctx)
	}
	if mf == nil {
		return nil, linuxerr.EFAULT
	}
	source := optional.Intersect(memmap.MappableRange{Start: 0, End: limit})
	if source.Length() == 0 {
		return nil, linuxerr.EFAULT
	}
	return []memmap.Translation{{
		Source: source,
		File:   mf,
		Offset: m.fr.Start + source.Start,
		Perms:  hostarch.AnyAccess,
	}}, nil
}

// ringMem accesses the mapped ring header, SQ index array, CQE array, and SQE
// array through MemoryFile internal mappings and safemem primitives.
//
// +stateify savable
type ringMem struct {
	mf *pgalloc.MemoryFile `state:"nosave"`

	ringsMappable regionMappable
	sqesMappable  regionMappable

	cqesOffset    uint64
	sqArrayOffset uint64
	hasSQArray    bool

	sqOff linux.IOSqRingOffsets `state:"nosave"`
	cqOff linux.IOCqRingOffsets `state:"nosave"`

	// mapped tracks whether ringsSeq and sqesSeq are populated.
	mapped atomicbitops.Uint32 `state:"nosave"`
	// released is set to 1 once Ring.Release unmaps ring memory so any late
	// access becomes a safe no-op instead of touching freed MemoryFile pages.
	released atomicbitops.Uint32 `state:"nosave"`
	// mapMu serializes lazy remapping after restore and teardown in release.
	mapMu sync.Mutex `state:"nosave"`
	// ringsSeq and sqesSeq stay immutable once mapped is set to 1.
	ringsSeq safemem.BlockSeq `state:"nosave"`
	sqesSeq  safemem.BlockSeq `state:"nosave"`
	// hostWritten notifies MemoryFile write observers after writes through
	// cached internal mappings.
	hostWritten func(memmap.FileRange) `state:"nosave"`
}

func (m *ringMem) restoreOffsets() {
	m.sqOff = linux.PreComputedIOSqRingOffsets()
	m.sqOff.Array = uint32(m.sqArrayOffset)
	m.cqOff = linux.PreComputedIOCqRingOffsets()
	m.cqOff.Cqes = uint32(m.cqesOffset)
}

func (m *ringMem) bindHostWriteNoter() {
	if noter, ok := any(m.mf).(hostWriteNoter); ok {
		m.hostWritten = noter.NoteHostWrite
		return
	}
	m.hostWritten = nil
}

func (m *ringMem) noteRingsWrite(off, length uint64) {
	if m.hostWritten == nil || length == 0 {
		return
	}
	start := m.ringsMappable.fr.Start + off
	m.hostWritten(memmap.FileRange{Start: start, End: start + length})
}

func (m *ringMem) mapInternal() error {
	if m.released.Load() != 0 {
		return linuxerr.EBADF
	}
	if m.mapped.Load() == 1 {
		return nil
	}
	m.mapMu.Lock()
	defer m.mapMu.Unlock()
	if m.released.Load() != 0 {
		return linuxerr.EBADF
	}
	if m.mapped.Load() == 1 {
		return nil
	}
	if m.mf == nil {
		return linuxerr.EFAULT
	}
	ringsSeq, err := m.mf.MapInternal(m.ringsMappable.fr, hostarch.ReadWrite)
	if err != nil {
		return err
	}
	hdrSize := uint64((*linux.IORings)(nil).SizeBytes())
	if ringsSeq.IsEmpty() || uint64(ringsSeq.Head().Len()) < hdrSize {
		return fmt.Errorf("iouring: ring header block too short (%d < %d)", ringsSeq.Head().Len(), hdrSize)
	}
	sqesSeq, err := m.mf.MapInternal(m.sqesMappable.fr, hostarch.ReadWrite)
	if err != nil {
		return err
	}
	m.ringsSeq = ringsSeq
	m.sqesSeq = sqesSeq
	m.mapped.Store(1)
	return nil
}

func (m *ringMem) headerWord(off uint32) safemem.Block {
	// The 320-byte io_rings header sits inside the first page-aligned block.
	return m.ringsSeq.Head().DropFirst(int(off)).TakeFirst(4)
}

func (m *ringMem) loadHeaderWord(off uint32) uint32 {
	if err := m.mapInternal(); err != nil {
		return 0
	}
	v, _ := safemem.LoadUint32(m.headerWord(off))
	return v
}

func (m *ringMem) storeHeaderWord(off uint32, val uint32) {
	if err := m.mapInternal(); err != nil {
		return
	}
	_, _ = safemem.SwapUint32(m.headerWord(off), val)
	m.noteRingsWrite(uint64(off), 4)
}

func (m *ringMem) orHeaderWord(off uint32, bits uint32) {
	if err := m.mapInternal(); err != nil {
		return
	}
	blk := m.headerWord(off)
	for {
		old, err := safemem.LoadUint32(blk)
		if err != nil {
			return
		}
		if old&bits == bits {
			return
		}
		prev, err := safemem.CompareAndSwapUint32(blk, old, old|bits)
		if err != nil {
			return
		}
		if prev == old {
			m.noteRingsWrite(uint64(off), 4)
			return
		}
	}
}

func (m *ringMem) andNotHeaderWord(off uint32, bits uint32) {
	if err := m.mapInternal(); err != nil {
		return
	}
	blk := m.headerWord(off)
	for {
		old, err := safemem.LoadUint32(blk)
		if err != nil {
			return
		}
		if old&bits == 0 {
			return
		}
		prev, err := safemem.CompareAndSwapUint32(blk, old, old&^bits)
		if err != nil {
			return
		}
		if prev == old {
			m.noteRingsWrite(uint64(off), 4)
			return
		}
	}
}

func (m *ringMem) loadSQTail() uint32 {
	return m.loadHeaderWord(m.sqOff.Tail)
}

func (m *ringMem) storeSQHead(v uint32) {
	m.storeHeaderWord(m.sqOff.Head, v)
}

func (m *ringMem) storeSQDropped(v uint32) {
	m.storeHeaderWord(m.sqOff.Dropped, v)
}

func (m *ringMem) orSQFlags(bits uint32) {
	m.orHeaderWord(m.sqOff.Flags, bits)
}

func (m *ringMem) andNotSQFlags(bits uint32) {
	m.andNotHeaderWord(m.sqOff.Flags, bits)
}

func (m *ringMem) loadCQHead() uint32 {
	return m.loadHeaderWord(m.cqOff.Head)
}

func (m *ringMem) storeCQTail(v uint32) {
	m.storeHeaderWord(m.cqOff.Tail, v)
}

func (m *ringMem) incCQOverflow() {
	m.storeHeaderWord(m.cqOff.Overflow, m.loadHeaderWord(m.cqOff.Overflow)+1)
}

func (m *ringMem) loadCQFlags() uint32 {
	return m.loadHeaderWord(m.cqOff.Flags)
}

func (m *ringMem) initHeaderWords(sqEntries, cqEntries uint32) {
	m.storeHeaderWord(m.sqOff.RingMask, sqEntries-1)
	m.storeHeaderWord(m.sqOff.RingEntries, sqEntries)
	m.storeHeaderWord(m.cqOff.RingMask, cqEntries-1)
	m.storeHeaderWord(m.cqOff.RingEntries, cqEntries)
}

// readSQArrayEntry reads one 32-bit SQE index from the SQ array once.
func (m *ringMem) readSQArrayEntry(slot uint32) (uint32, error) {
	if err := m.mapInternal(); err != nil {
		return 0, err
	}
	var buf [sqIdxByteSize]byte
	off := m.sqArrayOffset + uint64(slot)*sqIdxByteSize
	src := m.ringsSeq.DropFirst64(off).TakeFirst64(sqIdxByteSize)
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	n, err := safemem.CopySeq(dst, src)
	if err != nil || n != sqIdxByteSize {
		return 0, linuxerr.EFAULT
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

// copiedSQE pairs a copied SQE value with the raw __pad2[0] word (bytes 56..63)
// that linux.IOUringSqe.UnmarshalBytes skips.
type copiedSQE struct {
	sqe  linux.IOUringSqe
	pad2 uint64
}

// readSQE copies one 64-byte SQE out of guest-shared memory into a local value.
func (m *ringMem) readSQE(idx uint32) (copiedSQE, error) {
	var out copiedSQE
	if err := m.mapInternal(); err != nil {
		return out, err
	}
	var buf [sqeByteSize]byte
	off := uint64(idx) * sqeByteSize
	src := m.sqesSeq.DropFirst64(off).TakeFirst64(sqeByteSize)
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	n, err := safemem.CopySeq(dst, src)
	if err != nil || n != sqeByteSize {
		return out, linuxerr.EFAULT
	}
	out.sqe.UnmarshalBytes(buf[:])
	out.pad2 = hostarch.ByteOrder.Uint64(buf[56:64])
	return out, nil
}

// writeCQE copies one 16-byte CQE into the shared completion ring slot and
// reports the modified range to host write observers.
func (m *ringMem) writeCQE(slot uint32, cqe linux.IOUringCqe) error {
	if err := m.mapInternal(); err != nil {
		return err
	}
	var buf [cqeByteSize]byte
	cqe.MarshalBytes(buf[:])
	off := m.cqesOffset + uint64(slot)*cqeByteSize
	dst := m.ringsSeq.DropFirst64(off).TakeFirst64(cqeByteSize)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	n, err := safemem.CopySeq(dst, src)
	if err != nil || n != cqeByteSize {
		return linuxerr.EFAULT
	}
	m.noteRingsWrite(off, cqeByteSize)
	return nil
}

func (m *ringMem) release() {
	m.mapMu.Lock()
	if m.released.Swap(1) != 0 {
		m.mapMu.Unlock()
		return
	}
	m.mapped.Store(0)
	m.ringsSeq = safemem.BlockSeq{}
	m.sqesSeq = safemem.BlockSeq{}
	mf := m.mf
	m.mf = nil
	m.hostWritten = nil
	m.mapMu.Unlock()

	if mf == nil {
		return
	}
	if m.ringsMappable.fr.Length() > 0 {
		mf.DecRef(m.ringsMappable.fr)
	}
	if m.sqesMappable.fr.Length() > 0 {
		mf.DecRef(m.sqesMappable.fr)
	}
}
