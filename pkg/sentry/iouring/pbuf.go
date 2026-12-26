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
	"context"
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	gvisorctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// pbufEntrySize is the byte size of struct io_uring_buf.
	pbufEntrySize = 16

	// pbufRingTailOffset is the byte offset of tail in struct io_uring_buf_ring.
	pbufRingTailOffset = 14

	// pbufRingTailWordOffset is the 4-byte aligned word offset holding tail in
	// its upper 16 bits in little-endian layout.
	pbufRingTailWordOffset = 12

	// MaxBidsPerBgid matches Linux MAX_BIDS_PER_BGID (1 << 16).
	MaxBidsPerBgid = 1 << 16

	// maxPbufRingEntries matches Linux's 16-bit index limit (1 << 15).
	maxPbufRingEntries = 1 << 15

	// maxPbufSelectRetries bounds retries under concurrent guest-ring selection.
	maxPbufSelectRetries = 64
)

// legacyPbuf holds one buffer registered through IORING_OP_PROVIDE_BUFFERS.
//
// +stateify savable
type legacyPbuf struct {
	addr   uint64
	length uint32
	bid    uint16
}

// pbufRingSlot holds one recycled entry from a provided buffer ring when
// another consumer already advanced the ring head past its slot.
//
// +stateify savable
type pbufRingSlot struct {
	addr   uint64
	length uint32
	bid    uint16
	slot   uint16
}

// selectedPbuf tracks a buffer selected for an active request Issue call.
//
// +stateify savable
type selectedPbuf struct {
	active bool
	isRing bool
	bgid   uint16
	bid    uint16
	slot   uint16
	gen    uint64
	addr   uint64
	length uint32
}

// pbufMappable backs an IOU_PBUF_RING_MMAP buffer ring in MemoryFile pages.
// It delays releasing backing pages until both the ring group unregisters and
// all guest VMAs unmap.
//
// Lock order: leaf lock below mm.mappingMu and Ring.tableMu; never calls
// MemoryFile or Registry while holding mu.
//
// +stateify savable
type pbufMappable struct {
	memmap.MappableNoHugepages

	mf  *pgalloc.MemoryFile `state:"nosave"`
	fr  memmap.FileRange
	reg *Registry
	// size is the guest-visible ring length, rounded up to hostarch.PageSize.
	// fr may extend past size to host page alignment; guest mappings never do.
	size uint64

	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	ownerHeld bool
	// +checklocks:mu
	mappedBytes uint64
	// +checklocks:mu
	released bool

	mapped      atomicbitops.Uint32    `state:"nosave"`
	mapMu       sync.Mutex             `state:"nosave"`
	seq         safemem.BlockSeq       `state:"nosave"`
	hostWritten func(memmap.FileRange) `state:"nosave"`
}

var _ memmap.Mappable = (*pbufMappable)(nil)

// newPbufMappable returns a mappable for the buffer ring in fr. size is the
// guest-visible ring length; it bounds every guest mapping.
func newPbufMappable(mf *pgalloc.MemoryFile, fr memmap.FileRange, reg *Registry, size uint64) *pbufMappable {
	m := &pbufMappable{
		mf:        mf,
		fr:        fr,
		reg:       reg,
		size:      size,
		ownerHeld: true,
	}
	m.bindHostWriteNoter()
	return m
}

// guestLen returns the length that bounds guest mappings of m. A zero,
// oversized, or unaligned size falls back to the whole allocation.
func (m *pbufMappable) guestLen() uint64 {
	if m.size == 0 || m.size > m.fr.Length() || m.size&(uint64(hostarch.PageSize)-1) != 0 {
		return m.fr.Length()
	}
	return m.size
}

func (m *pbufMappable) afterLoad(ctx context.Context) {
	m.mf = pgalloc.MemoryFileFromContext(ctx)
	m.bindHostWriteNoter()
}

func (m *pbufMappable) bindHostWriteNoter() {
	if noter, ok := any(m.mf).(hostWriteNoter); ok {
		m.hostWritten = noter.NoteHostWrite
		return
	}
	m.hostWritten = nil
}

func (m *pbufMappable) noteWrite(off, length uint64) {
	if m.hostWritten == nil || length == 0 {
		return
	}
	start := m.fr.Start + off
	m.hostWritten(memmap.FileRange{Start: start, End: start + length})
}

func (m *pbufMappable) mapInternal() error {
	if m.mapped.Load() == 1 {
		return nil
	}
	m.mapMu.Lock()
	defer m.mapMu.Unlock()
	if m.mapped.Load() == 1 {
		return nil
	}
	if m.mf == nil {
		return linuxerr.EFAULT
	}
	seq, err := m.mf.MapInternal(m.fr, hostarch.ReadWrite)
	if err != nil {
		return err
	}
	if seq.IsEmpty() || uint64(seq.Head().Len()) < pbufEntrySize {
		return linuxerr.EFAULT
	}
	m.seq = seq
	m.mapped.Store(1)
	return nil
}

func (m *pbufMappable) initHeader() error {
	if err := m.mapInternal(); err != nil {
		return err
	}
	var zero [pbufEntrySize]byte
	dst := m.seq.TakeFirst64(pbufEntrySize)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(zero[:]))
	n, err := safemem.CopySeq(dst, src)
	if err != nil || n != pbufEntrySize {
		return linuxerr.EFAULT
	}
	m.noteWrite(0, pbufEntrySize)
	return nil
}

func (m *pbufMappable) loadTail() (uint16, error) {
	if err := m.mapInternal(); err != nil {
		return 0, err
	}
	blk := m.seq.Head().DropFirst(pbufRingTailWordOffset).TakeFirst(4)
	word, err := safemem.LoadUint32(blk)
	if err != nil {
		return 0, linuxerr.EFAULT
	}
	return uint16(word >> 16), nil
}

func (m *pbufMappable) readEntry(slot uint16) (linux.IOUringBuf, error) {
	var entry linux.IOUringBuf
	if err := m.mapInternal(); err != nil {
		return entry, err
	}
	off := uint64(slot) * pbufEntrySize
	if off+pbufEntrySize > m.fr.Length() {
		return entry, linuxerr.EFAULT
	}
	var raw [pbufEntrySize]byte
	src := m.seq.DropFirst64(off).TakeFirst64(pbufEntrySize)
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(raw[:]))
	n, err := safemem.CopySeq(dst, src)
	if err != nil || n != pbufEntrySize {
		return entry, linuxerr.EFAULT
	}
	entry.UnmarshalBytes(raw[:])
	return entry, nil
}

func (m *pbufMappable) freeBacking() {
	if m.mf != nil && m.fr.Length() > 0 {
		m.mf.DecRef(m.fr)
	}
	if m.reg != nil && m.fr.Length() > 0 {
		m.reg.releaseRegisteredBufferBytes(m.fr.Length())
	}
}

// releaseOwner drops the ring group's ownership reference on m and frees
// backing memory once no guest mappings remain.
//
// +checklocksexclude:m.mu
func (m *pbufMappable) releaseOwner() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ownerHeld = false
	freeNow := m.mappedBytes == 0 && !m.released
	if freeNow {
		m.released = true
	}
	m.mu.Unlock()
	if freeNow {
		m.freeBacking()
	}
}

// AddMapping implements memmap.Mappable.AddMapping.
//
// +checklocksexclude:m.mu
func (m *pbufMappable) AddMapping(_ gvisorctx.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, _ bool) error {
	length := uint64(ar.Length())
	if limit := m.guestLen(); offset > limit || length > limit-offset {
		return linuxerr.EFAULT
	}
	m.mu.Lock()
	if m.released {
		m.mu.Unlock()
		return linuxerr.EINVAL
	}
	m.mappedBytes += length
	m.mu.Unlock()
	return nil
}

// CopyMapping implements memmap.Mappable.CopyMapping. It forbids expanding a
// buffer ring VMA with mremap(2).
//
// +checklocksexclude:m.mu
func (m *pbufMappable) CopyMapping(_ gvisorctx.Context, _ memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, _ bool) error {
	if dstAR.Length() > srcAR.Length() {
		return linuxerr.EFAULT
	}
	length := uint64(dstAR.Length())
	if limit := m.guestLen(); offset > limit || length > limit-offset {
		return linuxerr.EFAULT
	}
	m.mu.Lock()
	if m.released {
		m.mu.Unlock()
		return linuxerr.EINVAL
	}
	m.mappedBytes += length
	m.mu.Unlock()
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
//
// +checklocksexclude:m.mu
func (m *pbufMappable) RemoveMapping(_ gvisorctx.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, _ uint64, _ bool) {
	length := uint64(ar.Length())
	m.mu.Lock()
	if m.mappedBytes >= length {
		m.mappedBytes -= length
	} else {
		m.mappedBytes = 0
	}
	freeNow := !m.ownerHeld && m.mappedBytes == 0 && !m.released
	if freeNow {
		m.released = true
	}
	m.mu.Unlock()
	if freeNow {
		m.freeBacking()
	}
}

// Translate implements memmap.Mappable.Translate. It reads only immutable
// region fields because callers hold mm.mappingMu, and clamps optional to
// guestLen so host-alignment padding is never exposed.
func (m *pbufMappable) Translate(ctx gvisorctx.Context, required, optional memmap.MappableRange, _ hostarch.AccessType) ([]memmap.Translation, error) {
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

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (*pbufMappable) InvalidateUnsavable(gvisorctx.Context) error {
	return nil
}

// pbufGroup stores either a legacy provided buffer list or a registered buffer
// ring for one buffer group ID.
//
// +stateify savable
type pbufGroup struct {
	gen uint64

	isRing bool
	isMmap bool

	// Legacy buffer FIFO queue.
	legacy     []legacyPbuf
	legacyHead int

	// Ring buffer state.
	entries  uint32
	mask     uint16
	head     uint16
	headGen  uint64 `state:"nosave"`
	ringAddr hostarch.Addr
	ringMM   *mm.MemoryManager
	mappable *pbufMappable
	recycled []pbufRingSlot
}

func (g *pbufGroup) legacyLen() int {
	return len(g.legacy) - g.legacyHead
}

func (g *pbufGroup) popLegacy() (legacyPbuf, bool) {
	if g.legacyLen() == 0 {
		return legacyPbuf{}, false
	}
	b := g.legacy[g.legacyHead]
	g.legacy[g.legacyHead] = legacyPbuf{}
	g.legacyHead++
	g.compactLegacy()
	return b, true
}

func (g *pbufGroup) pushFrontLegacy(b legacyPbuf) {
	if g.legacyHead > 0 {
		g.legacyHead--
		g.legacy[g.legacyHead] = b
		return
	}
	g.legacy = append(g.legacy, legacyPbuf{})
	copy(g.legacy[1:], g.legacy[:len(g.legacy)-1])
	g.legacy[0] = b
}

func (g *pbufGroup) compactLegacy() {
	if g.legacyHead >= len(g.legacy) {
		g.legacy = nil
		g.legacyHead = 0
		return
	}
	if g.legacyHead > 64 && g.legacyHead*2 >= len(g.legacy) {
		rem := copy(g.legacy, g.legacy[g.legacyHead:])
		clear(g.legacy[rem:])
		g.legacy = g.legacy[:rem]
		g.legacyHead = 0
	}
}

// pbufTable holds all provided buffer groups for one Ring under Ring.tableMu.
//
// +stateify savable
type pbufTable struct {
	nextGen uint64
	groups  map[uint16]*pbufGroup
}

func (pt *pbufTable) afterLoadLocked(mf *pgalloc.MemoryFile) {
	for _, g := range pt.groups {
		if g != nil && g.mappable != nil {
			g.mappable.mf = mf
			g.mappable.bindHostWriteNoter()
		}
	}
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_PBUF_RING, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerPbufRing(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_PBUF_RING, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterPbufRing(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_PBUF_STATUS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerPbufStatus(t, arg, nrArgs)
	})
}

// statusHeadLocked returns the PBUF_STATUS head clamped so it never advances
// past an unconsumed recycled slot (which a later SelectBuffer will still pop).
func (g *pbufGroup) statusHeadLocked() uint16 {
	headVal := g.head
	for _, rec := range g.recycled {
		if uint16(headVal-rec.slot) > 0 && uint16(headVal-rec.slot) <= 0x8000 {
			headVal = rec.slot
		}
	}
	return headVal
}

func isPowerOfTwoU32(v uint32) bool {
	return v != 0 && v&(v-1) == 0
}

// ProvideBuffers appends nbufs legacy buffers to buffer group bgid. As in
// Linux v6.18 io_add_buffers, a group holds at most 65535 buffers: a call adds
// the buffers that fit, and fails with EOVERFLOW only when none fits.
//
// +checklocksexclude:r.tableMu
func (r *Ring) ProvideBuffers(bgid uint16, addr uint64, length uint32, nbufs uint32, startBid uint16) error {
	if nbufs == 0 {
		return linuxerr.EINVAL
	}
	if length > 0 {
		totalBytes := uint64(nbufs) * uint64(length)
		if totalBytes/uint64(nbufs) != uint64(length) || addr > math.MaxUint64-totalBytes {
			return linuxerr.EFAULT
		}
	}
	r.tableMu.Lock()
	if r.pbufs.groups == nil {
		r.pbufs.groups = make(map[uint16]*pbufGroup)
	}
	g, exists := r.pbufs.groups[bgid]
	if exists && g.isRing {
		r.tableMu.Unlock()
		return linuxerr.EINVAL
	}
	if exists {
		rem := math.MaxUint16 - g.legacyLen()
		if rem <= 0 {
			r.tableMu.Unlock()
			return linuxerr.EOVERFLOW
		}
		nbufs = min(nbufs, uint32(rem))
	} else {
		nbufs = min(nbufs, math.MaxUint16)
		if err := r.registry.tryReservePbufGroup(); err != nil {
			r.tableMu.Unlock()
			return err
		}
	}
	if err := r.registry.tryReservePbufLegacy(int(nbufs)); err != nil {
		if !exists {
			r.registry.releasePbufGroup()
		}
		r.tableMu.Unlock()
		return err
	}
	if !exists {
		r.pbufs.nextGen++
		g = &pbufGroup{gen: r.pbufs.nextGen}
		r.pbufs.groups[bgid] = g
	}
	curAddr := addr
	for i := range nbufs {
		g.legacy = append(g.legacy, legacyPbuf{
			addr:   curAddr,
			length: length,
			bid:    uint16(uint32(startBid) + i),
		})
		curAddr += uint64(length)
	}
	r.tableMu.Unlock()
	return nil
}

// RemoveBuffers removes up to nbufs legacy buffers from group bgid and returns
// the count removed.
//
// +checklocksexclude:r.tableMu
func (r *Ring) RemoveBuffers(bgid uint16, nbufs uint32) (int, error) {
	r.tableMu.Lock()
	g := r.pbufs.groups[bgid]
	if g == nil {
		r.tableMu.Unlock()
		return 0, linuxerr.ENOENT
	}
	if g.isRing {
		r.tableMu.Unlock()
		return 0, linuxerr.EINVAL
	}
	avail := g.legacyLen()
	removed := min(avail, int(nbufs))
	for range removed {
		g.legacy[g.legacyHead] = legacyPbuf{}
		g.legacyHead++
	}
	g.compactLegacy()
	r.tableMu.Unlock()

	r.registry.releasePbufLegacy(removed)
	return removed, nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerPbufRing(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var reg linux.IOUringBufReg
	var raw [40]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	reg.UnmarshalBytes(raw[:])

	if reg.Resv[0] != 0 || reg.Resv[1] != 0 || reg.Resv[2] != 0 {
		return 0, linuxerr.EINVAL
	}
	// Reject unsupported flags including IOU_PBUF_RING_INC (Section 5.3).
	if reg.Flags&^uint16(linux.IOU_PBUF_RING_MMAP) != 0 {
		return 0, linuxerr.EINVAL
	}
	if !isPowerOfTwoU32(reg.RingEntries) || reg.RingEntries > maxPbufRingEntries {
		return 0, linuxerr.EINVAL
	}

	isMmap := reg.Flags&linux.IOU_PBUF_RING_MMAP != 0
	ringByteLen := uint64(reg.RingEntries) * pbufEntrySize

	var (
		ringAddr hostarch.Addr
		ringMM   *mm.MemoryManager
		mappable *pbufMappable
	)

	if isMmap {
		if reg.RingAddr != 0 {
			return 0, linuxerr.EINVAL
		}
		align := hostAllocAlign()
		if ringByteLen > math.MaxUint64-(align-1) {
			return 0, linuxerr.EOVERFLOW
		}
		guestSize, ok := hostarch.PageRoundUp(ringByteLen)
		if !ok {
			return 0, linuxerr.EOVERFLOW
		}
		allocSize := (ringByteLen + align - 1) &^ (align - 1)
		if err := r.registry.tryReservePbufGroup(); err != nil {
			return 0, err
		}
		if err := r.registry.tryReservePbufRingEntries(int(reg.RingEntries)); err != nil {
			r.registry.releasePbufGroup()
			return 0, err
		}
		if err := r.registry.tryReserveRegisteredBufferBytes(allocSize); err != nil {
			r.registry.releasePbufRingEntries(int(reg.RingEntries))
			r.registry.releasePbufGroup()
			return 0, err
		}
		memCgID := pgalloc.MemoryCgroupIDFromContext(t)
		fr, err := allocateHostAligned(r.mem.mf, allocSize, pgalloc.AllocOpts{
			Kind:    usage.Anonymous,
			MemCgID: memCgID,
		})
		if err != nil {
			r.registry.releaseRegisteredBufferBytes(allocSize)
			r.registry.releasePbufRingEntries(int(reg.RingEntries))
			r.registry.releasePbufGroup()
			return 0, linuxerr.ENOMEM
		}
		mappable = newPbufMappable(r.mem.mf, fr, r.registry, guestSize)
		if err := mappable.initHeader(); err != nil {
			mappable.releaseOwner()
			r.registry.releasePbufRingEntries(int(reg.RingEntries))
			r.registry.releasePbufGroup()
			return 0, err
		}
	} else {
		if reg.RingAddr == 0 {
			return 0, linuxerr.EFAULT
		}
		if reg.RingAddr&uint64(hostarch.PageSize-1) != 0 {
			return 0, linuxerr.EINVAL
		}
		m := t.MemoryManager()
		if m == nil {
			return 0, linuxerr.EFAULT
		}
		ringAddr = hostarch.Addr(reg.RingAddr)
		ar, ok := m.CheckIORange(ringAddr, int64(ringByteLen))
		if !ok {
			return 0, linuxerr.EFAULT
		}
		ringAddr = ar.Start
		// Verify every page covering the ring (plus the last entry) is mapped
		// in the caller's address space, matching Linux io_pin_pbuf_ring.
		var probe [pbufEntrySize]byte
		pageSize := uint64(hostarch.PageSize)
		for off := uint64(0); off < ringByteLen; off += pageSize {
			if _, err := t.CopyInBytes(ringAddr+hostarch.Addr(off), probe[:]); err != nil {
				return 0, linuxerr.EFAULT
			}
		}
		if ringByteLen > pbufEntrySize {
			lastAddr := ar.End - pbufEntrySize
			if _, err := t.CopyInBytes(lastAddr, probe[:]); err != nil {
				return 0, linuxerr.EFAULT
			}
		}
		// Store the MemoryManager pointer without holding a long-lived user
		// reference so a guest-supplied buffer ring never forms a cycle
		// through Ring, ringMM, and the ring VMA that blocks Ring.Release on
		// task exit; selectBuffer borrows a transient IncUsers per access.
		if err := r.registry.tryReservePbufGroup(); err != nil {
			return 0, err
		}
		if err := r.registry.tryReservePbufRingEntries(int(reg.RingEntries)); err != nil {
			r.registry.releasePbufGroup()
			return 0, err
		}
		ringMM = m
	}

	r.tableMu.Lock()
	if r.pbufs.groups == nil {
		r.pbufs.groups = make(map[uint16]*pbufGroup)
	}
	replacedEmptyLegacy := false
	if existing, exists := r.pbufs.groups[reg.Bgid]; exists {
		if existing.isRing || existing.legacyLen() > 0 {
			r.tableMu.Unlock()
			if isMmap {
				mappable.releaseOwner()
			}
			r.registry.releasePbufRingEntries(int(reg.RingEntries))
			r.registry.releasePbufGroup()
			return 0, linuxerr.EEXIST
		}
		replacedEmptyLegacy = true
	}
	r.pbufs.nextGen++
	r.pbufs.groups[reg.Bgid] = &pbufGroup{
		gen:      r.pbufs.nextGen,
		isRing:   true,
		isMmap:   isMmap,
		entries:  reg.RingEntries,
		mask:     uint16(reg.RingEntries - 1),
		ringAddr: ringAddr,
		ringMM:   ringMM,
		mappable: mappable,
	}
	r.tableMu.Unlock()
	if replacedEmptyLegacy {
		r.registry.releasePbufGroup()
	}
	return 0, nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) unregisterPbufRing(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var reg linux.IOUringBufReg
	var raw [40]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	reg.UnmarshalBytes(raw[:])

	if reg.Resv[0] != 0 || reg.Resv[1] != 0 || reg.Resv[2] != 0 || reg.Flags != 0 {
		return 0, linuxerr.EINVAL
	}

	r.tableMu.Lock()
	g := r.pbufs.groups[reg.Bgid]
	if g == nil {
		r.tableMu.Unlock()
		return 0, linuxerr.ENOENT
	}
	if !g.isRing {
		r.tableMu.Unlock()
		return 0, linuxerr.EINVAL
	}
	delete(r.pbufs.groups, reg.Bgid)
	r.tableMu.Unlock()

	r.registry.releasePbufRingEntries(int(g.entries))
	r.registry.releasePbufGroup()
	if g.isMmap {
		g.mappable.releaseOwner()
	}
	g.ringMM = nil
	return 0, nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerPbufStatus(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var st linux.IOUringBufStatus
	var raw [40]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	st.UnmarshalBytes(raw[:])

	for _, v := range st.Resv {
		if v != 0 {
			return 0, linuxerr.EINVAL
		}
	}
	if st.BufGroup > math.MaxUint16 {
		return 0, linuxerr.EINVAL
	}

	r.tableMu.RLock()
	g := r.pbufs.groups[uint16(st.BufGroup)]
	if g == nil {
		r.tableMu.RUnlock()
		return 0, linuxerr.ENOENT
	}
	if !g.isRing {
		r.tableMu.RUnlock()
		return 0, linuxerr.EINVAL
	}
	head := uint32(g.statusHeadLocked())
	r.tableMu.RUnlock()

	st.Head = head
	st.MarshalBytes(raw[:])
	if _, err := t.CopyOutBytes(arg, raw[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	return 0, nil
}

// configurePbufMMap binds an IOU_PBUF_RING_MMAP buffer ring region into opts.
//
// +checklocksexclude:r.tableMu
func (r *Ring) configurePbufMMap(opts *memmap.MMapOpts) error {
	if opts.Offset < linux.IORING_OFF_PBUF_RING {
		return linuxerr.EINVAL
	}
	off := opts.Offset - linux.IORING_OFF_PBUF_RING
	if off&((1<<linux.IORING_OFF_PBUF_SHIFT)-1) != 0 {
		return linuxerr.EINVAL
	}
	bgidRaw := off >> linux.IORING_OFF_PBUF_SHIFT
	if bgidRaw > math.MaxUint16 {
		return linuxerr.EINVAL
	}
	bgid := uint16(bgidRaw)

	r.tableMu.RLock()
	g := r.pbufs.groups[bgid]
	var m *pbufMappable
	if g != nil && g.isRing && g.isMmap {
		m = g.mappable
	}
	r.tableMu.RUnlock()

	if m == nil || opts.Length > m.guestLen() {
		return linuxerr.EINVAL
	}
	opts.Offset = 0
	return vfs.GenericConfigureMMap(&r.vfsfd, m, opts)
}

// clearPbufs releases every provided buffer group and its sandbox reservations
// during Ring.Release.
//
// +checklocksexclude:r.tableMu
func (r *Ring) clearPbufs() {
	r.tableMu.Lock()
	groups := r.pbufs.groups
	r.pbufs.groups = nil
	r.tableMu.Unlock()

	if len(groups) == 0 {
		return
	}
	var (
		totalGroups  int
		totalLegacy  int
		totalEntries int
	)
	for _, g := range groups {
		if g == nil {
			continue
		}
		totalGroups++
		if g.isRing {
			totalEntries += int(g.entries)
			if g.isMmap {
				g.mappable.releaseOwner()
			}
			g.ringMM = nil
		} else {
			totalLegacy += g.legacyLen()
		}
	}
	r.registry.releasePbufLegacy(totalLegacy)
	r.registry.releasePbufRingEntries(totalEntries)
	r.registry.releasePbufGroupN(totalGroups)
}

// ValidateRingBufferGroup returns EINVAL when bgid names a legacy buffer group
// that cannot serve multishot operations.
//
// +checklocksexclude:r.tableMu
func (r *Ring) ValidateRingBufferGroup(bgid uint16) error {
	r.tableMu.RLock()
	g := r.pbufs.groups[bgid]
	isLegacy := g != nil && !g.isRing
	r.tableMu.RUnlock()
	if isLegacy {
		return linuxerr.EINVAL
	}
	return nil
}

// SelectBuffer selects one provided buffer for req from req.SQE.BufIndexOrGroup
// and truncates its length to maxLen when maxLen is positive.
//
// +checklocksexclude:r.tableMu
func (r *Ring) SelectBuffer(ic *IssueContext, req *Request, maxLen int) (hostarch.AddrRange, error) {
	return r.selectBuffer(ic, req, maxLen, false)
}

// SelectRingBuffer selects one buffer from a registered buffer ring for req,
// rejecting legacy buffer groups with EINVAL.
//
// +checklocksexclude:r.tableMu
func (r *Ring) SelectRingBuffer(ic *IssueContext, req *Request, maxLen int) (hostarch.AddrRange, error) {
	return r.selectBuffer(ic, req, maxLen, true)
}

// +checklocksexclude:r.tableMu
func (r *Ring) selectBuffer(ic *IssueContext, req *Request, maxLen int, ringOnly bool) (hostarch.AddrRange, error) {
	if req == nil {
		return hostarch.AddrRange{}, linuxerr.EINVAL
	}
	bgid := req.SQE.BufIndexOrGroup
	ctx := gvisorctx.Background()
	if ic != nil && ic.Ctx != nil {
		ctx = ic.Ctx
	}

	var sb selectedPbuf
	var found bool

	for range maxPbufSelectRetries {
		r.tableMu.Lock()
		g := r.pbufs.groups[bgid]
		if g == nil {
			r.tableMu.Unlock()
			return hostarch.AddrRange{}, linuxerr.ENOBUFS
		}
		if !g.isRing {
			if ringOnly {
				r.tableMu.Unlock()
				return hostarch.AddrRange{}, linuxerr.EINVAL
			}
			b, ok := g.popLegacy()
			gen := g.gen
			r.tableMu.Unlock()
			if !ok {
				return hostarch.AddrRange{}, linuxerr.ENOBUFS
			}
			sb = selectedPbuf{
				active: true,
				isRing: false,
				bgid:   bgid,
				bid:    b.bid,
				gen:    gen,
				addr:   b.addr,
				length: b.length,
			}
			found = true
			break
		}

		if len(g.recycled) > 0 {
			last := len(g.recycled) - 1
			rec := g.recycled[last]
			g.recycled[last] = pbufRingSlot{}
			g.recycled = g.recycled[:last]
			if len(g.recycled) == 0 {
				g.recycled = nil
			}
			gen := g.gen
			r.tableMu.Unlock()
			sb = selectedPbuf{
				active: true,
				isRing: true,
				bgid:   bgid,
				bid:    rec.bid,
				slot:   rec.slot,
				gen:    gen,
				addr:   rec.addr,
				length: rec.length,
			}
			found = true
			break
		}

		if g.isMmap {
			tail, err := g.mappable.loadTail()
			if err != nil {
				r.tableMu.Unlock()
				return hostarch.AddrRange{}, err
			}
			if tail == g.head {
				r.tableMu.Unlock()
				return hostarch.AddrRange{}, linuxerr.ENOBUFS
			}
			slot := g.head
			entry, err := g.mappable.readEntry(slot & g.mask)
			if err != nil {
				r.tableMu.Unlock()
				return hostarch.AddrRange{}, err
			}
			g.head++
			g.headGen++
			gen := g.gen
			r.tableMu.Unlock()
			sb = selectedPbuf{
				active: true,
				isRing: true,
				bgid:   bgid,
				bid:    entry.Bid,
				slot:   slot,
				gen:    gen,
				addr:   entry.Addr,
				length: entry.Len,
			}
			found = true
			break
		}

		// Guest-supplied buffer ring: copy tail and entry outside r.tableMu so
		// no engine lock is ever held across guest memory access.
		ringMM := g.ringMM
		if ringMM == nil || !ringMM.IncUsers() {
			r.tableMu.Unlock()
			return hostarch.AddrRange{}, linuxerr.EFAULT
		}
		ringAddr := g.ringAddr
		mask := g.mask
		head := g.head
		headGen := g.headGen
		gen := g.gen
		r.tableMu.Unlock()

		entry, err := readGuestPbufEntry(ctx, ringMM, ringAddr, head, mask)
		// Off-task callers (worker or SQPOLL) defer dropping the first
		// borrowed ringMM user ref onto req.extraMMs until after
		// inflightWG.Done / busyWG.Done so a racing task exit cannot invoke
		// Ring.Release synchronously on the worker or poller (Invariant B-1).
		if ic == nil || ic.Task == nil {
			req.releaseOrPinMM(ctx, ringMM)
		} else {
			ringMM.DecUsers(ctx)
		}
		if err != nil {
			return hostarch.AddrRange{}, err
		}

		r.tableMu.Lock()
		cur := r.pbufs.groups[bgid]
		if cur == nil || cur != g || cur.gen != gen {
			r.tableMu.Unlock()
			return hostarch.AddrRange{}, linuxerr.ENOBUFS
		}
		if cur.head == head && cur.headGen == headGen {
			cur.head++
			cur.headGen++
			r.tableMu.Unlock()
			sb = selectedPbuf{
				active: true,
				isRing: true,
				bgid:   bgid,
				bid:    entry.Bid,
				slot:   head,
				gen:    gen,
				addr:   entry.Addr,
				length: entry.Len,
			}
			found = true
			break
		}
		r.tableMu.Unlock()
	}

	if !found {
		return hostarch.AddrRange{}, linuxerr.ENOBUFS
	}

	useLen := uint64(sb.length)
	if maxLen > 0 && useLen > uint64(maxLen) {
		useLen = uint64(maxLen)
	}
	ar, ok := hostarch.Addr(sb.addr).ToRange(useLen)
	if !ok {
		// Consume rather than recycling a poison address-overflow entry so it
		// cannot permanently wedge the buffer group on EFAULT.
		if !sb.isRing {
			r.registry.releasePbufLegacy(1)
		}
		return hostarch.AddrRange{}, linuxerr.EFAULT
	}

	req.pbuf = sb
	return ar, nil
}

// readGuestPbufEntry atomically reads the aligned 32-bit word containing tail
// and copies the masked io_uring_buf entry once from guest memory without
// holding any engine lock.
func readGuestPbufEntry(ctx gvisorctx.Context, m *mm.MemoryManager, ringAddr hostarch.Addr, head, mask uint16) (linux.IOUringBuf, error) {
	var entry linux.IOUringBuf
	wordAddr, ok := ringAddr.AddLength(pbufRingTailWordOffset)
	if !ok {
		return entry, linuxerr.EFAULT
	}
	word, err := m.LoadUint32(ctx, wordAddr, usermem.IOOpts{})
	if err != nil {
		return entry, linuxerr.EFAULT
	}
	tail := uint16(word >> 16)
	if tail == head {
		return entry, linuxerr.ENOBUFS
	}

	slot := head & mask
	entryAddr, ok := ringAddr.AddLength(uint64(slot) * pbufEntrySize)
	if !ok {
		return entry, linuxerr.EFAULT
	}
	var raw [pbufEntrySize]byte
	if _, err := m.CopyIn(ctx, entryAddr, raw[:], usermem.IOOpts{}); err != nil {
		return entry, linuxerr.EFAULT
	}
	entry.UnmarshalBytes(raw[:])
	return entry, nil
}

// CommitBuffer finalizes req's selected buffer and returns the CQE flags
// encoding IORING_CQE_F_BUFFER and the 16-bit buffer ID.
func (r *Ring) CommitBuffer(req *Request) uint32 {
	if req == nil || !req.pbuf.active {
		return 0
	}
	sb := req.pbuf
	req.pbuf = selectedPbuf{}
	if !sb.isRing {
		r.registry.releasePbufLegacy(1)
	}
	return linux.IORING_CQE_F_BUFFER | (uint32(sb.bid) << linux.IORING_CQE_BUFFER_SHIFT)
}

// RecycleBuffer returns req's selected buffer to its group when the operation
// did not consume it.
//
// +checklocksexclude:r.tableMu
func (r *Ring) RecycleBuffer(req *Request) {
	if req == nil || !req.pbuf.active {
		return
	}
	sb := req.pbuf
	req.pbuf = selectedPbuf{}

	r.tableMu.Lock()
	g := r.pbufs.groups[sb.bgid]
	if g == nil || g.gen != sb.gen {
		r.tableMu.Unlock()
		if !sb.isRing {
			r.registry.releasePbufLegacy(1)
		}
		return
	}
	if !sb.isRing {
		g.pushFrontLegacy(legacyPbuf{
			addr:   sb.addr,
			length: sb.length,
			bid:    sb.bid,
		})
		r.tableMu.Unlock()
		return
	}
	if g.head == sb.slot+1 {
		g.head--
		g.headGen++
		// Collapse any contiguous recycled slots now adjacent to g.head.
		for {
			collapsed := false
			for i := len(g.recycled) - 1; i >= 0; i-- {
				if g.head == g.recycled[i].slot+1 {
					g.head--
					g.headGen++
					last := len(g.recycled) - 1
					g.recycled[i] = g.recycled[last]
					g.recycled[last] = pbufRingSlot{}
					g.recycled = g.recycled[:last]
					collapsed = true
					break
				}
			}
			if !collapsed {
				break
			}
		}
		if len(g.recycled) == 0 {
			g.recycled = nil
		}
	} else {
		g.recycled = append(g.recycled, pbufRingSlot{
			addr:   sb.addr,
			length: sb.length,
			bid:    sb.bid,
			slot:   sb.slot,
		})
	}
	r.tableMu.Unlock()
}

// PostMultishotCQE writes one intermediate multishot CQE with IORING_CQE_F_MORE
// into the CQ ring. When full is true, it writes nothing so the caller posts
// the final CQE without IORING_CQE_F_MORE.
//
// +checklocksexclude:r.mu
func (r *Ring) PostMultishotCQE(ic *IssueContext, req *Request, res int32, flags uint32) (posted bool, full bool) {
	cqe := linux.IOUringCqe{
		UserData: req.SQE.UserData,
		Res:      res,
		Flags:    flags | linux.IORING_CQE_F_MORE,
	}
	posted, full = r.postMultishotCQE(cqe)
	if posted && ic != nil {
		ic.WroteToCQ = true
	}
	return posted, full
}

// NotifyMultishot wakes CQ waiters and signals any registered eventfd after
// intermediate multishot completions post outside the submission site.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) NotifyMultishot(ic *IssueContext, req *Request) {
	if req == nil || req.inRingList.Load() == 0 {
		// Initial submit probe wakes waiters and eventfd at Submit return.
		return
	}
	ctx := gvisorctx.Background()
	if ic != nil && ic.Ctx != nil {
		ctx = ic.Ctx
	}
	r.wakeCQWaiters()
	r.flushEventFDSignal(ctx, true)
}
