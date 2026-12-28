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
	"math"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// maxFixedBuffersPerRing matches Linux IORING_MAX_REG_BUFFERS (1 << 14)
	// from io_uring/rsrc.h.
	maxFixedBuffersPerRing = 1 << 14

	// maxFixedBufferLen matches Linux SZ_1G (1 << 30) in
	// io_uring/rsrc.c:io_buffer_validate.
	maxFixedBufferLen = 1 << 30

	// bufCopyChunk bounds stack buffers when copying iovec and tag arrays.
	bufCopyChunk = 256

	// iovecByteSize is sizeof(struct iovec) on 64-bit Linux.
	iovecByteSize = 16
)

// fixedBuf describes one registered user buffer by its registering
// MemoryManager and virtual address range. It stores mm without holding a
// long-lived user reference so a ring mapped into mm never forms a reference
// cycle blocking Ring.Release on task exit. Active fixed-buffer requests
// borrow a transient IncUsers pinned on the request until completion.
//
// +stateify savable
type fixedBuf struct {
	mm             *mm.MemoryManager
	ar             hostarch.AddrRange
	acctBytes      uint64
	memlockCharged bool
	memlockUID     auth.KUID
	reg            *Registry
	refs           atomicbitops.Int64
}

func (b *fixedBuf) incRef() {
	b.refs.Add(1)
}

func (b *fixedBuf) decRef() {
	if b.refs.Add(-1) == 0 {
		b.reg.releaseFixedBufBytes(b.acctBytes, b.memlockCharged, b.memlockUID)
	}
}

// bufTable stores per-ring registered fixed buffers under Ring.tableMu.
//
// +stateify savable
type bufTable struct {
	registered bool
	slots      []*rsrcNode
}

// FixedBuffer describes one resolved registered buffer slot pinned to a
// Request for the duration of the request.
type FixedBuffer struct {
	IO    usermem.IO
	Range hostarch.AddrRange
}

// SliceRange validates that [addr, addr+length) lies within fb.Range, matching
// Linux io_uring/rsrc.c:io_import_reg_buf. Even a zero-length transfer must
// target an address inside [fb.Range.Start, fb.Range.End].
func (fb FixedBuffer) SliceRange(addr hostarch.Addr, length uint64) (hostarch.AddrRange, error) {
	addr = hostarch.UntaggedUserAddr(addr)
	end, ok := addr.AddLength(length)
	if !ok {
		return hostarch.AddrRange{}, linuxerr.EFAULT
	}
	if addr < fb.Range.Start || end > fb.Range.End {
		return hostarch.AddrRange{}, linuxerr.EFAULT
	}
	return hostarch.AddrRange{Start: addr, End: end}, nil
}

// SliceIovecs validates every iovec against fb.Range and returns the ranges. As
// in Linux v6.18 io_vec_fill_bvec, an empty iovec fails with EFAULT, and a
// total above MAX_RW_COUNT fails with EINVAL instead of being truncated.
func (fb FixedBuffer) SliceIovecs(iovs []hostarch.AddrRange) ([]hostarch.AddrRange, error) {
	out := make([]hostarch.AddrRange, 0, len(iovs))
	var total uint64
	for _, iov := range iovs {
		length := uint64(iov.End - iov.Start)
		ar, err := fb.SliceRange(iov.Start, length)
		if err != nil {
			return nil, err
		}
		if length == 0 {
			return nil, linuxerr.EFAULT
		}
		total += length
		out = append(out, ar)
	}
	if total > uint64(linux.MAX_RW_COUNT) {
		return nil, linuxerr.EINVAL
	}
	return out, nil
}

func init() {
	AdvertiseFeatures(linux.IORING_FEAT_RSRC_TAGS)
	RegisterRegisterOp(linux.IORING_REGISTER_BUFFERS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerBuffers(t, arg, 0, nrArgs, 0)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_BUFFERS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterBuffers(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_BUFFERS2, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerBuffers2(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_BUFFERS_UPDATE, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerBuffersUpdate(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_CLONE_BUFFERS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerCloneBuffers(t, arg, nrArgs)
	})
}

// bufferAccountBytes returns the page-aligned byte span accounted to
// RLIMIT_MEMLOCK and MaxRegisteredBufferBytes, matching Linux
// io_uring/rsrc.c:io_buffer_account_pin.
func bufferAccountBytes(ar hostarch.AddrRange) (uint64, bool) {
	if ar.Length() == 0 {
		return 0, true
	}
	start := ar.Start.RoundDown()
	end, ok := ar.End.RoundUp()
	if !ok || end < start {
		return 0, false
	}
	return uint64(end - start), true
}

// +checklocksexclude:r.tableMu
func (r *Ring) bufTableLen() (int, bool) {
	r.tableMu.RLock()
	registered := r.bufs.registered
	n := len(r.bufs.slots)
	r.tableMu.RUnlock()
	return n, registered
}

// getFixedBuffer resolves fixed buffer slot bufIndex and acquires one reference
// on its rsrcNode under r.tableMu.RLock.
//
// +checklocksexclude:r.tableMu
func (r *Ring) getFixedBuffer(bufIndex uint16) (*rsrcNode, error) {
	r.tableMu.RLock()
	if !r.bufs.registered || int(bufIndex) >= len(r.bufs.slots) {
		r.tableMu.RUnlock()
		return nil, linuxerr.EFAULT
	}
	node := r.bufs.slots[bufIndex]
	if node == nil || node.buf == nil {
		r.tableMu.RUnlock()
		return nil, linuxerr.EFAULT
	}
	node.incRef()
	r.tableMu.RUnlock()
	return node, nil
}

// ResolveFixedBuffer resolves fixed buffer slot bufIndex in req's ring, pins
// its resource node and a borrowed MemoryManager reference on req until
// request completion (Invariant B-1 / B2), and returns the buffer. Repeated
// calls on the same request (such as task-work retries after ErrWouldBlock)
// reuse the already-pinned buffer node and MemoryManager reference.
func (req *Request) ResolveFixedBuffer(ctx context.Context, bufIndex uint16) (FixedBuffer, error) {
	if req == nil || req.ring == nil {
		return FixedBuffer{}, linuxerr.EFAULT
	}
	if req.bufNode != nil {
		b := req.bufNode.buf
		if b == nil {
			return FixedBuffer{}, linuxerr.EFAULT
		}
		if req.bufMM == nil {
			m := b.mm
			if m == nil || !m.IncUsers() {
				return FixedBuffer{}, linuxerr.EFAULT
			}
			req.bufMM = m
			req.releaseOrPinMM(ctx, m)
		}
		return FixedBuffer{IO: req.bufMM, Range: b.ar}, nil
	}

	node, err := req.ring.getFixedBuffer(bufIndex)
	if err != nil {
		return FixedBuffer{}, err
	}
	// Attach node to req before borrowing mm so request finalization always
	// detaches node and posts any pending release tag CQE even on error.
	req.bufNode = node
	b := node.buf
	m := b.mm
	if m == nil || !m.IncUsers() {
		return FixedBuffer{}, linuxerr.EFAULT
	}
	req.bufMM = m
	req.releaseOrPinMM(ctx, m)
	return FixedBuffer{IO: m, Range: b.ar}, nil
}

// validateFixedBufferCount verifies nr against zero and IORING_MAX_REG_BUFFERS
// (Linux io_uring/rsrc.c:io_sqe_buffers_register).
func validateFixedBufferCount(nr uint32) error {
	if nr == 0 || nr > maxFixedBuffersPerRing {
		return linuxerr.EINVAL
	}
	return nil
}

// prepareFixedBuf validates one guest iovec against Linux
// io_uring/rsrc.c:io_buffer_validate, reserves RLIMIT_MEMLOCK and
// MaxRegisteredBufferBytes, and verifies writable mappings via
// MemoryManager.EnsurePMAsExist.
func prepareFixedBuf(t *kernel.Task, reg *Registry, base hostarch.Addr, length uint64) (*fixedBuf, error) {
	if base == 0 && length == 0 {
		return nil, nil
	}
	if length == 0 {
		return nil, linuxerr.EINVAL
	}
	if base == 0 || length > maxFixedBufferLen {
		return nil, linuxerr.EFAULT
	}
	m := t.MemoryManager()
	if m == nil {
		return nil, linuxerr.EFAULT
	}
	ar, ok := m.CheckIORange(base, int64(length))
	if !ok {
		return nil, linuxerr.EFAULT
	}
	acctBytes, ok := bufferAccountBytes(ar)
	if !ok {
		return nil, linuxerr.EFAULT
	}

	creds := t.Credentials()
	checkMemlock := creds != nil && !creds.HasRootCapability(linux.CAP_IPC_LOCK)
	var (
		uid          auth.KUID
		memlockLimit = limits.Infinity
	)
	if checkMemlock {
		uid = creds.EffectiveKUID
		if limSet := t.Limits(); limSet != nil {
			memlockLimit = limSet.Get(limits.MemoryLocked).Cur
		}
	}

	if err := reg.tryReserveFixedBufBytes(acctBytes, checkMemlock, uid, memlockLimit); err != nil {
		return nil, err
	}
	// Verify every page in ar is mapped and writable (matching Linux
	// pin_user_pages with FOLL_WRITE | FOLL_LONGTERM in io_pin_pages).
	n, err := m.EnsurePMAsExist(t, ar.Start, int64(ar.Length()), usermem.IOOpts{})
	if err != nil || n != int64(ar.Length()) {
		reg.releaseFixedBufBytes(acctBytes, checkMemlock, uid)
		return nil, linuxerr.EFAULT
	}

	return &fixedBuf{
		mm:             m,
		ar:             ar,
		acctBytes:      acctBytes,
		memlockCharged: checkMemlock,
		memlockUID:     uid,
		reg:            reg,
		refs:           atomicbitops.FromInt64(1),
	}, nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerBuffers2(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	var reg linux.IOUringRsrcRegister
	if nrArgs != uint32(reg.SizeBytes()) {
		return 0, linuxerr.EINVAL
	}
	var buf [32]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	reg.UnmarshalBytes(buf[:])
	if reg.Resv2 != 0 {
		return 0, linuxerr.EINVAL
	}
	if reg.Flags&^uint32(linux.IORING_RSRC_REGISTER_SPARSE) != 0 {
		return 0, linuxerr.EINVAL
	}
	if reg.Flags&linux.IORING_RSRC_REGISTER_SPARSE != 0 && (reg.Data != 0 || reg.Tags != 0) {
		return 0, linuxerr.EINVAL
	}
	return r.registerBuffers(t, hostarch.Addr(reg.Data), hostarch.Addr(reg.Tags), reg.Nr, reg.Flags)
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerBuffers(t *kernel.Task, dataAddr, tagsAddr hostarch.Addr, nr, flags uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	if _, exists := r.bufTableLen(); exists {
		return 0, linuxerr.EBUSY
	}
	if err := validateFixedBufferCount(nr); err != nil {
		return 0, err
	}
	if err := r.registry.tryReserveFixedBuffers(int(nr)); err != nil {
		return 0, err
	}

	slots := make([]*rsrcNode, nr)
	dropPrepared := func() {
		for _, node := range slots {
			if node != nil && node.buf != nil {
				node.buf.decRef()
			}
		}
		r.registry.releaseFixedBuffers(int(nr))
	}

	if flags&linux.IORING_RSRC_REGISTER_SPARSE == 0 {
		if dataAddr == 0 {
			dropPrepared()
			return 0, linuxerr.EFAULT
		}
		if err := populateBufferSlots(t, r.registry, dataAddr, tagsAddr, slots); err != nil {
			dropPrepared()
			return 0, err
		}
	}

	r.tableMu.Lock()
	if r.bufs.registered {
		r.tableMu.Unlock()
		dropPrepared()
		return 0, linuxerr.EBUSY
	}
	r.bufs = bufTable{
		registered: true,
		slots:      slots,
	}
	r.tableMu.Unlock()
	return 0, nil
}

func populateBufferSlots(t *kernel.Task, reg *Registry, dataAddr, tagsAddr hostarch.Addr, slots []*rsrcNode) error {
	var (
		iovBytes [bufCopyChunk * iovecByteSize]byte
		tagBytes [bufCopyChunk * 8]byte
	)
	total := uint32(len(slots))
	for off := uint32(0); off < total; off += bufCopyChunk {
		chunk := min(total-off, uint32(bufCopyChunk))
		iovStart, ok := elemAddr(dataAddr, off, iovecByteSize)
		if !ok {
			return linuxerr.EFAULT
		}
		if _, ok := iovStart.AddLength(uint64(chunk) * iovecByteSize); !ok {
			return linuxerr.EFAULT
		}
		if _, err := t.CopyInBytes(iovStart, iovBytes[:chunk*iovecByteSize]); err != nil {
			return linuxerr.EFAULT
		}
		if tagsAddr != 0 {
			tagStart, ok := elemAddr(tagsAddr, off, 8)
			if !ok {
				return linuxerr.EFAULT
			}
			if _, ok := tagStart.AddLength(uint64(chunk) * 8); !ok {
				return linuxerr.EFAULT
			}
			if _, err := t.CopyInBytes(tagStart, tagBytes[:chunk*8]); err != nil {
				return linuxerr.EFAULT
			}
		}
		for i := range chunk {
			base := hostarch.Addr(hostarch.ByteOrder.Uint64(iovBytes[i*iovecByteSize : i*iovecByteSize+8]))
			length := hostarch.ByteOrder.Uint64(iovBytes[i*iovecByteSize+8 : (i+1)*iovecByteSize])
			var tag uint64
			if tagsAddr != 0 {
				tag = hostarch.ByteOrder.Uint64(tagBytes[i*8 : (i+1)*8])
			}
			if base == 0 && length == 0 {
				if tag != 0 {
					return linuxerr.EINVAL
				}
				continue
			}
			fb, err := prepareFixedBuf(t, reg, base, length)
			if err != nil {
				return err
			}
			slots[off+i] = newBufRsrcNode(fb, tag)
		}
	}
	return nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) unregisterBuffers(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	r.tableMu.Lock()
	if !r.bufs.registered {
		r.tableMu.Unlock()
		return 0, linuxerr.ENXIO
	}
	oldSlots := r.bufs.slots
	r.bufs = bufTable{}
	r.tableMu.Unlock()

	r.registry.releaseFixedBuffers(len(oldSlots))
	slices.Reverse(oldSlots)
	r.releaseRsrcNodes(t, oldSlots)
	return 0, nil
}

// clearBuffers drops every fixed buffer slot during Ring.Release without
// posting tag CQEs because the ring is already closed.
//
// +checklocksexclude:r.tableMu
func (r *Ring) clearBuffers(_ context.Context) {
	r.tableMu.Lock()
	if !r.bufs.registered {
		r.tableMu.Unlock()
		return
	}
	oldSlots := r.bufs.slots
	r.bufs = bufTable{}
	r.tableMu.Unlock()

	r.registry.releaseFixedBuffers(len(oldSlots))
	for _, node := range oldSlots {
		if node == nil || !node.decRef() {
			continue
		}
		if b := node.buf; b != nil {
			node.buf = nil
			b.decRef()
		}
	}
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerBuffersUpdate(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	var up linux.IOUringRsrcUpdate2
	if nrArgs != uint32(up.SizeBytes()) {
		return 0, linuxerr.EINVAL
	}
	var buf [32]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	up.UnmarshalBytes(buf[:])
	if up.Nr == 0 || up.Resv != 0 || up.Resv2 != 0 {
		return 0, linuxerr.EINVAL
	}
	return r.updateBuffersRange(t, up.Offset, hostarch.Addr(up.Data), hostarch.Addr(up.Tags), up.Nr)
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) updateBuffersRange(t *kernel.Task, offset uint32, dataAddr, tagsAddr hostarch.Addr, nr uint32) (int, error) {
	if nr == 0 {
		return 0, linuxerr.EINVAL
	}
	tableLen, registered := r.bufTableLen()
	if !registered {
		return 0, linuxerr.ENXIO
	}
	if uint64(offset)+uint64(nr) > math.MaxUint32 {
		return 0, linuxerr.EOVERFLOW
	}
	if uint64(offset)+uint64(nr) > uint64(tableLen) {
		return 0, linuxerr.EINVAL
	}

	var (
		done    int
		loopErr error
		iovBuf  [iovecByteSize]byte
		tagBuf  [8]byte
	)
	uio := t.MemoryManager()
	for i := range nr {
		var (
			base   hostarch.Addr
			length uint64
		)
		if dataAddr != 0 {
			entryAddr, ok := elemAddr(dataAddr, i, iovecByteSize)
			if !ok {
				loopErr = linuxerr.EFAULT
				break
			}
			if err := copyInUser(t, uio, entryAddr, iovBuf[:]); err != nil {
				loopErr = err
				break
			}
			base = hostarch.Addr(hostarch.ByteOrder.Uint64(iovBuf[0:8]))
			length = hostarch.ByteOrder.Uint64(iovBuf[8:16])
		}
		var tag uint64
		if tagsAddr != 0 {
			entryAddr, ok := elemAddr(tagsAddr, i, 8)
			if !ok {
				loopErr = linuxerr.EFAULT
				break
			}
			if err := copyInUser(t, uio, entryAddr, tagBuf[:]); err != nil {
				loopErr = err
				break
			}
			tag = hostarch.ByteOrder.Uint64(tagBuf[:])
		}

		slot := offset + i
		// Release any cleared slot immediately so freed RLIMIT_MEMLOCK and
		// MaxRegisteredBufferBytes quota is available to later slots in the
		// same BUFFERS_UPDATE batch.
		if base == 0 && length == 0 {
			if tag != 0 {
				loopErr = linuxerr.EINVAL
				break
			}
			r.tableMu.Lock()
			if !r.bufs.registered {
				r.tableMu.Unlock()
				loopErr = linuxerr.ENXIO
				break
			}
			if uint64(slot) >= uint64(len(r.bufs.slots)) {
				r.tableMu.Unlock()
				loopErr = linuxerr.EINVAL
				break
			}
			oldNode := r.bufs.slots[slot]
			r.bufs.slots[slot] = nil
			r.tableMu.Unlock()
			if oldNode != nil {
				r.releaseRsrcNodes(t, []*rsrcNode{oldNode})
			}
			done++
			continue
		}

		fb, err := prepareFixedBuf(t, r.registry, base, length)
		if err != nil {
			loopErr = err
			break
		}
		newNode := newBufRsrcNode(fb, tag)

		r.tableMu.Lock()
		if !r.bufs.registered {
			r.tableMu.Unlock()
			if newNode != nil && newNode.buf != nil {
				newNode.buf.decRef()
			}
			loopErr = linuxerr.ENXIO
			break
		}
		if uint64(slot) >= uint64(len(r.bufs.slots)) {
			r.tableMu.Unlock()
			if newNode != nil && newNode.buf != nil {
				newNode.buf.decRef()
			}
			loopErr = linuxerr.EINVAL
			break
		}
		oldNode := r.bufs.slots[slot]
		r.bufs.slots[slot] = newNode
		r.tableMu.Unlock()

		if oldNode != nil {
			r.releaseRsrcNodes(t, []*rsrcNode{oldNode})
		}
		done++
	}

	if done > 0 {
		return done, nil
	}
	return 0, loopErr
}

// snapshot validates the source and destination ranges of
// REGISTER_CLONE_BUFFERS against b and returns the source buffers, each with an
// incremented reference (nil for empty slots). Check order matches Linux
// v6.18.14 io_clone_buffers; earlier v6.18 releases checked destination bounds
// before checking whether the source table was registered or large enough.
func (b *bufTable) snapshot(srcOff, dstOff, nr uint32) ([]*fixedBuf, error) {
	if nr == 0 && (srcOff != 0 || dstOff != 0) {
		return nil, linuxerr.EINVAL
	}
	if !b.registered || len(b.slots) == 0 {
		return nil, linuxerr.ENXIO
	}
	srcLen := uint32(len(b.slots))
	if nr == 0 {
		nr = srcLen
	}
	if nr > srcLen {
		return nil, linuxerr.EINVAL
	}
	if srcOff > srcLen-nr || dstOff > math.MaxUint32-nr {
		return nil, linuxerr.EOVERFLOW
	}
	if dstOff+nr > maxFixedBuffersPerRing {
		return nil, linuxerr.EINVAL
	}

	cloned := make([]*fixedBuf, nr)
	for i, node := range b.slots[srcOff : srcOff+nr] {
		if node != nil && node.buf != nil {
			node.buf.incRef()
			cloned[i] = node.buf
		}
	}
	return cloned, nil
}

// install stores cloned into b starting at slot dstOff and returns replaced
// nodes in descending slot order, matching the tag CQE order of Linux
// io_rsrc_data_free. The table grows as needed, and slots outside the written
// range keep their nodes and tags. Callers must bound dstOff+len(cloned) to
// maxFixedBuffersPerRing (enforced by snapshot). On error, b and reg's slot
// count remain unchanged.
func (b *bufTable) install(reg *Registry, cloned []*fixedBuf, dstOff uint32, dstReplace bool) ([]*rsrcNode, error) {
	if b.registered && !dstReplace {
		return nil, linuxerr.EBUSY
	}
	if len(cloned) == 0 || uint64(dstOff)+uint64(len(cloned)) > maxFixedBuffersPerRing {
		return nil, linuxerr.EINVAL
	}
	if grow := int(dstOff) + len(cloned) - len(b.slots); grow > 0 {
		if err := reg.tryReserveFixedBuffers(grow); err != nil {
			return nil, err
		}
		oldLen := len(b.slots)
		b.slots = slices.Grow(b.slots, grow)[:oldLen+grow]
		clear(b.slots[oldLen:])
	}
	b.registered = true

	var replaced []*rsrcNode
	slots := b.slots[dstOff:]
	for i, fb := range slices.Backward(cloned) {
		if slots[i] != nil {
			replaced = append(replaced, slots[i])
		}
		slots[i] = nil
		if fb != nil {
			slots[i] = newBufRsrcNode(fb, 0)
		}
	}
	return replaced, nil
}

// snapshotFixedBuffers copies fixedBuf pointers with acquired references from
// r under r.tableMu.RLock so callers can clone into another ring without
// holding two rings' tableMu locks simultaneously (Invariant I8).
//
// +checklocksexclude:r.tableMu
func (r *Ring) snapshotFixedBuffers(srcOff, dstOff, nr uint32) ([]*fixedBuf, error) {
	r.tableMu.RLock()
	defer r.tableMu.RUnlock()
	return r.bufs.snapshot(srcOff, dstOff, nr)
}

// installClonedBuffers installs cloned fixedBuf references into r, releasing
// replaced destination nodes outside engine locks.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) installClonedBuffers(t *kernel.Task, cloned []*fixedBuf, dstOff uint32, dstReplace bool) error {
	r.tableMu.Lock()
	replaced, err := r.bufs.install(r.registry, cloned, dstOff, dstReplace)
	r.tableMu.Unlock()
	return r.finishClone(t, cloned, replaced, err)
}

// cloneOwnBuffers clones a range of r's buffer table into itself. Holding
// r.tableMu across both snapshot and install ensures a concurrent
// UNREGISTER_BUFFERS runs either before or after the clone, never between them.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) cloneOwnBuffers(t *kernel.Task, cb *linux.IOUringCloneBuffers, replace bool) error {
	var (
		cloned   []*fixedBuf
		replaced []*rsrcNode
		err      error
	)
	r.tableMu.Lock()
	if !replace && r.bufs.registered {
		err = linuxerr.EBUSY
	} else {
		cloned, err = r.bufs.snapshot(cb.SrcOff, cb.DstOff, cb.Nr)
		if err == nil {
			replaced, err = r.bufs.install(r.registry, cloned, cb.DstOff, replace)
		}
	}
	r.tableMu.Unlock()
	return r.finishClone(t, cloned, replaced, err)
}

// finishClone releases replaced nodes on success, or drops the borrowed
// references in cloned when err is non-nil, and returns err.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) finishClone(t *kernel.Task, cloned []*fixedBuf, replaced []*rsrcNode, err error) error {
	if err != nil {
		for _, fb := range cloned {
			if fb != nil {
				fb.decRef()
			}
		}
		return err
	}
	r.releaseRsrcNodes(t, replaced)
	return nil
}

// cloneSource resolves cb's source ring descriptor. On success, the caller
// owns one reference on the returned FileDescription. Errors match Linux v6.18
// io_uring_register_get_file, except that LookupRegisteredRing returns EBADF
// rather than EINVAL when the task has no registered ring table.
func cloneSource(t *kernel.Task, cb *linux.IOUringCloneBuffers) (*vfs.FileDescription, *Ring, error) {
	var file *vfs.FileDescription
	if cb.Flags&linux.IORING_REGISTER_SRC_REGISTERED != 0 {
		var err error
		if file, err = LookupRegisteredRing(t, int32(cb.SrcFD)); err != nil {
			return nil, nil, err
		}
	} else if file = t.GetFile(int32(cb.SrcFD)); file == nil {
		return nil, nil, linuxerr.EBADF
	}
	if ring, ok := FromFile(file); ok {
		return file, ring, nil
	}
	defer file.DecRef(t)
	// Linux looks the descriptor up with fget, which refuses an O_PATH file.
	if file.StatusFlags()&linux.O_PATH != 0 {
		return nil, nil, linuxerr.EBADF
	}
	return nil, nil, linuxerr.EOPNOTSUPP
}

// registerCloneBuffers implements IORING_REGISTER_CLONE_BUFFERS (Linux
// io_uring/rsrc.c:io_register_clone_buffers and io_clone_buffers). If the
// destination already has a buffer table and IORING_REGISTER_DST_REPLACE is
// unset, it returns EBUSY before validating padding or resolving the source.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerCloneBuffers(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs != 1 || arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var cb linux.IOUringCloneBuffers
	var raw [32]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	cb.UnmarshalBytes(raw[:])
	const validCloneFlags = linux.IORING_REGISTER_SRC_REGISTERED | linux.IORING_REGISTER_DST_REPLACE
	if cb.Flags&^uint32(validCloneFlags) != 0 {
		return 0, linuxerr.EINVAL
	}
	replace := cb.Flags&linux.IORING_REGISTER_DST_REPLACE != 0
	if !replace {
		if _, exists := r.bufTableLen(); exists {
			return 0, linuxerr.EBUSY
		}
	}
	if cb.Pad != [3]uint32{} {
		return 0, linuxerr.EINVAL
	}

	srcFile, srcRing, err := cloneSource(t, &cb)
	if err != nil {
		return 0, err
	}
	defer srcFile.DecRef(t)
	if srcRing == r {
		return 0, r.cloneOwnBuffers(t, &cb, replace)
	}
	if srcRing.k != r.k {
		return 0, linuxerr.EINVAL
	}
	if err := srcRing.checkSingleIssuerReadOnly(t); err != nil {
		return 0, err
	}
	if srcRing.account != r.account {
		return 0, linuxerr.EINVAL
	}
	cloned, err := srcRing.snapshotFixedBuffers(cb.SrcOff, cb.DstOff, cb.Nr)
	if err != nil {
		return 0, err
	}
	return 0, r.installClonedBuffers(t, cloned, cb.DstOff, replace)
}
