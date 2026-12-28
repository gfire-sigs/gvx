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
	"errors"
	"math"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

func TestFixedBufferRangeAndAccountMath(t *testing.T) {
	page := uint64(hostarch.PageSize)

	// Empty range accounts zero bytes.
	if got, ok := bufferAccountBytes(hostarch.AddrRange{Start: 0x1000, End: 0x1000}); !ok || got != 0 {
		t.Errorf("bufferAccountBytes(empty) = (%d, %v), want (0, true)", got, ok)
	}
	// Single byte inside one page accounts one full page.
	if got, ok := bufferAccountBytes(hostarch.AddrRange{Start: hostarch.Addr(page + 7), End: hostarch.Addr(page + 8)}); !ok || got != page {
		t.Errorf("bufferAccountBytes(1B) = (%d, %v), want (%d, true)", got, ok, page)
	}
	// Unaligned page-sized range spans two pages.
	if got, ok := bufferAccountBytes(hostarch.AddrRange{Start: hostarch.Addr(page + 1), End: hostarch.Addr(2*page + 1)}); !ok || got != 2*page {
		t.Errorf("bufferAccountBytes(cross-page) = (%d, %v), want (%d, true)", got, ok, 2*page)
	}

	fb := FixedBuffer{Range: hostarch.AddrRange{Start: 0x2000, End: 0x3000}}
	// Valid sub-range and zero-length boundary inside [Start, End].
	if ar, err := fb.SliceRange(0x2100, 0x200); err != nil || ar != (hostarch.AddrRange{Start: 0x2100, End: 0x2300}) {
		t.Errorf("SliceRange(valid) = (%v, %v), want ([0x2100,0x2300), nil)", ar, err)
	}
	if ar, err := fb.SliceRange(0x3000, 0); err != nil || ar.Length() != 0 {
		t.Errorf("SliceRange(end, 0) = (%v, %v), want (empty, nil)", ar, err)
	}
	// Out-of-bounds zero-length and overflow return EFAULT (Linux io_import_reg_buf).
	for _, tc := range []struct {
		name string
		addr hostarch.Addr
		len  uint64
	}{
		{"below-start-zero", 0x1fff, 0},
		{"above-end-zero", 0x3001, 0},
		{"past-end", 0x2f00, 0x200},
		{"before-start", 0x1f00, 0x200},
		{"overflow", 0x2000, math.MaxUint64},
	} {
		if _, err := fb.SliceRange(tc.addr, tc.len); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Errorf("SliceRange(%s) err = %v, want EFAULT", tc.name, err)
		}
	}

	checkSliceIovecs(t, fb)
}

// checkSliceIovecs compares SliceIovecs with Linux v6.18 io_vec_fill_bvec.
func checkSliceIovecs(t *testing.T, fb FixedBuffer) {
	t.Helper()
	valid := hostarch.AddrRange{Start: 0x2000, End: 0x2400}
	if got, err := fb.SliceIovecs([]hostarch.AddrRange{valid, {Start: 0x2800, End: 0x3000}}); err != nil || len(got) != 2 {
		t.Errorf("SliceIovecs(valid) = (%v, %v), want 2 ranges", got, err)
	}
	huge := FixedBuffer{Range: hostarch.AddrRange{Start: 0x1000, End: 0x1000 + 1<<30}}
	for _, tc := range []struct {
		name string
		fb   FixedBuffer
		iovs []hostarch.AddrRange
		want error
	}{
		{"out of range", fb, []hostarch.AddrRange{valid, {Start: 0x2f00, End: 0x3001}}, linuxerr.EFAULT},
		{"empty iovec", fb, []hostarch.AddrRange{valid, {Start: 0x2000, End: 0x2000}}, linuxerr.EFAULT},
		{"total above MAX_RW_COUNT", huge, []hostarch.AddrRange{huge.Range, huge.Range}, linuxerr.EINVAL},
	} {
		if _, err := tc.fb.SliceIovecs(tc.iovs); !errors.Is(err, tc.want) {
			t.Errorf("SliceIovecs(%s) err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestFixedBufferLimitsAreScopedToKernel(t *testing.T) {
	ctxA, kA, _, _ := newTestEnv(t, "iouring-fbuf-lim-a")
	ctxB, _, _, _ := newTestEnv(t, "iouring-fbuf-lim-b")

	if err := SetLimits(kA, Limits{MaxFixedBuffers: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative MaxFixedBuffers) err = %v, want EINVAL", err)
	}
	page := uint64(hostarch.PageSize)
	if err := SetLimits(kA, Limits{
		MaxFixedBuffers:          4,
		MaxRegisteredBufferBytes: 2 * page,
	}); err != nil {
		t.Fatalf("SetLimits(kA): %v", err)
	}

	var pA, pB linux.IOUringParams
	fdA, err := New(ctxA, 4, &pA)
	if err != nil {
		t.Fatalf("New(kA): %v", err)
	}
	rA, _ := FromFile(fdA)

	fdB, err := New(ctxB, 4, &pB)
	if err != nil {
		fdA.DecRef(ctxA)
		t.Fatalf("New(kB): %v", err)
	}
	defer fdB.DecRef(ctxB)
	rB, _ := FromFile(fdB)

	// Slot limit on kA does not affect kB.
	if err := rA.registry.tryReserveFixedBuffers(5); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("kA reserve slots(5) err = %v, want ENOMEM", err)
	}
	if err := rA.registry.tryReserveFixedBuffers(4); err != nil {
		t.Fatalf("kA reserve slots(4): %v", err)
	}
	if err := rA.registry.tryReserveFixedBufBytes(2*page, true, auth.KUID(1000), 2*page); err != nil {
		t.Fatalf("kA reserve bytes(2 pages): %v", err)
	}
	if err := rA.registry.tryReserveFixedBufBytes(page, true, auth.KUID(1000), 4*page); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("kA reserve bytes(+1 page at cap) err = %v, want ENOMEM", err)
	}
	fbA := &fixedBuf{
		ar:             hostarch.AddrRange{Start: 0x1000, End: hostarch.Addr(0x1000 + 2*page)},
		acctBytes:      2 * page,
		memlockCharged: true,
		memlockUID:     auth.KUID(1000),
		reg:            rA.registry,
		refs:           atomicbitops.FromInt64(1),
	}
	rA.tableMu.Lock()
	rA.bufs = bufTable{
		registered: true,
		slots:      []*rsrcNode{newBufRsrcNode(fbA, 0), nil, nil, nil},
	}
	rA.tableMu.Unlock()

	// kB stays completely independent while kA is at both caps.
	if err := rB.registry.tryReserveFixedBuffers(16); err != nil {
		t.Fatalf("kB reserve slots(16) while kA at cap: %v", err)
	}
	if err := rB.registry.tryReserveFixedBufBytes(8*page, true, auth.KUID(1000), 8*page); err != nil {
		t.Fatalf("kB reserve bytes(8 pages) while kA at cap: %v", err)
	}
	rB.registry.releaseFixedBufBytes(8*page, true, auth.KUID(1000))
	rB.registry.releaseFixedBuffers(16)

	// Releasing rA returns both slot and byte accounting to zero.
	fdA.DecRef(ctxA)
	if got := rA.registry.fixedBufferCount(); got != 0 {
		t.Errorf("kA fixedBufferCount after Release = %d, want 0", got)
	}
	if got := rA.registry.registeredBufferBytesCount(); got != 0 {
		t.Errorf("kA registeredBufferBytesCount after Release = %d, want 0", got)
	}
}

func TestFixedBufferCloneSharesAccountingAndLocalTags(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-clone-acct")
	page := uint64(hostarch.PageSize)

	var p1, p2 linux.IOUringParams
	fd1, err := New(ctx, 8, &p1)
	if err != nil {
		t.Fatalf("New(1): %v", err)
	}
	r1, _ := FromFile(fd1)
	view1 := mapGuestRingView(t, ctx, fd1, p1)

	fd2, err := New(ctx, 8, &p2)
	if err != nil {
		fd1.DecRef(ctx)
		t.Fatalf("New(2): %v", err)
	}
	r2, _ := FromFile(fd2)
	view2 := mapGuestRingView(t, ctx, fd2, p2)

	if err := r1.registry.tryReserveFixedBuffers(2); err != nil {
		t.Fatalf("tryReserveFixedBuffers: %v", err)
	}
	if err := r1.registry.tryReserveFixedBufBytes(page, false, 0, 0); err != nil {
		t.Fatalf("tryReserveFixedBufBytes: %v", err)
	}
	fb := &fixedBuf{
		ar:        hostarch.AddrRange{Start: 0x4000, End: hostarch.Addr(0x4000 + page)},
		acctBytes: page,
		reg:       r1.registry,
		refs:      atomicbitops.FromInt64(1),
	}
	r1.tableMu.Lock()
	r1.bufs = bufTable{
		registered: true,
		slots:      []*rsrcNode{newBufRsrcNode(fb, 0xaa01), nil},
	}
	r1.tableMu.Unlock()

	// Snapshot from r1 and install into r2: shared fixedBuf does not double-charge.
	cloned, err := r1.snapshotFixedBuffers(0, 0, 0)
	if err != nil {
		t.Fatalf("snapshotFixedBuffers: %v", err)
	}
	if err := r2.installClonedBuffers(nil, cloned, 0, false); err != nil {
		t.Fatalf("installClonedBuffers: %v", err)
	}
	if got := r1.registry.registeredBufferBytesCount(); got != page {
		t.Errorf("registeredBufferBytes after clone = %d, want %d", got, page)
	}
	if got := r1.registry.fixedBufferCount(); got != 4 {
		t.Errorf("fixedBufferCount after clone = %d, want 4", got)
	}

	// A clone that fails at the install step releases its borrowed references,
	// matching a concurrent REGISTER_BUFFERS racing after the initial EBUSY check.
	cloned, err = r1.snapshotFixedBuffers(0, 0, 0)
	if err != nil {
		t.Fatalf("snapshotFixedBuffers(2): %v", err)
	}
	if err := r2.installClonedBuffers(nil, cloned, 0, false); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("installClonedBuffers on existing table = %v, want EBUSY", err)
	}

	// Unregister r1: posts r1's tag CQE, keeps byte charge alive while r2 holds fb.
	if _, err := r1.unregisterBuffers(nil, 0, 0); err != nil {
		t.Fatalf("r1.unregisterBuffers: %v", err)
	}
	if got := view1.loadWord(p1.CqOff.Tail); got != 1 {
		t.Fatalf("r1 cq.tail = %d, want 1", got)
	}
	if cqe := view1.readCQE(0); cqe.UserData != 0xaa01 || cqe.Res != 0 {
		t.Errorf("r1 tag CQE = %+v, want {UserData:0xaa01 Res:0}", cqe)
	}
	if got := r1.registry.registeredBufferBytesCount(); got != page {
		t.Errorf("registeredBufferBytes while r2 still holds clone = %d, want %d", got, page)
	}

	// Unregister r2: cloned slot had tag 0 (no CQE), and byte charge drops to 0.
	if _, err := r2.unregisterBuffers(nil, 0, 0); err != nil {
		t.Fatalf("r2.unregisterBuffers: %v", err)
	}
	if got := view2.loadWord(p2.CqOff.Tail); got != 0 {
		t.Errorf("r2 cq.tail = %d, want 0 (cloned buffers have tag 0)", got)
	}
	if got := r1.registry.registeredBufferBytesCount(); got != 0 {
		t.Errorf("registeredBufferBytes after both unregister = %d, want 0", got)
	}
	if got := r1.registry.fixedBufferCount(); got != 0 {
		t.Errorf("fixedBufferCount after both unregister = %d, want 0", got)
	}

	fd2.DecRef(ctx)
	fd1.DecRef(ctx)
}

func TestConcurrentFixedBufferLookupCloneAndRelease(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-race")
	page := uint64(hostarch.PageSize)

	var p1, p2 linux.IOUringParams
	fd1, err := New(ctx, 16, &p1)
	if err != nil {
		t.Fatalf("New(1): %v", err)
	}
	defer fd1.DecRef(ctx)
	r1, _ := FromFile(fd1)

	fd2, err := New(ctx, 16, &p2)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	defer fd2.DecRef(ctx)
	r2, _ := FromFile(fd2)

	const numSlots = 4
	if err := r1.registry.tryReserveFixedBuffers(numSlots); err != nil {
		t.Fatalf("tryReserveFixedBuffers: %v", err)
	}
	slots := make([]*rsrcNode, numSlots)
	for i := range numSlots {
		if err := r1.registry.tryReserveFixedBufBytes(page, false, 0, 0); err != nil {
			t.Fatalf("tryReserveFixedBufBytes: %v", err)
		}
		fb := &fixedBuf{
			ar:        hostarch.AddrRange{Start: hostarch.Addr(uint64(i+1) * page), End: hostarch.Addr(uint64(i+2) * page)},
			acctBytes: page,
			reg:       r1.registry,
			refs:      atomicbitops.FromInt64(1),
		}
		slots[i] = newBufRsrcNode(fb, uint64(0x200+i))
	}
	r1.tableMu.Lock()
	r1.bufs = bufTable{registered: true, slots: slots}
	r1.tableMu.Unlock()

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range 32 {
				node, err := r1.getFixedBuffer(uint16(i % numSlots))
				if err != nil {
					continue
				}
				r1.detachRsrcNode(node)
			}
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 16 {
			cloned, err := r1.snapshotFixedBuffers(0, 0, 0)
			if err != nil {
				continue
			}
			_ = r2.installClonedBuffers(nil, cloned, 0, true)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 16 {
			node, err := r2.getFixedBuffer(uint16(i % numSlots))
			if err != nil {
				continue
			}
			r2.detachRsrcNode(node)
		}
	}()
	wg.Wait()

	r1.clearBuffers(ctx)
	r2.clearBuffers(ctx)
	if got := r1.registry.fixedBufferCount(); got != 0 {
		t.Errorf("fixedBufferCount after clearBuffers = %d, want 0", got)
	}
	if got := r1.registry.registeredBufferBytesCount(); got != 0 {
		t.Errorf("registeredBufferBytes after clearBuffers = %d, want 0", got)
	}
}

// TestCloneOwnBuffersRacesUnregister verifies that a self-clone and a
// concurrent UNREGISTER_BUFFERS serialize. In either order, the ring ends with
// no buffer table and zero charged buffer slots.
func TestCloneOwnBuffersRacesUnregister(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-self-race")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	const nr = 64
	clone := &linux.IOUringCloneBuffers{Flags: linux.IORING_REGISTER_DST_REPLACE, DstOff: nr, Nr: nr}
	for round := range 2000 {
		if err := r.registry.tryReserveFixedBuffers(nr); err != nil {
			t.Fatalf("tryReserveFixedBuffers: %v", err)
		}
		r.tableMu.Lock()
		r.bufs = bufTable{registered: true, slots: make([]*rsrcNode, nr)}
		r.tableMu.Unlock()

		var wg sync.WaitGroup
		var cloneErr, unregisterErr error
		wg.Go(func() { cloneErr = r.cloneOwnBuffers(nil, clone, true) })
		wg.Go(func() { _, unregisterErr = r.unregisterBuffers(nil, 0, 0) })
		wg.Wait()
		if cloneErr != nil && !linuxerr.Equals(linuxerr.ENXIO, cloneErr) {
			t.Fatalf("round %d: clone = %v, want nil or ENXIO", round, cloneErr)
		}
		if unregisterErr != nil {
			t.Fatalf("round %d: unregister = %v, want nil", round, unregisterErr)
		}
		r.tableMu.RLock()
		registered := r.bufs.registered
		r.tableMu.RUnlock()
		if count := r.registry.fixedBufferCount(); registered || count != 0 {
			t.Fatalf("round %d: registered = %t, charged slots = %d after unregister, want false and 0", round, registered, count)
		}
	}
}

// TestCloneOwnBuffersWithoutReplaceReturnsEBUSYBeforeRangeChecks verifies that
// cloneOwnBuffers checks !replace && registered before snapshot so racing with
// REGISTER_BUFFERS never produces a non-linearizable EINVAL or EOVERFLOW.
func TestCloneOwnBuffersWithoutReplaceReturnsEBUSYBeforeRangeChecks(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-self-ebusy")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	if err := r.registry.tryReserveFixedBuffers(2); err != nil {
		t.Fatalf("tryReserveFixedBuffers: %v", err)
	}
	r.tableMu.Lock()
	r.bufs = bufTable{registered: true, slots: make([]*rsrcNode, 2)}
	r.tableMu.Unlock()

	for _, tc := range []struct {
		name string
		cb   linux.IOUringCloneBuffers
	}{
		{"count above table", linux.IOUringCloneBuffers{Nr: 5}},
		{"source past end", linux.IOUringCloneBuffers{SrcOff: 10, Nr: 1}},
		{"offset without count", linux.IOUringCloneBuffers{DstOff: 1}},
		{"valid full clone", linux.IOUringCloneBuffers{}},
	} {
		if err := r.cloneOwnBuffers(nil, &tc.cb, false); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("cloneOwnBuffers(%s, replace=false) = %v, want EBUSY", tc.name, err)
		}
	}
	if _, err := r.unregisterBuffers(nil, 0, 0); err != nil {
		t.Fatalf("unregisterBuffers: %v", err)
	}
	if got := r.registry.fixedBufferCount(); got != 0 {
		t.Errorf("fixedBufferCount = %d, want 0", got)
	}
}

// TestBufTableInstallGuardsBounds verifies that bufTable.install rejects an
// empty clone slice or a destination range exceeding maxFixedBuffersPerRing.
func TestBufTableInstallGuardsBounds(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-install-bounds")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	var bt bufTable
	if _, err := bt.install(r.registry, nil, 0, false); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("install(empty) = %v, want EINVAL", err)
	}
	if bt.registered {
		t.Errorf("bt.registered = true after rejected empty install")
	}
	if _, err := bt.install(r.registry, make([]*fixedBuf, 1), maxFixedBuffersPerRing, false); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("install(dstOff=max) = %v, want EINVAL", err)
	}
	if got := r.registry.fixedBufferCount(); got != 0 {
		t.Errorf("fixedBufferCount = %d, want 0", got)
	}
}

// TestCheckSingleIssuerReadOnlyDoesNotBind verifies that cloning from a
// SINGLE_ISSUER ring never assigns issuerTask as a side effect.
func TestCheckSingleIssuerReadOnlyDoesNotBind(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-readonly-issuer")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_SINGLE_ISSUER}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	t1 := new(kernel.Task)
	t2 := new(kernel.Task)
	if err := r.checkSingleIssuerReadOnly(t1); err != nil {
		t.Fatalf("checkSingleIssuerReadOnly(unbound) = %v, want nil", err)
	}
	r.submitMu.Lock()
	bound := r.issuerTask
	r.submitMu.Unlock()
	if bound != nil {
		t.Fatalf("issuerTask = %p after read-only check, want nil", bound)
	}

	if err := r.CheckSingleIssuer(t1); err != nil {
		t.Fatalf("CheckSingleIssuer(t1) = %v, want nil", err)
	}
	if err := r.checkSingleIssuerReadOnly(t1); err != nil {
		t.Fatalf("checkSingleIssuerReadOnly(owner) = %v, want nil", err)
	}
	if err := r.checkSingleIssuerReadOnly(t2); !linuxerr.Equals(linuxerr.EEXIST, err) {
		t.Fatalf("checkSingleIssuerReadOnly(other) = %v, want EEXIST", err)
	}
}

// TestConcurrentBidirectionalCrossRingCloneAndUnregister exercises concurrent
// cross-ring clones in both directions alongside unregisterBuffers under the
// race detector to verify deadlock freedom (Invariant I8) and clean accounting.
func TestConcurrentBidirectionalCrossRingCloneAndUnregister(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-fbuf-bidir-race")
	page := uint64(hostarch.PageSize)

	var p1, p2 linux.IOUringParams
	fd1, err := New(ctx, 8, &p1)
	if err != nil {
		t.Fatalf("New(1): %v", err)
	}
	defer fd1.DecRef(ctx)
	r1, _ := FromFile(fd1)

	fd2, err := New(ctx, 8, &p2)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	defer fd2.DecRef(ctx)
	r2, _ := FromFile(fd2)

	installOne := func(r *Ring, addr hostarch.Addr) {
		if err := r.registry.tryReserveFixedBuffers(2); err != nil {
			t.Fatalf("tryReserveFixedBuffers: %v", err)
		}
		if err := r.registry.tryReserveFixedBufBytes(page, false, 0, 0); err != nil {
			t.Fatalf("tryReserveFixedBufBytes: %v", err)
		}
		fb := &fixedBuf{
			ar:        hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(page)},
			acctBytes: page,
			reg:       r.registry,
			refs:      atomicbitops.FromInt64(1),
		}
		r.tableMu.Lock()
		r.bufs = bufTable{registered: true, slots: []*rsrcNode{newBufRsrcNode(fb, 0), nil}}
		r.tableMu.Unlock()
	}
	installOne(r1, 0x1000)
	installOne(r2, 0x3000)

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 32 {
			if cloned, err := r1.snapshotFixedBuffers(0, 0, 0); err == nil {
				_ = r2.installClonedBuffers(nil, cloned, 0, true)
			}
		}
	})
	wg.Go(func() {
		for range 32 {
			if cloned, err := r2.snapshotFixedBuffers(0, 0, 0); err == nil {
				_ = r1.installClonedBuffers(nil, cloned, 0, true)
			}
		}
	})
	wg.Go(func() {
		for range 16 {
			_, _ = r1.unregisterBuffers(nil, 0, 0)
			_, _ = r2.unregisterBuffers(nil, 0, 0)
		}
	})
	wg.Wait()

	r1.clearBuffers(ctx)
	r2.clearBuffers(ctx)
	if got := r1.registry.fixedBufferCount(); got != 0 {
		t.Errorf("fixedBufferCount = %d, want 0", got)
	}
	if got := r1.registry.registeredBufferBytesCount(); got != 0 {
		t.Errorf("registeredBufferBytesCount = %d, want 0", got)
	}
}
