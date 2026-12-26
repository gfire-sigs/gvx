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
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func newTestEventFD(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem) *vfs.FileDescription {
	t.Helper()
	f, err := eventfd.New(ctx, vfsObj, 0, false, 0)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	t.Cleanup(func() { f.DecRef(ctx) })
	return f
}

func TestFileTableRejectsRingFiles(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-reject-ring")
	var params linux.IOUringParams
	fd1, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(1): %v", err)
	}
	defer fd1.DecRef(ctx)
	r1, ok := FromFile(fd1)
	if !ok {
		t.Fatal("FromFile(fd1) failed")
	}

	var params2 linux.IOUringParams
	fd2, err := New(ctx, 4, &params2)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	defer fd2.DecRef(ctx)

	if err := r1.registry.tryReserveFixedFiles(2); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r1.tableMu.Lock()
	r1.files = fileTable{
		registered: true,
		slots:      make([]*rsrcNode, 2),
		allocStart: 0,
		allocEnd:   2,
	}
	r1.tableMu.Unlock()

	if _, err := r1.InstallDirectFile(ctx, fd1, 1); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("InstallDirectFile(self ring) err = %v, want EBADF", err)
	}
	if _, err := r1.InstallDirectFile(ctx, fd2, linux.IORING_FILE_INDEX_ALLOC); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("InstallDirectFile(other ring) err = %v, want EBADF", err)
	}
}

func TestFixedFileLimitIsScopedToKernel(t *testing.T) {
	ctxA, kA, _, _ := newTestEnv(t, "iouring-fflim-a")
	ctxB, _, _, _ := newTestEnv(t, "iouring-fflim-b")

	if err := SetLimits(kA, Limits{MaxFixedFiles: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative MaxFixedFiles) err = %v, want EINVAL", err)
	}
	if err := SetLimits(kA, Limits{MaxFixedFiles: 4}); err != nil {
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

	if err := rA.registry.tryReserveFixedFiles(5); !linuxerr.Equals(linuxerr.ENFILE, err) {
		t.Fatalf("kA reserve(5) err = %v, want ENFILE", err)
	}
	if err := rA.registry.tryReserveFixedFiles(4); err != nil {
		t.Fatalf("kA reserve(4): %v", err)
	}
	rA.tableMu.Lock()
	rA.files = fileTable{registered: true, slots: make([]*rsrcNode, 4), allocEnd: 4}
	rA.tableMu.Unlock()

	if err := rA.registry.tryReserveFixedFiles(1); !linuxerr.Equals(linuxerr.ENFILE, err) {
		t.Fatalf("kA reserve(+1 at cap) err = %v, want ENFILE", err)
	}

	// kB maintains an independent fixed-file budget.
	if err := rB.registry.tryReserveFixedFiles(16); err != nil {
		t.Fatalf("kB reserve(16) failed while kA is at cap: %v", err)
	}
	rB.tableMu.Lock()
	rB.files = fileTable{registered: true, slots: make([]*rsrcNode, 16), allocEnd: 16}
	rB.tableMu.Unlock()

	if got := rA.registry.fixedFileCount(); got != 4 {
		t.Errorf("kA fixedFileCount = %d, want 4", got)
	}
	if got := rB.registry.fixedFileCount(); got != 16 {
		t.Errorf("kB fixedFileCount = %d, want 16", got)
	}

	// Ring release returns kA's fixed-file slots to zero without affecting kB.
	fdA.DecRef(ctxA)
	if got := rA.registry.fixedFileCount(); got != 0 {
		t.Errorf("kA fixedFileCount after Release = %d, want 0", got)
	}
	if got := rB.registry.fixedFileCount(); got != 16 {
		t.Errorf("kB fixedFileCount after kA Release = %d, want 16", got)
	}
}

func TestInstallDirectFileAndCloseDirect(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-direct-helper")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	view := mapGuestRingView(t, ctx, rfd, params)

	f1 := newTestEventFD(t, ctx, k.VFS())
	f2 := newTestEventFD(t, ctx, k.VFS())

	if _, err := r.InstallDirectFile(ctx, f1, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("InstallDirectFile(index=0) err = %v, want EINVAL", err)
	}
	if _, err := r.InstallDirectFile(ctx, f1, 1); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("InstallDirectFile(no table) err = %v, want ENXIO", err)
	}
	if err := r.CloseDirectFile(ctx, 0); !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Errorf("CloseDirectFile(no table) err = %v, want ENXIO", err)
	}

	if err := r.registry.tryReserveFixedFiles(3); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      make([]*rsrcNode, 3),
		allocStart: 1,
		allocEnd:   3,
	}
	r.tableMu.Unlock()

	// Allocation lands on lowest free slot in [1, 3).
	s1, err := r.InstallDirectFile(ctx, f1, linux.IORING_FILE_INDEX_ALLOC)
	if err != nil || s1 != 1 {
		t.Fatalf("first alloc = (%d, %v), want (1, nil)", s1, err)
	}
	s2, err := r.InstallDirectFile(ctx, f2, linux.IORING_FILE_INDEX_ALLOC)
	if err != nil || s2 != 2 {
		t.Fatalf("second alloc = (%d, %v), want (2, nil)", s2, err)
	}
	if _, err := r.InstallDirectFile(ctx, f1, linux.IORING_FILE_INDEX_ALLOC); !linuxerr.Equals(linuxerr.ENFILE, err) {
		t.Errorf("third alloc err = %v, want ENFILE", err)
	}

	// Explicit 1-based install at slot 0 (outside alloc range) returns 0.
	if res, err := r.InstallDirectFile(ctx, f1, 1); err != nil || res != 0 {
		t.Fatalf("explicit install slot 0 = (%d, %v), want (0, nil)", res, err)
	}
	if _, err := r.InstallDirectFile(ctx, f1, 4); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("explicit oob install err = %v, want EINVAL", err)
	}

	// Attach a tag to slot 1 and verify replacing it posts the release tag CQE.
	r.tableMu.Lock()
	r.files.slots[1].tag = 0x55aa11
	r.tableMu.Unlock()

	if res, err := r.InstallDirectFile(ctx, f2, 2); err != nil || res != 0 {
		t.Fatalf("replace tagged slot 1 = (%d, %v), want (0, nil)", res, err)
	}
	if got := view.loadWord(params.CqOff.Tail); got != 1 {
		t.Fatalf("cq.tail after replacing tagged slot = %d, want 1", got)
	}
	cqe := view.readCQE(0)
	if cqe.UserData != 0x55aa11 || cqe.Res != 0 || cqe.Flags != 0 {
		t.Errorf("tag CQE = %+v, want {UserData:0x55aa11 Res:0 Flags:0}", cqe)
	}
	view.storeWord(params.CqOff.Head, 1)

	if err := r.CloseDirectFile(ctx, 1); err != nil {
		t.Fatalf("CloseDirectFile(1): %v", err)
	}
	if err := r.CloseDirectFile(ctx, 1); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("second CloseDirectFile(1) err = %v, want EBADF", err)
	}
	if err := r.CloseDirectFile(ctx, 9); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("CloseDirectFile(oob) err = %v, want EINVAL", err)
	}
}

func TestConcurrentFixedFileLookupReplaceAndRelease(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-ff-race")
	var params linux.IOUringParams
	rfd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	const numSlots = 4
	files := make([]*vfs.FileDescription, numSlots)
	for i := range numSlots {
		files[i] = newTestEventFD(t, ctx, k.VFS())
	}

	if err := r.registry.tryReserveFixedFiles(numSlots); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      make([]*rsrcNode, numSlots),
		allocStart: 0,
		allocEnd:   numSlots,
	}
	for i := range numSlots {
		files[i].IncRef()
		r.files.slots[i] = newFileRsrcNode(files[i], uint64(0x100+i))
	}
	r.tableMu.Unlock()

	var wg sync.WaitGroup
	// Readers simulate concurrent IOSQE_FIXED_FILE lookups holding node refs.
	for range 4 {
		wg.Go(func() {
			for i := range 32 {
				node, err := r.getFixedFile(int32(i % numSlots))
				if err != nil {
					continue
				}
				dropFile, _ := r.detachRsrcNode(node)
				if dropFile != nil {
					dropFile.DecRef(ctx)
				}
			}
		})
	}

	// Writers concurrently replace and close slots while readers hold refs.
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 24 {
			_, _ = r.InstallDirectFile(ctx, files[i%numSlots], uint32(i%numSlots)+1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 16 {
			_ = r.CloseDirectFile(ctx, uint32(i%numSlots))
			_, _ = r.InstallDirectFile(ctx, files[i%numSlots], linux.IORING_FILE_INDEX_ALLOC)
		}
	}()

	wg.Wait()
	r.clearFiles(ctx)
	if got := r.registry.fixedFileCount(); got != 0 {
		t.Errorf("fixedFileCount after clearFiles = %d, want 0", got)
	}
}

// TestTagCQEsStayWithinInflightLimit replaces a tagged fixed file many times
// without reaping. MaxInflight must bound the overflow list. Extra tag CQEs
// are dropped, counted in cq_overflow, and reported once as EBADR. A second
// sandbox still posts its tag CQEs meanwhile.
func TestTagCQEsStayWithinInflightLimit(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-tag-cqe-bound")
	var params linux.IOUringParams
	rfd, err := New(ctx, 2, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	view := mapGuestRingView(t, ctx, rfd, params)

	const maxInflight = 8
	r.registry.mu.Lock()
	r.registry.limits.MaxInflight = maxInflight
	r.registry.mu.Unlock()
	inflight := func() int {
		r.registry.mu.Lock()
		defer r.registry.mu.Unlock()
		return r.registry.inflight
	}

	if err := r.registry.tryReserveFixedFiles(1); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: make([]*rsrcNode, 1), allocEnd: 1}
	r.tableMu.Unlock()

	f := newTestEventFD(t, ctx, k.VFS())
	const installs = 64
	for i := range installs {
		if _, err := r.InstallDirectFile(ctx, f, 1); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
		r.tableMu.Lock()
		r.files.slots[0].tag = uint64(i + 1)
		r.tableMu.Unlock()
	}

	// Every install after the first releases one tagged node.
	const tagCQEs = installs - 1
	r.mu.Lock()
	overflow := r.overflowLenLocked()
	r.mu.Unlock()
	if overflow > maxInflight {
		t.Fatalf("overflow list = %d CQEs, want at most MaxInflight %d", overflow, maxInflight)
	}
	if got := inflight(); got > maxInflight {
		t.Fatalf("inflight = %d, want at most %d", got, maxInflight)
	}
	queued := view.loadWord(params.CqOff.Tail) + uint32(overflow)
	if dropped := view.loadWord(params.CqOff.Overflow); dropped == 0 || queued+dropped != tagCQEs {
		t.Fatalf("cq_overflow = %d with %d queued CQEs, want %d tag CQEs in all", dropped, queued, tagCQEs)
	}

	// The bound is per sandbox: a second sandbox posts its tag CQE.
	ctx2, k2, _, _ := newTestEnv(t, "iouring-tag-cqe-bound-other")
	var params2 linux.IOUringParams
	rfd2, err := New(ctx2, 2, &params2)
	if err != nil {
		t.Fatalf("New(second sandbox): %v", err)
	}
	defer rfd2.DecRef(ctx2)
	r2, _ := FromFile(rfd2)
	if r2.registry == r.registry {
		t.Fatal("rings share a Registry, want two sandboxes")
	}
	view2 := mapGuestRingView(t, ctx2, rfd2, params2)
	if err := r2.registry.tryReserveFixedFiles(1); err != nil {
		t.Fatalf("second sandbox tryReserveFixedFiles: %v", err)
	}
	r2.tableMu.Lock()
	r2.files = fileTable{registered: true, slots: make([]*rsrcNode, 1), allocEnd: 1}
	r2.tableMu.Unlock()
	f2 := newTestEventFD(t, ctx2, k2.VFS())
	if _, err := r2.InstallDirectFile(ctx2, f2, 1); err != nil {
		t.Fatalf("second sandbox install: %v", err)
	}
	r2.tableMu.Lock()
	r2.files.slots[0].tag = 0x77
	r2.tableMu.Unlock()
	if _, err := r2.InstallDirectFile(ctx2, f2, 1); err != nil {
		t.Fatalf("second sandbox replace: %v", err)
	}
	if cqe := view2.readCQE(0); view2.loadWord(params2.CqOff.Tail) != 1 || cqe.UserData != 0x77 {
		t.Fatalf("second sandbox tag CQE = %+v, want UserData 0x77", cqe)
	}
	if dropped := view2.loadWord(params2.CqOff.Overflow); dropped != 0 {
		t.Fatalf("second sandbox cq_overflow = %d, want 0", dropped)
	}

	// Reap every CQE in order, then wait for one more.
	var seen uint32
	for {
		tail := view.loadWord(params.CqOff.Tail)
		for head := view.loadWord(params.CqOff.Head); head != tail; head++ {
			seen++
			if cqe := view.readCQE(head & (params.CqEntries - 1)); cqe.UserData != uint64(seen) {
				t.Fatalf("CQE %d UserData = %d, want %d", seen, cqe.UserData, seen)
			}
		}
		view.storeWord(params.CqOff.Head, tail)
		if err := r.Wait(nil, WaitSpec{MinComplete: 0}); err != nil {
			t.Fatalf("Wait(0): %v", err)
		}
		if view.loadWord(params.CqOff.Tail) == tail {
			break
		}
	}
	if seen != queued {
		t.Fatalf("reaped %d CQEs, want %d", seen, queued)
	}
	if got := inflight(); got != 0 {
		t.Fatalf("inflight after reaping = %d, want 0", got)
	}
	if err := r.Wait(nil, WaitSpec{MinComplete: 1}); !linuxerr.Equals(linuxerr.EBADR, err) {
		t.Fatalf("Wait(1) after a dropped CQE = %v, want EBADR", err)
	}
	r.mu.Lock()
	dropped := r.cqDropped
	r.mu.Unlock()
	if dropped {
		t.Fatal("cqDropped still set after EBADR was reported")
	}
}

type toggleInterruptCtx struct {
	context.Context
	interrupted atomic.Bool
}

func (c *toggleInterruptCtx) Interrupted() bool {
	return c.interrupted.Load()
}

type interruptingIO struct {
	usermem.IO
	afterCopyOuts int
	copyOuts      int
	onTrigger     func()
}

func (io *interruptingIO) CopyOut(ctx context.Context, addr hostarch.Addr, src []byte, opts usermem.IOOpts) (int, error) {
	n, err := io.IO.CopyOut(ctx, addr, src, opts)
	if err == nil {
		io.copyOuts++
		if io.copyOuts >= io.afterCopyOuts && io.onTrigger != nil {
			io.onTrigger()
		}
	}
	return n, err
}

func makeAllocTestFDArray(fd int32, n int) (hostarch.Addr, *usermem.BytesIO) {
	const base = 8
	buf := make([]byte, base+n*4)
	for i := range n {
		binary.LittleEndian.PutUint32(buf[base+i*4:], uint32(fd))
	}
	return hostarch.Addr(base), &usermem.BytesIO{Bytes: buf}
}

func setupAllocBoundRing(t *testing.T, numSlots int) (*testContext, *Ring, *kernel.FDTable, *vfs.FileDescription, int32) {
	t.Helper()
	ctx, k, _, _ := newTestEnv(t, "iouring-alloc-bound")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { rfd.DecRef(ctx) })
	r, _ := FromFile(rfd)
	if err := r.registry.tryReserveFixedFiles(numSlots); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: make([]*rsrcNode, numSlots), allocStart: 0, allocEnd: uint32(numSlots)}
	r.tableMu.Unlock()
	t.Cleanup(func() { r.clearFiles(ctx) })
	if k.MaxFDLimit.Load() == 0 {
		k.MaxFDLimit.Store(1024)
	}
	fdt := k.NewFDTable()
	t.Cleanup(func() { fdt.DecRef(ctx) })
	evf := newTestEventFD(t, ctx, k.VFS())
	fd, err := fdt.NewFD(ctx, 0, evf, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD: %v", err)
	}
	return ctx, r, fdt, evf, fd
}

func TestUpdateFilesAllocBoundedAndInterruptible(t *testing.T) {
	const numSlots = 4
	ctx, r, fdt, evf, fd := setupAllocBoundRing(t, numSlots)

	t.Run("HugeNRBoundedByTableLen", func(t *testing.T) {
		var stopCloser atomic.Bool
		var wg sync.WaitGroup
		wg.Go(func() {
			for !stopCloser.Load() {
				_ = r.CloseDirectFile(ctx, 0)
			}
		})
		baseAddr, uio := makeAllocTestFDArray(fd, numSlots+4)
		got, err := r.UpdateFilesFromOp(ctx, fdt, uio, linux.IORING_FILE_INDEX_ALLOC, true, baseAddr, ^uint32(0))
		stopCloser.Store(true)
		wg.Wait()
		if err != nil || got < 1 || got > numSlots {
			t.Fatalf("UpdateFilesFromOp(nr=0xffffffff) = (%d, %v), want (1..%d, nil)", got, err, numSlots)
		}
	})

	t.Run("FullTableENFILE", func(t *testing.T) {
		for slot := range uint32(numSlots) {
			if _, err := r.InstallDirectFile(ctx, evf, slot+1); err != nil {
				t.Fatalf("InstallDirectFile(slot %d): %v", slot, err)
			}
		}
		baseAddr, uio := makeAllocTestFDArray(fd, numSlots+2)
		if got, err := r.UpdateFilesFromOp(ctx, fdt, uio, linux.IORING_FILE_INDEX_ALLOC, true, baseAddr, uint32(numSlots+2)); got != 0 || !linuxerr.Equals(linuxerr.ENFILE, err) {
			t.Fatalf("UpdateFilesFromOp(full table, nr>tableLen) = (%d, %v), want (0, ENFILE)", got, err)
		}
		for slot := range uint32(numSlots) {
			if err := r.CloseDirectFile(ctx, slot); err != nil {
				t.Fatalf("CloseDirectFile(slot %d): %v", slot, err)
			}
		}
	})

	t.Run("InterruptedAndQuiescing", func(t *testing.T) {
		ictx := &toggleInterruptCtx{Context: ctx}
		ictx.interrupted.Store(true)
		baseAddr, uio := makeAllocTestFDArray(fd, numSlots)
		if got, err := r.UpdateFilesFromOp(ictx, fdt, uio, linux.IORING_FILE_INDEX_ALLOC, true, baseAddr, numSlots); got != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
			t.Fatalf("UpdateFilesFromOp(pre-interrupted) = (%d, %v), want (0, EINTR)", got, err)
		}

		ictx.interrupted.Store(false)
		baseAddr, uio = makeAllocTestFDArray(fd, numSlots)
		midIO := &interruptingIO{IO: uio, afterCopyOuts: 2, onTrigger: func() { ictx.interrupted.Store(true) }}
		if got, err := r.UpdateFilesFromOp(ictx, fdt, midIO, linux.IORING_FILE_INDEX_ALLOC, true, baseAddr, numSlots); got != 2 || err != nil {
			t.Fatalf("UpdateFilesFromOp(mid-loop interrupt) = (%d, %v), want (2, nil)", got, err)
		}

		r.registry.cbState.Store(cbQuiescingBit)
		baseAddr, uio = makeAllocTestFDArray(fd, numSlots)
		got, err := r.UpdateFilesFromOp(ctx, fdt, uio, linux.IORING_FILE_INDEX_ALLOC, true, baseAddr, numSlots)
		r.registry.cbState.Store(0)
		if got != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
			t.Fatalf("UpdateFilesFromOp(quiescing) = (%d, %v), want (0, EINTR)", got, err)
		}
	})
}
