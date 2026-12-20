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
	goctx "context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// nonPollableFD implements vfs.FileDescriptionImpl where EventRegister fails
// with EPERM, matching regular files and directories.
type nonPollableFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	mask waiter.EventMask
}

func (f *nonPollableFD) Release(context.Context) {}

func (f *nonPollableFD) EventRegister(*waiter.Entry) error {
	return linuxerr.EPERM
}

func (f *nonPollableFD) EventUnregister(*waiter.Entry) {}

func (f *nonPollableFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return f.mask & mask
}

func (f *nonPollableFD) Stat(context.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{
		Mask: linux.STATX_TYPE | linux.STATX_MODE,
		Mode: linux.S_IFREG | 0o644,
	}, nil
}

func newNonPollableFile(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, mask waiter.EventMask) *vfs.FileDescription {
	t.Helper()
	vd := vfsObj.NewAnonVirtualDentry("non-pollable")
	defer vd.DecRef(ctx)
	f := &nonPollableFD{mask: mask}
	if err := f.vfsfd.Init(f, linux.O_RDWR, nil, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}
	return &f.vfsfd
}

// TestShutdownDrainsHardlinkBehindClosedWorkerGate verifies that Shutdown marks
// rings closed and loops canceling newly promoted hardlink successors even when
// the worker dispatch gate is closed.
func TestShutdownDrainsHardlinkBehindClosedWorkerGate(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-shutdown-hardlink")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	r.registry.workers.closeGate()

	head := &Request{
		SQE: linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Flags:    linux.IOSQE_IO_HARDLINK,
			UserData: 101,
		},
		ring: r,
		desc: OpDesc{
			Class: ClassWorker,
			Issue: func(*IssueContext, *Request) Result { return Result{Res: 0} },
		},
	}
	tail := &Request{
		SQE: linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			UserData: 102,
		},
		ring: r,
		desc: OpDesc{
			Class: ClassWorker,
			Issue: func(*IssueContext, *Request) Result { return Result{Res: 0} },
		},
	}
	head.linkNext = tail
	head.linkHard = true
	head.state.Store(reqQueued)
	tail.state.Store(reqDeferred)

	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(head): %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(tail): %v", err)
	}
	if !r.registerInflight(head) {
		t.Fatal("registerInflight(head) failed")
	}
	r.registry.workers.submit(head)

	done := make(chan struct{})
	go func() {
		defer close(done)
		Shutdown(ctx, k)
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("Shutdown deadlocked waiting on hardlink successor behind closed worker gate")
	}

	r.mu.Lock()
	closed := r.closed
	rem := len(r.inflight)
	r.mu.Unlock()
	if !closed || rem != 0 {
		t.Fatalf("after Shutdown: closed=%v inflight=%d, want true and 0", closed, rem)
	}
}

// TestRestoredTimerDestroySafeResumesUninitTimer verifies that destroying or
// updating a restored timer whose restoredUninit flag is still set initializes
// its SampledTimer backing before calling Destroy.
func TestRestoredTimerDestroySafeResumesUninitTimer(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-restored-timer-destroy")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	mono, _ := attachTestClocks(r)

	req := &Request{ring: r}
	l := &timeoutListener{req: req}
	timer := ktime.NewSampledTimer(mono, l)
	timer.Pause()
	ts := &timeoutState{
		timer:    timer,
		listener: l,
	}
	ts.paused.Store(1)
	ts.restoredUninit.Store(1)
	req.timeout = ts

	// Simulate an eager restore callback destroying this timer before the
	// ring's own resume loop reaches it: must skip SampledTimer.Destroy without
	// panicking, mark destroyed, and make a later resumeForRestart a no-op.
	destroyTimerSafe(r.registry, ts, timer, false)
	if ts.destroyed.Load() == 0 {
		t.Fatal("ts.destroyed = 0 after destroyTimerSafe, want 1")
	}
	ts.resumeForRestart(timer)
	// Clean up the real backing timer created by NewSampledTimer in this unit test.
	timer.Destroy()
}

// TestQuiesceScrubsDeadBufferAndPbufRingMMs verifies that QuiesceForSave clears
// non-owning MemoryManager pointers on fixed buffers and provided buffer rings
// whose owning process has already exited (users == 0).
func TestQuiesceScrubsDeadBufferAndPbufRingMMs(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-scrub-dead-mms")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	deadMM := &mm.MemoryManager{}
	r.tableMu.Lock()
	r.bufs.slots = []*rsrcNode{{
		buf: &fixedBuf{
			mm: deadMM,
			ar: hostarch.AddrRange{Start: 0x1000, End: 0x2000},
		},
	}}
	r.pbufs.groups = map[uint16]*pbufGroup{
		1: {
			gen:     1,
			isRing:  true,
			isMmap:  false,
			entries: 4,
			mask:    3,
			ringMM:  deadMM,
		},
	}
	r.tableMu.Unlock()
	if err := r.registry.tryReservePbufGroup(); err != nil {
		t.Fatalf("tryReservePbufGroup: %v", err)
	}
	if err := r.registry.tryReservePbufRingEntries(4); err != nil {
		t.Fatalf("tryReservePbufRingEntries: %v", err)
	}

	if err := QuiesceForSave(goctx.Background(), k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	defer ResumeAfterSave(k)

	r.tableMu.Lock()
	bufMM := r.bufs.slots[0].buf.mm
	pbufMM := r.pbufs.groups[1].ringMM
	r.tableMu.Unlock()
	if bufMM != nil || pbufMM != nil {
		t.Fatalf("dead MM pointers not scrubbed: bufMM=%p pbufMM=%p", bufMM, pbufMM)
	}
}

// TestRingDeniesSCMRights verifies that Ring implements the SCM_RIGHTS denial
// seam so Unix socket control messages reject ring FDs with EINVAL and cannot
// form uncollectable Ring <-> AF_UNIX cycles.
func TestRingDeniesSCMRights(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-deny-scm-rights")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	denier, ok := fd.Impl().(interface{ DenySCMRights() bool })
	if !ok || !denier.DenySCMRights() {
		t.Fatal("Ring FD does not report DenySCMRights() == true")
	}
}

// TestPostRemoteCQEDeferTaskrunPendingCountBalanced verifies that concurrent
// MSG_RING delivery and deferred message draining on a DEFER_TASKRUN ring never
// underflow or leak pendingTaskWork.
func TestPostRemoteCQEDeferTaskrunPendingCountBalanced(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-msgring-defer-balance")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_NO_SQARRAY,
	}
	fd, err := New(ctx, 64, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	const total = 200
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range total {
			if err := r.postRemoteCQE(ctx, linux.IOUringCqe{
				UserData: uint64(i + 1),
				Res:      int32(i),
			}); err != nil {
				t.Errorf("postRemoteCQE(%d): %v", i, err)
				return
			}
		}
	})
	wg.Go(func() {
		for range total * 2 {
			r.drainDeferredMsgs(ctx)
		}
	})
	wg.Wait()
	r.drainDeferredMsgs(ctx)

	r.taskrunMu.Lock()
	gotPending := r.pendingTaskWork
	r.taskrunMu.Unlock()
	if gotPending != 0 {
		t.Fatalf("pendingTaskWork after drain = %d, want 0", gotPending)
	}
	r.mu.Lock()
	gotCQ := r.cqTail
	gotOverflow := len(r.overflow)
	r.mu.Unlock()
	if gotCQ+uint32(gotOverflow) != total {
		t.Fatalf("delivered CQEs = %d (cqTail=%d overflow=%d), want %d", gotCQ+uint32(gotOverflow), gotCQ, gotOverflow, total)
	}
}

// TestSharedMemoryRegionsRespectHostAllocAlign verifies that shared io_uring
// ring, SQE, and mmap provided-buffer regions are start- and length-aligned to
// hostAllocAlign() for direct mapping on 16 KiB hosts.
func TestSharedMemoryRegionsRespectHostAllocAlign(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-host-align")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	align := hostAllocAlign()
	for name, fr := range map[string]hostarch.AddrRange{
		"rings": {Start: hostarch.Addr(r.mem.ringsMappable.fr.Start), End: hostarch.Addr(r.mem.ringsMappable.fr.End)},
		"sqes":  {Start: hostarch.Addr(r.mem.sqesMappable.fr.Start), End: hostarch.Addr(r.mem.sqesMappable.fr.End)},
	} {
		if uint64(fr.Start)%align != 0 || uint64(fr.Length())%align != 0 {
			t.Fatalf("%s range %v not aligned to hostAllocAlign %d", name, fr, align)
		}
	}

	pbufFR, err := allocateHostAligned(mf, pbufEntrySize*4, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("allocateHostAligned: %v", err)
	}
	defer mf.DecRef(pbufFR)
	if pbufFR.Start%align != 0 || pbufFR.Length()%align != 0 {
		t.Fatalf("allocateHostAligned range %v not aligned to hostAllocAlign %d", pbufFR, align)
	}
}

// TestRestrictionsWideSQEOpMaskAbove63 verifies that ringRestrictions handles
// opcodes >= 64 without shifting past uint64 width or aliasing opcode 0.
func TestRestrictionsWideSQEOpMaskAbove63(t *testing.T) {
	highOp := uint8(linux.IORING_OP_LAST - 1)
	rr, err := parseRestrictions([]linux.IOUringRestriction{{
		Opcode:    linux.IORING_RESTRICTION_SQE_OP,
		OpOrFlags: highOp,
	}})
	if err != nil {
		t.Fatalf("parseRestrictions(op=%d): %v", highOp, err)
	}
	if !rr.allowSQE(highOp, 0) {
		t.Fatalf("allowSQE(%d) = false, want true", highOp)
	}
	if rr.allowSQE(linux.IORING_OP_NOP, 0) {
		t.Fatal("allowing high opcode aliased IORING_OP_NOP")
	}
	// Out-of-bounds opcode must fail closed.
	if rr.allowSQE(200, 0) {
		t.Fatal("out-of-range opcode 200 reported allowed")
	}
}

// TestPbufRingOutOfOrderRecycleAndStatusHead verifies that recycling a slot out
// of order keeps PBUF_STATUS head at or before the recycled slot and serves the
// recycled buffer on the next SelectBuffer before consuming fresh slots.
func TestPbufRingOutOfOrderRecycleAndStatusHead(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-pbuf-ooo-recycle")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	g, m := attachTestMmapPbufRing(t, r, mf, 5, 4)
	writeMmapRingEntry(t, m, 0, linux.IOUringBuf{Addr: 0x10000, Len: 64, Bid: 10})
	writeMmapRingEntry(t, m, 1, linux.IOUringBuf{Addr: 0x10100, Len: 64, Bid: 11})
	writeMmapRingEntry(t, m, 2, linux.IOUringBuf{Addr: 0x10200, Len: 64, Bid: 12})
	storeMmapRingTail(t, m, 3)

	ic := &IssueContext{Ctx: ctx, Ring: r}
	req0 := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 5},
	}
	req1 := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 5},
	}
	if _, err := r.SelectBuffer(ic, req0, 64); err != nil {
		t.Fatalf("SelectBuffer(0): %v", err)
	}
	if _, err := r.SelectBuffer(ic, req1, 64); err != nil {
		t.Fatalf("SelectBuffer(1): %v", err)
	}

	// Commit slot 1 (bid 11), then recycle slot 0 (bid 10) out of order.
	r.CommitBuffer(req1)
	r.RecycleBuffer(req0)

	// Reclaimable head must stop at slot 0 because slot 0 is still recycled.
	r.tableMu.RLock()
	head := g.statusHeadLocked()
	r.tableMu.RUnlock()
	if head != 0 {
		t.Fatalf("statusHeadLocked = %d, want 0 while slot 0 is recycled", head)
	}

	// Next selection must return the recycled bid 10 before slot 2 (bid 12).
	req2 := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 5},
	}
	ar, err := r.SelectBuffer(ic, req2, 64)
	if err != nil {
		t.Fatalf("SelectBuffer(2): %v", err)
	}
	if ar.Start != 0x10000 || req2.pbuf.bid != 10 {
		t.Fatalf("SelectBuffer(2) got addr=%#x bid=%d, want 0x10000 bid=10", ar.Start, req2.pbuf.bid)
	}
	r.CommitBuffer(req2)

	r.tableMu.RLock()
	head = g.statusHeadLocked()
	r.tableMu.RUnlock()
	if head != 2 {
		t.Fatalf("statusHeadLocked after committing recycled slot = %d, want 2", head)
	}
}

// TestPbufRingPoisonEntryConsumedNotWedged verifies that a ring entry whose
// Addr+Len overflows ToRange returns EFAULT and advances head instead of
// recycling the poison entry and wedging the group.
func TestPbufRingPoisonEntryConsumedNotWedged(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-pbuf-poison")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	_, m := attachTestMmapPbufRing(t, r, mf, 6, 4)
	writeMmapRingEntry(t, m, 0, linux.IOUringBuf{Addr: math.MaxUint64 - 8, Len: 64, Bid: 99})
	writeMmapRingEntry(t, m, 1, linux.IOUringBuf{Addr: 0x20000, Len: 128, Bid: 42})
	storeMmapRingTail(t, m, 2)

	ic := &IssueContext{Ctx: ctx, Ring: r}
	reqBad := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 6},
	}
	if _, err := r.SelectBuffer(ic, reqBad, 64); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("SelectBuffer(poison) err = %v, want EFAULT", err)
	}

	reqGood := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Flags: linux.IOSQE_BUFFER_SELECT, BufIndexOrGroup: 6},
	}
	ar, err := r.SelectBuffer(ic, reqGood, 128)
	if err != nil {
		t.Fatalf("SelectBuffer(after poison) err = %v, want nil", err)
	}
	if ar.Start != 0x20000 || reqGood.pbuf.bid != 42 {
		t.Fatalf("SelectBuffer(after poison) got addr=%#x bid=%d, want 0x20000 bid=42", ar.Start, reqGood.pbuf.bid)
	}
	r.CommitBuffer(reqGood)
}

// TestImmediateLinkTimeoutPostsMasterBeforeTimeout verifies that an immediate
// IORING_OP_LINK_TIMEOUT (ts={0,0}) attached to an async master posts the
// master's -ECANCELED CQE before the link timeout's -ETIME CQE.
func TestImmediateLinkTimeoutPostsMasterBeforeTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-imm-link-timeout")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	pollSQE := sqeWithOpFlags(linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Flags:    linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK,
		Fd:       0,
		UserData: 7001,
	}, linux.POLLIN)
	ltSQE := linux.IOUringSqe{
		Opcode:   linux.IORING_OP_LINK_TIMEOUT,
		UserData: 7002,
	}

	// Test armLinkTimeout directly on an issuing master paired with a prepared
	// zero-duration LINK_TIMEOUT.
	master := &Request{
		SQE:  pollSQE,
		ring: r,
		desc: opTable[linux.IORING_OP_POLL_ADD],
	}
	master.state.Store(reqIssuing)
	master.seqAccounted.Store(1)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(master) {
		t.Fatal("registerInflight master failed")
	}

	lt := &Request{
		SQE:        ltSQE,
		ring:       r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		linkMaster: master,
	}
	lt.state.Store(reqDeferred)
	lt.seqAccounted.Store(1)
	lt.SetArgs(&timeoutArgs{TS: linux.Timespec{Sec: 0, Nsec: 0}})
	master.linkTimeout = lt
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight lt: %v", err)
	}

	expired, ltRes := r.armLinkTimeout(ctx, lt)
	if !expired {
		t.Fatal("armLinkTimeout(ts={0,0}) expired = false, want true")
	}
	if !linuxerr.Equals(linuxerr.ETIME, ltRes.Err) {
		t.Fatalf("armLinkTimeout ltRes.Err = %v, want ETIME", ltRes.Err)
	}
	master.finishFromIssuing(ctx, master.canceledResult(ctx, false), false)
	lt.finishFromIssuing(ctx, ltRes, false)

	cqes := waitForCQEs(t, r, view, 2, 2*time.Second)
	wantCanceled := -int32(linuxerr.ECANCELED.Errno())
	wantETIME := -int32(linuxerr.ETIME.Errno())
	if cqes[0].UserData != 7001 || cqes[0].Res != wantCanceled ||
		cqes[1].UserData != 7002 || cqes[1].Res != wantETIME {
		t.Fatalf("cqes = %+v, want [7001:%d, 7002:%d]", cqes, wantCanceled, wantETIME)
	}
}

// TestTimeoutUpdateRacesCountTargetCompletion verifies that updating a count
// timeout whose targetSeq has already been reached completes it immediately
// instead of re-parking it in reqWaiting forever.
func TestTimeoutUpdateRacesCountTargetCompletion(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-timeout-update-count-race")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	attachTestClocks(r)

	target := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 8101},
		ring: r,
		desc: opTable[linux.IORING_OP_TIMEOUT],
	}
	target.state.Store(reqIssuing)
	target.seqAccounted.Store(1)
	target.SetArgs(&timeoutArgs{
		TS:    linux.DurationToTimespec(10 * time.Second),
		Count: 1,
	})
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(target) {
		t.Fatal("registerInflight failed")
	}
	target.armTimeout(ctx)

	// Simulate targetSeq already satisfied before issueTimeoutRemove re-enters reqWaiting.
	r.mu.Lock()
	r.cqEventSeq = target.timeout.targetSeq
	r.mu.Unlock()

	upd := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, UserData: 8102},
		ring: r,
	}
	upd.SetArgs(&timeoutRemoveArgs{
		TargetUserData: 8101,
		Flags:          linux.IORING_TIMEOUT_UPDATE,
		TS:             linux.DurationToTimespec(10 * time.Second),
	})
	res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, upd)
	if res.Err != nil {
		t.Fatalf("issueTimeoutRemove err = %v, want nil", res.Err)
	}

	cqes := waitForCQEs(t, r, view, 1, 2*time.Second)
	if cqes[0].UserData != 8101 || cqes[0].Res != 0 {
		t.Fatalf("cqe = %+v, want UserData=8101 Res=0", cqes[0])
	}
}

// TestPollAddMultiNonPollableFileCompletesImmediately verifies that
// IORING_OP_POLL_ADD with IORING_POLL_ADD_MULTI on a non-pollable file samples
// readiness and completes once without IORING_CQE_F_MORE or parking.
func TestPollAddMultiNonPollableFileCompletesImmediately(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-nonpollable")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	regFile := newNonPollableFile(t, ctx, k.VFS(), waiter.ReadableEvents|waiter.WritableEvents)
	defer regFile.DecRef(ctx)

	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 9101},
		ring: r,
		file: regFile,
		desc: opTable[linux.IORING_OP_POLL_ADD],
	}
	req.SetArgs(&pollArgs{
		rawEvents: linux.POLLIN | linux.POLLOUT,
		pollMask:  waiter.EventMaskFromLinux(linux.POLLIN | linux.POLLOUT),
		multishot: true,
	})
	res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req)
	if res.Parked {
		t.Fatal("POLL_ADD_MULTI on non-pollable file parked, want immediate completion")
	}
	if res.Err != nil {
		t.Fatalf("POLL_ADD_MULTI on non-pollable file err = %v, want nil", res.Err)
	}
	if res.Flags&linux.IORING_CQE_F_MORE != 0 {
		t.Fatalf("POLL_ADD_MULTI on non-pollable file set IORING_CQE_F_MORE (flags=%#x)", res.Flags)
	}
	wantMask := int32(linux.POLLIN | linux.POLLOUT)
	if res.Res != wantMask {
		t.Fatalf("POLL_ADD_MULTI on non-pollable file res = %#x, want %#x", res.Res, wantMask)
	}
}

// TestTwoRingEventFDMultishotCycleTerminates verifies that two rings polling
// each other's registered eventfds with POLL_ADD_MULTI break the cycle via
// eventUringWake and settle without spinning indefinitely.
func TestTwoRingEventFDMultishotCycleTerminates(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-two-ring-eventfd-cycle")
	params1 := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd1, err := New(ctx, 16, &params1)
	if err != nil {
		t.Fatalf("New(1): %v", err)
	}
	defer fd1.DecRef(ctx)
	r1, _ := FromFile(fd1)
	view1 := mapGuestRingView(t, ctx, fd1, params1)

	params2 := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd2, err := New(ctx, 16, &params2)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	defer fd2.DecRef(ctx)
	r2, _ := FromFile(fd2)

	efdFile1 := newTestEventFD(t, ctx, k.VFS())
	efdFile2 := newTestEventFD(t, ctx, k.VFS())

	attachEventFD := func(r *Ring, f *vfs.FileDescription) {
		efd := f.Impl().(*eventfd.EventFileDescription)
		f.IncRef()
		r.tableMu.Lock()
		r.eventFDFile = f
		r.eventFD = efd
		r.eventFDAtomic.Store(efd)
		r.tableMu.Unlock()
	}
	attachEventFD(r1, efdFile1)
	attachEventFD(r2, efdFile2)

	armMultiPoll := func(r *Ring, target *vfs.FileDescription, ud uint64) *Request {
		target.IncRef()
		req := &Request{
			SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: ud},
			ring:         r,
			file:         target,
			ownerTaskCtx: newTaskCtx(nil, r.registry),
			desc:         opTable[linux.IORING_OP_POLL_ADD],
		}
		req.state.Store(reqIssuing)
		req.SetArgs(&pollArgs{
			rawEvents: linux.POLLIN,
			pollMask:  waiter.EventMaskFromLinux(linux.POLLIN),
			multishot: true,
		})
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight: %v", err)
		}
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req)
		if !res.Parked {
			t.Fatalf("armMultiPoll(%d) did not park: %+v", ud, res)
		}
		return req
	}
	poll1 := armMultiPoll(r1, efdFile2, 11)
	poll2 := armMultiPoll(r2, efdFile1, 22)

	// Trigger one completion on r1, which signals efd1 with eventUringWake.
	view1.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1})
	view1.storeWord(params1.SqOff.Tail, 1)
	if n, err := r1.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit NOP = (%d, %v), want (1, nil)", n, err)
	}

	// eventUringWake on efd1 must disarm multishot on poll2 (pollOneshot == 1)
	// so driving poll2 emits one terminal CQE without IORING_CQE_F_MORE instead
	// of re-arming into a ping-pong loop.
	if poll2.pollOneshot.Load() == 0 {
		t.Fatal("poll2.pollOneshot = 0 after eventUringWake from r1, want 1")
	}
	if !poll2.tryEnterIssuingFromQueued() {
		t.Fatalf("poll2 state = %d, want reqQueued after efd1 wake", poll2.state.Load())
	}
	res2 := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r2}, poll2)
	if res2.Parked {
		t.Fatal("poll2 re-parked after pollOneshot was set by eventUringWake")
	}
	if res2.Flags&linux.IORING_CQE_F_MORE != 0 {
		t.Fatalf("poll2 retained IORING_CQE_F_MORE after eventUringWake (flags=%#x)", res2.Flags)
	}
	poll2.finishFromIssuing(ctx, res2, true)
	// poll2's completion signaled efd2 with eventUringWake, disarming poll1 too.
	if poll1.pollOneshot.Load() == 0 {
		t.Fatal("poll1.pollOneshot = 0 after eventUringWake from r2, want 1")
	}
	poll1.cancel(ctx)

	// Both rings must settle cleanly and allow QuiesceForSave without looping.
	if err := QuiesceForSave(goctx.Background(), k, 2*time.Second); err != nil {
		t.Fatalf("QuiesceForSave failed (eventfd cycle did not terminate): %v", err)
	}
	ResumeAfterSave(k)
}

// TestPopChainRollsBackAtomicallyOnMidChainBacklogFull verifies that when a
// linked chain hits backlogFull on a non-head SQE, popChainLocked rolls back
// sqHead so the entire chain stays unconsumed in the SQ ring.
func TestPopChainRollsBackAtomicallyOnMidChainBacklogFull(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-popchain-rollback")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_NO_SQARRAY,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Cap MaxInflight so only 1 slot remains for the chain.
	if err := SetLimits(r.k, Limits{MaxInflight: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_LINK, UserData: 1})
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 2})
	view.storeWord(params.SqOff.Tail, 2)

	submitted, err := r.submitWithContext(ctx, 2)
	if submitted != 0 || !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("submitWithContext = (%d, %v), want (0, EBUSY)", submitted, err)
	}
	if head := view.loadWord(params.SqOff.Head); head != 0 {
		t.Fatalf("sq.head after mid-chain backlogFull = %d, want 0 (atomic rollback)", head)
	}
	if got := r.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount after rollback = %d, want 0", got)
	}
}

// TestGetIssueErrPreservesUnmappedErrno verifies that Request.getIssueErr
// reconstructs arbitrary errno values instead of collapsing them to EINVAL.
func TestGetIssueErrPreservesUnmappedErrno(t *testing.T) {
	var req Request
	req.setIssueErr(linuxerr.ENOTDIR)
	got := req.getIssueErr()
	if !linuxerr.Equals(linuxerr.ENOTDIR, got) {
		t.Fatalf("getIssueErr() = %v, want ENOTDIR", got)
	}
}

// TestTimeoutRemoveRejectsInvalidFlagsAndDurationOverflow verifies Linux 6.18
// TIMEOUT_REMOVE flag validation and non-overflowing timespec clamping.
func TestTimeoutRemoveRejectsInvalidFlagsAndDurationOverflow(t *testing.T) {
	// Huge timespec must clamp to math.MaxInt64 instead of overflowing negative.
	dur := SafeTimespecDuration(linux.Timespec{Sec: math.MaxInt64, Nsec: 999_999_999})
	if dur != time.Duration(math.MaxInt64) {
		t.Fatalf("SafeTimespecDuration(MaxInt64) = %v, want MaxInt64", dur)
	}

	ctx, _, _, _ := newTestEnv(t, "iouring-timeout-remove-flags")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	cases := []struct {
		name string
		sqe  linux.IOUringSqe
		want error
	}{
		{
			name: "fixed_file_flag",
			sqe: linux.IOUringSqe{
				Opcode: linux.IORING_OP_TIMEOUT_REMOVE,
				Flags:  linux.IOSQE_FIXED_FILE,
			},
			want: linuxerr.EINVAL,
		},
		{
			// Linux io_timeout_remove_prep accepts both update flags and then
			// fails get_timespec64 on the NULL addr2 with -EFAULT.
			name: "both_update_flags",
			sqe: sqeWithOpFlags(linux.IOUringSqe{
				Opcode: linux.IORING_OP_TIMEOUT_REMOVE,
			}, linux.IORING_TIMEOUT_UPDATE|linux.IORING_LINK_TIMEOUT_UPDATE),
			want: linuxerr.EFAULT,
		},
		{
			name: "etime_success_on_remove",
			sqe: sqeWithOpFlags(linux.IOUringSqe{
				Opcode: linux.IORING_OP_TIMEOUT_REMOVE,
			}, linux.IORING_TIMEOUT_ETIME_SUCCESS),
			want: linuxerr.EINVAL,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sqe := tc.sqe
			req := &Request{SQE: sqe, ring: r}
			err := prepTimeoutRemove(nil, &sqe, req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("prepTimeoutRemove(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestTimeoutRemoveBothUpdateFlagsTargetsLinkTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-timeout-remove-both-flags")
	var params linux.IOUringParams
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)

	linkReq := &Request{
		ring: r,
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 0xbeef},
	}
	linkReq.state.Store(uint32(reqWaiting))
	listener := &timeoutListener{req: linkReq}
	timer := ktime.NewSampledTimer(r.clockForTimeoutFlags(0), listener)
	defer timer.Destroy()
	linkReq.timeout = &timeoutState{timer: timer, listener: listener, isLink: true}

	r.mu.Lock()
	r.linkTimeouts = append(r.linkTimeouts, linkReq)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.linkTimeouts = nil
		r.mu.Unlock()
	}()

	updReq := &Request{
		ring: r,
		args: &timeoutRemoveArgs{
			TargetUserData: 0xbeef,
			Flags:          linux.IORING_TIMEOUT_UPDATE | linux.IORING_LINK_TIMEOUT_UPDATE,
			TS:             linux.Timespec{Sec: 10},
		},
	}
	if res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, updReq); res.Err != nil || res.Res != 0 {
		t.Fatalf("issueTimeoutRemove(both update flags) = %+v, want (0, nil)", res)
	}
	// Linux io_linked_timeout_update re-arms the timer and leaves the flags of
	// the target unchanged, so check the timer.
	if _, setting := timer.Get(); !setting.Enabled {
		t.Fatal("link timeout timer is not armed after the update")
	}
	if linkReq.timeout.flags != 0 {
		t.Fatalf("updated link timeout flags = %#x, want the target flags (0)", linkReq.timeout.flags)
	}
}

// TestSafeTimespecDurationBoundaryAndReadOnlyLookups verifies non-overflowing
// capping at math.MaxInt64 nanoseconds and confirms read-only helpers and
// ResumeAfterSave do not allocate a Registry or acquire task hooks.
func TestSafeTimespecDurationBoundaryAndReadOnlyLookups(t *testing.T) {
	const maxSec = math.MaxInt64 / int64(time.Second)
	const maxNsec = math.MaxInt64 % int64(time.Second)
	if got := SafeTimespecDuration(linux.Timespec{Sec: maxSec, Nsec: 999_999_999}); got != time.Duration(math.MaxInt64) {
		t.Fatalf("SafeTimespecDuration(maxSec, 999_999_999) = %v, want math.MaxInt64", got)
	}
	if got := SafeTimespecDuration(linux.Timespec{Sec: maxSec, Nsec: maxNsec}); got != time.Duration(math.MaxInt64) {
		t.Fatalf("SafeTimespecDuration(exact max) = %v, want math.MaxInt64", got)
	}
	if got := SafeTimespecDuration(linux.Timespec{Sec: maxSec, Nsec: maxNsec - 1}); got != time.Duration(math.MaxInt64-1) {
		t.Fatalf("SafeTimespecDuration(max-1) = %v, want math.MaxInt64-1", got)
	}
	if got := SafeTimespecDuration(linux.Timespec{Sec: maxSec + 1, Nsec: 0}); got != time.Duration(math.MaxInt64) {
		t.Fatalf("SafeTimespecDuration(maxSec+1) = %v, want math.MaxInt64", got)
	}
	if got := SafeTimespecDuration(linux.Timespec{Sec: -1, Nsec: 0}); got != 0 {
		t.Fatalf("SafeTimespecDuration(-1s) = %v, want 0", got)
	}
	if got := ktime.FromNanoseconds(100).Add(SafeTimespecDuration(linux.Timespec{Sec: maxSec, Nsec: 999_999_999})); got != ktime.MaxTime {
		t.Fatalf("ktime.Add(SafeTimespecDuration(huge)) = %v, want ktime.MaxTime", got)
	}

	k := &kernel.Kernel{}
	beforeRefs := TaskHookRefs()
	if got := LimitsOf(k); got != DefaultLimits() {
		t.Fatalf("LimitsOf(fresh kernel) = %+v, want DefaultLimits %+v", got, DefaultLimits())
	}
	if got := SandboxStats(k); got != (Stats{}) {
		t.Fatalf("SandboxStats(fresh kernel) = %+v, want zero Stats", got)
	}
	ResumeAfterSave(k)
	if after := TaskHookRefs(); after != beforeRefs {
		t.Fatalf("TaskHookRefs changed from %d to %d after read-only helpers and ResumeAfterSave", beforeRefs, after)
	}
	if existingRegistryFor(k) != nil {
		t.Fatal("existingRegistryFor(fresh kernel) != nil, want nil")
	}
}
