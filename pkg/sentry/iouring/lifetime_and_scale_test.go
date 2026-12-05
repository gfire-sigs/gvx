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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type releaseRingOnDropArgs struct {
	ringFD *vfs.FileDescription
}

// HoldsFile implements FileHoldingArgs.HoldsFile.
func (a *releaseRingOnDropArgs) HoldsFile() bool { return a.ringFD != nil }

func (a *releaseRingOnDropArgs) Release(ctx context.Context) {
	if a.ringFD != nil {
		f := a.ringFD
		a.ringFD = nil
		f.DecRef(ctx)
	}
}

// TestWorkerDropLastRingRefWithPendingCountTimeout verifies that a worker
// goroutine claiming a pending count=1 TIMEOUT during finalizeCollect and
// releasing the last Ring FD reference completes Ring.Release without
// deadlocking on Ring.inflightWG.Wait.
func TestWorkerDropLastRingRefWithPendingCountTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-worker-last-ref")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(ringFD)
	attachTestClocks(r)

	// Arm a count=1 timeout so the next CQE claims it into firedTimeouts.
	_ = armTestTimeout(t, r, 100, 30*time.Second, 1, 0)

	// Build a worker request whose OpArgs holds the LAST reference to ringFD
	// (modeling an unshared FDTable holding the ring FD).
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()

	unblock := make(chan struct{})
	started := make(chan struct{})
	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FSYNC, UserData: 200},
		ring: r,
		desc: OpDesc{
			Name:  "TEST_WORKER_DROP_RING",
			Class: ClassWorker,
			Issue: func(_ *IssueContext, _ *Request) Result {
				close(started)
				select {
				case <-unblock:
				case <-time.After(5 * time.Second):
				}
				return Result{Res: 0}
			},
		},
		submitSeq: seq,
	}
	req.SetArgs(&releaseRingOnDropArgs{ringFD: ringFD})
	req.state.Store(reqIssuing)
	req.seqAccounted.Store(1)
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}

	req.dispatchWorker(ctx)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(unblock)
		t.Fatal("timed out waiting for worker request to start")
	}
	// Ownership of the sole ringFD ref now sits exclusively in req.args.
	close(unblock)

	deadline := time.Now().Add(2 * time.Second)
	for r.registry.ringCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := r.registry.ringCount(); got != 0 {
		t.Fatalf("worker last-ref deadlock: ringCount = %d after 2s, want 0", got)
	}
	if got := r.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
}

// TestTimerCallbackDropLastRingRefWithPendingCountTimeout verifies the timer
// callback entry point when a LINK_TIMEOUT expires a master holding the last
// ring reference while a count TIMEOUT is pending.
func TestTimerCallbackDropLastRingRefWithPendingCountTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-timer-last-ref")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(ringFD)
	attachTestClocks(r)

	// Count=2: LINK_TIMEOUT's CQE advances cqEventSeq to 1; master's async
	// finalizeCollect advances cqEventSeq to 2, claiming timeout 100 while
	// dropping the last ringFD ref.
	_ = armTestTimeout(t, r, 100, 30*time.Second, 2, 0)

	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve master: %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve lt: %v", err)
	}
	r.mu.Lock()
	baseSeq, _, _ := r.assignChainSeqsLocked(2, false)
	r.mu.Unlock()

	master := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 201},
		ring:      r,
		desc:      opTable[linux.IORING_OP_NOP],
		submitSeq: baseSeq,
	}
	master.SetArgs(&releaseRingOnDropArgs{ringFD: ringFD})
	master.state.Store(reqArmed)
	master.seqAccounted.Store(1)
	if !r.registerInflight(master) {
		t.Fatalf("registerInflight master failed")
	}

	lt := &Request{
		SQE:        linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 202},
		ring:       r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		submitSeq:  baseSeq + 1,
		linkMaster: master,
	}
	lt.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(5 * time.Millisecond)})
	lt.state.Store(reqDeferred)
	lt.seqAccounted.Store(1)
	master.linkTimeout = lt
	r.armLinkTimeout(ctx, lt)

	deadline := time.Now().Add(2 * time.Second)
	for r.registry.ringCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := r.registry.ringCount(); got != 0 {
		t.Fatalf("timer last-ref deadlock: ringCount = %d after 2s, want 0", got)
	}
}

// TestCancelGoroutineDropLastRingRefWithPendingCountTimeout verifies the async
// cancel goroutine entry point spawned from taskCtx.enqueue when it drops the
// last ring reference while a count TIMEOUT is pending.
func TestCancelGoroutineDropLastRingRefWithPendingCountTimeout(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-cancel-last-ref")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(ringFD)
	attachTestClocks(r)

	_ = armTestTimeout(t, r, 100, 30*time.Second, 1, 0)

	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()

	tc := newTaskCtx(nil, r.registry)
	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 203},
		ring:         r,
		desc:         opTable[linux.IORING_OP_NOP],
		submitSeq:    seq,
		ownerTaskCtx: tc,
	}
	req.SetArgs(&releaseRingOnDropArgs{ringFD: ringFD})
	req.state.Store(reqEnqueueing)
	req.seqAccounted.Store(1)
	req.cancelled.Store(1)
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}

	// tc.enqueue sees req.cancelled != 0 and spawns the async cancel goroutine,
	// which drops the last ringFD ref while count timeout 100 is claimed.
	tc.enqueue(req, false)

	deadline := time.Now().Add(2 * time.Second)
	for r.registry.ringCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := r.registry.ringCount(); got != 0 {
		t.Fatalf("cancel goroutine last-ref deadlock: ringCount = %d after 2s, want 0", got)
	}
}

// TestArmTimeoutConcurrentDestroyNoPanic stresses armTimeout and
// armLinkTimeout against concurrent count-fire, cancel, TIMEOUT_REMOVE,
// TIMEOUT_UPDATE, and Ring.Release to ensure ktime.SampledTimer.Set never
// races with Destroy and panics.
func TestArmTimeoutConcurrentDestroyNoPanic(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-arm-destroy-race")
	for round := range 200 {
		params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
		ringFD, err := New(ctx, 32, &params)
		if err != nil {
			t.Fatalf("round %d: New: %v", round, err)
		}
		r, _ := FromFile(ringFD)
		attachTestClocks(r)
		g := mapGuestRingView(t, ctx, ringFD, params)

		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		r.mu.Lock()
		seq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()

		treq := &Request{
			SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 500},
			ring:      r,
			desc:      opTable[linux.IORING_OP_TIMEOUT],
			submitSeq: seq,
		}
		treq.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(50 * time.Millisecond), Count: 1})
		treq.state.Store(reqIssuing)
		treq.seqAccounted.Store(1)
		if !r.registerInflight(treq) {
			t.Fatalf("registerInflight failed")
		}

		// Also prepare a LINK_TIMEOUT racing armLinkTimeout against its
		// master's completion, which disarms it, and Release.
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve master: %v", err)
		}
		r.mu.Lock()
		masterSeq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()
		master := &Request{
			SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 503},
			ring:      r,
			desc:      opTable[linux.IORING_OP_NOP],
			submitSeq: masterSeq,
		}
		master.state.Store(reqIssuing)
		master.seqAccounted.Store(1)
		if !r.registerInflight(master) {
			t.Fatalf("registerInflight(master) failed")
		}
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve lt: %v", err)
		}
		r.mu.Lock()
		ltSeq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()
		lt := &Request{
			SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 501},
			ring:      r,
			desc:      opTable[linux.IORING_OP_LINK_TIMEOUT],
			submitSeq: ltSeq,
		}
		lt.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(50 * time.Millisecond)})
		lt.state.Store(reqDeferred)
		lt.seqAccounted.Store(1)
		lt.linkMaster = master
		master.linkTimeout = lt

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(5)
		go func() {
			defer wg.Done()
			<-start
			treq.armTimeout(ctx)
		}()
		go func() {
			defer wg.Done()
			<-start
			r.armLinkTimeout(ctx, lt)
		}()
		go func() {
			defer wg.Done()
			<-start
			// Submit NOP to trigger count=1 fire concurrently with armTimeout.
			g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 502})
			g.storeWord(params.SqOff.Tail, 1)
			_, _ = r.submitWithContext(ctx, nil, 1)
		}()
		go func() {
			defer wg.Done()
			<-start
			// Race TIMEOUT_REMOVE and TIMEOUT_UPDATE.
			rem := &Request{ring: r}
			rem.SetArgs(&timeoutRemoveArgs{
				TargetUserData: 500,
				Flags:          linux.IORING_TIMEOUT_UPDATE,
				TS:             linux.DurationToTimespec(time.Nanosecond),
			})
			_ = issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, rem)
			_ = r.tryCancel(ctx, nil, &cancelCriteria{userData: 500})
		}()
		go func() {
			defer wg.Done()
			<-start
			if master.tryWinCompletionFromIssuing() {
				master.finalizeCollect(ctx, Result{}, true, false, nil)
			}
		}()
		close(start)
		wg.Wait()

		ringFD.DecRef(ctx)
	}
}

// TestTaskExitDoesNotWriteReleasedRingMemory verifies that cancelling/closing
// a ring with queued task work removes the stale entry from taskCtx and that a
// released ring never writes IORING_SQ_TASKRUN into a freed MemoryFile range.
func TestTaskExitDoesNotWriteReleasedRingMemory(t *testing.T) {
	ctx, k, mf, _ := newTestEnv(t, "iouring-released-mem-guard")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(ringFD)
	ringsFR := r.mem.ringsMappable.fr
	flagsOff := r.mem.sqOff.Flags

	tc := newTaskCtx(nil, r.registry)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer evFile.DecRef(ctx)
	evFile.IncRef()

	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 600},
		ring:         r,
		desc:         opTable[linux.IORING_OP_NOP],
		file:         evFile,
		submitSeq:    seq,
		ownerTaskCtx: tc,
	}
	req.seqAccounted.Store(1)
	req.state.Store(reqQueued)
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}

	// Simulate an enqueued DEFER_TASKRUN entry in tc.deferred.
	tc.mu.Lock()
	r.incPendingTaskWork()
	tc.pushDeferredLocked(req)
	tc.mu.Unlock()

	// Release the ring (cancelling req and freeing ringsFR back to mf).
	ringFD.DecRef(ctx)

	// Re-allocate pages from mf and fill them with 0xffffffff, simulating
	// another guest process reusing the freed page.
	reusedFR, err := mf.Allocate(ringsFR.Length(), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	defer mf.DecRef(reusedFR)
	reusedSeq, err := mf.MapInternal(reusedFR, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	if reusedFR == ringsFR {
		blk := reusedSeq.Head().DropFirst(int(flagsOff)).TakeFirst(4)
		_, _ = safemem.SwapUint32(blk, 0xffffffff)
	}

	// Simulate onTaskExit draining tc and calling decPendingTaskWork.
	drained := tc.markExitedAndDrain()
	for _, dreq := range drained {
		dreq.ring.decPendingTaskWork()
	}

	if len(drained) != 0 {
		t.Errorf("tc still held %d stale entries after ring Release, want 0", len(drained))
	}
	if reusedFR == ringsFR {
		blk := reusedSeq.Head().DropFirst(int(flagsOff)).TakeFirst(4)
		got, _ := safemem.LoadUint32(blk)
		if got != 0xffffffff {
			t.Fatalf("freed ring page corrupted from 0xffffffff to %#x", got)
		}
	}
}

// TestDeferTaskrunCancelBoundsTaskCtx verifies that cancelling armed/woken
// requests on a DEFER_TASKRUN ring without calling GETEVENTS removes them from
// tc.deferred so tc.deferred returns to 0.
func TestDeferTaskrunCancelBoundsTaskCtx(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-defer-cancel-bound")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN,
	}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)

	tc := newTaskCtx(nil, r.registry)
	for i := range 32 {
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
		r.mu.Lock()
		seq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()

		req := &Request{
			SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: uint64(700 + i)},
			ring:         r,
			desc:         opTable[linux.IORING_OP_NOP],
			submitSeq:    seq,
			ownerTaskCtx: tc,
		}
		req.seqAccounted.Store(1)
		req.state.Store(reqQueued)
		if !r.registerInflight(req) {
			t.Fatalf("registerInflight %d failed", i)
		}

		tc.mu.Lock()
		r.incPendingTaskWork()
		tc.pushDeferredLocked(req)
		tc.mu.Unlock()

		if !req.cancel(ctx) {
			t.Fatalf("cancel %d returned false", i)
		}
	}

	tc.mu.Lock()
	gotLen := len(tc.deferred)
	tc.mu.Unlock()
	if gotLen != 0 {
		t.Fatalf("len(tc.deferred) = %d after 32 cancels, want 0", gotLen)
	}
}

// TestTimeoutUpdateOneNanosecondNotLost verifies that updating an armed timeout
// to 1ns via IORING_TIMEOUT_UPDATE never loses a synchronous expiry before
// tryWaitFromIssuing publishes reqWaiting.
func TestTimeoutUpdateOneNanosecondNotLost(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-1ns-timeout-update")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, ringFD, params)

	for i := range 50 {
		ud := uint64(800 + i)
		_ = armTestTimeout(t, r, ud, 30*time.Second, 0, 0)
		upd := &Request{ring: r}
		upd.SetArgs(&timeoutRemoveArgs{
			TargetUserData: ud,
			Flags:          linux.IORING_TIMEOUT_UPDATE,
			TS:             linux.Timespec{Nsec: 1},
		})
		res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, upd)
		if res.Err != nil {
			t.Fatalf("iter %d: update 1ns err = %v", i, res.Err)
		}
		cqes := waitForCQEs(t, r, g, 1, 500*time.Millisecond)
		if len(cqes) != 1 || cqes[0].UserData != ud || cqes[0].Res != -int32(linuxerr.ETIME.Errno()) {
			t.Fatalf("iter %d: got %+v, want ud=%d -ETIME", i, cqes, ud)
		}
	}
}

// TestMaxInflightAndCountTimeoutsReleaseScale verifies O(1)/O(log n)
// removal on r.inflight and r.countTimeouts under the maximum inflight cap.
func TestMaxInflightAndCountTimeoutsReleaseScale(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-max-inflight-scale")
	const nReqs = 65536
	if err := SetLimits(k, Limits{MaxInflight: nReqs + 64}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 32, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(ringFD)
	attachTestClocks(r)

	// Populate 65,536 inflight requests (half armed regular requests, half
	// count timeouts) directly without spawning 65k timers so we measure the
	// data-structure complexity cleanly.
	for i := range nReqs {
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
		r.mu.Lock()
		seq, _, _ := r.assignChainSeqsLocked(1, false)
		req := &Request{
			SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: uint64(i + 1)},
			ring:      r,
			desc:      opTable[linux.IORING_OP_NOP],
			submitSeq: seq,
		}
		req.state.Store(reqArmed)
		req.seqAccounted.Store(1)
		if i%2 == 0 {
			req.SQE.Opcode = linux.IORING_OP_TIMEOUT
			req.state.Store(reqWaiting)
			req.timeout = &timeoutState{
				hasCount:  true,
				targetSeq: uint64(nReqs*2 + i),
			}
			r.insertTimeoutLocked(req)
		}
		if !r.registerInflightLocked(req) {
			r.mu.Unlock()
			t.Fatalf("registerInflight %d failed", i)
		}
		r.mu.Unlock()
	}

	r.mu.Lock()
	for i, req := range r.inflight {
		if req.inflightSlot != i+1 {
			r.mu.Unlock()
			t.Fatalf("inflight[%d].inflightSlot = %d, want %d", i, req.inflightSlot, i+1)
		}
	}
	for i, req := range r.countTimeouts {
		if req.countHeapSlot != i+1 {
			r.mu.Unlock()
			t.Fatalf("countTimeouts[%d].countHeapSlot = %d, want %d", i, req.countHeapSlot, i+1)
		}
		if i > 0 {
			parent := r.countTimeouts[(i-1)/2]
			if parent.timeout.targetSeq > req.timeout.targetSeq {
				r.mu.Unlock()
				t.Fatalf("countTimeouts min-heap violated at %d: parent %d > child %d", i, parent.timeout.targetSeq, req.timeout.targetSeq)
			}
		}
	}
	r.mu.Unlock()

	// The bound separates linear from quadratic release. A linear release
	// takes about 0.4 s under -race on an idle host and up to about 2 s
	// under parallel stress. A quadratic release of 65,536 requests takes
	// about 4.3 billion steps, which exceeds 5 s.
	start := time.Now()
	ringFD.DecRef(ctx)
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("Ring.Release of %d inflight+count timeouts took %v (> 5s)", nReqs, elapsed)
	}
}
