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
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	gvisorctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestRestorePreservesExecRevocation(t *testing.T) {
	tc := &taskCtx{}
	tc.execGen.Store(4)
	before := &Request{ownerTaskCtx: tc, submitExecGen: 2}
	current := &Request{ownerTaskCtx: tc, submitExecGen: 4}
	tc.pending = []*Request{before, current}
	var buf bytes.Buffer
	ctx := context.Background()
	if _, err := state.Save(ctx, &buf, tc); err != nil {
		t.Fatal(err)
	}
	var restored taskCtx
	if _, err := state.Load(ctx, &buf, &restored); err != nil {
		t.Fatal(err)
	}
	r := &Ring{}
	for _, req := range restored.pending {
		req.ring = r
	}
	if err := restored.pending[0].CheckRevoked(); !linuxerr.Equals(linuxerr.ECANCELED, err) {
		t.Fatalf("pre-exec install check = %v, want ECANCELED", err)
	}
	if err := restored.pending[1].CheckRevoked(); err != nil {
		t.Fatalf("current install check: %v", err)
	}
	// Dispatch without a ring as in the worker pool tests. An open could
	// otherwise truncate a file before noticing revocation at installation.
	issued := 0
	for _, req := range restored.pending {
		req.ring = nil
		req.desc = OpDesc{Class: ClassWorker, Issue: func(*IssueContext, *Request) Result {
			issued++
			return Result{}
		}}
		req.state.Store(reqQueued)
		req.runOnWorker()
		req.ring = r
	}
	if issued != 1 || restored.pending[1].state.Load() != reqDone {
		t.Fatalf("workers issued %d requests, want only the current one", issued)
	}
	restored.execGen.Add(1)
	if err := restored.pending[1].CheckRevoked(); !linuxerr.Equals(linuxerr.ECANCELED, err) {
		t.Fatalf("install after another exec = %v, want ECANCELED", err)
	}
}

func TestQuiesceWaitsForRunningWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-wait")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		if err := SetLimits(k, Limits{MaxWorkers: 1}); err != nil {
			t.Fatalf("SetLimits: %v", err)
		}

		started1 := make(chan struct{})
		release1 := make(chan struct{})
		started2 := make(chan struct{})
		done2 := make(chan struct{})

		req1 := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "BLOCKING_TEST",
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					close(started1)
					<-release1
					return Result{}
				},
			},
		}
		req1.state.Store(reqQueued)
		req2 := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "QUEUED_TEST",
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					close(started2)
					close(done2)
					return Result{}
				},
			},
		}
		req2.state.Store(reqQueued)

		r.submitWorker(req1)
		r.submitWorker(req2)
		<-started1
		synctest.Wait()

		quiesceErrCh := make(chan error, 1)
		go func() {
			quiesceErrCh <- QuiesceForSave(context.Background(), k, 5*time.Second)
		}()
		synctest.Wait()

		select {
		case err := <-quiesceErrCh:
			t.Fatalf("QuiesceForSave returned early while worker was running: %v", err)
		default:
		}

		close(release1)
		synctest.Wait()

		if err := <-quiesceErrCh; err != nil {
			t.Fatalf("QuiesceForSave = %v, want nil", err)
		}
		// Queued req2 must stay queued (not started while gate is closed) and
		// carry a FIFO workerQueueSeq tag for C-7.
		select {
		case <-started2:
			t.Fatal("queued worker started while dispatch gate was closed")
		default:
		}
		if req2.workerQueueSeq != 1 {
			t.Fatalf("req2.workerQueueSeq = %d, want 1", req2.workerQueueSeq)
		}

		ResumeAfterSave(k)
		<-done2
		if req2.workerQueueSeq != 0 {
			t.Fatalf("req2.workerQueueSeq after ResumeAfterSave = %d, want 0", req2.workerQueueSeq)
		}
	})
}

func TestQuiesceTimesOutWithErrBusyAndRollbacks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-busy")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		started := make(chan struct{})
		release := make(chan struct{})
		finished := make(chan struct{})

		// Non-restartable worker simulating a non-interruptible host call.
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "UNINTERRUPTIBLE_TEST",
				Class: ClassWorker,
				Issue: func(*IssueContext, *Request) Result {
					close(started)
					<-release
					close(finished)
					return Result{}
				},
			},
		}
		req.state.Store(reqQueued)
		r.submitWorker(req)
		<-started

		err = QuiesceForSave(context.Background(), k, 50*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave = %v, want ErrBusy", err)
		}
		if r.registry.isQuiescing() {
			t.Fatal("registry.quiescing remained set after ErrBusy rollback")
		}
		if r.registry.workers.isGateClosed() {
			t.Fatal("workerPool gate remained closed after ErrBusy rollback")
		}

		// Context cancellation during quiesce also rolls back cleanly.
		cancelCtx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()
		err = QuiesceForSave(cancelCtx, k, 5*time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("QuiesceForSave(canceled) = %v, want context.Canceled", err)
		}
		if r.registry.isQuiescing() || r.registry.workers.isGateClosed() {
			t.Fatal("state remained quiesced after context cancellation rollback")
		}

		// Release the blocked worker; a subsequent quiesce must succeed.
		close(release)
		<-finished
		synctest.Wait()

		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("second QuiesceForSave after worker exit = %v, want nil", err)
		}
		ResumeAfterSave(k)
	})
}

func TestQuiesceInterruptsAndRequeuesRestartableWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-requeue")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		var attempts atomic.Int32
		firstEntered := make(chan struct{})
		secondDone := make(chan struct{})
		fifoReady := make(chan struct{})

		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "RESTARTABLE_FIFO_OPEN",
				Class: ClassWorker,
				Caps:  OpCapCheckpointRestartable,
				Issue: func(ic *IssueContext, _ *Request) Result {
					n := attempts.Add(1)
					if n == 1 {
						close(firstEntered)
					}
					if err := ic.Ctx.Block(fifoReady); err != nil {
						return Result{Err: err}
					}
					close(secondDone)
					return Result{Res: 7}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-firstEntered

		// QuiesceForSave must interrupt and requeue the restart-safe worker
		// instead of blocking or returning ErrBusy (C-1).
		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("QuiesceForSave(restartable) = %v, want nil", err)
		}
		if st := req.state.Load(); st != reqQueued {
			t.Fatalf("req.state after quiesce = %d, want reqQueued (%d)", st, reqQueued)
		}
		if req.workerQueueSeq != 1 {
			t.Fatalf("req.workerQueueSeq = %d, want 1", req.workerQueueSeq)
		}

		// Re-opening after save restarts the request, which now succeeds.
		close(fifoReady)
		ResumeAfterSave(k)
		<-secondDone
		synctest.Wait()

		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state after completion = %d, want reqDone (%d)", st, reqDone)
		}
	})
}

func TestQuiescePartialProgressRestartableWorkerCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-partial")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		entered := make(chan struct{})
		var completedRes atomic.Int32

		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "RESTARTABLE_PARTIAL_RW",
				Class: ClassWorker,
				Caps:  OpCapCheckpointRestartable,
				Issue: func(ic *IssueContext, _ *Request) Result {
					close(entered)
					// Simulate partial transfer (12 bytes) before blocking.
					never := make(chan struct{})
					_ = ic.Ctx.Block(never)
					completedRes.Store(12)
					return Result{Res: 12}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-entered

		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("QuiesceForSave(partial) = %v, want nil", err)
		}
		if got := completedRes.Load(); got != 12 {
			t.Fatalf("completedRes = %d, want 12", got)
		}
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state = %d, want reqDone (%d) (partial progress must complete, not requeue)", st, reqDone)
		}
		ResumeAfterSave(k)
	})
}

func TestQuiesceRejectsUnsavableWaitersAndUncommittedPbuf(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-guards")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	// 1. Leftover channel waiter in syncCancelQueue fails quiesce cleanly (C-4).
	entry, _ := waiter.NewChannelEntry(waiter.ReadableEvents)
	r.syncCancelQueue.EventRegister(&entry)
	if err := QuiesceForSave(context.Background(), k, time.Second); !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave(syncCancelQueue non-empty) = %v, want ErrBusy", err)
	}
	r.syncCancelQueue.EventUnregister(&entry)

	// 2. Unsavable CQ waiter counter fails quiesce cleanly (C-4).
	r.unsavableCQWaiters.Add(1)
	if err := QuiesceForSave(context.Background(), k, time.Second); !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave(unsavableCQWaiters=1) = %v, want ErrBusy", err)
	}
	r.unsavableCQWaiters.Add(-1)

	// 3. Worker block waiter counter fails quiesce cleanly (C-4).
	r.registry.workerBlockWaiters.Add(1)
	if err := QuiesceForSave(context.Background(), k, time.Second); !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave(workerBlockWaiters=1) = %v, want ErrBusy", err)
	}
	r.registry.workerBlockWaiters.Add(-1)

	// 4. Uncommitted selectedPbuf on a parked request fails quiesce cleanly (C-5).
	parked := &Request{ring: r, pbuf: selectedPbuf{active: true}}
	parked.state.Store(reqArmed)
	if !r.registerInflight(parked) {
		t.Fatal("registerInflight failed")
	}
	if err := QuiesceForSave(context.Background(), k, time.Second); !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave(active pbuf) = %v, want ErrBusy", err)
	}
	parked.pbuf.active = false
	r.mu.Lock()
	if r.removeInflightLocked(parked) {
		r.inflightWG.Done()
		r.decTeardownRef()
	}
	r.mu.Unlock()

	if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave(clean) = %v, want nil", err)
	}
	ResumeAfterSave(k)
}

type fakeFutexTarget struct {
	gvisorctx.Context
	mu  sync.Mutex
	val uint32
}

func (f *fakeFutexTarget) SwapUint32(_ hostarch.Addr, n uint32) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.val
	f.val = n
	return old, nil
}

func (f *fakeFutexTarget) CompareAndSwapUint32(_ hostarch.Addr, old, n uint32) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur := f.val
	if cur == old {
		f.val = n
	}
	return cur, nil
}

func (f *fakeFutexTarget) LoadUint32(_ hostarch.Addr) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.val, nil
}

func (f *fakeFutexTarget) GetSharedKey(addr hostarch.Addr) (futex.Key, error) {
	return futex.Key{Kind: futex.KindSharedPrivate, Offset: uint64(addr)}, nil
}

// TestQuiescePreservesDeliveredFutexWake races FUTEX_WAKE against
// QuiesceForSave in a tight loop and verifies that every delivered wake
// produces a CQE rather than being turned into a re-wait (M-3, Required Test 2).
func TestQuiescePreservesDeliveredFutexWake(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-futex-race")
	var params linux.IOUringParams
	rfd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	view := mapGuestRingView(t, ctx, rfd, params)
	popCQE := func() (linux.IOUringCqe, bool) {
		head := view.loadWord(params.CqOff.Head)
		tail := view.loadWord(params.CqOff.Tail)
		if head == tail {
			return linux.IOUringCqe{}, false
		}
		mask := view.loadWord(params.CqOff.RingMask)
		cqe := view.readCQE(head & mask)
		view.storeWord(params.CqOff.Head, head+1)
		return cqe, true
	}

	fm := futex.NewManager()
	target := &fakeFutexTarget{Context: ctx, val: 42}
	const addr hostarch.Addr = 0x1000

	for iter := range 64 {
		ud := uint64(1000 + iter)
		req := &Request{
			SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: ud},
			ring: r,
			desc: OpDesc{
				Name:  "FUTEX_WAIT",
				Class: ClassWait,
				Issue: func(ic *IssueContext, rq *Request) Result {
					w := futex.NewWaiter()
					if err := fm.WaitPrepare(w, target, addr, true, 42, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
						if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
							return Result{Res: 0}
						}
						return Result{Err: err}
					}
					return rq.ParkFutexWait(ic.Ctx, false, fm, target, []*futex.Waiter{w}, false)
				},
			},
		}
		req.state.Store(reqIssuing)
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("iter %d tryReserveInflight: %v", iter, err)
		}
		if !r.registerInflight(req) {
			t.Fatalf("iter %d registerInflight failed", iter)
		}
		w := futex.NewWaiter()
		if err := fm.WaitPrepare(w, target, addr, true, 42, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("iter %d WaitPrepare: %v", iter, err)
		}
		res := req.ParkFutexWait(ctx, false, fm, target, []*futex.Waiter{w}, false)
		if !res.Parked {
			t.Fatalf("iter %d ParkFutexWait not parked", iter)
		}

		// Race Wake against QuiesceForSave.
		wokenCh := make(chan int, 1)
		go func() {
			n, _ := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1)
			wokenCh <- n
		}()
		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("iter %d QuiesceForSave: %v", iter, err)
		}
		wokenCount := <-wokenCh

		if wokenCount == 1 {
			// Wake was delivered before waiter unqueued: req MUST have
			// completed with Res=0 rather than pausing for re-wait.
			if req.futexPaused {
				t.Fatalf("iter %d: delivered FUTEX_WAKE was lost and converted to futexPaused", iter)
			}
			cqe, ok := popCQE()
			if !ok || cqe.UserData != ud || cqe.Res != 0 {
				t.Fatalf("iter %d: after wokenCount=1, popCQE=(%+v, %v), want ud=%d res=0", iter, cqe, ok, ud)
			}
			ResumeAfterSave(k)
		} else {
			// Quiesce unqueued before Wake ran: req MUST be futexPaused with
			// no CQE yet, and ResumeAfterSave re-arms it so a subsequent Wake
			// completes it.
			if !req.futexPaused {
				t.Fatalf("iter %d: wokenCount=0 but futexPaused=false", iter)
			}
			if cqe, ok := popCQE(); ok {
				t.Fatalf("iter %d: unexpected CQE %+v when wokenCount=0", iter, cqe)
			}
			ResumeAfterSave(k)
			// ResumeAfterSave re-arms paused waits on laneDrop.
			r.registry.pool.waitIdle(blocker{})
			n, err := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1)
			if err != nil || n != 1 {
				t.Fatalf("iter %d: post-resume Wake = (%d, %v), want (1, nil)", iter, n, err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				if cqe, ok := popCQE(); ok {
					if cqe.UserData != ud || cqe.Res != 0 {
						t.Fatalf("iter %d: post-resume CQE = %+v, want ud=%d res=0", iter, cqe, ud)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("iter %d: timed out waiting for post-resume futex CQE", iter)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
}

// TestRegistryStateFieldsPreM13Compatible guards C-7: Registry.StateFields
// must stay wire-compatible with pre-M13 checkpoint bundles where io_uring was
// disabled, and Registry must round-trip cleanly through state.Save/Load.
func TestRegistryStateFieldsPreM13Compatible(t *testing.T) {
	want := []string{
		"limits",
		"rings",
		"ringSet",
		"inflight",
		"fixedFiles",
		"personalities",
		"pbufGroups",
		"pbufLegacyBuffers",
		"pbufRingEntries",
		"registeredBufferBytes",
		"prepCopyBytes",
		"fixedBuffers",
		"fixedBufLockedByUID",
		"sqPollRings",
		"tasks",
	}
	var reg Registry
	got := reg.StateFields()
	if !slices.Equal(got, want) {
		t.Fatalf("Registry.StateFields() = %v, want pre-M13 layout %v", got, want)
	}

	orig := newRegistry()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, orig); err != nil {
		t.Fatalf("state.Save(Registry): %v", err)
	}
	var loaded Registry
	if _, err := state.Load(context.Background(), &buf, &loaded); err != nil {
		t.Fatalf("state.Load(Registry): %v", err)
	}
	orig.mu.Lock()
	wantLimits := orig.limits
	orig.mu.Unlock()
	loaded.mu.Lock()
	gotLimits := loaded.limits
	loaded.mu.Unlock()
	if gotLimits != wantLimits {
		t.Fatalf("loaded.limits = %+v, want %+v", gotLimits, wantLimits)
	}
	if !loaded.isQuiescing() || loaded.workers == nil || !loaded.workers.isGateClosed() {
		t.Fatalf("loaded Registry did not enter gated quiesced state awaiting restore resume")
	}
}

// TestRejectPreM13RegistryWireFixture verifies D-4 / C-7 against a real
// state.Save(Registry) wire image generated at pre-M13 commit 7ffda0ee.
// Because pkg/state hashes every registered savable type in the binary into
// schemaFingerprint(), a pre-M13 state image cannot be restored by this build
// and fails cleanly with an explicit type-fingerprint mismatch error rather
// than panicking or silently corrupting state.
func TestRejectPreM13RegistryWireFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "registry_7ffda0ee.state"))
	if err != nil {
		t.Fatalf("read pre-M13 fixture: %v", err)
	}
	var loaded Registry
	_, err = state.Load(context.Background(), bytes.NewReader(raw), &loaded)
	if err == nil || !strings.Contains(err.Error(), "saved by a binary with different types (fingerprint ") {
		t.Fatalf("state.Load(pre-M13 7ffda0ee Registry fixture) = %v, want explicit schemaFingerprint mismatch error", err)
	}
}

// TestRestoreTighterLimitsBlocksNewAllocationsWithoutUnderflow verifies C-6:
// applying tighter limits than saved usage succeeds without refusing restore,
// blocks new allocations until usage drops below the cap, and never underflows.
func TestRestoreTighterLimitsBlocksNewAllocationsWithoutUnderflow(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-tighter-limits")
	var params linux.IOUringParams
	rfd1, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New ring 1: %v", err)
	}
	rfd2, err := New(ctx, 4, &params)
	if err != nil {
		rfd1.DecRef(ctx)
		t.Fatalf("New ring 2: %v", err)
	}

	// Tighten MaxRings to 1 while 2 rings already exist.
	if err := SetLimits(k, Limits{MaxRings: 1}); err != nil {
		rfd1.DecRef(ctx)
		rfd2.DecRef(ctx)
		t.Fatalf("SetLimits(MaxRings=1): %v", err)
	}

	// Third ring allocation must be blocked with ENOMEM.
	if rfd3, err := New(ctx, 4, &params); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		if rfd3 != nil {
			rfd3.DecRef(ctx)
		}
		rfd1.DecRef(ctx)
		rfd2.DecRef(ctx)
		t.Fatalf("New ring 3 under tighter limit = %v, want ENOMEM", err)
	}

	// Closing ring 1 brings usage to 1 (still at cap 1): still blocked.
	rfd1.DecRef(ctx)
	if rfd3, err := New(ctx, 4, &params); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		if rfd3 != nil {
			rfd3.DecRef(ctx)
		}
		rfd2.DecRef(ctx)
		t.Fatalf("New ring 3 at cap 1 = %v, want ENOMEM", err)
	}

	// Closing ring 2 drops usage to 0 without underflow; new ring succeeds.
	rfd2.DecRef(ctx)
	if got := registryFor(k).ringCount(); got != 0 {
		t.Fatalf("ringCount after closing both rings = %d, want 0", got)
	}
	rfd3, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New ring after dropping below tighter limit: %v", err)
	}
	rfd3.DecRef(ctx)
	if got := registryFor(k).ringCount(); got != 0 {
		t.Fatalf("final ringCount = %d, want 0", got)
	}
}

// TestQuiesceRescansArmedRequestsOnResume verifies M-1 and M-2: every reqArmed
// request is rescanned for readiness on ResumeAfterSave even when woken == 0,
// while non-ready exited-owner survivors stay parked.
func TestQuiesceRescansArmedRequestsOnResume(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-rescan")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	tc := newTaskCtx(&kernel.Task{}, r.registry)
	tc.mu.Lock()
	tc.refs = 1
	tc.mu.Unlock()
	armed := &Request{
		ring:         r,
		ownerTaskCtx: tc,
		desc:         OpDesc{Name: "ARMED_TEST", Class: ClassPoll},
	}
	armed.state.Store(reqArmed)
	armed.markGatedWaiterRegistered()
	if !r.registerInflight(armed) {
		t.Fatal("registerInflight(armed) failed")
	}

	exitedTC := newTaskCtx(&kernel.Task{}, r.registry)
	exitedTC.mu.Lock()
	exitedTC.exited = true
	exitedTC.exitedAtomic.Store(1)
	exitedTC.refs = 1
	exitedTC.mu.Unlock()
	survivor := &Request{
		ring:         r,
		ownerTaskCtx: exitedTC,
		desc:         OpDesc{Name: "SURVIVOR_TEST", Class: ClassPoll},
	}
	survivor.state.Store(reqArmed)
	survivor.markGatedWaiterRegistered()
	if !r.registerInflight(survivor) {
		t.Fatal("registerInflight(survivor) failed")
	}

	if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	if err := verifyQuiesced(ctx, r.registry); err != nil {
		t.Fatalf("verifyQuiesced after QuiesceForSave: %v", err)
	}
	// Do not set armed.woken: M-1/M-2 must still enqueue armed on resume.
	ResumeAfterSave(k)

	if st := armed.state.Load(); st != reqQueued {
		t.Fatalf("armed.state after ResumeAfterSave = %d, want reqQueued (%d)", st, reqQueued)
	}
	tc.mu.Lock()
	deferredLen := len(tc.deferred)
	tc.mu.Unlock()
	if deferredLen != 1 {
		t.Fatalf("tc.deferred len = %d, want 1", deferredLen)
	}
	// Exited-owner survivor with woken==0 and no ready target stays reqArmed.
	if st := survivor.state.Load(); st != reqArmed {
		t.Fatalf("exited survivor.state = %d, want reqArmed (%d)", st, reqArmed)
	}

	// Clean up synthetic inflight requests so Ring.Release does not hang.
	r.mu.Lock()
	if r.removeInflightLocked(armed) {
		r.inflightWG.Done()
		r.decTeardownRef()
	}
	if r.removeInflightLocked(survivor) {
		r.inflightWG.Done()
		r.decTeardownRef()
	}
	r.mu.Unlock()
}

// TestQuiesceValidatesDeadSQPollPointers verifies M-7: dead SQPOLL pollers
// clear non-owning creatorMM, creatorFDTable, and ownerTask pointers before
// serialization.
func TestQuiesceValidatesDeadSQPollPointers(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-sqpoll-dead-ptrs")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	// Case 1: already-dead sqPoll clears creator pointers.
	liveFDT := k.NewFDTable()
	defer liveFDT.DecRef(ctx)
	sp := &sqPoll{
		ring:           r,
		stopped:        true,
		creatorFDTable: liveFDT,
	}
	sp.dead.Store(1)
	validateSQPollForSave(k.SupervisorContext(), r, sp)
	sp.mu.Lock()
	gotOwner := sp.ownerTask
	gotMM := sp.creatorMM
	gotFDT := sp.creatorFDTable
	sp.mu.Unlock()
	if gotOwner != nil || gotMM != nil || gotFDT != nil {
		t.Fatalf("dead sqPoll retained non-owning pointers: owner=%v mm=%v fdt=%v", gotOwner, gotMM, gotFDT)
	}

	// Case 2: live sqPoll pointing at a torn-down FDTable (e.g. after
	// unshare(CLONE_FILES)) clears the stale FDTable pointer without killing
	// the poller so fixed-file SQPOLL work keeps running.
	tornDownFDT := k.NewFDTable()
	tornDownFDT.DecRef(ctx)
	sp2 := &sqPoll{
		ring:           r,
		stopCh:         make(chan struct{}),
		creatorFDTable: tornDownFDT,
	}
	validateSQPollForSave(k.SupervisorContext(), r, sp2)
	if sp2.dead.Load() != 0 {
		t.Fatal("sqPoll with torn-down FDTable should remain live for fixed-file ops")
	}
	sp2.mu.Lock()
	if sp2.stopped || sp2.creatorFDTable != nil {
		sp2.mu.Unlock()
		t.Fatal("sqPoll with torn-down FDTable retained stale FDTable pointer or stopped unexpectedly")
	}
	sp2.mu.Unlock()

	// Case 3: live sqPoll pointing at a torn-down MemoryManager (users == 0)
	// is marked dead, closes SQPOLL admission, and clears non-owning pointers.
	deadMM := &mm.MemoryManager{}
	sp3 := &sqPoll{
		ring:           r,
		stopCh:         make(chan struct{}),
		creatorMM:      deadMM,
		creatorFDTable: liveFDT,
	}
	validateSQPollForSave(k.SupervisorContext(), r, sp3)
	if sp3.dead.Load() == 0 {
		t.Fatal("sqPoll with torn-down MM was not marked dead")
	}
	if r.sqPollAdmissionClosed.Load() == 0 {
		t.Fatal("dead sqPoll did not close SQPOLL admission")
	}
	sp3.mu.Lock()
	if !sp3.stopped || sp3.ownerTask != nil || sp3.creatorMM != nil || sp3.creatorFDTable != nil {
		sp3.mu.Unlock()
		t.Fatal("sqPoll with torn-down MM retained non-owning pointers or remained live")
	}
	sp3.mu.Unlock()
}

// TestPrepareAndStartAfterRestoreDerivedState verifies M-4, M-5, and C-7:
// PrepareAfterRestore rebuilds O(1) slot indices, inflightWG, pendingTaskWork,
// IORING_SQ_TASKRUN, and global workerPool FIFO order from workerQueueSeq, and
// StartAfterRestore dispatches queued workers in strict FIFO order.
func TestPrepareAndStartAfterRestoreDerivedState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-prepare-restore")
		params := linux.IOUringParams{
			Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
		}
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		if err := SetLimits(k, Limits{MaxWorkers: 1}); err != nil {
			t.Fatalf("SetLimits: %v", err)
		}
		reg := r.registry

		// Construct synthetic post-Load state:
		// 1. One deferred task-work request on a taskCtx.
		// 2. Two queued worker requests stored out-of-order in r.inflight with
		//    workerQueueSeq = 2 and workerQueueSeq = 1.
		var orderMu sync.Mutex
		var execOrder []int
		allDone := make(chan struct{})

		makeWorkerReq := func(id int, seq uint64) *Request {
			req := &Request{
				ring:           r,
				skipSuccess:    true,
				workerQueueSeq: seq,
				desc: OpDesc{
					Name:  "FIFO_TEST",
					Class: ClassWorker,
					Issue: func(*IssueContext, *Request) Result {
						orderMu.Lock()
						execOrder = append(execOrder, id)
						done := len(execOrder) == 2
						orderMu.Unlock()
						if done {
							close(allDone)
						}
						return Result{}
					},
				},
			}
			req.state.Store(reqQueued)
			return req
		}

		reqSecond := makeWorkerReq(2, 2)
		reqFirst := makeWorkerReq(1, 1)
		reqDeferred := &Request{ring: r, desc: OpDesc{Name: "DEFERRED_TW"}}
		reqDeferred.state.Store(reqQueued)

		tc := newTaskCtx(nil, reg)
		tc.mu.Lock()
		tc.deferred = []*Request{reqDeferred}
		tc.refs = 1
		tc.mu.Unlock()
		reg.mu.Lock()
		reg.tasks[nil] = tc
		reg.mu.Unlock()

		// Simulate state just after state.Load: nosave fields are zeroed,
		// worker gate is closed, and inflightWG counter is 0.
		r.mu.Lock()
		r.inflight = []*Request{reqSecond, reqFirst, reqDeferred}
		r.mu.Unlock()
		r.taskrunMu.Lock()
		r.pendingTaskWork = 0
		r.mem.andNotSQFlags(linux.IORING_SQ_TASKRUN)
		r.taskrunMu.Unlock()
		reg.cbState.Store(cbQuiescingBit)
		reg.restoredPending.Store(1)
		reg.workers.closeGate()

		if err := PrepareAfterRestore(context.Background(), k); err != nil {
			t.Fatalf("PrepareAfterRestore: %v", err)
		}

		// Verify M-5 derived pendingTaskWork and IORING_SQ_TASKRUN.
		r.taskrunMu.Lock()
		gotPending := r.pendingTaskWork
		r.taskrunMu.Unlock()
		if gotPending != 1 {
			t.Fatalf("pendingTaskWork = %d, want 1", gotPending)
		}
		if r.mem.loadHeaderWord(r.mem.sqOff.Flags)&linux.IORING_SQ_TASKRUN == 0 {
			t.Fatal("IORING_SQ_TASKRUN not set after PrepareAfterRestore")
		}
		// Verify M-4 slot indices rebuilt.
		if reqSecond.inflightSlot != 1 || reqFirst.inflightSlot != 2 || reqDeferred.inflightSlot != 3 {
			t.Fatalf("inflightSlots = (%d,%d,%d), want (1,2,3)", reqSecond.inflightSlot, reqFirst.inflightSlot, reqDeferred.inflightSlot)
		}
		if reqDeferred.twQueueKind != twQueueDeferred || reqDeferred.twSlot != 1 {
			t.Fatalf("reqDeferred taskwork slot = (%d,%d), want (%d,1)", reqDeferred.twQueueKind, reqDeferred.twSlot, twQueueDeferred)
		}
		if reqFirst.workerQueueSeq != 0 || reqSecond.workerQueueSeq != 0 {
			t.Fatalf("workerQueueSeq not cleared after restore: (%d,%d)", reqFirst.workerQueueSeq, reqSecond.workerQueueSeq)
		}

		if err := StartAfterRestore(context.Background(), k); err != nil {
			t.Fatalf("StartAfterRestore: %v", err)
		}
		<-allDone
		synctest.Wait()

		orderMu.Lock()
		gotOrder := slices.Clone(execOrder)
		orderMu.Unlock()
		if !slices.Equal(gotOrder, []int{1, 2}) {
			t.Fatalf("restored worker FIFO order = %v, want [1 2]", gotOrder)
		}

		// Remove synthetic reqDeferred so Ring.Release completes cleanly.
		r.mu.Lock()
		if r.removeInflightLocked(reqDeferred) {
			r.inflightWG.Done()
			r.decTeardownRef()
		}
		r.mu.Unlock()
		reg.mu.Lock()
		delete(reg.tasks, nil)
		reg.mu.Unlock()
	})
}

// TestStateSaveRoundTripCoreTypes verifies that core io_uring structures
// including ringMem offsets, timeoutArgs, timeoutRemoveArgs, pollArgs,
// cancelArgs, and waitRestartBlock serialize and deserialize cleanly via
// pkg/state without missing SaverLoader implementations.
func TestStateSaveRoundTripCoreTypes(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-state-roundtrip")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)

	// Round-trip ringMem (verifies sqOff/cqOff are rebuilt via restoreOffsets).
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &r.mem); err != nil {
		t.Fatalf("state.Save(ringMem): %v", err)
	}
	var loadedMem ringMem
	if _, err := state.Load(context.Background(), &buf, &loadedMem); err != nil {
		t.Fatalf("state.Load(ringMem): %v", err)
	}
	loadedMem.restoreOffsets()
	if loadedMem.sqOff != r.mem.sqOff || loadedMem.cqOff != r.mem.cqOff {
		t.Fatalf("restored offsets = (%+v, %+v), want (%+v, %+v)", loadedMem.sqOff, loadedMem.cqOff, r.mem.sqOff, r.mem.cqOff)
	}

	// Round-trip timeoutArgs, timeoutRemoveArgs, pollArgs, cancelArgs, WaitSpec.
	origTA := &timeoutArgs{TS: linux.Timespec{Sec: 3, Nsec: 456}, Flags: linux.IORING_TIMEOUT_ABS, Count: 2}
	buf.Reset()
	if _, err := state.Save(context.Background(), &buf, origTA); err != nil {
		t.Fatalf("state.Save(timeoutArgs): %v", err)
	}
	var loadedTA timeoutArgs
	if _, err := state.Load(context.Background(), &buf, &loadedTA); err != nil {
		t.Fatalf("state.Load(timeoutArgs): %v", err)
	}
	if loadedTA != *origTA {
		t.Fatalf("loaded timeoutArgs = %+v, want %+v", loadedTA, *origTA)
	}

	origTRA := &timeoutRemoveArgs{TargetUserData: 99, Flags: linux.IORING_TIMEOUT_UPDATE, TS: linux.Timespec{Sec: 7, Nsec: 89}}
	buf.Reset()
	if _, err := state.Save(context.Background(), &buf, origTRA); err != nil {
		t.Fatalf("state.Save(timeoutRemoveArgs): %v", err)
	}
	var loadedTRA timeoutRemoveArgs
	if _, err := state.Load(context.Background(), &buf, &loadedTRA); err != nil {
		t.Fatalf("state.Load(timeoutRemoveArgs): %v", err)
	}
	if loadedTRA != *origTRA {
		t.Fatalf("loaded timeoutRemoveArgs = %+v, want %+v", loadedTRA, *origTRA)
	}

	origPA := &pollArgs{
		rawEvents:     linux.POLLIN | linux.POLLOUT,
		pollMask:      waiter.ReadableEvents | waiter.WritableEvents,
		multishot:     true,
		edgeTriggered: true,
		armed:         true,
		readyMask:     atomicbitops.FromUint64(uint64(waiter.EventIn | waiter.EventOut)),
	}
	buf.Reset()
	if _, err := state.Save(context.Background(), &buf, origPA); err != nil {
		t.Fatalf("state.Save(pollArgs): %v", err)
	}
	var loadedPA pollArgs
	if _, err := state.Load(context.Background(), &buf, &loadedPA); err != nil {
		t.Fatalf("state.Load(pollArgs): %v", err)
	}
	if loadedPA.rawEvents != origPA.rawEvents ||
		loadedPA.pollMask != origPA.pollMask ||
		loadedPA.multishot != origPA.multishot ||
		loadedPA.edgeTriggered != origPA.edgeTriggered ||
		loadedPA.exclusive != origPA.exclusive ||
		loadedPA.armed != origPA.armed ||
		loadedPA.readyMask.Load() != origPA.readyMask.Load() ||
		loadedPA.targetRing != origPA.targetRing {
		t.Fatalf("loaded pollArgs mismatch: got rawEvents=%#x pollMask=%#x multishot=%v edge=%v excl=%v armed=%v readyMask=%#x targetRing=%p, want rawEvents=%#x pollMask=%#x multishot=%v edge=%v excl=%v armed=%v readyMask=%#x targetRing=%p",
			loadedPA.rawEvents, loadedPA.pollMask, loadedPA.multishot, loadedPA.edgeTriggered, loadedPA.exclusive, loadedPA.armed, loadedPA.readyMask.Load(), loadedPA.targetRing,
			origPA.rawEvents, origPA.pollMask, origPA.multishot, origPA.edgeTriggered, origPA.exclusive, origPA.armed, origPA.readyMask.Load(), origPA.targetRing)
	}

	origAcct := &ringAccount{limited: true, uid: auth.KUID(1000)}
	buf.Reset()
	if _, err := state.Save(context.Background(), &buf, origAcct); err != nil {
		t.Fatalf("state.Save(ringAccount): %v", err)
	}
	var loadedAcct ringAccount
	if _, err := state.Load(context.Background(), &buf, &loadedAcct); err != nil {
		t.Fatalf("state.Load(ringAccount): %v", err)
	}
	if loadedAcct != *origAcct {
		t.Fatalf("loaded ringAccount = %+v, want %+v", loadedAcct, *origAcct)
	}
}

// TestQuiesceStressConcurrentTimersPollsFutexesWorkers hammers QuiesceForSave
// and ResumeAfterSave in a loop against concurrent timer expiries, foreign
// pollCallback.NotifyEvent wakes, FUTEX_WAKE races, and ClassWorker
// completions, asserting liveEngineGoroutines() == 0 after every quiesce.
func TestQuiesceStressConcurrentTimersPollsFutexesWorkers(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-quiesce-stress")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	rfd, err := New(ctx, 32, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	attachTestClocks(r)
	reg := r.registry

	fm := futex.NewManager()
	target := &fakeFutexTarget{Context: ctx, val: 1}
	const addr hostarch.Addr = 0x2000

	tc := newTaskCtx(&kernel.Task{}, reg)
	tc.mu.Lock()
	tc.refs = 1
	tc.mu.Unlock()

	for iter := range 32 {
		// 1. Short timer racing quiesce.
		treq := &Request{
			SQE:         linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: uint64(10000 + iter)},
			ring:        r,
			skipSuccess: true,
			desc:        OpDesc{Name: "TIMEOUT", Class: ClassWait},
		}
		treq.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(time.Millisecond)})
		treq.state.Store(reqIssuing)
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("iter %d reserve timeout: %v", iter, err)
		}
		if !r.registerInflight(treq) {
			t.Fatalf("iter %d register timeout failed", iter)
		}
		treq.armTimeout(ctx)

		// 2. Armed poll request hammered by a foreign NotifyEvent goroutine.
		preq := &Request{
			SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: uint64(20000 + iter)},
			ring:         r,
			ownerTaskCtx: tc,
			desc:         OpDesc{Name: "POLL_ADD", Class: ClassPoll},
		}
		preq.waitCB.req = preq
		preq.state.Store(reqArmed)
		preq.markGatedWaiterRegistered()
		if !r.registerInflight(preq) {
			t.Fatalf("iter %d register poll failed", iter)
		}
		pollDone := make(chan struct{})
		go func() {
			defer close(pollDone)
			preq.waitCB.NotifyEvent(waiter.ReadableEvents)
		}()

		// 3. Futex waiter racing FUTEX_WAKE.
		freq := &Request{
			SQE:         linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: uint64(30000 + iter)},
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "FUTEX_WAIT",
				Class: ClassWait,
				Issue: func(ic *IssueContext, rq *Request) Result {
					w := futex.NewWaiter()
					if err := fm.WaitPrepare(w, target, addr, true, 1, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
						return Result{Res: 0}
					}
					return rq.ParkFutexWait(ic.Ctx, false, fm, target, []*futex.Waiter{w}, false)
				},
			},
		}
		freq.state.Store(reqIssuing)
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("iter %d reserve futex: %v", iter, err)
		}
		if !r.registerInflight(freq) {
			t.Fatalf("iter %d register futex failed", iter)
		}
		w := futex.NewWaiter()
		if err := fm.WaitPrepare(w, target, addr, true, 1, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("iter %d WaitPrepare: %v", iter, err)
		}
		freq.ParkFutexWait(ctx, false, fm, target, []*futex.Waiter{w}, false)
		wakeDone := make(chan struct{})
		go func() {
			defer close(wakeDone)
			_, _ = fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1)
		}()

		// 4. Short ClassWorker completion racing quiesce.
		wreq := &Request{
			SQE:         linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(40000 + iter)},
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "WORKER_STRESS",
				Class: ClassWorker,
				Caps:  OpCapCheckpointRestartable,
				Issue: func(ic *IssueContext, _ *Request) Result {
					time.Sleep(500 * time.Microsecond)
					return Result{Res: 0}
				},
			},
		}
		wreq.state.Store(reqIssuing)
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("iter %d reserve worker: %v", iter, err)
		}
		if !r.registerInflight(wreq) {
			t.Fatalf("iter %d register worker failed", iter)
		}
		wreq.dispatchWorker(ctx)

		// Quiesce concurrently against all four event sources.
		if err := QuiesceForSave(context.Background(), k, 2*time.Second); err != nil {
			t.Fatalf("iter %d QuiesceForSave: %v", iter, err)
		}
		if err := verifyQuiesced(ctx, reg); err != nil {
			t.Fatalf("iter %d verifyQuiesced: %v", iter, err)
		}
		if live := reg.liveEngineGoroutines(); live != 0 {
			t.Fatalf("iter %d: liveEngineGoroutines = %d after QuiesceForSave returned nil, want 0", iter, live)
		}
		<-pollDone
		<-wakeDone

		ResumeAfterSave(k)

		// Cancel synthetic inflight requests and drain deferred queue so next
		// iteration starts cleanly.
		treq.cancel(ctx)
		freq.cancel(ctx)
		preq.unregisterWaiterOnce()
		r.mu.Lock()
		if r.removeInflightLocked(preq) {
			r.inflightWG.Done()
			r.decTeardownRef()
		}
		r.mu.Unlock()
		tc.mu.Lock()
		for _, rq := range tc.deferred {
			rq.twQueueKind = twQueueNone
			rq.twSlot = 0
			rq.inTaskQueue.Store(0)
			r.decPendingTaskWork()
		}
		tc.deferred = nil
		tc.mu.Unlock()
	}
}

// TestQuiesceRapidResumeAndReQuiesceRestartableWorker verifies that closing
// the worker gate immediately after ResumeAfterSave never misses a newly
// launched restartable worker whose runOnWorker has not yet stored workerCtx.
func TestQuiesceRapidResumeAndReQuiesceRestartableWorker(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-rapid-worker-quiesce")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New ring: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	reg := r.registry

	unblock := make(chan struct{})
	req := &Request{
		SQE:         linux.IOUringSqe{Opcode: linux.IORING_OP_OPENAT, UserData: 0xbeef},
		ring:        r,
		skipSuccess: true,
		desc: OpDesc{
			Name:  "OPENAT_RAPID",
			Class: ClassWorker,
			Caps:  OpCapCheckpointRestartable,
			Issue: func(ic *IssueContext, _ *Request) Result {
				if err := ic.Ctx.Block(unblock); err != nil {
					return Result{Err: err}
				}
				return Result{Res: 0}
			},
		},
	}
	req.state.Store(reqIssuing)
	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}
	req.dispatchWorker(ctx)

	for iter := range 32 {
		if err := PreQuiesceForSave(context.Background(), k, 500*time.Millisecond); err != nil {
			t.Fatalf("iter %d PreQuiesceForSave: %v", iter, err)
		}
		if err := QuiesceForSave(context.Background(), k, 500*time.Millisecond); err != nil {
			t.Fatalf("iter %d QuiesceForSave: %v", iter, err)
		}
		if live := reg.liveEngineGoroutines(); live != 0 {
			t.Fatalf("iter %d: liveEngineGoroutines = %d, want 0", iter, live)
		}
		// Resume and immediately re-quiesce on the next iteration with zero delay.
		ResumeAfterSave(k)
	}

	close(unblock)
	deadline := time.Now().Add(2 * time.Second)
	for req.state.Load() != reqDone {
		if time.Now().After(deadline) {
			t.Fatalf("worker request did not complete after unblock (state=%d)", req.state.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestQuiescePausesTimerArmedByInflightAsyncHelper reproduces Q-1
// deterministically: an async helper already in flight when QuiesceForSave
// starts waits until Pass 1 finishes scanning timers and enters pool.waitIdleUntil,
// then arms a short linked IORING_OP_TIMEOUT and exits. QuiesceForSave must
// leave that timer paused (never firing while quiesced), pass verifyQuiesced,
// and fire it only after ResumeAfterSave.
func TestQuiescePausesTimerArmedByInflightAsyncHelper(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-q1-async-timer")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New ring: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	attachTestClocks(r)
	reg := r.registry

	const ud uint64 = 0x9101
	treq := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: ud},
		ring: r,
		desc: OpDesc{Name: "TIMEOUT", Class: ClassWait},
	}
	treq.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(15 * time.Millisecond)})
	treq.state.Store(reqIssuing)
	if err := reg.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(treq) {
		t.Fatalf("registerInflight failed")
	}

	armNow := make(chan struct{})
	reg.submitCont(func() {
		<-armNow
		treq.armTimeout(ctx)
	})

	quiesceDone := make(chan error, 1)
	go func() {
		quiesceDone <- QuiesceForSave(context.Background(), k, 2*time.Second)
	}()

	// Wait deterministically until QuiesceForSave Pass 1 has completed its
	// initial timer scan and blocked inside reg.pool.waitIdle(blocker{}).
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		reg.pool.mu.Lock()
		waiting := reg.pool.idleCh != nil
		reg.pool.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(waitDeadline) {
			close(armNow)
			t.Fatal("timed out waiting for QuiesceForSave to enter pool.waitIdleUntil")
		}
		time.Sleep(time.Millisecond)
	}

	// Arm the 15ms timer while QuiesceForSave is inside pool.waitIdleUntil.
	close(armNow)

	if err := <-quiesceDone; err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	if err := verifyQuiesced(ctx, reg); err != nil {
		t.Fatalf("verifyQuiesced after QuiesceForSave: %v", err)
	}
	if treq.timeout == nil || treq.timeout.paused.Load() == 0 {
		t.Fatalf("armed timer paused=%v, want paused=1", treq.timeout)
	}

	// Wait well past the 15ms duration: a paused timer must NOT fire while quiesced.
	time.Sleep(60 * time.Millisecond)
	if st := treq.state.Load(); st != reqWaiting {
		t.Fatalf("timer fired while quiesced: state=%d, want reqWaiting (%d)", st, reqWaiting)
	}
	r.mu.Lock()
	cqTailQuiesced := r.cqTail
	r.mu.Unlock()
	if cqTailQuiesced != 0 {
		t.Fatalf("unexpected CQE posted while quiesced: cqTail=%d", cqTailQuiesced)
	}

	// Resume must unpause the timer and deliver -ETIME.
	ResumeAfterSave(k)
	resumeDeadline := time.Now().Add(2 * time.Second)
	for treq.state.Load() != reqDone {
		if time.Now().After(resumeDeadline) {
			t.Fatalf("timer did not fire after ResumeAfterSave (state=%d)", treq.state.Load())
		}
		time.Sleep(time.Millisecond)
	}
	r.mu.Lock()
	cqTailResumed := r.cqTail
	r.mu.Unlock()
	if cqTailResumed != 1 {
		t.Fatalf("cqTail after resume = %d, want 1", cqTailResumed)
	}
}

// TestQuiesceReturnsErrBusyWhenConvergenceExhausted verifies Q-1: if
// QuiesceForSave exhausts its pass bound without satisfying verifyQuiesced, it
// rolls back quiesce state and returns ErrBusy instead of falling through.
func TestQuiesceReturnsErrBusyWhenConvergenceExhausted(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-q1-nonconverge")
	var params linux.IOUringParams
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New ring: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	reg := r.registry

	stuck := &Request{
		ring: r,
		desc: OpDesc{Name: "STUCK_ISSUING", Class: ClassInline},
	}
	stuck.state.Store(reqIssuing)
	if !r.registerInflight(stuck) {
		t.Fatal("registerInflight(stuck) failed")
	}
	defer func() {
		r.mu.Lock()
		if r.removeInflightLocked(stuck) {
			r.inflightWG.Done()
			r.decTeardownRef()
		}
		r.mu.Unlock()
	}()

	orig := setQuiesceMaxPasses(2)
	defer func() { setQuiesceMaxPasses(orig) }()

	err = QuiesceForSave(context.Background(), k, time.Second)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("QuiesceForSave with stuck transient request = %v, want ErrBusy", err)
	}
	if reg.isQuiescing() {
		t.Fatal("registry remained quiescing after non-convergence rollback")
	}
	if reg.workers.isGateClosed() {
		t.Fatal("worker gate remained closed after non-convergence rollback")
	}
}

// TestQuiescePhase2WaitsRespectDeadlineAndRollback verifies D-1: every wait
// inside QuiesceForSave while the kernel is paused respects the phase-2
// deadline, returns ErrBusy (or ctx.Err), and rolls back cleanly.
func TestQuiescePhase2WaitsRespectDeadlineAndRollback(t *testing.T) {
	t.Run("foreign_callback", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-cb")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		if !reg.enterForeignCallback() {
			t.Fatal("enterForeignCallback returned false")
		}
		defer reg.exitForeignCallback()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck foreign callback = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after foreign callback timeout")
		}
	})

	t.Run("timer_callback", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-timercb")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		reg.enterTimerCallback()
		defer reg.exitTimerCallback()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck timer callback = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after timer callback timeout")
		}
	})

	t.Run("async_helper", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-async")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		unblock := make(chan struct{})
		reg.submitCont(func() { <-unblock })
		defer func() {
			close(unblock)
			reg.pool.waitIdle(blocker{})
		}()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck async helper = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after async helper timeout")
		}
	})

	t.Run("futex_watcher", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-futex")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		// A watcher blocked in fm.WaitComplete is a tracked goroutine that
		// quiesce waits for up to its deadline.
		unblock := make(chan struct{})
		reg.spawn(goroutineFutexWatcher, func() { <-unblock })
		defer func() {
			close(unblock)
			reg.goroutines.waitIdle(blocker{})
		}()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck futex watcher = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after futex watcher timeout")
		}
	})

	t.Run("taskwork_notify", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-notify")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		r.taskrunMu.Lock()
		r.notifyActive++
		r.taskrunMu.Unlock()
		defer func() {
			r.taskrunMu.Lock()
			r.notifyActive--
			if r.notifyActive == 0 && r.notifyIdleCh != nil {
				close(r.notifyIdleCh)
				r.notifyIdleCh = nil
			}
			r.taskrunMu.Unlock()
		}()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck taskwork notifier = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after taskwork notify timeout")
		}
	})

	t.Run("sqpoll_pause", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-d1-sqpoll")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		// Attach a synthetic running sqPoll whose done channel stays open past
		// the deadline, then closes cleanly on defer.
		fakeDone := make(chan struct{})
		sp := &sqPoll{
			ring:    r,
			started: true,
			stopCh:  make(chan struct{}),
			pauseCh: make(chan struct{}),
			done:    fakeDone,
		}
		r.sqPoll = sp
		defer func() {
			sp.mu.Lock()
			sp.stopped = true
			if !sp.stopClosed {
				sp.stopClosed = true
				close(sp.stopCh)
			}
			curDone := sp.done
			sp.mu.Unlock()
			close(fakeDone)
			if curDone != nil && curDone != fakeDone {
				<-curDone
			}
			r.sqPoll = nil
		}()

		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("QuiesceForSave with stuck SQPOLL pause = %v, want ErrBusy", err)
		}
		if reg.isQuiescing() || reg.workers.isGateClosed() {
			t.Fatal("quiesce state not rolled back after SQPOLL pause timeout")
		}
	})
}

// TestQuiesceFutexPauseTimeoutNeverCreatesDuplicateWatcher verifies R-1:
// when quiesce times out before a paused watcher runs its continuation, req
// is not marked futexPaused, and rollback does not re-issue req while the old
// watcher is alive (invariant: at most one live watcher per request). Both
// continuation outcomes (delivered wake and no-wake re-arm) are verified.
func TestQuiesceFutexPauseTimeoutNeverCreatesDuplicateWatcher(t *testing.T) {
	t.Run("delivered_wake_no_duplicate_watcher", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-r1-wake")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		fm := futex.NewManager()
		target := &fakeFutexTarget{Context: ctx, val: 7}
		const addr hostarch.Addr = 0x3000

		var issueCount atomic.Int32
		req := &Request{
			SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: 0x8101},
			ring: r,
			desc: OpDesc{
				Name:  "FUTEX_WAIT",
				Class: ClassWait,
				Issue: func(ic *IssueContext, rq *Request) Result {
					issueCount.Add(1)
					w := futex.NewWaiter()
					if err := fm.WaitPrepare(w, target, addr, true, 7, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
						if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
							return Result{Res: 0}
						}
						return Result{Err: err}
					}
					return rq.ParkFutexWait(ic.Ctx, false, fm, target, []*futex.Waiter{w}, false)
				},
			},
		}
		req.state.Store(reqIssuing)
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight: %v", err)
		}
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}

		hookEntered := make(chan struct{})
		releaseHook := make(chan struct{})
		setTestFutexWatcherHook(func() {
			close(hookEntered)
			<-releaseHook
		})
		defer func() { setTestFutexWatcherHook(nil) }()

		w := futex.NewWaiter()
		if err := fm.WaitPrepare(w, target, addr, true, 7, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("WaitPrepare: %v", err)
		}
		res := req.ParkFutexWait(ctx, false, fm, target, []*futex.Waiter{w}, false)
		if !res.Parked {
			t.Fatal("ParkFutexWait not parked")
		}
		ws1 := req.futexWS

		// Deliver a wake so ws1 exits waitFutexChannels with woken=true and
		// pauses inside testFutexWatcherHook before unqueuing/completing.
		if n, err := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
			close(releaseHook)
			t.Fatalf("Wake = (%d, %v), want (1, nil)", n, err)
		}
		<-hookEntered

		// QuiesceForSave must time out with ErrBusy and roll back WITHOUT
		// marking futexPaused or spawning a second watcher while ws1 is alive.
		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			close(releaseHook)
			t.Fatalf("QuiesceForSave = %v, want ErrBusy", err)
		}
		if req.futexPaused {
			close(releaseHook)
			t.Fatal("req.futexPaused became true despite timed-out live watcher")
		}
		if req.futexWS != nil || ws1.cont == nil {
			close(releaseHook)
			t.Fatal("quiesce did not detach ws1 and settle it with a pause continuation")
		}
		if got := issueCount.Load(); got != 0 {
			close(releaseHook)
			t.Fatalf("rollback re-issued request %d times while old watcher was alive, want 0", got)
		}

		// Register an unrelated waiter on the same address: releasing ws1 must
		// complete req cleanly without leaving a duplicate watcher that could
		// steal a later FUTEX_WAKE meant for otherW.
		otherW := futex.NewWaiter()
		if err := fm.WaitPrepare(otherW, target, addr, true, 7, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			close(releaseHook)
			t.Fatalf("WaitPrepare(otherW): %v", err)
		}
		defer fm.WaitComplete(otherW, target)

		close(releaseHook)
		reg.goroutines.waitIdle(blocker{})
		reg.pool.waitIdle(blocker{})

		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state after ws1 exit = %d, want reqDone (%d)", st, reqDone)
		}
		if got := issueCount.Load(); got != 0 {
			t.Fatalf("delivered wake re-issued request %d times, want 0", got)
		}
		if n, err := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
			t.Fatalf("Wake(otherW) = (%d, %v), want (1, nil)", n, err)
		}
		select {
		case <-otherW.C:
		case <-time.After(time.Second):
			t.Fatal("otherW did not receive FUTEX_WAKE (stolen by duplicate watcher)")
		}
	})

	t.Run("no_wake_rearms_only_after_old_watcher_exits", func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-r1-rearm")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		reg := r.registry

		fm := futex.NewManager()
		target := &fakeFutexTarget{Context: ctx, val: 9}
		const addr hostarch.Addr = 0x4000

		var issueCount atomic.Int32
		req := &Request{
			SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, UserData: 0x8102},
			ring: r,
			desc: OpDesc{
				Name:  "FUTEX_WAIT",
				Class: ClassWait,
				Issue: func(ic *IssueContext, rq *Request) Result {
					issueCount.Add(1)
					w := futex.NewWaiter()
					if err := fm.WaitPrepare(w, target, addr, true, 9, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
						return Result{Err: err}
					}
					return rq.ParkFutexWait(ic.Ctx, false, fm, target, []*futex.Waiter{w}, false)
				},
			},
		}
		req.state.Store(reqIssuing)
		if err := reg.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight: %v", err)
		}
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}

		hookEntered := make(chan struct{})
		releaseHook := make(chan struct{})
		var hookedOnce atomic.Bool
		setTestFutexWatcherHook(func() {
			if hookedOnce.CompareAndSwap(false, true) {
				close(hookEntered)
				<-releaseHook
			}
		})
		defer func() { setTestFutexWatcherHook(nil) }()

		w := futex.NewWaiter()
		if err := fm.WaitPrepare(w, target, addr, true, 9, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("WaitPrepare: %v", err)
		}
		if res := req.ParkFutexWait(ctx, false, fm, target, []*futex.Waiter{w}, false); !res.Parked {
			t.Fatal("ParkFutexWait not parked")
		}
		ws1 := req.futexWS

		// QuiesceForSave closes stopCh -> ws1 pauses inside hook -> times out.
		err = QuiesceForSave(context.Background(), k, 25*time.Millisecond)
		if !errors.Is(err, ErrBusy) {
			close(releaseHook)
			t.Fatalf("QuiesceForSave = %v, want ErrBusy", err)
		}
		<-hookEntered
		if req.futexPaused || issueCount.Load() != 0 {
			close(releaseHook)
			t.Fatalf("state during timeout rollback: futexPaused=%v issueCount=%d",
				req.futexPaused, issueCount.Load())
		}

		// Releasing ws1 lets it unqueue and run its pause continuation. The
		// quiesce has ended, so the continuation re-arms exactly one
		// replacement watcher ws2 on laneDrop.
		close(releaseHook)
		for deadline := time.Now().Add(5 * time.Second); req.state.Load() != reqWaiting; {
			if time.Now().After(deadline) {
				t.Fatalf("req did not re-arm after ws1 exit (state=%d)", req.state.Load())
			}
			time.Sleep(time.Millisecond)
		}
		reg.pool.waitIdle(blocker{})

		if got := issueCount.Load(); got != 1 {
			t.Fatalf("re-issue count after ws1 exit = %d, want 1", got)
		}
		r.mu.Lock()
		ws2 := req.futexWS
		r.mu.Unlock()
		if ws2 == nil || ws2 == ws1 {
			t.Fatalf("replacement watcher not installed cleanly: futexWS=%p ws1=%p", ws2, ws1)
		}

		// Subsequent FUTEX_WAKE completes req via the replacement watcher.
		if n, err := fm.Wake(target, addr, true, linux.FUTEX_BITSET_MATCH_ANY, 1); err != nil || n != 1 {
			t.Fatalf("post-rearm Wake = (%d, %v), want (1, nil)", n, err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for req.state.Load() != reqDone {
			if time.Now().After(deadline) {
				t.Fatalf("req did not complete after post-rearm Wake (state=%d)", req.state.Load())
			}
			time.Sleep(time.Millisecond)
		}
		reg.goroutines.waitIdle(blocker{})
	})
}

// TestResumeAfterSaveResumesDropsBeforeRings verifies that ResumeAfterSave
// reopens drops, and ends the pool drain, before it resumes any ring. A
// futex-paused request reissues its body inside resumeRingActive; a drop
// that it, or a resumed worker or poller, starts then must not see the
// abort channel of the finished quiesce, which would cut a SO_LINGER wait
// short.
func TestResumeAfterSaveResumesDropsBeforeRings(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-resume-drops-first")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	reg := r.registry

	var abortedInResume, drainingInResume, ran bool
	req := &Request{
		ring:        r,
		skipSuccess: true,
		desc: OpDesc{
			Name:  "FUTEX_RESUME_TEST",
			Class: ClassInline,
			Issue: func(ic *IssueContext, _ *Request) Result {
				ran = true
				select {
				case <-reg.pool.abortChan():
					abortedInResume = true
				default:
				}
				_, drainingInResume = reg.pool.drainState()
				return Result{}
			},
		},
	}
	req.state.Store(reqWaiting)
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	r.setFutexWatch(req, nil, true)

	if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	ResumeAfterSave(k)
	// resumeRingActive re-issues the paused request on laneDrop.
	reg.pool.waitIdle(blocker{})

	if !ran {
		t.Fatal("resumeRingActive did not reissue the futex-paused request")
	}
	if abortedInResume || drainingInResume {
		t.Fatalf("drops during ring resume: aborted %v, draining %v; want both false", abortedInResume, drainingInResume)
	}
	waitReqDone(t, req)
}

// TestResumeAfterSaveReopensDropsBeforeForeignCallbacks enters the real
// foreign callback gate as soon as ResumeAfterSave reopens it. A callback
// admitted there can queue spawnCancel on laneDrop, so drops must already be
// open and no longer draining.
func TestResumeAfterSaveReopensDropsBeforeForeignCallbacks(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-resume-drops-before-callbacks")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	rfd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer rfd.DecRef(ctx)
	r, _ := FromFile(rfd)
	reg := r.registry

	const cycles = 200
	for i := range cycles {
		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("cycle %d: QuiesceForSave: %v", i, err)
		}
		started := make(chan struct{})
		done := make(chan struct{})
		var aborted, draining bool
		go func() {
			defer close(done)
			close(started)
			for !reg.enterForeignCallback() {
				runtime.Gosched()
			}
			select {
			case <-reg.pool.abortChan():
				aborted = true
			default:
			}
			_, draining = reg.pool.drainState()
			reg.exitForeignCallback()
		}()
		<-started
		ResumeAfterSave(k)
		<-done
		if aborted || draining {
			t.Fatalf("cycle %d: foreign callback admitted with drops aborted %v, draining %v; want both false", i, aborted, draining)
		}
	}
}
