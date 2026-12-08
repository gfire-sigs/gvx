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
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/waiter"
)

// sideEffectTracker mirrors rpcfs.SideEffectTracker. The engine cannot import
// rpcfs, so the worker context satisfies the interface structurally.
type sideEffectTracker interface {
	MarkSideEffect()
	HasSideEffect() bool
	Abandoned() <-chan struct{}
}

// alwaysTracked stands for an opcode whose file is on a filesystem that
// reports side effects (iouring.SideEffectReporter).
func alwaysTracked(*Request) bool { return true }

// TestQuiesceSoftInterruptRequeuesUnmarkedTrackedWorker verifies Section 9.2:
// a tracked non-idempotent ClassWorker body blocked in an interruptible wait
// unwinds with zero progress and no side-effect mark, so quiesce requeues it
// instead of returning ErrBusy, and it runs once more after resume.
func TestQuiesceSoftInterruptRequeuesUnmarkedTrackedWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-requeue")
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
		peerReady := make(chan struct{})

		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:           "TRACKED_REMOTE_WRITE",
				Class:          ClassWorker,
				QuiesceTracked: alwaysTracked,
				Issue: func(ic *IssueContext, _ *Request) Result {
					if attempts.Add(1) == 1 {
						close(firstEntered)
					}
					if err := ic.Ctx.Block(peerReady); err != nil {
						return Result{Err: linuxerr.ERESTARTSYS}
					}
					close(secondDone)
					return Result{Res: 3}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-firstEntered

		if err := QuiesceForSave(context.Background(), k, time.Second); err != nil {
			t.Fatalf("QuiesceForSave(non-restartable, no side effect) = %v, want nil", err)
		}
		if st := req.state.Load(); st != reqQueued {
			t.Fatalf("req.state after quiesce = %d, want reqQueued (%d)", st, reqQueued)
		}
		if req.workerQueueSeq != 1 {
			t.Fatalf("req.workerQueueSeq = %d, want 1", req.workerQueueSeq)
		}

		close(peerReady)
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

// TestQuiesceSoftInterruptCompletesEINTRAfterSideEffect verifies Section 9.2:
// a non-idempotent body that recorded a side effect before it unwound with an
// interruption error completes with -EINTR before the save and is never run
// again.
func TestQuiesceSoftInterruptCompletesEINTRAfterSideEffect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-eintr")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		view := mapGuestRingView(t, ctx, rfd, params)

		var attempts atomic.Int32
		entered := make(chan struct{})
		const ud = 0x51
		req := &Request{
			ring: r,
			SQE:  linux.IOUringSqe{UserData: ud},
			desc: OpDesc{
				Name:           "MARKED_REMOTE_MUTATION",
				Class:          ClassWorker,
				QuiesceTracked: alwaysTracked,
				Issue: func(ic *IssueContext, _ *Request) Result {
					attempts.Add(1)
					tr, ok := ic.Ctx.(sideEffectTracker)
					if !ok {
						return Result{Err: linuxerr.EINVAL}
					}
					// The first remote call finished; the next one is not
					// sent after the interruption.
					tr.MarkSideEffect()
					close(entered)
					never := make(chan struct{})
					if err := ic.Ctx.Block(never); err != nil {
						return Result{Err: linuxerr.ERESTARTSYS}
					}
					return Result{Res: 1}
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
			t.Fatalf("QuiesceForSave(marked side effect) = %v, want nil", err)
		}
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state = %d, want reqDone (%d) (marked body must complete, not requeue)", st, reqDone)
		}
		cqes := readAllCQEs(t, r, view)
		if len(cqes) != 1 || cqes[0].UserData != ud || cqes[0].Res != -int32(linuxerr.EINTR.Errno()) {
			t.Fatalf("CQEs = %+v, want one CQE ud=%#x res=-EINTR", cqes, ud)
		}
		ResumeAfterSave(k)
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
	})
}

// abortableTestWait is a waitable that never becomes ready. The abortable test
// opcode declares a wait on it abortable.
type abortableTestWait struct {
	waiter.Queue
}

func (*abortableTestWait) Readiness(waiter.EventMask) waiter.EventMask { return 0 }

func (w *abortableTestWait) EventRegister(e *waiter.Entry) error {
	w.Queue.EventRegister(e)
	return nil
}

// TestQuiesceSoftInterruptCompletesEINTRForAbortableWorker verifies Section
// 9.2.2: a non-idempotent body becomes interruptible only while it blocks in
// a wait that OpDesc.QuiesceAbortableWait accepts. Quiesce re-polls until the
// body enters that wait, soft-interrupts it, and completes the request with
// -EINTR before the save. It never requeues the body, because a requeue would
// resolve the target again.
func TestQuiesceSoftInterruptCompletesEINTRForAbortableWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-abortable")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		view := mapGuestRingView(t, ctx, rfd, params)

		var attempts atomic.Int32
		entered := make(chan struct{})
		wait := &abortableTestWait{}
		const ud = 0x52
		req := &Request{
			ring: r,
			SQE:  linux.IOUringSqe{UserData: ud},
			desc: OpDesc{
				Name:  "RESOLVED_FIFO_OPEN",
				Class: ClassWorker,
				QuiesceAbortableWait: func(w waiter.Waitable) bool {
					return w == waiter.Waitable(wait)
				},
				Issue: func(ic *IssueContext, _ *Request) Result {
					attempts.Add(1)
					close(entered)
					// Resolution runs without interruption and ends after
					// quiesce started, so quiesce must re-poll the wait.
					time.Sleep(25 * time.Millisecond)
					if !ic.Ctx.BlockOn(wait, waiter.EventIn) {
						return Result{Err: linuxerr.EINTR}
					}
					return Result{Res: 4}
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
			t.Fatalf("QuiesceForSave(abortable body) = %v, want nil", err)
		}
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state = %d, want reqDone (%d) (abortable body must complete, not requeue)", st, reqDone)
		}
		cqes := readAllCQEs(t, r, view)
		if len(cqes) != 1 || cqes[0].UserData != ud || cqes[0].Res != -int32(linuxerr.EINTR.Errno()) {
			t.Fatalf("CQEs = %+v, want one CQE ud=%#x res=-EINTR", cqes, ud)
		}
		ResumeAfterSave(k)
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
	})
}

// TestQuiesceSoftInterruptLeavesAbandonedOpenUntilCancel verifies invariant
// S-1: a soft interruption unblocks Block but keeps Abandoned open, so a body
// waiting for a remote reply keeps waiting and quiesce returns ErrBusy; a later
// cancellation closes Abandoned. The body marked a side effect, so its remote
// outcome is unknown and the request completes with EINTR, not ECANCELED.
func TestQuiesceSoftInterruptLeavesAbandonedOpenUntilCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-abandon")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)
		view := mapGuestRingView(t, ctx, rfd, params)

		entered := make(chan struct{})
		var abandonedAtSoft atomic.Bool
		softSeen := make(chan struct{})
		const ud = 0x52
		req := &Request{
			ring: r,
			SQE:  linux.IOUringSqe{UserData: ud},
			desc: OpDesc{
				Name:           "REMOTE_REPLY_WAIT",
				Class:          ClassWorker,
				QuiesceTracked: alwaysTracked,
				Issue: func(ic *IssueContext, _ *Request) Result {
					tr := ic.Ctx.(sideEffectTracker)
					tr.MarkSideEffect()
					close(entered)
					<-ic.Ctx.Done()
					select {
					case <-tr.Abandoned():
						abandonedAtSoft.Store(true)
					default:
					}
					close(softSeen)
					<-tr.Abandoned()
					return Result{Err: linuxerr.ErrInterrupted}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-entered

		if err := PreQuiesceForSave(context.Background(), k, 50*time.Millisecond); !errors.Is(err, ErrBusy) {
			t.Fatalf("PreQuiesceForSave(reply pending) = %v, want ErrBusy", err)
		}
		<-softSeen
		if abandonedAtSoft.Load() {
			t.Fatal("soft quiesce interruption closed Abandoned")
		}
		if st := req.state.Load(); st != reqRunning {
			t.Fatalf("req.state = %d, want reqRunning (%d)", st, reqRunning)
		}

		req.cancel(ctx)
		synctest.Wait()
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state after cancel = %d, want reqDone (%d)", st, reqDone)
		}
		cqes := readAllCQEs(t, r, view)
		if len(cqes) != 1 || cqes[0].UserData != ud || cqes[0].Res != -int32(linuxerr.EINTR.Errno()) {
			t.Fatalf("CQEs = %+v, want one CQE ud=%#x res=-EINTR", cqes, ud)
		}
	})
}

// TestQuiesceDoesNotSoftInterruptInlineOpOnWorker verifies that an inline
// opcode running on a worker through IOSQE_ASYNC is never soft-interrupted
// after its body starts (CLOSE removes the descriptor before it can report
// EINTR), so quiesce waits for it and returns ErrBusy at the deadline.
func TestQuiesceDoesNotSoftInterruptInlineOpOnWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-inline")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		entered := make(chan struct{})
		release := make(chan struct{})
		var interrupted atomic.Bool
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "ASYNC_INLINE",
				Class: ClassInline,
				Issue: func(ic *IssueContext, _ *Request) Result {
					close(entered)
					if err := ic.Ctx.Block(release); err != nil {
						interrupted.Store(true)
						return Result{Err: linuxerr.EINTR}
					}
					return Result{}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-entered

		if err := PreQuiesceForSave(context.Background(), k, 50*time.Millisecond); !errors.Is(err, ErrBusy) {
			t.Fatalf("PreQuiesceForSave(inline op on worker) = %v, want ErrBusy", err)
		}
		if interrupted.Load() {
			t.Fatal("quiesce soft-interrupted an inline opcode body")
		}
		close(release)
		synctest.Wait()
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state = %d, want reqDone (%d)", st, reqDone)
		}
	})
}

// TestQuiesceDoesNotSoftInterruptUntrackedNonIdempotentWorker verifies the
// Section 9.2 allowlist: a non-idempotent ClassWorker body on a filesystem that
// does not report side effects (fuse, tmpfs) is never soft-interrupted after
// Issue starts, because its interruption error does not prove zero side
// effects. Quiesce waits for it and returns ErrBusy at the deadline.
func TestQuiesceDoesNotSoftInterruptUntrackedNonIdempotentWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, k, _, _ := newTestEnv(t, "iouring-soft-untracked")
		var params linux.IOUringParams
		rfd, err := New(ctx, 8, &params)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer rfd.DecRef(ctx)
		r, _ := FromFile(rfd)

		entered := make(chan struct{})
		release := make(chan struct{})
		var interrupted atomic.Bool
		var attempts atomic.Int32
		req := &Request{
			ring:        r,
			skipSuccess: true,
			desc: OpDesc{
				Name:  "UNTRACKED_MKDIRAT",
				Class: ClassWorker,
				Issue: func(ic *IssueContext, _ *Request) Result {
					if attempts.Add(1) == 1 {
						close(entered)
					}
					if err := ic.Ctx.Block(release); err != nil {
						interrupted.Store(true)
						return Result{Err: linuxerr.ERESTARTSYS}
					}
					return Result{}
				},
			},
		}
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatal("registerInflight failed")
		}
		req.dispatchWorker(ctx)
		<-entered

		if err := PreQuiesceForSave(context.Background(), k, 50*time.Millisecond); !errors.Is(err, ErrBusy) {
			t.Fatalf("PreQuiesceForSave(untracked non-idempotent worker) = %v, want ErrBusy", err)
		}
		if interrupted.Load() {
			t.Fatal("quiesce soft-interrupted an untracked non-idempotent body")
		}
		close(release)
		synctest.Wait()
		if st := req.state.Load(); st != reqDone {
			t.Fatalf("req.state = %d, want reqDone (%d)", st, reqDone)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
	})
}

// TestCancelRestartErrorMapsToECANCELEDOnlyForUnmarkedTrackedBody verifies the
// errno of a cancelled worker body that unwinds with ERESTARTSYS. Only a
// tracked body without a MarkSideEffect record proves zero progress and posts
// ECANCELED. An untracked body, such as a fuse request whose daemon may have
// applied the change, and a marked tracked body post EINTR.
func TestCancelRestartErrorMapsToECANCELEDOnlyForUnmarkedTrackedBody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tracked func(*Request) bool
		mark    bool
		want    int32
	}{
		{name: "tracked_unmarked", tracked: alwaysTracked, want: -int32(linuxerr.ECANCELED.Errno())},
		{name: "tracked_marked", tracked: alwaysTracked, mark: true, want: -int32(linuxerr.EINTR.Errno())},
		{name: "untracked", want: -int32(linuxerr.EINTR.Errno())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, _, _, _ := newTestEnv(t, "iouring-cancel-restart-"+tc.name)
				var params linux.IOUringParams
				rfd, err := New(ctx, 8, &params)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer rfd.DecRef(ctx)
				r, _ := FromFile(rfd)
				view := mapGuestRingView(t, ctx, rfd, params)

				entered := make(chan struct{})
				const ud = 0x53
				req := &Request{
					ring: r,
					SQE:  linux.IOUringSqe{UserData: ud},
					desc: OpDesc{
						Name:           "REMOTE_WAIT",
						Class:          ClassWorker,
						QuiesceTracked: tc.tracked,
						Issue: func(ic *IssueContext, _ *Request) Result {
							tr := ic.Ctx.(sideEffectTracker)
							if tc.mark {
								tr.MarkSideEffect()
							}
							close(entered)
							<-tr.Abandoned()
							return Result{Err: linuxerr.ERESTARTSYS}
						},
					},
				}
				req.state.Store(reqIssuing)
				if !r.registerInflight(req) {
					t.Fatal("registerInflight failed")
				}
				req.dispatchWorker(ctx)
				<-entered
				req.cancel(ctx)
				synctest.Wait()
				cqes := readAllCQEs(t, r, view)
				if len(cqes) != 1 || cqes[0].UserData != ud || cqes[0].Res != tc.want {
					t.Fatalf("CQEs = %+v, want one CQE ud=%#x res=%d", cqes, ud, tc.want)
				}
			})
		})
	}
}
