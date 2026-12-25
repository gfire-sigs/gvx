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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/goid"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// isOnTaskContext reports whether ctx (possibly wrapped in credContext) runs
// on tc.task's own task goroutine.
func isOnTaskContext(ctx context.Context, tc *taskCtx) bool {
	if ctx == nil || tc == nil || tc.task == nil {
		return false
	}
	t := kernel.TaskFromContext(ctx)
	return t == tc.task && goid.Get() == t.GoroutineID()
}

// eventUringWake is a private high EventMask bit analogous to Linux
// EPOLL_URING_WAKE. Ring eventfd signals include this bit via
// EventFileDescription.SignalWithMask; waiter.Queue.Notify masks it out for
// all listeners that do not opt in, while io_uring eventfd poll waiters opt in
// when watching ReadableEvents so NotifyEvent distinguishes a ring-triggered
// signal from an unrelated concurrent write to the same eventfd.
const eventUringWake waiter.EventMask = 1 << 62

func waitMaskWithUringWake(mask waiter.EventMask, efd *eventfd.EventFileDescription) waiter.EventMask {
	if efd != nil && mask&waiter.ReadableEvents != 0 {
		return mask | eventUringWake
	}
	return mask
}

// pollCallback implements waiter.EventListener for an armed io_uring request.
// It obeys Invariant I7: it never runs an opcode body, never unregisters its
// waiter, and acquires only taskCtx.mu and Task.taskWorkMu.
//
// +stateify savable
type pollCallback struct {
	req *Request
}

// NotifyEvent implements waiter.EventListener.NotifyEvent.
func (cb *pollCallback) NotifyEvent(mask waiter.EventMask) {
	req := cb.req
	var reg *Registry
	if req.ring != nil {
		reg = req.ring.registry
	}
	// Quiesce gate (M-2): when checkpoint quiesce is active, enterForeignCallback
	// returns false and drops this wake without setting req.woken. The
	// unconditional full rescan of every reqArmed request in resumeRingActive
	// (save.go) is the sole recovery mechanism for wakes dropped here; never
	// make that rescan conditional on req.woken.
	if !reg.enterForeignCallback() {
		return
	}
	defer reg.exitForeignCallback()
	// Match Linux io_uring/poll.c (EPOLL_URING_WAKE): disable multishot
	// unconditionally on any eventUringWake so arbitrary N-ring eventfd loops
	// terminate after one completion. Suppress recursive eventfd signaling
	// when the wake comes from this ring's own registered eventfd (including
	// host-backed eventfds whose fdnotifier wake cannot carry extraMask).
	isUringWake := mask&eventUringWake != 0
	sameRingEventFD := req.ring != nil && req.waitEventFD != nil &&
		req.waitEventFD == req.ring.eventFDAtomic.Load()
	fromRingEventFD := sameRingEventFD && (isUringWake || req.ring.eventFDHostBacked.Load())
	if isUringWake || fromRingEventFD {
		req.pollOneshot.Store(1)
	}
	req.woken.Store(1)
	if !req.tryEnqueueFromArmed() {
		return
	}
	req.ownerTaskCtx.enqueueWithWakeSource(req, false, fromRingEventFD)
}

// armPoll registers req.waitEntry on req.file with req.desc.PollMask.
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) armPoll(ctx context.Context) {
	req.armPollTarget(ctx, nil, 0)
}

// armPollTarget registers req.waitEntry on file with mask once and transitions
// req from reqIssuing to reqArmed (or reqEnqueueing if readiness is already
// present). Nil file or zero mask falls back to req.file and req.desc.PollMask.
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) armPollTarget(ctx context.Context, file *vfs.FileDescription, mask waiter.EventMask) {
	req.armPollTargetFirst(ctx, file, mask, false)
}

// armPollFirst arms readiness before the first issue of an IOSQE_ASYNC
// multishot request (startArm).
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) armPollFirst(ctx context.Context) {
	req.armPollTargetFirst(ctx, nil, 0, true)
}

// armPollTargetFirst implements armPollTarget. first is set when the request
// arms before its first issue.
func (req *Request) armPollTargetFirst(ctx context.Context, file *vfs.FileDescription, mask waiter.EventMask, first bool) {
	if file == nil {
		file = req.file
	}
	if mask == 0 {
		mask = req.desc.PollMask
	}
	tc := req.ownerTaskCtx
	if file == nil || mask == 0 || tc == nil {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.EAGAIN}, true)
		return
	}
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(ctx, req.canceledResult(ctx, false), true)
		return
	}

	retryPending := req.retryPending.Swap(0) != 0
	req.woken.Store(0)
	req.waitCB.req = req
	req.waitFile = file
	req.waitEventFD, _ = file.Impl().(*eventfd.EventFileDescription)
	req.waitMask = mask
	// Linux v6.12 io_arm_poll_handler sets REQ_F_POLLED before it registers
	// (io_uring/poll.c:752), so a later issue skips POLL_FIRST even when
	// registration fails.
	polledBefore := req.polled.Swap(1) != 0
	if err := req.registerGatedWaiter(file, waitMaskWithUringWake(mask, req.waitEventFD)); err != nil {
		req.waitFile = nil
		req.waitMask = 0
		req.registerFailed(ctx, tc, err, first, polledBefore)
		return
	}

	fromSelf := isOnTaskContext(ctx, tc)

	// Re-test readiness once while still exclusively owning reqIssuing (before
	// cancel can run or drop req.file). Keep req.waitEntry registered so the
	// upcoming task-work retry obeys the lost-wake-free retry invariant (N1).
	if retryPending || req.woken.Load() != 0 || file.Readiness(mask)&mask != 0 {
		if req.cancelled.Load() != 0 {
			req.finishFromIssuing(ctx, req.canceledResult(ctx, false), true)
			return
		}
		if req.tryEnqueueFromIssuing() {
			tc.enqueue(req, fromSelf)
		}
		return
	}

	if !req.tryArmFromIssuing() {
		req.unregisterWaiterOnce()
		return
	}

	// Post-publish re-reads close the race windows with NotifyEvent and cancel
	// without touching req.file (which a concurrent cancel may already drop).
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return
	}
	if req.woken.Load() != 0 {
		if req.tryEnqueueFromArmed() {
			tc.enqueue(req, fromSelf)
		}
	}
}

// registerFailed completes or retries req after file.EventRegister fails.
//
// Linux v6.12 __io_arm_poll_handler finds no waiter registered and returns
// ready or aborted (io_uring/poll.c:625-636). An arm before the first issue
// of a multishot request then fails with ECANCELED (io_uring.c:1829-1831).
// Otherwise both results retry the issue: io_queue_async queues task work
// or punts to io-wq (io_uring.c:1931-1939), and io_wq_submit_work retries
// in place (io_uring.c:1875). The retry here runs once from task work. If
// it would block again, the request completes with the registration error,
// where Linux would block in io-wq.
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) registerFailed(ctx context.Context, tc *taskCtx, err error, first, polledBefore bool) {
	switch {
	case first:
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
	case polledBefore:
		req.finishFromIssuing(ctx, Result{Err: err}, true)
	case req.cancelled.Load() != 0:
		req.finishFromIssuing(ctx, req.canceledResult(ctx, false), true)
	default:
		if req.tryEnqueueFromIssuing() {
			tc.enqueue(req, isOnTaskContext(ctx, tc))
		}
	}
}

// PollArmed reports whether req has tried to register its readiness waiter.
// It mirrors Linux REQ_F_POLLED: an issue after arming skips POLL_FIRST.
//
// Precondition: caller owns req in reqIssuing state.
func (req *Request) PollArmed() bool {
	return req.polled.Load() != 0
}

// rearmPoll parks req back into reqArmed after a task-work retry returns
// ErrWouldBlock, keeping req.waitEntry continuously registered on req.file.
//
// Lost-wake-free retry invariant (N1):
// req.waitEntry remains registered on req.file from initial armPoll until
// Request.finalize. runQueuedTaskWork clears req.woken to 0 before calling
// req.desc.Issue. Any NotifyEvent arriving during Issue or before
// tryArmFromIssuing stores req.woken = 1 before attempting
// tryEnqueueFromArmed. After tryArmFromIssuing publishes reqArmed, rearmPoll
// re-reads req.woken: if NotifyEvent ran before publish, rearmPoll observes
// req.woken == 1 and re-enqueues req; if NotifyEvent runs after publish,
// NotifyEvent wins tryEnqueueFromArmed and enqueues req. Level Readiness is
// not re-tested on retry, so a level-writable pipe that returns ErrWouldBlock
// parks in reqArmed with zero spinning and zero worker-pool slots held.
//
// The invariant also covers a request that task work offloads to a worker; see
// Request.returnToPoll.
//
// Callers of retry/re-arm helpers:
//   - Request.armPoll: Ring.dispatchSQE, Request.rearmPoll (fallback if unregistered)
//   - Request.rearmPoll: tests only
//   - Request.rearmPollTarget: Request.rearmPoll, runQueuedTaskWork,
//     Request.returnToPoll (on a worker, with its context)
//   - pollCallback.NotifyEvent: target file waiter.Queue.Notify
//   - Request.unregisterWaiterOnce: Request.finalize, Request.armPoll (failed CAS)
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) rearmPoll(ctx context.Context) {
	req.rearmPollTarget(ctx, nil, 0)
}

func (req *Request) rearmPollTarget(ctx context.Context, file *vfs.FileDescription, mask waiter.EventMask) {
	if file == nil {
		file = req.file
	}
	if mask == 0 {
		mask = req.desc.PollMask
	}
	if req.waitRegistered.Load() != 0 && (req.waitFile != file || req.waitMask != mask) {
		req.unregisterWaiterOnce()
	}
	if req.waitRegistered.Load() == 0 {
		req.armPollTarget(ctx, file, mask)
		return
	}
	tc := req.ownerTaskCtx
	if tc == nil {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.EAGAIN}, true)
		return
	}
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(ctx, req.canceledResult(ctx, false), true)
		return
	}
	if !req.tryArmFromIssuing() {
		return
	}
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return
	}
	if req.retryPending.Swap(0) != 0 || req.woken.Load() != 0 {
		if req.tryEnqueueFromArmed() {
			tc.enqueue(req, isOnTaskContext(ctx, tc))
		}
	}
}

// unregisterWaiterOnce detaches req.waitEntry from its target waiter queue at
// most once. Never call it from inside NotifyEvent (where target
// waiter.Queue.mu is held).
func (req *Request) unregisterWaiterOnce() {
	if req.waitRegistered.Swap(0) != 1 {
		return
	}
	req.noteGatedWaiterUnregistered()
	wf := req.waitFile
	if wf == nil {
		wf = req.file
	}
	req.waitFile = nil
	req.waitMask = 0
	if wf != nil {
		wf.EventUnregister(&req.waitEntry)
		return
	}
	if wt := req.waitTG; wt != nil {
		req.waitTG = nil
		wt.EventUnregisterChildren(&req.waitEntry)
		return
	}
	if pa, ok := req.args.(*pollArgs); ok && pa.targetRing != nil {
		pa.targetRing.EventUnregister(&req.waitEntry)
	}
}
