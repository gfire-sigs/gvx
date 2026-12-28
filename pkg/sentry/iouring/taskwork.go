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
	"slices"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

// maxDrainPass bounds the number of queued task-work requests executed in a
// single drain call so no guest input can keep a task goroutine spinning.
const maxDrainPass = 256

// taskCtx owns the pending io_uring task-work queue for one kernel.Task.
//
// Lock order: rank 5 (below target file waiter.Queue.mu, above Task.taskWorkMu
// and leaf locks Registry.mu and Ring.taskrunMu).
//
// +stateify savable
type taskCtx struct {
	task *kernel.Task
	reg  *Registry

	mu sync.Mutex `state:"nosave"`

	// pending holds queued requests that run via Task.RegisterWork or
	// io_uring_enter(GETEVENTS).
	//
	// +checklocks:mu
	pending []*Request

	// deferred holds queued requests for DEFER_TASKRUN rings; they run only
	// inside the owner's io_uring_enter(GETEVENTS).
	//
	// +checklocks:mu
	deferred []*Request

	// registered records whether this taskCtx is currently queued on
	// task.RegisterWork.
	//
	// +checklocks:mu
	registered bool

	// refs counts live requests and active Ring.Wait calls pinning this entry
	// in Registry.tasks.
	//
	// +checklocks:mu
	refs int

	// pruned marks an entry deleted from Registry.tasks so concurrent acquires
	// retry and allocate a fresh entry.
	//
	// +checklocks:mu
	pruned bool `state:"nosave"`

	// exited marks the owning task as exiting so concurrent NotifyEvent calls
	// do not re-queue onto tc or call Task.RegisterWork.
	//
	// +checklocks:mu
	exited       bool
	exitedAtomic atomicbitops.Uint32 `state:"nosave"`

	// execGen counts execve calls by task. onTaskPreExec increments it
	// before the exec replaces the file table, and onTaskExec increments it
	// again before it sweeps rings, so revokedLocked refuses requests bound
	// before the exec (LC-6, LC-10).
	execGen atomicbitops.Uint64 `state:"nosave"`

	// enterWakeCh wakes an active Ring.Wait, waitSQSpace, or registerSyncCancel
	// call on task without calling Task.Interrupt.
	//
	// +checklocks:mu
	enterWakeCh chan struct{} `state:"nosave"`

	// taskWorkInterrupted records that enqueue called tc.task.Interrupt while
	// enterWakeCh was nil so an imminent blocking wait clears the synthetic
	// interrupt after draining task work when no real kernel interrupt exists.
	//
	// +checklocks:mu
	taskWorkInterrupted bool `state:"nosave"`

	// draining records that the owner task runs drain and will take every
	// request queued before drain finds tc.pending empty, so enqueue does not
	// interrupt it.
	//
	// +checklocks:mu
	draining bool `state:"nosave"`

	// ringFDs stores per-task registered ring file descriptions indexed by
	// IORING_ENTER_REGISTERED_RING and IORING_REGISTER_USE_REGISTERED_RING.
	//
	// +checklocks:mu
	ringFDs []*vfs.FileDescription
	// +checklocks:mu
	ringFDCount int
	// +checklocks:mu
	ringFDMM *mm.MemoryManager
}

var _ kernel.TaskWorker = (*taskCtx)(nil)

func newTaskCtx(t *kernel.Task, reg *Registry) *taskCtx {
	return &taskCtx{task: t, reg: reg}
}

// afterLoad restores only tc's own atomic mirror (M-4). Cross-object Request
// queue indices and task exit-state checks run in PrepareAfterRestore.
func (tc *taskCtx) afterLoad(_ goctx.Context) {
	tc.mu.Lock()
	if tc.exited {
		tc.exitedAtomic.Store(1)
	}
	tc.mu.Unlock()
}

// release drops one reference on tc and prunes tc from reg when idle.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) release(reg *Registry) {
	if tc == nil {
		return
	}
	if reg == nil {
		reg = tc.reg
	}
	tc.mu.Lock()
	if tc.refs > 0 {
		tc.refs--
	}
	canPrune := tc.isEmptyLocked()
	tc.mu.Unlock()
	if canPrune && reg != nil {
		reg.pruneTaskCtxIfEmpty(tc)
	}
}

// +checklocks:tc.mu
func (tc *taskCtx) isEmptyLocked() bool {
	return len(tc.pending) == 0 && len(tc.deferred) == 0 && !tc.registered && tc.enterWakeCh == nil && !tc.taskWorkInterrupted && tc.refs == 0 && tc.ringFDCount == 0
}

// setEnterWakeCh installs ch as the wakeup channel while t sleeps in Ring.Wait,
// waitSQSpace, or registerSyncCancel, and clears any synthetic task-work
// interrupt that enqueue previously sent to t when no real kernel interrupt
// condition is pending.
//
// Invariant (synthetic task-work interrupt isolation):
// Every call to tc.task.Interrupt from taskCtx.enqueue runs under tc.mu only
// when tc.enterWakeCh == nil and sets tc.taskWorkInterrupted = true under the
// same lock hold. setEnterWakeCh installs tc.enterWakeCh under tc.mu and
// atomically consumes tc.taskWorkInterrupted, so no enqueue can call
// tc.task.Interrupt after setEnterWakeCh releases tc.mu, and any prior
// synthetic interrupt is cleared via Task.ClearSpuriousInterrupt without
// dropping real signals, stops, freezes, kills, or external Task.Interrupt calls.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) setEnterWakeCh(ch chan struct{}, includeDeferred bool) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.enterWakeCh = ch
	hasWork := len(tc.pending) > 0 || (includeDeferred && len(tc.deferred) > 0)
	clearTW := tc.taskWorkInterrupted
	tc.taskWorkInterrupted = false
	tc.mu.Unlock()
	if clearTW && tc.task != nil {
		tc.task.ClearSpuriousInterrupt()
	}
	if hasWork && ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// clearTaskWorkInterrupt consumes tc.taskWorkInterrupted and clears any
// synthetic interrupt on tc.task when no real kernel interrupt is pending.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) clearTaskWorkInterrupt() {
	if tc == nil || tc.task == nil {
		return
	}
	tc.mu.Lock()
	clearTW := tc.taskWorkInterrupted
	tc.taskWorkInterrupted = false
	tc.mu.Unlock()
	if clearTW {
		tc.task.ClearSpuriousInterrupt()
	}
}

// clearEnterWakeCh detaches ch when Ring.Wait exits and reports whether
// non-deferred pending task work remains and which DEFER_TASKRUN rings still
// have queued deferred work so the caller can drain pending work and wake
// ring pollers or eventfds for deferred work that raced with exit.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) clearEnterWakeCh(ch chan struct{}) (bool, []*Ring) {
	if tc == nil {
		return false, nil
	}
	tc.mu.Lock()
	if tc.enterWakeCh == ch {
		tc.enterWakeCh = nil
	}
	hasPending := len(tc.pending) > 0
	var deferredRings []*Ring
	for _, req := range tc.deferred {
		if !slices.Contains(deferredRings, req.ring) {
			deferredRings = append(deferredRings, req.ring)
		}
	}
	tc.mu.Unlock()
	return hasPending, deferredRings
}

func (tc *taskCtx) isExited() bool {
	return tc != nil && tc.exitedAtomic.Load() != 0
}

const (
	twQueueNone uint8 = iota
	twQueuePending
	twQueueDeferred
)

// pushPendingLocked appends req to tc.pending with O(1) slot tracking.
//
// +checklocks:tc.mu
func (tc *taskCtx) pushPendingLocked(req *Request) {
	tc.pending = append(tc.pending, req)
	req.twQueueKind = twQueuePending
	req.twSlot = len(tc.pending)
	req.inTaskQueue.Store(1)
}

// pushDeferredLocked appends req to tc.deferred with O(1) slot tracking.
//
// +checklocks:tc.mu
func (tc *taskCtx) pushDeferredLocked(req *Request) {
	tc.deferred = append(tc.deferred, req)
	req.twQueueKind = twQueueDeferred
	req.twSlot = len(tc.deferred)
	req.inTaskQueue.Store(1)
}

// removeQueued removes req from tc.pending or tc.deferred in O(1) when req is
// finalized (cancelled or released) before drain pops it, bounding taskCtx
// growth (M-1) and preventing stale Ring pointers from surviving Ring.Release
// into onTaskExit (B-3). It reports whether req was removed from tc.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) removeQueued(req *Request) bool {
	if tc == nil || req == nil || req.inTaskQueue.Load() == 0 {
		return false
	}
	tc.mu.Lock()
	kind := req.twQueueKind
	slot := req.twSlot
	if kind == twQueueNone || slot <= 0 {
		tc.mu.Unlock()
		return false
	}
	var list *[]*Request
	if kind == twQueuePending {
		list = &tc.pending
	} else {
		list = &tc.deferred
	}
	idx := slot - 1
	s := *list
	if idx >= len(s) || s[idx] != req {
		req.twQueueKind = twQueueNone
		req.twSlot = 0
		req.inTaskQueue.Store(0)
		tc.mu.Unlock()
		return false
	}
	last := len(s) - 1
	if idx != last {
		moved := s[last]
		s[idx] = moved
		moved.twSlot = idx + 1
	}
	s[last] = nil
	s = s[:last]
	if len(s) == 0 {
		s = nil
	}
	*list = s
	req.twQueueKind = twQueueNone
	req.twSlot = 0
	req.inTaskQueue.Store(0)
	tc.mu.Unlock()
	return true
}

// drainAllWithoutExit clears queued task work for onTaskExec without setting
// tc.exited so the post-exec program can continue using io_uring on this task.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) drainAllWithoutExit() []*Request {
	if tc == nil {
		return nil
	}
	tc.mu.Lock()
	var drained []*Request
	if len(tc.pending) > 0 {
		for _, r := range tc.pending {
			r.twQueueKind = twQueueNone
			r.twSlot = 0
			r.inTaskQueue.Store(0)
		}
		drained = append(drained, tc.pending...)
		tc.pending = nil
	}
	if len(tc.deferred) > 0 {
		for _, r := range tc.deferred {
			r.twQueueKind = twQueueNone
			r.twSlot = 0
			r.inTaskQueue.Store(0)
		}
		drained = append(drained, tc.deferred...)
		tc.deferred = nil
	}
	tc.registered = false
	tc.taskWorkInterrupted = false
	tc.mu.Unlock()
	return drained
}

// markExitedAndDrain marks tc exited under tc.mu and returns all previously
// queued requests so onTaskExit can balance pendingTaskWork counters before
// cancelling the task's requests across all rings.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) markExitedAndDrain() []*Request {
	if tc == nil {
		return nil
	}
	tc.mu.Lock()
	tc.exited = true
	tc.exitedAtomic.Store(1)
	var drained []*Request
	if len(tc.pending) > 0 {
		for _, r := range tc.pending {
			r.twQueueKind = twQueueNone
			r.twSlot = 0
			r.inTaskQueue.Store(0)
		}
		drained = append(drained, tc.pending...)
		tc.pending = nil
	}
	if len(tc.deferred) > 0 {
		for _, r := range tc.deferred {
			r.twQueueKind = twQueueNone
			r.twSlot = 0
			r.inTaskQueue.Store(0)
		}
		drained = append(drained, tc.deferred...)
		tc.deferred = nil
	}
	tc.registered = false
	tc.enterWakeCh = nil
	tc.taskWorkInterrupted = false
	tc.mu.Unlock()
	return drained
}

// enqueue appends req to tc and notifies the owner according to the ring's
// task-work delivery mode.
//
// Precondition: req is in reqEnqueueing state so a concurrent cancel cannot
// complete req or allow Ring.Release to unmap ring memory until enqueue
// publishes reqQueued via req.finishEnqueue.
//
// Lock invariant I7: acquires only tc.mu, Task.taskWorkMu, and leaf locks of
// the engine. It never acquires the TaskSet mutex.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) enqueue(req *Request, fromSelf bool) {
	tc.enqueueWithWakeSource(req, fromSelf, false)
}

// +checklocksexclude:tc.mu
func (tc *taskCtx) enqueueWithWakeSource(req *Request, fromSelf bool, fromRingEventFD bool) {
	if tc == nil || tc.task == nil || req.cancelled.Load() != 0 {
		req.finishEnqueue()
		if req.cancelled.Load() != 0 {
			req.spawnCancel()
		}
		return
	}
	r := req.ring

	tc.mu.Lock()
	if tc.exited {
		req.finishEnqueue()
		tc.mu.Unlock()
		if !req.trackInflight && req.cancelled.Load() == 0 && r.deferTaskrun {
			// Leave the request parked in reqQueued with no CQE. The exit
			// sweep of the last task in the thread group (cancelTaskRequests)
			// cancels each request that pins the group's MM or FDTable.
			//
			// Invariant I7: do not read the state of the thread group here.
			// That read takes the TaskSet mutex, and a task exit notifies
			// pidfd and wait queues with that mutex held for writing.
			return
		}
		// Post-exit wakes for surviving POLL_ADD requests complete with
		// -ECANCELED, matching Linux v6.12 io_uring/poll.c:268-269
		// (PF_EXITING in io_poll_check_events).
		req.spawnCancel()
		return
	}
	r.incPendingTaskWork()
	if r.deferTaskrun {
		tc.pushDeferredLocked(req)
		wakeCh := tc.enterWakeCh
		req.finishEnqueue()
		tc.mu.Unlock()
		if req.cancelled.Load() != 0 {
			req.spawnCancel()
		}
		if wakeCh != nil {
			select {
			case wakeCh <- struct{}{}:
			default:
			}
			return
		}
		// Suppress a recursive eventfd signal when this exact wake was caused
		// by this ring signaling its own registered eventfd via
		// SignalWithMask(..., eventUringWake) (Linux eventfd_signal_allowed).
		r.scheduleTaskWorkNotifyMode(!fromRingEventFD)
		return
	}

	tc.pushPendingLocked(req)
	if !tc.registered {
		tc.registered = true
		registerTaskWork(tc.task, tc)
	}
	wakeCh := tc.enterWakeCh
	req.finishEnqueue()
	notifyCoop := false
	if wakeCh == nil && !fromSelf {
		// An owner that runs drain takes req in its next pass, so an
		// interrupt only makes the request that it runs now see a spurious
		// ctx.Interrupted().
		if r.coopTaskrun {
			notifyCoop = true
			// Match Linux TWA_SIGNAL_NO_IPI: skip interrupting a task running in
			// application mode, but interrupt an owner executing in Sentry (about
			// to block) or sleeping interruptibly, independent of ring pollers or
			// eventfd registrations.
			state := tc.task.TaskGoroutineState()
			if !tc.draining && state != kernel.TaskGoroutineRunningApp && state != kernel.TaskGoroutineNonexistent {
				tc.taskWorkInterrupted = true
				tc.task.Interrupt()
			}
		} else if !tc.draining {
			tc.taskWorkInterrupted = true
			tc.task.Interrupt()
		}
	}
	tc.mu.Unlock()

	if req.cancelled.Load() != 0 {
		req.spawnCancel()
	}
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
		return
	}
	if notifyCoop {
		// Suppress a recursive eventfd signal when this wake came from this
		// ring's own registered eventfd (Linux eventfd_signal_allowed).
		r.scheduleTaskWorkNotifyMode(!fromRingEventFD)
	}
}

// TaskWork implements kernel.TaskWorker.TaskWork. It runs non-deferred pending
// requests before t returns to user space.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) TaskWork(t *kernel.Task) {
	tc.clearTaskWorkInterrupt()
	tc.drain(t, false)
}

// drainEnter runs both regular and deferred pending task work on t inside
// io_uring_enter(GETEVENTS).
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) drainEnter(t *kernel.Task) {
	tc.drain(t, true)
}

// +checklocksexclude:tc.mu
func (tc *taskCtx) drain(t *kernel.Task, includeDeferred bool) {
	if tc == nil {
		return
	}
	defer tc.endDrain()
	ran := 0
	for ran < maxDrainPass {
		// Stop early only on a fatal pending signal (t.Killed()); ordinary
		// signals and self-triggered task-work interrupts must not truncate a
		// bounded drain pass (maxDrainPass items, non-blocking retries).
		if t != nil && t.Killed() {
			break
		}
		tc.mu.Lock()
		// Set draining and read tc.pending under one lock hold. An enqueue
		// that sees draining set appends to tc.pending before this loop
		// reads it again, so it need not interrupt the task.
		tc.draining = true
		var batch []*Request
		if len(tc.pending) > 0 {
			for _, r := range tc.pending {
				r.twQueueKind = twQueueNone
				r.twSlot = 0
				r.inTaskQueue.Store(0)
			}
			batch = tc.pending
			tc.pending = nil
		}
		tc.registered = false
		if includeDeferred && len(tc.deferred) > 0 {
			for _, r := range tc.deferred {
				r.twQueueKind = twQueueNone
				r.twSlot = 0
				r.inTaskQueue.Store(0)
			}
			batch = append(batch, tc.deferred...)
			tc.deferred = nil
		}
		if len(batch) == 0 {
			tc.draining = false
		}
		tc.mu.Unlock()

		if len(batch) == 0 {
			break
		}
		// Clear the synthetic interrupt that enqueue sent before draining
		// was set, as Linux io_run_task_work clears TIF_NOTIFY_SIGNAL.
		// Otherwise a request that tests ctx.Interrupted(), such as a read
		// of /proc/[pid]/mounts or an rpcfs call, fails with EINTR.
		tc.clearTaskWorkInterrupt()
		stopIdx := len(batch)
		for i, req := range batch {
			if ran >= maxDrainPass || (t != nil && t.Killed()) {
				stopIdx = i
				break
			}
			runQueuedTaskWork(t, req)
			ran++
		}
		if stopIdx < len(batch) {
			tc.requeueRemainder(batch[stopIdx:])
			break
		}
	}
	if tc.reg != nil {
		tc.reg.pruneTaskCtxIfEmpty(tc)
	}
}

// endDrain clears tc.draining when drain stops before tc.pending is empty
// (maxDrainPass or a fatal signal). Requests that enqueue queued without an
// interrupt while tc.draining was set then get the interrupt that enqueue
// skipped.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) endDrain() {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if !tc.draining {
		return
	}
	tc.draining = false
	if len(tc.pending) > 0 && tc.enterWakeCh == nil && tc.task != nil {
		tc.taskWorkInterrupted = true
		tc.task.Interrupt()
	}
}

// requeueRemainder returns unexecuted requests to tc when a drain pass hits
// maxDrainPass or t.Killed() and re-registers TaskWork for non-deferred
// entries.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) requeueRemainder(rem []*Request) {
	if len(rem) == 0 {
		return
	}
	var regPending []*Request
	var defPending []*Request
	for _, req := range rem {
		if req.ring.deferTaskrun {
			defPending = append(defPending, req)
		} else {
			regPending = append(regPending, req)
		}
	}
	tc.mu.Lock()
	if len(regPending) > 0 {
		tc.pending = append(regPending, tc.pending...)
		for i, r := range tc.pending {
			r.twQueueKind = twQueuePending
			r.twSlot = i + 1
			r.inTaskQueue.Store(1)
		}
	}
	if len(defPending) > 0 {
		tc.deferred = append(defPending, tc.deferred...)
		for i, r := range tc.deferred {
			r.twQueueKind = twQueueDeferred
			r.twSlot = i + 1
			r.inTaskQueue.Store(1)
		}
	}
	if len(tc.pending) > 0 && !tc.registered {
		tc.registered = true
		if tc.task != nil {
			registerTaskWork(tc.task, tc)
		}
	}
	wakeCh := tc.enterWakeCh
	tc.mu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

// runQueuedTaskWork executes one request dequeued from taskCtx on its owner
// task goroutine.
func runQueuedTaskWork(t *kernel.Task, req *Request) {
	r := req.ring
	if !r.vfsfd.TryIncRef() {
		// Ring.Release is already cancelling every in-flight request.
		return
	}
	defer r.vfsfd.DecRef(t)

	r.decPendingTaskWork()

	if !req.tryEnterIssuingFromQueued() {
		// Cancel already won the single-winner transition into reqCompleting.
		return
	}

	// Detect owner exit, execve address-space replacement, or cross-process
	// execution before touching user memory or descriptor state. Same-process
	// unshare(CLONE_FILES) or close_range(CLOSE_RANGE_UNSHARE) keeps pending
	// requests alive because descriptor lookups use the captured req.id.fdTable
	// (N-3b), while tasks from another process are still rejected (MJ-1).
	if t == nil ||
		(req.id.hasMM && t.MemoryManager() != req.id.mm) ||
		(req.id.tg != nil && t.ThreadGroup() != req.id.tg) {
		req.finishFromIssuing(t, req.canceledResult(t, false), true)
		return
	}
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(t, req.canceledResult(t, false), true)
		return
	}

	// A task-bound route (a socket under SQPOLL or a linked successor off
	// the owner task) reaches task work before the poll-site start rule
	// runs. Apply the rule that dispatch computed before the first issue.
	if !req.PollArmed() && req.dispatchedSite == sitePoll {
		switch req.multishotStart {
		case startBadFD:
			req.finishFromIssuing(t, Result{Err: linuxerr.EBADFD}, true)
			return
		case startArm:
			req.armPollFirst(t)
			return
		}
	}

	// Clear req.woken before Issue while req.waitEntry stays registered on
	// req.file so any NotifyEvent arriving during Issue or before rearmPoll
	// publishes reqArmed is observed (lost-wake-free retry invariant N1).
	woken := req.woken.Swap(0) != 0

	ic := &IssueContext{
		Ctx:       contextWithCreds(t, req.id.creds),
		Task:      t,
		Ring:      r,
		IsRegular: req.isRegular,
		Woken:     woken,
	}
	res := req.desc.Issue(ic, req)
	if res.Parked {
		return
	}
	if res.Offload {
		// Keep req.waitEntry registered, so that returnToPoll can park req
		// without a readiness test (invariant N1).
		req.setDispatchedSite(siteWorker)
		req.dispatchWorker(t)
		return
	}
	if linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) && (res.PollMask != 0 || req.desc.PollMask != 0) {
		req.rearmPollTarget(t, res.PollFile, res.PollMask)
		return
	}
	req.finishFromIssuing(t, res, true)
}
