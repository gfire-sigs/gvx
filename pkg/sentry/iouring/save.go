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
	"cmp"
	goctx "context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/waiter"
)

// ErrBusy reports that active io_uring state prevents a checkpoint save.
var ErrBusy = errors.New("iouring: in-flight work prevents checkpoint")

// quiesceMaxPasses bounds convergence passes in QuiesceForSave. Overridden only
// by package tests verifying non-convergence returns ErrBusy.
var quiesceMaxPasses atomic.Int32

func init() {
	quiesceMaxPasses.Store(16)
}

func getQuiesceMaxPasses() int {
	n := int(quiesceMaxPasses.Load())
	if n <= 0 {
		return 16
	}
	return n
}

func setQuiesceMaxPasses(n int) int {
	return int(quiesceMaxPasses.Swap(int32(n)))
}

type timerPauseTarget struct {
	ts *timeoutState
	tm *ktime.SampledTimer
}

// PreQuiesceForSave runs phase 1 of the two-phase checkpoint wait before
// Kernel.Pause so the guest does not stall for the full quiesce timeout when a
// worker is blocked in a non-interruptible host call (C-2). It closes the
// sandbox worker dispatch gate, soft-interrupts running ClassWorker bodies so
// they unwind and requeue or complete (C-1, Section 9.2), and waits up to
// timeout for running workers to reach zero. It then waits for every pending
// ring teardown, whose holder (such as an SQPOLL poller stalled in a host
// call) no worker count shows. On timeout or context cancellation it reopens
// the gate and returns ErrBusy or ctx.Err().
func PreQuiesceForSave(ctx goctx.Context, k *kernel.Kernel, timeout time.Duration) error {
	if k == nil {
		return nil
	}
	reg := existingRegistryFor(k)
	if reg == nil || (reg.ringCount() == 0 && reg.workerCount() == 0 && reg.teardownRings.Load() == 0 && reg.pool.activeJobs() == 0) {
		return nil
	}
	deadline := time.Now().Add(timeout)
	// Evict idle lifecycle pool workers at once. Queued and running jobs
	// still finish; QuiesceForSave waits for them.
	reg.pool.beginDrain()
	// A worker can sit in an inline drop of a non-interruptible request,
	// which interruptForQuiesce skips. Abort drops so a SO_LINGER wait
	// cannot run out the deadline of the worker join below.
	reg.pool.abortDrops()
	if err := waitWorkersQuiesced(ctx, reg, deadline); err != nil {
		reopenWorkers(k, reg)
		return err
	}
	if err := reg.waitRingTeardownsUntil(ctx, deadline); err != nil {
		reopenWorkers(k, reg)
		return err
	}
	if err := reg.pool.waitIdleUntil(ctx, deadline); err != nil {
		reopenWorkers(k, reg)
		return err
	}
	return nil
}

// waitRingTeardownsUntil waits until no ring teardown of reg is pending, or
// until deadline (ErrBusy) or ctx ends. A teardown ends when the last holder
// of its teardown reference returns, which no event reports, so it polls.
func (reg *Registry) waitRingTeardownsUntil(ctx goctx.Context, deadline time.Time) error {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		n := reg.teardownRings.Load()
		if n == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: %d ring teardown(s) still pending", ErrBusy, n)
		}
		if timer == nil {
			timer = time.NewTimer(time.Millisecond)
		} else {
			timer.Reset(time.Millisecond)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// QuiesceForSave prepares all io_uring state on k for a checkpoint save after
// Kernel.Pause and Kernel.ReceiveTaskStatesChecked, and strictly before
// rpcfs/network quiescers (C-8) and Kernel.SaveTo.
//
// Non-deadlock invariant: Kernel.Pause already stopped every guest task and
// interrupted tasks parked in io_uring_enter (Ring.Wait installs
// waitRestartBlock and returns ERESTART_RESTARTBLOCK; waitSQSpace returns
// to_submit; registerSyncCancel returns EINTR, or its count when only won
// targets remain), so zero tasks hold engine locks or block inside io_uring
// when QuiesceForSave runs.
func QuiesceForSave(ctx goctx.Context, k *kernel.Kernel, timeout time.Duration) error {
	if k == nil {
		return nil
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return nil
	}
	deadline := time.Now().Add(timeout)
	reg.pool.beginDrain()
	// The kernel is paused: no guest can end a linger now, so a blocking
	// drop would only run out the deadline. Interrupt it.
	reg.pool.abortDrops()

	// Block new foreign pollCallback.NotifyEvent callbacks and wait until every
	// mid-flight NotifyEvent that passed before quiesce began has exited. Late
	// readiness changes while quiesced are caught by the full armed rescan on
	// resume and restore (M-1, M-2). Bounded by deadline (D-1).
	if err := reg.beginQuiesceCallbacksUntil(ctx, deadline); err != nil {
		ResumeAfterSave(k)
		return err
	}

	sctx := k.SupervisorContext()
	rings := reg.snapshotRings()
	for i, r := range rings {
		err := r.pauseSQPollUntil(ctx, deadline)
		r.vfsfd.DecRef(sctx)
		if err != nil {
			for _, rem := range rings[i+1:] {
				rem.vfsfd.DecRef(sctx)
			}
			ResumeAfterSave(k)
			return err
		}
	}

	if err := waitWorkersQuiesced(ctx, reg, deadline); err != nil {
		ResumeAfterSave(k)
		return err
	}

	// Fixed-point convergence loop: pause all armed ktime.SampledTimers, join
	// any in-flight NotifyTimer callbacks, settle every parked futex watcher
	// with a pause continuation (pauseFutexWaits; a delivered wake still
	// completes per M-3, and futex.Manager buckets end empty for
	// state:"zerovalue"), and wait until Registry.goroutines counts zero
	// engine goroutines of any kind.
	// Every wait is bounded by deadline (D-1), and convergence is verified as
	// an explicit postcondition (verifyQuiesced / assertQuiescedLocked) rather
	// than inferred; exhausting the pass bound or deadline rolls back and
	// returns ErrBusy (Q-1).
	var lastErr error
	converged := false
	for range getQuiesceMaxPasses() {
		rings = reg.snapshotRings()
		for i, r := range rings {
			var toPause []timerPauseTarget

			r.mu.Lock()
			for _, req := range r.timeouts {
				if req != nil && req.timeout != nil && req.timeout.timer != nil && req.timeout.paused.Load() == 0 {
					toPause = append(toPause, timerPauseTarget{ts: req.timeout, tm: req.timeout.timer})
				}
			}
			for _, req := range r.linkTimeouts {
				if req != nil && req.timeout != nil && req.timeout.timer != nil && req.timeout.paused.Load() == 0 {
					toPause = append(toPause, timerPauseTarget{ts: req.timeout, tm: req.timeout.timer})
				}
			}
			r.mu.Unlock()

			for _, target := range toPause {
				target.ts.pauseForQuiesce(target.tm)
			}
			err := r.waitTaskWorkNotifyIdleUntil(ctx, deadline)
			r.vfsfd.DecRef(sctx)
			if err != nil {
				for _, rem := range rings[i+1:] {
					rem.vfsfd.DecRef(sctx)
				}
				ResumeAfterSave(k)
				return err
			}
		}

		if err := reg.waitTimerCallbacksIdleUntil(ctx, deadline); err != nil {
			ResumeAfterSave(k)
			return err
		}

		pauseFutexWaits(reg)

		if err := reg.pool.waitIdleUntil(ctx, deadline); err != nil {
			ResumeAfterSave(k)
			return fmt.Errorf("%w: %d lifecycle pool job(s) still active", err, reg.pool.activeJobs())
		}

		if reg.workers.runningCount() > 0 {
			if err := waitWorkersQuiesced(ctx, reg, deadline); err != nil {
				ResumeAfterSave(k)
				return err
			}
		}

		// A laneDrop re-arm job or a laneCont linked FUTEX_WAIT can sit in
		// Issue during the first pass and park a fresh watcher after it.
		// Every such job has returned now, so pause again, then wait for the
		// jobs that a pause continuation queues for a delivered wake (M-3).
		pauseFutexWaits(reg)
		if err := reg.pool.waitIdleUntil(ctx, deadline); err != nil {
			ResumeAfterSave(k)
			return fmt.Errorf("%w: %d lifecycle pool job(s) still active", err, reg.pool.activeJobs())
		}

		// Join every remaining tracked engine goroutine (spawn.go), for
		// example a futex re-arm helper.
		if err := reg.goroutines.waitIdleUntil(ctx, deadline); err != nil {
			ResumeAfterSave(k)
			return fmt.Errorf("%w: engine goroutines still live: %s", err, reg.goroutines.describe())
		}

		lastErr = verifyQuiesced(sctx, reg)
		if lastErr == nil {
			converged = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
	}
	if !converged {
		ResumeAfterSave(k)
		return fmt.Errorf("%w: quiesce did not converge: %w", ErrBusy, lastErr)
	}

	// M-7: Clear non-owning SQPOLL creator pointers, scrub dead non-owning
	// MemoryManager references in fixed buffers and provided buffer rings,
	// and invalidate unsavable mappings on any live MM pinned by inflight
	// cross-process requests (e.g. CLONE_BUFFERS or cross-process PBUF_RING)
	// whose owning process may already have exited.
	rings = reg.snapshotRings()
	invalidatedMMs := make(map[*mm.MemoryManager]struct{})
	invalidatedMappables := make(map[memmap.Mappable]struct{})
	var scrubErr error
	for _, r := range rings {
		if sp := r.sqPoll; sp != nil {
			validateSQPollForSave(sctx, r, sp)
		}
		if scrubErr == nil {
			scrubErr = scrubRingMMsForSave(sctx, r, invalidatedMMs, invalidatedMappables)
		}
		r.vfsfd.DecRef(sctx)
	}
	if scrubErr != nil {
		ResumeAfterSave(k)
		return scrubErr
	}

	// Stamp FIFO order onto sandbox-queued worker requests (C-7) so
	// Registry.StateFields remains wire-compatible with pre-M13 bundles.
	reg.workers.tagQueuedForSave()
	return nil
}

func waitWorkersQuiesced(ctx goctx.Context, reg *Registry, deadline time.Time) error {
	for {
		running, idleCh := reg.workers.closeGate()
		if running == 0 {
			return nil
		}
		reg.workers.interruptForQuiesce()

		rem := time.Until(deadline)
		if rem <= 0 {
			// Re-check once after interruptForQuiesce in case workers exited.
			if reg.workers.runningCount() == 0 {
				return nil
			}
			return ErrBusy
		}

		timer := time.NewTimer(rem)
		// A running body can become interruptible after it starts (an OPENAT
		// that reaches a FIFO open wait), so poll interruptForQuiesce again.
		repoll := time.NewTimer(min(rem, quiesceRepollInterval))
		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-idleCh:
			timer.Stop()
			repoll.Stop()
		case <-repoll.C:
			timer.Stop()
		case <-timer.C:
			repoll.Stop()
			if reg.workers.runningCount() == 0 {
				return nil
			}
			return ErrBusy
		case <-ctxDone:
			timer.Stop()
			repoll.Stop()
			return ctx.Err()
		}
	}
}

// quiesceRepollInterval bounds how long waitWorkersQuiesced waits before it
// soft-interrupts running workers again.
const quiesceRepollInterval = 10 * time.Millisecond

// waitChanUntil waits for ch to close before deadline or ctx cancellation.
func waitChanUntil(ctx goctx.Context, ch <-chan struct{}, deadline time.Time) error {
	select {
	case <-ch:
		return nil
	default:
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		select {
		case <-ch:
			return nil
		default:
			return ErrBusy
		}
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case <-ch:
		return nil
	case <-timer.C:
		select {
		case <-ch:
			return nil
		default:
			return ErrBusy
		}
	case <-ctxDone:
		return ctx.Err()
	}
}

// pauseFutexWaits claims every futex wait parked in reqWaiting and settles
// its watcher with a pause continuation (Section 6.2). It never waits for a
// watcher: QuiesceForSave waits for tracked goroutines up to its deadline.
func pauseFutexWaits(reg *Registry) {
	for _, r := range reg.snapshotRings() {
		var waits []*Request
		r.mu.Lock()
		for _, req := range r.inflight {
			if req != nil && req.futexWS != nil && req.state.Load() == reqWaiting {
				waits = append(waits, req)
			}
		}
		r.mu.Unlock()
		for _, req := range waits {
			if !req.tryEnterIssuingFromWaiting() {
				continue
			}
			if ws := r.takeFutexWatch(req); ws != nil {
				ws.settle(func(ctx context.Context, woken bool, idx int) {
					r.pauseFutexWait(ctx, req, ws.waitv, woken, idx)
				})
			} else {
				req.tryWaitFromIssuing()
			}
		}
		r.vfsfd.DecRef(supervisorContext(r.k))
	}
}

// testFutexPauseHook is an optional test-only hook. pauseFutexWait and the
// re-arm job call it after they record a futex wait as paused and before
// they act on that decision. Production code leaves it nil.
var testFutexPauseHook atomic.Pointer[func()]

func setTestFutexPauseHook(fn func()) {
	if fn == nil {
		testFutexPauseHook.Store(nil)
		return
	}
	testFutexPauseHook.Store(&fn)
}

func runTestFutexPauseHook() {
	if hp := testFutexPauseHook.Load(); hp != nil && *hp != nil {
		(*hp)()
	}
}

// pauseFutexWait is the pause continuation that the watcher of req runs
// after fm.WaitComplete. A delivered wake completes req (M-3). Otherwise req
// waits as futexPaused while quiesce lasts. If rollback already ended the
// quiesce, req re-arms on laneDrop; its watcher has detached, so at most
// one watcher exists for req (R-1).
func (r *Ring) pauseFutexWait(ctx context.Context, req *Request, waitv, woken bool, idx int) {
	if woken {
		r.setFutexWatch(req, nil, false)
		req.finishFromIssuing(ctx, futexWokenResult(waitv, idx), true)
		return
	}
	paused, waited := r.pauseFutexIfQuiescing(req)
	runTestFutexPauseHook()
	if !paused {
		r.submitFutexRearm(req)
		return
	}
	if waited && req.cancelled.Load() != 0 {
		req.cancel(ctx)
	}
}

// submitFutexRearm re-issues the futex wait req, which the caller holds in
// reqIssuing, on laneDrop. WaitPrepare can fault on guest memory, so it
// never runs on ResumeAfterSave or a watcher.
func (r *Ring) submitFutexRearm(req *Request) {
	r.registry.submitDrop(supervisorContext(r.k), func(dctx context.Context) {
		if req.cancelled.Load() != 0 {
			req.finishFromIssuing(dctx, req.canceledResult(dctx, false), true)
			return
		}
		// A quiesce that began after the rollback pauses req again.
		if paused, waited := r.pauseFutexIfQuiescing(req); paused {
			runTestFutexPauseHook()
			if waited && req.cancelled.Load() != 0 {
				req.cancel(dctx)
			}
			return
		}
		ic := &IssueContext{
			Ctx:         dctx,
			Ring:        r,
			FromSQPoll:  r.sqPoll != nil,
			FutexResume: true,
		}
		res := req.desc.Issue(ic, req)
		if !res.Parked {
			// If another checkpoint quiesce aborted dropContext while
			// WaitPrepare was faulting in the guest futex word, mm.LoadUint32
			// translates ErrInterrupted into EFAULT. Re-pause while quiesce
			// or drop abort is active, or retry on a fresh dropContext if a
			// rollback already ended it, instead of failing the guest wait
			// with a spurious -EFAULT CQE.
			if linuxerr.Equals(linuxerr.EFAULT, res.Err) && (dctx.Interrupted() || r.registry.isQuiescing()) {
				if paused, waited := r.pauseFutexIfQuiescing(req); paused {
					if waited && req.cancelled.Load() != 0 {
						req.cancel(dctx)
					}
					return
				}
				if dctx.Interrupted() {
					r.mu.Lock()
					closed := r.closed
					r.mu.Unlock()
					if closed || req.cancelled.Load() != 0 {
						req.finishFromIssuing(dctx, req.canceledResult(dctx, false), true)
						return
					}
					r.submitFutexRearm(req)
					return
				}
			}
			req.finishFromIssuing(dctx, res, true)
		}
	})
}

// assertQuiescedLocked verifies every per-ring quiescence postcondition under
// r.mu: every armed timer is paused, every inflight request is in a quiescent
// state with no uncommitted provided buffer, every waiting futex request is
// paused with no attached watcher, every armed poll request keeps its waiter
// registration, and no unsavable waiter queue entry remains (Q-1, C-4, C-5).
// It returns the number of inflight requests with a gated waiter registered,
// which verifyQuiesced matches against Registry.gatedWaiters.
//
// Quiesce audit rule: engine goroutines and foreign callback sources need no
// manual entry here. Every goroutine starts through goroutineTracker.spawn
// (spawn.go) and every foreign callback registers through a wrapper in
// callbacks.go; the checkquiesce analyzer of tools/gvisorlint rejects any
// other site. A new wrapper must name the quiesce mechanism that excludes its
// source and, for state that stays registered across save, a postcondition
// here or in verifyQuiesced.
//
// +checklocks:r.mu
func (r *Ring) assertQuiescedLocked() (gatedWaiters int64, err error) {
	if r.unsavableCQWaiters.Load() != 0 || r.syncCancelWaiters.Load() != 0 || !r.syncCancelQueue.IsEmpty() {
		return 0, errors.New("unsavable waiter entry still registered on ring")
	}
	for _, req := range r.timeouts {
		if req != nil && req.timeout != nil && req.timeout.timer != nil && req.timeout.paused.Load() == 0 {
			return 0, errors.New("timeout timer is still running unpaused")
		}
	}
	for _, req := range r.linkTimeouts {
		if req != nil && req.timeout != nil && req.timeout.timer != nil && req.timeout.paused.Load() == 0 {
			return 0, errors.New("link timeout timer is still running unpaused")
		}
	}
	for _, req := range r.inflight {
		if req == nil {
			continue
		}
		st := req.state.Load()
		switch st {
		case reqDeferred, reqArmed, reqWaiting, reqQueued:
		default:
			return 0, fmt.Errorf("inflight request in transient state %d", st)
		}
		if req.partner != nil || req.partnerParked || req.partnerPosted {
			return 0, errors.New("nosave partner state still attached to inflight request")
		}
		if req.pbuf.active {
			return 0, errors.New("uncommitted provided buffer on parked request")
		}
		if req.futexWS != nil {
			return 0, errors.New("futex watcher still attached to request")
		}
		if (req.SQE.Opcode == linux.IORING_OP_FUTEX_WAIT || req.SQE.Opcode == linux.IORING_OP_FUTEX_WAITV) &&
			st == reqWaiting && !req.futexPaused {
			return 0, errors.New("futex wait request is not paused")
		}
		if st == reqArmed && req.waitRegistered.Load() == 0 {
			return 0, errors.New("armed request missing waiter registration")
		}
		if req.waitRegistered.Load() != 0 {
			gatedWaiters++
		}
	}
	return gatedWaiters, nil
}

// verifyQuiesced checks every registry-wide and per-ring quiescence
// postcondition before QuiesceForSave returns nil (and is shared with tests).
// It requires zero tracked engine goroutines and zero foreign callbacks in
// flight (liveEngineGoroutines), and it requires Registry.gatedWaiters to
// equal the inflight requests that hold a gated waiter registration, so a
// registration that bypassed callbacks.go or outlived its request fails the
// save. See the quiesce audit rule on assertQuiescedLocked.
func verifyQuiesced(sctx context.Context, reg *Registry) error {
	if reg == nil {
		return nil
	}
	if !reg.isQuiescing() {
		return errors.New("callback quiesce gate is not active")
	}
	if reg.workers != nil && !reg.workers.isGateClosed() {
		return errors.New("worker dispatch gate is not closed")
	}
	if reg.workerBlockWaiters.Load() != 0 {
		return errors.New("unsavable worker channel waiter still registered")
	}
	gated, err := verifyRingsQuiesced(sctx, reg)
	if err != nil {
		return err
	}
	// Check goroutines only after verifyRingsQuiesced dropped its snapshot
	// references. A dropped reference can be the last one, and the Release
	// it runs can start engine work that this check must observe.
	if n := reg.pool.activeJobs(); n != 0 {
		return fmt.Errorf("%d lifecycle pool job(s) still active", n)
	}
	if n := reg.teardownRings.Load(); n != 0 {
		return fmt.Errorf("%d ring teardown(s) still pending", n)
	}
	if live := reg.liveEngineGoroutines(); live != 0 {
		return fmt.Errorf("%d engine goroutine(s) or foreign callback(s) still live (%s)", live, reg.goroutines.describe())
	}
	if got := reg.gatedWaiters.Load(); got != gated {
		return fmt.Errorf("%d gated waiter registration(s) recorded, %d inflight request(s) hold one", got, gated)
	}
	return nil
}

// verifyRingsQuiesced runs the per-ring postconditions of verifyQuiesced on
// a snapshot of reg's rings. It drops every snapshot reference before it
// returns and reports the inflight requests that hold a gated waiter.
func verifyRingsQuiesced(sctx context.Context, reg *Registry) (int64, error) {
	rings := reg.snapshotRings()
	defer func() {
		for _, r := range rings {
			r.vfsfd.DecRef(sctx)
		}
	}()
	var gated int64
	for _, r := range rings {
		if sp := r.sqPoll; sp != nil {
			sp.mu.Lock()
			running := sp.started && !sp.stopped && !sp.paused
			sp.mu.Unlock()
			if running {
				return 0, errors.New("sqpoll poller is still running")
			}
		}
		r.mu.Lock()
		n, err := r.assertQuiescedLocked()
		r.mu.Unlock()
		if err != nil {
			return 0, err
		}
		gated += n
	}
	return gated, nil
}

func validateSQPollForSave(sctx context.Context, r *Ring, sp *sqPoll) {
	sp.mu.Lock()
	if !sp.isLiveLocked() {
		sp.clearCreatorPointersLocked()
		sp.mu.Unlock()
		return
	}
	m := sp.creatorMM
	fdt := sp.creatorFDTable
	sp.mu.Unlock()

	invalid := false
	if m != nil {
		if m.IncUsers() {
			m.DecUsers(sctx)
		} else {
			invalid = true
		}
	}
	if !invalid && fdt != nil {
		if fdt.TryIncRef() {
			fdt.DecRef(sctx)
		} else {
			// A process that called unshare(CLONE_FILES) can drop its old
			// FDTable while keeping its MemoryManager alive for fixed-file
			// SQPOLL operations. Clear only the stale FDTable pointer rather
			// than killing the live poller.
			sp.mu.Lock()
			if sp.creatorFDTable == fdt {
				sp.creatorFDTable = nil
			}
			sp.mu.Unlock()
		}
	}
	if !invalid && sp.creatorExecedWithMM(m) {
		invalid = true
	}
	if invalid {
		r.sqPollAdmissionClosed.Store(1)
		sp.dead.Store(1)
		sp.mu.Lock()
		sp.stopped = true
		sp.paused = false
		if !sp.stopClosed {
			sp.stopClosed = true
			close(sp.stopCh)
		}
		sp.clearCreatorPointersLocked()
		sp.mu.Unlock()
		r.wakeWaiters(waiter.WritableEvents | waiter.EventHUp)
	}
}

func scrubRingMMsForSave(sctx context.Context, r *Ring, invalidated map[*mm.MemoryManager]struct{}, invalidatedMappables map[memmap.Mappable]struct{}) error {
	var liveMMs []*mm.MemoryManager
	// Keep r.account.mm intact even after the creator exits (users == 0) so
	// two rings from the same exited process still match across checkpoint and
	// restore; MemoryManager.DecUsers already cleared its mappings and AS.
	if m := r.account.mm; m != nil && m.IncUsers() {
		liveMMs = append(liveMMs, m)
		m.DecUsers(sctx)
	}
	r.tableMu.Lock()
	for _, slot := range r.bufs.slots {
		if slot == nil || slot.buf == nil || slot.buf.mm == nil {
			continue
		}
		m := slot.buf.mm
		if m.IncUsers() {
			liveMMs = append(liveMMs, m)
			m.DecUsers(sctx)
		} else {
			slot.buf.mm = nil
		}
	}
	for _, g := range r.pbufs.groups {
		if g == nil || g.ringMM == nil {
			continue
		}
		m := g.ringMM
		if m.IncUsers() {
			liveMMs = append(liveMMs, m)
			m.DecUsers(sctx)
		} else {
			g.ringMM = nil
		}
	}
	r.tableMu.Unlock()

	var collectReqMMs func(req *Request)
	collectReqMMs = func(req *Request) {
		for cur := req; cur != nil; cur = cur.linkNext {
			if cur.bufMM != nil {
				liveMMs = append(liveMMs, cur.bufMM)
			}
			if cur.id.mm != nil {
				liveMMs = append(liveMMs, cur.id.mm)
			}
			liveMMs = append(liveMMs, cur.extraMMs...)
			if cur.linkTimeout != nil {
				collectReqMMs(cur.linkTimeout)
			}
		}
	}
	r.mu.Lock()
	for _, req := range r.inflight {
		collectReqMMs(req)
	}
	r.mu.Unlock()

	for _, m := range liveMMs {
		if m == nil {
			continue
		}
		if _, done := invalidated[m]; done {
			continue
		}
		invalidated[m] = struct{}{}
		if m.IncUsers() {
			err := m.InvalidateUnsavable(sctx, invalidatedMappables)
			m.DecUsers(sctx)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func reopenWorkers(k *kernel.Kernel, reg *Registry) {
	if reg == nil {
		return
	}
	sctx := context.Background()
	if k != nil {
		sctx = k.SupervisorContext()
	}
	// Reopen drops and open the worker dispatch gate BEFORE draining per-ring
	// workerCap queues so concurrent submissions never observe a closed gate
	// after drainReady has already passed their ring.
	reg.pool.resumeDrops()
	reg.pool.endDrain()
	reg.workers.openGate()
	rings := reg.snapshotRings()
	for _, r := range rings {
		resumeRingPausedFutexes(r)
		r.workerCap.drainReady(reg.workers)
		r.vfsfd.DecRef(sctx)
	}
}

// ResumeAfterSave restarts io_uring background activity paused by
// PreQuiesceForSave or QuiesceForSave after a checkpoint attempt finishes
// (LeaveRunning=true or rollback on error) and rescans every armed request for
// readiness changes that occurred while quiesced (M-2).
func ResumeAfterSave(k *kernel.Kernel) {
	if k == nil {
		return
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return
	}
	sctx := k.SupervisorContext()
	reg.workers.clearQueuedTags()
	// Reopen drops, end callback quiesce, and open the worker dispatch gate
	// before resuming timers or non-timer rings so any timer armed or worker
	// submitted by an immediately-expiring resumed chain never observes
	// isQuiescing() == true or a closed worker gate. Every timer operation is
	// serialized via timeoutState.resumeMu (destroyTimerSafe / ensureResumed).
	reg.pool.resumeDrops()
	reg.pool.endDrain()
	reg.endQuiesceCallbacks()
	reg.workers.openGate()
	rings := reg.snapshotRings()
	for _, r := range rings {
		resumeRingTimers(r)
	}
	for _, r := range rings {
		resumeRingNonTimers(r)
		r.workerCap.drainReady(reg.workers)
		r.resumeSQPoll()
		r.vfsfd.DecRef(sctx)
	}
}

// PrepareAfterRestore rebuilds all cross-object derived io_uring state on a
// freshly loaded kernel before Kernel.Start runs (M-4, M-5, M-6). It never
// touches task interrupts or spawns background goroutines.
func PrepareAfterRestore(_ goctx.Context, k *kernel.Kernel) error {
	if k == nil {
		return nil
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return nil
	}
	if !reg.restoredPrepared.CompareAndSwap(0, 1) {
		return nil
	}
	sctx := k.SupervisorContext()
	mf := k.MemoryFile()

	// Step 1: Rebuild taskCtx exit mirrors and O(1) Request queue slot indices
	// while tallying per-ring pending task-work counts (M-4, M-5).
	ringPendingTW := make(map[*Ring]int)
	reg.mu.Lock()
	tcs := make([]*taskCtx, 0, len(reg.tasks))
	for _, tc := range reg.tasks {
		if tc != nil {
			tcs = append(tcs, tc)
		}
	}
	rings := make([]*Ring, 0, len(reg.ringSet))
	for r := range reg.ringSet {
		if r != nil {
			rings = append(rings, r)
		}
	}
	reg.mu.Unlock()

	for _, tc := range tcs {
		tc.mu.Lock()
		if tc.exited || (tc.task != nil && tc.task.ExitState() != kernel.TaskExitNone) {
			tc.exited = true
			tc.exitedAtomic.Store(1)
		}
		for i, req := range tc.pending {
			if req != nil {
				req.twQueueKind = twQueuePending
				req.twSlot = i + 1
				req.inTaskQueue.Store(1)
				if req.ring != nil {
					ringPendingTW[req.ring]++
				}
			}
		}
		for i, req := range tc.deferred {
			if req != nil {
				req.twQueueKind = twQueueDeferred
				req.twSlot = i + 1
				req.inTaskQueue.Store(1)
				if req.ring != nil {
					ringPendingTW[req.ring]++
				}
			}
		}
		tc.mu.Unlock()
	}

	// Step 2: Rebuild per-ring inflightWG, O(1) slot indices, pbuf MemoryFile
	// bindings, derived pendingTaskWork/IORING_SQ_TASKRUN (M-5), sqPoll
	// contexts, and collect sandbox-queued worker requests (C-7).
	var (
		queuedWorkers []*Request
		gatedWaiters  int64
	)
	for _, r := range rings {
		r.tableMu.Lock()
		r.pbufs.afterLoadLocked(mf)
		r.eventFDAtomic.Store(r.eventFD)
		r.tableMu.Unlock()

		r.mu.Lock()
		// One teardown reference per inflight request on top of the base
		// that afterLoad set (T-1); pollers and notifiers take theirs when
		// they start.
		r.teardownRefs.Add(int32(len(r.inflight)))
		if len(r.inflight) > 0 {
			r.inflightWG.Add(len(r.inflight))
			for i, req := range r.inflight {
				if req == nil {
					continue
				}
				req.inflightSlot = i + 1
				req.inRingList.Store(1)
				if req.bufMM != nil || len(req.extraMMs) > 0 || len(req.extraFDTables) > 0 {
					req.hasTransientPin.Store(1)
				}
				if req.workerQueueSeq > 0 {
					queuedWorkers = append(queuedWorkers, req)
				}
				if req.waitRegistered.Load() != 0 {
					gatedWaiters++
				}
			}
		}
		for i, req := range r.timeouts {
			if req != nil {
				req.timeoutSlot = i + 1
				if req.timeout != nil && req.timeout.timer != nil {
					req.timeout.paused.Store(1)
					req.timeout.restoredUninit.Store(1)
				}
			}
		}
		for i, req := range r.countTimeouts {
			if req != nil {
				req.countHeapSlot = i + 1
			}
		}
		for i, req := range r.linkTimeouts {
			if req != nil {
				req.timeoutSlot = i + 1
				if req.timeout != nil && req.timeout.timer != nil {
					req.timeout.paused.Store(1)
					req.timeout.restoredUninit.Store(1)
				}
			}
		}
		for i, req := range r.drainQueue {
			if req != nil {
				req.drainSlot = i + 1
			}
		}
		// sqPollAdmissionClosed is nosave. A poller that stopped or died
		// before the save had its creator exec or exit, or its ring close,
		// so admission stays closed after restore (LC-6). sqPoll.mu is a
		// leaf lock.
		if sp := r.sqPoll; sp != nil {
			sp.mu.Lock()
			live := sp.isLiveLocked()
			sp.mu.Unlock()
			if !live {
				r.sqPollAdmissionClosed.Store(1)
			}
		}
		deferredCount := len(r.deferredMsgs)
		r.mu.Unlock()

		pending := ringPendingTW[r] + deferredCount
		r.taskrunMu.Lock()
		r.pendingTaskWork = pending
		r.deferNotifyPending = false
		r.deferNotifyEventFD = false
		r.notifyClosed = false
		if r.taskrunFlag {
			if pending > 0 {
				r.mem.orSQFlags(linux.IORING_SQ_TASKRUN)
			} else {
				r.mem.andNotSQFlags(linux.IORING_SQ_TASKRUN)
			}
		}
		r.taskrunMu.Unlock()

		if sp := r.sqPoll; sp != nil {
			sp.sctx = sctx
			sp.dropCtx = sqPollDropCtx{Context: sctx, sp: sp}
			sp.mu.Lock()
			if !sp.isLiveLocked() {
				sp.clearCreatorPointersLocked()
			}
			sp.mu.Unlock()
		}
	}

	reg.gatedWaiters.Store(gatedWaiters)

	// Step 3: Restore sandbox workerPool queue in strict global FIFO order
	// while keeping the dispatch gate closed until StartAfterRestore.
	slices.SortFunc(queuedWorkers, func(a, b *Request) int {
		return cmp.Compare(a.workerQueueSeq, b.workerQueueSeq)
	})
	for _, req := range queuedWorkers {
		req.workerQueueSeq = 0
		if req.ring != nil {
			req.ring.workerCap.addRestoredQueued(1)
		}
		reg.workers.restoreQueued(req)
	}
	return nil
}

// StartAfterRestore activates timers, re-arms futexes, enqueues every armed
// request for a readiness pass (M-1), opens worker dispatch, and restarts live
// SQPOLL pollers. Call it strictly after Kernel.Start initializes every task's
// platform context (M-6) and before guest tasks execute user code.
func StartAfterRestore(_ goctx.Context, k *kernel.Kernel) error {
	if k == nil {
		return nil
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return nil
	}
	sctx := k.SupervisorContext()
	reg.restoredPending.Store(0)
	reg.restoredPrepared.Store(0)

	// End callback quiesce and open the worker dispatch gate before resuming
	// timers or non-timer rings so newly armed timers and worker follow-ups
	// never observe quiescing/closed-gate state. Every SampledTimer operation
	// serializes through timeoutState.resumeMu (destroyTimerSafe/ensureResumed).
	reg.endQuiesceCallbacks()
	reg.workers.openGate()
	rings := reg.snapshotRings()
	for _, r := range rings {
		resumeRingTimers(r)
	}
	for _, r := range rings {
		resumeRingNonTimers(r)
		r.workerCap.drainReady(reg.workers)
		r.resumeSQPoll()
		r.vfsfd.DecRef(sctx)
	}
	return nil
}

// ResumeAfterRestore runs both PrepareAfterRestore and StartAfterRestore for
// callers whose restored kernel tasks are already started.
func ResumeAfterRestore(ctx goctx.Context, k *kernel.Kernel) error {
	if err := PrepareAfterRestore(ctx, k); err != nil {
		return err
	}
	return StartAfterRestore(ctx, k)
}

// resumeRingTimers resumes all paused/restored timers on r.
func resumeRingTimers(r *Ring) {
	var timers []timerPauseTarget
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	for _, req := range r.timeouts {
		if req != nil && req.timeout != nil && req.timeout.timer != nil {
			timers = append(timers, timerPauseTarget{ts: req.timeout, tm: req.timeout.timer})
		}
	}
	for _, req := range r.linkTimeouts {
		if req != nil && req.timeout != nil && req.timeout.timer != nil {
			timers = append(timers, timerPauseTarget{ts: req.timeout, tm: req.timeout.timer})
		}
	}
	r.mu.Unlock()

	for _, target := range timers {
		target.ts.resumeForRestart(target.tm)
	}
}

// resumeRingPausedFutexes re-arms any futex waits on r that were paused during
// PreQuiesceForSave or QuiesceForSave.
func resumeRingPausedFutexes(r *Ring) {
	var futexReqs []*Request
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	for _, req := range r.inflight {
		if req != nil && req.futexPaused {
			futexReqs = append(futexReqs, req)
		}
	}
	r.mu.Unlock()
	rearmPausedFutexes(r, futexReqs)
}

func rearmPausedFutexes(r *Ring, futexReqs []*Request) {
	for _, req := range futexReqs {
		if !req.tryEnterIssuingFromWaiting() {
			continue
		}
		if !req.futexPaused {
			req.tryWaitFromIssuing()
			continue
		}
		r.setFutexWatch(req, nil, false)
		r.submitFutexRearm(req)
	}
}

// resumeRingNonTimers re-arms paused futex requests (M-3) and enqueues every
// reqArmed request for one readiness pass (M-1, M-2).
func resumeRingNonTimers(r *Ring) {
	var (
		futexReqs []*Request
		armedReqs []*Request
	)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	for _, req := range r.inflight {
		if req == nil {
			continue
		}
		if req.futexPaused {
			futexReqs = append(futexReqs, req)
		} else if req.state.Load() == reqArmed {
			armedReqs = append(armedReqs, req)
		}
	}
	r.mu.Unlock()

	rearmPausedFutexes(r, futexReqs)

	// M-1 / M-2: Enqueue every armed request unconditionally for one readiness
	// pass. pollCallback.NotifyEvent's quiesce gate (arm.go) drops late wakes
	// while quiescing without setting req.woken, so this unconditional rescan
	// is the sole recovery mechanism for wakes missed during quiesce or save;
	// never make this loop conditional on req.woken. For surviving POLL_ADD
	// requests whose owner task already exited, enqueue only if woken or
	// currently ready so non-ready survivors stay parked.
	for _, req := range armedReqs {
		tc := req.ownerTaskCtx
		if tc == nil {
			continue
		}
		if tc.isExited() && req.woken.Load() == 0 && !armedRequestReadyNow(req) {
			continue
		}
		if !req.tryEnqueueFromArmed() {
			continue
		}
		selfEventFD := req.waitEventFD != nil && req.waitEventFD == r.eventFDAtomic.Load()
		tc.enqueueWithWakeSource(req, false, selfEventFD)
	}
}

func armedRequestReadyNow(req *Request) bool {
	if req == nil {
		return false
	}
	if pa, ok := req.args.(*pollArgs); ok && pa != nil {
		revents, closed := pollTargetReadiness(req.file, pa.targetRing, pa.pollMask)
		return revents != 0 || closed
	}
	wf := req.waitFile
	if wf == nil {
		wf = req.file
	}
	mask := req.waitMask
	if mask == 0 {
		mask = req.desc.PollMask
	}
	if wf != nil && mask != 0 {
		return wf.Readiness(mask)&mask != 0
	}
	return false
}

// Shutdown cancels all remaining io_uring activity on k and waits for every
// SQPOLL poller, worker, notifier, futex watcher, and lifecycle pool
// goroutine (Registry.goroutines) to exit before the sandbox
// destroys its MemoryFile.
func Shutdown(_ goctx.Context, k *kernel.Kernel) {
	if k == nil {
		return
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return
	}
	// D-5: A restored kernel whose Sandbox.Run (and therefore StartAfterRestore)
	// never ran has zero active engine goroutines: Registry.afterLoad kept the
	// worker dispatch gate closed and cbState quiescing, PrepareAfterRestore
	// rebuilt only in-memory indices without spawning workers, SQPOLL pollers,
	// timers, futex watchers, or async helpers, and loaded SampledTimers stay
	// paused with no goroutine until Resume. Returning early here is therefore
	// safe and leaves no goroutine referencing MemoryFile.
	if reg.restoredPending.Load() != 0 {
		reg.goroutines.waitIdle(blocker{})
		if reg.hooksHeld.CompareAndSwap(1, 0) {
			releaseTaskHooks()
		}
		return
	}

	sctx := k.SupervisorContext()
	reg.endQuiesceCallbacks()
	// Idle pool workers exit at once; queued jobs still run, and their
	// blocking waits return early.
	reg.pool.beginDrain()
	reg.pool.abortDrops()

	rings := reg.snapshotRings()
	for _, r := range rings {
		r.stopSQPoll(sctx)
		// Mark closed before cancelling so IOSQE_IO_HARDLINK chains cancel
		// instead of admitting successors behind the closed worker gate.
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		for {
			r.mu.Lock()
			if len(r.inflight) == 0 {
				r.mu.Unlock()
				break
			}
			inflight := append([]*Request(nil), r.inflight...)
			r.mu.Unlock()
			progress := false
			for _, req := range inflight {
				if req.cancel(sctx) {
					progress = true
				}
			}
			if !progress {
				break
			}
		}
		r.inflightWG.Wait()
		r.waitTaskWorkNotifyIdle()
		r.vfsfd.DecRef(sctx)
	}

	// Open the worker gate so any cancelled requests left in workerPool.queue
	// drain immediately and exit runLoop, then wait for running workers and
	// async helpers to finish.
	reg.workers.openGate()
	for {
		running, idleCh := reg.workers.closeGate()
		if running == 0 {
			break
		}
		<-idleCh
	}
	reg.workers.openGate()
	reg.waitTimerCallbacksIdle()
	b := blocker{}
	reg.pool.waitIdle(b)
	reg.goroutines.waitIdle(b)
	if reg.hooksHeld.CompareAndSwap(1, 0) {
		releaseTaskHooks()
	}
}
