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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/waiter"
)

// WaitSpec configures a completion wait inside io_uring_enter(2).
//
// +stateify savable
type WaitSpec struct {
	MinComplete uint32
	HasDeadline bool
	Deadline    ktime.Time
	HasSigMask  bool
	SigMask     linux.SignalSet
}

// waitRestartBlock resumes an interrupted io_uring_enter wait with the
// original deadline, temporary signal mask, and to_submit equal to zero.
//
// +stateify savable
type waitRestartBlock struct {
	ring *Ring
	spec WaitSpec
}

// Restart implements kernel.SyscallRestartBlock.Restart.
func (rb *waitRestartBlock) Restart(t *kernel.Task) (uintptr, error) {
	if !rb.ring.vfsfd.TryIncRef() {
		return 0, linuxerr.EBADF
	}
	defer rb.ring.vfsfd.DecRef(t)

	if rb.spec.HasSigMask {
		oldMask := t.SignalMask()
		t.SetSignalMask(rb.spec.SigMask)
		t.SetSavedSignalMask(oldMask)
	}

	err := rb.ring.Wait(t, rb.spec)
	if err == linuxerr.ErrInterrupted {
		t.SetSyscallRestartBlock(rb)
		return 0, linuxerr.ERESTART_RESTARTBLOCK
	}
	return 0, err
}

// SetWaitRestartBlock installs a restart block on t so a non-signal interrupt
// resumes waiting for w without re-submitting SQEs.
func (r *Ring) SetWaitRestartBlock(t *kernel.Task, w WaitSpec) {
	t.SetSyscallRestartBlock(&waitRestartBlock{
		ring: r,
		spec: w,
	})
}

// Wait drains pending task work, flushes queued overflow completions, and
// blocks until at least w.MinComplete CQEs are available in the CQ ring, the
// deadline expires, or t is interrupted. On timeout or interruption with at
// least one CQE available, Wait returns nil, matching Linux io_cqring_wait.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) Wait(t *kernel.Task, w WaitSpec) error {
	if r.isDisabled() {
		return linuxerr.EBADFD
	}
	// On DEFER_TASKRUN rings, only the bound single issuer may wait for
	// events because GETEVENTS runs deferred task work. Non-DEFER_TASKRUN
	// SINGLE_ISSUER rings permit wait-only GETEVENTS from other threads.
	if r.deferTaskrun {
		if err := r.CheckSingleIssuer(t); err != nil {
			return err
		}
	}

	if existing := r.registry.lookupTaskCtx(t); existing != nil {
		existing.drainEnter(t)
	}
	r.drainDeferredMsgs(t)

	minComplete := min(w.MinComplete, r.cqEntries)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return linuxerr.EBADF
	}
	flushed := r.flushOverflowLocked()
	startTimeouts := r.cqTimeouts
	ready := minComplete == 0 || r.cqAvailableLocked() >= minComplete
	dropped := !ready && r.cqDropped
	if dropped {
		r.cqDropped = false
	}
	r.mu.Unlock()

	if flushed > 0 {
		r.registry.releaseInflight(flushed)
		r.wakeCQWaiters()
		r.flushEventFDSignal(t, false)
	}
	if dropped {
		return linuxerr.EBADR
	}
	if ready {
		if existing := r.registry.lookupTaskCtx(t); existing != nil {
			existing.clearTaskWorkInterrupt()
		}
		return nil
	}

	entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp)
	qw := registerTransientQueueWaiter(&r.cqQueue, &entry, &r.unsavableCQWaiters)
	defer qw.unregister()
	tc := r.registry.acquireTaskCtx(t)
	if tc != nil {
		tc.setEnterWakeCh(ch, true)
		defer func() {
			hasPending, deferredRings := tc.clearEnterWakeCh(ch)
			if hasPending {
				tc.drain(t, false)
			}
			for _, dr := range deferredRings {
				dr.scheduleTaskWorkNotify()
			}
			tc.release(r.registry)
		}()
	}

	for {
		if tc != nil {
			tc.drainEnter(t)
		}
		r.drainDeferredMsgs(t)
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return linuxerr.EBADF
		}
		flushed = r.flushOverflowLocked()
		// Match Linux v6.12 io_uring/io_uring.c:2539 (io_cqring_wait): wake
		// once minComplete CQEs are visible or an IORING_OP_TIMEOUT completed
		// during the wait.
		ready = r.cqAvailableLocked() >= minComplete || r.cqTimeouts != startTimeouts
		r.mu.Unlock()

		if flushed > 0 {
			r.registry.releaseInflight(flushed)
			r.wakeCQWaiters()
			r.flushEventFDSignal(t, false)
		}
		if ready {
			return nil
		}

		err := t.BlockWithDeadline(ch, w.HasDeadline, w.Deadline)
		if err == nil {
			continue
		}

		if tc != nil {
			tc.drainEnter(t)
		}
		r.drainDeferredMsgs(t)
		// On timeout or interrupt, Linux returns 0 whenever at least one CQE
		// is visible in the CQ ring.
		r.mu.Lock()
		flushed = r.flushOverflowLocked()
		hasAny := r.cqAvailableLocked() > 0 || r.cqTimeouts != startTimeouts
		r.mu.Unlock()
		if flushed > 0 {
			r.registry.releaseInflight(flushed)
			r.wakeCQWaiters()
			r.flushEventFDSignal(t, false)
		}
		if hasAny {
			return nil
		}
		if linuxerr.Equals(linuxerr.ETIMEDOUT, err) {
			return linuxerr.ETIME
		}
		return err
	}
}

// Readiness implements waiter.Waitable.Readiness.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.mu
func (r *Ring) Readiness(mask waiter.EventMask) waiter.EventMask {
	ready, _ := r.pollReadiness(mask)
	return ready
}

// pollReadiness reports current readiness and whether r has been closed.
// Acquiring submitMu before mu obeys the ring lock order and prevents
// reading ring memory after Release frees it.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.mu
func (r *Ring) pollReadiness(mask waiter.EventMask) (ready waiter.EventMask, closed bool) {
	r.submitMu.Lock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.submitMu.Unlock()
		return mask & waiter.EventHUp, true
	}
	cqReady := r.cqAvailableLocked() > 0 || r.overflowLenLocked() > 0
	r.mu.Unlock()
	sqHasRoom := sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries) < r.sqEntries
	r.submitMu.Unlock()

	if !cqReady && r.hasPendingTaskWork() {
		cqReady = true
	}
	if sqHasRoom {
		ready |= waiter.WritableEvents
	}
	if cqReady {
		ready |= waiter.ReadableEvents
	}
	return mask & ready, false
}

// EventRegister implements waiter.Waitable.EventRegister.
//
// The entry and its callback belong to the registering subsystem (for
// example epoll or another ring's POLL_ADD), not to this ring, so this
// method adds no engine callback source.
//
// +checkquiesce:wrapper
func (r *Ring) EventRegister(e *waiter.Entry) error {
	r.cqQueue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (r *Ring) EventUnregister(e *waiter.Entry) {
	r.cqQueue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (r *Ring) Epollable() bool {
	return true
}
