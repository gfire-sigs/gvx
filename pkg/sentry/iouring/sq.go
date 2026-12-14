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
	"io"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/waiter"
)

const supportedSQEFlags = linux.IOSQE_FIXED_FILE |
	linux.IOSQE_IO_DRAIN |
	linux.IOSQE_IO_LINK |
	linux.IOSQE_IO_HARDLINK |
	linux.IOSQE_ASYNC |
	linux.IOSQE_BUFFER_SELECT |
	linux.IOSQE_CQE_SKIP_SUCCESS

const linkFlagMask = linux.IOSQE_IO_LINK | linux.IOSQE_IO_HARDLINK

// taskPrepContext adapts a kernel.Task for opcode Prep callbacks.
type taskPrepContext struct {
	context.Context
	task  *kernel.Task
	creds *auth.Credentials
}

func (p taskPrepContext) Value(key any) any {
	if key == auth.CtxCredentials && p.creds != nil {
		return p.creds
	}
	return p.Context.Value(key)
}

func (p taskPrepContext) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	if p.task == nil {
		return 0, linuxerr.EFAULT
	}
	return p.task.CopyInBytes(addr, dst)
}

func (p taskPrepContext) CopyInString(addr hostarch.Addr, maxLen int) (string, error) {
	if p.task == nil {
		return "", linuxerr.EFAULT
	}
	return p.task.CopyInString(addr, maxLen)
}

func (p taskPrepContext) CopyInIovecs(addr hostarch.Addr, n int) ([]hostarch.AddrRange, error) {
	return copyIovecsFromTask(p.task, addr, n)
}

func (p taskPrepContext) AccessOK(addr hostarch.Addr, size uint64) bool {
	if size == 0 {
		return true
	}
	if size > (1<<63)-1 || p.task == nil {
		return false
	}
	m := p.task.MemoryManager()
	if m == nil {
		return false
	}
	_, ok := m.CheckIORange(addr, int64(size))
	return ok
}

func (p taskPrepContext) Credentials() *auth.Credentials {
	if p.creds != nil {
		return p.creds
	}
	if p.task != nil {
		return p.task.Credentials()
	}
	return auth.CredentialsFromContext(p.Context)
}

// sqPending returns the number of unconsumed SQEs bounded by entries.
// Guest-controlled tail values far ahead of head never exceed entries.
func sqPending(tail, head, entries uint32) uint32 {
	diff := tail - head
	if diff > entries {
		return entries
	}
	return diff
}

// Submit consumes and dispatches up to n pending SQEs from r.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) Submit(t *kernel.Task, n uint32) (int, error) {
	var ctx context.Context
	if t != nil {
		ctx = t
	}
	return r.submitInternal(ctx, t, nil, n)
}

// popSQELocked pops one SQE from the SQ ring under r.submitMu, reserving one
// inflight slot first without publishing sq.head to shared memory yet so
// popChainLocked can roll back atomically if backlogFull hits mid-chain.
//
// +checklocks:r.submitMu
func (r *Ring) popSQELocked() (csqe copiedSQE, ok bool, dropped bool, backlogFull bool) {
	if err := r.registry.tryReserveInflight(); err != nil {
		return copiedSQE{}, false, false, true
	}

	slot := r.sqHead & r.sqMask
	sqeIdx := slot
	if r.mem.hasSQArray {
		idx, err := r.mem.readSQArrayEntry(slot)
		if err != nil || idx >= r.sqEntries {
			r.sqDropped++
			r.mem.storeSQDropped(r.sqDropped)
			r.sqHead++
			r.registry.releaseInflight(1)
			return copiedSQE{}, false, true, false
		}
		sqeIdx = idx
	}

	// Copy the SQE once into a Sentry value before publishing sq.head so a
	// concurrent producer cannot reuse the slot before the copy finishes.
	csqe, err := r.mem.readSQE(sqeIdx)
	if err != nil {
		r.sqDropped++
		r.mem.storeSQDropped(r.sqDropped)
		r.sqHead++
		r.registry.releaseInflight(1)
		return copiedSQE{}, false, true, false
	}

	r.sqHead++
	return csqe, true, false, false
}

// popChainLocked pops either a single standalone SQE or an entire linked chain
// atomically under r.submitMu (bounded by maxCount) and assigns contiguous
// sequence numbers under r.mu so concurrent Submit callers never interleave
// link chains or overtake a drain barrier.
//
// +checklocks:r.submitMu
// +checklocksexclude:r.mu
func (r *Ring) popChainLocked(maxCount uint32) (sqes []copiedSQE, baseSeq uint64, needDrain bool, drainTarget uint64, dropped bool, backlogFull bool) {
	origHead := r.sqHead
	hasDrain := false
	for uint32(len(sqes)) < maxCount {
		if sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries) == 0 {
			break
		}
		csqe, ok, isDrop, full := r.popSQELocked()
		if full {
			backlogFull = true
			break
		}
		if isDrop {
			dropped = true
			break
		}
		if !ok {
			break
		}
		sqes = append(sqes, csqe)
		if csqe.sqe.Flags&linux.IOSQE_IO_DRAIN != 0 {
			hasDrain = true
		}
		if csqe.sqe.Flags&linkFlagMask == 0 {
			break
		}
	}
	// If backlogFull hit mid-chain after popping linked predecessors, roll
	// back the entire chain atomically so LINK_TIMEOUT and linked followers
	// are never detached from their head.
	if backlogFull && len(sqes) > 0 {
		r.sqHead = origHead
		r.registry.releaseInflight(len(sqes))
		return nil, 0, false, 0, false, true
	}
	if r.sqHead != origHead {
		r.mem.storeSQHead(r.sqHead)
	}
	if len(sqes) == 0 {
		return nil, 0, false, 0, dropped, backlogFull
	}
	r.mu.Lock()
	baseSeq, needDrain, drainTarget = r.assignChainSeqsLocked(len(sqes), hasDrain)
	r.mu.Unlock()
	return sqes, baseSeq, needDrain, drainTarget, dropped, backlogFull
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) submitWithContext(ctx context.Context, n uint32) (int, error) {
	return r.submitInternal(ctx, nil, nil, n)
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) submitInternal(ctx context.Context, t *kernel.Task, sub *sqPollBatch, n uint32) (int, error) {
	r.submitMu.Lock()
	if r.disabled {
		r.submitMu.Unlock()
		return 0, linuxerr.EBADFD
	}
	if err := r.checkSingleIssuerLocked(t); err != nil {
		r.submitMu.Unlock()
		return 0, err
	}

	// Flush overflow on every enter so freed CQ space returns backlog capacity
	// before reserving new slots.
	r.mu.Lock()
	flushed := r.flushOverflowLocked()
	r.mu.Unlock()
	r.registry.releaseInflight(flushed)

	if n == 0 {
		r.submitMu.Unlock()
		if flushed > 0 {
			r.wakeCQWaiters()
			r.flushEventFDSignal(ctx, sub != nil)
		}
		return 0, nil
	}

	pending := sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries)
	toSubmit := min(n, pending)
	r.submitMu.Unlock()

	submitted := 0
	consumed := uint32(0)
	wroteToCQ := flushed > 0
	backlogFull := false
	for consumed < toSubmit {
		// Match Linux v6.12 io_uring/io_uring.c:io_submit_sqes: never shorten a
		// submit batch on an ordinary pending signal (such as Go runtime SIGURG
		// preemption) or a non-fatal task interrupt. Only stop early when the
		// task has a fatal pending signal (SIGKILL via t.Killed()). The loop
		// remains bounded because toSubmit <= r.sqEntries and inline/probe
		// dispatch never blocks.
		if consumed > 0 && t != nil && t.Killed() {
			break
		}
		// Closed SQPOLL admission precedes the stop that the same exec or
		// exit hook runs after its sweep; stop the batch here already.
		if sub != nil && (sub.sp.isStopping() || r.sqPollAdmissionClosed.Load() != 0) {
			break
		}

		r.submitMu.Lock()
		if r.disabled {
			r.submitMu.Unlock()
			if submitted == 0 {
				return 0, linuxerr.EBADFD
			}
			break
		}
		sqes, baseSeq, needDrain, drainTarget, dropped, full := r.popChainLocked(toSubmit - consumed)
		r.submitMu.Unlock()

		if len(sqes) == 0 {
			if full {
				backlogFull = true
			}
			if dropped {
				consumed++
			}
			break
		}
		consumed += uint32(len(sqes))
		if dropped {
			consumed++
		}

		// Execute Prep, file resolution, classification, and Issue with zero
		// engine locks held.
		wrote, failed := r.dispatchChain(ctx, t, sub, sqes, baseSeq, needDrain, drainTarget)
		if wrote {
			wroteToCQ = true
		}
		submitted += len(sqes)
		if full {
			backlogFull = true
			break
		}
		if dropped {
			break
		}
		if failed && !r.submitAll {
			break
		}
	}

	var notifyMask waiter.EventMask
	if wroteToCQ {
		notifyMask |= waiter.ReadableEvents
	}
	if consumed > 0 {
		notifyMask |= waiter.WritableEvents
	}
	r.wakeWaiters(notifyMask)
	if wroteToCQ {
		r.flushEventFDSignal(ctx, sub != nil)
	}
	if submitted == 0 && backlogFull {
		return 0, linuxerr.EBUSY
	}
	return submitted, nil
}

// translateCQEError converts internal Sentry errors and syscall-restart codes
// into Linux ABI errno values so no internal error reaches a CQE.
func translateCQEError(err error) error {
	if err == nil || err == io.EOF {
		return nil
	}
	switch err {
	case linuxerr.ErrExceedsFileSizeLimit:
		return linuxerr.EFBIG
	case linuxerr.ErrWouldBlock:
		return linuxerr.EAGAIN
	case linuxerr.ErrInterrupted:
		return linuxerr.EINTR
	}
	if linuxerr.IsRestartError(err) {
		return linuxerr.EINTR
	}
	if errno, ok := linuxerr.TranslateError(err); ok {
		return errno
	}
	return err
}

func errorCQE(userData uint64, err error) linux.IOUringCqe {
	translated := translateCQEError(err)
	if translated == nil {
		return linux.IOUringCqe{UserData: userData}
	}
	return linux.IOUringCqe{
		UserData: userData,
		Res:      -int32(kernel.ExtractErrno(translated, -1)),
	}
}
