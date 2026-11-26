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

const supportedSQEFlags = linux.IOSQE_ASYNC

// taskPrepContext adapts a kernel.Task for opcode Prep callbacks.
type taskPrepContext struct {
	context.Context
	task *kernel.Task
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

func (p taskPrepContext) Credentials() *auth.Credentials {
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
	return r.submitWithContext(ctx, t, n)
}

// popSQELocked pops one SQE from the SQ ring under r.submitMu, reserving one
// inflight slot first and publishing sq.head only after copying the SQE.
//
// +checklocks:r.submitMu
func (r *Ring) popSQELocked() (sqe linux.IOUringSqe, ok bool, dropped bool, backlogFull bool) {
	if err := r.registry.tryReserveInflight(); err != nil {
		return linux.IOUringSqe{}, false, false, true
	}

	slot := r.sqHead & r.sqMask
	sqeIdx := slot
	if r.mem.hasSQArray {
		idx, err := r.mem.readSQArrayEntry(slot)
		if err != nil || idx >= r.sqEntries {
			r.sqDropped++
			r.mem.storeSQDropped(r.sqDropped)
			r.sqHead++
			r.mem.storeSQHead(r.sqHead)
			r.registry.releaseInflight(1)
			return linux.IOUringSqe{}, false, true, false
		}
		sqeIdx = idx
	}

	// Copy the SQE once into a Sentry value before publishing sq.head so a
	// concurrent producer cannot reuse the slot before the copy finishes.
	sqe, err := r.mem.readSQE(sqeIdx)
	if err != nil {
		r.sqDropped++
		r.mem.storeSQDropped(r.sqDropped)
		r.sqHead++
		r.mem.storeSQHead(r.sqHead)
		r.registry.releaseInflight(1)
		return linux.IOUringSqe{}, false, true, false
	}

	r.sqHead++
	r.mem.storeSQHead(r.sqHead)
	return sqe, true, false, false
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) submitWithContext(ctx context.Context, t *kernel.Task, n uint32) (int, error) {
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
			r.flushEventFDSignal(ctx, false)
		}
		return 0, nil
	}

	pending := sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries)
	toSubmit := min(n, pending)
	r.submitMu.Unlock()

	submitted := 0
	consumed := 0
	wroteToCQ := flushed > 0
	backlogFull := false
	for range toSubmit {
		if consumed > 0 && t != nil && t.Interrupted() {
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
		if sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries) == 0 {
			r.submitMu.Unlock()
			break
		}
		sqe, ok, dropped, full := r.popSQELocked()
		r.submitMu.Unlock()

		if full {
			backlogFull = true
			break
		}
		if dropped {
			consumed++
			break
		}
		if !ok {
			break
		}
		consumed++

		// Execute Prep, file resolution, classification, and Issue with zero
		// engine locks held.
		wrote, failed := r.dispatchSQE(ctx, t, sqe)
		if wrote {
			wroteToCQ = true
		}
		submitted++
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
		r.flushEventFDSignal(ctx, false)
	}
	if submitted == 0 && backlogFull {
		return 0, linuxerr.EBUSY
	}
	return submitted, nil
}

// dispatchSQE validates, prepares, classifies, and dispatches one SQE without
// holding any engine lock.
func (r *Ring) dispatchSQE(ctx context.Context, t *kernel.Task, sqe linux.IOUringSqe) (wroteToCQ bool, failed bool) {
	if sqe.Flags&^supportedSQEFlags != 0 {
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.EINVAL)), true
	}
	desc, ok := lookupOp(sqe.Opcode)
	if !ok {
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.EINVAL)), true
	}
	if sqe.IoPrio != 0 && desc.Caps&OpCapIOPrio == 0 {
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.EINVAL)), true
	}
	if sqe.Personality() != 0 {
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.EINVAL)), true
	}

	req := &Request{
		SQE:  sqe,
		ring: r,
		desc: desc,
	}
	req.state.Store(reqPrepared)
	if !req.tryEnterIssuingFromPrepared() {
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.ECANCELED)), true
	}

	if desc.Prep != nil {
		pc := taskPrepContext{Context: ctx, task: t}
		if err := desc.Prep(pc, &req.SQE, req); err != nil {
			if req.args != nil {
				req.args.Release(ctx)
			}
			return r.postCQE(errorCQE(sqe.UserData, err)), true
		}
	}

	if desc.Caps&OpCapNeedFile != 0 {
		if t == nil {
			if req.args != nil {
				req.args.Release(ctx)
			}
			return r.postCQE(errorCQE(sqe.UserData, linuxerr.EBADF)), false
		}
		file := t.GetFile(sqe.Fd)
		if file == nil {
			if req.args != nil {
				req.args.Release(ctx)
			}
			return r.postCQE(errorCQE(sqe.UserData, linuxerr.EBADF)), false
		}
		if _, isRing := FromFile(file); isRing && desc.Caps&OpCapAllowRingFD == 0 {
			file.DecRef(ctx)
			if req.args != nil {
				req.args.Release(ctx)
			}
			return r.postCQE(errorCQE(sqe.UserData, linuxerr.EINVAL)), false
		}
		req.file = file
	}

	asyncFlag := sqe.Flags&linux.IOSQE_ASYNC != 0
	site, isRegular := classify(ctx, req.file, desc, asyncFlag)
	req.isRegular = isRegular

	needMM := desc.Caps&OpCapNeedDataIO != 0
	needFS := desc.Caps&OpCapNeedPath != 0

	// Fast inline path: run directly on the submitter without registering on
	// Ring.inflight or taking extra MM/FDTable references.
	if site == siteInline {
		if needMM && t != nil {
			req.id.mm = t.MemoryManager()
		}
		ic := &IssueContext{
			Ctx:       ctx,
			Task:      t,
			Ring:      r,
			IsRegular: isRegular,
		}
		res := desc.Issue(ic, req)
		if req.args != nil {
			req.args.Release(ctx)
			req.args = nil
		}
		if req.file != nil {
			req.file.DecRef(ctx)
			req.file = nil
		}
		cqe := resultToCQE(sqe.UserData, res)
		return r.postCQE(cqe), false
	}

	// Non-inline path (pollable or worker): capture submitter identity and
	// register on Ring.inflight before arming or dispatching.
	if site == sitePoll && !asyncFlag {
		// Attempt non-blocking inline Issue first before capturing refs or
		// arming readiness.
		if needMM && t != nil {
			req.id.mm = t.MemoryManager()
		}
		ic := &IssueContext{
			Ctx:       ctx,
			Task:      t,
			Ring:      r,
			IsRegular: isRegular,
		}
		res := desc.Issue(ic, req)
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
			if req.args != nil {
				req.args.Release(ctx)
				req.args = nil
			}
			if req.file != nil {
				req.file.DecRef(ctx)
				req.file = nil
			}
			cqe := resultToCQE(sqe.UserData, res)
			return r.postCQE(cqe), false
		}
		req.id.mm = nil
	}

	id, err := captureIdentity(ctx, t, needMM, site == siteWorker, needFS)
	if err != nil {
		if req.args != nil {
			req.args.Release(ctx)
		}
		if req.file != nil {
			req.file.DecRef(ctx)
		}
		return r.postCQE(errorCQE(sqe.UserData, err)), false
	}
	req.id = id
	if t != nil {
		req.ownerTask = t
		req.ownerTaskCtx = r.registry.acquireTaskCtx(t)
	}

	if !r.registerInflight(req) {
		if req.args != nil {
			req.args.Release(ctx)
		}
		if req.file != nil {
			req.file.DecRef(ctx)
		}
		req.id.release(ctx)
		if req.ownerTaskCtx != nil {
			req.ownerTaskCtx.release(r.registry)
			req.ownerTaskCtx = nil
		}
		return r.postCQE(errorCQE(sqe.UserData, linuxerr.ECANCELED)), false
	}

	if site == sitePoll {
		req.armPoll(ctx)
		return false, false
	}
	req.dispatchWorker(ctx)
	return false, false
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
