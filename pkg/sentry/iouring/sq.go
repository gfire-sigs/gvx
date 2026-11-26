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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/waiter"
)

// taskPrepContext adapts a kernel.Task to PrepContext during submission.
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
	if p.task == nil {
		return nil, linuxerr.EFAULT
	}
	ars, err := p.task.CopyInIovecs(addr, n)
	if err != nil {
		return nil, err
	}
	out := make([]hostarch.AddrRange, 0, ars.NumRanges())
	for !ars.IsEmpty() {
		out = append(out, ars.Head())
		ars = ars.Tail()
	}
	return out, nil
}

func (p taskPrepContext) Credentials() *auth.Credentials {
	if p.task != nil {
		return p.task.Credentials()
	}
	return auth.CredentialsFromContext(p.Context)
}

// sqPending computes the bounded count of unconsumed SQ slots from the
// untrusted guest sq.tail word.
func sqPending(sqTail, sqHead, sqEntries uint32) uint32 {
	pending := sqTail - sqHead
	if pending > sqEntries {
		return sqEntries
	}
	return pending
}

// Submit flushes overflow completions, consumes up to n pending SQEs from the
// submission ring, and executes them. It returns the count of submitted SQEs,
// or EBUSY if the overflow backlog is at capacity and nothing was submitted.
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

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) submitWithContext(ctx context.Context, t *kernel.Task, n uint32) (int, error) {
	r.submitMu.Lock()
	if r.disabled {
		r.submitMu.Unlock()
		return 0, linuxerr.EBADFD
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

	submitted := 0
	consumed := 0
	wroteToCQ := flushed > 0
	backlogFull := false
	for range toSubmit {
		if consumed > 0 && t != nil && t.Interrupted() {
			break
		}
		if err := r.registry.tryReserveInflight(); err != nil {
			backlogFull = true
			break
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
				consumed++
				r.registry.releaseInflight(1)
				break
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
			consumed++
			r.registry.releaseInflight(1)
			break
		}

		r.sqHead++
		r.mem.storeSQHead(r.sqHead)
		consumed++

		cqe, failed := r.executeSQE(ctx, t, sqe)
		if r.postCQE(cqe) {
			wroteToCQ = true
		}
		submitted++
		if failed && !r.submitAll {
			break
		}
	}
	r.submitMu.Unlock()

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

func (r *Ring) executeSQE(ctx context.Context, t *kernel.Task, sqe linux.IOUringSqe) (linux.IOUringCqe, bool) {
	if sqe.Flags != 0 {
		return errorCQE(sqe.UserData, linuxerr.EINVAL), true
	}
	desc, ok := lookupOp(sqe.Opcode)
	if !ok {
		return errorCQE(sqe.UserData, linuxerr.EINVAL), true
	}
	if sqe.IoPrio != 0 && desc.Caps&OpCapIOPrio == 0 {
		return errorCQE(sqe.UserData, linuxerr.EINVAL), true
	}
	if sqe.Personality() != 0 {
		return errorCQE(sqe.UserData, linuxerr.EINVAL), true
	}

	req := Request{SQE: sqe}
	if desc.Prep != nil {
		pc := taskPrepContext{Context: ctx, task: t}
		if err := desc.Prep(pc, &req.SQE, &req); err != nil {
			if req.args != nil {
				req.args.Release(ctx)
			}
			return errorCQE(sqe.UserData, err), true
		}
	}

	ic := &IssueContext{
		Ctx:  ctx,
		Task: t,
		Ring: r,
	}
	res := desc.Issue(ic, &req)
	if req.args != nil {
		req.args.Release(ctx)
	}
	if res.Err != nil {
		return errorCQE(sqe.UserData, res.Err), true
	}
	return linux.IOUringCqe{
		UserData: sqe.UserData,
		Res:      res.Res,
		Flags:    res.Flags,
	}, res.Res < 0
}

func errorCQE(userData uint64, err error) linux.IOUringCqe {
	return linux.IOUringCqe{
		UserData: userData,
		Res:      -int32(kernel.ExtractErrno(err, -1)),
	}
}
