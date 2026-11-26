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
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Request lifecycle states (atomic transitions on Request.state).
//
// Single-winner invariant (I5):
// Every Request enters reqCompleting at most once, via an atomic
// CompareAndSwap on Request.state. Only the goroutine that wins that CAS may
// post the final CQE, remove the request from Ring.inflight, release its owned
// references (file, capturedIdentity, args, inflight slot), and decrement
// Ring.inflightWG.
const (
	reqPrepared uint32 = iota
	reqIssuing
	reqArmed
	reqEnqueueing
	reqQueued
	reqRunning
	reqCompleting
	reqDone
)

// Request represents one copied and validated submission queue entry.
//
// +stateify savable
type Request struct {
	SQE  linux.IOUringSqe
	args OpArgs

	ring      *Ring
	file      *vfs.FileDescription
	id        capturedIdentity
	isRegular bool

	desc         OpDesc       `state:"nosave"`
	ownerTask    *kernel.Task `state:"nosave"`
	ownerTaskCtx *taskCtx     `state:"nosave"`

	state          atomicbitops.Uint32 `state:"nosave"`
	woken          atomicbitops.Uint32 `state:"nosave"`
	cancelled      atomicbitops.Uint32 `state:"nosave"`
	waitRegistered atomicbitops.Uint32 `state:"nosave"`
	inRingList     atomicbitops.Uint32 `state:"nosave"`

	waitEntry waiter.Entry                  `state:"nosave"`
	waitCB    pollCallback                  `state:"nosave"`
	workerCtx atomic.Pointer[workerContext] `state:"nosave"`
}

// File returns the resolved target file description for req, or nil when the
// opcode does not take a file descriptor.
func (req *Request) File() *vfs.FileDescription {
	return req.file
}

// DataIO returns the usermem.IO for accessing guest data buffers of req.
// Captured MM references stay valid across worker execution and owner exit.
func (req *Request) DataIO() usermem.IO {
	if req.id.mm != nil {
		return req.id.mm
	}
	return nil
}

// SetArgs attaches submit-time arguments to req.
func (req *Request) SetArgs(a OpArgs) {
	req.args = a
}

// Args returns the submit-time arguments attached to req.
func (req *Request) Args() OpArgs {
	return req.args
}

// SelectBuffer selects a provided buffer for req. Provided buffers land in M8.
func (r *Ring) SelectBuffer(_ *IssueContext, _ *Request, _ int) (hostarch.AddrRange, error) {
	return hostarch.AddrRange{}, linuxerr.EINVAL
}

// --- Atomic state transition helpers (all callers governed by Invariant I5) ---

func (req *Request) tryEnterIssuingFromPrepared() bool {
	return req.state.CompareAndSwap(reqPrepared, reqIssuing)
}

func (req *Request) tryEnterIssuingFromQueued() bool {
	return req.state.CompareAndSwap(reqQueued, reqIssuing)
}

func (req *Request) tryArmFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqArmed)
}

func (req *Request) tryQueueFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqQueued)
}

func (req *Request) tryEnqueueFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqEnqueueing)
}

func (req *Request) tryEnqueueFromArmed() bool {
	return req.state.CompareAndSwap(reqArmed, reqEnqueueing)
}

func (req *Request) finishEnqueue() {
	req.state.CompareAndSwap(reqEnqueueing, reqQueued)
}

func (req *Request) tryStartWorkerFromQueued() bool {
	return req.state.CompareAndSwap(reqQueued, reqRunning)
}

// tryWinCompletionFromIssuing transitions reqIssuing to reqCompleting.
func (req *Request) tryWinCompletionFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqCompleting)
}

// tryWinCompletionFromRunning transitions reqRunning to reqCompleting.
func (req *Request) tryWinCompletionFromRunning() bool {
	return req.state.CompareAndSwap(reqRunning, reqCompleting)
}

// tryWinCancel attempts to win reqCompleting from reqArmed or reqQueued.
func (req *Request) tryWinCancel() bool {
	for {
		cur := req.state.Load()
		switch cur {
		case reqArmed, reqQueued:
			if req.state.CompareAndSwap(cur, reqCompleting) {
				return true
			}
		default:
			return false
		}
	}
}

// registerInflight tracks req on r.inflight so Ring.Release cancels and waits
// for it before releasing ring memory.
//
// +checklocksexclude:r.mu
func (r *Ring) registerInflight(req *Request) bool {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	r.inflight = append(r.inflight, req)
	r.inflightWG.Add(1)
	req.inRingList.Store(1)
	r.mu.Unlock()
	return true
}

// removeInflight removes req from r.inflight.
//
// +checklocksexclude:r.mu
func (r *Ring) removeInflight(req *Request) {
	if req.inRingList.Swap(0) == 0 {
		return
	}
	r.mu.Lock()
	for i, cur := range r.inflight {
		if cur == req {
			last := len(r.inflight) - 1
			r.inflight[i] = r.inflight[last]
			r.inflight[last] = nil
			r.inflight = r.inflight[:last]
			break
		}
	}
	r.mu.Unlock()
}

// finishFromIssuing completes req when the caller owns reqIssuing.
func (req *Request) finishFromIssuing(ctx context.Context, res Result, async bool) {
	if !req.tryWinCompletionFromIssuing() {
		return
	}
	req.finalize(ctx, res, async)
}

// finishFromRunning completes req when the worker owns reqRunning.
func (req *Request) finishFromRunning(ctx context.Context, res Result) {
	if !req.tryWinCompletionFromRunning() {
		return
	}
	req.finalize(ctx, res, true)
}

// cancel marks req cancelled, interrupts any running worker, and posts
// ECANCELED if cancel wins the single-winner CAS into reqCompleting.
func (req *Request) cancel(ctx context.Context) bool {
	req.cancelled.Store(1)
	if wctx := req.workerCtx.Load(); wctx != nil {
		wctx.Interrupt()
	}
	if !req.tryWinCancel() {
		return false
	}
	req.finalize(ctx, Result{Err: linuxerr.ECANCELED}, true)
	return true
}

// finalize executes the single-winner completion path.
//
// Finalize-before-release invariant (B2):
// Every Ring access (waiter detach, Ring.inflight removal, CQE posting, CQ
// waiter wakeup, eventfd signal, reqDone store, and Ring.inflightWG.Done)
// completes BEFORE dropping any external kernel reference (req.args, req.file,
// req.id) whose DecRef or DecUsers can transitively invoke Ring.Release on
// this goroutine. Ring.Release therefore never waits on Ring.inflightWG for
// the goroutine running Ring.Release.
//
// Callers of finalize (all after winning the atomic CAS into reqCompleting):
//   - Request.finishFromIssuing (armPoll, rearmPoll, dispatchWorker,
//     runQueuedTaskWork)
//   - Request.finishFromRunning (dispatchWorker goroutine)
//   - Request.cancel (Ring.Release, armPoll, rearmPoll, dispatchWorker,
//     taskCtx.enqueue)
//
// Precondition: caller won the atomic CAS into reqCompleting.
func (req *Request) finalize(ctx context.Context, res Result, async bool) {
	req.unregisterWaiterOnce()

	r := req.ring
	inList := req.inRingList.Load() != 0
	r.removeInflight(req)

	cqe := resultToCQE(req.SQE.UserData, res)
	wroteToCQ := r.postCQE(cqe)

	if ctx == nil && req.id.k != nil {
		ctx = req.id.k.SupervisorContext()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if async && wroteToCQ {
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, true)
	}

	// Capture every external reference into local variables and clear mutable
	// Request fields before decrementing Ring.inflightWG. req.ownerTaskCtx is
	// immutable for the lifetime of req (set before registerInflight) so
	// concurrent NotifyEvent and armPoll readers never race on it. After
	// Done(), r may be freed concurrently by Ring.Release and must not be
	// touched again.
	args := req.args
	req.args = nil
	file := req.file
	req.file = nil
	id := req.id
	req.id = capturedIdentity{}
	tc := req.ownerTaskCtx
	reg := r.registry

	// Detach from taskCtx before inflightWG.Done; taskCtx holds no file or MM
	// references and cannot invoke Ring.Release.
	if tc != nil {
		tc.release(reg)
	}

	// Build a release context independent of workerContext.id (now zeroed).
	releaseCtx := ctx
	if id.k != nil {
		releaseCtx = id.k.SupervisorContext()
	}

	req.state.Store(reqDone)
	if inList {
		r.inflightWG.Done()
	}

	// Drop external references after inflightWG.Done so a transitive
	// Ring.Release on this goroutine cannot self-deadlock on inflightWG.Wait.
	if args != nil {
		args.Release(releaseCtx)
	}
	if file != nil {
		file.DecRef(releaseCtx)
	}
	id.release(releaseCtx)
}

func resultToCQE(userData uint64, res Result) linux.IOUringCqe {
	if res.Err != nil {
		return errorCQE(userData, res.Err)
	}
	return linux.IOUringCqe{
		UserData: userData,
		Res:      res.Res,
		Flags:    res.Flags,
	}
}

// dispatchWorker moves req from reqIssuing to reqQueued and submits it to the
// per-sandbox workerPool.
func (req *Request) dispatchWorker(ctx context.Context) {
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	wctx := newWorkerContext(&req.id)
	req.workerCtx.Store(wctx)
	if !req.tryQueueFromIssuing() {
		return
	}
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return
	}

	req.ring.registry.workers.submit(func() {
		if !req.tryStartWorkerFromQueued() {
			return
		}
		if req.cancelled.Load() != 0 {
			wctx.Interrupt()
			req.finishFromRunning(wctx, Result{Err: linuxerr.ECANCELED})
			return
		}
		ic := &IssueContext{
			Ctx:       wctx,
			Task:      nil,
			Ring:      req.ring,
			IsRegular: req.isRegular,
		}
		res := req.desc.Issue(ic, req)
		if req.cancelled.Load() != 0 && linuxerr.Equals(linuxerr.ErrInterrupted, res.Err) {
			res = Result{Err: linuxerr.ECANCELED}
		}
		req.finishFromRunning(wctx, res)
	})
}
