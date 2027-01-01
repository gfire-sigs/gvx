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
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/goid"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/mm"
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
// references (file, capturedIdentity, args, inflight slot), advance linked
// successors or drain waiters, and decrement Ring.inflightWG.
const (
	reqPrepared uint32 = iota
	reqDeferred
	reqIssuing
	reqArmed
	reqWaiting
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

	ring           *Ring
	file           *vfs.FileDescription
	rsrcNode       *rsrcNode
	extraRsrcNodes []*rsrcNode
	bufNode        *rsrcNode
	id             capturedIdentity
	idCaptured     bool
	isRegular      bool

	// Link, drain, timeout, and skip tracking (M5). After publication,
	// linkNext and linkTimeout change only under Ring.mu (graph.go).
	submitSeq      uint64
	drainTargetSeq uint64
	drainWait      bool
	skipSuccess    bool
	linkHard       bool
	linkNext       *Request
	linkTimeout    *Request
	linkMaster     *Request
	timeout        *timeoutState

	desc         OpDesc `state:"nosave"`
	issueErrno   uint32
	ownerTask    *kernel.Task
	ownerTaskCtx *taskCtx
	// submitExecGen is ownerTaskCtx.execGen when ownerTaskCtx was bound.
	// Save both generations so restore cannot revive a pre-exec request.
	submitExecGen  uint64
	trackInflight  bool
	dispatchedSite execSite

	state          atomicbitops.Uint32
	woken          atomicbitops.Uint32
	retryPending   atomicbitops.Uint32
	cancelled      atomicbitops.Uint32
	cancelErrno    atomicbitops.Uint32
	waitRegistered atomicbitops.Uint32
	inRingList     atomicbitops.Uint32
	seqAccounted   atomicbitops.Uint32
	inTaskQueue    atomicbitops.Uint32

	// 1-based slot indices for O(1) and O(log n) container removal (0 = absent).
	inflightSlot  int   `state:"nosave"`
	timeoutSlot   int   `state:"nosave"`
	countHeapSlot int   `state:"nosave"`
	drainSlot     int   `state:"nosave"`
	twQueueKind   uint8 `state:"nosave"`
	twSlot        int   `state:"nosave"`

	waitEntry   waiter.Entry
	waitCB      pollCallback
	waitFile    *vfs.FileDescription
	waitEventFD *eventfd.EventFileDescription
	waitTG      *kernel.ThreadGroup
	waitMask    waiter.EventMask
	// futexWS and futexPaused change only under Ring.mu (graph.go).
	futexWS     *futexWatchState `state:"nosave"`
	futexPaused bool
	// partner is the request whose CQE follows this request's CQE. It
	// changes only under Ring.mu. partnerPosted reports that a target posted
	// this request's CQE, so its own finalizeCollect posts none.
	// partnerParked reports that this request waits as a parked partner; it
	// changes only under Ring.mu.
	partner       *partner `state:"nosave"`
	partnerPosted bool     `state:"nosave"`
	partnerParked bool     `state:"nosave"`

	pollOneshot atomicbitops.Uint32
	workerCtx   atomic.Pointer[workerContext] `state:"nosave"`
	pbuf        selectedPbuf
	// bufMM, extraMMs, and extraFDTables are owner-goroutine-exclusive: mutated
	// and read only by the goroutine exclusively owning req in reqPrepared,
	// reqIssuing, reqRunning, or reqCompleting, and cleared in detachExternalRefs
	// after removeInflightLocked. Cross-goroutine readers under Ring.mu inspect
	// hasTransientPin instead of these fields.
	extraFiles      []*vfs.FileDescription
	extraMMs        []*mm.MemoryManager
	extraFDTables   []*kernel.FDTable
	bufMM           *mm.MemoryManager
	hasTransientPin atomicbitops.Uint32
	prepBytes       uint64
	sqePad2         uint64
	workerQueueSeq  uint64
	// polled is set once the engine tries to register a readiness waiter,
	// as Linux sets REQ_F_POLLED. It is never cleared.
	polled atomicbitops.Uint32
	// multishotStart is the asyncMultishotStart result for a sitePoll
	// request. Dispatch computes it once; task work reuses it, so a later
	// change to the file's flags cannot change the decision.
	multishotStart multishotStart
}

func (req *Request) afterLoad(_ goctx.Context) {
	req.desc, _ = lookupOp(req.SQE.Opcode)
}

func (req *Request) setIssueErr(err error) {
	if err == nil {
		req.issueErrno = 0
		return
	}
	translated := translateCQEError(err)
	if translated == nil {
		req.issueErrno = 0
		return
	}
	req.issueErrno = uint32(kernel.ExtractErrno(translated, -1))
}

func (req *Request) getIssueErr() error {
	if req.issueErrno == 0 {
		return nil
	}
	if err := linuxerr.FromErrno(req.issueErrno); err != nil {
		return err
	}
	return linuxerr.EINVAL
}

// SQEPad2 returns the raw __pad2[0] word (SQE bytes 56..63) captured when the
// SQE was copied out of ring memory.
func (req *Request) SQEPad2() uint64 {
	if req == nil {
		return 0
	}
	return req.sqePad2
}

// Ring returns the owning io_uring Ring for req.
func (req *Request) Ring() *Ring {
	if req == nil {
		return nil
	}
	return req.ring
}

// ChargePrepBytes charges n bytes of prep-time copied guest arguments against
// the sandbox's MaxPrepCopyBytes budget. Charged bytes release automatically
// when req completes, cancels, or fails prep.
func (req *Request) ChargePrepBytes(n uint64) error {
	if req == nil || req.ring == nil || req.ring.registry == nil || n == 0 {
		return nil
	}
	if err := req.ring.registry.tryReservePrepCopyBytes(n); err != nil {
		return err
	}
	req.prepBytes += n
	return nil
}

// InstallFDTable returns the descriptor table into which a descriptor-
// creating opcode (OPENAT, OPENAT2, FIXED_FD_INSTALL, SOCKET, PIPE) installs
// a new descriptor. It fails with ECANCELED once revokedLocked refuses req:
// the owner called execve or exited, or the SQPOLL creator closed admission.
//
// On-task, it returns the current table of t, so an install after
// unshare(CLONE_FILES) lands in the new table, as task work does on Linux.
// Off-task, it takes a reference on the current table of the live owner and
// defers its DecRef onto req (Invariant B-1). Without a live owner, it
// returns the table pinned at submission. SQPOLL requests without an owner
// use the pinned creator table.
//
// The revocation check runs after the table read (Invariant LC-10).
// onTaskPreExec increments execGen before execve replaces the table under
// the task mutex. A read that returns the post-exec table therefore sees the
// new execGen, and the request fails. An install that races the exec lands
// in the pre-exec table, as any open that completes before execve does.
func (req *Request) InstallFDTable(t *kernel.Task) (*kernel.FDTable, error) {
	if req == nil {
		if t == nil {
			return nil, linuxerr.EBADF
		}
		return t.FDTable(), nil
	}
	var fdt *kernel.FDTable
	switch {
	case t != nil:
		fdt = t.FDTable()
	case req.ownerTask != nil:
		req.ownerTask.WithMuLocked(func(ot *kernel.Task) {
			if ot.ExitState() != kernel.TaskExitNone {
				return
			}
			if cur := ot.FDTable(); cur != nil && cur.TryIncRef() {
				fdt = cur
			}
		})
		if fdt != nil {
			req.extraFDTables = append(req.extraFDTables, fdt)
			req.hasTransientPin.Store(1)
		}
	}
	if fdt == nil && t == nil {
		fdt = req.id.fdTable
	}
	if fdt == nil {
		return nil, linuxerr.EBADF
	}
	if err := req.CheckRevoked(); err != nil {
		return nil, err
	}
	return fdt, nil
}

// CheckRevoked fails with ECANCELED once revokedLocked refuses req. An opcode
// calls it after it obtains the file or the table, and before it installs into
// a table.
//
// +checklocksexclude:req.ring.mu
func (req *Request) CheckRevoked() error {
	if req == nil || req.ring == nil {
		return nil
	}
	r := req.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revokedLocked(req) {
		return linuxerr.ECANCELED
	}
	return nil
}

// File returns the resolved target file description for req, or nil when the
// opcode does not take a file descriptor.
func (req *Request) File() *vfs.FileDescription {
	return req.file
}

// FDTable returns the captured file descriptor table for req, or nil when
// executing inline on the submitting task.
func (req *Request) FDTable() *kernel.FDTable {
	return req.id.fdTable
}

// GetFile looks up fd in the request's captured file table when running
// outside the owner task. The caller owns the returned file reference.
func (req *Request) GetFile(fd int32) *vfs.FileDescription {
	if req.id.fdTable == nil {
		return nil
	}
	file, _ := req.id.fdTable.Get(fd)
	return file
}

// ResolveFixedFile looks up slot fd in req's ring fixed file table, attaches
// its resource node to req so tag CQE posting and file release obey Invariant
// B2 at request completion, and returns the resolved file description.
func (req *Request) ResolveFixedFile(fd int32) (*vfs.FileDescription, error) {
	if req.ring == nil {
		return nil, linuxerr.EBADF
	}
	node, err := req.ring.getFixedFile(fd)
	if err != nil {
		return nil, err
	}
	req.extraRsrcNodes = append(req.extraRsrcNodes, node)
	return node.file, nil
}

// DataIO returns the usermem.IO for accessing guest data buffers of req.
// Captured MM references stay valid across worker execution and owner exit.
func (req *Request) DataIO() usermem.IO {
	if req.id.mm != nil {
		return req.id.mm
	}
	return nil
}

// ActiveMM returns the submitter's captured MemoryManager while it remains
// active for the submitting process. It returns linuxerr.ECANCELED after
// execve replaces that address space, all tasks of the thread group exit, or
// SQPOLL admission closes.
func (req *Request) ActiveMM() (*mm.MemoryManager, error) {
	m := req.id.mm
	if m == nil {
		return nil, linuxerr.ECANCELED
	}
	if req.ring != nil && req.ring.sqPoll != nil && req.ring.sqPollAdmissionClosed.Load() != 0 &&
		req.id.tg != nil && req.id.tg == req.ring.sqPoll.creatorTG {
		return nil, linuxerr.ECANCELED
	}
	if req.ownerTaskCtx != nil {
		if req.ownerTaskCtx.execGen.Load() != req.submitExecGen {
			return nil, linuxerr.ECANCELED
		}
		if req.ownerTaskCtx.task != nil {
			var cur *mm.MemoryManager
			req.ownerTaskCtx.task.WithMuLocked(func(t *kernel.Task) {
				cur = t.MemoryManager()
			})
			if cur == m {
				return m, nil
			}
			// A surviving request whose submitting thread exited while a
			// sibling thread in the same thread group remains alive keeps
			// access to m as long as the thread group still holds m.
			if req.id.tg != nil && req.id.tg.HasNonExitingTasks() {
				if leader := req.id.tg.Leader(); leader != nil {
					var leaderMM *mm.MemoryManager
					leader.WithMuLocked(func(t *kernel.Task) {
						leaderMM = t.MemoryManager()
					})
					if leaderMM == m {
						return m, nil
					}
				}
			}
			return nil, linuxerr.ECANCELED
		}
	}
	return m, nil
}

// SetArgs attaches submit-time arguments to req.
func (req *Request) SetArgs(a OpArgs) {
	req.args = a
}

// Args returns the submit-time arguments attached to req.
func (req *Request) Args() OpArgs {
	return req.args
}

// Cancelled reports whether req has been marked for cancellation.
func (req *Request) Cancelled() bool {
	return req.cancelled.Load() != 0
}

// IsRegular reports whether req targets a regular file (S_IFREG).
func (req *Request) IsRegular() bool {
	return req != nil && req.isRegular
}

// quiesceClassOf evaluates the quiesce eligibility of req (Section 9.2). Call
// it only on the worker goroutine before Issue, while req owns its file and
// arguments.
func (req *Request) quiesceClassOf() uint32 {
	var class uint32
	if req.isCheckpointRestartable() {
		class |= quiesceClassRestartable
	}
	if req.isQuiesceTracked() {
		class |= quiesceClassTracked
	}
	return class
}

// newRequestWorkerContext returns a worker context for one attempt of req.
func newRequestWorkerContext(req *Request) *workerContext {
	wctx := newWorkerContext(&req.id)
	wctx.abortableWait = req.desc.QuiesceAbortableWait
	return wctx
}

// isQuiesceTracked reports whether the opcode of req declares through
// OpDesc.QuiesceTracked that its body reports every change with
// MarkSideEffect.
func (req *Request) isQuiesceTracked() bool {
	return req != nil && req.desc.QuiesceTracked != nil && req.desc.QuiesceTracked(req)
}

// isCheckpointRestartable reports whether req is idempotent, so checkpoint
// quiesce may requeue it after an interruption even when its body recorded a
// side effect (Q-2).
func (req *Request) isCheckpointRestartable() bool {
	if req == nil || req.desc.Caps&OpCapCheckpointRestartable == 0 {
		return false
	}
	if req.desc.CheckpointRestartable != nil {
		return req.desc.CheckpointRestartable(req)
	}
	return true
}

// MarkRetryPending flags req for another task-work pass when arming or
// re-arming poll after hitting a per-pass multishot batch limit.
func (req *Request) MarkRetryPending() {
	req.retryPending.Store(1)
}

// TrackInflight makes the exit of the submitter cancel req on every kind of
// ring, as Linux v6.18 io_uring/io_uring.c:io_req_track_inflight does. Prep
// calls it, before req is published.
func (req *Request) TrackInflight() {
	req.trackInflight = true
}

// --- Atomic state transition helpers (all callers governed by Invariant I5) ---

func (req *Request) tryEnterIssuingFromPrepared() bool {
	return req.state.CompareAndSwap(reqPrepared, reqIssuing)
}

func (req *Request) tryEnterIssuingFromDeferred() bool {
	return req.state.CompareAndSwap(reqDeferred, reqIssuing)
}

func (req *Request) tryEnterIssuingFromQueued() bool {
	return req.state.CompareAndSwap(reqQueued, reqIssuing)
}

func (req *Request) tryEnterIssuingFromWaiting() bool {
	return req.state.CompareAndSwap(reqWaiting, reqIssuing)
}

func (req *Request) tryClaimArmedForUpdate() bool {
	return req.state.CompareAndSwap(reqArmed, reqIssuing)
}

func (req *Request) tryArmFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqArmed)
}

func (req *Request) tryWaitFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqWaiting)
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

func (req *Request) tryRequeueFromRunning() bool {
	return req.state.CompareAndSwap(reqRunning, reqQueued)
}

func (req *Request) tryEnterIssuingFromRunning() bool {
	return req.state.CompareAndSwap(reqRunning, reqIssuing)
}

// tryWinCompletionFromIssuing transitions reqIssuing to reqCompleting.
func (req *Request) tryWinCompletionFromIssuing() bool {
	return req.state.CompareAndSwap(reqIssuing, reqCompleting)
}

// tryWinCompletionFromWaiting transitions reqWaiting to reqCompleting for a
// futex watcher that received a wake. A cancel never sees the request in
// reqIssuing, which it would report as running (-EALREADY).
func (req *Request) tryWinCompletionFromWaiting() bool {
	return req.state.CompareAndSwap(reqWaiting, reqCompleting)
}

// tryWinCompletionFromRunning transitions reqRunning to reqCompleting.
func (req *Request) tryWinCompletionFromRunning() bool {
	return req.state.CompareAndSwap(reqRunning, reqCompleting)
}

// tryWinCancel attempts to win reqCompleting from reqDeferred, reqArmed,
// reqWaiting, or reqQueued.
func (req *Request) tryWinCancel() bool {
	for {
		cur := req.state.Load()
		switch cur {
		case reqDeferred, reqArmed, reqWaiting, reqQueued:
			if req.state.CompareAndSwap(cur, reqCompleting) {
				return true
			}
		default:
			return false
		}
	}
}

// admitLocked appends req to r.inflight unless revokedLocked refuses it
// (LC-6).
//
// +checklocks:r.mu
func (r *Ring) admitLocked(req *Request) bool {
	if r.revokedLocked(req) {
		return false
	}
	r.insertInflightLocked(req)
	return true
}

// insertInflightLocked appends req to r.inflight in O(1). The caller has
// checked admission.
//
// +checklocks:r.mu
func (r *Ring) insertInflightLocked(req *Request) {
	r.inflight = append(r.inflight, req)
	req.inflightSlot = len(r.inflight)
	r.inflightWG.Add(1)
	r.teardownRefs.Add(1)
	req.inRingList.Store(1)
}

// bindOwnerTaskCtx sets req's owner task context and records its exec
// generation. Call it before req joins r.inflight, or under r.mu.
func (req *Request) bindOwnerTaskCtx(tc *taskCtx) {
	req.ownerTaskCtx = tc
	req.submitExecGen = tc.execGen.Load()
}

// registerInflight tracks req on r.inflight so Ring.Release cancels and waits
// for it before releasing ring memory.
//
// +checklocksexclude:r.mu
func (r *Ring) registerInflight(req *Request) bool {
	r.mu.Lock()
	ok := r.admitLocked(req)
	r.mu.Unlock()
	return ok
}

// removeInflightLocked removes req from r.inflight in O(1) under r.mu and
// reports whether req was present (meaning caller owns an inflightWG.Done).
//
// +checklocks:r.mu
func (r *Ring) removeInflightLocked(req *Request) bool {
	if req.inRingList.Swap(0) == 0 {
		return false
	}
	slot := req.inflightSlot
	req.inflightSlot = 0
	if slot > 0 {
		idx := slot - 1
		if idx < len(r.inflight) && r.inflight[idx] == req {
			last := len(r.inflight) - 1
			if idx != last {
				moved := r.inflight[last]
				r.inflight[idx] = moved
				moved.inflightSlot = idx + 1
			}
			r.inflight[last] = nil
			r.inflight = r.inflight[:last]
			if len(r.inflight) == 0 {
				r.inflight = nil
			}
			return true
		}
	}
	return true
}

// finishFromIssuing completes req when the caller owns reqIssuing and reports
// whether the CQE entered the CQ ring directly.
func (req *Request) finishFromIssuing(ctx context.Context, res Result, async bool) bool {
	if !req.tryWinCompletionFromIssuing() {
		return false
	}
	return req.finalizeCollect(ctx, res, async, false, nil)
}

// finishFromIssuingCollect completes req into out when running inside
// runFollowUps so chains execute iteratively.
func (req *Request) finishFromIssuingCollect(ctx context.Context, res Result, out *followUpQueue) {
	if !req.tryWinCompletionFromIssuing() {
		return
	}
	req.finalizeCollect(ctx, res, true, false, out)
}

// finishFromIssuingTimer completes req from a ktime.Listener.NotifyTimer
// callback, deferring Timer.Destroy and follow-up dispatch off the timer lock.
func (req *Request) finishFromIssuingTimer(ctx context.Context, res Result) {
	if !req.tryWinCompletionFromIssuing() {
		return
	}
	req.finalizeCollect(ctx, res, true, true, nil)
}

// finalize completes req after the caller won the atomic CAS into
// reqCompleting and reports whether a CQE entered the CQ ring.
func (req *Request) finalize(ctx context.Context, res Result, async bool) bool {
	return req.finalizeCollect(ctx, res, async, false, nil)
}

// finishFromRunning completes req when the worker owns reqRunning.
func (req *Request) finishFromRunning(ctx context.Context, res Result) {
	if !req.tryWinCompletionFromRunning() {
		return
	}
	req.finalizeCollect(ctx, res, true, false, nil)
}

func (req *Request) canceledResult(ctx context.Context, offload bool) Result {
	if req != nil && req.desc.CancelResult != nil {
		if res, ok := req.desc.CancelResult(ctx, req, offload); ok {
			return res
		}
	}
	return Result{Err: linuxerr.ECANCELED}
}

func (req *Request) failedResult(ctx context.Context, err error, offload bool) Result {
	if req != nil && req.desc.FailResult != nil {
		ic := &IssueContext{
			Ctx:        ctx,
			Ring:       req.ring,
			FromSQPoll: offload,
		}
		if res, ok := req.desc.FailResult(ic, req, err); ok {
			return res
		}
	}
	return Result{Err: err}
}

// cancel marks req cancelled, interrupts any running worker, and posts
// ECANCELED (or partial progress via OpDesc.CancelResult) if cancel wins the
// single-winner CAS into reqCompleting.
func (req *Request) cancel(ctx context.Context) bool {
	won, _ := req.tryCancel(ctx, false)
	return won
}

// cancelOffload cancels req and offloads follow-up draining and external
// reference drops off the calling goroutine (Invariant B-1 / M12-B1), used
// when SQPOLL cancels a target request inside its busy section.
func (req *Request) cancelOffload(ctx context.Context) bool {
	won, _ := req.tryCancel(ctx, true)
	return won
}

// tryCancel implements cancel and cancelOffload. It also reports whether it
// interrupted a live worker context. When the cancel loses the claim after
// interrupting, the worker may complete req with -EINTR before the caller
// reads its state; the target was still running when the cancel found it.
//
// If req publishes from its futex watcher and ctx is a task that may wait
// (IORING_REGISTER_SYNC_CANCEL), tryCancel waits for that watcher, so won is
// false if a FUTEX_WAKE had already taken req (W-2). A signal ends the wait
// with won set. With any other ctx, won reports only the claim.
func (req *Request) tryCancel(ctx context.Context, offload bool) (won, interrupted bool) {
	if won, interrupted = req.claimCancel(); !won {
		return false, interrupted
	}
	ws := req.futexWS
	t, _ := ctx.(*kernel.Task)
	wait := ws != nil && t != nil && !offload
	if wait {
		ws.published = make(chan struct{})
	}
	req.finalizeCollect(ctx, req.canceledResult(ctx, offload), true, offload, nil)
	if wait && t.Block(ws.published) == nil {
		won = !ws.lostCancel
	}
	return won, interrupted
}

// tryCancelFor is tryCancel for an ASYNC_CANCEL self, or for an issuer that
// passes a nil self because it must not wait. If self wins req and req
// publishes from its futex watcher, self becomes req's partner through *pp,
// which tryCancelFor allocates on first use. won is then provisional: the
// watcher corrects the result of self if a FUTEX_WAKE had taken req (W-2).
func (req *Request) tryCancelFor(ctx context.Context, offload bool, self *Request, pp **partner) (won, interrupted bool) {
	if won, interrupted = req.claimCancel(); !won {
		return false, interrupted
	}
	// claimCancel ordered this read after ParkFutexWait stored futexWS, and
	// only req's owner clears it.
	if self != nil && req.futexWS != nil {
		if *pp == nil {
			*pp = &partner{req: self, pending: 1}
		}
		req.ring.attachPartner(req, *pp)
	}
	req.finalizeCollect(ctx, req.canceledResult(ctx, offload), true, offload, nil)
	return true, interrupted
}

// claimCancel marks req cancelled, interrupts a running worker, and tries to
// move req to reqCompleting. If won, the caller must finalize req.
func (req *Request) claimCancel() (won, interrupted bool) {
	// A completed request is not found, as Linux io-wq clears cur_work
	// before it completes the work. Neither mark it nor interrupt its
	// stale context.
	if req.state.Load() == reqDone {
		return false, false
	}
	req.cancelled.Store(1)
	if wctx := req.workerCtx.Load(); wctx != nil {
		wctx.Interrupt()
		interrupted = true
	}
	return req.tryWinCancel(), interrupted
}

// DeferFileDrop attaches f to req so its DecRef runs after Ring.inflightWG.Done
// or sqPoll.leaveBusy (Invariant B-1 / M12-B1).
func (req *Request) DeferFileDrop(f *vfs.FileDescription) {
	if req == nil || f == nil {
		return
	}
	req.extraFiles = append(req.extraFiles, f)
}

// spawnCancel queues req.cancel on laneDrop while pinning r via TryIncRef
// until cancellation, follow-up drain, and external reference drops complete
// (Off-Task Ring Lifetime Invariant B-1).
func (req *Request) spawnCancel() {
	r := req.ring
	var sctx context.Context
	if r != nil && r.k != nil {
		sctx = r.k.SupervisorContext()
	} else {
		sctx = context.Background()
	}
	hasRef := r != nil && r.vfsfd.TryIncRef()
	var reg *Registry
	if r != nil {
		reg = r.registry
	}
	reg.submitDrop(sctx, func(dctx context.Context) {
		if hasRef {
			defer r.vfsfd.DecRef(sctx)
		}
		req.cancel(dctx)
	})
}

// cancelFromLinkTimeout cancels req when its attached LINK_TIMEOUT expires.
// A request that has not started on a worker completes with ECANCELED; a
// started worker interrupted by timeout completes with EINTR (Section 6).
// If the cancel wins req and req publishes from its futex watcher, lt (the
// LINK_TIMEOUT's partner record, if not nil) becomes req's partner, so the
// LINK_TIMEOUT CQE still follows req's CQE; deferred reports that case.
// req's follow-ups go to q, which the caller runs after the LINK_TIMEOUT
// posts (Section 2.4).
func (req *Request) cancelFromLinkTimeout(ctx context.Context, lt *partner, q *followUpQueue) (won, deferred bool) {
	// A parked partner already ran; it cannot be cancelled (-EALREADY).
	if req.parkedAsPartner() {
		return false, false
	}
	req.cancelErrno.Store(1)
	req.cancelled.Store(1)
	if wctx := req.workerCtx.Load(); wctx != nil {
		wctx.Interrupt()
	}
	if !req.tryWinCancel() {
		return false, false
	}
	deferred = lt != nil && req.ring.attachPartner(req, lt)
	req.finalizeCollect(ctx, req.canceledResult(ctx, false), true, false, q)
	return true, deferred
}

// releaseOrPinMM keeps one borrowed MemoryManager user reference on req until
// detachExternalRefs / droppedRefs.release runs after inflightWG.Done or
// busyWG.Done. If req already holds a pin on m, the redundant reference drops
// immediately because m's user count is at least 2.
func (req *Request) releaseOrPinMM(ctx context.Context, m *mm.MemoryManager) {
	if m == nil {
		return
	}
	if slices.Contains(req.extraMMs, m) {
		m.DecUsers(ctx)
		return
	}
	req.extraMMs = append(req.extraMMs, m)
	req.hasTransientPin.Store(1)
}

func (req *Request) detachExternalRefs() (droppedRefs, []*rsrcNode) {
	var nodes []*rsrcNode
	hadPrimaryRsrc := req.rsrcNode != nil
	if req.rsrcNode != nil {
		nodes = append(nodes, req.rsrcNode)
		req.rsrcNode = nil
	}
	if len(req.extraRsrcNodes) > 0 {
		nodes = append(nodes, req.extraRsrcNodes...)
		req.extraRsrcNodes = nil
	}
	if req.bufNode != nil {
		nodes = append(nodes, req.bufNode)
		req.bufNode = nil
	}
	req.bufMM = nil
	file := req.file
	req.file = nil
	if hadPrimaryRsrc && req.SQE.Flags&linux.IOSQE_FIXED_FILE != 0 {
		// Primary file ownership belongs to rsrcNode until detachRsrcNode returns it.
		file = nil
	}
	if req.prepBytes > 0 {
		if req.ring != nil && req.ring.registry != nil {
			req.ring.registry.releasePrepCopyBytes(req.prepBytes)
		}
		req.prepBytes = 0
	}
	// Only arguments that hold a file drop a reference in Release
	// (FileHoldingArgs). Release any other arguments now, so that an entry
	// that holds nothing else needs no drop at all (merged-v2 Section 9,
	// v2.3).
	args := req.args
	if args != nil {
		if fha, ok := args.(FileHoldingArgs); !ok || !fha.HoldsFile() {
			args.Release(nil)
			args = nil
		}
	}
	d := droppedRefs{
		args:          args,
		file:          file,
		extraFiles:    req.extraFiles,
		extraMMs:      req.extraMMs,
		extraFDTables: req.extraFDTables,
		id:            req.id,
		regular:       req.isRegular,
	}
	req.args = nil
	req.extraFiles = nil
	req.extraMMs = nil
	req.extraFDTables = nil
	req.hasTransientPin.Store(0)
	req.id = capturedIdentity{}
	return d, nodes
}

func (req *Request) releaseOwnedRefs(ctx context.Context) bool {
	d, nodes := req.detachExternalRefs()
	postedTag := false
	for _, node := range nodes {
		if req.ring == nil {
			continue
		}
		nodeFile, posted := req.ring.detachRsrcNode(node)
		if posted {
			postedTag = true
		}
		if nodeFile != nil {
			d.extraFiles = append(d.extraFiles, nodeFile)
		}
	}
	var reg *Registry
	var k *kernel.Kernel
	if req.ring != nil {
		reg = req.ring.registry
		k = req.ring.k
	}
	if tc := req.ownerTaskCtx; tc != nil && reg != nil {
		tc.release(reg)
	}
	releaseDroppedOne(ctx, reg, poolBase{k: k}, d)
	return postedTag
}

// finalizeCollect executes the single-winner completion path.
//
// Off-Task Ring Reference Invariant (B-1 / B-1a / B-1b / B2):
// Every off-task goroutine holds its own Ring file reference (r.vfsfd.TryIncRef)
// from before its first Ring access until after its last Ring access and after
// any busyWG.Done or inflightWG.Done it owns. External kernel references
// (req.args, req.file, extraFiles, req.id, chainDropped) never drop while any
// claimed follow-up request remains in followUpQueue; nested finalizeCollect
// calls append detached refs to out.dropped. Two bounded paths do not hold a
// Ring file reference across blocking waits; each holds a teardown reference
// instead, so releaseResources runs only after it ends (T-1): blocking
// ClassWorker Issue bodies (interrupted by Ring.Release, counted through
// Ring.inflight), the SQPOLL poller goroutine with its non-submitting idle
// probes, and runTaskWorkNotify.
//
// Goroutine entry points obeying this invariant:
//   - Submitter (Submit / completeInlineSubmitter): io_uring_enter holds a
//     vfsfd ref; completeInlineSubmitter drains follow-ups before dropping refs.
//   - SQPOLL poller batch (sqPoll.consumeOnce): acquires r.vfsfd.TryIncRef
//     right after enterBusy succeeds and releases it as the last step of
//     batch.releaseAll after leaveBusy via sqPollDropCtx, so no nested DecRef
//     inside busyWG or releaseAll can drop the last ring reference. The
//     poller goroutine holds a teardown reference until run exits, so a
//     Release from its own final DecRef leaves releaseResources to that exit.
//     Non-submitting idle/poll probes touch no external refs and stay inside
//     busyWG.
//   - SQPOLL and CQ offloaded follow-ups (failChainPrep,
//     completeInlineSubmitterBatch, cancelDeferredChain, enqueueTaskBound
//     without owner, PostMultishotCQE, postResourceTag): acquire r.vfsfd.TryIncRef
//     before spawning go runFollowUpsAndDrop or finishFromIssuingTimer.
//   - Worker non-blocking inline ops (dispatchWorker for ClassInline with
//     IOSQE_ASYNC): acquires r.vfsfd.TryIncRef after tryStartWorkerFromQueued
//     succeeds (before Issue) and defers DecRef until after finishFromRunning
//     returns (after inflightWG.Done). External file drops also defer whenever
//     ic.Task == nil, and SQPOLL target cancellations offload via ic.FromSQPoll
//     as defense in depth.
//   - Worker blocking I/O ops (dispatchWorker for ClassWorker): holds no vfsfd
//     ref while queued or blocked inside Issue so close(ringFD) reaches
//     Ring.Release and interrupts wctx; never finalizes other requests; defers
//     external file/MM drops onto req (DeferFileDrop / releaseOrPinMM);
//     finishFromRunning enters finalizeCollect, which acquires TryIncRef before
//     inflightWG.Done and drops it after follow-ups and external drops.
//   - Timer callback (timeoutListener.NotifyTimer): top-level finalizeCollect
//     (fromTimer=true) acquires TryIncRef and transfers it to the off-timer
//     laneCont job; a claimed LINK_TIMEOUT destroys its timer on laneCont;
//     an expiring LINK_TIMEOUT that wins its master acquires its own
//     TryIncRef for the laneCont job that publishes [master, lt].
//   - Cancel goroutine (Request.spawnCancel from taskCtx.enqueue): acquires
//     TryIncRef before spawning and DecRefs after req.cancel finishes.
//   - Notify goroutine (Ring.runTaskWorkNotify): takes a teardown reference
//     under Ring.taskrunMu while notification is open and drops it on return,
//     so clearEventFD and mem.release run after it; it touches only the
//     eventfd and CQ waiters.
//   - Task work (runQueuedTaskWork): acquires TryIncRef at entry and defers
//     DecRef until after Issue and finishFromIssuing finish.
//   - Restart block (waitRestartBlock.Restart): acquires TryIncRef at entry and
//     defers DecRef until after Wait finishes.
//   - Task exit and exec hooks (onTaskExit, onTaskExec, snapshotRings): acquire
//     TryIncRef on each ring before cancelling or stopping SQPOLL and DecRef
//     afterward.
//   - Futex watcher goroutine (Request.ParkFutexWait in msgring.go): req sits
//     in Ring.inflight (inflightWG count 1) with req.id.mm pinned until the
//     watcher publishes it. On cancel, exit, exec, or Ring.Release,
//     finalizeCollect detaches the watcher and settles it with a
//     continuation; the watcher unqueues every waiter via fm.WaitComplete
//     and then runs that continuation, which finalizes req. When a wake wins
//     tryWinCompletionFromWaiting, the watcher calls finalizeCollect,
//     which acquires TryIncRef before inflightWG.Done and drops it after
//     follow-ups and external refs finish.
//   - Child-event callback (ThreadGroup.EventRegisterChildren for WAITID): uses
//     pollCallback.NotifyEvent with the same single-winner transition as file
//     waiters; unregisterWaiterOnce calls req.waitTG.EventUnregisterChildren in
//     finalizeCollect before inflightWG.Done on completion, cancel, exit, exec,
//     or Ring.Release.
//   - Cross-ring messaging (DeliverMsgData, SendMsgFD, RegisterSendMsgRing,
//     Ring.postRemoteCQE in msgring.go): the sender holds a vfsfd reference on
//     target (req.file for MSG_RING or t.GetFile for REGISTER_SEND_MSG_RING)
//     across every target access without holding locks on the source ring
//     (Invariant I8), so target.Release cannot run until the sender finishes and
//     never waits on the sender. Any count timeouts fired on target spawn
//     go target.runFollowUpsAndDrop with a freshly acquired target TryIncRef.
//   - Fixed buffers and zero-copy notifications (ResolveFixedBuffer,
//     Result.AuxCQE, Ring.clearBuffers): fixed-buffer ops pin req.bufNode
//     and req.bufMM (via releaseOrPinMM), detached in finalizeCollect,
//     completeInlineSubmitterBatch, cancelDeferredChain, or failChainPrep
//     before inflightWG.Done with tag CQEs posted while ring memory is live.
//     A SEND_ZC Result carries its F_MORE CQE in AuxCQE, which the completer
//     posts with the F_NOTIF CQE in one Ring.mu section; their fired count
//     timeouts join the completer's follow-ups. releaseResources calls
//     clearBuffers after the last teardown reference drops and before
//     mem.release.
//   - Ring release (Ring.Release): signals the SQPOLL poller to stop, sets
//     r.closed=true with vfsfd refcount 0 so TryIncRef returns false,
//     releases overflow and deferredMsgs reservations, cancels in-flight
//     requests, and drops the base teardown reference without waiting.
//     releaseResources then clears the eventfd, files, personalities, pbufs,
//     and fixed buffers and frees memory, inline or on laneDrop (T-1).
//
// Precondition: caller won the atomic CAS into reqCompleting.
func (req *Request) finalizeCollect(ctx context.Context, res Result, async bool, fromTimer bool, out *followUpQueue) bool {
	r := req.ring
	// The caller won reqCompleting. Clear the worker context before reqDone,
	// so a later cancel finds no running body to interrupt.
	req.workerCtx.Store(nil)
	// Phase 3 (settle): a request parked on a futex publishes from its
	// watcher after fm.WaitComplete, so the caller never waits for a
	// contended futex bucket (W-1). Only a cancel claims such a request, and
	// it loses to a wake that took a waiter first (W-2).
	if ws := r.takeFutexWatch(req); ws != nil {
		ws.settle(func(wctx context.Context, woken bool, idx int) {
			if woken {
				res = futexWokenResult(ws.waitv, idx)
				r.loseCancel(req)
			}
			req.finalizeCollect(wctx, res, async, false, nil)
			if ws.published != nil {
				ws.lostCancel = woken
				close(ws.published)
			}
		})
		return false
	}
	req.unregisterWaiterOnce()

	if ctx == nil && req.id.k != nil {
		ctx = req.id.k.SupervisorContext()
	}
	if ctx == nil && r.k != nil {
		ctx = r.k.SupervisorContext()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Top-level finalize pins r until after follow-ups drain and external refs
	// drop (B-1). Nested finalizeCollect calls share their caller's ref and q.
	hasRef := false
	if out == nil && r != nil {
		hasRef = r.vfsfd.TryIncRef()
	}

	// Claim any attached LINK_TIMEOUT before Ring.mu, so that req's CQE
	// and lt(-ECANCELED) post in one Ring.mu section (Section 2.4).
	lt := r.takeLinkTimeout(req)
	if lt != nil && !lt.claimDisarmed() {
		lt = nil
	}
	if req.pbuf.active {
		r.RecycleBuffer(req)
	}

	cqe := resultToCQE(req.SQE.UserData, res)
	linkBreak := isLinkBreak(res, cqe)
	skipCQE := shouldSkipCQE(req, res, cqe)
	ownerExited := req.ownerTaskCtx.isExited()

	var (
		wasInList     bool
		wroteToCQ     bool
		released      int
		firedTimeouts []*Request
		readyDrain    []*Request
		nextLink      *Request
		activeNext    *Request
		cancelChain   bool
	)

	if res.HasAuxCQE {
		r.registry.addInflight(1)
	}
	r.mu.Lock()
	wasInList = r.removeInflightLocked(req)
	if req.drainSlot > 0 {
		r.removeDrainLocked(req)
	}
	var timerToDestroy *ktime.SampledTimer
	var timerState *timeoutState
	armedTimeout := req.timeout != nil && !req.timeout.isLink
	if req.timeout != nil {
		if req.timeout.timer != nil {
			timerToDestroy = req.timeout.timer
			timerState = req.timeout
			req.timeout.timer = nil
		}
		if req.timeout.isLink {
			r.removeLinkTimeoutLocked(req)
		} else {
			r.removeTimeoutLocked(req)
		}
	}

	if !req.partnerPosted {
		wroteToCQ, released, firedTimeouts = r.postResultLocked(req, res, cqe, skipCQE)
	}
	if armedTimeout {
		r.cqTimeouts++
	}
	if req.seqAccounted.Swap(0) == 1 {
		r.completeSeqLocked(req.submitSeq)
	}
	var ltDisarm disarmedLT
	if lt != nil {
		var ltWrote bool
		var ltReleased int
		var ltFired []*Request
		ltDisarm, ltWrote, ltReleased, ltFired = r.postDisarmedLocked(lt, req.skipSuccess && linkBreak)
		wroteToCQ = wroteToCQ || ltWrote
		released += ltReleased
		firedTimeouts = append(firedTimeouts, ltFired...)
	}
	partners, pWrote, pReleased, pFired := r.postPartnersLocked(req)
	wroteToCQ = wroteToCQ || pWrote
	released += pReleased
	firedTimeouts = append(firedTimeouts, pFired...)

	nextLink = req.linkNext
	req.linkNext = nil
	if nextLink != nil {
		cancelChain = r.closed || ownerExited || (linkBreak && !req.linkHard)
		if !cancelChain {
			// admitLocked refuses a successor whose owner called
			// execve, even behind a hard link (LC-6).
			if r.admitLocked(nextLink) {
				activeNext = nextLink
			} else {
				cancelChain = true
			}
		}
	}
	readyDrain = r.popReadyDrainLocked()
	r.mu.Unlock()

	// Destroy any detached ktime.SampledTimer with Ring.mu released (Section 8).
	if timerToDestroy != nil {
		reg := r.registry
		if reg == nil || reg.restoredPending.Load() == 0 {
			destroyTimerSafe(reg, timerState, timerToDestroy, fromTimer)
		}
	}

	r.registry.releaseInflight(released)

	var chainDropped []droppedRefs
	if lt != nil {
		ltDropped, postedTag := r.finishDisarmed(ltDisarm, fromTimer)
		wroteToCQ = wroteToCQ || postedTag
		if !ltDropped.isEmpty() {
			chainDropped = append(chainDropped, ltDropped)
		}
	}
	if nextLink != nil && cancelChain {
		skipLinkCQEs := req.skipSuccess && linkBreak
		// Append: chainDropped may already hold the disarmed LINK_TIMEOUT.
		dropped, extraDrain, extraTimeouts, extraWrote := r.cancelDeferredChain(nextLink, skipLinkCQEs)
		chainDropped = append(chainDropped, dropped...)
		if extraWrote {
			wroteToCQ = true
		}
		readyDrain = append(readyDrain, extraDrain...)
		firedTimeouts = append(firedTimeouts, extraTimeouts...)
	}

	// Capture every external reference into local variables and clear mutable
	// Request fields before decrementing Ring.inflightWG. Drop fixed-file
	// resource node references before inflightWG.Done so any tag CQE posts
	// while Ring memory is live, then release the underlying files after
	// follow-ups drain (Invariant B-1 / B2).
	selfDropped, nodes := req.detachExternalRefs()
	for _, node := range nodes {
		nodeFile, postedTag := r.detachRsrcNode(node)
		if postedTag {
			wroteToCQ = true
		}
		if nodeFile != nil {
			selfDropped.extraFiles = append(selfDropped.extraFiles, nodeFile)
		}
	}

	if async && (wroteToCQ || armedTimeout) {
		r.wakeCQWaiters()
		if wroteToCQ {
			if fromTimer {
				r.scheduleEventFDFlush(ctx)
			} else {
				r.flushEventFDSignal(ctx, true)
			}
		}
	}
	if r.syncCancelWaiters.Load() > 0 {
		r.syncCancelQueue.Notify(waiter.ReadableEvents)
	}

	tc := req.ownerTaskCtx
	reg := r.registry

	// Remove req from taskCtx before inflightWG.Done so cancelled or released
	// requests never linger in tc queues (B-3 / M-1).
	if tc != nil {
		if tc.removeQueued(req) {
			r.decPendingTaskWork()
		}
		tc.release(reg)
	}

	// Finish the posted partners while req still holds its inflightWG slot,
	// so their finalizeCollect runs while Ring memory is live (B-1). A
	// partner that parked on the inline path holds no slot of its own.
	var q followUpQueue
	if out != nil {
		finishPartners(ctx, partners, fromTimer, out)
	} else {
		finishPartners(ctx, partners, fromTimer, &q)
	}

	req.state.Store(reqDone)
	if wasInList {
		r.decTeardownRef()
		r.inflightWG.Done()
	}

	if out != nil {
		out.appendFrom(firedTimeouts, readyDrain, activeNext)
		if res.postFinish != nil {
			out.postFinishes = append(out.postFinishes, postFinishItem{req: res.postFinish, res: Result{Err: res.postFinishErr}})
		}
		out.appendDropped(selfDropped)
		out.appendDroppedSlice(chainDropped)
		return wroteToCQ
	}

	q.appendFrom(firedTimeouts, readyDrain, activeNext)
	if res.postFinish != nil {
		q.postFinishes = append(q.postFinishes, postFinishItem{req: res.postFinish, res: Result{Err: res.postFinishErr}})
	}
	q.appendDropped(selfDropped)
	q.appendDroppedSlice(chainDropped)

	r.dispatchFollowUps(ctx, hasRef, fromTimer, q)
	return wroteToCQ
}

func resultToCQE(userData uint64, res Result) linux.IOUringCqe {
	if res.Err != nil {
		cqe := errorCQE(userData, res.Err)
		cqe.Flags = res.Flags
		return cqe
	}
	return linux.IOUringCqe{
		UserData: userData,
		Res:      res.Res,
		Flags:    res.Flags,
	}
}

// setDispatchedSite records a new site of an in-flight request.
func (req *Request) setDispatchedSite(site execSite) {
	r := req.ring
	r.mu.Lock()
	defer r.mu.Unlock()
	req.dispatchedSite = site
}

// dispatchWorker moves req from reqIssuing to reqQueued and submits it to the
// per-sandbox workerPool.
func (req *Request) dispatchWorker(ctx context.Context) {
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	wctx := newRequestWorkerContext(req)
	req.workerCtx.Store(wctx)
	if !req.tryQueueFromIssuing() {
		return
	}
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return
	}

	req.ring.submitWorker(req)
}

// pollReturn names the file that a worker body found not ready.
type pollReturn struct {
	ctx  context.Context
	file *vfs.FileDescription
	mask waiter.EventMask
}

// returnToPoll arms poll for a request whose worker body returned
// ErrWouldBlock with a PollFile, as Linux v6.18 io_wq_submit_work arms poll
// from io-wq. The next event sends req to task work, which offloads it again.
//
// Invariant N1 extends to workers: req.waitEntry stays registered while req
// is queued or runs on a worker, and runOnWorker clears req.woken before the
// body starts. rearmPollTarget then parks req unless an event arrived since.
// It does not test readiness, so a pipe that reports room but refuses an
// atomic write gets one attempt per event.
//
// An owner that exits during the body needs no test here. The exit sweep of
// its last thread (cancelTaskRequests) cancels each request that pins the
// thread group, and Request.cancelled then keeps req from parking. The sweep
// sees every pin, because an opcode that sets Result.Offload pins the
// descriptor table at submission (OpCapNeedFDTable). A body that takes its
// first pin of an MM or FDTable on a worker must not set Result.PollFile.
//
// Precondition: req is in reqRunning, its body returned, and
// workerPool.runLoop, the only caller, removed it from runningReqs. Another
// worker can run req before returnToPoll returns.
func (req *Request) returnToPoll(p *pollReturn) {
	if !req.tryEnterIssuingFromRunning() {
		return
	}
	req.setDispatchedSite(sitePoll)
	req.rearmPollTarget(p.ctx, p.file, p.mask)
}

// runOnWorker executes req on a sandbox workerPool goroutine and releases its
// per-ring worker cap slot when the body ends. A non-nil result means that req
// did not complete, and that the caller must pass it to returnToPoll.
func (req *Request) runOnWorker() *pollReturn {
	r := req.ring
	requeued := false
	if r != nil && r.registry != nil {
		defer func() {
			if !requeued {
				r.workerCap.onDone(r.registry.workers)
			}
		}()
	}

	if !req.tryStartWorkerFromQueued() {
		return nil
	}
	wctx := req.workerCtx.Load()
	if wctx == nil {
		wctx = newRequestWorkerContext(req)
		req.workerCtx.Store(wctx)
	}
	wctx.goid.Store(goid.Get())
	// Publish the quiesce eligibility before the gate check below, so either
	// interruptForQuiesce sees it or this goroutine sees the closed gate.
	class := req.quiesceClassOf()
	wctx.quiesceClass.Store(class)
	// ClassInline opcodes dispatched with IOSQE_ASYNC or InlineMayBlock (such
	// as ASYNC_CANCEL, POLL_REMOVE, TIMEOUT_REMOVE, CLOSE, EPOLL_CTL) hold a
	// Ring file reference across Issue and finishFromRunning, so no nested
	// completion or external drop inside Issue closes the ring under them
	// (Invariant B-1b). A CLOSE that waits for a flush therefore delays
	// Release until the flush returns. The request's teardown reference keeps
	// ring memory live until it finishes (T-1).
	if r != nil && req.desc.Class == ClassInline {
		if !r.vfsfd.TryIncRef() {
			wctx.Interrupt()
			req.workerCtx.Store(nil)
			req.finishFromRunning(wctx, Result{Err: linuxerr.ECANCELED})
			return nil
		}
		defer r.vfsfd.DecRef(wctx)
	}
	// A queued request can outlive exec, including across restore. Refuse it
	// before Issue can modify the file, not only at descriptor installation.
	if req.cancelled.Load() != 0 || (req.ownerTaskCtx != nil && req.ownerTaskCtx.execGen.Load() != req.submitExecGen) {
		wctx.Interrupt()
		// r is nil only for detached requests of package tests, which have
		// no CQ, no Ring.inflight slot, and no teardown reference to drop.
		if r != nil {
			req.workerCtx.Store(nil)
			req.finishFromRunning(wctx, Result{Err: linuxerr.ECANCELED})
		}
		return nil
	}
	tryRequeue := func() bool {
		// Recycle any uncommitted provided buffer before requeuing so the
		// parked request never violates C-5 or blocks future checkpoints.
		if r != nil && req.pbuf.active {
			r.RecycleBuffer(req)
		}
		req.workerCtx.Store(nil)
		if !req.tryRequeueFromRunning() {
			return false
		}
		// If cancel raced with reqRunning -> reqQueued and missed
		// tryWinCancel while we were in reqRunning, complete cancellation
		// instead of requeuing.
		if req.cancelled.Load() != 0 {
			req.cancel(wctx)
			return true
		}
		requeued = true
		r.registry.workers.requeueForSave(req)
		return true
	}
	// Close the store-load window between workerPool.openGate launching this
	// goroutine and workerPool.closeGate + interruptForQuiesce reading
	// req.workerCtx before workerCtx.Store(wctx) ran above. Because closeGate
	// sets gateClosedAtomic before interruptForQuiesce loads workerCtx, and
	// isGateClosed loads gateClosedAtomic after workerCtx.Store(wctx), at least
	// one side observes the other. The body has not started, so requeue is safe
	// for every opcode class.
	if r != nil && r.registry != nil &&
		(r.registry.workers.isGateClosed() || wctx.quiesceRequeue.Load() != 0) &&
		req.cancelled.Load() == 0 {
		if tryRequeue() {
			return nil
		}
	}
	req.woken.Store(0)
	ic := &IssueContext{
		Ctx:       wctx,
		Task:      nil,
		Ring:      r,
		IsRegular: req.isRegular,
	}
	res := req.desc.Issue(ic, req)
	if r == nil {
		req.workerCtx.Store(nil)
		req.state.Store(reqDone)
		return nil
	}
	if res.PollFile != nil && linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
		req.workerCtx.Store(nil)
		return &pollReturn{ctx: wctx, file: res.PollFile, mask: res.PollMask}
	}
	if res.partner != nil {
		req.workerCtx.Store(nil)
		var owned bool
		if res, owned = req.releaseParked(nil, res); !owned {
			return nil
		}
	}
	// Checkpoint quiesce soft-interrupted this body (Section 9.2). A body that
	// unwound with ErrInterrupted or a VFS-translated EINTR/ERESTART* reported
	// zero progress; a partial transfer returns Res with a nil Err and
	// completes below. An idempotent request is requeued (C-1, Q-2). A tracked
	// request without a MarkSideEffect record changed nothing, so it is
	// requeued as well. A tracked filesystem returns an interruption error
	// after a mark only on abandonment, which cancellation handles below; if a
	// marked body still unwinds here, complete it with EINTR before the save
	// rather than run it twice. An abortable body (QuiesceAbortableWait) already
	// resolved its target, so a requeue could reach a different inode; it also
	// completes with EINTR.
	isQuiesceInterrupt := linuxerr.Equals(linuxerr.ErrInterrupted, res.Err) ||
		linuxerr.Equals(linuxerr.EINTR, res.Err) ||
		linuxerr.Equals(linuxerr.ERESTARTSYS, res.Err) ||
		linuxerr.Equals(linuxerr.ERESTARTNOINTR, res.Err) ||
		linuxerr.Equals(linuxerr.ERESTARTNOHAND, res.Err)
	if wctx.quiesceRequeue.Load() != 0 && req.cancelled.Load() == 0 && isQuiesceInterrupt {
		if class&quiesceClassRestartable != 0 || (class&quiesceClassTracked != 0 && !wctx.HasSideEffect()) {
			if tryRequeue() {
				return nil
			}
		} else {
			res = Result{Err: linuxerr.EINTR}
		}
	}
	// A cancelled body that unwound with ErrInterrupted made zero progress,
	// unless it marked a side effect. A restart error proves zero progress
	// only for a tracked body without a mark: rpcfs returns ERESTARTSYS on
	// Abandoned. An untracked filesystem such as fuse also returns
	// ERESTARTSYS, but its daemon may already have applied the change, so
	// translateCQEError posts EINTR. A known zero-progress body posts
	// ECANCELED, or EINTR for a link timeout (Section 6).
	isZeroProgressInterrupt := linuxerr.Equals(linuxerr.ErrInterrupted, res.Err) ||
		(linuxerr.IsRestartError(res.Err) && class&quiesceClassTracked != 0)
	if req.cancelled.Load() != 0 && isZeroProgressInterrupt && !wctx.HasSideEffect() {
		if req.cancelErrno.Load() != 0 {
			res = Result{Err: linuxerr.EINTR}
		} else {
			res = Result{Err: linuxerr.ECANCELED}
		}
	}
	// The body has returned, so a cancel can no longer interrupt it (Linux
	// io-wq clears cur_work before it completes the work). Clear the context
	// before the request leaves reqRunning.
	req.workerCtx.Store(nil)
	req.finishFromRunning(wctx, res)
	return nil
}
