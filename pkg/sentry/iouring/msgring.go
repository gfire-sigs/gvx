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
	"reflect"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

const msgRingAllowedFlags = linux.IORING_MSG_RING_CQE_SKIP | linux.IORING_MSG_RING_FLAGS_PASS

// SupervisorContext returns the kernel supervisor context for req's sandbox.
func (req *Request) SupervisorContext() context.Context {
	if req != nil {
		if req.id.k != nil {
			return req.id.k.SupervisorContext()
		}
		if req.ring != nil && req.ring.k != nil {
			return req.ring.k.SupervisorContext()
		}
	}
	return context.Background()
}

// MemoryManager returns the captured MemoryManager for req.
func (req *Request) MemoryManager() *mm.MemoryManager {
	if req == nil {
		return nil
	}
	return req.id.mm
}

// FutexManager returns the captured futex.Manager for req.
func (req *Request) FutexManager() *futex.Manager {
	if req == nil {
		return nil
	}
	return req.id.futexMgr
}

// ThreadGroup returns the submitter's captured ThreadGroup for req.
func (req *Request) ThreadGroup() *kernel.ThreadGroup {
	if req == nil {
		return nil
	}
	return req.id.tg
}

// OwnerTask returns the submitting task for req when available.
func (req *Request) OwnerTask() *kernel.Task {
	if req == nil {
		return nil
	}
	return req.ownerTask
}

// Cross-ring messaging (IORING_OP_MSG_RING and IORING_REGISTER_SEND_MSG_RING).

// MsgDataCQEFlags checks the fields of an IORING_MSG_DATA request that has a
// ring as its target, and returns the flags of the target CQE. These are the
// first checks of Linux v6.18 io_uring/msg_ring.c:__io_msg_ring_data.
func MsgDataCQEFlags(msgFlags, srcFD, fileIndex uint32) (uint32, error) {
	if srcFD != 0 || msgFlags&^linux.IORING_MSG_RING_FLAGS_PASS != 0 {
		return 0, linuxerr.EINVAL
	}
	if msgFlags&linux.IORING_MSG_RING_FLAGS_PASS != 0 {
		return fileIndex, nil
	}
	if fileIndex != 0 {
		return 0, linuxerr.EINVAL
	}
	return 0, nil
}

// DeliverMsgData posts a single MSG_DATA CQE onto target.
//
// Lock order (Invariant I8): the caller holds no locks on any ring. target's
// caller holds a vfsfd reference on target for the full duration of this call.
// When target uses IORING_SETUP_DEFER_TASKRUN, the CQE enters target's
// deferred task-work queue so target's issuer drains it on
// io_uring_enter(GETEVENTS), matching Linux io_uring/msg_ring.c.
//
// +checklocksexclude:target.submitMu
// +checklocksexclude:target.tableMu
// +checklocksexclude:target.mu
// +checklocksexclude:target.taskrunMu
func DeliverMsgData(ctx context.Context, target *Ring, userData uint64, res int32, cqeFlags uint32) error {
	if target == nil {
		return linuxerr.EBADFD
	}
	// Linux io_uring/msg_ring.c:io_msg_ring rejects disabled targets with -EBADFD.
	if target.isDisabled() {
		return linuxerr.EBADFD
	}
	return target.postRemoteCQE(ctx, linux.IOUringCqe{
		UserData: userData,
		Res:      res,
		Flags:    cqeFlags,
	})
}

// SendMsgFD transfers a fixed file from srcRing slot srcFD into target's fixed
// file table at dstIndex (1-based or IORING_FILE_INDEX_ALLOC), and unless
// skipTargetCQE is set posts the notification CQE to target.
//
// Lock order (Invariant I8): srcRing.tableMu is acquired and released before
// any target lock is touched; no goroutine holds locks of two rings at once.
//
// +checklocksexclude:srcRing.submitMu
// +checklocksexclude:srcRing.tableMu
// +checklocksexclude:srcRing.mu
// +checklocksexclude:target.submitMu
// +checklocksexclude:target.tableMu
// +checklocksexclude:target.mu
// +checklocksexclude:target.taskrunMu
func SendMsgFD(ctx context.Context, srcRing, target *Ring, req *Request, deferDrops bool, srcFD int32, dstIndex uint32, targetUserData uint64, skipTargetCQE bool) (sourceRes int32, postedSourceTag bool, err error) {
	if srcRing == nil || target == nil {
		return 0, false, linuxerr.EBADFD
	}
	// Linux io_uring/msg_ring.c:io_msg_send_fd rejects self-target with -EINVAL.
	if srcRing == target {
		return 0, false, linuxerr.EINVAL
	}
	if target.isDisabled() {
		return 0, false, linuxerr.EBADFD
	}

	// Resolve source fixed file on srcRing and immediately release srcRing's
	// tableMu before touching target (Invariant I8).
	node, err := srcRing.getFixedFile(srcFD)
	if err != nil {
		return 0, false, err
	}
	file := node.file
	if file != nil {
		file.IncRef()
	}
	nodeFile, postedTag := srcRing.detachRsrcNode(node)
	dropFile := func(f *vfs.FileDescription) {
		if f == nil {
			return
		}
		if deferDrops && req != nil {
			req.DeferFileDrop(f)
			return
		}
		f.DecRef(ctx)
	}
	dropFile(nodeFile)
	if file == nil {
		return 0, postedTag, linuxerr.EBADF
	}
	defer dropFile(file)

	// Linux io_msg_fd_remote installs the file from task work of the submitter
	// of a DEFER_TASKRUN ring, which fails once that task exits.
	if target.deferTaskrun && target.issuerExited() {
		return 0, postedTag, linuxerr.EOWNERDEAD
	}

	// Linux __io_fixed_fd_install turns index 0 into slot 0xffffffff, which
	// io_install_fixed_file refuses after it looks for a table.
	if dstIndex == 0 {
		if _, registered := target.fileTableLen(); !registered {
			return 0, postedTag, linuxerr.ENXIO
		}
		return 0, postedTag, linuxerr.EINVAL
	}

	// InstallDirectFile rejects io_uring files with EBADF (preventing ring
	// reference cycles) and supports both explicit slots and IORING_FILE_INDEX_ALLOC.
	// Defer any replaced file drop onto req when running off-task (Invariant B-1).
	var installedRes int32
	if deferDrops && req != nil {
		installedRes, err = target.InstallDirectFileForRequest(ctx, req, file, dstIndex)
	} else {
		installedRes, err = target.InstallDirectFile(ctx, file, dstIndex)
	}
	if err != nil {
		return 0, postedTag, err
	}

	if dstIndex == linux.IORING_FILE_INDEX_ALLOC {
		sourceRes = installedRes
	}
	if skipTargetCQE {
		return sourceRes, postedTag, nil
	}

	if err := target.postRemoteCQE(ctx, linux.IOUringCqe{
		UserData: targetUserData,
		Res:      installedRes,
	}); err != nil {
		// Match Linux v6.12 io_uring/msg_ring.c:io_msg_send_fd: once installed
		// in target's fixed file table, do not roll back the descriptor when
		// posting the target CQE fails.
		return 0, postedTag, err
	}
	return sourceRes, postedTag, nil
}

// postRemoteCQE delivers one auxiliary CQE onto r, honoring DEFER_TASKRUN and
// bounding overflow memory via r.registry.tryReserveInflight (returning
// EOVERFLOW when the sandbox inflight cap is reached).
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
// +checklocksexclude:r.taskrunMu
func (r *Ring) postRemoteCQE(ctx context.Context, cqe linux.IOUringCqe) error {
	if ctx == nil {
		if r.k != nil {
			ctx = r.k.SupervisorContext()
		} else {
			ctx = context.Background()
		}
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		return linuxerr.EOVERFLOW
	}

	if r.deferTaskrun {
		// Increment pendingTaskWork before publishing into r.deferredMsgs so
		// a concurrent drainDeferredMsgs can never decrement before increment
		// and leave IORING_SQ_TASKRUN / POLLIN stuck set.
		r.incPendingTaskWork()
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			r.decPendingTaskWork()
			r.registry.releaseInflight(1)
			return linuxerr.EBADFD
		}
		r.deferredMsgs = append(r.deferredMsgs, cqe)
		r.mu.Unlock()

		// Surface deferred work via IORING_SQ_TASKRUN, ring readiness, CQ
		// waiters (waking an issuer sleeping in io_uring_enter), and eventfd
		// without interrupting the issuer outside io_uring_enter.
		r.wakeCQWaiters()
		r.signalEventFDForTaskWork(ctx)
		return nil
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.registry.releaseInflight(1)
		return linuxerr.EBADFD
	}
	wroteToCQ, released := r.postCQELocked(cqe)
	r.cqEventSeq++
	firedTimeouts := r.collectExpiredCountTimeoutsLocked()
	r.mu.Unlock()

	r.registry.releaseInflight(released)
	if wroteToCQ {
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, true)
	}
	// Fired count timeouts are follow-ups: they run on laneCont, never
	// behind laneDrop (F-1).
	if len(firedTimeouts) > 0 {
		r.queueFiredTimeouts(firedTimeouts)
	}
	return nil
}

// drainDeferredMsgs flushes MSG_RING completions queued for a DEFER_TASKRUN
// ring into its CQ ring (or overflow list) on the issuer's
// io_uring_enter(GETEVENTS) path.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
// +checklocksexclude:r.taskrunMu
func (r *Ring) drainDeferredMsgs(ctx context.Context) {
	if !r.deferTaskrun {
		return
	}
	r.mu.Lock()
	if r.closed || len(r.deferredMsgs) == 0 {
		r.mu.Unlock()
		return
	}
	msgs := r.deferredMsgs
	r.deferredMsgs = nil
	wroteAny := false
	totalReleased := 0
	var firedTimeouts []*Request
	for _, cqe := range msgs {
		wrote, rel := r.postCQELocked(cqe)
		if wrote {
			wroteAny = true
		}
		totalReleased += rel
		r.cqEventSeq++
		firedTimeouts = append(firedTimeouts, r.collectExpiredCountTimeoutsLocked()...)
	}
	r.mu.Unlock()

	for range len(msgs) {
		r.decPendingTaskWork()
	}
	r.registry.releaseInflight(totalReleased)
	if wroteAny {
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, true)
	}
	if len(firedTimeouts) > 0 {
		r.runFollowUps(ctx, firedTimeouts, nil, nil)
	}
}

// RegisterSendMsgRing implements Linux IORING_REGISTER_SEND_MSG_RING (fd == -1,
// io_uring/msg_ring.c:io_uring_sync_msg_ring).
func RegisterSendMsgRing(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	if nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var buf [sqeByteSize]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	var sqe linux.IOUringSqe
	sqe.UnmarshalBytes(buf[:])

	// Linux v6.18 io_uring_register_send_msg_ring checks sqe.flags and the
	// opcode. io_uring_sync_msg_ring ignores sqe.ioprio and the last 8 bytes.
	if sqe.Flags != 0 || sqe.Opcode != linux.IORING_OP_MSG_RING {
		return 0, linuxerr.EINVAL
	}
	if sqe.BufIndexOrGroup != 0 || sqe.Personality() != 0 || sqe.OpFlags()&^msgRingAllowedFlags != 0 {
		return 0, linuxerr.EINVAL
	}
	if uint32(sqe.AddrOrSpliceOff) != linux.IORING_MSG_DATA {
		return 0, linuxerr.EINVAL
	}

	file := t.GetFile(sqe.Fd)
	if file == nil {
		return 0, linuxerr.EBADF
	}
	defer file.DecRef(t)
	if file.StatusFlags()&linux.O_PATH != 0 {
		return 0, linuxerr.EBADF
	}

	target, ok := FromFile(file)
	if !ok {
		return 0, linuxerr.EBADFD
	}
	cqeFlags, err := MsgDataCQEFlags(sqe.OpFlags(), uint32(sqe.Addr3()), uint32(sqe.SpliceFDOrFileIndex()))
	if err != nil {
		return 0, err
	}
	if err := DeliverMsgData(t, target, sqe.OffOrAddrOrCmdOp, int32(sqe.Len), cqeFlags); err != nil {
		return 0, err
	}
	return 0, nil
}

// Wait parking helpers for FUTEX_WAIT, FUTEX_WAITV, and WAITID.

// futexWatchState coordinates a parked FUTEX_WAIT or FUTEX_WAITV watcher
// goroutine with Request single-winner completion, teardown, and checkpoint
// quiesce (Section 2.5).
//
// Invariant W-1: no caller waits for a futex watcher. A caller that claims
// req from reqWaiting detaches req.futexWS under Ring.mu, stores its
// continuation in cont, and closes stopCh. The watcher runs fm.WaitComplete
// and then cont, so a contended futex bucket delays only the watcher.
//
// Invariant W-2: a request with a waiter that FUTEX_WAKE removed and counted
// completes as woken, whoever claimed it, and the cancel that claimed it
// reports that it did not find it. Only the watcher knows this, after
// fm.WaitComplete, so it decides both results. Linux v6.18
// io_uring/futex.c:__io_futex_cancel decides under the hash bucket lock.
//
// Invariant R-1: at most one live watcher exists for a Request. A paused or
// rolled-back request re-arms only after its watcher has detached.
type futexWatchState struct {
	req      *Request
	stopOnce sync.Once
	stopCh   chan struct{}
	waitv    bool

	// cont is the continuation of the caller that claimed req from
	// reqWaiting. It is written before stopCh closes and read by the
	// watcher after stopCh closes. woken and idx report a wake that the
	// watcher received.
	cont func(ctx context.Context, woken bool, idx int)

	// published, if not nil, closes after req published its CQE. lostCancel
	// then reports that a wake took req before the cancel (W-2). The cancel
	// that claimed req stores published before stopCh closes.
	published  chan struct{}
	lostCancel bool
}

// settle stores cont and wakes the watcher without waiting for it. The
// caller claimed ws.req from reqWaiting and detached ws under Ring.mu.
func (s *futexWatchState) settle(cont func(ctx context.Context, woken bool, idx int)) {
	s.cont = cont
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

// testFutexWatcherHook is an optional test-only synchronization hook invoked
// inside the ParkFutexWait watcher goroutine after waitFutexChannels returns.
// Production code leaves it nil.
var testFutexWatcherHook atomic.Pointer[func()]

func setTestFutexWatcherHook(fn func()) {
	if fn == nil {
		testFutexWatcherHook.Store(nil)
		return
	}
	testFutexWatcherHook.Store(&fn)
}

func runTestFutexWatcherHook() {
	if hp := testFutexWatcherHook.Load(); hp != nil && *hp != nil {
		(*hp)()
	}
}

// ParkFutexWait parks req in reqWaiting while watching waiters registered in
// fm. When any waiter wakes, all waiters are unqueued via fm.WaitComplete
// before req completes with 0 (when waitv is false) or the woken index (when
// waitv is true). A caller that claims req instead settles it through
// futexWatchState.settle; the watcher then unqueues the waiters and runs that
// continuation, which publishes req under capNoBlock (W-1).
//
// Precondition: caller owns req in reqIssuing state and every waiter in
// waiters has been prepared via fm.WaitPrepare with target.
func (req *Request) ParkFutexWait(ctx context.Context, fromSQPoll bool, fm *futex.Manager, target futex.Target, waiters []*futex.Waiter, waitv bool) Result {
	if len(waiters) == 0 {
		return Result{Err: linuxerr.EINVAL}
	}
	if req.cancelled.Load() != 0 {
		// A FUTEX_WAKE may have taken a waiter already (W-2).
		return req.UnwindFutexWaitv(ctx, fm, target, waiters, Result{Err: linuxerr.ECANCELED})
	}

	ws := &futexWatchState{
		req:    req,
		stopCh: make(chan struct{}),
		waitv:  waitv,
	}
	r := req.ring
	sctx := req.SupervisorContext()
	var reg *Registry
	if r != nil {
		reg = r.registry
	}
	// Each parked wait runs one watcher goroutine. Past maxFutexWatchers the
	// wait fails as a Linux futex wait fails to allocate its data. The
	// waiters are already queued, so a FUTEX_WAKE may have consumed one of
	// them. UnwindFutexWaitv then completes req as woken, and no wake is lost.
	if !reg.tryReserveFutexWatcher() {
		return req.UnwindFutexWaitv(ctx, fm, target, waiters, Result{Err: linuxerr.ENOMEM})
	}
	r.setFutexWatch(req, ws, false)
	if !req.tryWaitFromIssuing() {
		r.setFutexWatch(req, nil, false)
		reg.releaseFutexWatcher()
		// req has another owner, which publishes it.
		return req.runFutexUnwind(ctx, false, func() Result {
			for _, w := range waiters {
				fm.WaitComplete(w, target)
			}
			return Result{Parked: true}
		})
	}
	// Invariant Q-3: a watcher that parks while a checkpoint quiesce lasts
	// pauses itself, as armTimeout and armLinkTimeout pause their timers.
	// req is published in reqWaiting with ws before this read, so either
	// the read sees the quiesce bit, or every pauseFutexWaits pass of that
	// quiesce starts later and finds req. No window remains in which a
	// quiesce waits out its deadline on an unsettled watcher.
	if reg.isQuiescing() && req.tryEnterIssuingFromWaiting() {
		if claimed := r.takeFutexWatch(req); claimed != nil {
			claimed.settle(func(ctx context.Context, woken bool, idx int) {
				r.pauseFutexWait(ctx, req, claimed.waitv, woken, idx)
			})
		} else {
			req.tryWaitFromIssuing()
		}
	}
	// A claimer may settle ws before the watcher starts; the watcher then
	// sees stopCh closed and runs the continuation.
	reg.spawn(goroutineFutexWatcher, func() {
		defer reg.releaseFutexWatcher()
		woken, wokenIdx := waitFutexChannels(waiters, ws.stopCh)
		runTestFutexWatcherHook()
		// Unqueue every waiter while req.id.mm is pinned: req stays on
		// Ring.inflight until this watcher publishes it.
		for _, w := range waiters {
			fm.WaitComplete(w, target)
		}
		// If stopCh raced with a delivered FUTEX_WAKE, Go select may pick
		// stopCh even though a waiter channel already received a wake. Probe
		// every waiter channel non-blockingly so a pause never drops a
		// delivered wake (M-3).
		if !woken {
			for i, w := range waiters {
				select {
				case <-w.C:
					woken = true
					wokenIdx = i
				default:
				}
				if woken {
					break
				}
			}
		}
		if woken && req.tryWinCompletionFromWaiting() {
			r.setFutexWatch(req, nil, false)
			req.finalizeCollect(sctx, futexWokenResult(waitv, wokenIdx), true, false, nil)
			return
		}
		// A claimer owns req. It stores its continuation before it closes
		// stopCh.
		<-ws.stopCh
		if cont := ws.cont; cont != nil {
			cont(sctx, woken, wokenIdx)
		}
	})

	if req.cancelled.Load() != 0 {
		// The issuer must not wait for the watcher, as tryCancel can.
		req.tryCancelFor(ctx, fromSQPoll, nil, nil)
	}
	return Result{Parked: true}
}

// futexWokenResult returns the result of a futex wait woken at waiter idx.
func futexWokenResult(waitv bool, idx int) Result {
	if waitv {
		return Result{Res: int32(idx)}
	}
	return Result{}
}

// UnwindFutexWaitv unqueues the waiters that a futex wait prepared before it
// failed with fail, for example because a later FUTEX_WAITV entry failed. If a
// waiter was woken first, req completes with its index instead, as Linux
// kernel/futex/waitwake.c:futex_unqueue_multiple does.
//
// Precondition: caller owns req in reqIssuing state and every waiter in
// waiters has been prepared via fm.WaitPrepare with target.
func (req *Request) UnwindFutexWaitv(ctx context.Context, fm *futex.Manager, target futex.Target, waiters []*futex.Waiter, fail Result) Result {
	return req.runFutexUnwind(ctx, true, func() Result {
		wokenIdx := -1
		for j, w := range waiters {
			fm.WaitComplete(w, target)
			if wokenIdx < 0 {
				select {
				case <-w.C:
					wokenIdx = j
				default:
				}
			}
		}
		if wokenIdx >= 0 {
			return Result{Res: int32(wokenIdx)}
		}
		return fail
	})
}

// runFutexUnwind runs unwind, which calls fm.WaitComplete and returns req's
// result. fm.WaitComplete takes the futex bucket mutex, which another
// process can hold across a blocking fault. A capNoBlock or capCont caller
// therefore queues unwind and, if publish, the publication of its result on
// laneDrop and returns Parked; req stays in reqIssuing on Ring.inflight
// until that job publishes it (Section 2.5 step 5). A task, worker, or drop
// caller unwinds inline and returns the result.
func (req *Request) runFutexUnwind(ctx context.Context, publish bool, unwind func() Result) Result {
	if kind := callerCap(ctx).kind; (kind != capNoBlock && kind != capCont) || req.ring == nil {
		return unwind()
	}
	req.ring.registry.submitDrop(req.SupervisorContext(), func(dctx context.Context) {
		res := unwind()
		if publish {
			req.finishFromIssuing(dctx, res, true)
		}
	})
	return Result{Parked: true}
}

func waitFutexChannels(waiters []*futex.Waiter, stopCh <-chan struct{}) (woken bool, idx int) {
	if len(waiters) == 1 {
		select {
		case <-waiters[0].C:
			return true, 0
		case <-stopCh:
			return false, 0
		}
	}
	cases := make([]reflect.SelectCase, len(waiters)+1)
	cases[0] = reflect.SelectCase{
		Dir:  reflect.SelectRecv,
		Chan: reflect.ValueOf(stopCh),
	}
	for i, w := range waiters {
		cases[i+1] = reflect.SelectCase{
			Dir:  reflect.SelectRecv,
			Chan: reflect.ValueOf(w.C),
		}
	}
	chosen, _, _ := reflect.Select(cases)
	if chosen == 0 {
		return false, 0
	}
	return true, chosen - 1
}

// ArmThreadGroupWait registers req.waitEntry on tg's child-event queue once.
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
func (req *Request) ArmThreadGroupWait(tg *kernel.ThreadGroup, mask waiter.EventMask) error {
	if tg == nil || mask == 0 {
		return linuxerr.EINVAL
	}
	if req.ownerTaskCtx == nil {
		return linuxerr.EAGAIN
	}
	if req.waitRegistered.Load() != 0 {
		return nil
	}
	req.woken.Store(0)
	req.waitCB.req = req
	req.waitTG = tg
	req.waitMask = mask
	req.registerGatedChildWaiter(tg, mask)
	return nil
}

// ClearWoken resets req's edge wakeup flag before re-testing a wait condition
// while req.waitEntry stays registered.
func (req *Request) ClearWoken() {
	req.woken.Store(0)
}

// ParkWaitArmed parks req from reqIssuing into reqArmed while closing
// cancellation and wakeup race windows (identical to POLL_ADD parking).
//
// Precondition: caller owns req in reqIssuing state and req.waitEntry is
// registered.
func (req *Request) ParkWaitArmed(ctx context.Context) Result {
	return parkPollRequest(ctx, req)
}
