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
	"math"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

const validCancelFlags = linux.IORING_ASYNC_CANCEL_ALL |
	linux.IORING_ASYNC_CANCEL_FD |
	linux.IORING_ASYNC_CANCEL_ANY |
	linux.IORING_ASYNC_CANCEL_FD_FIXED |
	linux.IORING_ASYNC_CANCEL_USERDATA |
	linux.IORING_ASYNC_CANCEL_OP

// cancelCriteria describes which in-flight requests a cancel operation
// targets.
type cancelCriteria struct {
	flags    uint32
	userData uint64
	file     *vfs.FileDescription
	opcode   uint8
}

// cancelArgs stores submit-time parsed arguments for IORING_OP_ASYNC_CANCEL.
//
// +stateify savable
type cancelArgs struct {
	Flags    uint32
	UserData uint64
	FD       int32
	Opcode   uint8
}

func (*cancelArgs) Release(context.Context) {}

func init() {
	RegisterOp(linux.IORING_OP_ASYNC_CANCEL, OpDesc{
		Name:  "ASYNC_CANCEL",
		Class: ClassInline,
		Caps:  OpCapNeedFDTable,
		Prep:  prepAsyncCancel,
		Issue: issueAsyncCancel,
	})
	RegisterRegisterOp(linux.IORING_REGISTER_SYNC_CANCEL, registerSyncCancel)
}

// validateCancelFlags refuses the flags that Linux v6.18
// io_uring/cancel.c:CANCEL_FLAGS does not hold. ASYNC_CANCEL and
// IORING_REGISTER_SYNC_CANCEL share this check.
func validateCancelFlags(flags uint32) error {
	if flags&^validCancelFlags != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// matches reports whether req satisfies the cancel selection rules.
//
// Precondition: caller holds r.mu so req.file is immutable while req sits in
// r.inflight. Matching checks only the assigned req.file (matching Linux v6.12
// io_uring/cancel.c:io_cancel_req_match) and never reads req.id.fdTable without
// owning the request.
func (c *cancelCriteria) matches(req *Request) bool {
	if req == nil {
		return false
	}
	// Linux io_uring/cancel.c never searches ctx->ltimeout_list; LINK_TIMEOUT
	// is not cancellable by ASYNC_CANCEL/SYNC_CANCEL and is excluded from
	// ALL/ANY counts (returns -ENOENT).
	if req.SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT {
		return false
	}
	// A parked partner (ASYNC_CANCEL or TIMEOUT_REMOVE) already ran and
	// waits only to post after its targets.
	if req.partnerParked {
		return false
	}
	state := req.state.Load()
	if state == reqCompleting || state == reqDone {
		return false
	}
	// A request waiting for its link predecessor or behind IOSQE_IO_DRAIN is
	// in no list that Linux v6.18 io_uring/cancel.c:io_try_cancel searches:
	// not io-wq, the poll hash, waitid, futex, or timeout_list. Drained
	// requests sit on ctx->defer_list, which only exit cancellation walks.
	if state == reqDeferred {
		return false
	}
	if c.flags&linux.IORING_ASYNC_CANCEL_ANY != 0 {
		// io_try_cancel skips io_timeout_cancel for IORING_ASYNC_CANCEL_FD.
		return c.flags&linux.IORING_ASYNC_CANCEL_FD == 0 || req.SQE.Opcode != linux.IORING_OP_TIMEOUT
	}
	matchUserData := c.flags&linux.IORING_ASYNC_CANCEL_USERDATA != 0 ||
		c.flags&(linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_OP) == 0
	if matchUserData && req.SQE.UserData != c.userData {
		return false
	}
	if c.flags&linux.IORING_ASYNC_CANCEL_FD != 0 {
		if c.file == nil {
			return false
		}
		if req.file != c.file {
			// Weak ring-target POLL_ADD drops req.file to avoid a cycle; match
			// against its weak targetRing pointer when c.file is a Ring.
			targetRing, isRing := FromFile(c.file)
			if !isRing {
				return false
			}
			pa, ok := req.args.(*pollArgs)
			if !ok || pa == nil || pa.targetRing != targetRing {
				return false
			}
		}
	}
	if c.flags&linux.IORING_ASYNC_CANCEL_OP != 0 {
		if req.SQE.Opcode != c.opcode {
			return false
		}
	}
	return true
}

// prepAsyncCancel checks only the fields that Linux v6.18
// io_uring/cancel.c:io_async_cancel_prep checks. IORING_ASYNC_CANCEL_OP keeps
// the low byte of sqe.len, and an unknown opcode matches nothing.
func prepAsyncCancel(_ PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if err := validateCancelFlags(flags); err != nil {
		return err
	}
	if flags&linux.IORING_ASYNC_CANCEL_ANY != 0 && flags&(linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_OP) != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&cancelArgs{
		Flags:    flags,
		UserData: sqe.AddrOrSpliceOff,
		FD:       sqe.Fd,
		Opcode:   uint8(sqe.Len),
	})
	return nil
}

// resolveCancelFile resolves the target file for IORING_ASYNC_CANCEL_FD (both
// regular and IORING_ASYNC_CANCEL_FD_FIXED). When node is non-nil, the caller
// owns one rsrcNode reference and must detach it via r.detachRsrcNode; when
// node is nil and file is non-nil, the caller owns one file reference.
func resolveCancelFile(r *Ring, t *kernel.Task, id *capturedIdentity, flags uint32, fd int32) (*vfs.FileDescription, *rsrcNode, error) {
	if flags&linux.IORING_ASYNC_CANCEL_FD == 0 {
		return nil, nil, nil
	}
	if flags&linux.IORING_ASYNC_CANCEL_FD_FIXED != 0 {
		if r == nil {
			return nil, nil, linuxerr.EBADF
		}
		node, err := r.getFixedFile(fd)
		if err != nil {
			return nil, nil, err
		}
		return node.file, node, nil
	}
	var file *vfs.FileDescription
	if id != nil && id.fdTable != nil {
		file, _ = id.fdTable.Get(fd)
	} else if t != nil {
		file = t.GetFile(fd)
	}
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	// Linux looks fd up with fget, which refuses an O_PATH file.
	if file.StatusFlags()&linux.O_PATH != 0 {
		if t != nil {
			file.DecRef(t)
		} else {
			r.registry.submitDrop(supervisorContext(r.k), func(ctx context.Context) { file.DecRef(ctx) })
		}
		return nil, nil, linuxerr.EBADF
	}
	return file, nil, nil
}

// issueAsyncCancel implements IORING_OP_ASYNC_CANCEL.
//
// +checklocksexclude:ic.Ring.mu
func issueAsyncCancel(ic *IssueContext, req *Request) Result {
	r := ic.Ring
	args, ok := req.args.(*cancelArgs)
	if !ok || args == nil {
		return Result{Err: linuxerr.EINVAL}
	}
	resolveFlags := args.Flags
	if req.SQE.Flags&linux.IOSQE_FIXED_FILE != 0 {
		resolveFlags |= linux.IORING_ASYNC_CANCEL_FD_FIXED
	}
	file, node, err := resolveCancelFile(r, ic.Task, &req.id, resolveFlags, args.FD)
	if err != nil {
		return Result{Err: err}
	}
	defer func() {
		if node != nil {
			nodeFile, postedTag := r.detachRsrcNode(node)
			if postedTag {
				ic.WroteToCQ = true
			}
			if nodeFile != nil {
				if ic.Task == nil {
					req.DeferFileDrop(nodeFile)
				} else {
					nodeFile.DecRef(ic.Ctx)
				}
			}
			return
		}
		if file != nil {
			if ic.Task == nil {
				req.DeferFileDrop(file)
			} else {
				file.DecRef(ic.Ctx)
			}
		}
	}()
	crit := cancelCriteria{
		flags:    args.Flags,
		userData: args.UserData,
		file:     file,
		opcode:   args.Opcode,
	}
	return r.tryCancelMode(ic.Ctx, req, &crit, ic.FromSQPoll)
}

// cancelReturnsCount reports whether cancelling a single request of opcode
// returns the cancelled count (1) rather than 0, matching Linux v6.12
// io_try_cancel (io_uring/cancel.c:103-136): io_waitid_cancel
// (io_uring/waitid.c:181-182) and io_futex_cancel (io_uring/futex.c:138-139)
// return nr, whereas io_async_cancel_one (cancel.c:90), io_poll_cancel
// (poll.c:885), and io_timeout_cancel (timeout.c:296) return 0.
func cancelReturnsCount(opcode uint8) bool {
	switch opcode {
	case linux.IORING_OP_WAITID, linux.IORING_OP_FUTEX_WAIT, linux.IORING_OP_FUTEX_WAITV:
		return true
	default:
		return false
	}
}

// tryCancel matches in-flight requests on r against crit, cancels them outside
// r.mu, and returns the Linux ASYNC_CANCEL result: 0, EALREADY, or ENOENT for
// one target, or the count of cancelled and running matches for ALL/ANY.
//
// +checklocksexclude:r.mu
func (r *Ring) tryCancel(ctx context.Context, crit *cancelCriteria) Result {
	return r.tryCancelMode(ctx, nil, crit, false)
}

// +checklocksexclude:r.mu
func (r *Ring) tryCancelMode(ctx context.Context, self *Request, crit *cancelCriteria, offload bool) Result {
	// A won target parked on a futex publishes from its watcher. self then
	// parks as its partner and posts after the last such target (R2-4).
	var p *partner
	try := func(cand *Request) (won, interrupted bool) {
		return cand.tryCancelFor(ctx, offload, self, &p)
	}
	cands := r.cancelCandidates(self, crit)

	if crit.flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) == 0 {
		won, running := cancelSingle(cands, try)
		switch {
		case won != nil && cancelReturnsCount(won.SQE.Opcode):
			return parkedPartnerResult(p, Result{Res: 1})
		case won != nil:
			return parkedPartnerResult(p, Result{Res: 0})
		case running != nil:
			return Result{Err: linuxerr.EALREADY}
		default:
			return Result{Err: linuxerr.ENOENT}
		}
	}

	// Linux v6.18 __io_async_cancel returns the number of matches that
	// io_try_cancel does not report as -ENOENT. No match returns 0.
	count := 0
	for _, cand := range cands {
		won, interrupted := try(cand)
		if won || (cancelFoundRunning(cand, interrupted) && runningCountsForAll(cand, crit)) {
			count++
		}
	}
	return parkedPartnerResult(p, Result{Res: int32(count)})
}

// cancelSingle cancels one request of cands with try. Like Linux v6.18
// io_uring/io-wq.c:io_wq_cancel_cb, it looks for queued work first and then
// signals one running worker. As in io_try_cancel, the requests outside the
// workers can still give a target after that -EALREADY, and the first one
// found there ends the search. Linux searches those by list (poll, waitid,
// futex, timeout); cancelSingle keeps the order of cands.
//
// won is the cancelled request. Without one, running is a request that the
// cancel found running.
func cancelSingle(cands []*Request, try func(*Request) (won, interrupted bool)) (won, running *Request) {
	// The states are read once, so a request that changes its state during
	// the search is still tried.
	var queued, onWorker, others []*Request
	for _, cand := range cands {
		switch cand.state.Load() {
		case reqQueued:
			queued = append(queued, cand)
		case reqRunning:
			onWorker = append(onWorker, cand)
		default:
			others = append(others, cand)
		}
	}
	won, running = cancelFirst(queued, try)
	if won == nil && running == nil {
		won, running = cancelFirst(onWorker, try)
	}
	if won != nil {
		return won, nil
	}
	won, busy := cancelFirst(others, try)
	if won != nil {
		return won, nil
	}
	if running == nil {
		running = busy
	}
	return nil, running
}

// cancelFirst runs try on each of cands until one is cancelled or found
// running. It skips a request that has completed.
func cancelFirst(cands []*Request, try func(*Request) (won, interrupted bool)) (won, running *Request) {
	for _, cand := range cands {
		ok, interrupted := try(cand)
		if ok {
			return cand, nil
		}
		if cancelFoundRunning(cand, interrupted) {
			return nil, cand
		}
	}
	return nil, nil
}

// cancelCandidates returns the in-flight requests other than self that match
// crit.
//
// +checklocksexclude:r.mu
func (r *Ring) cancelCandidates(self *Request, crit *cancelCriteria) []*Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	var cands []*Request
	for _, cur := range r.inflight {
		if cur != self && crit.matches(cur) {
			cands = append(cands, cur)
		}
	}
	return cands
}

// runningCountsForAll reports whether a running match counts toward the
// result of an ALL or ANY cancel. Linux v6.18 io_uring/cancel.c:io_try_cancel
// moves on from an io-wq -EALREADY to the poll, waitid, futex, and timeout
// lookups, and their -ENOENT replaces it; the cancel sequence then keeps the
// slow path from matching the request again. Only io_timeout_cancel reports
// -EALREADY to the count, for a timeout whose timer is already firing, and
// it is skipped for IORING_ASYNC_CANCEL_FD.
func runningCountsForAll(cand *Request, crit *cancelCriteria) bool {
	return cand.SQE.Opcode == linux.IORING_OP_TIMEOUT && crit.flags&linux.IORING_ASYNC_CANCEL_FD == 0
}

// cancelFoundRunning reports whether a cancel that did not win cand found it
// running, which ASYNC_CANCEL reports as -EALREADY (Linux
// IO_WQ_CANCEL_RUNNING). A target this cancel interrupted was running when
// found, even if its worker has since completed it. A completing or completed
// target that the cancel did not interrupt is not found (-ENOENT).
func cancelFoundRunning(cand *Request, interrupted bool) bool {
	st := cand.state.Load()
	return interrupted || (st != reqCompleting && st != reqDone)
}

// copyInSyncCancelReg copies and checks struct io_uring_sync_cancel_reg. Like
// Linux v6.18 io_uring/cancel.c:io_sync_cancel, it checks only the flags and
// the padding.
func copyInSyncCancelReg(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (linux.IOUringSyncCancelReg, error) {
	var reg linux.IOUringSyncCancelReg
	if arg == 0 || nrArgs != 1 {
		return reg, linuxerr.EINVAL
	}
	var buf [64]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return reg, err
	}
	reg.UnmarshalBytes(buf[:])
	if err := validateCancelFlags(reg.Flags); err != nil {
		return reg, err
	}
	for _, b := range reg.Pad {
		if b != 0 {
			return reg, linuxerr.EINVAL
		}
	}
	for _, v := range reg.Pad2 {
		if v != 0 {
			return reg, linuxerr.EINVAL
		}
	}
	return reg, nil
}

// registerSyncCancel implements IORING_REGISTER_SYNC_CANCEL.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func registerSyncCancel(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	reg, err := copyInSyncCancelReg(t, arg, nrArgs)
	if err != nil {
		return 0, err
	}
	fixed := reg.Flags&linux.IORING_ASYNC_CANCEL_FD_FIXED != 0
	var file *vfs.FileDescription
	if !fixed {
		if file, _, err = resolveCancelFile(r, t, nil, reg.Flags, reg.Fd); err != nil {
			return 0, err
		}
		if file != nil {
			defer file.DecRef(t)
		}
	}

	entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp)
	qw := registerTransientQueueWaiter(&r.syncCancelQueue, &entry, &r.syncCancelWaiters)
	defer qw.unregister()
	tc := r.registry.acquireTaskCtx(t)
	if tc != nil {
		tc.setEnterWakeCh(ch, false)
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

	sc := syncCancel{
		t:  t,
		r:  r,
		tc: tc,
		ch: ch,
		crit: cancelCriteria{
			flags:    reg.Flags,
			userData: reg.Addr,
			file:     file,
			opcode:   reg.Opcode,
		},
		fixed: fixed,
		fd:    reg.Fd,
	}
	if reg.Timeout.Sec != -1 || reg.Timeout.Nsec != -1 {
		// BlockWithDeadline always uses the kernel monotonic clock.
		sc.hasDeadline = true
		sc.deadline = t.Kernel().MonotonicClock().Now().Add(syncCancelTimeout(reg.Timeout))
	}
	return sc.run()
}

// syncCancelTimeout converts ts as Linux ktime_set does, without rejecting
// out-of-range fields: ts.Sec*1e9 + ts.Nsec is computed without signed int64
// overflow, clamping non-positive durations to 0 and huge durations to
// math.MaxInt64.
func syncCancelTimeout(ts linux.Timespec) time.Duration {
	const nsecPerSec = int64(time.Second)
	q := ts.Nsec / nsecPerSec
	r := ts.Nsec % nsecPerSec
	if r < 0 {
		r += nsecPerSec
		q--
	}
	if q > 0 && ts.Sec > math.MaxInt64-q {
		return time.Duration(math.MaxInt64)
	}
	if q < 0 && ts.Sec < math.MinInt64-q {
		return 0
	}
	return SafeTimespecDuration(linux.Timespec{Sec: ts.Sec + q, Nsec: r})
}

// syncCancel is one IORING_REGISTER_SYNC_CANCEL call.
type syncCancel struct {
	t    *kernel.Task
	r    *Ring
	tc   *taskCtx
	ch   chan struct{}
	crit cancelCriteria
	// fixed reports that fd names a fixed file slot when crit matches a file.
	fixed bool
	fd    int32

	hasDeadline bool
	deadline    ktime.Time
}

// syncCancelPass is the result of one search of Ring.inflight.
type syncCancelPass struct {
	// ret and err are the result of Linux __io_async_cancel.
	ret int
	err error
	// publishing holds the won targets whose futex watcher still has to post
	// their CQE.
	publishing []*Request
	// running is the target of a single-target cancel that a worker runs.
	// Linux reports it as -EALREADY.
	running *Request
}

// run searches until no target runs, as Linux v6.18
// io_uring/cancel.c:io_sync_cancel does. ALL and ANY never report -EALREADY,
// so they search once and never wait for a running target. After a wait,
// Linux maps both -ENOENT and a positive count to 0.
//
// +checklocksexclude:sc.r.tableMu
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) run() (int, error) {
	retried := false
	for {
		if sc.tc != nil {
			sc.tc.drain(sc.t, false)
		}
		pass, err := sc.search()
		if err != nil {
			return 0, err
		}
		if pass.running == nil {
			// Linux task work posts the CQE of a won target before the
			// syscall returns. The timeout does not limit this wait, and a
			// signal ends it with the same result.
			_ = sc.waitGone(pass.publishing, false)
			if retried {
				return 0, nil
			}
			return pass.ret, pass.err
		}
		if err := sc.waitGone([]*Request{pass.running}, sc.hasDeadline); err != nil {
			if linuxerr.Equals(linuxerr.ETIMEDOUT, err) {
				return 0, linuxerr.ETIME
			}
			return 0, linuxerr.EINTR
		}
		retried = true
	}
}

// search cancels the matching requests once. It looks up a fixed file each
// time, as Linux __io_sync_cancel does, because the slot can change while
// the caller waits.
//
// +checklocksexclude:sc.r.tableMu
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) search() (syncCancelPass, error) {
	crit := sc.crit
	if sc.fixed {
		file, node, err := resolveCancelFile(sc.r, sc.t, nil, crit.flags, sc.fd)
		if err != nil {
			return syncCancelPass{}, err
		}
		if node != nil {
			defer sc.releaseNode(node)
		}
		crit.file = file
	}
	return sc.cancelMatches(&crit), nil
}

// releaseNode drops a node reference that search took.
//
// +checklocksexclude:sc.r.tableMu
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) releaseNode(node *rsrcNode) {
	file, postedTag := sc.r.detachRsrcNode(node)
	if postedTag {
		sc.r.wakeCQWaiters()
		sc.r.flushEventFDSignal(sc.t, false)
	}
	if file != nil {
		file.DecRef(sc.t)
	}
}

// cancelMatches implements Linux __io_async_cancel for the caller.
//
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) cancelMatches(crit *cancelCriteria) syncCancelPass {
	cands := sc.r.cancelCandidates(nil, crit)
	if crit.flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) != 0 {
		return sc.cancelAll(cands, crit)
	}
	return sc.cancelOne(cands)
}

// cancelAll cancels every candidate and counts them.
//
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) cancelAll(cands []*Request, crit *cancelCriteria) syncCancelPass {
	var pass syncCancelPass
	for _, cand := range cands {
		won, interrupted := cand.tryCancel(sc.t, false)
		if won {
			pass.ret++
			pass.addPublishing(cand)
			continue
		}
		if cancelFoundRunning(cand, interrupted) && runningCountsForAll(cand, crit) {
			pass.ret++
		}
	}
	return pass
}

// cancelOne cancels one candidate.
//
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) cancelOne(cands []*Request) syncCancelPass {
	won, running := cancelSingle(cands, func(cand *Request) (won, interrupted bool) {
		return cand.tryCancel(sc.t, false)
	})
	if won == nil {
		if running == nil {
			return syncCancelPass{err: linuxerr.ENOENT}
		}
		return syncCancelPass{running: running}
	}
	var pass syncCancelPass
	if cancelReturnsCount(won.SQE.Opcode) {
		pass.ret = 1
	}
	pass.addPublishing(won)
	return pass
}

// addPublishing records a won target that has not posted its CQE yet.
func (p *syncCancelPass) addPublishing(req *Request) {
	if req.inRingList.Load() != 0 {
		p.publishing = append(p.publishing, req)
	}
}

// checkWaitBounds returns an error when the waiting task was interrupted or
// the sync-cancel deadline has already passed.
func (sc *syncCancel) checkWaitBounds(hasDeadline bool) error {
	if sc.t.Interrupted() {
		return linuxerr.ErrInterrupted
	}
	if hasDeadline && !sc.t.Kernel().MonotonicClock().Now().Before(sc.deadline) {
		return linuxerr.ETIMEDOUT
	}
	return nil
}

// waitGone blocks until every target has left Ring.inflight.
//
// +checklocksexclude:sc.r.mu
func (sc *syncCancel) waitGone(targets []*Request, hasDeadline bool) error {
	if len(targets) == 0 {
		return nil
	}
	if err := sc.checkWaitBounds(hasDeadline); err != nil {
		return err
	}
	for {
		sc.r.mu.Lock()
		present := false
		for _, target := range targets {
			if target.inRingList.Load() != 0 {
				present = true
				break
			}
		}
		sc.r.mu.Unlock()
		if !present {
			return nil
		}
		if err := sc.checkWaitBounds(hasDeadline); err != nil {
			return err
		}
		if err := sc.t.BlockWithDeadline(sc.ch, hasDeadline, sc.deadline); err != nil {
			return err
		}
		if sc.tc != nil {
			sc.tc.drain(sc.t, false)
		}
	}
}
