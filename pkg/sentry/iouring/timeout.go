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
	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

const (
	validTimeoutFlags = linux.IORING_TIMEOUT_ABS |
		linux.IORING_TIMEOUT_BOOTTIME |
		linux.IORING_TIMEOUT_REALTIME |
		linux.IORING_TIMEOUT_ETIME_SUCCESS |
		linux.IORING_TIMEOUT_MULTISHOT

	validLinkTimeoutFlags = linux.IORING_TIMEOUT_ABS |
		linux.IORING_TIMEOUT_BOOTTIME |
		linux.IORING_TIMEOUT_REALTIME |
		linux.IORING_TIMEOUT_ETIME_SUCCESS

	validTimeoutUpdateFlags = linux.IORING_TIMEOUT_UPDATE_MASK |
		linux.IORING_TIMEOUT_ABS |
		linux.IORING_TIMEOUT_BOOTTIME |
		linux.IORING_TIMEOUT_REALTIME |
		linux.IORING_TIMEOUT_ETIME_SUCCESS
)

// timeoutArgs holds submit-time copied parameters for IORING_OP_TIMEOUT and
// IORING_OP_LINK_TIMEOUT.
//
// +stateify savable
type timeoutArgs struct {
	TS    linux.Timespec
	Flags uint32
	Count uint64
}

func (*timeoutArgs) Release(context.Context) {}

// timeoutRemoveArgs holds submit-time copied parameters for
// IORING_OP_TIMEOUT_REMOVE and its UPDATE variants.
//
// +stateify savable
type timeoutRemoveArgs struct {
	TargetUserData uint64
	Flags          uint32
	TS             linux.Timespec
}

func (*timeoutRemoveArgs) Release(context.Context) {}

// timeoutState owns the active ktime.SampledTimer and count-tracking metadata
// for an armed IORING_OP_TIMEOUT or IORING_OP_LINK_TIMEOUT request.
//
// Lock order rule (Section 8):
// ktime.Timer methods acquire the timer's internal mutex, and NotifyTimer
// acquires Ring.mu. Every ktime.Timer call (NewSampledTimer, Set, SetWithClock,
// Destroy) therefore runs with Ring.mu released, and NotifyTimer never calls
// Timer methods synchronously.
//
// +stateify savable
type timeoutState struct {
	timer        *ktime.SampledTimer
	listener     *timeoutListener
	flags        uint32
	isLink       bool
	isMultishot  bool
	hasCount     bool
	targetSeq    uint64
	repeats      uint64 // remaining fires for multishot; 0 with infinite=true means unlimited
	infinite     bool
	etimeSuccess bool
}

// timeoutListener implements ktime.Listener for an armed timeout request.
//
// +stateify savable
type timeoutListener struct {
	req *Request
}

var _ ktime.Listener = (*timeoutListener)(nil)

func init() {
	RegisterOp(linux.IORING_OP_TIMEOUT, OpDesc{
		Name:  "TIMEOUT",
		Class: ClassWait,
		Prep:  prepTimeout,
		Issue: issueTimeoutFallback,
	})
	RegisterOp(linux.IORING_OP_TIMEOUT_REMOVE, OpDesc{
		Name:  "TIMEOUT_REMOVE",
		Class: ClassInline,
		Prep:  prepTimeoutRemove,
		Issue: issueTimeoutRemove,
	})
	RegisterOp(linux.IORING_OP_LINK_TIMEOUT, OpDesc{
		Name:  "LINK_TIMEOUT",
		Class: ClassWait,
		Prep:  prepLinkTimeout,
		Issue: issueTimeoutFallback,
	})
	RegisterRegisterOp(linux.IORING_REGISTER_CLOCK, registerClock)
}

// Clock returns the ring's default clock for relative timeouts and enter waits
// (CLOCK_MONOTONIC unless changed by IORING_REGISTER_CLOCK to CLOCK_BOOTTIME).
//
// +checklocksexclude:r.mu
func (r *Ring) Clock() ktime.SampledClock {
	r.mu.Lock()
	id := r.clockID
	r.mu.Unlock()
	if id == 0 {
		id = linux.CLOCK_MONOTONIC
	}
	if r.clockOverride != nil {
		return r.clockOverride(id)
	}
	if id == linux.CLOCK_BOOTTIME {
		return r.k.BoottimeClock()
	}
	return r.k.MonotonicClock()
}

// +checklocksexclude:r.mu
func (r *Ring) clockForTimeoutFlags(flags uint32) ktime.SampledClock {
	if flags&linux.IORING_TIMEOUT_REALTIME != 0 {
		if r.clockOverride != nil {
			return r.clockOverride(linux.CLOCK_REALTIME)
		}
		return r.k.RealtimeClock()
	}
	if flags&linux.IORING_TIMEOUT_BOOTTIME != 0 {
		if r.clockOverride != nil {
			return r.clockOverride(linux.CLOCK_BOOTTIME)
		}
		return r.k.BoottimeClock()
	}
	return r.Clock()
}

// +checklocksexclude:r.mu
func registerClock(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EFAULT
	}
	var buf [16]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	var reg linux.IOUringClockRegister
	reg.UnmarshalBytes(buf[:])
	for _, v := range reg.Resv {
		if v != 0 {
			return 0, linuxerr.EINVAL
		}
	}
	if reg.ClockID != linux.CLOCK_MONOTONIC && reg.ClockID != linux.CLOCK_BOOTTIME {
		return 0, linuxerr.EINVAL
	}
	r.mu.Lock()
	r.clockID = reg.ClockID
	r.mu.Unlock()
	return 0, nil
}

func prepTimeout(pc PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Len != 1 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validTimeoutFlags != 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_TIMEOUT_CLOCK_MASK == linux.IORING_TIMEOUT_CLOCK_MASK {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_TIMEOUT_MULTISHOT != 0 {
		if flags&linux.IORING_TIMEOUT_ABS != 0 {
			return linuxerr.EINVAL
		}
		if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
			return linuxerr.EINVAL
		}
	}
	if sqe.AddrOrSpliceOff == 0 {
		return linuxerr.EFAULT
	}
	var ts linux.Timespec
	var buf [16]byte
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), buf[:]); err != nil {
		return err
	}
	ts.UnmarshalBytes(buf[:])
	if !ts.Valid() {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_TIMEOUT_MULTISHOT != 0 && ts.Sec == 0 && ts.Nsec == 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&timeoutArgs{
		TS:    ts,
		Flags: flags,
		Count: sqe.OffOrAddrOrCmdOp,
	})
	return nil
}

func prepLinkTimeout(pc PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Len != 1 || sqe.OffOrAddrOrCmdOp != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Flags&linux.IOSQE_IO_DRAIN != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validLinkTimeoutFlags != 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_TIMEOUT_CLOCK_MASK == linux.IORING_TIMEOUT_CLOCK_MASK {
		return linuxerr.EINVAL
	}
	if sqe.AddrOrSpliceOff == 0 {
		return linuxerr.EFAULT
	}
	var ts linux.Timespec
	var buf [16]byte
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), buf[:]); err != nil {
		return err
	}
	ts.UnmarshalBytes(buf[:])
	if !ts.Valid() {
		return linuxerr.EINVAL
	}
	req.SetArgs(&timeoutArgs{
		TS:    ts,
		Flags: flags,
	})
	return nil
}

func prepTimeoutRemove(pc PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.Len != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	updateFlags := flags & linux.IORING_TIMEOUT_UPDATE_MASK
	if updateFlags == linux.IORING_TIMEOUT_UPDATE_MASK {
		return linuxerr.EINVAL
	}
	if updateFlags == 0 {
		if flags != 0 || sqe.OffOrAddrOrCmdOp != 0 {
			return linuxerr.EINVAL
		}
		req.SetArgs(&timeoutRemoveArgs{
			TargetUserData: sqe.AddrOrSpliceOff,
			Flags:          0,
		})
		return nil
	}
	if flags&^validTimeoutUpdateFlags != 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_TIMEOUT_CLOCK_MASK == linux.IORING_TIMEOUT_CLOCK_MASK {
		return linuxerr.EINVAL
	}
	if sqe.OffOrAddrOrCmdOp == 0 {
		return linuxerr.EFAULT
	}
	var ts linux.Timespec
	var buf [16]byte
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.OffOrAddrOrCmdOp), buf[:]); err != nil {
		return err
	}
	ts.UnmarshalBytes(buf[:])
	if !ts.Valid() {
		return linuxerr.EINVAL
	}
	req.SetArgs(&timeoutRemoveArgs{
		TargetUserData: sqe.AddrOrSpliceOff,
		Flags:          flags,
		TS:             ts,
	})
	return nil
}

func issueTimeoutFallback(_ *IssueContext, _ *Request) Result {
	return Result{Err: linuxerr.EINVAL}
}

func buildTimerSetting(clock ktime.SampledClock, ts linux.Timespec, flags uint32, multishot bool) (setting ktime.Setting, immediate bool) {
	now := clock.Now()
	if flags&linux.IORING_TIMEOUT_ABS != 0 {
		target := ktime.FromTimespec(ts)
		if !target.After(now) {
			return ktime.Setting{}, true
		}
		return ktime.Setting{
			Enabled: true,
			Next:    target,
		}, false
	}
	dur := ts.ToDuration()
	if dur <= 0 {
		return ktime.Setting{}, true
	}
	s := ktime.Setting{
		Enabled: true,
		Next:    now.Add(dur),
	}
	if multishot {
		s.Period = dur
	}
	return s, false
}

func timeoutExpiryResult(etimeSuccess bool, more bool) Result {
	var cqeFlags uint32
	if more {
		cqeFlags = linux.IORING_CQE_F_MORE
	}
	if etimeSuccess {
		return Result{Res: 0, Flags: cqeFlags}
	}
	return Result{Err: linuxerr.ETIME, Flags: cqeFlags}
}

// armTimeout arms an IORING_OP_TIMEOUT request (timer, count, or multishot).
//
// Precondition: caller owns req in reqIssuing state and holds no engine locks.
//
// +checklocksexclude:req.ring.mu
func (req *Request) armTimeout(ctx context.Context) {
	r := req.ring
	args, ok := req.args.(*timeoutArgs)
	if !ok || args == nil {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.EINVAL}, true)
		return
	}
	if req.cancelled.Load() != 0 {
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}

	isMultishot := args.Flags&linux.IORING_TIMEOUT_MULTISHOT != 0
	etimeSuccess := args.Flags&linux.IORING_TIMEOUT_ETIME_SUCCESS != 0
	clock := r.clockForTimeoutFlags(args.Flags)
	setting, immediate := buildTimerSetting(clock, args.TS, args.Flags, isMultishot)

	// Immediate expiry when duration is zero or absolute deadline is already
	// reached (multishot rejects zero duration at prep).
	if immediate {
		req.finishFromIssuing(ctx, timeoutExpiryResult(etimeSuccess, false), true)
		return
	}

	listener := &timeoutListener{req: req}
	timer := ktime.NewSampledTimer(clock, listener)
	ts := &timeoutState{
		timer:        timer,
		listener:     listener,
		flags:        args.Flags,
		isMultishot:  isMultishot,
		etimeSuccess: etimeSuccess,
	}
	if isMultishot {
		if args.Count == 0 {
			ts.infinite = true
		} else {
			ts.repeats = args.Count
		}
	} else if args.Count > 0 {
		ts.hasCount = true
	}
	req.timeout = ts

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	if ts.hasCount {
		ts.targetSeq = r.cqEventSeq + args.Count
	}
	r.insertTimeoutLocked(req)
	r.mu.Unlock()

	if !req.tryWaitFromIssuing() {
		return
	}

	// Start the ktime.Timer with Ring.mu released (Section 8 timer lock order).
	timer.Set(setting, nil)

	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
	}
}

// armLinkTimeout registers and arms an IORING_OP_LINK_TIMEOUT attached to an
// asynchronous master request.
//
// +checklocksexclude:r.mu
func (r *Ring) armLinkTimeout(ctx context.Context, lt *Request) {
	if lt == nil {
		return
	}
	if !lt.tryEnterIssuingFromDeferred() && !lt.tryEnterIssuingFromPrepared() {
		return
	}
	args, ok := lt.args.(*timeoutArgs)
	if !ok || args == nil {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.EINVAL}, true)
		return
	}
	if !r.registerInflight(lt) {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}

	etimeSuccess := args.Flags&linux.IORING_TIMEOUT_ETIME_SUCCESS != 0
	clock := r.clockForTimeoutFlags(args.Flags)
	setting, immediate := buildTimerSetting(clock, args.TS, args.Flags, false)

	if immediate {
		master := lt.linkMaster
		if master != nil {
			master.cancelFromLinkTimeout(ctx)
		}
		lt.finishFromIssuing(ctx, timeoutExpiryResult(etimeSuccess, false), true)
		return
	}

	listener := &timeoutListener{req: lt}
	timer := ktime.NewSampledTimer(clock, listener)
	lt.timeout = &timeoutState{
		timer:        timer,
		listener:     listener,
		flags:        args.Flags,
		isLink:       true,
		etimeSuccess: etimeSuccess,
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	r.linkTimeouts = append(r.linkTimeouts, lt)
	r.mu.Unlock()

	if !lt.tryWaitFromIssuing() {
		return
	}

	timer.Set(setting, nil)

	if lt.cancelled.Load() != 0 {
		lt.cancel(ctx)
	}
}

// disarmLinkTimeout cancels an attached LINK_TIMEOUT when its master finishes
// before expiry.
//
// +checklocksexclude:r.mu
func (r *Ring) disarmLinkTimeout(ctx context.Context, lt *Request) {
	if lt == nil {
		return
	}
	lt.cancelled.Store(1)
	// Case 1: lt is already armed in reqWaiting.
	if lt.tryEnterIssuingFromWaiting() {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	// Case 2: lt was never armed (master cancelled while still reqDeferred).
	if lt.tryEnterIssuingFromDeferred() || lt.tryEnterIssuingFromPrepared() {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	// Case 3: lt already expired or completed.
}

// NotifyTimer implements ktime.Listener.NotifyTimer.
//
// Lock order: timer.mu is held by ktime.SampledTimer; never call Timer methods
// synchronously from NotifyTimer. Acquires at most Ring.mu and leaf locks.
func (l *timeoutListener) NotifyTimer(exp uint64) {
	req := l.req
	if req == nil || exp == 0 {
		return
	}
	if !req.tryEnterIssuingFromWaiting() {
		return
	}
	ts := req.timeout
	r := req.ring
	var ctx context.Context
	if r.k != nil {
		ctx = r.k.SupervisorContext()
	} else {
		ctx = context.Background()
	}

	if req.cancelled.Load() != 0 {
		req.finishFromIssuingTimer(ctx, Result{Err: linuxerr.ECANCELED})
		return
	}

	if ts.isLink {
		// Mark master cancelled and interrupt any running worker without
		// running master.finalizeCollect synchronously under timer.mu.
		if master := req.linkMaster; master != nil {
			master.cancelErrno.Store(1)
			master.cancelled.Store(1)
			if wctx := master.workerCtx.Load(); wctx != nil {
				wctx.Interrupt()
			}
			if master.tryWinCancel() {
				go master.finalizeCollect(ctx, Result{Err: linuxerr.ECANCELED}, true, false, nil)
			}
		}
		req.finishFromIssuingTimer(ctx, timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}

	if !ts.isMultishot {
		req.finishFromIssuingTimer(ctx, timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}

	// Multishot timeout: post up to exp completions while CQ has room and
	// remaining repeats allow. Stop without IORING_CQE_F_MORE on final repeat
	// or full CQ (Section 4.3).
	for ticks := exp; ticks > 0; ticks-- {
		if req.cancelled.Load() != 0 {
			req.finishFromIssuingTimer(ctx, Result{Err: linuxerr.ECANCELED})
			return
		}
		isFinal := !ts.infinite && ts.repeats <= 1
		if isFinal {
			req.finishFromIssuingTimer(ctx, timeoutExpiryResult(ts.etimeSuccess, false))
			return
		}

		cqe := resultToCQE(req.SQE.UserData, timeoutExpiryResult(ts.etimeSuccess, true))
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			req.finishFromIssuingTimer(ctx, Result{Err: linuxerr.ECANCELED})
			return
		}
		cqFull := r.overflowLenLocked() > 0 || (r.cqTail-r.mem.loadCQHead()) >= r.cqEntries
		if cqFull {
			r.mu.Unlock()
			// CQ is full: post final CQE without F_MORE (through normal
			// NODROP finalize) and terminate the multishot timeout.
			req.finishFromIssuingTimer(ctx, timeoutExpiryResult(ts.etimeSuccess, false))
			return
		}
		if err := r.mem.writeCQE(r.cqTail&r.cqMask, cqe); err != nil {
			r.mu.Unlock()
			req.finishFromIssuingTimer(ctx, timeoutExpiryResult(ts.etimeSuccess, false))
			return
		}
		r.cqTail++
		r.mem.storeCQTail(r.cqTail)
		r.mu.Unlock()

		if !ts.infinite {
			ts.repeats--
		}
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, true)
	}

	if !req.tryWaitFromIssuing() {
		return
	}
	if req.cancelled.Load() != 0 {
		if req.tryEnterIssuingFromWaiting() {
			req.finishFromIssuingTimer(ctx, Result{Err: linuxerr.ECANCELED})
		}
	}
}

// issueTimeoutRemove implements IORING_OP_TIMEOUT_REMOVE,
// IORING_TIMEOUT_UPDATE, and IORING_LINK_TIMEOUT_UPDATE.
//
// +checklocksexclude:ic.Ring.mu
func issueTimeoutRemove(ic *IssueContext, req *Request) Result {
	r := ic.Ring
	args, ok := req.args.(*timeoutRemoveArgs)
	if !ok || args == nil {
		return Result{Err: linuxerr.EINVAL}
	}
	isLinkUpdate := args.Flags&linux.IORING_LINK_TIMEOUT_UPDATE != 0
	isUpdate := args.Flags&linux.IORING_TIMEOUT_UPDATE_MASK != 0

	r.mu.Lock()
	var list []*Request
	if isLinkUpdate {
		list = r.linkTimeouts
	} else {
		list = r.timeouts
	}
	var target *Request
	var already bool
	for _, cand := range list {
		if cand.SQE.UserData != args.TargetUserData {
			continue
		}
		if cand.tryEnterIssuingFromWaiting() {
			target = cand
			break
		}
		already = true
	}
	r.mu.Unlock()

	if target == nil {
		if already {
			return Result{Err: linuxerr.EALREADY}
		}
		return Result{Err: linuxerr.ENOENT}
	}

	// Pure removal: cancel target and post ECANCELED for it.
	if !isUpdate {
		target.cancelled.Store(1)
		target.finishFromIssuing(ic.Ctx, Result{Err: linuxerr.ECANCELED}, true)
		return Result{Res: 0}
	}

	// Update mode: re-arm target's timer with new timespec and flags.
	ts := target.timeout
	if ts == nil || ts.timer == nil {
		if target.tryWaitFromIssuing() && target.cancelled.Load() != 0 {
			target.cancel(ic.Ctx)
		}
		return Result{Err: linuxerr.EINVAL}
	}
	if ts.isMultishot {
		if args.Flags&linux.IORING_TIMEOUT_ABS != 0 || (args.TS.Sec == 0 && args.TS.Nsec == 0) {
			if target.tryWaitFromIssuing() && target.cancelled.Load() != 0 {
				target.cancel(ic.Ctx)
			}
			return Result{Err: linuxerr.EINVAL}
		}
	}

	clock := r.clockForTimeoutFlags(args.Flags)
	setting, immediate := buildTimerSetting(clock, args.TS, args.Flags, ts.isMultishot)
	ts.etimeSuccess = args.Flags&linux.IORING_TIMEOUT_ETIME_SUCCESS != 0

	if immediate {
		if ts.isLink && target.linkMaster != nil {
			target.linkMaster.cancelFromLinkTimeout(ic.Ctx)
		}
		target.finishFromIssuing(ic.Ctx, timeoutExpiryResult(ts.etimeSuccess, false), true)
		return Result{Res: 0}
	}

	ts.timer.SetWithClock(clock, setting, nil)
	if target.tryWaitFromIssuing() && target.cancelled.Load() != 0 {
		target.cancel(ic.Ctx)
	}
	return Result{Res: 0}
}

// insertTimeoutLocked inserts req into r.timeouts keeping count timeouts
// sorted by ascending (targetSeq, submitSeq) so collectExpiredCountTimeoutsLocked
// always fires them in target order.
//
// +checklocks:r.mu
func (r *Ring) insertTimeoutLocked(req *Request) {
	ts := req.timeout
	if ts == nil || !ts.hasCount {
		r.timeouts = append(r.timeouts, req)
		return
	}
	idx := len(r.timeouts)
	for i, cur := range r.timeouts {
		if cur.timeout == nil || !cur.timeout.hasCount {
			idx = i
			break
		}
		if ts.targetSeq < cur.timeout.targetSeq ||
			(ts.targetSeq == cur.timeout.targetSeq && req.submitSeq < cur.submitSeq) {
			idx = i
			break
		}
	}
	r.timeouts = append(r.timeouts, nil)
	copy(r.timeouts[idx+1:], r.timeouts[idx:])
	r.timeouts[idx] = req
}

// removeTimeoutLocked removes req from r.timeouts while preserving order.
//
// +checklocks:r.mu
func (r *Ring) removeTimeoutLocked(req *Request) {
	for i, cur := range r.timeouts {
		if cur == req {
			copy(r.timeouts[i:], r.timeouts[i+1:])
			r.timeouts[len(r.timeouts)-1] = nil
			r.timeouts = r.timeouts[:len(r.timeouts)-1]
			if len(r.timeouts) == 0 {
				r.timeouts = nil
			}
			return
		}
	}
}

// removeLinkTimeoutLocked removes req from r.linkTimeouts.
//
// +checklocks:r.mu
func (r *Ring) removeLinkTimeoutLocked(req *Request) {
	for i, cur := range r.linkTimeouts {
		if cur == req {
			last := len(r.linkTimeouts) - 1
			r.linkTimeouts[i] = r.linkTimeouts[last]
			r.linkTimeouts[last] = nil
			r.linkTimeouts = r.linkTimeouts[:last]
			if len(r.linkTimeouts) == 0 {
				r.linkTimeouts = nil
			}
			return
		}
	}
}

// collectExpiredCountTimeoutsLocked claims all count timeouts whose targetSeq
// has been reached by r.cqEventSeq in ascending target order.
//
// +checklocks:r.mu
func (r *Ring) collectExpiredCountTimeoutsLocked() []*Request {
	if len(r.timeouts) == 0 || r.closed {
		return nil
	}
	var fired []*Request
	write := 0
	for i := 0; i < len(r.timeouts); i++ {
		cur := r.timeouts[i]
		ts := cur.timeout
		if ts != nil && ts.hasCount && ts.targetSeq <= r.cqEventSeq {
			if cur.tryEnterIssuingFromWaiting() {
				fired = append(fired, cur)
				continue
			}
		}
		r.timeouts[write] = cur
		write++
	}
	for i := write; i < len(r.timeouts); i++ {
		r.timeouts[i] = nil
	}
	r.timeouts = r.timeouts[:write]
	if len(r.timeouts) == 0 {
		r.timeouts = nil
	}
	return fired
}

// destroyTimer safely destroys timer outside Ring.mu. When fromTimer is true
// (called from NotifyTimer while ktime.SampledTimer holds its own lock),
// destruction runs asynchronously on a goroutine to prevent self-deadlock.
func destroyTimer(timer *ktime.SampledTimer, fromTimer bool) {
	if timer == nil {
		return
	}
	if fromTimer {
		go timer.Destroy()
		return
	}
	timer.Destroy()
}
