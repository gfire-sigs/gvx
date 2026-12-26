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
	"math"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sync"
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

	// validTimeoutUpdateFlags omits the clock flags. Linux v6.18
	// io_uring/timeout.c:io_timeout_remove_prep rejects them on an update,
	// and the update keeps the clock of the target timeout.
	validTimeoutUpdateFlags = linux.IORING_TIMEOUT_UPDATE_MASK |
		linux.IORING_TIMEOUT_ABS
)

// savedTimespec serializes linux.Timespec without modifying upstream pkg/abi/linux.
//
// +stateify savable
type savedTimespec struct {
	Sec  int64
	Nsec int64
}

// timeoutArgs holds submit-time copied parameters for IORING_OP_TIMEOUT and
// IORING_OP_LINK_TIMEOUT.
//
// +stateify savable
type timeoutArgs struct {
	TS    linux.Timespec `state:".(savedTimespec)"`
	Flags uint32
	Count uint64
}

func (t *timeoutArgs) saveTS() savedTimespec {
	return savedTimespec{Sec: t.TS.Sec, Nsec: t.TS.Nsec}
}

func (t *timeoutArgs) loadTS(_ goctx.Context, s savedTimespec) {
	t.TS = linux.Timespec{Sec: s.Sec, Nsec: s.Nsec}
}

func (*timeoutArgs) Release(context.Context) {}

// timeoutRemoveArgs holds submit-time copied parameters for
// IORING_OP_TIMEOUT_REMOVE and its UPDATE variants.
//
// +stateify savable
type timeoutRemoveArgs struct {
	TargetUserData uint64
	Flags          uint32
	TS             linux.Timespec `state:".(savedTimespec)"`
}

func (t *timeoutRemoveArgs) saveTS() savedTimespec {
	return savedTimespec{Sec: t.TS.Sec, Nsec: t.TS.Nsec}
}

func (t *timeoutRemoveArgs) loadTS(_ goctx.Context, s savedTimespec) {
	t.TS = linux.Timespec{Sec: s.Sec, Nsec: s.Nsec}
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
	// fired records an expiry that arrived while req was still in reqIssuing
	// (between Set/SetWithClock and tryWaitFromIssuing), preventing lost
	// synchronous expiries without racing Set against Destroy (B-2 / Minor #5).
	fired atomicbitops.Uint32 `state:"nosave"`
	// paused mirrors whether timer.Pause() has been applied for checkpoint
	// quiesce (or loaded paused during restore) so assertQuiescedLocked can
	// verify every armed timer is paused before SaveTo begins (Q-1).
	paused atomicbitops.Uint32 `state:"nosave"`
	// restoredUninit is 1 for a SampledTimer loaded from checkpoint state
	// whose Resume() has not yet initialized its kicker/events channel.
	restoredUninit atomicbitops.Uint32 `state:"nosave"`
	// destroyed is 1 once destroyTimerSafe has claimed teardown of timer.
	destroyed atomicbitops.Uint32 `state:"nosave"`
	// resumeMu serializes Resume, Set/SetWithClock, and Destroy on a restored
	// or paused timer outside Ring.mu and NotifyTimer.
	resumeMu sync.Mutex `state:"nosave"`
}

func (ts *timeoutState) resumeForRestart(tm *ktime.SampledTimer) {
	if ts == nil || tm == nil {
		return
	}
	ts.resumeMu.Lock()
	defer ts.resumeMu.Unlock()
	if ts.destroyed.Load() != 0 {
		return
	}
	if ts.paused.Swap(0) != 0 || ts.restoredUninit.Load() != 0 {
		ts.restoredUninit.Store(0)
		tm.Resume()
	}
}

func (ts *timeoutState) pauseForQuiesce(tm *ktime.SampledTimer) {
	if ts == nil || tm == nil {
		return
	}
	ts.resumeMu.Lock()
	defer ts.resumeMu.Unlock()
	if ts.destroyed.Load() != 0 {
		return
	}
	tm.Pause()
	ts.paused.Store(1)
}

func (ts *timeoutState) ensureResumed(tm *ktime.SampledTimer) {
	ts.resumeForRestart(tm)
}

// destroyTimerSafe destroys tm outside Ring.mu, skipping SampledTimer.Destroy
// when tm was loaded from checkpoint state and never resumed (so kicker/events
// are still nil). Lock order is strictly ts.resumeMu -> timer.mu: when called
// from NotifyTimer (fromTimer == true, holding timer.mu), teardown is claimed
// lock-free and serialized with ts.resumeMu on laneCont before timer.Destroy.
func destroyTimerSafe(reg *Registry, ts *timeoutState, timer *ktime.SampledTimer, fromTimer bool) {
	if timer == nil {
		return
	}
	if fromTimer {
		if ts != nil && ts.destroyed.Swap(1) != 0 {
			return
		}
		reg.submitCont(func() {
			if ts != nil {
				ts.resumeMu.Lock()
				ts.paused.Store(0)
				ts.resumeMu.Unlock()
			}
			timer.Destroy()
		})
		return
	}
	if ts != nil {
		ts.resumeMu.Lock()
		if ts.destroyed.Swap(1) != 0 {
			ts.resumeMu.Unlock()
			return
		}
		uninit := ts.restoredUninit.Load() != 0
		ts.resumeMu.Unlock()
		if uninit {
			return
		}
	}
	timer.Destroy()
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

// Clock returns the clock of io_uring_enter waits: CLOCK_MONOTONIC unless
// IORING_REGISTER_CLOCK chose CLOCK_BOOTTIME. TIMEOUT requests do not use it.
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

// clockForTimeoutFlags returns the clock of a TIMEOUT or LINK_TIMEOUT with
// flags. Linux v6.18 io_uring/timeout.c:io_timeout_get_clock uses
// CLOCK_MONOTONIC without a clock flag; the IORING_REGISTER_CLOCK choice in
// ctx->clockid applies only to io_cqring_wait.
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
	if r.clockOverride != nil {
		return r.clockOverride(linux.CLOCK_MONOTONIC)
	}
	return r.k.MonotonicClock()
}

// +checklocksexclude:r.mu
func registerClock(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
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
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Len != 1 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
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
	if sqe.Flags&(linux.IOSQE_IO_DRAIN|linux.IOSQE_FIXED_FILE) != 0 {
		return linuxerr.EINVAL
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Len != 1 || sqe.OffOrAddrOrCmdOp != 0 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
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
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Len != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	// Linux v6.18 io_uring/timeout.c:io_timeout_remove_prep accepts
	// IORING_TIMEOUT_UPDATE and IORING_LINK_TIMEOUT_UPDATE together, and
	// treats the request as a linked timeout update.
	updateFlags := flags & linux.IORING_TIMEOUT_UPDATE_MASK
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

// SafeTimespecDuration converts a valid ts (ts.Sec >= 0 and
// 0 <= ts.Nsec < 1e9) to a non-negative time.Duration without signed int64
// overflow, clamping huge values to time.Duration(math.MaxInt64).
func SafeTimespecDuration(ts linux.Timespec) time.Duration {
	const maxSec = math.MaxInt64 / int64(time.Second)
	if ts.Sec < 0 || (ts.Sec == 0 && ts.Nsec <= 0) {
		return 0
	}
	if ts.Sec > maxSec || (ts.Sec == maxSec && ts.Nsec > math.MaxInt64%int64(time.Second)) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

func buildTimerSetting(clock ktime.SampledClock, ts linux.Timespec, flags uint32, multishot bool) (setting ktime.Setting, immediate bool) {
	now := clock.Now()
	if flags&linux.IORING_TIMEOUT_ABS != 0 {
		target := ktime.FromNanoseconds(int64(SafeTimespecDuration(ts)))
		if !target.After(now) {
			return ktime.Setting{}, true
		}
		return ktime.Setting{
			Enabled: true,
			Next:    target,
		}, false
	}
	dur := SafeTimespecDuration(ts)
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

// timeoutExpiryResult constructs the completion Result for an expired timeout.
// Linux io_uring/timeout.c:io_timeout_fn always posts -ETIME in cqe.res;
// IORING_TIMEOUT_ETIME_SUCCESS only keeps linked successors alive (liburing
// test/timeout.c:test_not_failing_links).
func timeoutExpiryResult(etimeSuccess bool, more bool) Result {
	var cqeFlags uint32
	if more {
		cqeFlags = linux.IORING_CQE_F_MORE
	}
	return Result{
		Err:          linuxerr.ETIME,
		Flags:        cqeFlags,
		EtimeSuccess: etimeSuccess,
	}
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
	// reached (multishot rejects zero duration at prep). Attach an unarmed
	// timeoutState so finalizeCollect bumps r.cqTimeouts for Ring.Wait.
	if immediate {
		req.timeout = &timeoutState{etimeSuccess: etimeSuccess}
		req.finishFromIssuing(ctx, timeoutExpiryResult(etimeSuccess, false), true)
		return
	}

	listener := &timeoutListener{req: req}
	timer := newGatedTimer(clock, listener)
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

	// Arm the ktime.SampledTimer BEFORE publishing reqWaiting so no concurrent
	// cancel, count-fire, TIMEOUT_REMOVE, or Ring.Release can destroy the timer
	// while Set is running (B-2). Any early NotifyTimer sets ts.fired=1 and is
	// re-checked immediately after tryWaitFromIssuing publishes reqWaiting.
	// If checkpoint quiesce is already active, pause the timer immediately so
	// an async helper arming a linked timeout cannot leave a running timer (Q-1).
	ts.fired.Store(0)
	timer.Set(setting, nil)
	if r.registry != nil && r.registry.isQuiescing() {
		ts.pauseForQuiesce(timer)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		req.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return
	}
	if ts.hasCount {
		if args.Count > math.MaxUint64-r.cqEventSeq {
			ts.targetSeq = math.MaxUint64
		} else {
			ts.targetSeq = r.cqEventSeq + args.Count
		}
	}
	r.insertTimeoutLocked(req)
	published := req.tryWaitFromIssuing()
	stillQuiescing := r.registry != nil && r.registry.isQuiescing()
	r.mu.Unlock()

	if !published {
		return
	}
	if !stillQuiescing {
		ts.resumeForRestart(timer)
	}
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return
	}
	if ts.fired.Swap(0) != 0 && req.tryEnterIssuingFromWaiting() {
		req.handleTimeoutExpiry(ctx, 1, false)
	}
}

// armLinkTimeout registers and arms an IORING_OP_LINK_TIMEOUT attached to an
// asynchronous master request. When the timeout expires immediately while
// master is still owned by the caller in reqIssuing, armLinkTimeout detaches
// lt from master and returns (true, ltRes) so the caller posts [master, lt] in
// order without dispatching master.
//
// +checklocksexclude:r.mu
func (r *Ring) armLinkTimeout(ctx context.Context, lt *Request) (immediateExpired bool, immediateRes Result) {
	if lt == nil {
		return false, Result{}
	}
	if !lt.tryEnterIssuingFromDeferred() && !lt.tryEnterIssuingFromPrepared() {
		return false, Result{}
	}
	args, ok := lt.args.(*timeoutArgs)
	if !ok || args == nil {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.EINVAL}, true)
		return false, Result{}
	}
	if !r.registerInflight(lt) {
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return false, Result{}
	}

	etimeSuccess := args.Flags&linux.IORING_TIMEOUT_ETIME_SUCCESS != 0
	clock := r.clockForTimeoutFlags(args.Flags)
	setting, immediate := buildTimerSetting(clock, args.TS, args.Flags, false)

	if immediate {
		res := timeoutExpiryResult(etimeSuccess, false)
		if master := lt.linkMaster; master != nil && master.state.Load() == reqIssuing && !master.parkedAsPartner() {
			r.takeLinkTimeout(master)
			master.cancelErrno.Store(1)
			master.cancelled.Store(1)
			return true, linkTimeoutWonResult(master, res)
		}
		var q followUpQueue
		defer func() {
			if !q.empty() || q.hasDrops() {
				r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), false, q)
			}
		}()
		if master := lt.linkMaster; master != nil {
			p := &partner{req: lt, res: linkTimeoutWonResult(master, res)}
			if won, deferred := master.cancelFromLinkTimeout(ctx, p, &q); deferred {
				return false, Result{}
			} else if won {
				res = p.res
			} else {
				res = linkTimeoutLostResult(master)
			}
		}
		lt.finishFromIssuingCollect(ctx, res, &q)
		return false, Result{}
	}

	listener := &timeoutListener{req: lt}
	timer := newGatedTimer(clock, listener)
	ts := &timeoutState{
		timer:        timer,
		listener:     listener,
		flags:        args.Flags,
		isLink:       true,
		etimeSuccess: etimeSuccess,
	}
	lt.timeout = ts

	// Set BEFORE publishing reqWaiting so Destroy cannot race with Set (B-2).
	// Pause immediately if checkpoint quiesce is already active (Q-1).
	ts.fired.Store(0)
	timer.Set(setting, nil)
	if r.registry != nil && r.registry.isQuiescing() {
		ts.pauseForQuiesce(timer)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		lt.finishFromIssuing(ctx, Result{Err: linuxerr.ECANCELED}, true)
		return false, Result{}
	}
	r.insertLinkTimeoutLocked(lt)
	published := lt.tryWaitFromIssuing()
	stillQuiescing := r.registry != nil && r.registry.isQuiescing()
	r.mu.Unlock()

	if !published {
		return false, Result{}
	}
	if !stillQuiescing {
		ts.resumeForRestart(timer)
	}
	if lt.cancelled.Load() != 0 {
		lt.cancel(ctx)
		return false, Result{}
	}
	if ts.fired.Swap(0) != 0 && lt.tryEnterIssuingFromWaiting() {
		lt.handleTimeoutExpiry(ctx, 1, false)
	}
	return false, Result{}
}

// claimDisarmed claims the LINK_TIMEOUT lt of a finishing master before
// expiry, so that the master publishes lt(-ECANCELED) right after its own
// CQE (postDisarmedLocked). It reports false if lt already expired or
// completed.
func (lt *Request) claimDisarmed() bool {
	lt.cancelled.Store(1)
	// lt is armed in reqWaiting, or never armed (master cancelled while
	// still reqDeferred).
	if lt.tryEnterIssuingFromWaiting() || lt.tryEnterIssuingFromDeferred() || lt.tryEnterIssuingFromPrepared() {
		return lt.tryWinCompletionFromIssuing()
	}
	return false
}

// linkTimeoutWonResult returns the result of a LINK_TIMEOUT whose expiry
// cancelled master: res, or 1 for a master that counts cancellations.
func linkTimeoutWonResult(master *Request, res Result) Result {
	if cancelReturnsCount(master.SQE.Opcode) {
		return Result{Res: 1}
	}
	return res
}

// linkTimeoutLostResult returns the result of a LINK_TIMEOUT that expired
// after another completion claimed master. Linux v6.18 io_try_cancel no longer
// finds the waiter of such a futex wait and returns -ENOENT.
func linkTimeoutLostResult(master *Request) Result {
	switch master.SQE.Opcode {
	case linux.IORING_OP_FUTEX_WAIT, linux.IORING_OP_FUTEX_WAITV:
		return Result{Err: linuxerr.ENOENT}
	default:
		return Result{Err: linuxerr.EALREADY}
	}
}

// finalizeMasterThen publishes the master that lt's expiry won, then lt
// with res, and collects the follow-ups of both on q. If master publishes
// from its futex watcher, lt becomes its partner, so [master, lt] still
// post in order, and the watcher runs their follow-ups (Section 2.4).
func (lt *Request) finalizeMasterThen(ctx context.Context, master *Request, res Result, q *followUpQueue) {
	deferred := lt.ring.attachPartner(master, &partner{req: lt, res: res})
	master.finalizeCollect(ctx, master.canceledResult(ctx, false), true, false, q)
	if !deferred {
		lt.finishFromIssuingCollect(ctx, res, q)
	}
}

// disarmedLT carries the state of a claimed LINK_TIMEOUT from its master's
// Ring.mu section to finishDisarmed.
type disarmedLT struct {
	lt        *Request
	wasInList bool
	ts        *timeoutState
	timer     *ktime.SampledTimer
}

// postDisarmedLocked posts -ECANCELED for the claimed LINK_TIMEOUT lt in its
// master's Ring.mu section, right after the master's CQE, and removes lt
// from the ring lists (Linux v6.12 io_uring/timeout.c:io_disarm_next).
//
// +checklocks:r.mu
func (r *Ring) postDisarmedLocked(lt *Request, skipMasterLink bool) (d disarmedLT, wroteToCQ bool, released int, fired []*Request) {
	d.lt = lt
	d.wasInList = r.removeInflightLocked(lt)
	if ts := lt.timeout; ts != nil {
		d.ts = ts
		d.timer, ts.timer = ts.timer, nil
		r.removeLinkTimeoutLocked(lt)
	}
	res := Result{Err: linuxerr.ECANCELED}
	cqe := resultToCQE(lt.SQE.UserData, res)
	wroteToCQ, released, fired = r.postResultLocked(lt, res, cqe, shouldSkipCQE(lt, res, cqe) || skipMasterLink)
	if lt.seqAccounted.Swap(0) == 1 {
		r.completeSeqLocked(lt.submitSeq)
	}
	return d, wroteToCQ, released, fired
}

// finishDisarmed finishes the LINK_TIMEOUT that postDisarmedLocked posted,
// with Ring.mu released, and returns its references for the master's drops.
//
// +checklocksexclude:r.mu
func (r *Ring) finishDisarmed(d disarmedLT, fromTimer bool) (droppedRefs, bool) {
	lt := d.lt
	if d.timer != nil && (r.registry == nil || r.registry.restoredPending.Load() == 0) {
		destroyTimerSafe(r.registry, d.ts, d.timer, fromTimer)
	}
	dropped, nodes := lt.detachExternalRefs()
	postedTag := false
	for _, node := range nodes {
		nodeFile, posted := r.detachRsrcNode(node)
		postedTag = postedTag || posted
		if nodeFile != nil {
			dropped.extraFiles = append(dropped.extraFiles, nodeFile)
		}
	}
	if tc := lt.ownerTaskCtx; tc != nil {
		if tc.removeQueued(lt) {
			r.decPendingTaskWork()
		}
		tc.release(r.registry)
	}
	lt.state.Store(reqDone)
	if d.wasInList {
		r.decTeardownRef()
		r.inflightWG.Done()
	}
	return dropped, postedTag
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
	var reg *Registry
	if req.ring != nil {
		reg = req.ring.registry
	}
	reg.enterTimerCallback()
	defer reg.exitTimerCallback()
	ts := req.timeout
	if ts != nil {
		ts.fired.Store(1)
	}
	if !req.tryEnterIssuingFromWaiting() {
		return
	}
	if ts != nil {
		ts.fired.Store(0)
	}
	r := req.ring
	var ctx context.Context
	if r.k != nil {
		ctx = r.k.SupervisorContext()
	} else {
		ctx = context.Background()
	}
	req.handleTimeoutExpiry(ctx, exp, true)
}

// handleTimeoutExpiry processes timer expiry after the caller claimed
// reqIssuing from reqWaiting (from NotifyTimer with fromTimer=true, or from
// armTimeout/armLinkTimeout/update after observing ts.fired=1).
func (req *Request) handleTimeoutExpiry(ctx context.Context, exp uint64, fromTimer bool) {
	ts := req.timeout
	r := req.ring
	finish := func(res Result) {
		if fromTimer {
			req.finishFromIssuingTimer(ctx, res)
			return
		}
		req.finishFromIssuing(ctx, res, true)
	}

	if req.cancelled.Load() != 0 {
		finish(Result{Err: linuxerr.ECANCELED})
		return
	}

	if ts.isLink {
		// Mark master cancelled and interrupt any running worker. When the
		// cancel wins master, master's CQE precedes the LINK_TIMEOUT CQE
		// (Linux v6.12 io_uring/timeout.c:io_req_task_link_timeout). Under
		// timer.mu (fromTimer), one laneCont job publishes both in that
		// order with a pinned Ring file reference (Invariant B-1). If master
		// already finished, LINK_TIMEOUT posts linkTimeoutLostResult.
		res := timeoutExpiryResult(ts.etimeSuccess, false)
		if master := req.linkMaster; master != nil {
			st := master.state.Load()
			if st == reqCompleting || st == reqDone || master.parkedAsPartner() {
				res = linkTimeoutLostResult(master)
			} else {
				master.cancelErrno.Store(1)
				master.cancelled.Store(1)
				if master.tryWinCancel() {
					res = linkTimeoutWonResult(master, res)
					// master and the LINK_TIMEOUT share one followUpQueue,
					// so master's follow-ups (a linked successor, fired
					// count timeouts) run after both CQEs post.
					if fromTimer {
						masterRef := r.vfsfd.TryIncRef()
						r.registry.submitContCtx(supervisorContext(r.k), func(cctx context.Context) {
							var q followUpQueue
							req.finalizeMasterThen(cctx, master, res, &q)
							r.runFollowUpsAndDrop(cctx, false, q)
							if masterRef {
								r.decRefNoRelease()
							}
						})
						return
					}
					var q followUpQueue
					req.finalizeMasterThen(ctx, master, res, &q)
					if !q.empty() || q.hasDrops() {
						r.dispatchFollowUps(ctx, r.vfsfd.TryIncRef(), false, q)
					}
					return
				} else {
					// Check whether master already finished BEFORE interrupting
					// the worker: once wctx.Interrupt() wakes the worker, the
					// worker can complete with -EINTR before this goroutine runs
					// again, and LINK_TIMEOUT must still report -ETIME.
					st2 := master.state.Load()
					if st2 == reqCompleting || st2 == reqDone || master.parkedAsPartner() {
						res = linkTimeoutLostResult(master)
					} else if wctx := master.workerCtx.Load(); wctx != nil {
						wctx.Interrupt()
					}
				}
			}
		}
		finish(res)
		return
	}

	if !ts.isMultishot {
		finish(timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}

	// Multishot timeout: Linux io_uring/timeout.c:io_timeout_fn posts one CQE
	// per timer fire (never exp catch-up CQEs) while CQ has room and remaining
	// repeats allow, stopping without IORING_CQE_F_MORE on final repeat or full CQ.
	_ = exp
	if req.cancelled.Load() != 0 {
		finish(Result{Err: linuxerr.ECANCELED})
		return
	}
	isFinal := !ts.infinite && ts.repeats <= 1
	if isFinal {
		finish(timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}

	cqe := resultToCQE(req.SQE.UserData, timeoutExpiryResult(ts.etimeSuccess, true))
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		finish(Result{Err: linuxerr.ECANCELED})
		return
	}
	flushed := r.flushOverflowLocked()
	cqFull := r.overflowLenLocked() > 0 || (r.cqTail-r.mem.loadCQHead()) >= r.cqEntries
	if cqFull {
		r.mu.Unlock()
		r.registry.releaseInflight(flushed)
		finish(timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}
	if err := r.mem.writeCQE(r.cqTail&r.cqMask, cqe); err != nil {
		r.mu.Unlock()
		r.registry.releaseInflight(flushed)
		finish(timeoutExpiryResult(ts.etimeSuccess, false))
		return
	}
	r.cqTail++
	r.cqTimeouts++
	r.mem.storeCQTail(r.cqTail)
	r.mu.Unlock()
	r.registry.releaseInflight(flushed)

	if !ts.infinite {
		ts.repeats--
	}
	r.wakeCQWaiters()
	if fromTimer {
		r.scheduleEventFDFlush(ctx)
	} else {
		r.flushEventFDSignal(ctx, true)
	}

	if !req.tryWaitFromIssuing() {
		return
	}
	if req.cancelled.Load() != 0 {
		if req.tryEnterIssuingFromWaiting() {
			finish(Result{Err: linuxerr.ECANCELED})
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
	// Linux v6.18 io_uring/timeout.c:io_timeout_remove updates only when
	// IORING_TIMEOUT_UPDATE is set. IORING_LINK_TIMEOUT_UPDATE alone passes
	// prep as an update but removes a regular timeout through
	// io_timeout_cancel.
	isUpdate := args.Flags&linux.IORING_TIMEOUT_UPDATE != 0
	isLinkUpdate := isUpdate && args.Flags&linux.IORING_LINK_TIMEOUT_UPDATE != 0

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
	if target != nil && isUpdate && !isLinkUpdate && !timeoutUpdateRejected(target.timeout, args) {
		r.clearUpdatedTimeoutSeqLocked(target)
	}
	r.mu.Unlock()

	if target == nil {
		if already {
			return Result{Err: linuxerr.EALREADY}
		}
		return Result{Err: linuxerr.ENOENT}
	}

	// Pure removal: cancel target and post its ECANCELED strictly after the
	// TIMEOUT_REMOVE CQE (Linux v6.12 io_uring/timeout.c:102,469).
	if !isUpdate {
		target.cancelled.Store(1)
		return Result{
			Res:           0,
			postFinish:    target,
			postFinishErr: linuxerr.ECANCELED,
		}
	}

	// Update mode: re-arm target's timer with new timespec and flags.
	ts := target.timeout
	if ts == nil || ts.timer == nil {
		if target.tryWaitFromIssuing() && target.cancelled.Load() != 0 {
			if ic.FromSQPoll {
				target.cancelOffload(ic.Ctx)
			} else {
				target.cancel(ic.Ctx)
			}
		}
		return Result{Err: linuxerr.EINVAL}
	}
	if ts.isMultishot {
		if args.Flags&linux.IORING_TIMEOUT_ABS != 0 || (args.TS.Sec == 0 && args.TS.Nsec == 0) {
			if target.tryWaitFromIssuing() && target.cancelled.Load() != 0 {
				if ic.FromSQPoll {
					target.cancelOffload(ic.Ctx)
				} else {
					target.cancel(ic.Ctx)
				}
			}
			return Result{Err: linuxerr.EINVAL}
		}
	}

	// Linux v6.18 io_timeout_update and io_linked_timeout_update re-arm the
	// timer on the clock of the target (io_timeout_get_clock). Only the
	// absolute or relative mode comes from the update.
	clock := r.clockForTimeoutFlags(ts.flags)
	setting, immediate := buildTimerSetting(clock, args.TS, args.Flags, ts.isMultishot)

	if immediate {
		res := timeoutExpiryResult(ts.etimeSuccess, false)
		// master's follow-ups run after target posts (Section 2.4).
		var q followUpQueue
		defer func() {
			if !q.empty() || q.hasDrops() {
				r.dispatchFollowUps(ic.Ctx, r.vfsfd.TryIncRef(), ic.FromSQPoll, q)
			}
		}()
		if ts.isLink && target.linkMaster != nil {
			master := target.linkMaster
			// If master publishes from its futex watcher, the CQEs post as
			// [master, target, req(0)]: target is master's partner and req
			// parks as target's partner. Chain req before master can
			// publish.
			up := &partner{req: req, pending: 2}
			r.mu.Lock()
			target.partner = up
			r.mu.Unlock()
			p := &partner{req: target, res: linkTimeoutWonResult(master, res)}
			won, deferred := master.cancelFromLinkTimeout(ic.Ctx, p, &q)
			if deferred {
				return parkedPartnerResult(up, Result{Res: 0})
			}
			r.mu.Lock()
			target.partner = nil
			r.mu.Unlock()
			if won {
				res = p.res
			} else {
				st := target.linkMaster.state.Load()
				if st == reqCompleting || st == reqDone || master.parkedAsPartner() {
					res = linkTimeoutLostResult(master)
				}
			}
		}
		if ic.FromSQPoll {
			target.finishFromIssuingTimer(ic.Ctx, res)
		} else {
			target.finishFromIssuingCollect(ic.Ctx, res, &q)
		}
		return Result{Res: 0}
	}

	tm := ts.timer
	ts.ensureResumed(tm)
	ts.fired.Store(0)
	tm.SetWithClock(clock, setting, nil)
	if r.registry != nil && r.registry.isQuiescing() {
		ts.pauseForQuiesce(tm)
	}
	// Hold r.mu across checking r.closed, checking whether a concurrent CQE
	// already satisfied target's count condition, and publishing reqWaiting so
	// collectExpiredCountTimeoutsLocked cannot pop target in between.
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if ic.FromSQPoll {
			target.finishFromIssuingTimer(ic.Ctx, Result{Err: linuxerr.ECANCELED})
		} else {
			target.finishFromIssuing(ic.Ctx, Result{Err: linuxerr.ECANCELED}, true)
		}
		return Result{Res: 0}
	}
	if ts.hasCount && (r.cqEventSeq >= ts.targetSeq || target.countHeapSlot == 0) {
		r.mu.Unlock()
		if ic.FromSQPoll {
			target.finishFromIssuingTimer(ic.Ctx, Result{Res: 0})
		} else {
			target.finishFromIssuing(ic.Ctx, Result{Res: 0}, true)
		}
		return Result{Res: 0}
	}
	published := target.tryWaitFromIssuing()
	stillQuiescing := r.registry != nil && r.registry.isQuiescing()
	r.mu.Unlock()

	if published {
		if !stillQuiescing {
			ts.resumeForRestart(tm)
		}
		if target.cancelled.Load() != 0 {
			if ic.FromSQPoll {
				target.cancelOffload(ic.Ctx)
			} else {
				target.cancel(ic.Ctx)
			}
			return Result{Res: 0}
		}
		if ts.fired.Swap(0) != 0 && target.tryEnterIssuingFromWaiting() {
			target.handleTimeoutExpiry(ic.Ctx, 1, ic.FromSQPoll)
		}
	}
	return Result{Res: 0}
}

// timeoutUpdateRejected reports whether issueTimeoutRemove fails an update of
// a timeout with state ts before it re-arms the timer.
func timeoutUpdateRejected(ts *timeoutState, args *timeoutRemoveArgs) bool {
	if ts == nil || ts.timer == nil {
		return true
	}
	return ts.isMultishot && (args.Flags&linux.IORING_TIMEOUT_ABS != 0 || (args.TS.Sec == 0 && args.TS.Nsec == 0))
}

// clearUpdatedTimeoutSeqLocked applies the timeout->off = 0 of Linux v6.18
// io_uring/timeout.c:io_timeout_update to target, which the caller has just
// claimed for an update. The timeout no longer completes on the CQE count
// (io_is_timeout_noseq), and a multishot timeout repeats without limit
// (io_timeout_finish). Doing this where the update claims the target keeps a
// concurrent CQE from completing it by count afterward.
//
// +checklocks:r.mu
func (r *Ring) clearUpdatedTimeoutSeqLocked(target *Request) {
	ts := target.timeout
	if ts.isMultishot {
		ts.infinite = true
	}
	if !ts.hasCount || target.countHeapSlot == 0 || r.cqEventSeq >= ts.targetSeq {
		// A count already reached completes the target below, as Linux
		// io_flush_timeouts would have before the update found it.
		return
	}
	r.countHeapRemoveAtLocked(target.countHeapSlot - 1)
	ts.hasCount = false
}

func countTimeoutLess(a, b *Request) bool {
	if a.timeout.targetSeq != b.timeout.targetSeq {
		return a.timeout.targetSeq < b.timeout.targetSeq
	}
	return a.submitSeq < b.submitSeq
}

// +checklocks:r.mu
func (r *Ring) countHeapSiftUpLocked(idx int) {
	for idx > 0 {
		parent := (idx - 1) / 2
		if !countTimeoutLess(r.countTimeouts[idx], r.countTimeouts[parent]) {
			break
		}
		r.countTimeouts[idx], r.countTimeouts[parent] = r.countTimeouts[parent], r.countTimeouts[idx]
		r.countTimeouts[idx].countHeapSlot = idx + 1
		r.countTimeouts[parent].countHeapSlot = parent + 1
		idx = parent
	}
}

// +checklocks:r.mu
func (r *Ring) countHeapSiftDownLocked(idx int) {
	n := len(r.countTimeouts)
	for {
		left := 2*idx + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n && countTimeoutLess(r.countTimeouts[right], r.countTimeouts[left]) {
			smallest = right
		}
		if !countTimeoutLess(r.countTimeouts[smallest], r.countTimeouts[idx]) {
			break
		}
		r.countTimeouts[idx], r.countTimeouts[smallest] = r.countTimeouts[smallest], r.countTimeouts[idx]
		r.countTimeouts[idx].countHeapSlot = idx + 1
		r.countTimeouts[smallest].countHeapSlot = smallest + 1
		idx = smallest
	}
}

// +checklocks:r.mu
func (r *Ring) countHeapPushLocked(req *Request) {
	r.countTimeouts = append(r.countTimeouts, req)
	req.countHeapSlot = len(r.countTimeouts)
	r.countHeapSiftUpLocked(len(r.countTimeouts) - 1)
}

// +checklocks:r.mu
func (r *Ring) countHeapRemoveAtLocked(idx int) {
	req := r.countTimeouts[idx]
	req.countHeapSlot = 0
	last := len(r.countTimeouts) - 1
	if idx != last {
		moved := r.countTimeouts[last]
		r.countTimeouts[idx] = moved
		moved.countHeapSlot = idx + 1
	}
	r.countTimeouts[last] = nil
	r.countTimeouts = r.countTimeouts[:last]
	if len(r.countTimeouts) == 0 {
		r.countTimeouts = nil
		return
	}
	if idx < len(r.countTimeouts) {
		r.countHeapSiftUpLocked(idx)
		r.countHeapSiftDownLocked(idx)
	}
}

// insertTimeoutLocked inserts req into r.timeouts in O(1) and, for count
// timeouts, into the r.countTimeouts min-heap in O(log n).
//
// +checklocks:r.mu
func (r *Ring) insertTimeoutLocked(req *Request) {
	r.timeouts = append(r.timeouts, req)
	req.timeoutSlot = len(r.timeouts)
	if req.timeout != nil && req.timeout.hasCount {
		r.countHeapPushLocked(req)
	}
}

// removeTimeoutLocked removes req from r.timeouts in O(1) and from
// r.countTimeouts in O(log n) when present.
//
// +checklocks:r.mu
func (r *Ring) removeTimeoutLocked(req *Request) {
	if slot := req.timeoutSlot; slot > 0 {
		req.timeoutSlot = 0
		idx := slot - 1
		if idx < len(r.timeouts) && r.timeouts[idx] == req {
			last := len(r.timeouts) - 1
			if idx != last {
				moved := r.timeouts[last]
				r.timeouts[idx] = moved
				moved.timeoutSlot = idx + 1
			}
			r.timeouts[last] = nil
			r.timeouts = r.timeouts[:last]
			if len(r.timeouts) == 0 {
				r.timeouts = nil
			}
		}
	}
	if hslot := req.countHeapSlot; hslot > 0 {
		idx := hslot - 1
		if idx < len(r.countTimeouts) && r.countTimeouts[idx] == req {
			r.countHeapRemoveAtLocked(idx)
		} else {
			req.countHeapSlot = 0
		}
	}
}

// insertLinkTimeoutLocked appends lt to r.linkTimeouts in O(1).
//
// +checklocks:r.mu
func (r *Ring) insertLinkTimeoutLocked(lt *Request) {
	r.linkTimeouts = append(r.linkTimeouts, lt)
	lt.timeoutSlot = len(r.linkTimeouts)
}

// removeLinkTimeoutLocked removes req from r.linkTimeouts in O(1).
//
// +checklocks:r.mu
func (r *Ring) removeLinkTimeoutLocked(req *Request) {
	slot := req.timeoutSlot
	if slot <= 0 {
		return
	}
	req.timeoutSlot = 0
	idx := slot - 1
	if idx < len(r.linkTimeouts) && r.linkTimeouts[idx] == req {
		last := len(r.linkTimeouts) - 1
		if idx != last {
			moved := r.linkTimeouts[last]
			r.linkTimeouts[idx] = moved
			moved.timeoutSlot = idx + 1
		}
		r.linkTimeouts[last] = nil
		r.linkTimeouts = r.linkTimeouts[:last]
		if len(r.linkTimeouts) == 0 {
			r.linkTimeouts = nil
		}
	}
}

// collectExpiredCountTimeoutsLocked claims all count timeouts whose targetSeq
// has been reached by r.cqEventSeq in ascending target order in O(1) when none
// are due and O(log n) per expired timeout.
//
// +checklocks:r.mu
func (r *Ring) collectExpiredCountTimeoutsLocked() []*Request {
	if len(r.countTimeouts) == 0 || r.closed {
		return nil
	}
	var fired []*Request
	for len(r.countTimeouts) > 0 {
		cur := r.countTimeouts[0]
		if cur.timeout.targetSeq > r.cqEventSeq {
			break
		}
		r.countHeapRemoveAtLocked(0)
		if cur.tryEnterIssuingFromWaiting() {
			fired = append(fired, cur)
		}
	}
	return fired
}
