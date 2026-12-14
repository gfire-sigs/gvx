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
	"runtime"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	pollAddAllowedFlags = linux.IORING_POLL_ADD_MULTI | linux.IORING_POLL_ADD_LEVEL
	pollModAllowedFlags = linux.IORING_POLL_UPDATE_EVENTS | linux.IORING_POLL_UPDATE_USER_DATA |
		linux.IORING_POLL_ADD_MULTI | linux.IORING_POLL_ADD_LEVEL
)

// pollSpec holds parsed poll event flags from a POLL_ADD or POLL_REMOVE SQE.
type pollSpec struct {
	rawEvents     uint32
	pollMask      waiter.EventMask
	multishot     bool
	edgeTriggered bool
	exclusive     bool
}

// parsePollEvents converts 32-bit poll events and SQE length flags into a
// normalized pollSpec matching Linux io_poll_parse_events.
func parsePollEvents(rawEvents, lenFlags uint32) pollSpec {
	events := rawEvents
	if lenFlags&linux.IORING_POLL_ADD_MULTI == 0 {
		events |= linux.EPOLLONESHOT
	}
	if lenFlags&linux.IORING_POLL_ADD_LEVEL == 0 {
		events |= linux.EPOLLET
	}
	return pollSpec{
		rawEvents:     events,
		pollMask:      waiter.EventMaskFromLinux(events) | waiter.EventErr | waiter.EventHUp,
		multishot:     events&linux.EPOLLONESHOT == 0,
		edgeTriggered: events&linux.EPOLLET != 0,
		exclusive:     events&linux.EPOLLEXCLUSIVE != 0,
	}
}

// pollArgs stores submit-time configuration and weak ring-target state for an
// IORING_OP_POLL_ADD request.
//
// +stateify savable
type pollArgs struct {
	rawEvents     uint32
	pollMask      waiter.EventMask
	multishot     bool
	edgeTriggered bool
	exclusive     bool
	armed         bool
	targetRing    *Ring
}

func (a *pollArgs) Release(context.Context) {
	a.targetRing = nil
}

// pollRemoveArgs stores submit-time parameters for an IORING_OP_POLL_REMOVE
// removal or update request.
//
// +stateify savable
type pollRemoveArgs struct {
	oldUserData    uint64
	newUserData    uint64
	updateEvents   bool
	updateUserData bool
	rawEvents      uint32
	pollMask       waiter.EventMask
	multishot      bool
	edgeTriggered  bool
	exclusive      bool
}

func (*pollRemoveArgs) Release(context.Context) {}

func init() {
	AdvertiseFeatures(linux.IORING_FEAT_POLL_32BITS)
	RegisterOp(linux.IORING_OP_POLL_ADD, OpDesc{
		Name:  "POLL_ADD",
		Class: ClassWait,
		Caps:  OpCapNeedFile | OpCapAllowRingFD,
		Prep:  prepPollAdd,
		Issue: issuePollAdd,
	})
	RegisterOp(linux.IORING_OP_POLL_REMOVE, OpDesc{
		Name:  "POLL_REMOVE",
		Class: ClassInline,
		Prep:  prepPollRemove,
		Issue: issuePollRemove,
	})
}

func prepPollAdd(_ PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	// Linux io_uring/poll.c:io_poll_add_prep rejects nonzero buf_index, off,
	// addr, or splice_fd with -EINVAL.
	if sqe.BufIndexOrGroup != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.AddrOrSpliceOff != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.Len
	if flags&^pollAddAllowedFlags != 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_POLL_ADD_MULTI != 0 && sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
		return linuxerr.EINVAL
	}
	spec := parsePollEvents(sqe.OpFlags(), flags)
	req.SetArgs(&pollArgs{
		rawEvents:     spec.rawEvents,
		pollMask:      spec.pollMask,
		multishot:     spec.multishot,
		edgeTriggered: spec.edgeTriggered,
		exclusive:     spec.exclusive,
	})
	return nil
}

func prepPollRemove(_ PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.Len
	if flags&^pollModAllowedFlags != 0 {
		return linuxerr.EINVAL
	}
	updateEvents := flags&linux.IORING_POLL_UPDATE_EVENTS != 0
	updateUserData := flags&linux.IORING_POLL_UPDATE_USER_DATA != 0
	if !updateEvents && flags&(linux.IORING_POLL_ADD_MULTI|linux.IORING_POLL_ADD_LEVEL) != 0 {
		return linuxerr.EINVAL
	}
	if !updateEvents && sqe.OpFlags() != 0 {
		return linuxerr.EINVAL
	}
	if !updateUserData && sqe.OffOrAddrOrCmdOp != 0 {
		return linuxerr.EINVAL
	}

	args := &pollRemoveArgs{
		oldUserData:    sqe.AddrOrSpliceOff,
		updateEvents:   updateEvents,
		updateUserData: updateUserData,
	}
	if updateUserData {
		args.newUserData = sqe.OffOrAddrOrCmdOp
	}
	if updateEvents {
		spec := parsePollEvents(sqe.OpFlags(), flags)
		args.rawEvents = spec.rawEvents
		args.pollMask = spec.pollMask
		args.multishot = spec.multishot
		args.edgeTriggered = spec.edgeTriggered
		args.exclusive = spec.exclusive
	}
	req.SetArgs(args)
	return nil
}

// pollTargetReadiness reads current readiness from either a regular file target
// or a weak target Ring reference. It reports closed=true after a target Ring
// begins Release.
func pollTargetReadiness(file *vfs.FileDescription, targetRing *Ring, mask waiter.EventMask) (waiter.EventMask, bool) {
	if targetRing != nil {
		return targetRing.pollReadiness(mask)
	}
	if file == nil {
		return 0, true
	}
	return file.Readiness(mask) & mask, false
}

// parkPollRequest transitions req from reqIssuing to reqArmed while closing the
// cancellation and wakeup race windows.
//
// Precondition: caller owns req in reqIssuing state and req.waitEntry is
// registered on its target queue.
func parkPollRequest(ctx context.Context, req *Request) Result {
	tc := req.ownerTaskCtx
	if tc == nil {
		return Result{Err: linuxerr.EAGAIN}
	}
	if req.cancelled.Load() != 0 {
		return Result{Err: linuxerr.ECANCELED}
	}
	if !req.tryArmFromIssuing() {
		return Result{Parked: true}
	}
	if req.cancelled.Load() != 0 {
		req.cancel(ctx)
		return Result{Parked: true}
	}
	if req.woken.Load() != 0 {
		if req.tryEnqueueFromArmed() {
			fromSelf := isOnTaskContext(ctx, tc)
			tc.enqueue(req, fromSelf)
		}
	}
	return Result{Parked: true}
}

// issuePollAdd runs on initial submit (siteWait) and on each task-work wake for
// an armed POLL_ADD request.
func issuePollAdd(ic *IssueContext, req *Request) Result {
	pa, ok := req.args.(*pollArgs)
	if !ok || pa == nil {
		return Result{Err: linuxerr.EINVAL}
	}
	if req.cancelled.Load() != 0 {
		return Result{Err: linuxerr.ECANCELED}
	}

	if !pa.armed {
		return issuePollAddInitial(ic, req, pa)
	}
	return issuePollAddWake(ic, req, pa)
}

func issuePollAddInitial(ic *IssueContext, req *Request, pa *pollArgs) Result {
	if req.file == nil {
		return Result{Err: linuxerr.EBADF}
	}
	targetRing, isRing := FromFile(req.file)

	// Non-pollable files (e.g., regular files whose EventRegister is a no-op)
	// never deliver waiter notifications; sample Readiness and complete
	// immediately without parking or setting IORING_CQE_F_MORE.
	if !isRing && !FileCanPoll(ic.Ctx, req.file) {
		revents := req.file.Readiness(pa.pollMask) & pa.pollMask
		return Result{Res: int32(revents.ToLinux())}
	}

	// One-shot poll without IOSQE_ASYNC completes inline when already ready.
	if !pa.multishot && req.SQE.Flags&linux.IOSQE_ASYNC == 0 {
		revents, targetClosed := pollTargetReadiness(req.file, targetRing, pa.pollMask)
		if revents != 0 || targetClosed {
			return Result{Res: int32(revents.ToLinux())}
		}
	}

	if req.ownerTaskCtx == nil {
		return Result{Err: linuxerr.EAGAIN}
	}

	pa.armed = true
	req.woken.Store(0)
	req.waitCB.req = req
	if !isRing {
		req.waitEventFD, _ = req.file.Impl().(*eventfd.EventFileDescription)
	}
	waitMask := waitMaskWithUringWake(pa.pollMask, req.waitEventFD)

	if isRing {
		_ = req.registerGatedWaiter(targetRing, waitMask)
		// Mutate pa.targetRing and req.file under r.mu because req is already
		// visible on r.inflight to concurrent cancelCriteria.matches (Minor #10).
		// Drop the strong VFS reference outside r.mu so closing the target ring
		// triggers Release and notifies EPOLLHUP without a ring reference cycle.
		req.ring.mu.Lock()
		pa.targetRing = targetRing
		f := req.file
		req.file = nil
		req.ring.mu.Unlock()
		if f != nil {
			releaseDroppedOne(ic.Ctx, req.ring.registry, poolBase{k: req.ring.k}, droppedRefs{file: f})
		}
	} else {
		if err := req.registerGatedWaiter(req.file, waitMask); err != nil {
			// Linux __io_arm_poll_handler completes an edge-triggered poll
			// with the sampled mask when the file registers no waiter
			// (fuse_dev_poll on an unmounted device reports EPOLLERR), so
			// the result does not depend on IOSQE_ASYNC.
			if revents := req.file.Readiness(pa.pollMask) & pa.pollMask; revents != 0 && pa.edgeTriggered {
				return Result{Res: int32(revents.ToLinux())}
			}
			return Result{Err: err}
		}
	}

	// Clear req.woken before testing readiness so only wakes arriving after
	// this observation re-enqueue the parked request.
	req.woken.Store(0)
	revents, targetClosed := pollTargetReadiness(req.file, pa.targetRing, pa.pollMask)
	if revents != 0 || targetClosed {
		if !pa.multishot || targetClosed {
			return Result{Res: int32(revents.ToLinux())}
		}
		cqe := linux.IOUringCqe{
			UserData: req.SQE.UserData,
			Res:      int32(revents.ToLinux()),
			Flags:    linux.IORING_CQE_F_MORE,
		}
		posted, full := req.ring.postMultishotCQE(cqe)
		if full {
			return Result{Res: int32(revents.ToLinux())}
		}
		if posted {
			ic.WroteToCQ = true
		}
	}
	return parkPollRequest(ic.Ctx, req)
}

func issuePollAddWake(ic *IssueContext, req *Request, pa *pollArgs) Result {
	revents, targetClosed := pollTargetReadiness(req.file, pa.targetRing, pa.pollMask)
	if revents == 0 && !targetClosed {
		return parkPollRequest(ic.Ctx, req)
	}
	if !pa.multishot || req.pollOneshot.Load() != 0 || targetClosed {
		return Result{Res: int32(revents.ToLinux())}
	}

	cqe := linux.IOUringCqe{
		UserData: req.SQE.UserData,
		Res:      int32(revents.ToLinux()),
		Flags:    linux.IORING_CQE_F_MORE,
	}
	posted, full := req.ring.postMultishotCQE(cqe)
	if full {
		return Result{Res: int32(revents.ToLinux())}
	}
	if posted {
		req.ring.wakeCQWaiters()
		req.ring.flushEventFDSignal(ic.Ctx, true)
	}
	return parkPollRequest(ic.Ctx, req)
}

// claimPollForRemove locates an in-flight POLL_ADD request matching userData
// and attempts to win reqCompleting from reqArmed or reqQueued.
//
// +checklocksexclude:r.mu
func (r *Ring) claimPollForRemove(userData uint64) (target *Request, err error) {
	for {
		sawEnqueueing := false
		foundBusy := false

		r.mu.Lock()
		for _, cand := range r.inflight {
			if cand.SQE.Opcode != linux.IORING_OP_POLL_ADD || cand.SQE.UserData != userData {
				continue
			}
			cur := cand.state.Load()
			switch cur {
			case reqDeferred, reqArmed, reqQueued:
				if cand.state.CompareAndSwap(cur, reqCompleting) {
					target = cand
				} else {
					foundBusy = true
				}
			case reqEnqueueing:
				sawEnqueueing = true
			default:
				foundBusy = true
			}
			if target != nil {
				break
			}
		}
		r.mu.Unlock()

		if target != nil {
			return target, nil
		}
		if sawEnqueueing {
			runtime.Gosched()
			continue
		}
		if foundBusy {
			return nil, linuxerr.EALREADY
		}
		return nil, linuxerr.ENOENT
	}
}

// claimPollForUpdate locates an armed POLL_ADD request matching userData and
// claims exclusive reqIssuing ownership from reqArmed.
//
// +checklocksexclude:r.mu
func (r *Ring) claimPollForUpdate(userData uint64) (target *Request, err error) {
	for {
		sawEnqueueing := false
		foundBusy := false

		r.mu.Lock()
		for _, cand := range r.inflight {
			if cand.SQE.Opcode != linux.IORING_OP_POLL_ADD || cand.SQE.UserData != userData {
				continue
			}
			cur := cand.state.Load()
			switch cur {
			case reqArmed:
				if cand.tryClaimArmedForUpdate() {
					target = cand
				} else {
					foundBusy = true
				}
			case reqEnqueueing:
				sawEnqueueing = true
			default:
				foundBusy = true
			}
			if target != nil {
				break
			}
		}
		r.mu.Unlock()

		if target != nil {
			return target, nil
		}
		if sawEnqueueing {
			runtime.Gosched()
			continue
		}
		if foundBusy {
			return nil, linuxerr.EALREADY
		}
		return nil, linuxerr.ENOENT
	}
}

// setPollUserData writes newUserData under r.mu so concurrent POLL_REMOVE
// lookups observe a race-free value.
//
// Precondition: caller owns target in reqIssuing state.
//
// +checklocksexclude:r.mu
func (r *Ring) setPollUserData(target *Request, newUserData uint64) {
	r.mu.Lock()
	target.SQE.UserData = newUserData
	r.mu.Unlock()
}

func issuePollRemove(ic *IssueContext, req *Request) Result {
	args, ok := req.args.(*pollRemoveArgs)
	if !ok || args == nil {
		return Result{Err: linuxerr.EINVAL}
	}
	r := ic.Ring
	async := ic.Task == nil

	if !args.updateEvents && !args.updateUserData {
		target, err := r.claimPollForRemove(args.oldUserData)
		if err != nil {
			return Result{Err: err}
		}
		target.cancelled.Store(1)
		if ic.FromSQPoll {
			if target.finalizeCollect(ic.Ctx, Result{Err: linuxerr.ECANCELED}, true, true, nil) {
				ic.WroteToCQ = true
			}
		} else if target.finalize(ic.Ctx, Result{Err: linuxerr.ECANCELED}, async) {
			ic.WroteToCQ = true
		}
		return Result{Res: 0}
	}

	target, err := r.claimPollForUpdate(args.oldUserData)
	if err != nil {
		return Result{Err: err}
	}
	return applyPollUpdate(ic, target, args, async)
}

// applyPollUpdate mutates an exclusively claimed POLL_ADD request and re-arms
// or completes it under the single-winner invariant.
func applyPollUpdate(ic *IssueContext, target *Request, args *pollRemoveArgs, async bool) Result {
	r := ic.Ring
	finishTarget := func(res Result) {
		if ic.FromSQPoll {
			target.finishFromIssuingTimer(ic.Ctx, res)
		} else if target.finishFromIssuing(ic.Ctx, res, async) {
			ic.WroteToCQ = true
		}
	}
	pa, ok := target.args.(*pollArgs)
	if !ok || pa == nil {
		finishTarget(Result{Err: linuxerr.EINVAL})
		return Result{Err: linuxerr.EINVAL}
	}

	if args.updateEvents && (pa.exclusive || args.exclusive) {
		if res := parkPollRequest(ic.Ctx, target); !res.Parked {
			finishTarget(res)
		}
		return Result{Err: linuxerr.EINVAL}
	}

	if args.updateUserData {
		r.setPollUserData(target, args.newUserData)
	}

	if !args.updateEvents {
		if res := parkPollRequest(ic.Ctx, target); !res.Parked {
			finishTarget(res)
		}
		return Result{Res: 0}
	}

	// Detach the old waiter mask and register the updated event mask.
	// Linux io_uring/poll.c:io_poll_update replaces only the low 16 event bits
	// (0xffff) and preserves multishot and edge-triggered state (liburing
	// test/poll-mshot-update).
	target.unregisterWaiterOnce()
	pa.rawEvents = (pa.rawEvents &^ 0xffff) | (args.rawEvents & 0xffff)
	pa.pollMask = waiter.EventMaskFromLinux(pa.rawEvents) | waiter.EventErr | waiter.EventHUp

	target.woken.Store(0)
	target.waitCB.req = target
	waitMask := waitMaskWithUringWake(pa.pollMask, target.waitEventFD)

	if pa.targetRing != nil {
		_ = target.registerGatedWaiter(pa.targetRing, waitMask)
	} else if target.file != nil {
		if !FileCanPoll(ic.Ctx, target.file) {
			revents := target.file.Readiness(pa.pollMask) & pa.pollMask
			finishTarget(Result{Res: int32(revents.ToLinux())})
			return Result{Res: 0}
		}
		if err := target.registerGatedWaiter(target.file, waitMask); err != nil {
			finishTarget(Result{Err: err})
			return Result{Res: 0}
		}
	} else {
		finishTarget(Result{Err: linuxerr.EBADF})
		return Result{Res: 0}
	}

	target.woken.Store(0)
	revents, targetClosed := pollTargetReadiness(target.file, pa.targetRing, pa.pollMask)
	if revents != 0 || targetClosed {
		if !pa.multishot || targetClosed {
			finishTarget(Result{Res: int32(revents.ToLinux())})
			return Result{Res: 0}
		}
		cqe := linux.IOUringCqe{
			UserData: target.SQE.UserData,
			Res:      int32(revents.ToLinux()),
			Flags:    linux.IORING_CQE_F_MORE,
		}
		posted, full := r.postMultishotCQE(cqe)
		if full {
			finishTarget(Result{Res: int32(revents.ToLinux())})
			return Result{Res: 0}
		}
		if posted {
			if async {
				r.wakeCQWaiters()
				r.flushEventFDSignal(ic.Ctx, true)
			} else {
				ic.WroteToCQ = true
			}
		}
	}

	if res := parkPollRequest(ic.Ctx, target); !res.Parked {
		finishTarget(res)
	}
	return Result{Res: 0}
}
