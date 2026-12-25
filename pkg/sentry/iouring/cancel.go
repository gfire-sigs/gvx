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

func validateCancelFlags(flags uint32) error {
	if flags&^validCancelFlags != 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_ASYNC_CANCEL_FD_FIXED != 0 && flags&linux.IORING_ASYNC_CANCEL_FD == 0 {
		return linuxerr.EINVAL
	}
	if flags&linux.IORING_ASYNC_CANCEL_ANY != 0 {
		if flags&(linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED|linux.IORING_ASYNC_CANCEL_USERDATA|linux.IORING_ASYNC_CANCEL_OP) != 0 {
			return linuxerr.EINVAL
		}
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
		return true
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

func prepAsyncCancel(_ PrepContext, sqe *linux.IOUringSqe, req *Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 || req.SQEPad2() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if err := validateCancelFlags(flags); err != nil {
		return err
	}
	var op uint8
	if flags&linux.IORING_ASYNC_CANCEL_OP != 0 {
		if sqe.Len >= linux.IORING_OP_LAST {
			return linuxerr.EINVAL
		}
		op = uint8(sqe.Len)
	} else if sqe.Len != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&cancelArgs{
		Flags:    flags,
		UserData: sqe.AddrOrSpliceOff,
		FD:       sqe.Fd,
		Opcode:   op,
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
	cancelAll := crit.flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) != 0

	r.mu.Lock()
	var cands []*Request
	for _, cur := range r.inflight {
		if cur == self {
			continue
		}
		if crit.matches(cur) {
			cands = append(cands, cur)
		}
	}
	r.mu.Unlock()

	if len(cands) == 0 {
		if cancelAll {
			// Linux v6.18 __io_async_cancel returns its match count for ALL
			// and ANY, which is 0 when nothing matched.
			return Result{Res: 0}
		}
		return Result{Err: linuxerr.ENOENT}
	}

	// A won target parked on a futex publishes from its watcher. self then
	// parks as its partner and posts after the last such target (R2-4).
	var p *partner
	cancelled := 0
	already := 0
	for _, cand := range cands {
		won, interrupted := cand.tryCancelFor(ctx, offload, self, &p)
		if won {
			cancelled++
			if !cancelAll {
				if cancelReturnsCount(cand.SQE.Opcode) {
					return parkedPartnerResult(p, Result{Res: 1})
				}
				return parkedPartnerResult(p, Result{Res: 0})
			}
			continue
		}
		if cancelFoundRunning(cand, interrupted) {
			if !cancelAll {
				return Result{Err: linuxerr.EALREADY}
			}
			if runningCountsForAll(cand, crit) {
				already++
			}
		}
	}

	if cancelAll {
		// Linux v6.18 __io_async_cancel returns the number of matches that
		// io_try_cancel does not report as -ENOENT.
		return parkedPartnerResult(p, Result{Res: int32(cancelled + already)})
	}
	if already > 0 {
		return Result{Err: linuxerr.EALREADY}
	}
	return Result{Err: linuxerr.ENOENT}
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

// registerSyncCancel implements IORING_REGISTER_SYNC_CANCEL.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func registerSyncCancel(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if nrArgs != 1 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var buf [64]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	var reg linux.IOUringSyncCancelReg
	reg.UnmarshalBytes(buf[:])
	for _, b := range reg.Pad {
		if b != 0 {
			return 0, linuxerr.EINVAL
		}
	}
	for _, v := range reg.Pad2 {
		if v != 0 {
			return 0, linuxerr.EINVAL
		}
	}
	if err := validateCancelFlags(reg.Flags); err != nil {
		return 0, err
	}
	if reg.Flags&linux.IORING_ASYNC_CANCEL_OP != 0 {
		if reg.Opcode >= linux.IORING_OP_LAST {
			return 0, linuxerr.EINVAL
		}
	} else if reg.Opcode != 0 {
		return 0, linuxerr.EINVAL
	}

	hasDeadline := reg.Timeout.Sec != -1 || reg.Timeout.Nsec != -1
	var deadline ktime.Time
	if hasDeadline {
		if !reg.Timeout.Valid() {
			return 0, linuxerr.EINVAL
		}
		// BlockWithDeadline always uses the kernel monotonic clock.
		deadline = t.Kernel().MonotonicClock().Now().Add(SafeTimespecDuration(reg.Timeout))
	}

	file, node, err := resolveCancelFile(r, t, nil, reg.Flags, reg.Fd)
	if err != nil {
		return 0, err
	}
	defer func() {
		if node != nil {
			nodeFile, postedTag := r.detachRsrcNode(node)
			if postedTag {
				r.wakeCQWaiters()
				r.flushEventFDSignal(t, false)
			}
			if nodeFile != nil {
				nodeFile.DecRef(t)
			}
			return
		}
		if file != nil {
			file.DecRef(t)
		}
	}()

	crit := cancelCriteria{
		flags:    reg.Flags,
		userData: reg.Addr,
		file:     file,
		opcode:   reg.Opcode,
	}
	cancelAll := crit.flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) != 0

	entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp)
	qw := registerTransientQueueWaiter(&r.syncCancelQueue, &entry, &r.syncCancelWaiters)
	defer qw.unregister()
	var tc *taskCtx
	if t != nil {
		tc = r.registry.acquireTaskCtx(t)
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
	}

	totalCancelled := 0
	singleReturnCount := false
	var waitedTargets []*Request
	// waitsRunning reports whether a waited target was already running.
	// reg.Timeout limits only that wait, as in Linux io_sync_cancel. A won
	// target waits only for its publication and always counts.
	waitsRunning := false

	for {
		if tc != nil {
			tc.drain(t, false)
		}
		// On subsequent iterations, wait until every previously interrupted
		// target has finished and left r.inflight.
		if len(waitedTargets) > 0 {
			r.mu.Lock()
			stillPresent := false
			for _, wt := range waitedTargets {
				if wt.inRingList.Load() != 0 {
					stillPresent = true
					break
				}
			}
			r.mu.Unlock()
			if !stillPresent {
				if totalCancelled > 0 {
					if cancelAll || singleReturnCount {
						return totalCancelled, nil
					}
					return 0, nil
				}
				// Running targets finished without being won by cancel;
				// re-scan inflight (Linux io_sync_cancel retry loop).
				waitedTargets = nil
				waitsRunning = false
				continue
			}
		} else {
			r.mu.Lock()
			var cands []*Request
			for _, cur := range r.inflight {
				if crit.matches(cur) {
					cands = append(cands, cur)
				}
			}
			r.mu.Unlock()

			if len(cands) == 0 {
				if totalCancelled > 0 {
					if cancelAll || singleReturnCount {
						return totalCancelled, nil
					}
					return 0, nil
				}
				return 0, linuxerr.ENOENT
			}

			for _, cand := range cands {
				if cand.cancel(t) {
					totalCancelled++
					// A won futex wait stays on r.inflight until its watcher
					// publishes it. Wait for that CQE, as Linux task work
					// posts it before the syscall returns.
					if cand.inRingList.Load() != 0 {
						waitedTargets = append(waitedTargets, cand)
						if !cancelAll {
							singleReturnCount = cancelReturnsCount(cand.SQE.Opcode)
							break
						}
						continue
					}
					if !cancelAll {
						if cancelReturnsCount(cand.SQE.Opcode) {
							return 1, nil
						}
						return 0, nil
					}
					continue
				}
				if cand.inRingList.Load() != 0 {
					waitedTargets = append(waitedTargets, cand)
					waitsRunning = true
					if !cancelAll {
						break
					}
				}
			}

			if len(waitedTargets) == 0 {
				if totalCancelled == 0 {
					return 0, linuxerr.ENOENT
				}
				if cancelAll || singleReturnCount {
					return totalCancelled, nil
				}
				return 0, nil
			}
		}

		// Re-check before blocking to avoid missing a completion notification.
		r.mu.Lock()
		stillPresent := false
		for _, wt := range waitedTargets {
			if wt.inRingList.Load() != 0 {
				stillPresent = true
				break
			}
		}
		r.mu.Unlock()
		if !stillPresent {
			if totalCancelled > 0 {
				if cancelAll || singleReturnCount {
					return totalCancelled, nil
				}
				return 0, nil
			}
			waitedTargets = nil
			waitsRunning = false
			continue
		}

		blockErr := t.BlockWithDeadline(ch, hasDeadline && waitsRunning, deadline)
		if blockErr != nil && !waitsRunning {
			// Only won targets remain. Linux has returned their count by
			// now; their CQEs follow from the futex watchers.
			if cancelAll || singleReturnCount {
				return totalCancelled, nil
			}
			return 0, nil
		}
		if blockErr != nil {
			if linuxerr.Equals(linuxerr.ETIMEDOUT, blockErr) {
				return 0, linuxerr.ETIME
			}
			return 0, linuxerr.EINTR
		}
	}
}
