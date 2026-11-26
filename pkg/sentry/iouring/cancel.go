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

// matchesWithoutFD reports whether req satisfies all non-FD cancel criteria
// (state, USERDATA, and OP) when IORING_ASYNC_CANCEL_FD is set and req.file has
// not yet been resolved (for example, a drain-queued request whose file lookup
// is deferred to issue time).
//
// Precondition: caller holds r.mu.
func (c *cancelCriteria) matchesWithoutFD(req *Request) bool {
	if req == nil || req.SQE.Opcode == linux.IORING_OP_LINK_TIMEOUT {
		return false
	}
	state := req.state.Load()
	if state == reqCompleting || state == reqDone {
		return false
	}
	if c.flags&linux.IORING_ASYNC_CANCEL_ANY != 0 {
		return true
	}
	matchUserData := c.flags&linux.IORING_ASYNC_CANCEL_USERDATA != 0
	if matchUserData && req.SQE.UserData != c.userData {
		return false
	}
	if c.flags&linux.IORING_ASYNC_CANCEL_OP != 0 && req.SQE.Opcode != c.opcode {
		return false
	}
	return true
}

// matchUnresolvedCancelFD resolves the prospective target file of an
// unresolved inflight request (outside r.mu to preserve tableMu -> mu and
// FDTable lock order) and reports whether it matches crit.file.
//
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) matchUnresolvedCancelFD(ctx context.Context, self *Request, offload bool, u *Request, target *vfs.FileDescription) bool {
	if u == nil || target == nil {
		return false
	}
	r.mu.Lock()
	resolved := u.file
	r.mu.Unlock()
	if resolved != nil {
		return resolved == target
	}
	if u.SQE.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return r.peekFixedFile(u.SQE.Fd) == target
	}
	if u.id.fdTable == nil {
		return false
	}
	f, _ := u.id.fdTable.Get(u.SQE.Fd)
	if f == nil {
		return false
	}
	match := f == target
	if offload && self != nil {
		self.DeferFileDrop(f)
	} else {
		f.DecRef(ctx)
	}
	return match
}

// matches reports whether req satisfies the cancel selection rules.
//
// Precondition: caller holds r.mu so req.file is immutable while req sits in
// r.inflight.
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
	state := req.state.Load()
	if state == reqCompleting || state == reqDone {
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
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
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
	file, node, err := resolveCancelFile(r, ic.Task, &req.id, args.Flags, args.FD)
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

// tryCancel matches in-flight requests on r against crit, cancels them outside
// r.mu, and returns the Linux ASYNC_CANCEL result (0, count for ALL/ANY,
// EALREADY, or ENOENT).
//
// +checklocksexclude:r.mu
func (r *Ring) tryCancel(ctx context.Context, self *Request, crit *cancelCriteria) Result {
	return r.tryCancelMode(ctx, self, crit, false)
}

// +checklocksexclude:r.mu
func (r *Ring) tryCancelMode(ctx context.Context, self *Request, crit *cancelCriteria, offload bool) Result {
	cancelAll := crit.flags&(linux.IORING_ASYNC_CANCEL_ALL|linux.IORING_ASYNC_CANCEL_ANY) != 0

	r.mu.Lock()
	var (
		cands      []*Request
		unresolved []*Request
	)
	checkUnresolved := crit.flags&linux.IORING_ASYNC_CANCEL_FD != 0 && crit.file != nil
	for _, cur := range r.inflight {
		if cur == self {
			continue
		}
		if crit.matches(cur) {
			cands = append(cands, cur)
		} else if checkUnresolved && cur.file == nil && cur.desc.Caps&OpCapNeedFile != 0 && crit.matchesWithoutFD(cur) {
			unresolved = append(unresolved, cur)
		}
	}
	r.mu.Unlock()

	for _, u := range unresolved {
		if r.matchUnresolvedCancelFD(ctx, self, offload, u, crit.file) {
			cands = append(cands, u)
		}
	}

	if len(cands) == 0 {
		return Result{Err: linuxerr.ENOENT}
	}

	cancelled := 0
	already := 0
	for _, cand := range cands {
		var won bool
		if offload {
			won = cand.cancelOffload(ctx)
		} else {
			won = cand.cancel(ctx)
		}
		if won {
			cancelled++
			if !cancelAll {
				return Result{Res: 0}
			}
			continue
		}
		st := cand.state.Load()
		if st != reqDone {
			already++
			if !cancelAll {
				return Result{Err: linuxerr.EALREADY}
			}
		}
	}

	if cancelAll {
		if cancelled > 0 {
			return Result{Res: int32(cancelled)}
		}
		if already > 0 {
			return Result{Err: linuxerr.EALREADY}
		}
		return Result{Err: linuxerr.ENOENT}
	}
	if already > 0 {
		return Result{Err: linuxerr.EALREADY}
	}
	return Result{Err: linuxerr.ENOENT}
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
		return 0, linuxerr.EFAULT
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

	hasDeadline := !(reg.Timeout.Sec == -1 && reg.Timeout.Nsec == -1)
	var deadline ktime.Time
	if hasDeadline {
		if !reg.Timeout.Valid() {
			return 0, linuxerr.EINVAL
		}
		deadline = r.Clock().Now().Add(reg.Timeout.ToDuration())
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
	r.syncCancelQueue.EventRegister(&entry)
	r.syncCancelWaiters.Add(1)
	defer func() {
		r.syncCancelWaiters.Add(-1)
		r.syncCancelQueue.EventUnregister(&entry)
	}()

	totalCancelled := 0
	var waitedTargets []*Request

	for {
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
				if cancelAll {
					return totalCancelled, nil
				}
				return 0, nil
			}
		} else {
			r.mu.Lock()
			var (
				cands      []*Request
				unresolved []*Request
			)
			checkUnresolved := crit.flags&linux.IORING_ASYNC_CANCEL_FD != 0 && crit.file != nil
			for _, cur := range r.inflight {
				if crit.matches(cur) {
					cands = append(cands, cur)
				} else if checkUnresolved && cur.file == nil && cur.desc.Caps&OpCapNeedFile != 0 && crit.matchesWithoutFD(cur) {
					unresolved = append(unresolved, cur)
				}
			}
			r.mu.Unlock()

			for _, u := range unresolved {
				if r.matchUnresolvedCancelFD(t, nil, false, u, crit.file) {
					cands = append(cands, u)
				}
			}

			if len(cands) == 0 {
				if totalCancelled > 0 {
					if cancelAll {
						return totalCancelled, nil
					}
					return 0, nil
				}
				return 0, linuxerr.ENOENT
			}

			for _, cand := range cands {
				if cand.cancel(t) {
					totalCancelled++
					if !cancelAll {
						return 0, nil
					}
					continue
				}
				if cand.inRingList.Load() != 0 {
					waitedTargets = append(waitedTargets, cand)
					totalCancelled++
					if !cancelAll {
						break
					}
				}
			}

			if len(waitedTargets) == 0 {
				if totalCancelled == 0 {
					return 0, linuxerr.ENOENT
				}
				if cancelAll {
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
			if cancelAll {
				return totalCancelled, nil
			}
			return 0, nil
		}

		blockErr := t.BlockWithDeadline(ch, hasDeadline, deadline)
		if blockErr != nil {
			if linuxerr.Equals(linuxerr.ETIMEDOUT, blockErr) {
				return 0, linuxerr.ETIME
			}
			return 0, linuxerr.EINTR
		}
	}
}
