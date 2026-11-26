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

package linux

import (
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/usermem"
)

const validFutex2Mask = linux.FUTEX2_SIZE_MASK | linux.FUTEX2_PRIVATE

// futexSingleArgs holds submit-time validated parameters for
// IORING_OP_FUTEX_WAIT and IORING_OP_FUTEX_WAKE.
//
// +stateify savable
type futexSingleArgs struct {
	Addr    hostarch.Addr
	Val     uint32
	Mask    uint32
	Private bool
}

func (*futexSingleArgs) Release(context.Context) {}

// futexWaitvEntry holds one copied and validated futex_waitv entry.
//
// +stateify savable
type futexWaitvEntry struct {
	Addr    hostarch.Addr
	Val     uint32
	Private bool
}

// futexWaitvArgs holds submit-time copied entries for IORING_OP_FUTEX_WAITV.
//
// +stateify savable
type futexWaitvArgs struct {
	Entries []futexWaitvEntry
}

func (*futexWaitvArgs) Release(context.Context) {}

// mmFutexTarget implements futex.Target over a captured MemoryManager so
// futex keys and atomic word loads always target the submitter's address space.
type mmFutexTarget struct {
	context.Context
	m *mm.MemoryManager
}

var _ futex.Target = mmFutexTarget{}

func (ft mmFutexTarget) SwapUint32(addr hostarch.Addr, new uint32) (uint32, error) {
	return ft.m.SwapUint32(ft.Context, addr, new, usermem.IOOpts{})
}

func (ft mmFutexTarget) CompareAndSwapUint32(addr hostarch.Addr, old, new uint32) (uint32, error) {
	return ft.m.CompareAndSwapUint32(ft.Context, addr, old, new, usermem.IOOpts{})
}

func (ft mmFutexTarget) LoadUint32(addr hostarch.Addr) (uint32, error) {
	return ft.m.LoadUint32(ft.Context, addr, usermem.IOOpts{})
}

func (ft mmFutexTarget) GetSharedKey(addr hostarch.Addr) (futex.Key, error) {
	return ft.m.GetSharedFutexKey(ft.Context, addr)
}

func init() {
	iouring.RegisterOp(linux.IORING_OP_FUTEX_WAIT, iouring.OpDesc{
		Name:  "FUTEX_WAIT",
		Class: iouring.ClassWait,
		Caps:  iouring.OpCapNeedDataIO,
		Prep:  prepIOUringFutexSingle,
		Issue: issueIOUringFutexWait,
	})
	iouring.RegisterOp(linux.IORING_OP_FUTEX_WAKE, iouring.OpDesc{
		Name:  "FUTEX_WAKE",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedDataIO,
		Prep:  prepIOUringFutexSingle,
		Issue: issueIOUringFutexWake,
	})
	iouring.RegisterOp(linux.IORING_OP_FUTEX_WAITV, iouring.OpDesc{
		Name:  "FUTEX_WAITV",
		Class: iouring.ClassWait,
		Caps:  iouring.OpCapNeedDataIO,
		Prep:  prepIOUringFutexWaitv,
		Issue: issueIOUringFutexWaitv,
	})
}

// validateFutex2Flags enforces Linux v6.12 kernel/futex/futex.h:futex_flags_valid:
// only FUTEX2_SIZE_U32 with optional FUTEX2_PRIVATE is valid.
func validateFutex2Flags(flags uint32) (private bool, err error) {
	if flags&^validFutex2Mask != 0 {
		return false, linuxerr.EINVAL
	}
	if flags&linux.FUTEX2_SIZE_MASK != linux.FUTEX2_SIZE_U32 {
		return false, linuxerr.EINVAL
	}
	return flags&linux.FUTEX2_PRIVATE != 0, nil
}

// prepIOUringFutexSingle validates SQE fields for IORING_OP_FUTEX_WAIT and
// IORING_OP_FUTEX_WAKE per Linux v6.12 io_uring/futex.c:io_futex_prep.
func prepIOUringFutexSingle(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	private, err := validateFutex2Flags(uint32(sqe.Fd))
	if err != nil {
		return err
	}
	val64 := sqe.OffOrAddrOrCmdOp
	mask64 := sqe.Addr3()
	if val64 > math.MaxUint32 || mask64 > math.MaxUint32 || mask64 == 0 {
		return linuxerr.EINVAL
	}
	addr := hostarch.Addr(sqe.AddrOrSpliceOff)
	if hostarch.UntaggedUserAddr(addr)&0x3 != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&futexSingleArgs{
		Addr:    addr,
		Val:     uint32(val64),
		Mask:    uint32(mask64),
		Private: private,
	})
	return nil
}

// prepIOUringFutexWaitv copies and validates the futex_waitv array at submit
// time per Linux v6.12 io_uring/futex.c:io_futexv_prep (SUBMIT_STABLE).
func prepIOUringFutexWaitv(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Fd != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	nr := sqe.Len
	if nr == 0 || nr > linux.FUTEX_WAITV_MAX {
		return linuxerr.EINVAL
	}
	baseAddr := hostarch.Addr(sqe.AddrOrSpliceOff)
	if baseAddr == 0 {
		return linuxerr.EFAULT
	}

	elemSize := (*linux.FutexWaitv)(nil).SizeBytes()
	if err := req.ChargePrepBytes(uint64(nr) * uint64(elemSize)); err != nil {
		return err
	}
	raw := make([]byte, int(nr)*elemSize)
	if _, err := pc.CopyInBytes(baseAddr, raw); err != nil {
		return linuxerr.EFAULT
	}

	entries := make([]futexWaitvEntry, nr)
	rem := raw
	for i := range entries {
		var w linux.FutexWaitv
		rem = w.UnmarshalBytes(rem)
		if w.Reserved != 0 || w.Val > math.MaxUint32 {
			return linuxerr.EINVAL
		}
		private, err := validateFutex2Flags(w.Flags)
		if err != nil {
			return err
		}
		addr := hostarch.Addr(w.Uaddr)
		if hostarch.UntaggedUserAddr(addr)&0x3 != 0 {
			return linuxerr.EINVAL
		}
		if addr == 0 || !pc.AccessOK(addr, 4) {
			return linuxerr.EFAULT
		}
		entries[i] = futexWaitvEntry{
			Addr:    addr,
			Val:     uint32(w.Val),
			Private: private,
		}
	}

	req.SetArgs(&futexWaitvArgs{Entries: entries})
	return nil
}

func issueIOUringFutexWake(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*futexSingleArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	fm := req.FutexManager()
	m := req.MemoryManager()
	if fm == nil || m == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	// Linux io_uring/futex.c:io_futex_wake passes iof->futex_val as signed
	// int nr_wake to futex_wake(..., FLAGS_STRICT | flags, ...). Zero returns
	// 0 immediately; values above INT_MAX become negative, so the core
	// futex_wake loop ("if (++ret >= nr_wake) break;") wakes at most 1 waiter.
	if args.Val == 0 {
		return iouring.Result{Res: 0}
	}
	nrWake := int(args.Val)
	if args.Val > math.MaxInt32 {
		nrWake = 1
	}
	target := mmFutexTarget{Context: ic.Ctx, m: m}
	n, err := fm.Wake(target, args.Addr, args.Private, args.Mask, nrWake)
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: int32(n)}
}

func issueIOUringFutexWait(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*futexSingleArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if req.Cancelled() {
		return iouring.Result{Err: linuxerr.ECANCELED}
	}
	fm := req.FutexManager()
	m := req.MemoryManager()
	if fm == nil || m == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}

	target := mmFutexTarget{Context: req.SupervisorContext(), m: m}
	w := futex.NewWaiter()
	if err := fm.WaitPrepare(w, target, args.Addr, args.Private, args.Val, args.Mask); err != nil {
		if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
			return iouring.Result{Res: 0}
		}
		return iouring.Result{Err: err}
	}
	return req.ParkFutexWait(ic.Ctx, ic.FromSQPoll, fm, target, []*futex.Waiter{w}, false)
}

func issueIOUringFutexWaitv(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*futexWaitvArgs)
	if !ok || args == nil || len(args.Entries) == 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if req.Cancelled() {
		return iouring.Result{Err: linuxerr.ECANCELED}
	}
	fm := req.FutexManager()
	m := req.MemoryManager()
	if fm == nil || m == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}

	target := mmFutexTarget{Context: req.SupervisorContext(), m: m}
	waiters := make([]*futex.Waiter, 0, len(args.Entries))
	for idx, entry := range args.Entries {
		w := futex.NewWaiter()
		err := fm.WaitPrepare(w, target, entry.Addr, entry.Private, entry.Val, linux.FUTEX_BITSET_MATCH_ANY)
		if err != nil {
			// Unwind already-prepared waiters. Matching Linux
			// kernel/futex/waitwake.c:futex_unqueue_multiple, if an earlier
			// waiter was already woken before this entry failed, report its
			// index rather than EAGAIN.
			wokenIdx := -1
			for j, prev := range waiters {
				fm.WaitComplete(prev, target)
				if wokenIdx < 0 {
					select {
					case <-prev.C:
						wokenIdx = j
					default:
					}
				}
			}
			if wokenIdx >= 0 {
				return iouring.Result{Res: int32(wokenIdx)}
			}
			// On checkpoint resume/restore, a changed futex word completes
			// with the index of the changed entry as a permitted spurious
			// wake rather than EAGAIN (M-3).
			if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
				return iouring.Result{Res: int32(idx)}
			}
			return iouring.Result{Err: err}
		}
		waiters = append(waiters, w)
	}

	return req.ParkFutexWait(ic.Ctx, ic.FromSQPoll, fm, target, waiters, true)
}
