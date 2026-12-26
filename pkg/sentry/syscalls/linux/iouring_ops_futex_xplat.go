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

// futexWord names one 32-bit futex word.
//
// +stateify savable
type futexWord struct {
	Addr    hostarch.Addr
	Private bool
	// AccessOK is the result of access_ok for the word. Linux checks it at
	// issue time.
	AccessOK bool
}

// futexSingleArgs holds submit-time validated parameters for
// IORING_OP_FUTEX_WAIT and IORING_OP_FUTEX_WAKE.
//
// +stateify savable
type futexSingleArgs struct {
	Word futexWord
	Val  uint32
	Mask uint32
}

func (*futexSingleArgs) Release(context.Context) {}

// futexWaitvEntry holds one copied and validated futex_waitv entry.
//
// +stateify savable
type futexWaitvEntry struct {
	Word futexWord
	Val  uint32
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

// newFutexWord parses the futex2 flags of the word at addr. It accepts only
// FUTEX2_SIZE_U32 with an optional FUTEX2_PRIVATE. Linux v6.18 also accepts
// FUTEX2_NUMA and FUTEX2_MPOL, which this kernel does not implement.
func newFutexWord(pc iouring.PrepContext, addr hostarch.Addr, flags uint32) (futexWord, error) {
	if flags&^validFutex2Mask != 0 || flags&linux.FUTEX2_SIZE_MASK != linux.FUTEX2_SIZE_U32 {
		return futexWord{}, linuxerr.EINVAL
	}
	return futexWord{
		Addr:     addr,
		Private:  flags&linux.FUTEX2_PRIVATE != 0,
		AccessOK: pc.AccessOK(addr, 4),
	}, nil
}

// checkKey reports the error of Linux kernel/futex/core.c:get_futex_key for w:
// EINVAL for a misaligned word, then EFAULT for an address outside of the user
// range or a shared word without a mapping.
func (w futexWord) checkKey(target mmFutexTarget) error {
	addr := hostarch.UntaggedUserAddr(w.Addr)
	if addr&0x3 != 0 {
		return linuxerr.EINVAL
	}
	if !w.AccessOK {
		return linuxerr.EFAULT
	}
	if w.Private {
		return nil
	}
	key, err := target.GetSharedKey(addr)
	if err != nil {
		return err
	}
	if key.MappingIdentity != nil {
		key.MappingIdentity.DecRef(target.Context)
	}
	return nil
}

// prepIOUringFutexSingle checks the SQE of FUTEX_WAIT and FUTEX_WAKE like Linux
// v6.18 io_uring/futex.c:io_futex_prep. The mask and the address are checked at
// issue time. The exit of the submitter must cancel a futex wait on every ring,
// or the wait would take a wake for a thread that is gone.
func prepIOUringFutexSingle(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	word, err := newFutexWord(pc, hostarch.Addr(sqe.AddrOrSpliceOff), uint32(sqe.Fd))
	if err != nil {
		return err
	}
	if sqe.OffOrAddrOrCmdOp > math.MaxUint32 || sqe.Addr3() > math.MaxUint32 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&futexSingleArgs{
		Word: word,
		Val:  uint32(sqe.OffOrAddrOrCmdOp),
		Mask: uint32(sqe.Addr3()),
	})
	if sqe.Opcode == linux.IORING_OP_FUTEX_WAIT {
		req.TrackInflight()
	}
	return nil
}

// prepIOUringFutexWaitv copies the futex_waitv array at submit time
// (SUBMIT_STABLE), like Linux v6.18 io_uring/futex.c:io_futexv_prep.
func prepIOUringFutexWaitv(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Fd != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Len == 0 || sqe.Len > linux.FUTEX_WAITV_MAX {
		return linuxerr.EINVAL
	}
	elemSize := (*linux.FutexWaitv)(nil).SizeBytes()
	size := int(sqe.Len) * elemSize
	if err := req.ChargePrepBytes(uint64(size)); err != nil {
		return err
	}
	raw := make([]byte, size)
	copied, copyErr := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), raw)

	// Linux futex_parse_waitv copies and checks one entry at a time, so an
	// invalid entry wins over a fault in a later one.
	entries := make([]futexWaitvEntry, 0, sqe.Len)
	for off := 0; off < size; off += elemSize {
		if copyErr != nil && off+elemSize > copied {
			return linuxerr.EFAULT
		}
		entry, err := parseFutexWaitvEntry(pc, raw[off:off+elemSize])
		if err != nil {
			return err
		}
		entries = append(entries, entry)
	}
	req.SetArgs(&futexWaitvArgs{Entries: entries})
	req.TrackInflight()
	return nil
}

func parseFutexWaitvEntry(pc iouring.PrepContext, raw []byte) (futexWaitvEntry, error) {
	var w linux.FutexWaitv
	w.UnmarshalBytes(raw)
	if w.Reserved != 0 || w.Val > math.MaxUint32 {
		return futexWaitvEntry{}, linuxerr.EINVAL
	}
	word, err := newFutexWord(pc, hostarch.Addr(w.Uaddr), w.Flags)
	if err != nil {
		return futexWaitvEntry{}, err
	}
	return futexWaitvEntry{Word: word, Val: uint32(w.Val)}, nil
}

// issueIOUringFutexWake follows Linux v6.18 kernel/futex/waitwake.c:futex_wake
// with FLAGS_STRICT, which returns 0 for a count of 0 only after it checks the
// mask and the key.
func issueIOUringFutexWake(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*futexSingleArgs)
	if !ok || args == nil || args.Mask == 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	fm := req.FutexManager()
	m := req.MemoryManager()
	if fm == nil || m == nil {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	target := mmFutexTarget{Context: ic.Ctx, m: m}
	if err := args.Word.checkKey(target); err != nil {
		return iouring.Result{Err: err}
	}
	// Linux passes the count as a signed int. A count above INT_MAX becomes
	// negative, and the loop "if (++ret >= nr_wake) break" wakes one waiter.
	nrWake := int(args.Val)
	if args.Val > math.MaxInt32 {
		nrWake = 1
	}
	n, err := fm.Wake(target, args.Word.Addr, args.Word.Private, args.Mask, nrWake)
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: int32(n)}
}

func issueIOUringFutexWait(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*futexSingleArgs)
	if !ok || args == nil || args.Mask == 0 {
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

	prepTarget := mmFutexTarget{Context: ic.Ctx, m: m}
	if err := args.Word.checkKey(prepTarget); err != nil {
		return iouring.Result{Err: err}
	}
	w := futex.NewWaiter()
	if err := fm.WaitPrepare(w, prepTarget, args.Word.Addr, args.Word.Private, args.Val, args.Mask); err != nil {
		if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
			return iouring.Result{}
		}
		return iouring.Result{Err: err}
	}
	waitTarget := mmFutexTarget{Context: req.SupervisorContext(), m: m}
	return req.ParkFutexWait(ic.Ctx, ic.FromSQPoll, fm, waitTarget, []*futex.Waiter{w}, false)
}

// issueIOUringFutexWaitv follows Linux v6.18
// kernel/futex/waitwake.c:futex_wait_multiple_setup, which gets the key of every
// entry before it compares the first value.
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

	prepTarget := mmFutexTarget{Context: ic.Ctx, m: m}
	for _, entry := range args.Entries {
		if err := entry.Word.checkKey(prepTarget); err != nil {
			return iouring.Result{Err: err}
		}
	}
	waitTarget := mmFutexTarget{Context: req.SupervisorContext(), m: m}
	waiters := make([]*futex.Waiter, 0, len(args.Entries))
	for idx, entry := range args.Entries {
		w := futex.NewWaiter()
		err := fm.WaitPrepare(w, prepTarget, entry.Word.Addr, entry.Word.Private, entry.Val, linux.FUTEX_BITSET_MATCH_ANY)
		if err == nil {
			waiters = append(waiters, w)
			continue
		}
		// After a checkpoint, a changed futex word completes the request with
		// the index of its entry. A spurious wake is allowed there, and
		// EAGAIN is not (M-3).
		fail := iouring.Result{Err: err}
		if ic.FutexResume && linuxerr.Equals(linuxerr.EAGAIN, err) {
			fail = iouring.Result{Res: int32(idx)}
		}
		if len(waiters) == 0 {
			return fail
		}
		// Unqueue the prepared waiters off the poller and laneCont,
		// reporting an earlier woken index rather than fail.
		return req.UnwindFutexWaitv(ic.Ctx, fm, waitTarget, waiters, fail)
	}
	return req.ParkFutexWait(ic.Ctx, ic.FromSQPoll, fm, waitTarget, waiters, true)
}
