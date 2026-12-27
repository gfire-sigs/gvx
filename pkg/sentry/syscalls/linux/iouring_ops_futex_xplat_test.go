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
	goctx "context"
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

const (
	futexPrivateU32 = linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE

	// unmappedUserAddr is a user address without a mapping, and
	// kernelRangeAddr is outside of the user range.
	unmappedUserAddr = 0x1000_0000_0000
	kernelRangeAddr  = 1 << 52
)

// futexOp returns a FUTEX_WAIT or FUTEX_WAKE SQE for a private word.
func futexOp(opcode uint8, addr hostarch.Addr, val uint64, userData uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode:   opcode,
		fd:       futexPrivateU32,
		addr:     uint64(addr),
		off:      val,
		addr3:    linux.FUTEX_BITSET_MATCH_ANY,
		userData: userData,
	}
}

func futexWaitOp(addr hostarch.Addr, val uint32, userData uint64) rawIOUringSQE {
	return futexOp(linux.IORING_OP_FUTEX_WAIT, addr, uint64(val), userData)
}

func futexWakeOp(addr hostarch.Addr, count uint32, userData uint64) rawIOUringSQE {
	return futexOp(linux.IORING_OP_FUTEX_WAKE, addr, uint64(count), userData)
}

func cancelOp(target, userData uint64) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, fd: -1, addr: target, userData: userData}
}

// wakeFutexBySyscall runs futex(FUTEX_WAKE) with flags on addr and verifies
// the number of woken waiters.
func wakeFutexBySyscall(task *kernel.Task, addr hostarch.Addr, flags uintptr, want uintptr) error {
	n, _, err := Futex(task, 0, arch.SyscallArguments{
		{Value: uintptr(addr)}, {Value: linux.FUTEX_WAKE | flags}, {Value: math.MaxInt32},
	})
	if err != nil {
		return fmt.Errorf("FUTEX_WAKE syscall: %w", err)
	}
	if n != want {
		return fmt.Errorf("FUTEX_WAKE syscall woke %d waiters, want %d", n, want)
	}
	return nil
}

func TestIOUringFutexWaitWakeAndBitset(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-basic")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		word := h.scratch + 512
		if err := putUserU32(task, word, 11); err != nil {
			return err
		}
		if err := submitWaitOps(r, map[uint64]int32{1: cqeErrno(linuxerr.EAGAIN)}, futexWaitOp(word, 99, 1)); err != nil {
			return fmt.Errorf("value mismatch: %w", err)
		}

		// A wake reaches the waiter only if the masks share a bit.
		wait := withSQE(futexWaitOp(word, 11, 2), func(s *rawIOUringSQE) { s.addr3 = 0x2 })
		if err := armWaitOp(r, wait); err != nil {
			return fmt.Errorf("arm FUTEX_WAIT: %w", err)
		}
		miss := withSQE(futexWakeOp(word, 1, 3), func(s *rawIOUringSQE) { s.addr3 = 0x1 })
		if err := submitWaitOps(r, map[uint64]int32{3: 0}, miss); err != nil {
			return fmt.Errorf("wake with other mask: %w", err)
		}
		hit := withSQE(futexWakeOp(word, 1, 4), func(s *rawIOUringSQE) { s.addr3 = 0x6 })
		if err := submitWaitOps(r, map[uint64]int32{2: 0, 4: 1}, hit); err != nil {
			return fmt.Errorf("wake with shared mask: %w", err)
		}

		// A shared waiter is visible to the futex syscall.
		shared := withSQE(futexWaitOp(word, 11, 5), func(s *rawIOUringSQE) { s.fd = linux.FUTEX2_SIZE_U32 })
		if err := armWaitOp(r, shared); err != nil {
			return fmt.Errorf("arm shared FUTEX_WAIT: %w", err)
		}
		if err := wakeFutexBySyscall(task, word, linux.FUTEX_PRIVATE_FLAG, 0); err != nil {
			return fmt.Errorf("private wake of a shared waiter: %w", err)
		}
		if err := wakeFutexBySyscall(task, word, 0, 1); err != nil {
			return err
		}
		return expectWaitOpCQEs(r, map[uint64]int32{5: 0})
	})
}

// TestIOUringFutexSingleFields covers the checks of Linux v6.18 io_futex_prep
// and the checks that io_futex_wait and io_futex_wake do at issue time.
func TestIOUringFutexSingleFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-fields")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		word := h.scratch + 512
		if err := putUserU32(task, word, 5); err != nil {
			return err
		}
		for name, op := range map[string]rawIOUringSQE{
			"FUTEX_WAIT": futexWaitOp(word, 5, 0),
			"FUTEX_WAKE": futexWakeOp(word, 1, 0),
		} {
			if err := runWaitOpSteps(r, futexSingleFieldSteps(op)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		wake0 := futexWakeOp(word, 0, 0)
		wait9 := futexWaitOp(word, 9, 0)
		return runWaitOpSteps(r, []waitOpStep{
			{name: "wake without a waiter", sqe: futexWakeOp(word, 1, 0)},
			{name: "wake count 0", sqe: wake0},
			{name: "wake count 0 after the mask", sqe: withSQE(wake0, func(s *rawIOUringSQE) { s.addr3 = 0 }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "wake count 0 after the alignment", sqe: withSQE(wake0, func(s *rawIOUringSQE) { s.addr += 2 }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "private wake without a mapping", sqe: withSQE(wake0, func(s *rawIOUringSQE) { s.addr, s.off = unmappedUserAddr, 1 })},
			{name: "private wait without a mapping", sqe: withSQE(wait9, func(s *rawIOUringSQE) { s.addr = unmappedUserAddr }), want: cqeErrno(linuxerr.EFAULT)},
			{name: "alignment before the value", sqe: withSQE(wait9, func(s *rawIOUringSQE) { s.addr++ }), want: cqeErrno(linuxerr.EINVAL)},
			{name: "FIXED_FILE is ignored", sqe: withSQE(wait9, func(s *rawIOUringSQE) { s.flags = linux.IOSQE_FIXED_FILE }), want: cqeErrno(linuxerr.EAGAIN)},
		})
	})
}

// futexSingleFieldSteps returns the field checks that FUTEX_WAIT and
// FUTEX_WAKE share.
func futexSingleFieldSteps(op rawIOUringSQE) []waitOpStep {
	einval, efault := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.EFAULT)
	return []waitOpStep{
		{name: "len", sqe: withSQE(op, func(s *rawIOUringSQE) { s.length = 1 }), want: einval, failsPrep: true},
		{name: "futex_flags", sqe: withSQE(op, func(s *rawIOUringSQE) { s.opFlags = 1 }), want: einval, failsPrep: true},
		{name: "buf_index", sqe: withSQE(op, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: einval, failsPrep: true},
		{name: "file_index", sqe: withSQE(op, func(s *rawIOUringSQE) { s.spliceFD = 1 }), want: einval, failsPrep: true},
		{name: "U8", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = linux.FUTEX2_SIZE_U8 }), want: einval, failsPrep: true},
		{name: "U64", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = linux.FUTEX2_SIZE_U64 }), want: einval, failsPrep: true},
		{name: "unknown flag", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd |= 0x40 }), want: einval, failsPrep: true},
		{name: "value above 32 bits", sqe: withSQE(op, func(s *rawIOUringSQE) { s.off |= 1 << 32 }), want: einval, failsPrep: true},
		{name: "mask above 32 bits", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 |= 1 << 32 }), want: einval, failsPrep: true},
		{name: "mask 0", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 = 0 }), want: einval},
		{name: "misaligned word", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr += 2 }), want: einval},
		{name: "misaligned word outside of the user range", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr = kernelRangeAddr + 1 }), want: einval},
		{name: "word outside of the user range", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr = kernelRangeAddr }), want: efault},
		{name: "shared word without a mapping", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd, s.addr = linux.FUTEX2_SIZE_U32, unmappedUserAddr }), want: efault},
	}
}

// TestIOUringFutexWakeAboveIntMaxWakesSingleWaiter verifies the count that
// Linux passes to futex_wake as a signed int.
func TestIOUringFutexWakeAboveIntMaxWakesSingleWaiter(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-wake-intmax")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		word := h.scratch + 512
		if err := putUserU32(task, word, 42); err != nil {
			return err
		}
		waits := []rawIOUringSQE{futexWaitOp(word, 42, 1), futexWaitOp(word, 42, 1), futexWaitOp(word, 42, 1)}
		if err := r.submitBatch(waits); err != nil {
			return err
		}
		for _, tc := range []struct {
			count uint32
			want  int32
		}{
			{count: math.MaxInt32 + 1, want: 1},
			{count: math.MaxInt32, want: 2},
		} {
			if err := r.submitOnly(futexWakeOp(word, tc.count, 2)); err != nil {
				return err
			}
			cqes, err := r.waitN(int(tc.want) + 1)
			if err != nil {
				return fmt.Errorf("wake %#x: %w", tc.count, err)
			}
			for _, cqe := range cqes {
				if cqe.UserData == 2 && cqe.Res != tc.want {
					return fmt.Errorf("wake %#x = %d, want %d", tc.count, cqe.Res, tc.want)
				}
			}
			if err := expectNoWaitOpCQE(r); err != nil {
				return fmt.Errorf("wake %#x: %w", tc.count, err)
			}
		}
		return nil
	})
}

// futexWaitvRig is a ring with four futex words and a futex_waitv array.
type futexWaitvRig struct {
	*taskRingHelper

	words   hostarch.Addr
	array   hostarch.Addr
	entries []linux.FutexWaitv
}

func newFutexWaitvRig(task *kernel.Task, scratch hostarch.Addr) (*futexWaitvRig, error) {
	ring, err := newTaskRingHelper(task, scratch, 16, 0)
	if err != nil {
		return nil, err
	}
	r := &futexWaitvRig{taskRingHelper: ring, words: scratch + 512, array: scratch + 640}
	for i := range 4 {
		val := uint32(10 * (i + 1))
		if err := putUserU32(task, r.word(i), val); err != nil {
			return nil, err
		}
		r.entries = append(r.entries, linux.FutexWaitv{Val: uint64(val), Uaddr: uint64(r.word(i)), Flags: futexPrivateU32})
	}
	return r, nil
}

func (r *futexWaitvRig) word(i int) hostarch.Addr {
	return r.words + hostarch.Addr(i*4)
}

// put writes entries to the array at addr.
func (r *futexWaitvRig) put(addr hostarch.Addr, entries []linux.FutexWaitv) error {
	size := (*linux.FutexWaitv)(nil).SizeBytes()
	buf := make([]byte, len(entries)*size)
	for i := range entries {
		entries[i].MarshalBytes(buf[i*size:])
	}
	_, err := r.task.CopyOutBytes(addr, buf)
	return err
}

func (r *futexWaitvRig) wait(nr uint32, userData uint64) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FUTEX_WAITV, addr: uint64(r.array), length: nr, userData: userData}
}

// expectNoWaiters verifies that no word has a queued waiter.
func (r *futexWaitvRig) expectNoWaiters() error {
	for i := range r.entries {
		if err := wakeFutexBySyscall(r.task, r.word(i), linux.FUTEX_PRIVATE_FLAG, 0); err != nil {
			return fmt.Errorf("word %d: %w", i, err)
		}
	}
	return nil
}

func TestIOUringFutexWaitvAndSubmitStable(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-waitv")
	h.run(t, func(task *kernel.Task) error {
		r, err := newFutexWaitvRig(task, h.scratch)
		if err != nil {
			return err
		}
		if err := r.put(r.array, r.entries); err != nil {
			return err
		}
		if err := armWaitOp(r.taskRingHelper, r.wait(4, 1)); err != nil {
			return fmt.Errorf("arm FUTEX_WAITV: %w", err)
		}
		// The kernel copied the array, so the task may reuse its memory.
		if err := r.put(r.array, make([]linux.FutexWaitv, 4)); err != nil {
			return err
		}
		if err := wakeFutexBySyscall(task, r.word(2), linux.FUTEX_PRIVATE_FLAG, 1); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{1: 2}); err != nil {
			return err
		}
		if err := r.expectNoWaiters(); err != nil {
			return fmt.Errorf("after the wake: %w", err)
		}

		// A mismatch in entry 2 unqueues entries 0 and 1.
		r.entries[2].Val = 999
		if err := r.put(r.array, r.entries); err != nil {
			return err
		}
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{2: cqeErrno(linuxerr.EAGAIN)}, r.wait(4, 2)); err != nil {
			return fmt.Errorf("mismatch: %w", err)
		}
		return r.expectNoWaiters()
	})
}

// TestIOUringFutexWaitvFields covers the checks of Linux v6.18 io_futexv_prep
// and futex_parse_waitv, and the key checks at issue time.
func TestIOUringFutexWaitvFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-waitv-fields")
	h.run(t, func(task *kernel.Task) error {
		r, err := newFutexWaitvRig(task, h.scratch)
		if err != nil {
			return err
		}
		if err := r.put(r.array, r.entries); err != nil {
			return err
		}
		einval, efault := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.EFAULT)
		op := r.wait(1, 0)
		if err := runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "fd", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = 1 }), want: einval, failsPrep: true},
			{name: "off", sqe: withSQE(op, func(s *rawIOUringSQE) { s.off = 1 }), want: einval, failsPrep: true},
			{name: "futex_flags", sqe: withSQE(op, func(s *rawIOUringSQE) { s.opFlags = 1 }), want: einval, failsPrep: true},
			{name: "buf_index", sqe: withSQE(op, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: einval, failsPrep: true},
			{name: "file_index", sqe: withSQE(op, func(s *rawIOUringSQE) { s.spliceFD = 1 }), want: einval, failsPrep: true},
			{name: "addr3", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 = 1 }), want: einval, failsPrep: true},
			{name: "count 0", sqe: r.wait(0, 0), want: einval, failsPrep: true},
			{name: "array without a mapping", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr = unmappedUserAddr }), want: efault, failsPrep: true},
		}); err != nil {
			return err
		}
		if err := checkFutexWaitvEntries(r); err != nil {
			return err
		}
		// Every entry is valid, so only the count is wrong.
		if r.array, err = mmapTaskAnonPages(task, 1); err != nil {
			return err
		}
		if err := r.put(r.array, slices.Repeat(r.entries[:1], linux.FUTEX_WAITV_MAX+1)); err != nil {
			return err
		}
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "count above FUTEX_WAITV_MAX", sqe: r.wait(linux.FUTEX_WAITV_MAX+1, 0), want: einval, failsPrep: true},
		})
	})
}

// checkFutexWaitvEntries verifies the result for each kind of invalid entry.
func checkFutexWaitvEntries(r *futexWaitvRig) error {
	einval, efault := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.EFAULT)
	for _, tc := range []struct {
		name      string
		edit      func(entries []linux.FutexWaitv)
		want      int32
		failsPrep bool
	}{
		{name: "reserved", edit: func(e []linux.FutexWaitv) { e[1].Reserved = 1 }, want: einval, failsPrep: true},
		{name: "value above 32 bits", edit: func(e []linux.FutexWaitv) { e[1].Val |= 1 << 32 }, want: einval, failsPrep: true},
		{name: "U8", edit: func(e []linux.FutexWaitv) { e[1].Flags = linux.FUTEX2_SIZE_U8 }, want: einval, failsPrep: true},
		{name: "unknown flag", edit: func(e []linux.FutexWaitv) { e[1].Flags |= 0x40 }, want: einval, failsPrep: true},
		{name: "changed first value", edit: func(e []linux.FutexWaitv) { e[0].Val = 999 }, want: cqeErrno(linuxerr.EAGAIN)},
		{name: "misaligned word", edit: func(e []linux.FutexWaitv) { e[1].Uaddr++ }, want: einval},
		{name: "word outside of the user range", edit: func(e []linux.FutexWaitv) { e[1].Uaddr = kernelRangeAddr }, want: efault},
		{name: "every key before the first value", edit: func(e []linux.FutexWaitv) { e[0].Val, e[3].Uaddr = 999, e[3].Uaddr+2 }, want: einval},
	} {
		entries := append([]linux.FutexWaitv(nil), r.entries...)
		tc.edit(entries)
		if err := r.put(r.array, entries); err != nil {
			return err
		}
		step := waitOpStep{name: tc.name, sqe: r.wait(4, 0), want: tc.want, failsPrep: tc.failsPrep}
		if err := runWaitOpSteps(r.taskRingHelper, []waitOpStep{step}); err != nil {
			return err
		}
		if err := r.expectNoWaiters(); err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
	}
	return nil
}

// TestIOUringFutexWaitvInvalidEntryBeforeFault verifies that an invalid entry
// wins over a fault in a later entry, because Linux copies one entry at a time.
func TestIOUringFutexWaitvInvalidEntryBeforeFault(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-waitv-fault")
	h.run(t, func(task *kernel.Task) error {
		r, err := newFutexWaitvRig(task, h.scratch)
		if err != nil {
			return err
		}
		pages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		if err := task.MemoryManager().MUnmap(task, pages+hostarch.Addr(hostarch.PageSize), uint64(hostarch.PageSize)); err != nil {
			return err
		}
		// Entries 0 and 1 end at the page end, and entry 2 is not mapped.
		r.array = pages + hostarch.Addr(hostarch.PageSize) - hostarch.Addr(2*(*linux.FutexWaitv)(nil).SizeBytes())
		if err := r.put(r.array, r.entries[:2]); err != nil {
			return err
		}
		if err := runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "fault in entry 2", sqe: r.wait(4, 0), want: cqeErrno(linuxerr.EFAULT), failsPrep: true},
		}); err != nil {
			return err
		}
		r.entries[1].Reserved = 1
		if err := r.put(r.array, r.entries[:2]); err != nil {
			return err
		}
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "invalid entry 1", sqe: r.wait(4, 0), want: cqeErrno(linuxerr.EINVAL), failsPrep: true},
		})
	})
}

// TestIOUringFutexCancelAndLinkTimeoutUnqueue verifies that ASYNC_CANCEL,
// LINK_TIMEOUT, and a ring close remove the waiter from the futex queue.
func TestIOUringFutexCancelAndLinkTimeoutUnqueue(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-cancel")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		word, tsAddr := h.scratch+512, h.scratch+768
		if err := putUserU32(task, word, 5); err != nil {
			return err
		}
		ts := linux.Timespec{Nsec: int64(20 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		canceled := cqeErrno(linuxerr.ECANCELED)

		if err := submitWaitOps(r, map[uint64]int32{1: canceled, 2: 1}, futexWaitOp(word, 5, 1), cancelOp(1, 2)); err != nil {
			return fmt.Errorf("ASYNC_CANCEL: %w", err)
		}
		if err := wakeFutexBySyscall(task, word, linux.FUTEX_PRIVATE_FLAG, 0); err != nil {
			return fmt.Errorf("after ASYNC_CANCEL: %w", err)
		}

		head := withSQE(futexWaitOp(word, 5, 3), func(s *rawIOUringSQE) { s.flags = linux.IOSQE_IO_LINK })
		timeout := rawIOUringSQE{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 4}
		if err := submitWaitOps(r, map[uint64]int32{3: canceled, 4: 1}, head, timeout); err != nil {
			return fmt.Errorf("LINK_TIMEOUT: %w", err)
		}
		if err := wakeFutexBySyscall(task, word, linux.FUTEX_PRIVATE_FLAG, 0); err != nil {
			return fmt.Errorf("after LINK_TIMEOUT: %w", err)
		}

		if err := armWaitOp(r, futexWaitOp(word, 5, 5)); err != nil {
			return fmt.Errorf("arm before close: %w", err)
		}
		if err := closeRing(r); err != nil {
			return err
		}
		if err := waitNoRings(task.Kernel()); err != nil {
			return err
		}
		if err := wakeFutexBySyscall(task, word, linux.FUTEX_PRIVATE_FLAG, 0); err != nil {
			return fmt.Errorf("after close: %w", err)
		}
		return nil
	})
}

func TestIOUringFutexSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		r, err := newSQPollRingHelper(task, h.scratch, 8)
		if err != nil {
			return err
		}
		word := h.scratch + 512
		if err := putUserU32(task, word, 42); err != nil {
			return err
		}
		if err := queueWaitOps(r, futexWaitOp(word, 42, 1), futexWakeOp(word, 1, 2)); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(r, map[uint64]int32{1: 0, 2: 1}); err != nil {
			return err
		}
		return closeRing(r)
	})
}

// TestIOUringFutexWaitWakeVsLastRef races a futex wake against the drop of the
// last ring reference.
func TestIOUringFutexWaitWakeVsLastRef(t *testing.T) {
	for _, sqpoll := range []bool{false, true} {
		t.Run(fmt.Sprintf("sqpoll=%v", sqpoll), func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-futex-ref")
			for i := range 3 {
				h.run(t, func(task *kernel.Task) error {
					if err := wakeFutexesAndCloseRing(task, h.scratch, sqpoll); err != nil {
						return fmt.Errorf("attempt %d: %w", i, err)
					}
					return nil
				})
				if err := waitNoRings(h.k); err != nil {
					t.Fatalf("attempt %d: %v", i, err)
				}
			}
		})
	}
}

// wakeFutexesAndCloseRing parks 128 FUTEX_WAIT requests, wakes half of them,
// and drops every reference to the ring.
func wakeFutexesAndCloseRing(task *kernel.Task, scratch hostarch.Addr, sqpoll bool) error {
	const n = 128
	newRing := func() (*taskRingHelper, error) { return newTaskRingHelper(task, scratch, n, 0) }
	if sqpoll {
		newRing = func() (*taskRingHelper, error) { return newSQPollRingHelper(task, scratch, n) }
	}
	r, err := newRing()
	if err != nil {
		return err
	}
	word := scratch + 2048
	if err := putUserU32(task, word, 7); err != nil {
		return err
	}
	waits := make([]rawIOUringSQE, n)
	for i := range waits {
		waits[i] = futexWaitOp(word, 7, uint64(i))
	}
	if err := queueWaitOps(r, waits...); err != nil {
		return err
	}
	if !sqpoll {
		if _, err := enterWaitOps(r, n); err != nil {
			return err
		}
	}
	if err := wakeFutexWaiters(task, word, n/2); err != nil {
		return err
	}
	return closeRing(r)
}

// wakeFutexWaiters wakes want waiters of the private futex at word. It repeats
// the wake while an SQPOLL poller still parks requests.
func wakeFutexWaiters(task *kernel.Task, word hostarch.Addr, want int) error {
	deadline := time.Now().Add(5 * time.Second)
	for woken := 0; woken < want; runtime.Gosched() {
		n, err := task.Futex().Wake(task, word, true, linux.FUTEX_BITSET_MATCH_ANY, want-woken)
		if err != nil {
			return fmt.Errorf("futex wake: %w", err)
		}
		woken += n
		if time.Now().After(deadline) {
			return fmt.Errorf("woke %d waiters, want %d", woken, want)
		}
	}
	return nil
}

// interruptibleFutexMappable backs one page and, while blocking is set, blocks
// Translate using ctx.Block so SIGKILL or checkpoint drop-context aborts
// interrupt the page fault.
type interruptibleFutexMappable struct {
	mf *pgalloc.MemoryFile
	fr memmap.FileRange

	blocking    atomic.Bool
	startOnce   sync.Once
	started     chan struct{}
	releaseOnce sync.Once
	released    chan struct{}

	mu      sync.Mutex
	ms      memmap.MappingSpace
	ar      hostarch.AddrRange
	lastErr error
}

func newInterruptibleFutexMappable(t *testing.T, k *kernel.Kernel, blocking bool) *interruptibleFutexMappable {
	t.Helper()
	mf := k.MemoryFile()
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("MemoryFile.Allocate: %v", err)
	}
	m := &interruptibleFutexMappable{
		mf:       mf,
		fr:       fr,
		started:  make(chan struct{}),
		released: make(chan struct{}),
	}
	m.blocking.Store(blocking)
	t.Cleanup(func() {
		m.release()
		mf.DecRef(fr)
	})
	return m
}

func (m *interruptibleFutexMappable) release() {
	m.releaseOnce.Do(func() { close(m.released) })
}

func (m *interruptibleFutexMappable) mmap(task *kernel.Task) (hostarch.Addr, error) {
	return task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Private:  true,
		Mappable: m,
	})
}

func (m *interruptibleFutexMappable) invalidate() {
	m.mu.Lock()
	ms, ar := m.ms, m.ar
	m.mu.Unlock()
	if ms != nil {
		ms.Invalidate(ar, memmap.InvalidateOpts{InvalidatePrivate: true})
	}
}

func (m *interruptibleFutexMappable) translateErr() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

func (m *interruptibleFutexMappable) AddMapping(_ context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, _ uint64, _ bool) error {
	m.mu.Lock()
	m.ms = ms
	m.ar = ar
	m.mu.Unlock()
	return nil
}

func (*interruptibleFutexMappable) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

func (*interruptibleFutexMappable) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *interruptibleFutexMappable) Translate(ctx context.Context, required, _ memmap.MappableRange, _ hostarch.AccessType) ([]memmap.Translation, error) {
	if m.blocking.Load() {
		m.startOnce.Do(func() { close(m.started) })
		if err := ctx.Block(m.released); err != nil {
			m.mu.Lock()
			m.lastErr = err
			m.mu.Unlock()
			return nil, err
		}
	}
	return []memmap.Translation{{
		Source: required,
		File:   m.mf,
		Offset: m.fr.Start,
		Perms:  hostarch.ReadWrite,
	}}, nil
}

func (*interruptibleFutexMappable) MayUseHugepages() bool { return false }

func (*interruptibleFutexMappable) InvalidateUnsavable(context.Context) error { return nil }

// TestIOUringFutexWaitPrepareHonorsIssueContext verifies that FUTEX_WAIT and
// FUTEX_WAITV pass ic.Ctx (not the non-interruptible SupervisorContext) into
// WaitPrepare so SIGKILL and checkpoint quiesce rearm aborts interrupt a
// blocking page fault cleanly.
func TestIOUringFutexWaitPrepareHonorsIssueContext(t *testing.T) {
	for _, waitv := range []bool{false, true} {
		opName := "FUTEX_WAIT"
		if waitv {
			opName = "FUTEX_WAITV"
		}
		t.Run(opName+"/SIGKILL", func(t *testing.T) {
			testFutexWaitPrepareSIGKILL(t, waitv)
		})
		t.Run(opName+"/RearmAbort", func(t *testing.T) {
			testFutexWaitPrepareRearmAbort(t, waitv)
		})
	}
}

func buildFutexFaultSQE(task *kernel.Task, scratch, faultAddr hostarch.Addr, waitv bool, userData uint64) (rawIOUringSQE, error) {
	if !waitv {
		return futexWaitOp(faultAddr, 0, userData), nil
	}
	word0, arrAddr := scratch+512, scratch+640
	if err := putUserU32(task, word0, 11); err != nil {
		return rawIOUringSQE{}, err
	}
	entries := []linux.FutexWaitv{
		{Val: 11, Uaddr: uint64(word0), Flags: futexPrivateU32},
		{Val: 0, Uaddr: uint64(faultAddr), Flags: futexPrivateU32},
	}
	size := (*linux.FutexWaitv)(nil).SizeBytes()
	buf := make([]byte, len(entries)*size)
	for i := range entries {
		entries[i].MarshalBytes(buf[i*size:])
	}
	if _, err := task.CopyOutBytes(arrAddr, buf); err != nil {
		return rawIOUringSQE{}, err
	}
	return rawIOUringSQE{
		opcode:   linux.IORING_OP_FUTEX_WAITV,
		addr:     uint64(arrAddr),
		length:   uint32(len(entries)),
		userData: userData,
	}, nil
}

func testFutexWaitPrepareSIGKILL(t *testing.T, waitv bool) {
	h := bootIOUringTestTask(t, "iouring-futex-waitprepare-sigkill")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	m := newInterruptibleFutexMappable(t, h.k, true)

	var r *taskRingHelper
	peer.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newTaskRingHelper(task, peer.scratch, 8, 0); err != nil {
			return err
		}
		faultAddr, err := m.mmap(task)
		if err != nil {
			return err
		}
		sqe, err := buildFutexFaultSQE(task, peer.scratch, faultAddr, waitv, 1)
		if err != nil {
			return err
		}
		return queueWaitOps(r, sqe)
	})

	enterDone := make(chan error, 1)
	peer.task.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
		r.task = task
		_, err := enterWaitOps(r, 1)
		enterDone <- err
	}))
	peer.task.Interrupt()

	select {
	case <-m.started:
	case <-time.After(5 * time.Second):
		t.Fatal("WaitPrepare did not fault on the blocking mappable")
	}

	// Send SIGKILL without releasing m. WaitPrepare must abort on task ctx.
	tg := peer.task.ThreadGroup()
	if err := h.k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		tg.WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		m.release()
		<-exited
		t.Fatal("WaitPrepare ignored SIGKILL on the submitting task context")
	}
	select {
	case <-enterDone:
	case <-time.After(5 * time.Second):
		t.Fatal("io_uring_enter task work did not return")
	}
	if err := m.translateErr(); !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
		t.Fatalf("Translate error = %v, want ErrInterrupted", err)
	}
}

func testFutexWaitPrepareRearmAbort(t *testing.T, waitv bool) {
	h := bootIOUringTestTask(t, "iouring-futex-waitprepare-rearm")
	m := newInterruptibleFutexMappable(t, h.k, false)

	var (
		r         *taskRingHelper
		faultAddr hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newTaskRingHelper(task, h.scratch, 8, 0); err != nil {
			return err
		}
		if faultAddr, err = m.mmap(task); err != nil {
			return err
		}
		sqe, err := buildFutexFaultSQE(task, h.scratch, faultAddr, waitv, 7)
		if err != nil {
			return err
		}
		return armWaitOp(r, sqe)
	})

	// Pause the futex wait with a first checkpoint quiesce.
	h.k.Pause()
	if err := iouring.PreQuiesceForSave(goctx.Background(), h.k, 2*time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("first PreQuiesceForSave: %v", err)
	}
	if err := iouring.QuiesceForSave(goctx.Background(), h.k, 2*time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("first QuiesceForSave: %v", err)
	}

	// Invalidate the cached PMA and make the next fault block on ctx.
	m.blocking.Store(true)
	m.invalidate()
	iouring.ResumeAfterSave(h.k)

	select {
	case <-m.started:
	case <-time.After(5 * time.Second):
		h.k.Unpause()
		t.Fatal("submitFutexRearm did not fault in WaitPrepare")
	}

	// A second checkpoint quiesce must abort dropContext and re-pause cleanly.
	if err := iouring.PreQuiesceForSave(goctx.Background(), h.k, 2*time.Second); err != nil {
		m.release()
		h.k.Unpause()
		t.Fatalf("second PreQuiesceForSave: %v", err)
	}
	if err := iouring.QuiesceForSave(goctx.Background(), h.k, 2*time.Second); err != nil {
		m.release()
		h.k.Unpause()
		t.Fatalf("second QuiesceForSave: %v", err)
	}
	if err := m.translateErr(); !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
		h.k.Unpause()
		t.Fatalf("Translate error = %v, want ErrInterrupted", err)
	}

	// Allow rearm to succeed, resume, and verify the wait completes on wake
	// without a spurious -EFAULT CQE.
	m.blocking.Store(false)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()

	wantRes := int32(0)
	if waitv {
		wantRes = 1
	}
	h.run(t, func(task *kernel.Task) error {
		if err := expectNoWaitOpCQE(r); err != nil {
			return fmt.Errorf("spurious CQE after rearm abort: %w", err)
		}
		if err := wakeFutexWaiters(task, faultAddr, 1); err != nil {
			return err
		}
		return expectWaitOpCQEs(r, map[uint64]int32{7: wantRes})
	})
}
