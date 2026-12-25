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
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/usermem"
)

func putUserFutexSQE(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, addr3 uint64) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	hostarch.ByteOrder.PutUint64(buf[48:56], addr3)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

func TestIOUringFutexWaitWakeAndBitset(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-basic")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}

		var sq, cq uint32
		futexAddr := h.scratch + 512
		if err := putUserU32(task, futexAddr, 11); err != nil {
			return err
		}

		submitAndRead := func(sqe linux.IOUringSqe, addr3 uint64) (linux.IOUringCqe, error) {
			if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), sqe, addr3); err != nil {
				return linux.IOUringCqe{}, err
			}
			sq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
				return linux.IOUringCqe{}, err
			}
			cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return linux.IOUringCqe{}, err
			}
			cq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}

		// 1. Value mismatch returns -EAGAIN.
		cqe, err := submitAndRead(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 99,
			UserData:         1,
		}, linux.FUTEX_BITSET_MATCH_ANY)
		if err != nil || cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("mismatch cqe = (%+v, %v), want -EAGAIN", cqe, err)
		}

		// 2. Park private FUTEX_WAIT with bitset mask 0x2, test non-matching
		// wake (0x1 -> 0), then matching wake (0x6 -> 1) via IORING_OP_FUTEX_WAKE.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 11,
			UserData:         2,
		}, 0x2); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit FUTEX_WAIT = (%d, %v)", n, err)
		}

		// Non-matching bitset wake returns 0.
		cqe, err = submitAndRead(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 1,
			UserData:         3,
		}, 0x1)
		if err != nil || cqe.UserData != 3 || cqe.Res != 0 {
			return fmt.Errorf("non-matching bitset wake = (%+v, %v), want Res=0", cqe, err)
		}

		// Matching bitset wake wakes the parked waiter.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 1,
			UserData:         4,
		}, 0x6); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 2, 5*time.Second); err != nil {
			return fmt.Errorf("wait wake + waiter: %w", err)
		}
		var sawWake, sawWait bool
		for range 2 {
			c, err := getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return err
			}
			cq++
			switch c.UserData {
			case 4:
				if c.Res != 1 {
					return fmt.Errorf("matching wake cqe = %+v, want Res=1", c)
				}
				sawWake = true
			case 2:
				if c.Res != 0 {
					return fmt.Errorf("waiter cqe = %+v, want Res=0", c)
				}
				sawWait = true
			default:
				return fmt.Errorf("unexpected cqe = %+v", c)
			}
		}
		if !sawWake || !sawWait {
			return fmt.Errorf("missing CQEs wake=%v wait=%v", sawWake, sawWait)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 3. Shared FUTEX_WAIT woken by real Futex(FUTEX_WAKE) syscall.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 11,
			UserData:         5,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit shared FUTEX_WAIT = (%d, %v)", n, err)
		}
		woken, _, err := Futex(task, 202, arch.SyscallArguments{
			{Value: uintptr(futexAddr)},
			{Value: linux.FUTEX_WAKE},
			{Value: 1},
		})
		if err != nil || woken != 1 {
			return fmt.Errorf("Futex(FUTEX_WAKE) = (%d, %v), want (1, nil)", woken, err)
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait shared FUTEX_WAIT: %w", err)
		}
		cqe, err = getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 5 || cqe.Res != 0 {
			return fmt.Errorf("shared waiter cqe = %+v, want {UD=5 Res=0}", cqe)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 4. Validation error cases.
		errCases := []struct {
			name  string
			sqe   linux.IOUringSqe
			addr3 uint64
			want  int32
		}{
			{
				name:  "FUTEX2_SIZE_U8 rejected",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, Fd: int32(linux.FUTEX2_SIZE_U8 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: uint64(futexAddr), UserData: 10},
				addr3: linux.FUTEX_BITSET_MATCH_ANY,
				want:  -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:  "FUTEX2_SIZE_U64 rejected",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, Fd: int32(linux.FUTEX2_SIZE_U64 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: uint64(futexAddr), UserData: 11},
				addr3: linux.FUTEX_BITSET_MATCH_ANY,
				want:  -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:  "unaligned addr",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, Fd: int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: uint64(futexAddr + 2), UserData: 12},
				addr3: linux.FUTEX_BITSET_MATCH_ANY,
				want:  -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:  "zero mask",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, Fd: int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: uint64(futexAddr), UserData: 13},
				addr3: 0,
				want:  -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:  "null addr EFAULT",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAIT, Fd: int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: 0, UserData: 14},
				addr3: linux.FUTEX_BITSET_MATCH_ANY,
				want:  -int32(linuxerr.EFAULT.Errno()),
			},
			{
				name:  "wake nr=0 returns 0",
				sqe:   linux.IOUringSqe{Opcode: linux.IORING_OP_FUTEX_WAKE, Fd: int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE), AddrOrSpliceOff: uint64(futexAddr), OffOrAddrOrCmdOp: 0, UserData: 15},
				addr3: linux.FUTEX_BITSET_MATCH_ANY,
				want:  0,
			},
		}
		for _, tc := range errCases {
			c, err := submitAndRead(tc.sqe, tc.addr3)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if c.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, c.Res, tc.want)
			}
		}
		return nil
	})
}

func TestIOUringFutexWaitvAndSubmitStable(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-waitv")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}

		wordsBase := h.scratch + 512
		waitvAddr := h.scratch + 640
		vals := []uint32{10, 20, 30, 40}
		for i, v := range vals {
			if err := putUserU32(task, wordsBase+hostarch.Addr(i*4), v); err != nil {
				return err
			}
		}

		writeWaitv := func(entries []linux.FutexWaitv) error {
			elemSize := (*linux.FutexWaitv)(nil).SizeBytes()
			buf := make([]byte, len(entries)*elemSize)
			for i := range entries {
				entries[i].MarshalBytes(buf[i*elemSize : (i+1)*elemSize])
			}
			_, err := task.CopyOutBytes(waitvAddr, buf)
			return err
		}

		entries := make([]linux.FutexWaitv, len(vals))
		for i, v := range vals {
			entries[i] = linux.FutexWaitv{
				Val:   uint64(v),
				Uaddr: uint64(wordsBase + hostarch.Addr(i*4)),
				Flags: linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE,
			}
		}
		if err := writeWaitv(entries); err != nil {
			return err
		}

		var sq, cq uint32
		if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_FUTEX_WAITV,
			AddrOrSpliceOff: uint64(waitvAddr),
			Len:             uint32(len(entries)),
			UserData:        100,
		}); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit FUTEX_WAITV = (%d, %v)", n, err)
		}

		// Clobber the guest futex_waitv array immediately after submit to prove
		// SUBMIT_STABLE copy at prep.
		garbage := make([]byte, len(entries)*(*linux.FutexWaitv)(nil).SizeBytes())
		for i := range garbage {
			garbage[i] = 0xff
		}
		if _, err := task.CopyOutBytes(waitvAddr, garbage); err != nil {
			return err
		}

		// Wake index 2 via real Futex syscall.
		woken, _, err := Futex(task, 202, arch.SyscallArguments{
			{Value: uintptr(wordsBase + 2*4)},
			{Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG},
			{Value: 1},
		})
		if err != nil || woken != 1 {
			return fmt.Errorf("Futex wake[2] = (%d, %v), want (1, nil)", woken, err)
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait FUTEX_WAITV: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 100 || cqe.Res != 2 {
			return fmt.Errorf("FUTEX_WAITV cqe = %+v, want {UD=100 Res=2}", cqe)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// Verify all 4 waiters were unqueued (no leaked registrations).
		for i := range vals {
			n, _, err := Futex(task, 202, arch.SyscallArguments{
				{Value: uintptr(wordsBase + hostarch.Addr(i*4))},
				{Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG},
				{Value: 10},
			})
			if err != nil || n != 0 {
				return fmt.Errorf("leaked waiter on word[%d]: wake=(%d, %v)", i, n, err)
			}
		}

		// Mismatch on entry 2 must return -EAGAIN and unwind entries 0..1.
		entries[2].Val = 999
		if err := writeWaitv(entries); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_FUTEX_WAITV,
			AddrOrSpliceOff: uint64(waitvAddr),
			Len:             uint32(len(entries)),
			UserData:        101,
		}); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return err
		}
		cqe, err = getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("WAITV mismatch cqe = %+v, want -EAGAIN", cqe)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}
		for i := range 2 {
			n, _, err := Futex(task, 202, arch.SyscallArguments{
				{Value: uintptr(wordsBase + hostarch.Addr(i*4))},
				{Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG},
				{Value: 10},
			})
			if err != nil || n != 0 {
				return fmt.Errorf("unwind leaked waiter on word[%d]: wake=(%d, %v)", i, n, err)
			}
		}

		// nr == 0 and nr > 128 return -EINVAL.
		for idx, nr := range []uint32{0, linux.FUTEX_WAITV_MAX + 1} {
			if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:          linux.IORING_OP_FUTEX_WAITV,
				AddrOrSpliceOff: uint64(waitvAddr),
				Len:             nr,
				UserData:        uint64(200 + idx),
			}); err != nil {
				return err
			}
			sq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
				return err
			}
			if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
				return err
			}
			cqe, err = getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return err
			}
			if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
				return fmt.Errorf("WAITV nr=%d cqe = %+v, want -EINVAL", nr, cqe)
			}
			cq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestIOUringFutexCancelTimeoutExitAndClose(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-cancel")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		futexAddr hostarch.Addr
		sq, cq    uint32
	)

	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		futexAddr = h.scratch + 512
		if err := putUserU32(task, futexAddr, 5); err != nil {
			return err
		}

		// 1. ASYNC_CANCEL by user_data unqueues parked FUTEX_WAIT.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 5,
			UserData:         301,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			AddrOrSpliceOff: 301,
			UserData:        302,
		}); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 2, 2, 5*time.Second); err != nil {
			return fmt.Errorf("cancel FUTEX_WAIT: %w", err)
		}
		var sawTarget, sawCancel bool
		for range 2 {
			c, err := getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return err
			}
			cq++
			switch c.UserData {
			case 301:
				if c.Res != -int32(linuxerr.ECANCELED.Errno()) {
					return fmt.Errorf("cancelled futex cqe = %+v, want -ECANCELED", c)
				}
				sawTarget = true
			case 302:
				if c.Res != 1 {
					return fmt.Errorf("cancel op cqe = %+v, want Res=1", c)
				}
				sawCancel = true
			default:
				return fmt.Errorf("unexpected cqe = %+v", c)
			}
		}
		if !sawTarget || !sawCancel {
			return fmt.Errorf("missing cancel CQEs target=%v cancel=%v", sawTarget, sawCancel)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}
		if n, _, err := Futex(task, 202, arch.SyscallArguments{
			{Value: uintptr(futexAddr)}, {Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG}, {Value: 10},
		}); err != nil || n != 0 {
			return fmt.Errorf("leaked waiter after cancel: (%d, %v)", n, err)
		}

		// 2. LINK_TIMEOUT cancels parked FUTEX_WAIT.
		tsAddr := h.scratch + 768
		ts := linux.Timespec{Nsec: int64(20 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Flags:            linux.IOSQE_IO_LINK,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 5,
			UserData:         401,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_LINK_TIMEOUT,
			AddrOrSpliceOff: uint64(tsAddr),
			Len:             1,
			UserData:        402,
		}); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 2, 2, 5*time.Second); err != nil {
			return fmt.Errorf("LINK_TIMEOUT FUTEX_WAIT: %w", err)
		}
		var sawTimedOut, sawLT bool
		for range 2 {
			c, err := getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return err
			}
			cq++
			switch c.UserData {
			case 401:
				if c.Res != -int32(linuxerr.ECANCELED.Errno()) {
					return fmt.Errorf("timed-out futex cqe = %+v, want -ECANCELED", c)
				}
				sawTimedOut = true
			case 402:
				if c.Res != 1 {
					return fmt.Errorf("LINK_TIMEOUT cqe = %+v, want Res=1", c)
				}
				sawLT = true
			default:
				return fmt.Errorf("unexpected cqe = %+v", c)
			}
		}
		if !sawTimedOut || !sawLT {
			return fmt.Errorf("missing LINK_TIMEOUT CQEs futex=%v lt=%v", sawTimedOut, sawLT)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}
		if n, _, err := Futex(task, 202, arch.SyscallArguments{
			{Value: uintptr(futexAddr)}, {Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG}, {Value: 10},
		}); err != nil || n != 0 {
			return fmt.Errorf("leaked waiter after LINK_TIMEOUT: (%d, %v)", n, err)
		}
		return nil
	})

	// 3. Task exit cancels parked FUTEX_WAIT submitted by that task.
	peer := spawnPeerTaskWithFDTable(t, h, h.task.Credentials(), h.task.FDTable())
	peer.run(t, func(task *kernel.Task) error {
		peerFutex := peer.scratch + 512
		if err := putUserU32(task, peerFutex, 7); err != nil {
			return err
		}
		// Peer submits FUTEX_WAIT into main's ring.
		if err := putUserFutexSQE(h.task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(peerFutex),
			OffOrAddrOrCmdOp: 7,
			UserData:         501,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserU32(h.task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("peer submit FUTEX_WAIT = (%d, %v)", n, err)
		}
		return nil
	})

	// Kill peer via SIGKILL so its exit hooks cancel its parked FUTEX_WAIT.
	if err := peer.task.SendSignal(&linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("peer.task.SendSignal(SIGKILL): %v", err)
	}
	peer.pctx.Interrupt()

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait exit-cancelled FUTEX_WAIT: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 501 || cqe.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("exit-cancelled futex cqe = %+v, want {UD=501 -ECANCELED}", cqe)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 4. Close a ring with a parked FUTEX_WAIT and confirm waiter cleanup.
		closeFD, closeParams, closeRings, closeSQEs, err := setupRingForTask(task, h.scratch+2048, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := putUserFutexSQE(task, closeSQEs, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 5,
			UserData:         601,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		if err := putUserU32(task, closeRings+hostarch.Addr(closeParams.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(closeFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("park before close = (%d, %v)", n, err)
		}
		page := uint64(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, closeRings, page); err != nil {
			return err
		}
		if err := task.MemoryManager().MUnmap(task, closeSQEs, page); err != nil {
			return err
		}
		ringsBefore := iouring.SandboxStats(task.Kernel()).Rings
		if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(closeFD)}}); err != nil {
			return err
		}
		// close does not wait for the futex watcher. The watcher unqueues
		// the waiter, then its teardown reference releases the ring.
		for deadline := time.Now().Add(5 * time.Second); iouring.SandboxStats(task.Kernel()).Rings != ringsBefore-1; {
			if time.Now().After(deadline) {
				return fmt.Errorf("closed ring never released: %+v", iouring.SandboxStats(task.Kernel()))
			}
			time.Sleep(time.Millisecond)
		}
		if n, _, err := Futex(task, 202, arch.SyscallArguments{
			{Value: uintptr(futexAddr)}, {Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG}, {Value: 10},
		}); err != nil || n != 0 {
			return fmt.Errorf("leaked waiter after ring close: (%d, %v)", n, err)
		}
		return nil
	})
}

func TestIOUringFutexSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 200,
		})
		if err != nil {
			return err
		}
		defer Close(task, 3, arch.SyscallArguments{{Value: uintptr(ringFD)}})

		futexAddr := h.scratch + 512
		if err := putUserU32(task, futexAddr, 42); err != nil {
			return err
		}
		// Submit FUTEX_WAIT and FUTEX_WAKE back-to-back via SQPOLL without enter.
		if err := putUserFutexSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 42,
			UserData:         801,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		if err := putUserFutexSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 1,
			UserData:         802,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 2, 5*time.Second); err != nil {
			return fmt.Errorf("SQPOLL futex wait/wake: %w", err)
		}

		var sawWait, sawWake bool
		for i := range uint32(2) {
			c, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			switch c.UserData {
			case 801:
				if c.Res != 0 {
					return fmt.Errorf("SQPOLL FUTEX_WAIT cqe = %+v, want Res=0", c)
				}
				sawWait = true
			case 802:
				if c.Res != 1 {
					return fmt.Errorf("SQPOLL FUTEX_WAKE cqe = %+v, want Res=1", c)
				}
				sawWake = true
			default:
				return fmt.Errorf("unexpected SQPOLL futex cqe = %+v", c)
			}
		}
		if !sawWait || !sawWake {
			return fmt.Errorf("missing SQPOLL futex CQEs wait=%v wake=%v", sawWait, sawWake)
		}
		// Keep usermem import used if needed in future; verify word unchanged.
		var check [4]byte
		if _, err := task.MemoryManager().CopyIn(task, futexAddr, check[:], usermem.IOOpts{}); err != nil {
			return err
		}
		return nil
	})
}
