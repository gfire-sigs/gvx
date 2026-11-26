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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func putUserWaitidSQE(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, options uint32) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	hostarch.ByteOrder.PutUint32(buf[44:48], options)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

func forkTestChild(task *kernel.Task) (int32, *ioUringTestPlatformContext, error) {
	plat := task.Kernel().Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	before := len(plat.contexts)
	plat.mu.Unlock()

	ntid, _, err := Fork(task, 57, arch.SyscallArguments{})
	if err != nil {
		return 0, nil, fmt.Errorf("Fork: %w", err)
	}
	plat.mu.Lock()
	var childPctx *ioUringTestPlatformContext
	if len(plat.contexts) > before {
		childPctx = plat.contexts[len(plat.contexts)-1]
	}
	plat.mu.Unlock()
	return int32(ntid), childPctx, nil
}

func readUserSigInfo(task *kernel.Task, addr hostarch.Addr) (linux.SignalInfo, error) {
	var si linux.SignalInfo
	buf := make([]byte, si.SizeBytes())
	if _, err := task.CopyInBytes(addr, buf); err != nil {
		return si, err
	}
	si.UnmarshalBytes(buf)
	return si, nil
}

func TestIOUringWaitidExitStoppedContinuedAndNowait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-states")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		childPID  int32
		childPctx *ioUringTestPlatformContext
		sigAddr   hostarch.Addr
		sq, cq    uint32
	)

	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		sigAddr = h.scratch + 512

		childPID, childPctx, err = forkTestChild(task)
		if err != nil {
			return err
		}

		// 1. WNOHANG while child is running returns 0 with zeroed siginfo.
		var sentinel [128]byte
		for i := range sentinel {
			sentinel[i] = 0x5a
		}
		if _, err := task.CopyOutBytes(sigAddr, sentinel[:]); err != nil {
			return err
		}
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         1,
		}, linux.WEXITED|linux.WNOHANG); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return fmt.Errorf("WAITID WNOHANG: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 1 || cqe.Res != 0 {
			return fmt.Errorf("WNOHANG cqe = %+v, want {UD=1 Res=0}", cqe)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.Signo != 0 || si.PID() != 0 {
			return fmt.Errorf("WNOHANG siginfo = {Signo=%d PID=%d}, want zeroed", si.Signo, si.PID())
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 2. Arm WAITID(WSTOPPED), deliver SIGSTOP to child.
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         2,
		}, linux.WSTOPPED); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm WSTOPPED = (%d, %v)", n, err)
		}
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGSTOP)},
		}); err != nil {
			return fmt.Errorf("Kill(SIGSTOP): %w", err)
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait WSTOPPED: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 2 || cqe.Res != 0 {
			return fmt.Errorf("WSTOPPED cqe = %+v, want {UD=2 Res=0}", cqe)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.Signo != int32(linux.SIGCHLD) || si.Code != linux.CLD_STOPPED || si.PID() != childPID || si.Status() != int32(linux.SIGSTOP) {
			return fmt.Errorf("WSTOPPED siginfo = {Signo=%d Code=%d PID=%d Status=%d}, want SIGCHLD/CLD_STOPPED/%d/SIGSTOP", si.Signo, si.Code, si.PID(), si.Status(), childPID)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 3. Arm WAITID(WCONTINUED), deliver SIGCONT to child.
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         3,
		}, linux.WCONTINUED); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm WCONTINUED = (%d, %v)", n, err)
		}
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGCONT)},
		}); err != nil {
			return fmt.Errorf("Kill(SIGCONT): %w", err)
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait WCONTINUED: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 3 || cqe.Res != 0 {
			return fmt.Errorf("WCONTINUED cqe = %+v, want {UD=3 Res=0}", cqe)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.Signo != int32(linux.SIGCHLD) || si.Code != linux.CLD_CONTINUED || si.PID() != childPID || si.Status() != int32(linux.SIGCONT) {
			return fmt.Errorf("WCONTINUED siginfo = {Signo=%d Code=%d PID=%d Status=%d}", si.Signo, si.Code, si.PID(), si.Status())
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 4. Arm WAITID(WEXITED | WNOWAIT), terminate child with SIGKILL.
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         4,
		}, linux.WEXITED|linux.WNOWAIT); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm WEXITED|WNOWAIT = (%d, %v)", n, err)
		}
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGKILL)},
		}); err != nil {
			return fmt.Errorf("Kill(SIGKILL): %w", err)
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait WEXITED|WNOWAIT: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 4 || cqe.Res != 0 {
			return fmt.Errorf("WNOWAIT cqe = %+v, want {UD=4 Res=0}", cqe)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.Signo != int32(linux.SIGCHLD) || si.Code != linux.CLD_KILLED || si.PID() != childPID || si.Status() != int32(linux.SIGKILL) {
			return fmt.Errorf("WNOWAIT siginfo = {Signo=%d Code=%d PID=%d Status=%d}", si.Signo, si.Code, si.PID(), si.Status())
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 5. Consume the zombie with WEXITED (without WNOWAIT).
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         5,
		}, linux.WEXITED); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return fmt.Errorf("consume WEXITED: %w", err)
		}
		cqe, err = getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 5 || cqe.Res != 0 {
			return fmt.Errorf("consume WEXITED cqe = %+v, want Res=0", cqe)
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// 6. Reaped child now returns -ECHILD.
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_WAITID,
			Fd:       childPID,
			Len:      linux.P_PID,
			UserData: 6,
		}, linux.WEXITED); err != nil {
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
		if cqe.Res != -int32(linuxerr.ECHILD.Errno()) {
			return fmt.Errorf("reaped WAITID cqe = %+v, want -ECHILD", cqe)
		}
		return nil
	})
}

func TestIOUringWaitidPIDFDAndValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-pidfd")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		childPID  int32
		childPctx *ioUringTestPlatformContext
		sigAddr   hostarch.Addr
		sq, cq    uint32
	)

	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		sigAddr = h.scratch + 512

		// Validation errors before forking any child.
		regFD, err := createTaskRegularFD(task, "/not-a-pidfd", nil)
		if err != nil {
			return err
		}
		errCases := []struct {
			name    string
			sqe     linux.IOUringSqe
			options uint32
			want    int32
		}{
			{
				name:    "FIXED_FILE rejected",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Flags: linux.IOSQE_FIXED_FILE, Len: linux.P_ALL, UserData: 10},
				options: linux.WEXITED,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "zero options rejected",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Len: linux.P_ALL, UserData: 11},
				options: 0,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "invalid idtype",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Len: 99, UserData: 12},
				options: linux.WEXITED,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "P_PID <= 0",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Fd: 0, Len: linux.P_PID, UserData: 13},
				options: linux.WEXITED,
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "WCLONE|WALL rejected",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Len: linux.P_ALL, UserData: 14},
				options: uint32(linux.WEXITED) | uint32(linux.WCLONE) | uint32(linux.WALL),
				want:    -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "non-pidfd for P_PIDFD",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Fd: regFD, Len: linux.P_PIDFD, UserData: 15},
				options: linux.WEXITED,
				want:    -int32(linuxerr.EBADF.Errno()),
			},
			{
				name:    "P_ALL with no children",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_WAITID, Len: linux.P_ALL, UserData: 16},
				options: linux.WEXITED,
				want:    -int32(linuxerr.ECHILD.Errno()),
			},
		}
		for _, tc := range errCases {
			if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), tc.sqe, tc.options); err != nil {
				return err
			}
			sq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
				return err
			}
			if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
			if err != nil {
				return err
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
			cq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
				return err
			}
		}

		// Fork child and test P_PIDFD (nonblock -> EAGAIN; blocking -> completes on exit).
		childPID, childPctx, err = forkTestChild(task)
		if err != nil {
			return err
		}
		nbPIDFD, _, err := PIDFDOpen(task, 434, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: linux.PIDFD_NONBLOCK},
		})
		if err != nil {
			return fmt.Errorf("PIDFDOpen(NONBLOCK): %w", err)
		}
		blkPIDFD, _, err := PIDFDOpen(task, 434, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: 0},
		})
		if err != nil {
			return fmt.Errorf("PIDFDOpen(blocking): %w", err)
		}

		// Nonblocking pidfd maps to WNOHANG (Linux kernel/exit.c:kernel_waitid):
		// zero *infop and return 0 immediately while child is still running.
		sentinel := make([]byte, (*linux.SignalInfo)(nil).SizeBytes())
		for i := range sentinel {
			sentinel[i] = 0x5a
		}
		if _, err := task.CopyOutBytes(sigAddr, sentinel); err != nil {
			return err
		}
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               int32(nbPIDFD),
			Len:              linux.P_PIDFD,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         20,
		}, linux.WEXITED); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 1, 1, 5*time.Second); err != nil {
			return err
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.Res != 0 {
			return fmt.Errorf("nonblock P_PIDFD cqe = %+v, want Res=0", cqe)
		}
		gotSI := make([]byte, (*linux.SignalInfo)(nil).SizeBytes())
		if _, err := task.CopyInBytes(sigAddr, gotSI); err != nil {
			return err
		}
		for i, b := range gotSI {
			if b != 0 {
				return fmt.Errorf("nonblock P_PIDFD siginfo[%d] = 0x%x, want 0", i, b)
			}
		}
		cq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
			return err
		}

		// Blocking pidfd arms and completes when child exits.
		if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               int32(blkPIDFD),
			Len:              linux.P_PIDFD,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         21,
		}, linux.WEXITED); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm P_PIDFD = (%d, %v)", n, err)
		}
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGKILL)},
		}); err != nil {
			return err
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait P_PIDFD: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, cq)
		if err != nil {
			return err
		}
		if cqe.UserData != 21 || cqe.Res != 0 {
			return fmt.Errorf("P_PIDFD cqe = %+v, want {UD=21 Res=0}", cqe)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.PID() != childPID || si.Code != linux.CLD_KILLED {
			return fmt.Errorf("P_PIDFD siginfo = {PID=%d Code=%d}, want {%d CLD_KILLED}", si.PID(), si.Code, childPID)
		}
		return nil
	})
}

func TestIOUringWaitidCancelCloseAndSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-cancel-sqpoll")
	var (
		sqFD      int32
		sqParams  linux.IOUringParams
		sqRings   hostarch.Addr
		sqSQEs    hostarch.Addr
		childPID  int32
		childPctx *ioUringTestPlatformContext
		sigAddr   hostarch.Addr
	)

	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		sigAddr = h.scratch + 512

		childPID, childPctx, err = forkTestChild(task)
		if err != nil {
			return err
		}

		// 1. Arm WAITID and cancel via ASYNC_CANCEL by user_data.
		if err := putUserWaitidSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         701,
		}, linux.WEXITED); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			AddrOrSpliceOff: 701,
			UserData:        702,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch+1024, 2, 2, 5*time.Second); err != nil {
			return fmt.Errorf("cancel WAITID: %w", err)
		}
		var sawTarget, sawCancel bool
		for i := range uint32(2) {
			c, err := getUserCQEByMask(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			switch c.UserData {
			case 701:
				if c.Res != -int32(linuxerr.ECANCELED.Errno()) {
					return fmt.Errorf("cancelled WAITID cqe = %+v, want -ECANCELED", c)
				}
				sawTarget = true
			case 702:
				if c.Res != 0 {
					return fmt.Errorf("cancel cqe = %+v, want Res=0", c)
				}
				sawCancel = true
			default:
				return fmt.Errorf("unexpected cqe = %+v", c)
			}
		}
		if !sawTarget || !sawCancel {
			return fmt.Errorf("missing cancel CQEs target=%v cancel=%v", sawTarget, sawCancel)
		}

		// 2. Arm WAITID on a second ring and close it while armed.
		closeFD, closeParams, closeRings, closeSQEs, err := setupRingForTask(task, h.scratch+1536, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := putUserWaitidSQE(task, closeSQEs, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         703,
		}, linux.WEXITED); err != nil {
			return err
		}
		if err := putUserU32(task, closeRings+hostarch.Addr(closeParams.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(closeFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm WAITID before close = (%d, %v)", n, err)
		}
		page := uint64(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, closeRings, page); err != nil {
			return err
		}
		if err := task.MemoryManager().MUnmap(task, closeSQEs, page); err != nil {
			return err
		}
		if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(closeFD)}}); err != nil {
			return err
		}

		// 3. Submit WAITID via SQPOLL, then kill child and observe completion.
		sqFD, sqParams, sqRings, sqSQEs, err = setupSQPollRingForTask(task, h.scratch+2048, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 200,
		})
		if err != nil {
			return err
		}
		if err := putUserWaitidSQE(task, sqSQEs, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigAddr),
			UserData:         704,
		}, linux.WEXITED); err != nil {
			return err
		}
		if err := putUserU32(task, sqRings+hostarch.Addr(sqParams.SqOff.Tail), 1); err != nil {
			return err
		}
		return nil
	})

	// Return from h.run so task work from SQPOLL can arm WAITID on h.task,
	// then kill child so child exits and re-triggers task work.
	h.run(t, func(task *kernel.Task) error {
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGKILL)},
		}); err != nil {
			return err
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		return nil
	})

	// Poll until SQPOLL task-bound WAITID posts CQE (interrupting h.task so
	// task work drains cleanly on the mock platform).
	deadline := time.Now().Add(5 * time.Second)
	for {
		var done bool
		h.run(t, func(task *kernel.Task) error {
			tail, err := sqPollGetUserU32(task, sqRings+hostarch.Addr(sqParams.CqOff.Tail))
			if err != nil {
				return err
			}
			if tail >= 1 {
				cqe, err := sqPollGetUserCQE(task, sqRings, sqParams, 0)
				if err != nil {
					return err
				}
				if cqe.UserData != 704 || cqe.Res != 0 {
					return fmt.Errorf("SQPOLL WAITID cqe = %+v, want {UD=704 Res=0}", cqe)
				}
				si, err := readUserSigInfo(task, sigAddr)
				if err != nil {
					return err
				}
				if si.PID() != childPID || si.Code != linux.CLD_KILLED {
					return fmt.Errorf("SQPOLL WAITID siginfo = {PID=%d Code=%d}", si.PID(), si.Code)
				}
				_, _, _ = Close(task, 3, arch.SyscallArguments{{Value: uintptr(sqFD)}})
				done = true
			}
			return nil
		})
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for SQPOLL WAITID completion")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
