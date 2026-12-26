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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// syncCancelBySyscall runs IORING_REGISTER_SYNC_CANCEL on r without a timeout.
func syncCancelBySyscall(r *taskRingHelper, regAddr hostarch.Addr, userData uint64, flags uint32) (int, error) {
	reg := linux.IOUringSyncCancelReg{Addr: userData, Flags: flags, Timeout: linux.Timespec{Sec: -1, Nsec: -1}}
	buf := make([]byte, 64)
	reg.MarshalBytes(buf)
	if _, err := r.task.CopyOutBytes(regAddr, buf); err != nil {
		return 0, err
	}
	n, _, err := ioUringRegisterXplat(r.task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(regAddr)}, {Value: 1},
	})
	if err != nil {
		return 0, fmt.Errorf("IORING_REGISTER_SYNC_CANCEL: %w", err)
	}
	return int(n), nil
}

// TestIOUringLinkTimeoutCancelReturnByOpcode verifies that a cancelled
// FUTEX_WAIT reports 1. Linux io_futex_cancel returns the number of cancelled
// requests, and LINK_TIMEOUT posts that number instead of -ETIME.
func TestIOUringLinkTimeoutCancelReturnByOpcode(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ltimeout-cancel-ret")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		word, tsAddr := h.scratch+0x400, h.scratch+0x420
		if err := putUserU32(task, word, 0); err != nil {
			return err
		}
		ts := linux.Timespec{Nsec: int64(15 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		canceled := cqeErrno(linuxerr.ECANCELED)
		wait := withSQE(futexWaitOp(word, 0, 1), func(s *rawIOUringSQE) { s.flags = linux.IOSQE_IO_LINK })
		timeout := rawIOUringSQE{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 2}
		if err := submitWaitOps(r, map[uint64]int32{1: canceled, 2: 1}, wait, timeout); err != nil {
			return fmt.Errorf("LINK_TIMEOUT: %w", err)
		}

		if err := armWaitOp(r, futexWaitOp(word, 0, 3)); err != nil {
			return err
		}
		n, err := syncCancelBySyscall(r, h.scratch+0x500, 3, 0)
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("sync cancel of FUTEX_WAIT = %d, want 1", n)
		}
		return expectWaitOpCQEs(r, map[uint64]int32{3: canceled})
	})
}

// TestIOUringCancelAllReturnsTrueCountAcrossFutexWaitidAndWorker verifies that
// IORING_ASYNC_CANCEL_ALL returns the number of cancelled requests.
func TestIOUringCancelAllReturnsTrueCountAcrossFutexWaitidAndWorker(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-cancel-all-counts")
	h.run(t, func(task *kernel.Task) error {
		r, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		word := h.scratch + 512
		if err := putUserU32(task, word, 9); err != nil {
			return err
		}
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{name: "FUTEX_WAIT", sqe: futexWaitOp(word, 9, 1)},
			{name: "WAITID", sqe: rawIOUringSQE{opcode: linux.IORING_OP_WAITID, fd: pid, length: linux.P_PID, spliceFD: linux.WEXITED, userData: 1}},
			{name: "READ", sqe: rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_ASYNC, fd: rFD, addr: uint64(h.scratch + 960), length: 8, userData: 1}},
		} {
			if err := checkCancelAllCount(r, tc.sqe); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}

		if err := r.submitBatch([]rawIOUringSQE{futexWaitOp(word, 9, 1), futexWaitOp(word, 9, 1)}); err != nil {
			return err
		}
		n, err := syncCancelBySyscall(r, h.scratch+640, 1, linux.IORING_ASYNC_CANCEL_ALL)
		if err != nil {
			return err
		}
		if n != 2 {
			return fmt.Errorf("sync cancel of two FUTEX_WAIT = %d, want 2", n)
		}
		return nil
	})
}

// checkCancelAllCount submits sqe twice with the user_data 1 and verifies that
// one ASYNC_CANCEL with IORING_ASYNC_CANCEL_ALL cancels both.
func checkCancelAllCount(r *taskRingHelper, sqe rawIOUringSQE) error {
	all := withSQE(cancelOp(1, 2), func(s *rawIOUringSQE) { s.opFlags = linux.IORING_ASYNC_CANCEL_ALL })
	if err := r.submitBatch([]rawIOUringSQE{sqe, sqe, all}); err != nil {
		return err
	}
	cqes, err := r.waitN(3)
	if err != nil {
		return err
	}
	canceled := 0
	for _, cqe := range cqes {
		switch {
		case cqe.UserData == 1 && cqe.Res == cqeErrno(linuxerr.ECANCELED):
			canceled++
		case cqe.UserData == 2 && cqe.Res == 2:
		default:
			return fmt.Errorf("unexpected CQE %+v in %+v", cqe, cqes)
		}
	}
	if canceled != 2 {
		return fmt.Errorf("%d cancelled requests, want 2: %+v", canceled, cqes)
	}
	return nil
}

// TestIOUringTaskExitCancelsArmedWaitOps verifies that the exit of the
// submitter cancels its armed requests on a ring that another process holds.
func TestIOUringTaskExitCancelsArmedWaitOps(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exit-armed")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
	)
	peer.run(t, func(task *kernel.Task) error {
		r, err := newEpollOpRig(task, peer.scratch, 0)
		if err != nil {
			return err
		}
		if err := armExitWaitOps(r, peer.scratch+800, peer.scratch+832); err != nil {
			return err
		}
		ringFile, params = task.GetFile(r.ringFD), r.params
		return nil
	})
	var r *taskRingHelper
	h.run(t, func(task *kernel.Task) error {
		var err error
		r, err = adoptRingFile(task, ringFile, params)
		return err
	})

	killPeer(t, peer)
	h.run(t, func(*kernel.Task) error {
		canceled := cqeErrno(linuxerr.ECANCELED)
		return expectWaitOpCQEs(r, map[uint64]int32{1: canceled, 2: canceled, 3: canceled, 4: canceled})
	})
}

// TestIOUringReleaseWithArmedWaitidAndDeferredMessage verifies that the close
// of a DEFER_TASKRUN ring drops an armed WAITID and a message that no task
// received yet.
func TestIOUringReleaseWithArmedWaitidAndDeferredMessage(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-release-armed")
	h.run(t, func(task *kernel.Task) error {
		// The child must not inherit the ring.
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		r, err := newTaskRingHelper(task, h.scratch, 4, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN)
		if err != nil {
			return err
		}
		if err := armWaitOp(r, rawIOUringSQE{opcode: linux.IORING_OP_WAITID, fd: pid, length: linux.P_PID, spliceFD: linux.WEXITED, userData: 1}); err != nil {
			return err
		}
		msg := msgDataOp(r.ringFD, 0x7777, 99, 0).marshal()
		msgAddr := h.scratch + 1500
		if _, err := task.CopyOutBytes(msgAddr, msg[:]); err != nil {
			return err
		}
		if err := registerIOUringOp(task, -1, linux.IORING_REGISTER_SEND_MSG_RING, msgAddr, 1); err != nil {
			return fmt.Errorf("IORING_REGISTER_SEND_MSG_RING: %w", err)
		}
		if err := expectNoWaitOpCQE(r); err != nil {
			return err
		}
		if err := closeRing(r); err != nil {
			return err
		}
		if err := waitNoRings(task.Kernel()); err != nil {
			return err
		}
		if err := signalWaitChild(task, pid, linux.SIGKILL); err != nil {
			return err
		}
		return waitChildBySyscall(task, pid)
	})
}
