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
	"errors"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringChildExitAfterSubmitterExit arms a request on an
// IORING_SETUP_DEFER_TASKRUN ring, ends its submitter, and then ends a child.
// The child exit notifies the request under the TaskSet mutex, so the wake must
// not take that mutex again.
func TestIOUringChildExitAfterSubmitterExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		// groupExit ends the last thread of the process instead of closing the
		// ring. WAITID pins its address space and descriptor table.
		groupExit bool
		op        func(task *kernel.Task, pid int32, scratch hostarch.Addr) (rawIOUringSQE, error)
	}{
		{name: "WAITID", op: waitidOnChild},
		{name: "WAITID/GroupExit", groupExit: true, op: waitidOnChild},
		{name: "EPOLL_WAIT", op: epollWaitOnPIDFD},
		{name: "EPOLL_WAIT/GroupExit", groupExit: true, op: epollWaitOnPIDFD},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-exited-submitter-event")
			var (
				r   *taskRingHelper
				pid int32
			)
			runExitingSibling(t, h, func(task *kernel.Task) error {
				var err error
				if pid, err = forkWaitChild(task); err != nil {
					return err
				}
				if r, err = newTaskRingHelper(task, h.scratch, 8, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN); err != nil {
					return err
				}
				sqe, err := tc.op(task, pid, h.scratch+1024)
				if err != nil {
					return err
				}
				return armWaitOp(r, sqe)
			})

			child := h.task.PIDNamespace().TaskWithID(kernel.ThreadID(pid)).ThreadGroup()
			// A panic on the test goroutine would run the teardown of h, which
			// needs the same mutex and hangs.
			guard := time.AfterFunc(10*time.Second, func() { panic("the child exit deadlocked on the TaskSet mutex") })
			if err := h.k.SendExternalSignalThreadGroup(child, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
				t.Fatalf("SIGKILL: %v", err)
			}
			child.WaitExited()
			h.task.ThreadGroup().Count()
			guard.Stop()

			h.run(t, func(task *kernel.Task) error {
				// The submitter is gone, so the woken request stays parked.
				r.task = task
				return expectNoWaitOpCQE(r)
			})
			if st := iouring.SandboxStats(h.k); st.Inflight != 1 || st.Rings != 1 {
				t.Fatalf("after the wake: inflight = %d, rings = %d, want 1 and 1", st.Inflight, st.Rings)
			}
			if tc.groupExit {
				h.k.Kill(linux.WaitStatusExit(0))
				h.k.WaitExited()
				expectNoRequests(t, h.k)
				return
			}
			h.run(t, func(task *kernel.Task) error {
				if err := closeRing(r); err != nil {
					return err
				}
				if err := waitNoRings(task.Kernel()); err != nil {
					return err
				}
				return waitChildBySyscall(task, pid)
			})
		})
	}
}

// expectNoRequests waits until no request and no ring is left in k.
func expectNoRequests(t *testing.T, k *kernel.Kernel) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(k)
		if st.Inflight == 0 && st.Rings == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the group exit: inflight = %d, rings = %d, want 0 and 0", st.Inflight, st.Rings)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringSubmitterExitCancelsChainWithFutexWait links a FUTEX_WAIT behind a
// POLL_ADD on a DEFER_TASKRUN ring. A futex wait is tracked, so the exit of the
// submitter cancels the chain, although a POLL_ADD alone stays parked.
func TestIOUringSubmitterExitCancelsChainWithFutexWait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exited-submitter-chain")
	word := h.scratch + 800
	var r *taskRingHelper
	runExitingSibling(t, h, func(task *kernel.Task) error {
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		pidFD, err := openPIDFD(task, pid, 0)
		if err != nil {
			return err
		}
		if err := putUserU32(task, word, 7); err != nil {
			return err
		}
		if r, err = newTaskRingHelper(task, h.scratch, 8, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN); err != nil {
			return err
		}
		return r.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_IO_LINK, fd: pidFD, opFlags: linux.POLLIN, userData: 1},
			futexWaitOp(word, 7, 2),
		})
	})
	canceled := cqeErrno(linuxerr.ECANCELED)
	h.run(t, func(task *kernel.Task) error {
		r.task = task
		return errors.Join(expectPostedCQEs(r, map[uint64]int32{1: canceled, 2: canceled}), closeRing(r))
	})
}

// waitidOnChild returns a WAITID for the exit of pid.
func waitidOnChild(_ *kernel.Task, pid int32, _ hostarch.Addr) (rawIOUringSQE, error) {
	return rawIOUringSQE{opcode: linux.IORING_OP_WAITID, fd: pid, length: linux.P_PID, spliceFD: linux.WEXITED, userData: 1}, nil
}

// epollWaitOnPIDFD returns an EPOLL_WAIT for an epoll instance that watches a
// pidfd of pid. It uses the memory at scratch.
func epollWaitOnPIDFD(task *kernel.Task, pid int32, scratch hostarch.Addr) (rawIOUringSQE, error) {
	pidFD, err := openPIDFD(task, pid, 0)
	if err != nil {
		return rawIOUringSQE{}, err
	}
	epFD, _, err := EpollCreate1(task, 0, arch.SyscallArguments{})
	if err != nil {
		return rawIOUringSQE{}, fmt.Errorf("epoll_create1: %w", err)
	}
	ev := linux.EpollEvent{Events: linux.EPOLLIN}
	if _, err := ev.CopyOut(task, scratch); err != nil {
		return rawIOUringSQE{}, err
	}
	if _, _, err := EpollCtl(task, 0, arch.SyscallArguments{
		{Value: epFD}, {Value: linux.EPOLL_CTL_ADD}, {Value: uintptr(pidFD)}, {Value: uintptr(scratch)},
	}); err != nil {
		return rawIOUringSQE{}, fmt.Errorf("epoll_ctl: %w", err)
	}
	return rawIOUringSQE{opcode: linux.IORING_OP_EPOLL_WAIT, fd: int32(epFD), addr: uint64(scratch), length: 1, userData: 1}, nil
}
