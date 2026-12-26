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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringChildExitWakesPollOfExitedSubmitter covers a POLL_ADD on the
// pidfd of a child, armed on a DEFER_TASKRUN ring by a thread that then exits.
// The exit of the child notifies the poll with the TaskSet mutex held for
// writing. The notification must not take that mutex again, or every later
// fork, exit, and wait in the sandbox hangs. As in Linux, the request stays
// parked without a CQE while the thread group lives.
func TestIOUringChildExitWakesPollOfExitedSubmitter(t *testing.T) {
	for _, viaEpoll := range []bool{false, true} {
		t.Run(fmt.Sprintf("Epoll=%t", viaEpoll), func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-exit-notify")
			child, sib := forkChildAndSibling(t, h)
			runSiblingAndExit(t, h, sib, func(st *kernel.Task) error {
				return armChildExitPoll(st, h.scratch, child, viaEpoll)
			})

			if err := h.k.SendExternalSignalThreadGroup(child.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
				t.Fatalf("SIGKILL of the child: %v", err)
			}
			exited := make(chan error, 1)
			go func() {
				deadline := time.Now().Add(5 * time.Second)
				// Count takes the TaskSet mutex.
				for child.ExitState() < kernel.TaskExitZombie || h.task.ThreadGroup().Count() != 1 {
					if time.Now().After(deadline) {
						exited <- fmt.Errorf("child exit state = %v", child.ExitState())
						return
					}
					time.Sleep(time.Millisecond)
				}
				exited <- nil
			}()
			awaitTaskWorkResult(t, exited, "the child exit; the TaskSet mutex is deadlocked")

			if st := iouring.SandboxStats(h.k); st.Inflight != 1 {
				t.Fatalf("inflight requests = %d, want the parked POLL_ADD", st.Inflight)
			}
		})
	}
}

// TestIOUringWakeAfterSubmitterExitParksUntilGroupExit covers a READ that pins
// the address space of its thread group. A wake after the exit of the
// submitter leaves the READ parked while a sibling lives. The exit of the last
// thread cancels it, so the address space and the ring do not keep each other
// alive.
func TestIOUringWakeAfterSubmitterExitParksUntilGroupExit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exit-parked-read")
	_, sib := forkChildAndSibling(t, h)
	var pipeFDs [2]int32
	runSiblingAndExit(t, h, sib, func(st *kernel.Task) error {
		fdsAddr := h.scratch + 0x700
		if _, _, err := Pipe2(st, 0, arch.SyscallArguments{{Value: uintptr(fdsAddr)}, {Value: 0}}); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		if _, err := primitive.CopyInt32SliceIn(st, fdsAddr, pipeFDs[:]); err != nil {
			return err
		}
		return submitOnDeferRing(st, h.scratch, linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ, Fd: pipeFDs[0], AddrOrSpliceOff: uint64(h.scratch + 0x800), Len: 1, UserData: 1,
		}, 0)
	})

	h.run(t, func(task *kernel.Task) error {
		n, _, err := Write(task, 0, arch.SyscallArguments{{Value: uintptr(pipeFDs[1])}, {Value: uintptr(h.scratch)}, {Value: 1}})
		if err != nil || n != 1 {
			return fmt.Errorf("write to the pipe = (%d, %w), want 1 byte", n, err)
		}
		return nil
	})
	// A wrong cancel runs on another goroutine, so give it time to finish.
	time.Sleep(50 * time.Millisecond)
	if st := iouring.SandboxStats(h.k); st.Inflight != 1 || st.Rings != 1 {
		t.Fatalf("after the wake: inflight = %d, rings = %d, want 1 and 1", st.Inflight, st.Rings)
	}

	h.k.Kill(linux.WaitStatusExit(0))
	h.k.WaitExited()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if st.Inflight == 0 && st.Rings == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the group exit: inflight = %d, rings = %d, want 0 and 0", st.Inflight, st.Rings)
		}
		time.Sleep(time.Millisecond)
	}
}

// runSiblingAndExit runs fn on sib, the newest task of h, and then makes sib
// exit. It returns after the exit hooks of sib.
func runSiblingAndExit(t *testing.T, h *ioUringTaskHarness, sib *kernel.Task, fn func(*kernel.Task) error) {
	t.Helper()
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	sibContext := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	done := make(chan error, 1)
	sib.RegisterWork(ioUringTaskWork(func(st *kernel.Task) {
		err := fn(st)
		sibContext.exitSyscall.Store(true)
		done <- err
	}))
	sib.Interrupt()
	awaitTaskWorkResult(t, done, "the sibling to submit")
	sib.Interrupt()
	awaitSiblingExit(t, sib, h.task.ThreadGroup())
}

// forkChildAndSibling creates a child process and a second thread of h.task.
func forkChildAndSibling(t *testing.T, h *ioUringTaskHarness) (child, sib *kernel.Task) {
	t.Helper()
	h.run(t, func(task *kernel.Task) error {
		pid, _, err := Fork(task, 0, arch.SyscallArguments{})
		if err != nil {
			return err
		}
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return err
		}
		child = task.PIDNamespace().TaskWithID(kernel.ThreadID(pid))
		sib = task.PIDNamespace().TaskWithID(tid)
		return nil
	})
	return child, sib
}

// armChildExitPoll arms POLL_ADD on a pidfd of child, or on an epoll file that
// watches the pidfd, on a new DEFER_TASKRUN ring of task.
func armChildExitPoll(task *kernel.Task, scratch hostarch.Addr, child *kernel.Task, viaEpoll bool) error {
	fd, _, err := PIDFDOpen(task, 0, arch.SyscallArguments{{Value: uintptr(task.PIDNamespace().IDOfTask(child))}, {}})
	if err != nil {
		return fmt.Errorf("pidfd_open: %w", err)
	}
	if viaEpoll {
		epfd, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: 0}})
		if err != nil {
			return fmt.Errorf("epoll_create1: %w", err)
		}
		event := linux.EpollEvent{Events: linux.EPOLLIN}
		eventAddr := scratch + 0x700
		if _, err := event.CopyOut(task, eventAddr); err != nil {
			return err
		}
		if _, _, err := EpollCtl(task, 0, arch.SyscallArguments{
			{Value: epfd}, {Value: linux.EPOLL_CTL_ADD}, {Value: fd}, {Value: uintptr(eventAddr)},
		}); err != nil {
			return fmt.Errorf("epoll_ctl: %w", err)
		}
		fd = epfd
	}
	return submitOnDeferRing(task, scratch, linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: int32(fd), UserData: 1}, linux.POLLIN)
}

// submitOnDeferRing submits sqe on a new DEFER_TASKRUN ring of task.
func submitOnDeferRing(task *kernel.Task, scratch hostarch.Addr, sqe linux.IOUringSqe, opFlags uint32) error {
	const flags = linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 4, flags, 0)
	if err != nil {
		return err
	}
	r := &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	_, err = queueAndEnter(task, r, sqe, opFlags)
	return err
}
