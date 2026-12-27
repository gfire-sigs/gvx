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
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// waitidFill is the byte that waitidRig writes to the siginfo before each
// request.
const waitidFill = 0x5a

// waitidRig is a ring with a siginfo buffer.
type waitidRig struct {
	*taskRingHelper

	infoAddr hostarch.Addr
}

func newWaitidRig(task *kernel.Task, scratch hostarch.Addr) (*waitidRig, error) {
	ring, err := newTaskRingHelper(task, scratch, 16, 0)
	if err != nil {
		return nil, err
	}
	r := &waitidRig{taskRingHelper: ring, infoAddr: scratch + 512}
	return r, r.fillInfo()
}

func (r *waitidRig) fillInfo() error {
	_, err := r.task.CopyOutBytes(r.infoAddr, bytes.Repeat([]byte{waitidFill}, (*linux.SignalInfo)(nil).SizeBytes()))
	return err
}

func (r *waitidRig) op(idType uint32, id int32, options uint32, userData uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode:   linux.IORING_OP_WAITID,
		fd:       id,
		length:   idType,
		off:      uint64(r.infoAddr),
		spliceFD: int32(options),
		userData: userData,
	}
}

// expectInfo verifies the siginfo that WAITID wrote and that every byte
// outside of the fields of io_waitid_copy_si keeps its value. Then it fills the
// buffer again.
func (r *waitidRig) expectInfo(signo, code, pid, status int32) error {
	raw := make([]byte, (*linux.SignalInfo)(nil).SizeBytes())
	if _, err := r.task.CopyInBytes(r.infoAddr, raw); err != nil {
		return err
	}
	for i, b := range raw {
		written := i < 12 || i >= 16 && i < 28
		if !written && b != waitidFill {
			return fmt.Errorf("siginfo byte %d = %#x, want it unchanged", i, b)
		}
	}
	var si linux.SignalInfo
	si.UnmarshalBytes(raw)
	got := [6]int32{si.Signo, si.Errno, si.Code, si.PID(), si.UID(), si.Status()}
	if want := [6]int32{signo, 0, code, pid, 0, status}; got != want {
		return fmt.Errorf("siginfo {signo errno code pid uid status} = %v, want %v", got, want)
	}
	return r.fillInfo()
}

// expectChild verifies the siginfo of a state change of pid.
func (r *waitidRig) expectChild(code, pid, status int32) error {
	return r.expectInfo(int32(linux.SIGCHLD), code, pid, status)
}

// forkWaitChild forks a child of task that runs until a signal arrives.
func forkWaitChild(task *kernel.Task) (int32, error) {
	pid, _, err := Fork(task, 0, arch.SyscallArguments{})
	if err != nil {
		return 0, fmt.Errorf("fork: %w", err)
	}
	return int32(pid), nil
}

func signalWaitChild(task *kernel.Task, pid int32, sig linux.Signal) error {
	if _, _, err := Kill(task, 0, arch.SyscallArguments{{Value: uintptr(pid)}, {Value: uintptr(sig)}}); err != nil {
		return fmt.Errorf("kill(%d, %d): %w", pid, sig, err)
	}
	return nil
}

func openPIDFD(task *kernel.Task, pid int32, flags uintptr) (int32, error) {
	fd, _, err := PIDFDOpen(task, 0, arch.SyscallArguments{{Value: uintptr(pid)}, {Value: flags}})
	if err != nil {
		return -1, fmt.Errorf("pidfd_open(%d, %#x): %w", pid, flags, err)
	}
	return int32(fd), nil
}

func TestIOUringWaitidChildStates(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-states")
	h.run(t, func(task *kernel.Task) error {
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}

		// WNOHANG completes with zeroed fields while the child runs.
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: 0}, r.op(linux.P_PID, pid, linux.WEXITED|linux.WNOHANG, 1)); err != nil {
			return fmt.Errorf("WNOHANG: %w", err)
		}
		if err := r.expectInfo(0, 0, 0, 0); err != nil {
			return fmt.Errorf("WNOHANG: %w", err)
		}

		for _, tc := range []struct {
			name    string
			options uint32
			signal  linux.Signal
			code    int32
		}{
			{name: "WSTOPPED", options: linux.WSTOPPED, signal: linux.SIGSTOP, code: linux.CLD_STOPPED},
			{name: "WCONTINUED", options: linux.WCONTINUED, signal: linux.SIGCONT, code: linux.CLD_CONTINUED},
			{name: "WNOWAIT", options: linux.WEXITED | linux.WNOWAIT, signal: linux.SIGKILL, code: linux.CLD_KILLED},
		} {
			if err := armWaitOp(r.taskRingHelper, r.op(linux.P_PID, pid, tc.options, 2)); err != nil {
				return fmt.Errorf("arm %s: %w", tc.name, err)
			}
			if err := signalWaitChild(task, pid, tc.signal); err != nil {
				return err
			}
			if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{2: 0}); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if err := r.expectChild(tc.code, pid, int32(tc.signal)); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
		}

		// WNOWAIT left the zombie, so WEXITED still finds it.
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{3: 0}, r.op(linux.P_ALL, 0, linux.WEXITED, 3)); err != nil {
			return fmt.Errorf("WEXITED: %w", err)
		}
		if err := r.expectChild(linux.CLD_KILLED, pid, int32(linux.SIGKILL)); err != nil {
			return fmt.Errorf("WEXITED: %w", err)
		}

		// Linux writes the siginfo fields also if no child matches.
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{4: cqeErrno(linuxerr.ECHILD)}, r.op(linux.P_PID, pid, linux.WEXITED, 4)); err != nil {
			return fmt.Errorf("reaped child: %w", err)
		}
		return r.expectInfo(0, 0, 0, 0)
	})
}

// TestIOUringWaitidFields covers the checks of Linux v6.18 io_waitid_prep and
// the checks that kernel_waitid_prepare does at issue time.
func TestIOUringWaitidFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-fields")
	h.run(t, func(task *kernel.Task) error {
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/waitid-not-a-pidfd", nil)
		if err != nil {
			return err
		}
		opathFD, err := openOPathFD(task, "/waitid-opath")
		if err != nil {
			return err
		}
		einval, echild := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.ECHILD)
		all := r.op(linux.P_ALL, 0, linux.WEXITED, 0)
		return runWaitOpSteps(r.taskRingHelper, []waitOpStep{
			{name: "addr", sqe: withSQE(all, func(s *rawIOUringSQE) { s.addr = 1 }), want: einval, failsPrep: true},
			{name: "buf_index", sqe: withSQE(all, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: einval, failsPrep: true},
			{name: "addr3", sqe: withSQE(all, func(s *rawIOUringSQE) { s.addr3 = 1 }), want: einval, failsPrep: true},
			{name: "waitid_flags", sqe: withSQE(all, func(s *rawIOUringSQE) { s.opFlags = 1 }), want: einval, failsPrep: true},
			{name: "no child", sqe: all, want: echild},
			{name: "FIXED_FILE is ignored", sqe: withSQE(all, func(s *rawIOUringSQE) { s.flags = linux.IOSQE_FIXED_FILE }), want: echild},
			{name: "options 0", sqe: r.op(linux.P_ALL, 0, 0, 0), want: einval},
			{name: "WNOHANG alone", sqe: r.op(linux.P_ALL, 0, linux.WNOHANG, 0), want: einval},
			{name: "unknown option", sqe: r.op(linux.P_ALL, 0, linux.WEXITED|0x100, 0), want: einval},
			{name: "WCLONE and WALL", sqe: r.op(linux.P_ALL, 0, linux.WEXITED|linux.WCLONE|linux.WALL, 0), want: echild},
			{name: "unknown idtype", sqe: r.op(99, 0, linux.WEXITED, 0), want: einval},
			{name: "P_PID 0", sqe: r.op(linux.P_PID, 0, linux.WEXITED, 0), want: einval},
			{name: "P_PGID below 0", sqe: r.op(linux.P_PGID, -1, linux.WEXITED, 0), want: einval},
			{name: "P_PGID 0", sqe: r.op(linux.P_PGID, 0, linux.WEXITED, 0), want: echild},
			{name: "P_PIDFD below 0", sqe: r.op(linux.P_PIDFD, -1, linux.WEXITED, 0), want: einval},
			{name: "P_PIDFD without a file", sqe: r.op(linux.P_PIDFD, 9999, linux.WEXITED, 0), want: cqeErrno(linuxerr.EBADF)},
			{name: "P_PIDFD with a regular file", sqe: r.op(linux.P_PIDFD, regFD, linux.WEXITED, 0), want: cqeErrno(linuxerr.EBADF)},
			{name: "P_PIDFD with an O_PATH file", sqe: r.op(linux.P_PIDFD, opathFD, linux.WEXITED, 0), want: cqeErrno(linuxerr.EBADF)},
			{name: "options before the pidfd", sqe: r.op(linux.P_PIDFD, 9999, 0, 0), want: einval},
			{name: "fault replaces ECHILD", sqe: withSQE(all, func(s *rawIOUringSQE) { s.off = unmappedUserAddr }), want: cqeErrno(linuxerr.EFAULT)},
			{name: "siginfo outside of the user range", sqe: withSQE(all, func(s *rawIOUringSQE) { s.off = kernelRangeAddr }), want: cqeErrno(linuxerr.EFAULT)},
			{name: "no siginfo", sqe: withSQE(all, func(s *rawIOUringSQE) { s.off = 0 }), want: echild},
		})
	})
}

// TestIOUringWaitidProcessGroup verifies that P_PGID selects a process group
// and that the ID 0 names the group of the submitter.
func TestIOUringWaitidProcessGroup(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-pgid")
	h.run(t, func(task *kernel.Task) error {
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		const options = linux.WEXITED | linux.WNOHANG
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: 0}, r.op(linux.P_PGID, 0, options, 1)); err != nil {
			return fmt.Errorf("child in the group of the submitter: %w", err)
		}
		if _, _, err := Setpgid(task, 0, arch.SyscallArguments{{Value: uintptr(pid)}, {}}); err != nil {
			return fmt.Errorf("setpgid: %w", err)
		}
		if err := submitWaitOps(r.taskRingHelper,
			map[uint64]int32{2: cqeErrno(linuxerr.ECHILD), 3: 0},
			r.op(linux.P_PGID, 0, options, 2), r.op(linux.P_PGID, pid, options, 3)); err != nil {
			return fmt.Errorf("child in its own group: %w", err)
		}
		return nil
	})
}

// TestIOUringWaitidNoThread verifies that __WNOTHREAD hides the children of
// another thread.
func TestIOUringWaitidNoThread(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-nothread")
	var (
		r      *waitidRig
		pid    int32
		thread *kernel.Task
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newWaitidRig(task, h.scratch); err != nil {
			return err
		}
		if pid, err = forkWaitChild(task); err != nil {
			return err
		}
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return fmt.Errorf("clone: %w", err)
		}
		thread = task.PIDNamespace().TaskWithID(tid)
		return nil
	})
	if thread == nil {
		t.Fatal("the cloned thread is missing")
	}
	done := make(chan error, 1)
	thread.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
		r.task = task
		const options = linux.WEXITED | linux.WNOHANG
		done <- submitWaitOps(r.taskRingHelper,
			map[uint64]int32{1: 0, 2: cqeErrno(linuxerr.ECHILD)},
			r.op(linux.P_PID, pid, options, 1), r.op(linux.P_PID, pid, options|linux.WNOTHREAD, 2))
	}))
	thread.Interrupt()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the thread did not finish its requests")
	}
}

func TestIOUringWaitidPIDFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-pidfd")
	h.run(t, func(task *kernel.Task) error {
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		nonblockFD, err := openPIDFD(task, pid, linux.PIDFD_NONBLOCK)
		if err != nil {
			return err
		}
		blockFD, err := openPIDFD(task, pid, 0)
		if err != nil {
			return err
		}

		// Linux turns O_NONBLOCK of the pidfd into WNOHANG.
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: 0}, r.op(linux.P_PIDFD, nonblockFD, linux.WEXITED, 1)); err != nil {
			return fmt.Errorf("nonblocking pidfd: %w", err)
		}
		if err := r.expectInfo(0, 0, 0, 0); err != nil {
			return fmt.Errorf("nonblocking pidfd: %w", err)
		}

		if err := armWaitOp(r.taskRingHelper, r.op(linux.P_PIDFD, blockFD, linux.WEXITED, 2)); err != nil {
			return fmt.Errorf("arm pidfd: %w", err)
		}
		if err := signalWaitChild(task, pid, linux.SIGKILL); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{2: 0}); err != nil {
			return fmt.Errorf("pidfd: %w", err)
		}
		if err := r.expectChild(linux.CLD_KILLED, pid, int32(linux.SIGKILL)); err != nil {
			return fmt.Errorf("pidfd: %w", err)
		}

		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{3: cqeErrno(linuxerr.ECHILD)}, r.op(linux.P_PIDFD, blockFD, linux.WEXITED, 3)); err != nil {
			return fmt.Errorf("pidfd of a reaped child: %w", err)
		}
		return r.expectInfo(0, 0, 0, 0)
	})
}

// TestIOUringWaitidSiginfoAcrossUnmappedPage verifies that WAITID writes only
// the siginfo fields that Linux writes, so the last 100 bytes of the siginfo
// may lie in an unmapped page.
func TestIOUringWaitidSiginfoAcrossUnmappedPage(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-page")
	h.run(t, func(task *kernel.Task) error {
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		pages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		pageEnd := pages + hostarch.Addr(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, pageEnd, uint64(hostarch.PageSize)); err != nil {
			return err
		}
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		if err := signalWaitChild(task, pid, linux.SIGKILL); err != nil {
			return err
		}
		for _, tc := range []struct {
			infoAddr hostarch.Addr
			want     int32
		}{
			{infoAddr: pageEnd - 27, want: cqeErrno(linuxerr.EFAULT)},
			{infoAddr: pageEnd - 28, want: 0},
		} {
			op := withSQE(r.op(linux.P_PID, pid, linux.WEXITED|linux.WNOWAIT, 1), func(s *rawIOUringSQE) { s.off = uint64(tc.infoAddr) })
			if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: tc.want}, op); err != nil {
				return fmt.Errorf("siginfo at page end - %d: %w", pageEnd-tc.infoAddr, err)
			}
		}
		return nil
	})
}

func TestIOUringWaitidCancelAndClose(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-cancel")
	h.run(t, func(task *kernel.Task) error {
		// The child must not inherit the ring, or close would not be the
		// last reference.
		pid, err := forkWaitChild(task)
		if err != nil {
			return err
		}
		r, err := newWaitidRig(task, h.scratch)
		if err != nil {
			return err
		}
		op := r.op(linux.P_PID, pid, linux.WEXITED, 1)
		if err := submitWaitOps(r.taskRingHelper, map[uint64]int32{1: cqeErrno(linuxerr.ECANCELED), 2: 1}, op, cancelOp(1, 2)); err != nil {
			return fmt.Errorf("ASYNC_CANCEL: %w", err)
		}
		if err := armWaitOp(r.taskRingHelper, op); err != nil {
			return fmt.Errorf("arm before close: %w", err)
		}
		if err := closeRing(r.taskRingHelper); err != nil {
			return err
		}
		if err := waitNoRings(task.Kernel()); err != nil {
			return err
		}

		// Neither request consumed the child.
		if err := signalWaitChild(task, pid, linux.SIGKILL); err != nil {
			return err
		}
		return waitChildBySyscall(task, pid)
	})
}

// waitChildBySyscall reaps pid with wait4.
func waitChildBySyscall(task *kernel.Task, pid int32) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _, err := Wait4(task, 0, arch.SyscallArguments{{Value: uintptr(pid)}, {}, {Value: linux.WNOHANG}})
		if err != nil {
			return fmt.Errorf("wait4(%d): %w", pid, err)
		}
		if int32(got) == pid {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("wait4 found no zombie")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringWaitidSQPoll verifies that WAITID from the poller waits for the
// children of the task that created the ring.
func TestIOUringWaitidSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitid-sqpoll")
	var (
		r   *waitidRig
		pid int32
	)
	h.run(t, func(task *kernel.Task) error {
		ring, err := newSQPollRingHelper(task, h.scratch, 8)
		if err != nil {
			return err
		}
		r = &waitidRig{taskRingHelper: ring, infoAddr: h.scratch + 512}
		if err := r.fillInfo(); err != nil {
			return err
		}
		pid, err = forkWaitChild(task)
		if err != nil {
			return err
		}
		return queueWaitOps(r.taskRingHelper, r.op(linux.P_PID, pid, linux.WEXITED, 1))
	})
	h.run(t, func(task *kernel.Task) error {
		if err := waitSQHead(task, r.ringsAddr, r.params, 1, 0); err != nil {
			return err
		}
		if err := signalWaitChild(task, pid, linux.SIGKILL); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(r.taskRingHelper, map[uint64]int32{1: 0}); err != nil {
			return err
		}
		if err := r.expectChild(linux.CLD_KILLED, pid, int32(linux.SIGKILL)); err != nil {
			return err
		}
		return closeRing(r.taskRingHelper)
	})
}
