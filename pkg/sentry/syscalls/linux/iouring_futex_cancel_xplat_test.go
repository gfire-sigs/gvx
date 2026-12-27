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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// wakeCancelWaitTag is the user_data of the futex wait that a test cancels.
const wakeCancelWaitTag = 0x41

// TestIOUringFutexWakeBeforeCancel wakes a parked futex wait and then cancels
// it at once. FUTEX_WAKE counted the waiter, so the wait must succeed and the
// cancel must not find it, as in Linux v6.18 __io_futex_cancel.
func TestIOUringFutexWakeBeforeCancel(t *testing.T) {
	for _, tc := range []struct {
		name string
		ring func(task *kernel.Task, scratch hostarch.Addr) (*taskRingHelper, error)
	}{
		{name: "Task", ring: func(task *kernel.Task, scratch hostarch.Addr) (*taskRingHelper, error) {
			return newTaskRingHelper(task, scratch, 16, 0)
		}},
		{name: "SQPoll", ring: func(task *kernel.Task, scratch hostarch.Addr) (*taskRingHelper, error) {
			return newSQPollRingHelper(task, scratch, 16)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-futex-wake-cancel")
			h.run(t, func(task *kernel.Task) error {
				r, err := tc.ring(task, h.scratch)
				if err != nil {
					return err
				}
				word, entry := h.scratch+512, h.scratch+640
				if err := putUserU32(task, word, 5); err != nil {
					return err
				}
				if err := putWaitvEntry(task, entry, word, 5); err != nil {
					return err
				}
				for _, wait := range []rawIOUringSQE{
					futexWaitOp(word, 5, wakeCancelWaitTag),
					{opcode: linux.IORING_OP_FUTEX_WAITV, addr: uint64(entry), length: 1, userData: wakeCancelWaitTag},
				} {
					if err := checkWakeBeforeCancel(r, wait, word, h.scratch+0x500); err != nil {
						return fmt.Errorf("opcode %d: %w", wait.opcode, err)
					}
				}
				return nil
			})
		})
	}
}

// putWaitvEntry writes the futex_waitv of a private word at addr.
func putWaitvEntry(task *kernel.Task, addr, word hostarch.Addr, val uint64) error {
	waitv := linux.FutexWaitv{Val: val, Uaddr: uint64(word), Flags: futexPrivateU32}
	buf := make([]byte, waitv.SizeBytes())
	waitv.MarshalBytes(buf)
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

// checkWakeBeforeCancel repeats wait, a wake, and a cancel. ASYNC_CANCEL and
// IORING_REGISTER_SYNC_CANCEL take turns.
func checkWakeBeforeCancel(r *taskRingHelper, wait rawIOUringSQE, word, regAddr hostarch.Addr) error {
	enoent := cqeErrno(linuxerr.ENOENT)
	for i := range 200 {
		if i%2 == 0 {
			want := map[uint64]int32{wakeCancelWaitTag: 0, 2: 1, 3: enoent}
			if err := submitWaitOps(r, want, wait, futexWakeOp(word, 1, 2), cancelOp(wakeCancelWaitTag, 3)); err != nil {
				return fmt.Errorf("ASYNC_CANCEL after %d rounds: %w", i, err)
			}
			continue
		}
		// The CQE of the NOP shows that the poller of an SQPOLL ring has parked
		// the wait. A sync cancel of a request that still issues waits for it and
		// returns 0.
		if err := submitWaitOps(r, map[uint64]int32{4: 0}, wait, rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 4}); err != nil {
			return err
		}
		if err := wakeFutexBySyscall(r.task, word, linux.FUTEX_PRIVATE_FLAG, 1); err != nil {
			return err
		}
		if n, err := syncCancelBySyscall(r, regAddr, wakeCancelWaitTag, 0); !errors.Is(err, linuxerr.ENOENT) {
			return fmt.Errorf("sync cancel after %d rounds = (%d, %w), want ENOENT", i, n, err)
		}
		if err := expectWaitOpCQEs(r, map[uint64]int32{wakeCancelWaitTag: 0}); err != nil {
			return fmt.Errorf("sync cancel after %d rounds: %w", i, err)
		}
	}
	return nil
}

// TestIOUringThreadExitWithLiveSibling arms wait opcodes on a thread that then
// exits, while another thread of its process lives. The futex waits must end on
// every kind of ring, or they would take a wake for a thread that is gone.
//
// On a ring without IORING_SETUP_DEFER_TASKRUN, the exit also cancels
// EPOLL_WAIT and WAITID. This differs from Linux, which leaves them armed until
// their event (docs/components/io-uring.md, Section 11.7).
func TestIOUringThreadExitWithLiveSibling(t *testing.T) {
	canceled := cqeErrno(linuxerr.ECANCELED)
	for _, tc := range []struct {
		name  string
		flags uint32
		want  map[uint64]int32
	}{
		{name: "Default", want: map[uint64]int32{1: canceled, 2: canceled, 3: canceled, 4: canceled}},
		{
			name:  "DeferTaskrun",
			flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN,
			want:  map[uint64]int32{2: canceled, 3: canceled},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-thread-exit")
			word := h.scratch + 800
			var r *epollOpRig
			runExitingSibling(t, h, func(task *kernel.Task) error {
				var err error
				if r, err = newEpollOpRig(task, h.scratch, tc.flags); err != nil {
					return err
				}
				return armExitWaitOps(r, word, h.scratch+832)
			})
			h.run(t, func(task *kernel.Task) error {
				r.task = task
				return errors.Join(
					expectPostedCQEs(r.taskRingHelper, tc.want),
					wakeFutexBySyscall(task, word, linux.FUTEX_PRIVATE_FLAG, 0),
					// End the requests that stay armed, also after a failure.
					closeRing(r.taskRingHelper))
			})
		})
	}
}

// armExitWaitOps arms EPOLL_WAIT, FUTEX_WAIT, FUTEX_WAITV, and WAITID on r with
// the user_data 1 to 4. It uses the futex word at word and writes the
// futex_waitv at entry.
func armExitWaitOps(r *epollOpRig, word, entry hostarch.Addr) error {
	if err := putUserU32(r.task, word, 7); err != nil {
		return err
	}
	pid, err := forkWaitChild(r.task)
	if err != nil {
		return err
	}
	if err := putWaitvEntry(r.task, entry, word, 7); err != nil {
		return err
	}
	for _, sqe := range []rawIOUringSQE{
		withSQE(r.wait(1), func(s *rawIOUringSQE) { s.userData = 1 }),
		futexWaitOp(word, 7, 2),
		{opcode: linux.IORING_OP_FUTEX_WAITV, addr: uint64(entry), length: 1, userData: 3},
		{opcode: linux.IORING_OP_WAITID, fd: pid, length: linux.P_PID, spliceFD: linux.WEXITED, userData: 4},
	} {
		if err := armWaitOp(r.taskRingHelper, sqe); err != nil {
			return fmt.Errorf("arm request %d: %w", sqe.userData, err)
		}
	}
	return nil
}

// expectPostedCQEs waits until r holds len(want) CQEs, compares them by
// user_data, and verifies that no other CQE follows. It does not enter the
// ring, because only its submitter may enter an IORING_SETUP_SINGLE_ISSUER ring.
func expectPostedCQEs(r *taskRingHelper, want map[uint64]int32) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		tail, err := r.cqTail()
		if err != nil {
			return err
		}
		if tail-r.cqHead >= uint32(len(want)) {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d CQEs, want %v", tail-r.cqHead, want)
		}
		time.Sleep(time.Millisecond)
	}
	got := make(map[uint64]int32, len(want))
	for range len(want) {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return err
		}
		got[cqe.UserData] = cqe.Res
		r.cqHead++
	}
	for userData, res := range want {
		if g, ok := got[userData]; !ok || g != res {
			return fmt.Errorf("CQE results = %v, want %v", got, want)
		}
	}
	return expectNoWaitOpCQE(r)
}
