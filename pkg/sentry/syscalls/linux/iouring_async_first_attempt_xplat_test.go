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

// asyncFirstAttemptBound is far above the time one task-work pass takes and far
// below the time a request waits for readiness that never arrives.
const asyncFirstAttemptBound = 2 * time.Second

func waitOneBounded(r *taskRingHelper, d time.Duration) (linux.IOUringCqe, error) {
	if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 1, 0, d); err != nil {
		return linux.IOUringCqe{}, err
	}
	cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	return cqe, putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead)
}

// TestIOUringAsyncPollableMakesFirstAttempt verifies that IOSQE_ASYNC on a
// pollable file makes one non-blocking attempt before it waits for readiness,
// as Linux io_wq_submit_work does. Before the fix, the engine armed readiness
// first, so an operation that fails at once on a file that never becomes
// ready (ACCEPT on an eventfd, READ on a pipe write end) waited until
// cancellation instead of completing with its errno.
func TestIOUringAsyncPollableMakesFirstAttempt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-async-first-attempt")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		efd, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			return fmt.Errorf("eventfd2: %w", err)
		}
		rfd, wfd, err := makeFileOpsPipeFDs(task, h.scratch+512, 0)
		if err != nil {
			return err
		}
		buf := h.scratch + 1024

		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
			want int32
		}{
			{"ACCEPT on eventfd", liburingPrepAccept(int32(efd), 0, 0, 0), -int32(linuxerr.ENOTSOCK.Errno())},
			{"RECV on eventfd", liburingPrepRecv(int32(efd), buf, 8, 0), -int32(linuxerr.ENOTSOCK.Errno())},
			{"READ on pipe write end", liburingPrepRead(wfd, buf, 8, ^uint64(0)), -int32(linuxerr.EBADF.Errno())},
		} {
			sqe := tc.sqe
			sqe.flags |= linux.IOSQE_ASYNC
			sqe.userData = 7
			if err := ring.submitOnly(sqe); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			cqe, err := waitOneBounded(ring, asyncFirstAttemptBound)
			if err != nil {
				return fmt.Errorf("%s with IOSQE_ASYNC: no CQE within %v: %w", tc.name, asyncFirstAttemptBound, err)
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("%s with IOSQE_ASYNC: res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
		}

		// An attempt that would block still waits for readiness and then
		// completes with the data.
		read := liburingPrepRead(rfd, buf, 8, ^uint64(0))
		read.flags |= linux.IOSQE_ASYNC
		read.userData = 8
		if err := ring.submitOnly(read); err != nil {
			return err
		}
		if cqe, err := waitOneBounded(ring, 50*time.Millisecond); err == nil {
			return fmt.Errorf("READ on empty pipe with IOSQE_ASYNC completed early: %+v", cqe)
		}
		w := task.GetFile(wfd)
		if w == nil {
			return linuxerr.EBADF
		}
		_, err = w.Write(task, writeBytesIOSeq("abc"), vfsWriteOpts())
		w.DecRef(task)
		if err != nil {
			return err
		}
		cqe, err := waitOneBounded(ring, asyncFirstAttemptBound)
		if err != nil {
			return fmt.Errorf("READ on pipe with IOSQE_ASYNC after write: %w", err)
		}
		if cqe.UserData != 8 || cqe.Res != 3 {
			return fmt.Errorf("READ on pipe with IOSQE_ASYNC = %+v, want user_data 8 and res 3", cqe)
		}
		return nil
	})
}

// TestIOUringSQPollAsyncPollableMakesFirstAttempt verifies the first attempt
// for an IOSQE_ASYNC pollable request that the SQPOLL goroutine dispatches.
func TestIOUringSQPollAsyncPollableMakesFirstAttempt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sqpoll-async-first-attempt")
	h.run(t, func(task *kernel.Task) error {
		_, wfd, err := makeFileOpsPipeFDs(task, h.scratch+512, 0)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		sqe := liburingPrepRead(wfd, h.scratch+1024, 8, ^uint64(0))
		sqe.flags |= linux.IOSQE_ASYNC
		sqe.userData = 9
		raw := sqe.marshal()
		if _, err := task.CopyOutBytes(sqesAddr, raw[:]); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 1); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); err != nil {
			return fmt.Errorf("SQ_WAKEUP: %w", err)
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, asyncFirstAttemptBound); err != nil {
			return fmt.Errorf("READ on pipe write end with SQPOLL and IOSQE_ASYNC: no CQE within %v: %w", asyncFirstAttemptBound, err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if want := -int32(linuxerr.EBADF.Errno()); cqe.UserData != 9 || cqe.Res != want {
			return fmt.Errorf("READ on pipe write end with SQPOLL and IOSQE_ASYNC = %+v, want user_data 9 and res %d", cqe, want)
		}
		return nil
	})
}
