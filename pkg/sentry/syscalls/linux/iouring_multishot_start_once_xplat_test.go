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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringAsyncMultishotStartDecidedOnce verifies that the engine applies
// the Linux v6.12 io_wq_submit_work start rule (io_uring/io_uring.c:1823-1836)
// once, when it dispatches the request.
//
// An IOSQE_ASYNC READ_MULTISHOT on a blocking FIFO attempts first. The
// attempt selects a buffer from an empty group and fails with ENOBUFS
// (io_uring/rw.c:839-843). The test sets O_NONBLOCK on the FIFO after
// dispatch has queued the attempt to task work and before the owner runs
// it. Before the fix, task work evaluated the rule again, armed readiness
// first, and the request waited on the empty FIFO instead.
//
// Each dispatch path runs the test: io_uring_enter, the SQPOLL thread, and a
// linked successor of a head that completes on a worker. The submit and
// linked rings use DEFER_TASKRUN, so task work runs only in GETEVENTS.
func TestIOUringAsyncMultishotStartDecidedOnce(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-multishot-start-once")
	for _, dispatch := range []string{"submit", "sqpoll", "linked"} {
		t.Run(dispatch, func(t *testing.T) {
			h.run(t, func(task *kernel.Task) error {
				return runMultishotStartOnce(task, h, dispatch)
			})
		})
	}
}

func runMultishotStartOnce(task *kernel.Task, h *ioUringTaskHarness, dispatch string) error {
	flags := uint32(linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_TASKRUN_FLAG)
	if dispatch == "sqpoll" {
		flags = linux.IORING_SETUP_SQPOLL
	}
	ring, err := newTaskRingHelper(task, h.scratch, 8, flags)
	if err != nil {
		return err
	}
	path := "/multishot-start-once-" + dispatch
	if err := makeTmpfsFIFO(task, path); err != nil {
		return err
	}
	fifo, err := mxOpen(task, path, linux.O_RDWR, 0)
	if err != nil {
		return err
	}
	const emptyGroup = 41
	read := liburingPrepReadMultishot(fifo, 0, 0, emptyGroup)
	read.flags |= linux.IOSQE_ASYNC
	read.userData = 9

	switch dispatch {
	case "submit":
		if err := ring.submitOnly(read); err != nil {
			return err
		}
		if err := waitSQFlag(ring, linux.IORING_SQ_TASKRUN, 0); err != nil {
			return err
		}
	case "sqpoll":
		if err := ring.submitOnly(read); err != nil {
			return err
		}
		// The SQPOLL goroutine interrupts the owner when it queues the
		// attempt to task work.
		for deadline := time.Now().Add(2 * time.Second); !task.Interrupted(); {
			if time.Now().After(deadline) {
				return fmt.Errorf("SQPOLL did not queue task work")
			}
			time.Sleep(time.Millisecond)
		}
	case "linked":
		head := liburingPrepNOP()
		head.flags = linux.IOSQE_ASYNC | linux.IOSQE_IO_LINK
		head.userData = 1
		if err := ring.submitBatch([]rawIOUringSQE{head, read}); err != nil {
			return err
		}
		// The NOP completes on a worker, which posts its CQE and then
		// dispatches the successor to task work. Waiting for the CQE with
		// GETEVENTS would run that task work, so read the CQ tail instead.
		if err := waitSQFlag(ring, linux.IORING_SQ_TASKRUN, 1); err != nil {
			return err
		}
	}

	file := task.GetFile(fifo)
	if file == nil {
		return linuxerr.EBADF
	}
	err = file.SetStatusFlags(task, task.Credentials(), linux.O_NONBLOCK)
	file.DecRef(task)
	if err != nil {
		return err
	}

	cqe, err := waitOneBounded(ring, 2*time.Second)
	if err != nil {
		return fmt.Errorf("READ_MULTISHOT: no CQE: %w", err)
	}
	if dispatch == "linked" {
		if cqe.UserData != 1 || cqe.Res != 0 {
			return fmt.Errorf("head NOP CQE = %+v, want user_data 1 and res 0", cqe)
		}
		if cqe, err = waitOneBounded(ring, 2*time.Second); err != nil {
			return fmt.Errorf("READ_MULTISHOT: no CQE: %w", err)
		}
	}
	if cqe.UserData != read.userData || cqe.Res != -int32(linuxerr.ENOBUFS.Errno()) || cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
		return fmt.Errorf("READ_MULTISHOT CQE = %+v, want user_data %d and a final -ENOBUFS", cqe, read.userData)
	}
	return nil
}

// waitSQFlag waits until the SQ ring flags contain flag and the CQ tail has
// reached cqTail.
func waitSQFlag(r *taskRingHelper, flag, cqTail uint32) error {
	for deadline := time.Now().Add(2 * time.Second); ; {
		flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
		if err != nil {
			return err
		}
		tail, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail))
		if err != nil {
			return err
		}
		if flags&flag != 0 && tail >= cqTail {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("SQ flags %#x and CQ tail %d, want flag %#x and tail >= %d", flags, tail, flag, cqTail)
		}
		time.Sleep(time.Millisecond)
	}
}
