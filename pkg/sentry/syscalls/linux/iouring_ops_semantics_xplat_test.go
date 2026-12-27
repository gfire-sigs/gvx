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

// TestIOUringSubmitFullBatchWithPendingNonFatalSignal verifies Linux v6.12
// io_uring/io_uring.c:io_submit_sqes submits the entire requested batch even
// when the submitting task has a pending non-fatal signal (such as Go runtime
// SIGURG preemption).
func TestIOUringSubmitFullBatchWithPendingNonFatalSignal(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-submit-pending-sigurg")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		const batchSize = 8
		for i := range batchSize {
			sqe := rawIOUringSQE{
				opcode:   linux.IORING_OP_NOP,
				userData: uint64(900 + i),
			}
			slot := ring.sqTail & (ring.params.SqEntries - 1)
			raw := sqe.marshal()
			if _, err := task.CopyOutBytes(ring.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
				return err
			}
			ring.sqTail++
		}
		if err := putUserU32(task, ring.ringsAddr+hostarch.Addr(ring.params.SqOff.Tail), ring.sqTail); err != nil {
			return err
		}

		// Install a non-fatal user signal handler for SIGURG via rt_sigaction
		// (matching Go's async preemption handler) and deliver SIGURG so task
		// has a real pending non-fatal signal with task.Interrupted() == true.
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 2048
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return fmt.Errorf("SigAction.CopyOut: %w", err)
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGURG)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: linux.SignalSetSize},
		}); err != nil {
			return fmt.Errorf("RtSigaction(SIGURG): %w", err)
		}
		if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
			return fmt.Errorf("SendSignal(SIGURG): %w", err)
		}
		if !task.Interrupted() {
			return fmt.Errorf("task.Interrupted() = false after sending handled SIGURG, want true")
		}

		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: batchSize},
			{Value: 0},
			{Value: 0},
		})
		if err != nil {
			return fmt.Errorf("io_uring_enter(to_submit=%d) err = %w", batchSize, err)
		}
		if n != batchSize {
			return fmt.Errorf("io_uring_enter with pending SIGURG submitted = %d, want %d", n, batchSize)
		}
		cqes, err := ring.waitN(batchSize)
		if err != nil {
			return err
		}
		if len(cqes) != batchSize {
			return fmt.Errorf("got %d CQEs, want %d", len(cqes), batchSize)
		}
		return nil
	})
}

// TestIOUringHardlinkPreservedAcrossLinkTimeout verifies Linux 6.12
// io_uring/io_uring.c: A(HARDLINK) linked to LINK_TIMEOUT(IO_LINK) linked to B
// keeps B alive when LINK_TIMEOUT expires A.
func TestIOUringHardlinkPreservedAcrossLinkTimeout(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-hardlink-lt")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		rPipe, _, err := makeFileOpsPipeFDs(task, h.scratch+2048)
		if err != nil {
			return err
		}
		ts := linux.DurationToTimespec(15 * time.Millisecond)
		tsAddr := h.scratch + 2100
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		bufAddr := h.scratch + 2160
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_HARDLINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, flags: linux.IOSQE_IO_LINK, addr: uint64(tsAddr), length: 1, userData: 2},
			{opcode: linux.IORING_OP_NOP, userData: 3},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(3)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[1] != -int32(linuxerr.ECANCELED.Errno()) || seen[2] != -int32(linuxerr.ETIME.Errno()) || seen[3] != 0 {
			return fmt.Errorf("hardlink across LINK_TIMEOUT: got %+v, want 1:-ECANCELED 2:-ETIME 3:0", seen)
		}
		return nil
	})
}

// TestIOUringCloseFixedFileReturnsEBADF verifies Linux 6.12
// io_uring/openclose.c:io_close_prep returns -EBADF when IOSQE_FIXED_FILE is set.
func TestIOUringCloseFixedFileReturnsEBADF(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-close-fixed")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_CLOSE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			userData: 7,
		})
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("CLOSE|IOSQE_FIXED_FILE Res = %d, want %d (-EBADF)", cqe.Res, -int32(linuxerr.EBADF.Errno()))
		}
		return nil
	})
}
