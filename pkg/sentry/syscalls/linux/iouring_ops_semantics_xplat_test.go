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

	"z.gfire.dev/gvx/pkg/abi/linux"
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
