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
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestIOUringTaskWorkDropLastRingRefWithPendingCountTimeout exercises the
// task-work entry point (runQueuedTaskWork) with a real task, real pipe wake,
// closed ring FD, and a pending count=1 TIMEOUT so Ring.Release does not
// deadlock.
func TestIOUringTaskWorkDropLastRingRefWithPendingCountTimeout(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-taskwork-last-ref")
	var wFile *vfs.FileDescription
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		rPipe, wPipe, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		wFile = task.GetFile(wPipe)

		// Arm a count=1 TIMEOUT and an armed pipe READ.
		ts := linux.DurationToTimespec(30 * time.Second)
		tsAddr := h.scratch + 2100
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		bufAddr := h.scratch + 2160
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_TIMEOUT, fd: -1, addr: uint64(tsAddr), length: 1, off: 1, userData: 1},
			{opcode: linux.IORING_OP_READ, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 2},
		}); err != nil {
			return err
		}

		// Close ringFD from the task so only the in-flight request/task-work
		// keeps the ring alive once the wake runs.
		if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(ring.ringFD)}}); err != nil {
			return fmt.Errorf("close ringFD: %w", err)
		}
		return nil
	})
	defer wFile.DecRef(h.k.SupervisorContext())

	// Write to pipe so task work runs on the task goroutine after ringFD closed.
	if _, err := wFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("wake")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("pipe write: %v", err)
	}

	// Ensure the task executes its registered TaskWork and does not deadlock.
	done := make(chan error, 1)
	go func() {
		h.run(t, func(_ *kernel.Task) error { return nil })
		done <- nil
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("task work deadlocked after pipe wake with closed ringFD")
	}
	_ = linuxerr.ECANCELED
}
