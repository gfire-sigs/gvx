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
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Helpers for the tests of EPOLL_CTL, EPOLL_WAIT, FUTEX_*, WAITID, and
// MSG_RING.

// waitOpStep is one SQE with its expected CQE result.
type waitOpStep struct {
	name string
	sqe  rawIOUringSQE
	want int32
	// failsPrep tells that Linux reports the error from the prep handler. A
	// submission without IORING_SETUP_SUBMIT_ALL then stops at this SQE.
	failsPrep bool
}

// Values of user_data in runWaitOpStep.
const (
	waitOpStepTag = 0x51
	waitOpNOPTag  = 0x52
)

// runWaitOpSteps runs steps in order on r.
func runWaitOpSteps(r *taskRingHelper, steps []waitOpStep) error {
	for _, step := range steps {
		if err := runWaitOpStep(r, step); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

// runWaitOpStep submits step together with a NOP. The submit count shows
// whether the SQE failed in its prep handler.
func runWaitOpStep(r *taskRingHelper, step waitOpStep) error {
	sqe := step.sqe
	sqe.userData = waitOpStepTag
	if err := queueWaitOps(r, sqe, rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: waitOpNOPTag}); err != nil {
		return err
	}
	n, err := enterWaitOps(r, 2)
	if err != nil {
		return err
	}
	wantCount := uint32(2)
	if step.failsPrep {
		wantCount = 1
	}
	if n < 2 {
		if _, err := enterWaitOps(r, 2-n); err != nil {
			return fmt.Errorf("submit the NOP: %w", err)
		}
	}
	if err := expectWaitOpCQEs(r, map[uint64]int32{waitOpStepTag: step.want, waitOpNOPTag: 0}); err != nil {
		return err
	}
	if n != wantCount {
		return fmt.Errorf("submit count = %d, want %d", n, wantCount)
	}
	return nil
}

// queueWaitOps writes sqes to the SQ of r and publishes the tail.
func queueWaitOps(r *taskRingHelper, sqes ...rawIOUringSQE) error {
	for _, sqe := range sqes {
		if err := putUserSQERaw(r.task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe); err != nil {
			return err
		}
		r.sqTail++
	}
	return putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail)
}

// enterWaitOps submits up to n SQEs without a wait and returns the count.
func enterWaitOps(r *taskRingHelper, n uint32) (uint32, error) {
	got, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(n)},
	})
	if err != nil {
		return 0, fmt.Errorf("io_uring_enter(%d): %w", n, err)
	}
	return uint32(got), nil
}

// expectWaitOpCQEs reaps len(want) CQEs of r in any order and compares their
// results by user_data.
func expectWaitOpCQEs(r *taskRingHelper, want map[uint64]int32) error {
	got := make(map[uint64]int32, len(want))
	for range len(want) {
		cqe, err := r.waitOne()
		if err != nil {
			return fmt.Errorf("CQEs so far %v, want %v: %w", got, want, err)
		}
		got[cqe.UserData] = cqe.Res
	}
	for userData, res := range want {
		if g, ok := got[userData]; !ok || g != res {
			return fmt.Errorf("CQE results = %v, want %v", got, want)
		}
	}
	return nil
}

// submitWaitOps submits sqes as one batch and reaps the CQEs of want.
func submitWaitOps(r *taskRingHelper, want map[uint64]int32, sqes ...rawIOUringSQE) error {
	if err := r.submitBatch(sqes); err != nil {
		return err
	}
	return expectWaitOpCQEs(r, want)
}

// armWaitOp submits sqe and verifies that it posts no CQE yet.
func armWaitOp(r *taskRingHelper, sqe rawIOUringSQE) error {
	if err := r.submitOnly(sqe); err != nil {
		return err
	}
	return expectNoWaitOpCQE(r)
}

// expectNoWaitOpCQE verifies that the CQ of r is empty.
func expectNoWaitOpCQE(r *taskRingHelper) error {
	tail, err := r.cqTail()
	if err != nil {
		return err
	}
	if tail != r.cqHead {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return err
		}
		return fmt.Errorf("unexpected CQE %+v", cqe)
	}
	return nil
}

// newSQPollRingHelper creates an SQPOLL ring for task.
func newSQPollRingHelper(task *kernel.Task, scratch hostarch.Addr, entries uint32) (*taskRingHelper, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, scratch, entries, linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: 1000,
	})
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// adoptRingFile installs the ring file of another task in task and maps it.
// It consumes the reference to file.
func adoptRingFile(task *kernel.Task, file *vfs.FileDescription, params linux.IOUringParams) (*taskRingHelper, error) {
	defer file.DecRef(task)
	fd, err := task.NewFDFrom(0, file, kernel.FDFlags{})
	if err != nil {
		return nil, err
	}
	ringsAddr, sqesAddr, err := mapExistingRingForTask(task, fd, &params)
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{task: task, ringFD: fd, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// closeRing drops both mappings and the descriptor of r.
func closeRing(r *taskRingHelper) error {
	sqesLen, _ := hostarch.Addr(uint64(r.params.SqEntries) * 64).RoundUp()
	if err := r.task.MemoryManager().MUnmap(r.task, r.sqesAddr, uint64(sqesLen)); err != nil {
		return fmt.Errorf("munmap sqes: %w", err)
	}
	return dropRingRefs(r.task, r.ringFD, r.ringsAddr, r.params)
}

// waitNoRings waits until the sandbox of k has released every ring.
func waitNoRings(k *kernel.Kernel) error {
	deadline := time.Now().Add(8 * time.Second)
	for {
		stats := iouring.SandboxStats(k)
		if stats.Rings == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sandbox has %+v, want no rings", stats)
		}
		time.Sleep(time.Millisecond)
	}
}

// killPeer sends SIGKILL to the process of peer and waits for its exit.
func killPeer(t *testing.T, peer *ioUringTaskHarness) {
	t.Helper()
	tg := peer.task.ThreadGroup()
	if err := peer.k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	tg.WaitExited()
}

// registerFixedTable registers fds as the fixed file table of r. The value -1
// leaves a slot empty. It writes the array at fdsAddr.
func registerFixedTable(r *taskRingHelper, fdsAddr hostarch.Addr, fds []int32) error {
	if err := putInt32Slice(r.task, fdsAddr, fds); err != nil {
		return err
	}
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_FILES, fdsAddr, uint32(len(fds))); err != nil {
		return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
	}
	return nil
}

// runExitingSibling runs fn on a new thread of the process of h. The thread
// then exits through SYS_exit, and runExitingSibling waits for its end.
func runExitingSibling(t *testing.T, h *ioUringTaskHarness, fn func(task *kernel.Task) error) {
	t.Helper()
	var sibling *kernel.Task
	h.run(t, func(task *kernel.Task) error {
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return fmt.Errorf("clone: %w", err)
		}
		sibling = task.PIDNamespace().TaskWithID(tid)
		return nil
	})
	if sibling == nil {
		t.Fatal("the cloned thread is missing")
	}
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	pctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	done := make(chan error, 1)
	sibling.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
		err := fn(task)
		pctx.exitSyscall.Store(true)
		done <- err
	}))
	sibling.Interrupt()
	awaitTaskWorkResult(t, done, "thread")
	sibling.Interrupt()
	awaitSiblingExit(t, sibling, h.task.ThreadGroup())
}
