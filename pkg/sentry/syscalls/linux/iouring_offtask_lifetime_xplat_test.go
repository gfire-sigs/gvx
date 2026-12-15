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
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func waitQuiesceOrDump(t *testing.T, k *kernel.Kernel, timeout time.Duration, filter ...string) (bool, string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if st := iouring.SandboxStats(k); st.Rings == 0 && st.Workers == 0 {
			return true, ""
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	buf := make([]byte, 4<<20)
	n := runtime.Stack(buf, true)
	var out []string
	for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
		if len(filter) == 0 {
			out = append(out, g)
			continue
		}
		for _, f := range filter {
			if strings.Contains(g, f) {
				out = append(out, g)
				break
			}
		}
	}
	return false, strings.Join(out, "\n\n")
}

// runSQPollHardlinkLastRef submits one SQPOLL hardlink chain headed by headSQE
// and drops every guest reference (both mappings and the ring fd, or task exit
// when dropByExit is true) as soon as the first CQE is visible.
func runSQPollHardlinkLastRef(
	t *testing.T,
	name string,
	chainLen uint32,
	dropByExit bool,
	head func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, error),
) (bool, string) {
	t.Helper()
	h := bootIOUringTestTask(t, name)
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, chainLen, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 1000,
		})
		if err != nil {
			return err
		}
		headSQE, err := head(h, task)
		if err != nil {
			return err
		}
		headSQE.Flags |= linux.IOSQE_IO_HARDLINK
		if err := putUserSQE(task, sqesAddr, 0, headSQE); err != nil {
			return err
		}
		if err := putHardlinkNOPs(task, sqesAddr, 1, chainLen); err != nil {
			return err
		}
		sqesLen, _ := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
		if err := task.MemoryManager().MUnmap(task, sqesAddr, uint64(sqesLen)); err != nil {
			return fmt.Errorf("munmap sqes: %w", err)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), chainLen); err != nil {
			return err
		}
		if err := waitFirstCQE(task, ringsAddr, params, "poller"); err != nil {
			return err
		}
		if dropByExit {
			// Task exits right after h.run returns, tearing down MM and FDTable.
			return nil
		}
		return dropRingRefs(task, ringFD, ringsAddr, params)
	})
	if dropByExit {
		h.k.Kill(linux.WaitStatusExit(0))
		exited := make(chan struct{})
		go func() {
			h.k.WaitExited()
			close(exited)
		}()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_, stacks := waitQuiesceOrDump(t, h.k, 10*time.Millisecond, "stopSQPoll", "sqPoll).run", "iouring.(*Ring).Release")
			return false, "WaitExited timed out:\n" + stacks
		}
	}
	return waitQuiesceOrDump(t, h.k, 5*time.Second, "stopSQPoll", "sqPoll).run", "iouring.(*Ring).Release")
}

// putHardlinkNOPs writes NOP SQEs in slots [first, end) of sqesAddr. Every
// NOP except the last carries IOSQE_IO_HARDLINK.
func putHardlinkNOPs(task *kernel.Task, sqesAddr hostarch.Addr, first, end uint32) error {
	for i := first; i < end; i++ {
		sqe := linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(1000 + i)}
		if i != end-1 {
			sqe.Flags = linux.IOSQE_IO_HARDLINK
		}
		if err := putUserSQE(task, sqesAddr, i, sqe); err != nil {
			return err
		}
	}
	return nil
}

// submitHardlinkChain submits n SQEs: headSQE with headOpFlags, followed by
// NOPs linked with IOSQE_IO_HARDLINK.
func submitHardlinkChain(task *kernel.Task, r *taskRingCursor, n uint32, headSQE linux.IOUringSqe, headOpFlags uint32) error {
	if err := putUserSQEWithOpFlags(task, r.sqesAddr, 0, headSQE, headOpFlags); err != nil {
		return err
	}
	if err := putHardlinkNOPs(task, r.sqesAddr, 1, n); err != nil {
		return err
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), n); err != nil {
		return err
	}
	if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(n)}, {Value: 0}, {Value: 0},
	}); err != nil || rval != uintptr(n) {
		return fmt.Errorf("enter(chain) = (%d, %w)", rval, err)
	}
	return nil
}

// waitFirstCQE polls the CQ tail of the ring at ringsAddr until one CQE is
// visible. It fails after 5 seconds; source names the CQE producer.
func waitFirstCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, source string) error {
	cqTailAddr := ringsAddr + hostarch.Addr(params.CqOff.Tail)
	deadline := time.Now().Add(5 * time.Second)
	for {
		tail, err := sqPollGetUserU32(task, cqTailAddr)
		if err != nil {
			return err
		}
		if tail >= 1 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no CQE from %s", source)
		}
		runtime.Gosched()
	}
}

// dropRingRefs unmaps the rings region at ringsAddr and closes ringFD.
func dropRingRefs(task *kernel.Task, ringFD int32, ringsAddr hostarch.Addr, params linux.IOUringParams) error {
	ringsEnd := uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16
	ringsLen, _ := hostarch.Addr(ringsEnd).RoundUp()
	if err := task.MemoryManager().MUnmap(task, ringsAddr, uint64(ringsLen)); err != nil {
		return fmt.Errorf("munmap rings: %w", err)
	}
	if f := task.FDTable().Remove(task, ringFD); f != nil {
		f.DecRef(task)
	}
	return nil
}

// TestIOUringSQPollInlineCompletionLastRefDoesNotDeadlock verifies that
// dropping the last guest ring references (via munmap+close or task exit)
// while the SQPOLL poller is inside an inline completion (immediate TIMEOUT
// or NOP heading a hardlink chain) never deadlocks Ring.Release on busyWG.
func TestIOUringSQPollInlineCompletionLastRefDoesNotDeadlock(t *testing.T) {
	const (
		attempts = 4
		chainLen = 512
	)
	for i := range attempts {
		released, stacks := runSQPollHardlinkLastRef(t, fmt.Sprintf("sqpoll-timeout-close-%d", i), chainLen, false, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, error) {
			tsAddr := h.scratch + 512
			var ts [16]byte // {0, 0}: immediate expiry
			if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
				return linux.IOUringSqe{}, err
			}
			return linux.IOUringSqe{
				Opcode:          linux.IORING_OP_TIMEOUT,
				AddrOrSpliceOff: uint64(tsAddr),
				Len:             1,
				UserData:        1,
			}, nil
		})
		if !released {
			t.Fatalf("timeout+close attempt %d: Ring.Release hung.\n%s", i, stacks)
		}
	}
	for i := range 2 {
		released, stacks := runSQPollHardlinkLastRef(t, fmt.Sprintf("sqpoll-timeout-exit-%d", i), chainLen, true, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, error) {
			tsAddr := h.scratch + 512
			var ts [16]byte
			if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
				return linux.IOUringSqe{}, err
			}
			return linux.IOUringSqe{
				Opcode:          linux.IORING_OP_TIMEOUT,
				AddrOrSpliceOff: uint64(tsAddr),
				Len:             1,
				UserData:        1,
			}, nil
		})
		if !released {
			t.Fatalf("timeout+exit attempt %d: Ring.Release hung.\n%s", i, stacks)
		}
	}
	for i := range 2 {
		released, stacks := runSQPollHardlinkLastRef(t, fmt.Sprintf("sqpoll-nop-close-%d", i), chainLen, false, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, error) {
			return linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1}, nil
		})
		if !released {
			t.Fatalf("nop+close attempt %d: Ring.Release hung.\n%s", i, stacks)
		}
	}
}

// runWorkerTargetCancelLastRef arms a target request heading a hardlink chain,
// submits an IOSQE_ASYNC inline cancel/remove opcode on a worker, and drops
// every guest ring reference as soon as the first CQE appears.
func runWorkerTargetCancelLastRef(
	t *testing.T,
	name string,
	chainLen uint32,
	dropByExit bool,
	armHead func(h *ioUringTaskHarness, task *kernel.Task) (headSQE linux.IOUringSqe, headOpFlags uint32, cancelSQE linux.IOUringSqe, cleanup func(), err error),
) (bool, string) {
	t.Helper()
	h := bootIOUringTestTask(t, name)
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, chainLen, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		headSQE, headOpFlags, cancelSQE, cleanup, err := armHead(h, task)
		if err != nil {
			return err
		}
		if cleanup != nil {
			defer cleanup()
		}

		ring := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		headSQE.Flags |= linux.IOSQE_IO_HARDLINK
		if err := submitHardlinkChain(task, &ring, chainLen-1, headSQE, headOpFlags); err != nil {
			return err
		}

		cancelSQE.Flags |= linux.IOSQE_ASYNC
		if err := putUserSQEWithOpFlags(task, sqesAddr, chainLen-1, cancelSQE, cancelSQE.OpFlags()); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), chainLen); err != nil {
			return err
		}
		if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || rval != 1 {
			return fmt.Errorf("enter(cancel) = (%d, %w)", rval, err)
		}
		sqesLen, _ := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
		if err := task.MemoryManager().MUnmap(task, sqesAddr, uint64(sqesLen)); err != nil {
			return err
		}
		if err := waitFirstCQE(task, ringsAddr, params, "worker cancel"); err != nil {
			return err
		}
		if dropByExit {
			return nil
		}
		return dropRingRefs(task, ringFD, ringsAddr, params)
	})
	if dropByExit {
		h.k.Kill(linux.WaitStatusExit(0))
		exited := make(chan struct{})
		go func() {
			h.k.WaitExited()
			close(exited)
		}()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_, stacks := waitQuiesceOrDump(t, h.k, 10*time.Millisecond, "iouring.(*Ring).Release", "dispatchWorker")
			return false, "WaitExited timed out:\n" + stacks
		}
	}
	return waitQuiesceOrDump(t, h.k, 5*time.Second, "iouring.(*Ring).Release", "dispatchWorker")
}

// TestIOUringWorkerAsyncTargetCancelLastRefDoesNotDeadlock verifies that
// IOSQE_ASYNC on ASYNC_CANCEL, POLL_REMOVE, and TIMEOUT_REMOVE running on a
// worker never deadlocks Ring.Release on inflightWG when the guest drops its
// last ring references (via munmap+close or task exit) mid-drain.
func TestIOUringWorkerAsyncTargetCancelLastRefDoesNotDeadlock(t *testing.T) {
	const chainLen = 512

	// 1. ASYNC_CANCEL | IOSQE_ASYNC cancelling an armed POLL_ADD heading a hardlink chain.
	for _, dropByExit := range []bool{false, true} {
		for i := range 3 {
			released, stacks := runWorkerTargetCancelLastRef(t, fmt.Sprintf("worker-asynccancel-%v-%d", dropByExit, i), chainLen, dropByExit, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, uint32, linux.IOUringSqe, func(), error) {
				rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
				if err != nil {
					return linux.IOUringSqe{}, 0, linux.IOUringSqe{}, nil, err
				}
				cleanup := func() {
					rFile.DecRef(task)
					wFile.DecRef(task)
				}
				head := linux.IOUringSqe{
					Opcode:   linux.IORING_OP_POLL_ADD,
					Fd:       rFD,
					UserData: 7,
				}
				cancel := linux.IOUringSqe{
					Opcode:          linux.IORING_OP_ASYNC_CANCEL,
					AddrOrSpliceOff: 7,
					UserData:        8,
				}
				return head, linux.EPOLLIN, cancel, cleanup, nil
			})
			if !released {
				t.Fatalf("ASYNC_CANCEL (exit=%v) attempt %d: Ring.Release hung.\n%s", dropByExit, i, stacks)
			}
		}
	}

	// 2. POLL_REMOVE | IOSQE_ASYNC removing an armed POLL_ADD heading a hardlink chain.
	for i := range 3 {
		released, stacks := runWorkerTargetCancelLastRef(t, fmt.Sprintf("worker-pollremove-%d", i), chainLen, false, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, uint32, linux.IOUringSqe, func(), error) {
			rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
			if err != nil {
				return linux.IOUringSqe{}, 0, linux.IOUringSqe{}, nil, err
			}
			cleanup := func() {
				rFile.DecRef(task)
				wFile.DecRef(task)
			}
			head := linux.IOUringSqe{
				Opcode:   linux.IORING_OP_POLL_ADD,
				Fd:       rFD,
				UserData: 11,
			}
			cancel := linux.IOUringSqe{
				Opcode:          linux.IORING_OP_POLL_REMOVE,
				AddrOrSpliceOff: 11,
				UserData:        12,
			}
			return head, linux.EPOLLIN, cancel, cleanup, nil
		})
		if !released {
			t.Fatalf("POLL_REMOVE attempt %d: Ring.Release hung.\n%s", i, stacks)
		}
	}

	// 3. TIMEOUT_REMOVE | IOSQE_ASYNC removing an armed TIMEOUT heading a hardlink chain.
	for i := range 3 {
		released, stacks := runWorkerTargetCancelLastRef(t, fmt.Sprintf("worker-timeoutremove-%d", i), chainLen, false, func(h *ioUringTaskHarness, task *kernel.Task) (linux.IOUringSqe, uint32, linux.IOUringSqe, func(), error) {
			tsAddr := h.scratch + 512
			ts := linux.Timespec{Sec: 60}
			if _, err := ts.CopyOut(task, tsAddr); err != nil {
				return linux.IOUringSqe{}, 0, linux.IOUringSqe{}, nil, err
			}
			head := linux.IOUringSqe{
				Opcode:          linux.IORING_OP_TIMEOUT,
				AddrOrSpliceOff: uint64(tsAddr),
				Len:             1,
				UserData:        15,
			}
			cancel := linux.IOUringSqe{
				Opcode:          linux.IORING_OP_TIMEOUT_REMOVE,
				AddrOrSpliceOff: 15,
				UserData:        16,
			}
			return head, 0, cancel, nil, nil
		})
		if !released {
			t.Fatalf("TIMEOUT_REMOVE attempt %d: Ring.Release hung.\n%s", i, stacks)
		}
	}
}
