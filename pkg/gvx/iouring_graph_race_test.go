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

package gvx

import (
	"fmt"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// graphRaceRing is a ring of one task with a persistent SQ tail and CQ head.
type graphRaceRing struct {
	fd        int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

// put queues sqe with op flags opFlags without entering the kernel.
func (g *graphRaceRing) put(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	if err := ckptPutSQE(task, g.sqesAddr, g.sqTail&(g.params.SqEntries-1), sqe, opFlags, 0); err != nil {
		return err
	}
	g.sqTail++
	return ckptPutU32(task, g.ringsAddr+hostarch.Addr(g.params.SqOff.Tail), g.sqTail)
}

// enter submits n queued SQEs and waits for minComplete CQEs.
func (g *graphRaceRing) enter(task *kernel.Task, n, minComplete uint32) error {
	flags := uintptr(0)
	if minComplete > 0 {
		flags = linux.IORING_ENTER_GETEVENTS
	}
	got, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(g.fd)}, {Value: uintptr(n)}, {Value: uintptr(minComplete)}, {Value: flags},
	})
	if err != nil {
		return fmt.Errorf("io_uring_enter(%d, %d): %w", n, minComplete, err)
	}
	if uint32(got) != n {
		return fmt.Errorf("io_uring_enter submitted %d, want %d", got, n)
	}
	return nil
}

// reap consumes want CQEs, which must already be posted.
func (g *graphRaceRing) reap(task *kernel.Task, want int) ([]linux.IOUringCqe, error) {
	tail, err := ckptGetU32(task, g.ringsAddr+hostarch.Addr(g.params.CqOff.Tail))
	if err != nil {
		return nil, err
	}
	if int(tail-g.cqHead) < want {
		return nil, fmt.Errorf("%d CQEs posted, want %d", tail-g.cqHead, want)
	}
	out := make([]linux.IOUringCqe, 0, want)
	for range want {
		slot := g.cqHead & (g.params.CqEntries - 1)
		var cqe linux.IOUringCqe
		if _, err := cqe.CopyIn(task, g.ringsAddr+hostarch.Addr(g.params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
			return out, err
		}
		out = append(out, cqe)
		g.cqHead++
	}
	return out, ckptPutU32(task, g.ringsAddr+hostarch.Addr(g.params.CqOff.Head), g.cqHead)
}

// TestIOUringExitSweepRacesPeerCancelLinkTimeout runs the exit sweep of
// other processes while a task cancels its own chains that carry a
// LINK_TIMEOUT. When the last task of a thread group exits, the sweep walks
// every chain on every ring under Ring.mu and reads each request's
// linkTimeout. The cancelling task detaches the same field as it completes
// each master. Run it with -race: the detach must hold Ring.mu too.
func TestIOUringExitSweepRacesPeerCancelLinkTimeout(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-exit-sweep-link-timeout")

	const (
		chains     = 8
		masterData = 0x8801
		ltData     = 0x8802
		cancelData = 0x8803
		rounds     = 400
	)
	g := &graphRaceRing{}
	var quietFD int32
	tsAddr := h.scratch + 3*hostarch.Addr(hostarch.PageSize)
	h.run(t, func(task *kernel.Task) error {
		var err error
		g.fd, g.params, g.ringsAddr, g.sqesAddr, err = ckptSetupRing(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		quietFD, err = installLingeringFD(task, quietLingeringFD(), "[test-quiet-file]")
		if err != nil {
			return err
		}
		var ts [16]byte
		hostarch.ByteOrder.PutUint64(ts[0:8], 3600)
		_, err = task.CopyOutBytes(tsAddr, ts[:])
		return err
	})

	// armChains submits chains POLL_ADD and LINK_TIMEOUT pairs.
	armChains := func(task *kernel.Task) error {
		for range chains {
			if err := g.put(task, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_POLL_ADD,
				Flags:    linux.IOSQE_IO_LINK,
				Fd:       quietFD,
				UserData: masterData,
			}, linux.POLLIN); err != nil {
				return err
			}
			if err := g.put(task, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_LINK_TIMEOUT,
				Fd:              -1,
				AddrOrSpliceOff: uint64(tsAddr),
				Len:             1,
				UserData:        ltData,
			}, 0); err != nil {
				return err
			}
		}
		return g.enter(task, 2*chains, 0)
	}

	var stop atomic.Bool
	cancelDone := h.runAsync(func(task *kernel.Task) error {
		for round := 0; round < rounds && !stop.Load(); round++ {
			if err := armChains(task); err != nil {
				return err
			}
			if err := g.put(task, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_ASYNC_CANCEL,
				Fd:              -1,
				AddrOrSpliceOff: masterData,
				UserData:        cancelData,
			}, linux.IORING_ASYNC_CANCEL_ALL); err != nil {
				return err
			}
			const want = 2*chains + 1
			if err := g.enter(task, 1, want); err != nil {
				return err
			}
			cqes, err := g.reap(task, want)
			if err != nil {
				return fmt.Errorf("round %d: %w", round, err)
			}
			for _, c := range cqes {
				if c.UserData == cancelData && c.Res != chains {
					return fmt.Errorf("round %d: ASYNC_CANCEL_ALL CQE = %+v, want %d cancelled", round, c, chains)
				}
			}
		}
		return nil
	})

	// Each peer process exit runs the sweep over the ring while the task
	// above cancels.
	exits := 0
	for {
		select {
		case err := <-cancelDone:
			if err != nil {
				t.Fatal(err)
			}
			if exits == 0 {
				t.Fatal("no peer exit ran while the task cancelled")
			}
			return
		default:
		}
		killThreadGroupAndWait(t, spawnCkptPeerTask(t, h))
		exits++
		if exits > 2000 {
			stop.Store(true)
		}
	}
}
