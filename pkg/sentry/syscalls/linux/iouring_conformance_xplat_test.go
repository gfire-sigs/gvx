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

// TestIOUringCancelFDConcurrentWithDeferredHardlinkChains exercises
// IORING_ASYNC_CANCEL_FD concurrently with timer-fired hard-linked WRITE chains
// to verify there is no data race on unresolved deferred requests' FDTable.
func TestIOUringCancelFDConcurrentWithDeferredHardlinkChains(t *testing.T) {
	const chains = 128
	for i := range 3 {
		h := bootIOUringTestTask(t, fmt.Sprintf("iouring-cancelfd-race-%d", i))
		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 1024, linux.IORING_SETUP_NO_SQARRAY, 4096)
			if err != nil {
				return err
			}
			_, wFD, rFile, wFile, err := makePipeFDs(task, h.scratch+512)
			if err != nil {
				return err
			}
			defer rFile.DecRef(task)
			defer wFile.DecRef(task)

			tsAddr := h.scratch + 600
			var ts [16]byte
			hostarch.ByteOrder.PutUint64(ts[8:], 150000) // 150 us
			if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
				return err
			}
			r := &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
			if err := submitHardlinkWriteChains(task, r, wFD, tsAddr, h.scratch+640, chains); err != nil {
				return err
			}
			for range 500 {
				if err := cancelFDAndDrain(task, r, wFD); err != nil {
					return err
				}
			}
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
			return nil
		})
	}
}

// submitHardlinkWriteChains submits chains pairs of a TIMEOUT at tsAddr
// hard-linked to a one-byte WRITE of bufAddr to wFD.
func submitHardlinkWriteChains(task *kernel.Task, r *taskRingCursor, wFD int32, tsAddr, bufAddr hostarch.Addr, chains uint32) error {
	for range chains {
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			Flags:           linux.IOSQE_IO_HARDLINK,
			AddrOrSpliceOff: uint64(tsAddr),
			Len:             1,
			UserData:        1,
		}, 0); err != nil {
			return err
		}
		if err := r.queue(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              wFD,
			AddrOrSpliceOff: uint64(bufAddr),
			Len:             1,
			UserData:        2,
		}, 0); err != nil {
			return err
		}
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(2 * chains)}, {Value: 0}, {Value: 0},
	}); err != nil || rval != uintptr(2*chains) {
		return fmt.Errorf("enter(chains) = (%d, %w)", rval, err)
	}
	return nil
}

// cancelFDAndDrain submits one ASYNC_CANCEL with IORING_ASYNC_CANCEL_FD for
// wFD, then marks every posted CQE as consumed.
func cancelFDAndDrain(task *kernel.Task, r *taskRingCursor, wFD int32) error {
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_ASYNC_CANCEL,
		Fd:       wFD,
		UserData: 3,
	}, linux.IORING_ASYNC_CANCEL_FD); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
	}); err != nil || rval != 1 {
		return fmt.Errorf("enter(cancel) = (%d, %w)", rval, err)
	}
	cqTail, err := sqPollGetUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail))
	if err != nil {
		return err
	}
	return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), cqTail)
}
