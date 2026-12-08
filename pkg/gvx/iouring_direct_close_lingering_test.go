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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringSQPollDirectCloseOfLingeringFileDoesNotBlockPoller registers a
// file whose final release lingers as a fixed file of a SQPOLL ring, so the
// fixed file table holds its last reference. An IORING_OP_CLOSE of that slot
// runs on the poller, which must not run the release inline: a NOP queued
// after it completes while the release still lingers (LC-7).
func TestIOUringSQPollDirectCloseOfLingeringFileDoesNotBlockPoller(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-direct-close-linger")
	lc := newLingerControl(t)
	const (
		closeUD = 0x7801
		nopUD   = 0x7802
	)
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		cqHead    uint32
		seen      = map[uint64]linux.IOUringCqe{}
	)
	// waitUD reaps CQEs into seen until one with ud arrives.
	waitUD := func(task *kernel.Task, ud uint64, wait time.Duration) (linux.IOUringCqe, error) {
		deadline := time.Now().Add(wait)
		for {
			if cqe, ok := seen[ud]; ok {
				return cqe, nil
			}
			tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			if err != nil {
				return linux.IOUringCqe{}, err
			}
			for ; cqHead != tail; cqHead++ {
				var cqe linux.IOUringCqe
				slot := cqHead & (params.CqEntries - 1)
				if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
					return linux.IOUringCqe{}, err
				}
				seen[cqe.UserData] = cqe
			}
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, ok := seen[ud]; ok {
				continue
			}
			if time.Now().After(deadline) {
				return linux.IOUringCqe{}, fmt.Errorf("no CQE with user data %#x within %v", ud, wait)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	enter := func(task *kernel.Task, tail uint32) error {
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), tail); err != nil {
			return err
		}
		_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	}
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		fd, err := installLingeringFD(task, lc.file(), "[test-lingering-direct]")
		if err != nil {
			return err
		}
		fdsAddr := h.scratch + 2048
		if err := ckptPutU32(task, fdsAddr, uint32(fd)); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, ckptSysIOUringRegister, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdsAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
		}
		// The fixed file table now holds the last reference.
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(fd)}}); err != nil {
			return fmt.Errorf("close(fd): %w", err)
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_CLOSE, UserData: closeUD}, 0, 1); err != nil {
			return err
		}
		return enter(task, 1)
	})
	lc.waitStarted(t, "IORING_OP_CLOSE of the fixed file")

	h.run(t, func(task *kernel.Task) error {
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: nopUD}, 0, 0); err != nil {
			return err
		}
		if err := enter(task, 2); err != nil {
			return err
		}
		if _, err := waitUD(task, nopUD, 3*time.Second); err != nil {
			lc.end()
			return fmt.Errorf("the SQPOLL poller ran the lingering fixed file release inline: %w", err)
		}
		return nil
	})

	lc.end()
	h.run(t, func(task *kernel.Task) error {
		cqe, err := waitUD(task, closeUD, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != 0 {
			return fmt.Errorf("CLOSE CQE = %+v, want Res 0", cqe)
		}
		return nil
	})
}
