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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func sqPollPushTail(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, tail uint32) error {
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], tail)
	_, err := task.CopyOutBytes(ringsAddr+hostarch.Addr(params.SqOff.Tail), buf[:])
	return err
}

// TestIOUringSQPollRestrictionsAndRegisteredRingFD verifies SQE and register
// allowlists installed while R_DISABLED on an SQPOLL ring, plus wakeup through
// IORING_ENTER_REGISTERED_RING.
func TestIOUringSQPollRestrictionsAndRegisteredRingFD(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-restrictions")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		if err := installSQPollRestrictions(task, ringFD, h.scratch+512, h.scratch+768); err != nil {
			return err
		}

		// SQE 0: allowed NOP returns 0.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 201,
		}); err != nil {
			return err
		}
		// SQE 1: disallowed opcode READ returns EACCES.
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_READ,
			UserData: 202,
		}); err != nil {
			return err
		}
		// SQE 2: allowed NOP with disallowed flag IOSQE_ASYNC returns EACCES.
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    linux.IOSQE_ASYNC,
			UserData: 203,
		}); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 3); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, 0, 0, 3, linux.IORING_ENTER_REGISTERED_RING|linux.IORING_ENTER_SQ_WAKEUP); err != nil {
			return fmt.Errorf("enter(REGISTERED_RING|SQ_WAKEUP|GETEVENTS): %w", err)
		}

		seen := map[uint64]int32{}
		for i := range uint32(3) {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			seen[cqe.UserData] = cqe.Res
		}
		wantEACCES := -int32(linuxerr.EACCES.Errno())
		if seen[201] != 0 || seen[202] != wantEACCES || seen[203] != wantEACCES {
			return fmt.Errorf("restricted SQPOLL cqes = %+v, want 201:0 202:%d 203:%d", seen, wantEACCES, wantEACCES)
		}
		return nil
	})
}

// installSQPollRestrictions registers NOP-only restrictions on the R_DISABLED
// ring ringFD, enables it, and registers it in registered ring slot 0.
func installSQPollRestrictions(task *kernel.Task, ringFD int32, restAddr, updAddr hostarch.Addr) error {
	// Allow only NOP (with optional IOSQE_IO_LINK), and allow only
	// REGISTER_RING_FDS + REGISTER_ENABLE_RINGS as register ops.
	entries := []linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_RING_FDS},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_ENABLE_RINGS},
	}
	raw := make([]byte, len(entries)*16)
	rem := raw
	for i := range entries {
		rem = entries[i].MarshalBytes(rem)
	}
	if _, err := task.CopyOutBytes(restAddr, raw); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RESTRICTIONS)},
		{Value: uintptr(restAddr)},
		{Value: uintptr(len(entries))},
	}); err != nil {
		return fmt.Errorf("REGISTER_RESTRICTIONS: %w", err)
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_ENABLE_RINGS)},
	}); err != nil {
		return fmt.Errorf("REGISTER_ENABLE_RINGS: %w", err)
	}

	// Disallowed register op returns EACCES.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_PERSONALITY)},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("disallowed REGISTER_PERSONALITY err = %w, want EACCES", err)
	}

	// Register ringFD in slot 0 and wake/wait using IORING_ENTER_REGISTERED_RING.
	var upd [16]byte
	hostarch.ByteOrder.PutUint32(upd[0:4], 0)
	hostarch.ByteOrder.PutUint64(upd[8:16], uint64(ringFD))
	if _, err := task.CopyOutBytes(updAddr, upd[:]); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RING_FDS)},
		{Value: uintptr(updAddr)},
		{Value: 1},
	}); err != nil {
		return fmt.Errorf("REGISTER_RING_FDS: %w", err)
	}
	return nil
}
