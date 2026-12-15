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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func TestIOUringRegisterSendMsgRing(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-reg-send-msg")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, _, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		disabledFD, _, _, _, err := setupRingForTask(task, h.scratch+256, 4, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_R_DISABLED, 0)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/send-msg-non-ring", nil)
		if err != nil {
			return err
		}

		sqeAddr := h.scratch + 512
		sendBlind := func(sqe linux.IOUringSqe, opFlags uint32, fileIdx uint32, nr uint32) error {
			var buf [64]byte
			sqe.MarshalBytes(buf[:])
			hostarch.ByteOrder.PutUint32(buf[28:32], opFlags)
			hostarch.ByteOrder.PutUint32(buf[44:48], fileIdx)
			if _, err := task.CopyOutBytes(sqeAddr, buf[:]); err != nil {
				return err
			}
			err := registerIOUringOp(task, -1, linux.IORING_REGISTER_SEND_MSG_RING, sqeAddr, nr)
			return err
		}

		if err := sendBlind(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringFD,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 0x7777,
			Len:              123,
		}, linux.IORING_MSG_RING_FLAGS_PASS, 0xabcd, 1); err != nil {
			return fmt.Errorf("IORING_REGISTER_SEND_MSG_RING: %w", err)
		}
		cqe, err := getUserCQEByMask(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7777 || cqe.Res != 123 || cqe.Flags != 0xabcd {
			return fmt.Errorf("blind target cqe = %+v, want {UD=0x7777 Res=123 Flags=0xabcd}", cqe)
		}

		// Error cases.
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringFD}, 0, 0, 2); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("nrArgs=2 err = %w, want EINVAL", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: regFD}, 0, 0, 1); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("non-ring fd err = %w, want EBADFD", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: disabledFD}, 0, 0, 1); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("disabled target err = %w, want EBADFD", err)
		}
		if err := sendBlind(linux.IOUringSqe{Opcode: linux.IORING_OP_MSG_RING, Fd: ringFD, AddrOrSpliceOff: linux.IORING_MSG_SEND_FD}, 0, 1, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("SEND_FD blind err = %w, want EINVAL", err)
		}
		return nil
	})
}
