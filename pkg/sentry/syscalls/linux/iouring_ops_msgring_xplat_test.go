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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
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

func msgDataOp(target int32, userData uint64, res uint32, tag uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode:   linux.IORING_OP_MSG_RING,
		fd:       target,
		addr:     linux.IORING_MSG_DATA,
		off:      userData,
		length:   res,
		userData: tag,
	}
}

// sendFDOp sends slot src of the source ring to file_index dst of target.
func sendFDOp(target int32, src, dst uint32, userData, tag uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode:   linux.IORING_OP_MSG_RING,
		fd:       target,
		addr:     linux.IORING_MSG_SEND_FD,
		off:      userData,
		spliceFD: int32(dst),
		addr3:    uint64(src),
		userData: tag,
	}
}

// expectMsgCQE reaps one CQE of r and compares it with want.
func expectMsgCQE(r *taskRingHelper, want linux.IOUringCqe) error {
	got, err := r.waitOne()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("CQE = %+v, want %+v", got, want)
	}
	return nil
}

func TestIOUringMsgRingData(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-data")
	h.run(t, func(task *kernel.Task) error {
		src, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		dst, err := newTaskRingHelper(task, h.scratch, 4, 0)
		if err != nil {
			return err
		}
		if err := submitWaitOps(src, map[uint64]int32{1: 0}, msgDataOp(dst.ringFD, 0xbeef01, 42, 1)); err != nil {
			return fmt.Errorf("MSG_DATA: %w", err)
		}
		if err := expectMsgCQE(dst, linux.IOUringCqe{UserData: 0xbeef01, Res: 42}); err != nil {
			return fmt.Errorf("MSG_DATA target: %w", err)
		}
		pass := withSQE(msgDataOp(dst.ringFD, 0xbeef02, 99, 2), func(s *rawIOUringSQE) {
			s.opFlags, s.spliceFD = linux.IORING_MSG_RING_FLAGS_PASS, 0x12340000
		})
		if err := submitWaitOps(src, map[uint64]int32{2: 0}, pass); err != nil {
			return fmt.Errorf("FLAGS_PASS: %w", err)
		}
		if err := expectMsgCQE(dst, linux.IOUringCqe{UserData: 0xbeef02, Res: 99, Flags: 0x12340000}); err != nil {
			return fmt.Errorf("FLAGS_PASS target: %w", err)
		}
		if err := submitWaitOps(src, map[uint64]int32{0x5e1f: 77, 3: 0}, msgDataOp(src.ringFD, 0x5e1f, 77, 3)); err != nil {
			return fmt.Errorf("message to the own ring: %w", err)
		}
		return checkMsgRingOverflow(src, dst)
	})
}

// checkMsgRingOverflow sends more messages than the CQ of dst holds and
// verifies that dst receives them in order.
func checkMsgRingOverflow(src, dst *taskRingHelper) error {
	n := dst.params.CqEntries + 4
	for i := range n {
		if err := submitWaitOps(src, map[uint64]int32{1: 0}, msgDataOp(dst.ringFD, uint64(i), i+1, 1)); err != nil {
			return fmt.Errorf("message %d: %w", i, err)
		}
	}
	flags, err := getUserU32(dst.task, dst.ringsAddr+hostarch.Addr(dst.params.SqOff.Flags))
	if err != nil {
		return err
	}
	if flags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
		return fmt.Errorf("target SQ flags = %#x, want IORING_SQ_CQ_OVERFLOW", flags)
	}
	for i := range n {
		if err := expectMsgCQE(dst, linux.IOUringCqe{UserData: uint64(i), Res: int32(i + 1)}); err != nil {
			return fmt.Errorf("overflowed message %d: %w", i, err)
		}
	}
	return nil
}

// msgRingFieldRig holds the descriptors of TestIOUringMsgRingFields.
type msgRingFieldRig struct {
	src, dst *taskRingHelper
	// disabledFD is a ring with IORING_SETUP_R_DISABLED, noTableFD a ring
	// without a fixed file table, regFD a regular file, and opathFD an O_PATH
	// file.
	disabledFD, noTableFD, regFD, opathFD int32
	// personality is a registered personality of src.
	personality uint16
}

func newMsgRingFieldRig(task *kernel.Task, scratch hostarch.Addr) (*msgRingFieldRig, error) {
	rig := &msgRingFieldRig{}
	var err error
	if rig.src, err = newTaskRingHelper(task, scratch, 16, 0); err != nil {
		return nil, err
	}
	if rig.dst, err = newTaskRingHelper(task, scratch, 16, 0); err != nil {
		return nil, err
	}
	disabled, err := newTaskRingHelper(task, scratch, 4, linux.IORING_SETUP_R_DISABLED)
	if err != nil {
		return nil, err
	}
	noTable, err := newTaskRingHelper(task, scratch, 4, 0)
	if err != nil {
		return nil, err
	}
	rig.disabledFD, rig.noTableFD = disabled.ringFD, noTable.ringFD
	id, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(rig.src.ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY},
	})
	if err != nil {
		return nil, fmt.Errorf("IORING_REGISTER_PERSONALITY: %w", err)
	}
	rig.personality = uint16(id)
	if rig.regFD, err = createTaskRegularFD(task, "/msg-ring-regular", []byte("payload")); err != nil {
		return nil, err
	}
	if rig.opathFD, err = openOPathFD(task, "/msg-ring-opath"); err != nil {
		return nil, err
	}
	if err := registerFixedTable(rig.src, scratch+768, []int32{rig.regFD, -1}); err != nil {
		return nil, err
	}
	return rig, registerFixedTable(rig.dst, scratch+768, []int32{-1, -1, -1, -1})
}

// TestIOUringMsgRingFields covers the checks of Linux v6.18
// __io_msg_ring_prep and the checks that depend on the command, which run at
// issue time after the lookup of the target.
func TestIOUringMsgRingFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-fields")
	h.run(t, func(task *kernel.Task) error {
		rig, err := newMsgRingFieldRig(task, h.scratch)
		if err != nil {
			return err
		}
		if err := runWaitOpSteps(rig.src, rig.dataSteps()); err != nil {
			return fmt.Errorf("MSG_DATA: %w", err)
		}
		if err := runWaitOpSteps(rig.src, rig.sendFDSteps()); err != nil {
			return fmt.Errorf("SEND_FD: %w", err)
		}
		return nil
	})
}

func (rig *msgRingFieldRig) dataSteps() []waitOpStep {
	einval, ebadf, ebadfd := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.EBADF), cqeErrno(linuxerr.EBADFD)
	op := msgDataOp(rig.dst.ringFD, 0, 0, 0)
	return []waitOpStep{
		{name: "buf_index", sqe: withSQE(op, func(s *rawIOUringSQE) { s.bufIndex = 1 }), want: einval, failsPrep: true},
		{name: "personality", sqe: withSQE(op, func(s *rawIOUringSQE) { s.personality = rig.personality }), want: einval, failsPrep: true},
		{name: "unknown msg_ring_flags", sqe: withSQE(op, func(s *rawIOUringSQE) { s.opFlags = 4 }), want: einval, failsPrep: true},
		{name: "bad descriptor", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = 9999 }), want: ebadf},
		{name: "O_PATH descriptor", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = rig.opathFD }), want: ebadf},
		{name: "not a ring", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = rig.regFD }), want: ebadfd},
		{name: "unknown command after the target type", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd, s.addr = rig.regFD, 99 }), want: ebadfd},
		{name: "disabled ring", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd = rig.disabledFD }), want: ebadfd},
		{name: "CQE_SKIP", sqe: withSQE(op, func(s *rawIOUringSQE) { s.opFlags = linux.IORING_MSG_RING_CQE_SKIP }), want: einval},
		{name: "CQE_SKIP before the disabled ring", sqe: withSQE(op, func(s *rawIOUringSQE) { s.fd, s.opFlags = rig.disabledFD, linux.IORING_MSG_RING_CQE_SKIP }), want: einval},
		{name: "file_index without FLAGS_PASS", sqe: withSQE(op, func(s *rawIOUringSQE) { s.spliceFD = 5 }), want: einval},
		{name: "addr3", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 = 1 }), want: einval},
		{name: "unknown command", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr = 99 }), want: einval},
		{name: "high half of addr is ignored", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr |= 1 << 32 })},
		{name: "high half of addr3 is ignored", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 = 1 << 32 })},
	}
}

func (rig *msgRingFieldRig) sendFDSteps() []waitOpStep {
	einval, ebadf, ebadfd := cqeErrno(linuxerr.EINVAL), cqeErrno(linuxerr.EBADF), cqeErrno(linuxerr.EBADFD)
	op := sendFDOp(rig.dst.ringFD, 0, 1, 0, 0)
	const alloc = linux.IORING_FILE_INDEX_ALLOC
	return []waitOpStep{
		{name: "own ring", sqe: sendFDOp(rig.src.ringFD, 0, 1, 0, 0), want: einval},
		{name: "len", sqe: withSQE(op, func(s *rawIOUringSQE) { s.length = 1 }), want: einval},
		{name: "disabled ring", sqe: sendFDOp(rig.disabledFD, 0, 1, 0, 0), want: ebadfd},
		{name: "empty source slot", sqe: sendFDOp(rig.dst.ringFD, 1, alloc, 0, 0), want: ebadf},
		{name: "source slot outside of the table", sqe: sendFDOp(rig.dst.ringFD, 7, alloc, 0, 0), want: ebadf},
		{name: "target slot outside of the table", sqe: sendFDOp(rig.dst.ringFD, 0, 5, 0, 0), want: einval},
		{name: "file_index 0", sqe: sendFDOp(rig.dst.ringFD, 0, 0, 0, 0), want: einval},
		{name: "target without a table", sqe: sendFDOp(rig.noTableFD, 0, 1, 0, 0), want: cqeErrno(linuxerr.ENXIO)},
		{name: "target without a table, file_index 0", sqe: sendFDOp(rig.noTableFD, 0, 0, 0, 0), want: cqeErrno(linuxerr.ENXIO)},
		{name: "target without a table, allocated slot", sqe: sendFDOp(rig.noTableFD, 0, alloc, 0, 0), want: cqeErrno(linuxerr.ENFILE)},
		{name: "FLAGS_PASS is ignored", sqe: withSQE(op, func(s *rawIOUringSQE) { s.opFlags = linux.IORING_MSG_RING_FLAGS_PASS })},
		{name: "high half of addr3 is ignored", sqe: withSQE(op, func(s *rawIOUringSQE) { s.addr3 |= 1 << 32 })},
	}
}

func TestIOUringMsgRingSendFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-sendfd")
	h.run(t, func(task *kernel.Task) error {
		rig, err := newMsgRingFieldRig(task, h.scratch)
		if err != nil {
			return err
		}
		const alloc = linux.IORING_FILE_INDEX_ALLOC
		for _, tc := range []struct {
			name     string
			dstIndex uint32
			flags    uint32
			want     int32
		}{
			{name: "slot 2", dstIndex: 3},
			{name: "allocated slot 0", dstIndex: alloc},
			{name: "allocated slot 1 without a target CQE", dstIndex: alloc, flags: linux.IORING_MSG_RING_CQE_SKIP, want: 1},
			{name: "allocated slot 3", dstIndex: alloc, want: 3},
			{name: "full table", dstIndex: alloc, want: cqeErrno(linuxerr.ENFILE)},
		} {
			sqe := withSQE(sendFDOp(rig.dst.ringFD, 0, tc.dstIndex, 0x500, 1), func(s *rawIOUringSQE) { s.opFlags = tc.flags })
			if err := submitWaitOps(rig.src, map[uint64]int32{1: tc.want}, sqe); err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if tc.flags == 0 && tc.want >= 0 {
				if err := expectMsgCQE(rig.dst, linux.IOUringCqe{UserData: 0x500, Res: tc.want}); err != nil {
					return fmt.Errorf("%s: target: %w", tc.name, err)
				}
			}
			if err := expectNoWaitOpCQE(rig.dst); err != nil {
				return fmt.Errorf("%s: target: %w", tc.name, err)
			}
		}
		return readFixedPayload(rig.dst, h.scratch+2048, 2)
	})
}

// readFixedPayload reads the file of slot through r and verifies its content.
func readFixedPayload(r *taskRingHelper, bufAddr hostarch.Addr, slot int32) error {
	const payload = "payload"
	read := rawIOUringSQE{
		opcode:   linux.IORING_OP_READ,
		flags:    linux.IOSQE_FIXED_FILE,
		fd:       slot,
		addr:     uint64(bufAddr),
		length:   uint32(len(payload)),
		userData: 0xf1,
	}
	if err := submitWaitOps(r, map[uint64]int32{0xf1: int32(len(payload))}, read); err != nil {
		return fmt.Errorf("READ of slot %d: %w", slot, err)
	}
	got := make([]byte, len(payload))
	if _, err := r.task.CopyInBytes(bufAddr, got); err != nil {
		return err
	}
	if string(got) != payload {
		return fmt.Errorf("slot %d holds %q, want %q", slot, got, payload)
	}
	return nil
}

// TestIOUringMsgRingToExitedSubmitter sends to a DEFER_TASKRUN ring whose
// submitter exited. Linux v6.18 installs a file from task work of the submitter,
// so SEND_FD fails with EOWNERDEAD. A message needs no submitter.
func TestIOUringMsgRingToExitedSubmitter(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-ownerdead")
	var dst *taskRingHelper
	runExitingSibling(t, h, func(task *kernel.Task) error {
		var err error
		dst, err = newTaskRingHelper(task, h.scratch, 8, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN)
		if err != nil {
			return err
		}
		return registerFixedTable(dst, h.scratch+768, []int32{-1, -1})
	})
	h.run(t, func(task *kernel.Task) error {
		rig, err := newMsgRingFieldRig(task, h.scratch)
		if err != nil {
			return err
		}
		return submitWaitOps(rig.src, map[uint64]int32{1: cqeErrno(linuxerr.EOWNERDEAD), 2: 0},
			sendFDOp(dst.ringFD, 0, linux.IORING_FILE_INDEX_ALLOC, 7, 1), msgDataOp(dst.ringFD, 9, 9, 2))
	})
}

// TestIOUringMsgRingSendFDAllocOverflowKeepsInstalledSlot verifies that a
// target CQE that fails with EOVERFLOW does not remove the installed file.
func TestIOUringMsgRingSendFDAllocOverflowKeepsInstalledSlot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendfd-no-rollback")
	lim := iouring.DefaultLimits()
	lim.MaxInflight = 2
	if err := iouring.SetLimits(h.k, lim); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		src, err := newTaskRingHelper(task, h.scratch, 4, 0)
		if err != nil {
			return err
		}
		dst, err := newTaskRingHelper(task, h.scratch, 4, linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_SINGLE_ISSUER)
		if err != nil {
			return err
		}
		regFD, err := createTaskRegularFD(task, "/sendfd-keep", []byte("payload"))
		if err != nil {
			return err
		}
		if err := registerFixedTable(src, h.scratch+512, []int32{regFD}); err != nil {
			return err
		}
		if err := registerFixedTable(dst, h.scratch+512, []int32{-1, -1}); err != nil {
			return err
		}
		// The message that dst did not receive yet holds one of the two
		// reservations, and SEND_FD itself holds the other one.
		if err := submitWaitOps(src, map[uint64]int32{1: 0}, msgDataOp(dst.ringFD, 0x10, 1, 1)); err != nil {
			return err
		}
		send := sendFDOp(dst.ringFD, 0, linux.IORING_FILE_INDEX_ALLOC, 0x20, 2)
		if err := submitWaitOps(src, map[uint64]int32{2: cqeErrno(linuxerr.EOVERFLOW)}, send); err != nil {
			return fmt.Errorf("SEND_FD: %w", err)
		}
		if err := expectMsgCQE(dst, linux.IOUringCqe{UserData: 0x10, Res: 1}); err != nil {
			return err
		}
		return readFixedPayload(dst, h.scratch+768, 0)
	})
}

// TestIOUringMsgRingDeferTaskrun verifies that a message to a DEFER_TASKRUN
// ring stays hidden until the owner of the ring asks for events.
func TestIOUringMsgRingDeferTaskrun(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-defer")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	var (
		dst     *taskRingHelper
		dstFile *vfs.FileDescription
	)
	peer.run(t, func(task *kernel.Task) error {
		var err error
		dst, err = newTaskRingHelper(task, peer.scratch, 8,
			linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_TASKRUN_FLAG)
		if err != nil {
			return err
		}
		dstFile = task.GetFile(dst.ringFD)
		return nil
	})
	h.run(t, func(task *kernel.Task) error {
		src, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		target, err := adoptRingFile(task, dstFile, dst.params)
		if err != nil {
			return err
		}
		return submitWaitOps(src, map[uint64]int32{1: 0}, msgDataOp(target.ringFD, 0xdefe01, 55, 1))
	})
	peer.run(t, func(task *kernel.Task) error {
		if err := expectNoWaitOpCQE(dst); err != nil {
			return err
		}
		flags, err := getUserU32(task, dst.ringsAddr+hostarch.Addr(dst.params.SqOff.Flags))
		if err != nil {
			return err
		}
		if flags&linux.IORING_SQ_TASKRUN == 0 {
			return fmt.Errorf("SQ flags = %#x, want IORING_SQ_TASKRUN", flags)
		}
		return expectMsgCQE(dst, linux.IOUringCqe{UserData: 0xdefe01, Res: 55})
	})
}

// TestIOUringMsgRingBidirectional lets two processes send messages to each
// other at the same time.
func TestIOUringMsgRingBidirectional(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-bidirectional")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	sides := []*ioUringTaskHarness{h, peer}
	rings := make([]*taskRingHelper, 2)
	files := make([]*vfs.FileDescription, 2)
	for i, side := range sides {
		side.run(t, func(task *kernel.Task) error {
			var err error
			if rings[i], err = newTaskRingHelper(task, side.scratch, 64, 0); err != nil {
				return err
			}
			files[i] = task.GetFile(rings[i].ringFD)
			return nil
		})
	}
	errs := make(chan error, 2)
	for i, side := range sides {
		side.task.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
			target, err := adoptRingFile(task, files[1-i], rings[1-i].params)
			if err == nil {
				err = exchangeMessages(rings[i], target.ringFD)
			}
			errs <- err
		}))
		side.pctx.Interrupt()
	}
	timeout := time.After(20 * time.Second)
	for range sides {
		select {
		case err := <-errs:
			if err != nil {
				t.Error(err)
			}
		case <-timeout:
			t.Fatal("two rings that send to each other did not finish")
		}
	}
}

// exchangeMessages sends 40 messages to target and receives 40 on r. The tags
// of its own requests start at 1000.
func exchangeMessages(r *taskRingHelper, target int32) error {
	const count, tag = 40, 1000
	for i := range uint64(count) {
		if err := r.submitOnly(msgDataOp(target, i, uint32(i), tag+i)); err != nil {
			return err
		}
	}
	cqes, err := r.waitN(2 * count)
	if err != nil {
		return err
	}
	seen := make(map[uint64]bool, len(cqes))
	for _, cqe := range cqes {
		want := int32(cqe.UserData)
		if cqe.UserData >= tag {
			want = 0
		}
		if cqe.Res != want || seen[cqe.UserData] {
			return fmt.Errorf("unexpected or repeated CQE %+v", cqe)
		}
		seen[cqe.UserData] = true
	}
	return nil
}

func TestIOUringMsgRingFromSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		src, err := newSQPollRingHelper(task, h.scratch, 8)
		if err != nil {
			return err
		}
		dst, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		if err := queueWaitOps(src, msgDataOp(dst.ringFD, 0x5099, 88, 1)); err != nil {
			return err
		}
		if err := expectWaitOpCQEs(src, map[uint64]int32{1: 0}); err != nil {
			return err
		}
		if err := expectMsgCQE(dst, linux.IOUringCqe{UserData: 0x5099, Res: 88}); err != nil {
			return err
		}
		return closeRing(src)
	})
}

// TestIOUringMsgRingCrossSQPollLastRef drops the last references of two SQPOLL
// rings while each poller sends messages to the other ring.
func TestIOUringMsgRingCrossSQPollLastRef(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-msg-sqpoll-ref")
	for i := range 3 {
		h.run(t, func(task *kernel.Task) error {
			if err := crossSendAndCloseRings(task, h.scratch); err != nil {
				return fmt.Errorf("attempt %d: %w", i, err)
			}
			return nil
		})
		if err := waitNoRings(h.k); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
}

func crossSendAndCloseRings(task *kernel.Task, scratch hostarch.Addr) error {
	const n = 512
	var rings [2]*taskRingHelper
	for i := range rings {
		r, err := newSQPollRingHelper(task, scratch, n)
		if err != nil {
			return err
		}
		rings[i] = r
	}
	for i, r := range rings {
		msgs := make([]rawIOUringSQE, n)
		for j := range msgs {
			msgs[j] = msgDataOp(rings[1-i].ringFD, uint64(j), 1, uint64(j))
		}
		if err := queueWaitOps(r, msgs...); err != nil {
			return err
		}
	}
	for _, r := range rings {
		if err := waitFirstCQE(task, r.ringsAddr, r.params, "poller"); err != nil {
			return err
		}
		// The first CQE is a source with 0 or a target with 1.
		cqe, err := getUserCQE(task, r.ringsAddr, r.params, 0)
		if err != nil {
			return err
		}
		if cqe.Res != 0 && cqe.Res != 1 {
			return fmt.Errorf("first CQE = %+v, want result 0 or 1", cqe)
		}
	}
	for _, r := range rings {
		if err := closeRing(r); err != nil {
			return err
		}
	}
	return nil
}

// TestIOUringRegisterSendMsgRingFields covers the order of the checks in Linux
// v6.18 io_uring_register_send_msg_ring and io_uring_sync_msg_ring.
func TestIOUringRegisterSendMsgRingFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-reg-msg-fields")
	h.run(t, func(task *kernel.Task) error {
		rig, err := newMsgRingFieldRig(task, h.scratch)
		if err != nil {
			return err
		}
		op := msgDataOp(rig.dst.ringFD, 0x77, 5, 0)
		for _, tc := range []struct {
			name string
			edit func(*rawIOUringSQE)
			want error
		}{
			{name: "sqe.flags", edit: func(s *rawIOUringSQE) { s.flags = linux.IOSQE_ASYNC }, want: linuxerr.EINVAL},
			{name: "opcode 0", edit: func(s *rawIOUringSQE) { s.opcode = 0 }, want: linuxerr.EINVAL},
			{name: "buf_index", edit: func(s *rawIOUringSQE) { s.bufIndex = 1 }, want: linuxerr.EINVAL},
			{name: "personality", edit: func(s *rawIOUringSQE) { s.personality = 1 }, want: linuxerr.EINVAL},
			{name: "unknown msg_ring_flags", edit: func(s *rawIOUringSQE) { s.opFlags = 4 }, want: linuxerr.EINVAL},
			{name: "SEND_FD before the descriptor", edit: func(s *rawIOUringSQE) { s.addr, s.fd = linux.IORING_MSG_SEND_FD, 9999 }, want: linuxerr.EINVAL},
			{name: "bad descriptor", edit: func(s *rawIOUringSQE) { s.fd = 9999 }, want: linuxerr.EBADF},
			{name: "O_PATH descriptor", edit: func(s *rawIOUringSQE) { s.fd = rig.opathFD }, want: linuxerr.EBADF},
			{name: "not a ring", edit: func(s *rawIOUringSQE) { s.fd = rig.regFD }, want: linuxerr.EBADFD},
			{name: "CQE_SKIP after the ring check", edit: func(s *rawIOUringSQE) { s.fd, s.opFlags = rig.regFD, linux.IORING_MSG_RING_CQE_SKIP }, want: linuxerr.EBADFD},
			{name: "CQE_SKIP", edit: func(s *rawIOUringSQE) { s.opFlags = linux.IORING_MSG_RING_CQE_SKIP }, want: linuxerr.EINVAL},
			{name: "addr3", edit: func(s *rawIOUringSQE) { s.addr3 = 1 }, want: linuxerr.EINVAL},
			{name: "file_index without FLAGS_PASS", edit: func(s *rawIOUringSQE) { s.spliceFD = 1 }, want: linuxerr.EINVAL},
			{name: "ignored fields", edit: func(s *rawIOUringSQE) { s.ioPrio, s.pad2, s.addr3, s.addr = 1, 1, 1<<32, 1<<32|linux.IORING_MSG_DATA }},
		} {
			sqe := withSQE(op, tc.edit).marshal()
			if _, err := task.CopyOutBytes(h.scratch+1024, sqe[:]); err != nil {
				return err
			}
			err := registerIOUringOp(task, -1, linux.IORING_REGISTER_SEND_MSG_RING, h.scratch+1024, 1)
			if cqeErrno(err) != cqeErrno(tc.want) {
				return fmt.Errorf("%s: error = %w, want %w", tc.name, err, tc.want)
			}
		}
		return expectMsgCQE(rig.dst, linux.IOUringCqe{UserData: 0x77, Res: 5})
	})
}
