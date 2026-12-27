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

//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h.
const (
	ioRingOpMsgRing           = 40
	ioRingRegisterSendMsgRing = 31

	ioRingMsgData          = 0
	ioRingMsgSendFD        = 1
	ioRingMsgRingCQESkip   = 1 << 0
	ioRingMsgRingFlagsPass = 1 << 1

	msgRingRegisterFiles = 2
	// msgRingIndexAlloc is IORING_FILE_INDEX_ALLOC in an int32 field.
	msgRingIndexAlloc = -1
)

var msgRingSubtests = []subtest{
	{"msg-ring-data", withRing(0, testMsgRingData)},
	{"msg-ring-self", withRing(0, testMsgRingSelf)},
	{"msg-ring-errors", withRing(0, testMsgRingErrors)},
	{"msg-ring-overflow", withRing(0, testMsgRingOverflow)},
	{"msg-ring-defer-taskrun", withRing(0, testMsgRingDeferTaskrun)},
	{"msg-ring-send-fd", withRing(0, testMsgRingSendFD)},
	{"msg-ring-bidirectional", testMsgRingBidirectional},
	{"send-msg-ring", withRing(0, testRegisterSendMsgRing)},
	{"msg-ring-sqpoll", withRing(ioRingSetupSQPoll, testMsgRingData)},
}

func msgDataSQE(target *probeRing, data uint64, res uint32, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(target.fd), Addr: ioRingMsgData, Off: data, Len: res, UserData: userData}
}

// msgSendFDSQE sends slot 0 of the submitting ring to slot dstIndex-1 of
// target.
func msgSendFDSQE(target *probeRing, dstIndex int32, data, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(target.fd), Addr: ioRingMsgSendFD, Off: data, SpliceFD: dstIndex, UserData: userData}
}

func testMsgRingData(a *probeRing) error {
	return withRing(0, func(b *probeRing) error {
		if err := runOp(a, "source of data", msgDataSQE(b, 0x12345678, 42, 1), 0); err != nil {
			return err
		}
		if err := expectOps(b, "target of data", ioUringCQE{UserData: 0x12345678, Res: 42}); err != nil {
			return err
		}
		sqe := msgDataSQE(b, 0xaa01, 7, 2)
		sqe.OpFlags, sqe.SpliceFD = ioRingMsgRingFlagsPass, 0x55aa0010
		if err := runOp(a, "source of data with flags", sqe, 0); err != nil {
			return err
		}
		return expectOps(b, "target of data with flags", ioUringCQE{UserData: 0xaa01, Res: 7, Flags: 0x55aa0010})
	})()
}

func testMsgRingSelf(r *probeRing) error {
	if err := submitOps(r, msgDataSQE(r, 0x5e1f, 19, 20)); err != nil {
		return err
	}
	if err := expectOps(r, "data to the same ring", ioUringCQE{UserData: 0x5e1f, Res: 19}, ioUringCQE{UserData: 20}); err != nil {
		return err
	}
	return runOp(r, "descriptor to the same ring", msgSendFDSQE(r, 1, 0, 21), probeErrno(unix.EINVAL))
}

func testMsgRingErrors(r *probeRing) error {
	disabled, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupRDisabled, 0)
	if err != nil {
		return err
	}
	defer disabled.Close()
	return withPipe(func(rfd, _ int, _ func()) error {
		skip := msgDataSQE(r, 0, 0, 4)
		skip.OpFlags = ioRingMsgRingCQESkip
		for _, tc := range []struct {
			name string
			sqe  ioUringSQE
			want unix.Errno
		}{
			{"target is a pipe", ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(rfd), UserData: 1}, unix.EBADFD},
			{"closed target", ioUringSQE{Opcode: ioRingOpMsgRing, FD: 99999, UserData: 2}, unix.EBADF},
			{"disabled target", msgDataSQE(disabled, 0, 0, 3), unix.EBADFD},
			{"CQE_SKIP with data", skip, unix.EINVAL},
		} {
			if err := runOp(r, tc.name, tc.sqe, probeErrno(tc.want)); err != nil {
				return err
			}
		}
		return nil
	})
}

func testMsgRingOverflow(a *probeRing) error {
	b, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupCQSize, 4)
	if err != nil {
		return err
	}
	defer b.Close()
	const total = 10
	for i := range uint32(total) {
		if err := runOp(a, "source", msgDataSQE(b, uint64(0x800+i), i+1, 1), 0); err != nil {
			return err
		}
	}
	if b.sqFlags()&ioRingSQCQOverflow == 0 {
		return fmt.Errorf("sq.flags of the target = %#x, want IORING_SQ_CQ_OVERFLOW", b.sqFlags())
	}
	for i := range uint32(total) {
		if err := expectOps(b, "target", ioUringCQE{UserData: uint64(0x800 + i), Res: int32(i + 1)}); err != nil {
			return err
		}
	}
	return nil
}

func testMsgRingDeferTaskrun(a *probeRing) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return withRing(ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag, func(b *probeRing) error {
		sent := make(chan error, 1)
		go func() { sent <- runOp(a, "source", msgDataSQE(b, 0xdefe, 33, 1), 0) }()
		if err := <-sent; err != nil {
			return err
		}
		if tail, flags := b.cqTail(), b.sqFlags(); tail != 0 || flags&ioRingSQTaskrun == 0 {
			return fmt.Errorf("target before GETEVENTS: cq.tail = %d, sq.flags = %#x, want 0 and IORING_SQ_TASKRUN", tail, flags)
		}
		return expectOps(b, "target", ioUringCQE{UserData: 0xdefe, Res: 33})
	})()
}

func testMsgRingSendFD(a *probeRing) error {
	const payload = "msg-ring-send-fd-data"
	fd, dir, err := probeTempFile("iouring-sendfd-", []byte(payload))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)
	return withRing(0, func(b *probeRing) error {
		for r, fds := range map[*probeRing][]int32{a: {int32(fd)}, b: {-1, -1, -1, -1}} {
			if _, errno := r.register(msgRingRegisterFiles, unsafe.Pointer(&fds[0]), uint32(len(fds))); errno != 0 {
				return fmt.Errorf("IORING_REGISTER_FILES: %w", errno)
			}
		}
		if err := runOp(a, "source with slot 2", msgSendFDSQE(b, 3, 0x5f01, 1), 0); err != nil {
			return err
		}
		if err := errors.Join(expectOps(b, "target with slot 2", ioUringCQE{UserData: 0x5f01}), readFixedSlot(b, 2, payload)); err != nil {
			return err
		}
		// An allocated slot is the result of the target CQE.
		if err := runOp(a, "source with an allocated slot", msgSendFDSQE(b, msgRingIndexAlloc, 0x5f02, 2), 0); err != nil {
			return err
		}
		if err := errors.Join(expectOps(b, "target with an allocated slot", ioUringCQE{UserData: 0x5f02}), readFixedSlot(b, 0, payload)); err != nil {
			return err
		}
		// CQE_SKIP moves the slot to the source CQE.
		skip := msgSendFDSQE(b, msgRingIndexAlloc, 0x5f03, 3)
		skip.OpFlags = ioRingMsgRingCQESkip
		if err := runOp(a, "source with CQE_SKIP", skip, 1); err != nil {
			return err
		}
		if b.cqTail() != b.cqHead() {
			return fmt.Errorf("IORING_MSG_RING_CQE_SKIP posted a CQE on the target")
		}
		return readFixedSlot(b, 1, payload)
	})()
}

// readFixedSlot reads a file through a fixed table slot of r.
func readFixedSlot(r *probeRing, slot int32, want string) error {
	buf := newShared[[64]byte]()
	if err := runOp(r, "read", ioUringSQE{
		Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: slot,
		Addr: userPtr(buf), Len: uint32(len(buf)), UserData: 0xf00d,
	}, int32(len(want))); err != nil {
		return fmt.Errorf("slot %d: %w", slot, err)
	}
	if got := string(buf[:len(want)]); got != want {
		return fmt.Errorf("slot %d holds %q, want %q", slot, got, want)
	}
	return nil
}

func testMsgRingBidirectional() error {
	const flags = ioRingSetupNoSQArray | ioRingSetupCQSize
	a, err := openRing(32, flags, 256)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := openRing(32, flags, 256)
	if err != nil {
		return err
	}
	defer b.Close()
	done := make(chan error, 1)
	go func() { done <- exchangeMsgs(a, b) }()
	return errors.Join(exchangeMsgs(b, a), <-done)
}

// exchangeMsgs sends messages to peer while peer sends the same number to me.
func exchangeMsgs(me, peer *probeRing) error {
	const count, peerData = 64, 0x1000
	var want []ioUringCQE
	for i := range uint32(count) {
		if err := submitOps(me, msgDataSQE(peer, uint64(peerData+i), i, uint64(i))); err != nil {
			return err
		}
		want = append(want, ioUringCQE{UserData: uint64(i)}, ioUringCQE{UserData: uint64(peerData + i), Res: int32(i)})
	}
	return expectOps(me, "exchange", want...)
}

func testRegisterSendMsgRing(b *probeRing) error {
	sqe := newShared[ioUringSQE]()
	*sqe = msgDataSQE(b, 0x9988, 51, 0)
	sqe.OpFlags, sqe.SpliceFD = ioRingMsgRingFlagsPass, 0x3300
	if _, errno := rawRegister(-1, ioRingRegisterSendMsgRing, unsafe.Pointer(sqe), 1); errno != 0 {
		return fmt.Errorf("IORING_REGISTER_SEND_MSG_RING: %w", errno)
	}
	return expectOps(b, "target", ioUringCQE{UserData: 0x9988, Res: 51, Flags: 0x3300})
}
