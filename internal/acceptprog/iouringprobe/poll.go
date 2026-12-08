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
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h,
// include/uapi/asm-generic/poll.h, and include/uapi/linux/eventpoll.h (v6.12).
const (
	ioRingOpPollAdd    = 6
	ioRingOpPollRemove = 7
	ioRingOpEpollCtl   = 29
	ioRingOpEpollWait  = 59

	ioRingFeatPoll32Bits = 1 << 6

	ioRingPollAddMulti       = 1 << 0
	ioRingPollUpdateEvents   = 1 << 1
	ioRingPollUpdateUserData = 1 << 2
	ioRingPollAddLevel       = 1 << 3

	pollIn    = 0x0001
	pollOut   = 0x0004
	pollErr   = 0x0008
	pollHup   = 0x0010
	pollRdHup = 0x2000

	epollExclusive = 1 << 28
	epollOneshot   = 1 << 30
	epollET        = 1 << 31
)

func init() {
	registerSubtest("poll", "poll-oneshot", testPollOneshot)
	registerSubtest("poll", "poll-multishot", testPollMultishot)
	registerSubtest("poll", "poll-level", testPollLevel)
	registerSubtest("poll", "poll-update", testPollUpdate)
	registerSubtest("poll", "poll-remove", testPollRemove)
	registerSubtest("poll", "poll-32bits", testPoll32Bits)
	registerSubtest("poll", "poll-ring-fd-close", testPollRingFDClose)
	registerSubtest("poll", "epoll-ctl", testEpollCtl)
	registerSubtest("poll", "epoll-wait", testEpollWait)
}

func makeProbePipe() (int, int, error) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return -1, -1, fmt.Errorf("pipe2: %w", err)
	}
	return fds[0], fds[1], nil
}

func testPollOneshot() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	wClosed := false
	defer func() {
		if !wClosed {
			_ = unix.Close(wfd)
		}
	}()

	// Arm one-shot POLLIN on empty pipe, then write from a goroutine.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		OpFlags:  pollIn,
		UserData: 101,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm oneshot = (%d, %v), want (1, 0)", n, errno)
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("cq.tail before write = %d, want 0", r.cqTail())
	}

	writeErr := make(chan error, 1)
	go func() {
		_, werr := unix.Write(wfd, []byte("ok"))
		writeErr <- werr
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait oneshot: %v", errno)
	}
	if werr := <-writeErr; werr != nil {
		return fmt.Errorf("pipe write: %w", werr)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 101 || cqe.Res&pollIn == 0 || cqe.Flags != 0 {
		return fmt.Errorf("oneshot cqe = %+v, want UserData=101 POLLIN Flags=0", cqe)
	}
	r.setCQHead(1)

	// Already-ready pipe completes immediately inline.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		OpFlags:  pollIn,
		UserData: 102,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("inline oneshot = (%d, %v), want (1, 0)", n, errno)
	}
	cqe = r.readCQE(1)
	if cqe.UserData != 102 || cqe.Res&pollIn == 0 || cqe.Flags != 0 {
		return fmt.Errorf("inline oneshot cqe = %+v, want UserData=102 POLLIN Flags=0", cqe)
	}
	r.setCQHead(2)

	// Drain data, arm poll with events=0, close write end to verify implicit POLLHUP.
	var buf [8]byte
	if _, err := unix.Read(rfd, buf[:]); err != nil {
		return fmt.Errorf("drain pipe: %w", err)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		OpFlags:  0,
		UserData: 103,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm hup poll = (%d, %v)", n, errno)
	}
	wClosed = true
	if err := unix.Close(wfd); err != nil {
		return fmt.Errorf("close write end: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait hup: %v", errno)
	}
	cqe = r.readCQE(2)
	if cqe.UserData != 103 || cqe.Res&pollHup == 0 || cqe.Flags != 0 {
		return fmt.Errorf("hup cqe = %+v, want UserData=103 POLLHUP Flags=0", cqe)
	}
	r.setCQHead(3)
	return nil
}

func testPollMultishot() error {
	r, _, err := openRing(4, ioRingSetupCQSize|ioRingSetupNoSQArray, 4)
	if err != nil {
		return err
	}
	defer r.Close()

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn,
		UserData: 201,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm multishot = (%d, %v)", n, errno)
	}

	var head uint32
	for i := range 3 {
		if _, err := unix.Write(wfd, []byte("m")); err != nil {
			return fmt.Errorf("write %d: %w", i, err)
		}
		if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
			return fmt.Errorf("wait multishot %d: %v", i, errno)
		}
		cqe := r.readCQE(head)
		if cqe.UserData != 201 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore == 0 {
			return fmt.Errorf("multishot cqe[%d] = %+v, want POLLIN|F_MORE", i, cqe)
		}
		head++
		r.setCQHead(head)
	}

	// Fill all 4 CQ slots with NOPs without advancing cq.head, then trigger the
	// multishot poll so CQ overflow forces termination without F_MORE.
	for i := range uint32(4) {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(300 + i)})
	}
	if n, errno := r.enter(4, 4, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("fill CQ with NOPs = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(wfd, []byte("o")); err != nil {
		return fmt.Errorf("overflow write: %w", err)
	}
	// Consume the 4 NOPs so the overflowed final multishot CQE flushes in.
	for i := range uint32(4) {
		cqe := r.readCQE(head)
		if cqe.UserData != uint64(300+i) || cqe.Res != 0 {
			return fmt.Errorf("nop cqe[%d] = %+v", i, cqe)
		}
		head++
	}
	r.setCQHead(head)
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait overflow-terminated CQE: %v", errno)
	}
	cqe := r.readCQE(head)
	if cqe.UserData != 201 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore != 0 {
		return fmt.Errorf("final overflow cqe = %+v, want UserData=201 POLLIN without F_MORE", cqe)
	}
	head++
	r.setCQHead(head)

	// Confirm no further CQEs arrive after multishot termination.
	if _, err := unix.Write(wfd, []byte("x")); err != nil {
		return fmt.Errorf("post-termination write: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 30*time.Millisecond); errno != unix.ETIME {
		return fmt.Errorf("post-termination wait errno = %v, want ETIME", errno)
	}
	return nil
}

func testPollLevel() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	// Pre-fill 8 bytes so the level is already high before POLL_ADD_LEVEL.
	if _, err := unix.Write(wfd, []byte("12345678")); err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		Len:      ioRingPollAddMulti | ioRingPollAddLevel,
		OpFlags:  pollIn,
		UserData: 301,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit level multishot = (%d, %v)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 301 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("level initial cqe = %+v, want POLLIN|F_MORE", cqe)
	}
	r.setCQHead(1)

	// Read only 4 bytes; 4 bytes remain unread, yet no CQE storm may happen.
	var part [4]byte
	if _, err := unix.Read(rfd, part[:]); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 30*time.Millisecond); errno != unix.ETIME {
		return fmt.Errorf("unread level wait errno = %v, want ETIME (no CQE storm)", errno)
	}

	// Writing more bytes triggers a new notification and posts CQE #2.
	if _, err := unix.Write(wfd, []byte("abcd")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait level wake: %v", errno)
	}
	cqe = r.readCQE(1)
	if cqe.UserData != 301 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("level wake cqe = %+v, want POLLIN|F_MORE", cqe)
	}
	r.setCQHead(2)

	// Cancel the level multishot cleanly.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollRemove,
		FD:       -1,
		Addr:     301,
		UserData: 302,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("remove level multishot = (%d, %v)", n, errno)
	}
	r.setCQHead(4)
	return nil
}

func testPollUpdate() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	// 1. Arm multishot poll with ud=401, update user_data to 402, verify wake uses 402.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn,
		UserData: 401,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollRemove,
		FD:       -1,
		Addr:     401,
		Off:      402,
		Len:      ioRingPollUpdateUserData,
		UserData: 403,
	})
	if n, errno := r.enter(2, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm+update user_data = (%d, %v)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 403 || cqe.Res != 0 {
		return fmt.Errorf("update user_data cqe = %+v, want UserData=403 Res=0", cqe)
	}
	r.setCQHead(1)

	if _, err := unix.Write(wfd, []byte("u")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait updated user_data: %v", errno)
	}
	cqe = r.readCQE(1)
	if cqe.UserData != 402 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("updated wake cqe = %+v, want UserData=402 POLLIN|F_MORE", cqe)
	}
	r.setCQHead(2)

	// 2. Update events and user_data (402 to 404) on the already-readable pipe.
	// Linux io_uring/poll.c:io_poll_update replaces only the low 16 event bits
	// (0xffff) and preserves multishot state (liburing test/poll-mshot-update),
	// so the resulting CQE retains IORING_CQE_F_MORE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollRemove,
		FD:       -1,
		Addr:     402,
		Off:      404,
		Len:      ioRingPollUpdateEvents | ioRingPollUpdateUserData,
		OpFlags:  pollIn,
		UserData: 405,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("update events+ud = (%d, %v)", n, errno)
	}
	var sawTarget, sawOp bool
	for i := range uint32(2) {
		c := r.readCQE(2 + i)
		switch c.UserData {
		case 404:
			if c.Res&pollIn == 0 || c.Flags&ioRingCQEFMore == 0 {
				return fmt.Errorf("updated target cqe = %+v, want POLLIN|F_MORE (Linux io_poll_update preserves multishot)", c)
			}
			sawTarget = true
		case 405:
			if c.Res != 0 {
				return fmt.Errorf("update op cqe = %+v, want Res=0", c)
			}
			sawOp = true
		default:
			return fmt.Errorf("unexpected cqe = %+v", c)
		}
	}
	if !sawTarget || !sawOp {
		return fmt.Errorf("missing update CQEs target=%v op=%v", sawTarget, sawOp)
	}
	r.setCQHead(4)
	return nil
}

func testPollRemove() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		OpFlags:  pollIn,
		UserData: 501,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollRemove,
		FD:       -1,
		Addr:     501,
		UserData: 502,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm+remove = (%d, %v)", n, errno)
	}
	var sawCancel, sawRem bool
	for i := range uint32(2) {
		c := r.readCQE(i)
		switch c.UserData {
		case 501:
			if c.Res != -int32(unix.ECANCELED) {
				return fmt.Errorf("cancelled poll cqe = %+v, want -ECANCELED", c)
			}
			sawCancel = true
		case 502:
			if c.Res != 0 {
				return fmt.Errorf("remove cqe = %+v, want Res=0", c)
			}
			sawRem = true
		}
	}
	if !sawCancel || !sawRem {
		return fmt.Errorf("missing cancel=%v rem=%v", sawCancel, sawRem)
	}
	r.setCQHead(2)

	// Second remove of same user_data returns -ENOENT.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollRemove,
		FD:       -1,
		Addr:     501,
		UserData: 503,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("second remove = (%d, %v)", n, errno)
	}
	cqe := r.readCQE(2)
	if cqe.UserData != 503 || cqe.Res != -int32(unix.ENOENT) {
		return fmt.Errorf("second remove cqe = %+v, want -ENOENT", cqe)
	}
	r.setCQHead(3)
	return nil
}

func testPoll32Bits() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.Features&ioRingFeatPoll32Bits == 0 {
		return fmt.Errorf("IORING_FEAT_POLL_32BITS missing from features %#x", r.params.Features)
	}

	// 1. POLLRDHUP on AF_UNIX SOCK_STREAM socketpair peer shutdown.
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(sv[0]),
		OpFlags:  pollRdHup | epollExclusive,
		UserData: 601,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm rdhup poll = (%d, %v)", n, errno)
	}
	if err := unix.Shutdown(sv[1], unix.SHUT_WR); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait rdhup: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 601 || cqe.Res&pollRdHup == 0 || uint32(cqe.Res)&epollExclusive != 0 {
		return fmt.Errorf("rdhup cqe = %+v, want POLLRDHUP without EPOLLEXCLUSIVE", cqe)
	}
	r.setCQHead(1)

	// 2. 32-bit EPOLLONESHOT (bit 30) overrides IORING_POLL_ADD_MULTI.
	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)
	if _, err := unix.Write(wfd, []byte("1")); err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rfd),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn | epollOneshot,
		UserData: 602,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit 32bit oneshot = (%d, %v)", n, errno)
	}
	cqe = r.readCQE(1)
	if cqe.UserData != 602 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore != 0 {
		return fmt.Errorf("32bit oneshot cqe = %+v, want POLLIN without F_MORE", cqe)
	}
	r.setCQHead(2)
	return nil
}

func testPollRingFDClose() error {
	rA, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer rA.Close()

	rB, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	rBClosed := false
	defer func() {
		if !rBClosed {
			rB.Close()
		}
	}()

	// Arm multishot POLLIN on ring B inside ring A.
	rA.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(rB.fd),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn,
		UserData: 701,
	})
	if n, errno := rA.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm ringB poll = (%d, %v)", n, errno)
	}

	// Post a NOP on ring B; ring A must receive POLLIN|F_MORE.
	rB.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1})
	if n, errno := rB.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("ringB NOP = (%d, %v)", n, errno)
	}
	if errno := waitCQETimeout(rA, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait ringA POLLIN: %v", errno)
	}
	cqe := rA.readCQE(0)
	if cqe.UserData != 701 || cqe.Res&pollIn == 0 || cqe.Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("ringA POLLIN cqe = %+v, want POLLIN|F_MORE", cqe)
	}
	rA.setCQHead(1)
	rB.setCQHead(1)

	// Close ring B; weak target ref allows Release to run and deliver POLLHUP without F_MORE.
	rBClosed = true
	rB.Close()
	if errno := waitCQETimeout(rA, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait ringA POLLHUP: %v", errno)
	}
	cqe = rA.readCQE(1)
	if cqe.UserData != 701 || cqe.Res&pollHup == 0 || cqe.Flags != 0 {
		return fmt.Errorf("ringA POLLHUP cqe = %+v, want POLLHUP Flags=0", cqe)
	}
	rA.setCQHead(2)

	// Mutual ring-on-ring polling closes cleanly without leaking or hanging.
	rC, _, err := openRing(4, ioRingSetupNoSQArray, 8)
	if err != nil {
		return err
	}
	rD, _, err := openRing(4, ioRingSetupNoSQArray, 8)
	if err != nil {
		rC.Close()
		return err
	}
	rC.pushSQE(ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(rD.fd), OpFlags: pollIn, UserData: 710})
	if n, errno := rC.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		rC.Close()
		rD.Close()
		return fmt.Errorf("mutual rC->rD = (%d, %v)", n, errno)
	}
	rD.pushSQE(ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(rC.fd), OpFlags: pollIn, UserData: 711})
	if n, errno := rD.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		rC.Close()
		rD.Close()
		return fmt.Errorf("mutual rD->rC = (%d, %v)", n, errno)
	}
	rC.Close()
	rD.Close()
	return nil
}

func testEpollCtl() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return fmt.Errorf("epoll_create1: %w", err)
	}
	defer unix.Close(epfd)

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	tmpFile, err := os.CreateTemp("", "iouring-epoll-reg-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	var cqHead uint32
	runCtl := func(op uint32, fd int, ev *unix.EpollEvent, ud uint64) (int32, error) {
		var addr uint64
		if ev != nil {
			addr = uint64(uintptr(unsafe.Pointer(ev)))
		}
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpEpollCtl,
			FD:       int32(epfd),
			Off:      uint64(uint32(int32(fd))),
			Addr:     addr,
			Len:      op,
			UserData: ud,
		})
		if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
			return 0, fmt.Errorf("enter epoll_ctl(%d) = (%d, %v)", op, n, errno)
		}
		c := r.readCQE(cqHead)
		cqHead++
		r.setCQHead(cqHead)
		if c.UserData != ud {
			return 0, fmt.Errorf("epoll_ctl ud = %d, want %d", c.UserData, ud)
		}
		return c.Res, nil
	}

	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(rfd), Pad: 0x42}
	if res, err := runCtl(unix.EPOLL_CTL_ADD, rfd, &ev, 801); err != nil || res != 0 {
		return fmt.Errorf("EPOLL_CTL_ADD = (%d, %v), want 0", res, err)
	}
	if res, err := runCtl(unix.EPOLL_CTL_ADD, rfd, &ev, 802); err != nil || res != -int32(unix.EEXIST) {
		return fmt.Errorf("duplicate ADD = (%d, %v), want -EEXIST", res, err)
	}
	if res, err := runCtl(unix.EPOLL_CTL_ADD, int(tmpFile.Fd()), &ev, 803); err != nil || res != -int32(unix.EPERM) {
		return fmt.Errorf("regular file ADD = (%d, %v), want -EPERM", res, err)
	}
	if res, err := runCtl(unix.EPOLL_CTL_ADD, epfd, &ev, 804); err != nil || res != -int32(unix.EINVAL) {
		return fmt.Errorf("self ADD = (%d, %v), want -EINVAL", res, err)
	}
	ev.Pad = 0x99
	if res, err := runCtl(unix.EPOLL_CTL_MOD, rfd, &ev, 805); err != nil || res != 0 {
		return fmt.Errorf("EPOLL_CTL_MOD = (%d, %v), want 0", res, err)
	}
	if res, err := runCtl(unix.EPOLL_CTL_DEL, rfd, nil, 806); err != nil || res != 0 {
		return fmt.Errorf("EPOLL_CTL_DEL = (%d, %v), want 0", res, err)
	}
	if res, err := runCtl(unix.EPOLL_CTL_DEL, rfd, nil, 807); err != nil || res != -int32(unix.ENOENT) {
		return fmt.Errorf("second DEL = (%d, %v), want -ENOENT", res, err)
	}
	return nil
}

func testEpollWait() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return fmt.Errorf("epoll_create1: %w", err)
	}
	defer unix.Close(epfd)

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(rfd), Pad: 0x777}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpEpollCtl,
		FD:       int32(epfd),
		Off:      uint64(uint32(int32(rfd))),
		Addr:     uint64(uintptr(unsafe.Pointer(&ev))),
		Len:      unix.EPOLL_CTL_ADD,
		UserData: 901,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("epoll_ctl add = (%d, %v)", n, errno)
	}
	if c := r.readCQE(0); c.Res != 0 {
		return fmt.Errorf("epoll_ctl add cqe = %+v", c)
	}
	r.setCQHead(1)

	// Arm IORING_OP_EPOLL_WAIT on empty epoll, then write to the pipe from another goroutine.
	var out [4]unix.EpollEvent
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpEpollWait,
		FD:       int32(epfd),
		Addr:     uint64(uintptr(unsafe.Pointer(&out[0]))),
		Len:      uint32(len(out)),
		UserData: 902,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm epoll_wait = (%d, %v)", n, errno)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, werr := unix.Write(wfd, []byte("ev"))
		writeErr <- werr
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait epoll_wait: %v", errno)
	}
	if werr := <-writeErr; werr != nil {
		return fmt.Errorf("pipe write: %w", werr)
	}
	cqe := r.readCQE(1)
	if cqe.UserData != 902 || cqe.Res != 1 {
		return fmt.Errorf("epoll_wait cqe = %+v, want UserData=902 Res=1", cqe)
	}
	if out[0].Events&unix.EPOLLIN == 0 || out[0].Fd != int32(rfd) || out[0].Pad != 0x777 {
		return fmt.Errorf("epoll_wait event[0] = %+v, want EPOLLIN Fd=%d Pad=0x777", out[0], rfd)
	}
	r.setCQHead(2)

	// Invalid maxevents=0 returns -EINVAL.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpEpollWait,
		FD:       int32(epfd),
		Addr:     uint64(uintptr(unsafe.Pointer(&out[0]))),
		Len:      0,
		UserData: 903,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("epoll_wait(0) = (%d, %v)", n, errno)
	}
	if c := r.readCQE(2); c.UserData != 903 || c.Res != -int32(syscall.EINVAL) {
		return fmt.Errorf("epoll_wait(0) cqe = %+v, want -EINVAL", c)
	}
	r.setCQHead(3)
	return nil
}
