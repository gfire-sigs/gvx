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
	"unsafe"

	"golang.org/x/sys/unix"
)

// testPollReadyOrder arms multishot polls on a pipe that is ready. Linux v6.18
// __io_arm_poll_handler leaves their CQEs to task work, so these CQEs follow
// the CQEs of the whole submission.
func testPollReadyOrder(g *opRig) error {
	_, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	nop := func(userData uint64) ioUringSQE { return ioUringSQE{Opcode: ioRingOpNOP, UserData: userData} }
	if err := g.submit(pollOp(wfd, pollOut, pollAddMulti, 1), nop(2)); err != nil {
		return err
	}
	if err := errors.Join(
		g.next("NOP after the poll", ioUringCQE{UserData: 2}),
		g.next("poll", ioUringCQE{UserData: 1, Res: pollOut, Flags: ioRingCQEFMore}),
	); err != nil {
		return err
	}

	// NOPs of the same submission fill the CQ. The poll then ends with a CQE
	// that waits in the overflow list.
	if err := g.submit(nop(100)); err != nil {
		return err
	}
	batch := []ioUringSQE{pollOp(wfd, pollOut, pollAddMulti, 3)}
	for i := uint64(1); i < uint64(g.params.CQEntries); i++ {
		batch = append(batch, nop(100+i))
	}
	if err := g.submit(batch...); err != nil {
		return err
	}
	for i := range uint64(g.params.CQEntries) {
		if err := g.next("NOP in a full CQ", ioUringCQE{UserData: 100 + i}); err != nil {
			return err
		}
	}
	return g.next("poll for a full CQ", ioUringCQE{UserData: 3, Res: pollOut})
}

// testPollReadyDefer follows test_missing_events of liburing test/poll.c. The
// socket is writable when the poll arms, and the CQE of the first GETEVENTS must
// also report the data that arrives before it.
func testPollReadyDefer(g *opRig) error {
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return errors.Join(fmt.Errorf("eventfd: %w", err), unix.Close(sv[0]), unix.Close(sv[1]))
	}
	g.fds = append(g.fds, sv[0], sv[1], efd)
	arg := newShared[int32]()
	*arg = int32(efd)
	if _, errno := g.register(ioRingRegisterEventFD, unsafe.Pointer(arg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_EVENTFD: %w", errno)
	}
	if err := g.submit(pollOp(sv[0], pollIn|pollOut, pollAddMulti, 1)); err != nil {
		return err
	}
	if err := waitReadable(efd); err != nil {
		return fmt.Errorf("queued task work did not signal the registered eventfd: %w", err)
	}
	var count [8]byte
	if _, err := unix.Read(efd, count[:]); err != nil {
		return fmt.Errorf("read of the registered eventfd: %w", err)
	}
	if err := errors.Join(g.quiet("before GETEVENTS"), writeAll(sv[1], "in")); err != nil {
		return err
	}
	return g.next("poll", ioUringCQE{UserData: 1, Res: pollIn | pollOut, Flags: ioRingCQEFMore})
}

// testPollReadySQPoll checks that a multishot poll on a ready pipe posts a CQE
// and stays armed when the SQPOLL thread arms and updates it.
func testPollReadySQPoll(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := writeAll(wfd, "1"); err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn, pollAddMulti, 1)); err != nil {
		return err
	}
	if err := g.event("readable pipe", 1, pollIn, ioRingCQEFMore); err != nil {
		return err
	}
	if err := writeAll(wfd, "2"); err != nil {
		return err
	}
	if err := g.event("second write", 1, pollIn, ioRingCQEFMore); err != nil {
		return err
	}
	if err := updateReadySQPoll(g); err != nil {
		return err
	}
	if err := writeAll(wfd, "3"); err != nil {
		return err
	}
	if err := g.event("write after update", 4, pollIn, ioRingCQEFMore); err != nil {
		return err
	}
	return g.batch("POLL_REMOVE", []ioUringSQE{pollRemoveOp(4, 2)}, map[uint64]int32{4: -int32(unix.ECANCELED), 2: 0})
}

func updateReadySQPoll(g *opRig) error {
	upd := pollRemoveOp(1, 3)
	upd.Off, upd.Len, upd.OpFlags = 4, pollUpdateEvents|pollUpdateUserData, pollIn
	if err := g.submit(upd); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(g.probeRing, 2)
	if err != nil {
		return fmt.Errorf("update of ready poll: %w", err)
	}
	target, update := cqes[0], cqes[1]
	if target.UserData == 3 {
		target, update = update, target
	}
	if update != (ioUringCQE{UserData: 3}) {
		return fmt.Errorf("update of ready poll: CQE = %+v", update)
	}
	if target.UserData != 4 || target.Res < 0 || uint32(target.Res)&pollIn == 0 || target.Flags != ioRingCQEFMore {
		return fmt.Errorf("updated ready poll: CQE = %+v, want user data 4, POLLIN, and IORING_CQE_F_MORE", target)
	}
	return nil
}
