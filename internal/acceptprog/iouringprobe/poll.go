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
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h,
// include/uapi/asm-generic/poll.h, and include/uapi/linux/eventpoll.h (v6.12).
const (
	ioRingOpPollAdd    = 6
	ioRingOpPollRemove = 7

	ioRingFeatPoll32Bits = 1 << 6

	pollAddMulti       = 1 << 0
	pollUpdateEvents   = 1 << 1
	pollUpdateUserData = 1 << 2
	pollAddLevel       = 1 << 3

	pollIn         = 0x0001
	pollOut        = 0x0004
	pollHup        = 0x0010
	pollRdHup      = 0x2000
	epollExclusive = 1 << 28
	epollOneshot   = 1 << 30
)

var pollSubtests = []subtest{
	{"poll-oneshot", withOpRig(ioUringParams{}, testPollOneshot)},
	{"poll-multishot", withOpRig(ioUringParams{Flags: ioRingSetupCQSize, CQEntries: 16}, testPollMultishot)},
	{"poll-ready-order", withOpRig(ioUringParams{Flags: ioRingSetupCQSize, CQEntries: 16}, testPollReadyOrder)},
	{"poll-ready-defer", func() error {
		// IORING_SETUP_SINGLE_ISSUER binds the ring to one thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		return withOpRig(ioUringParams{Flags: ioRingSetupSingleIssuer | ioRingSetupDeferTaskrun}, testPollReadyDefer)()
	}},
	{"poll-ready-sqpoll", withOpRig(ioUringParams{Flags: ioRingSetupSQPoll, SQThreadIdle: 1000}, testPollReadySQPoll)},
	{"poll-level", withOpRig(ioUringParams{}, testPollLevel)},
	{"poll-update", withOpRig(ioUringParams{}, testPollUpdate)},
	{"poll-remove", withOpRig(ioUringParams{}, testPollRemove)},
	{"poll-32bits", withOpRig(ioUringParams{}, testPoll32Bits)},
	{"poll-ring-fd-close", withOpRig(ioUringParams{}, testPollRingFDClose)},
}

func pollOp(fd int, events, flags uint32, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(fd), Len: flags, OpFlags: events, UserData: userData}
}

func pollRemoveOp(target, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpPollRemove, FD: -1, Addr: target, UserData: userData}
}

// event waits for a poll CQE that has the bits of events and the given flags.
func (g *opRig) event(step string, userData uint64, events, flags uint32) error {
	cqes, err := probeWaitCQE(g.probeRing, 1)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if c := cqes[0]; c.UserData != userData || c.Res < 0 || uint32(c.Res)&events != events || c.Flags != flags {
		return fmt.Errorf("%s: CQE = %+v, want user data %d, events %#x, and flags %#x", step, c, userData, events, flags)
	}
	return nil
}

func testPollOneshot(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn, 0, 1)); err != nil {
		return err
	}
	if err := g.quiet("empty pipe"); err != nil {
		return err
	}
	if err := writeAll(wfd, "ok"); err != nil {
		return err
	}
	if err := g.event("write", 1, pollIn, 0); err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn, 0, 2)); err != nil {
		return err
	}
	if err := errors.Join(g.event("readable pipe", 2, pollIn, 0), expectRead("pipe", rfd, "ok")); err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, 0, 0, 3)); err != nil {
		return err
	}
	if err := g.closeFD(wfd); err != nil {
		return err
	}
	return g.event("close of the write end without requested events", 3, pollHup, 0)
}

func testPollMultishot(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn, pollAddMulti, 1)); err != nil {
		return err
	}
	for i := range 3 {
		if err := writeAll(wfd, "m"); err != nil {
			return err
		}
		if err := g.event(fmt.Sprintf("write %d", i), 1, pollIn, ioRingCQEFMore); err != nil {
			return err
		}
	}
	nops := make([]ioUringSQE, g.params.CQEntries)
	for i := range nops {
		nops[i] = ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(100 + i)}
	}
	if err := g.submit(nops...); err != nil {
		return err
	}
	if err := writeAll(wfd, "o"); err != nil {
		return err
	}
	for i := range nops {
		if err := g.next("NOP", ioUringCQE{UserData: uint64(100 + i)}); err != nil {
			return err
		}
	}
	if err := g.event("event for a full CQ", 1, pollIn, 0); err != nil {
		return err
	}
	if err := writeAll(wfd, "x"); err != nil {
		return err
	}
	return g.silence("event after the end")
}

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

func testPollLevel(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := writeAll(wfd, "12345678"); err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn, pollAddMulti|pollAddLevel, 1)); err != nil {
		return err
	}
	if err := g.event("readable pipe", 1, pollIn, ioRingCQEFMore); err != nil {
		return err
	}
	var part [4]byte
	if _, err := unix.Read(rfd, part[:]); err != nil {
		return err
	}
	if err := g.silence("data that stays in the pipe"); err != nil {
		return err
	}
	if err := writeAll(wfd, "abcd"); err != nil {
		return err
	}
	if err := g.event("second write", 1, pollIn, ioRingCQEFMore); err != nil {
		return err
	}
	return g.batch("POLL_REMOVE", []ioUringSQE{pollRemoveOp(1, 2)}, map[uint64]int32{1: -int32(unix.ECANCELED), 2: 0})
}

func testPollUpdate(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	userData := pollRemoveOp(1, 10)
	userData.Off, userData.Len = 2, pollUpdateUserData
	if err := g.batch("new user data", []ioUringSQE{pollOp(rfd, pollIn, pollAddMulti, 1), userData},
		map[uint64]int32{10: 0}); err != nil {
		return err
	}
	if err := writeAll(wfd, "u"); err != nil {
		return err
	}
	if err := g.event("write after the update", 2, pollIn, ioRingCQEFMore); err != nil {
		return err
	}

	// Linux v6.18 io_poll_remove keeps the multishot state when it replaces the
	// events, so the CQE of the readable pipe has IORING_CQE_F_MORE.
	events := pollRemoveOp(2, 11)
	events.Off, events.Len, events.OpFlags = 3, pollUpdateEvents|pollUpdateUserData, pollIn
	if err := g.submit(events); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(g.probeRing, 2)
	if err != nil {
		return err
	}
	target, update := cqes[0], cqes[1]
	if target.UserData == 11 {
		target, update = update, target
	}
	if update != (ioUringCQE{UserData: 11}) {
		return fmt.Errorf("update of the events: CQE = %+v", update)
	}
	if target.UserData != 3 || target.Res&pollIn == 0 || target.Flags != ioRingCQEFMore {
		return fmt.Errorf("updated request: CQE = %+v, want user data 3, POLLIN, and IORING_CQE_F_MORE", target)
	}
	return nil
}

func testPollRemove(g *opRig) error {
	rfd, _, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.batch("armed request", []ioUringSQE{pollOp(rfd, pollIn, 0, 1), pollRemoveOp(1, 2)},
		map[uint64]int32{1: -int32(unix.ECANCELED), 2: 0}); err != nil {
		return err
	}
	return g.step("removed request", pollRemoveOp(1, 3), -int32(unix.ENOENT))
}

func testPoll32Bits(g *opRig) error {
	if g.params.Features&ioRingFeatPoll32Bits == 0 {
		return fmt.Errorf("features = %#x, want IORING_FEAT_POLL_32BITS", g.params.Features)
	}
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	g.fds = append(g.fds, sv[0], sv[1])
	if err := g.submit(pollOp(sv[0], pollRdHup|epollExclusive, 0, 1)); err != nil {
		return err
	}
	if err := unix.Shutdown(sv[1], unix.SHUT_WR); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	cqes, err := probeWaitCQE(g.probeRing, 1)
	if err != nil {
		return err
	}
	if res := uint32(cqes[0].Res); res&pollRdHup == 0 || res&epollExclusive != 0 {
		return fmt.Errorf("events = %#x, want POLLRDHUP without EPOLLEXCLUSIVE", res)
	}

	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := writeAll(wfd, "1"); err != nil {
		return err
	}
	if err := g.submit(pollOp(rfd, pollIn|epollOneshot, pollAddMulti, 2)); err != nil {
		return err
	}
	return g.event("EPOLLONESHOT with IORING_POLL_ADD_MULTI", 2, pollIn, 0)
}

func testPollRingFDClose(g *opRig) error {
	target, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	err = g.submit(pollOp(target.fd, pollIn, pollAddMulti, 1))
	if err == nil {
		err = errors.Join(
			target.step("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0),
			g.event("CQE of the target ring", 1, pollIn, ioRingCQEFMore),
		)
	}
	target.close()
	if err := errors.Join(err, g.event("close of the target ring", 1, pollHup, 0)); err != nil {
		return err
	}

	// Two rings that poll each other hold no reference to each other.
	return withOpRig(ioUringParams{}, func(first *opRig) error {
		return withOpRig(ioUringParams{}, func(second *opRig) error {
			return errors.Join(first.submit(pollOp(second.fd, pollIn, 0, 1)), second.submit(pollOp(first.fd, pollIn, 0, 1)))
		})()
	})()
}
