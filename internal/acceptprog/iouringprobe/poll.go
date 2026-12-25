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
	"time"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h,
// include/uapi/asm-generic/poll.h, and include/uapi/linux/eventpoll.h.
const (
	ioRingOpPollAdd    = 6
	ioRingOpPollRemove = 7

	ioRingFeatPoll32Bits = 1 << 6

	ioRingPollAddMulti       = 1 << 0
	ioRingPollUpdateEvents   = 1 << 1
	ioRingPollUpdateUserData = 1 << 2
	ioRingPollAddLevel       = 1 << 3

	pollIn    = 0x0001
	pollHup   = 0x0010
	pollRdHup = 0x2000

	pollExclusive = 1 << 28
	pollOneshot   = 1 << 30
)

var pollSubtests = []subtest{
	{"poll-oneshot", withRing(0, testPollOneshot)},
	{"poll-multishot", testPollMultishot},
	{"poll-level", withRing(0, testPollLevel)},
	{"poll-update", withRing(0, testPollUpdate)},
	{"poll-remove", withRing(0, testPollRemove)},
	{"poll-32bits", withRing(0, testPoll32Bits)},
	{"poll-ring-fd-close", withRing(0, testPollRingFDClose)},
}

func pollAddSQE(fd int, events, flags uint32, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(fd), Len: flags, OpFlags: events, UserData: userData}
}

func pollRemoveSQE(target, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpPollRemove, FD: -1, Addr: target, UserData: userData}
}

// expectNoOps verifies that no CQE arrives for a short time.
func expectNoOps(r *probeRing, step string) error {
	if errno := waitCQETimeout(r, 1, 30*time.Millisecond); errno != unix.ETIME {
		return fmt.Errorf("%s: wait = %w, want ETIME", step, errno)
	}
	return nil
}

func testPollOneshot(r *probeRing) error {
	return withPipe(func(rfd, wfd int, closeW func()) error {
		if err := submitOps(r, pollAddSQE(rfd, pollIn, 0, 101)); err != nil {
			return err
		}
		if r.cqTail() != 0 {
			return fmt.Errorf("cq.tail before the write = %d, want 0", r.cqTail())
		}
		if err := writeString(wfd, "ok"); err != nil {
			return err
		}
		if err := expectOps(r, "write", ioUringCQE{UserData: 101, Res: pollIn}); err != nil {
			return err
		}
		if err := runOp(r, "ready pipe", pollAddSQE(rfd, pollIn, 0, 102), pollIn); err != nil {
			return err
		}
		var buf [8]byte
		if _, err := unix.Read(rfd, buf[:]); err != nil {
			return fmt.Errorf("drain the pipe: %w", err)
		}
		// POLLHUP needs no event bit.
		if err := submitOps(r, pollAddSQE(rfd, 0, 0, 103)); err != nil {
			return err
		}
		closeW()
		return expectOps(r, "close of the write end", ioUringCQE{UserData: 103, Res: pollHup})
	})
}

func testPollMultishot() error {
	r, err := openRing(4, ioRingSetupCQSize|ioRingSetupNoSQArray, 4)
	if err != nil {
		return err
	}
	defer r.Close()
	return withPipe(func(rfd, wfd int, _ func()) error {
		if err := submitOps(r, pollAddSQE(rfd, pollIn, ioRingPollAddMulti, 201)); err != nil {
			return err
		}
		event := ioUringCQE{UserData: 201, Res: pollIn, Flags: ioRingCQEFMore}
		for range 3 {
			if err := writeString(wfd, "m"); err != nil {
				return err
			}
			if err := expectOps(r, "write", event); err != nil {
				return err
			}
		}
		return testPollOverflowEndsMultishot(r, wfd)
	})
}

// testPollOverflowEndsMultishot fills the CQ of r with NOPs, so the next event
// of the multishot poll with user data 201 overflows and ends it.
func testPollOverflowEndsMultishot(r *probeRing, wfd int) error {
	var nops []ioUringSQE
	var want []ioUringCQE
	for i := range uint64(4) {
		nops = append(nops, ioUringSQE{Opcode: ioRingOpNOP, UserData: 300 + i})
		want = append(want, ioUringCQE{UserData: 300 + i})
	}
	if err := submitOps(r, nops...); err != nil {
		return err
	}
	if err := writeString(wfd, "o"); err != nil {
		return err
	}
	if err := expectOps(r, "NOPs", want...); err != nil {
		return err
	}
	if err := expectOps(r, "overflow", ioUringCQE{UserData: 201, Res: pollIn}); err != nil {
		return err
	}
	if err := writeString(wfd, "x"); err != nil {
		return err
	}
	return expectNoOps(r, "after the last CQE")
}

func testPollLevel(r *probeRing) error {
	return withPipe(func(rfd, wfd int, _ func()) error {
		if err := writeString(wfd, "12345678"); err != nil {
			return err
		}
		if err := submitOps(r, pollAddSQE(rfd, pollIn, ioRingPollAddMulti|ioRingPollAddLevel, 301)); err != nil {
			return err
		}
		event := ioUringCQE{UserData: 301, Res: pollIn, Flags: ioRingCQEFMore}
		if err := expectOps(r, "ready pipe", event); err != nil {
			return err
		}
		// Unread data alone posts no further CQE.
		var part [4]byte
		if _, err := unix.Read(rfd, part[:]); err != nil {
			return err
		}
		if err := expectNoOps(r, "partial read"); err != nil {
			return err
		}
		if err := writeString(wfd, "abcd"); err != nil {
			return err
		}
		return expectOps(r, "write", event)
	})
}

func testPollUpdate(r *probeRing) error {
	return withPipe(func(rfd, wfd int, _ func()) error {
		update := pollRemoveSQE(401, 403)
		update.Off, update.Len = 402, ioRingPollUpdateUserData
		if err := submitOps(r, pollAddSQE(rfd, pollIn, ioRingPollAddMulti, 401), update); err != nil {
			return err
		}
		if err := expectOps(r, "update of user_data", ioUringCQE{UserData: 403}); err != nil {
			return err
		}
		if err := writeString(wfd, "u"); err != nil {
			return err
		}
		if err := expectOps(r, "write", ioUringCQE{UserData: 402, Res: pollIn, Flags: ioRingCQEFMore}); err != nil {
			return err
		}
		// Linux io_poll_remove replaces the low 16 event bits and keeps the
		// multishot state, so the event of the readable pipe has F_MORE.
		update = pollRemoveSQE(402, 405)
		update.Off, update.Len, update.OpFlags = 404, ioRingPollUpdateEvents|ioRingPollUpdateUserData, pollIn
		if err := submitOps(r, update); err != nil {
			return err
		}
		return expectOps(r, "update of events and user_data",
			ioUringCQE{UserData: 404, Res: pollIn, Flags: ioRingCQEFMore}, ioUringCQE{UserData: 405})
	})
}

func testPollRemove(r *probeRing) error {
	return withPipe(func(rfd, _ int, _ func()) error {
		if err := submitOps(r, pollAddSQE(rfd, pollIn, 0, 501), pollRemoveSQE(501, 502)); err != nil {
			return err
		}
		if err := expectOps(r, "remove",
			ioUringCQE{UserData: 501, Res: probeErrno(unix.ECANCELED)}, ioUringCQE{UserData: 502}); err != nil {
			return err
		}
		return runOp(r, "second remove", pollRemoveSQE(501, 503), probeErrno(unix.ENOENT))
	})
}

func testPoll32Bits(r *probeRing) error {
	if r.params.Features&ioRingFeatPoll32Bits == 0 {
		return fmt.Errorf("features = %#x, want IORING_FEAT_POLL_32BITS", r.params.Features)
	}
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])
	if err := submitOps(r, pollAddSQE(sv[0], pollRdHup|pollExclusive, 0, 601)); err != nil {
		return err
	}
	if err := unix.Shutdown(sv[1], unix.SHUT_WR); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	// The result holds events only, not EPOLLEXCLUSIVE.
	if err := expectOps(r, "shutdown of the peer", ioUringCQE{UserData: 601, Res: pollRdHup}); err != nil {
		return err
	}
	return withPipe(func(rfd, wfd int, _ func()) error {
		if err := writeString(wfd, "1"); err != nil {
			return err
		}
		// EPOLLONESHOT overrides IORING_POLL_ADD_MULTI, so F_MORE is clear.
		return runOp(r, "EPOLLONESHOT", pollAddSQE(rfd, pollIn|pollOneshot, ioRingPollAddMulti, 602), pollIn)
	})
}

// testPollRingFDClose polls another ring. The poll holds a weak reference, so
// a close of the target ends it with POLLHUP.
func testPollRingFDClose(a *probeRing) error {
	if err := withRing(0, func(b *probeRing) error {
		if err := submitOps(a, pollAddSQE(b.fd, pollIn, ioRingPollAddMulti, 701)); err != nil {
			return err
		}
		if err := submitOps(b, ioUringSQE{Opcode: ioRingOpNOP, UserData: 1}); err != nil {
			return err
		}
		// The poll reads the state of the target from task work. That can run
		// late on another thread, so keep the CQE of the NOP until then.
		if err := expectOps(a, "CQE on the target", ioUringCQE{UserData: 701, Res: pollIn, Flags: ioRingCQEFMore}); err != nil {
			return err
		}
		return expectOps(b, "NOP on the target", ioUringCQE{UserData: 1})
	})(); err != nil {
		return err
	}
	if err := expectOps(a, "close of the target", ioUringCQE{UserData: 701, Res: pollHup}); err != nil {
		return err
	}
	// Two rings that poll each other close without a leak or a hang.
	return withRing(0, func(c *probeRing) error {
		return withRing(0, func(d *probeRing) error {
			if err := submitOps(c, pollAddSQE(d.fd, pollIn, 0, 710)); err != nil {
				return err
			}
			return submitOps(d, pollAddSQE(c.fd, pollIn, 0, 711))
		})()
	})()
}
