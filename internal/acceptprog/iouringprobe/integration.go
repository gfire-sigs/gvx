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

// integrationSubtests cover requests of several opcode groups in one ring.
var integrationSubtests = []subtest{
	{"cancel-fd-fixed", withOpRig(ioUringParams{}, testIntegrationCancelFixedFD)},
	{"link-poll-read", withOpRig(ioUringParams{}, testIntegrationLinkPollRead)},
	{"link-timeout-splice", withOpRig(ioUringParams{}, testIntegrationLinkTimeout)},
	{"cancel-poll-and-splice", withOpRig(ioUringParams{}, testIntegrationCancelKinds)},
	{"drain-multishot-poll", withOpRig(ioUringParams{}, testIntegrationDrain)},
	{"exit-poll-splice-fixed", withOpRig(ioUringParams{}, testIntegrationExit)},
}

// readSlotOp returns a READ of 8 bytes from fixed file slot.
func readSlotOp(slot int32, addr, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: slot, Addr: addr, Len: 8, UserData: userData}
}

func testIntegrationCancelFixedFD(g *opRig) error {
	r1, w1, err := g.pipe()
	if err != nil {
		return err
	}
	r2, _, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.registerFiles(r1, r2); err != nil {
		return err
	}
	buf, addr := g.alloc(8)
	poll := withSQEFlags(pollOp(0, pollIn, 0, 2), ioSQEFixedFile)
	if err := g.submit(readSlotOp(0, addr, 1), poll, readSlotOp(1, addr, 3)); err != nil {
		return err
	}
	canceled := -int32(unix.ECANCELED)
	cancel := ioUringSQE{Opcode: ioRingOpAsyncCancel, OpFlags: asyncCancelFixedFlags | ioRingAsyncCancelAll, UserData: 10}
	if err := g.batch("cancel of slot 0", []ioUringSQE{cancel}, map[uint64]int32{1: canceled, 2: canceled, 10: 2}); err != nil {
		return err
	}
	cancel.FD = 1
	if err := g.batch("cancel of slot 1", []ioUringSQE{cancel}, map[uint64]int32{3: canceled, 10: 1}); err != nil {
		return err
	}
	if err := writeAll(w1, "slot-ok!"); err != nil {
		return err
	}
	return errors.Join(g.step("slot 0 after the cancel", readSlotOp(0, addr, 4), 8), expectMem("slot 0", buf, "slot-ok!"))
}

func testIntegrationLinkPollRead(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	buf, addr := g.alloc(8)
	if err := g.submit(
		withSQEFlags(pollOp(rfd, pollIn, 0, 1), ioSQEIOLink),
		ioUringSQE{Opcode: ioRingOpRead, FD: int32(rfd), Addr: addr, Len: 8, UserData: 2},
	); err != nil {
		return err
	}
	if err := writeAll(wfd, "hello"); err != nil {
		return err
	}
	if err := g.event("POLL_ADD", 1, pollIn, 0); err != nil {
		return err
	}
	return errors.Join(g.next("linked READ", ioUringCQE{UserData: 2, Res: 5}), expectMem("linked READ", buf, "hello"))
}

func testIntegrationLinkTimeout(g *opRig) error {
	r1, _, err := g.pipe()
	if err != nil {
		return err
	}
	_, w2, err := g.pipe()
	if err != nil {
		return err
	}
	ts := kernelTimespec{Nsec: 30_000_000}
	timeout := ioUringSQE{Opcode: ioRingOpLinkTimeout, Addr: addrOf(&ts), Len: 1, UserData: 2}
	for _, tc := range []struct {
		name string
		sqe  ioUringSQE
	}{
		{"SPLICE", tagged(spliceOp(r1, w2, 8), 1)},
		{"multishot POLL_ADD", pollOp(r1, pollIn, pollAddMulti, 1)},
	} {
		if err := g.batch(tc.name, []ioUringSQE{withSQEFlags(tc.sqe, ioSQEIOLink), timeout},
			map[uint64]int32{1: -int32(unix.ECANCELED), 2: -int32(unix.ETIME)}); err != nil {
			return err
		}
	}
	return nil
}

func testIntegrationCancelKinds(g *opRig) error {
	r1, _, err := g.pipe()
	if err != nil {
		return err
	}
	_, w2, err := g.pipe()
	if err != nil {
		return err
	}
	target, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer target.close()
	if err := g.submit(
		pollOp(r1, pollIn, 0, 1),
		tagged(spliceOp(r1, w2, 4), 2),
		pollOp(target.fd, pollIn, 0, 3),
	); err != nil {
		return err
	}
	canceled := -int32(unix.ECANCELED)
	if err := g.submit(
		ioUringSQE{Opcode: ioRingOpAsyncCancel, Addr: 1, UserData: 11},
		ioUringSQE{Opcode: ioRingOpAsyncCancel, OpFlags: ioRingAsyncCancelOp, Len: ioRingOpSplice, UserData: 12},
		ioUringSQE{Opcode: ioRingOpAsyncCancel, OpFlags: ioRingAsyncCancelFD, FD: int32(target.fd), UserData: 13},
	); err != nil {
		return err
	}
	// A worker issues the SPLICE, so its cancel can find it running.
	return g.allOrRunning("three keys",
		map[uint64]int32{1: canceled, 2: canceled, 3: canceled, 11: 0, 12: 0, 13: 0}, 12)
}

// testIntegrationDrain holds a drained NOP behind a multishot POLL_ADD. Only
// the end of the poll releases the NOP. The cancel uses io_uring_register,
// because an ASYNC_CANCEL would wait behind the drained NOP.
func testIntegrationDrain(g *opRig) error {
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	drained := ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEIODrain, UserData: 2}
	if err := g.submit(pollOp(rfd, pollIn, pollAddMulti, 1), drained); err != nil {
		return err
	}
	if err := writeAll(wfd, "a"); err != nil {
		return err
	}
	if err := errors.Join(g.event("first event", 1, pollIn, ioRingCQEFMore), g.silence("drained NOP")); err != nil {
		return err
	}
	cancel := ioUringSyncCancelReg{Addr: 1}
	if _, errno := g.register(ioRingRegisterSyncCancel, unsafe.Pointer(&cancel), 1); errno != 0 {
		return fmt.Errorf("REGISTER_SYNC_CANCEL: %w", errno)
	}
	return g.all("end of the poll", map[uint64]int32{1: -int32(unix.ECANCELED), 2: 0})
}

// testIntegrationExit ends the thread that submitted three requests. Its exit
// cancels SPLICE and READ. POLL_ADD ends with ECANCELED at its next event.
func testIntegrationExit(g *opRig) error {
	r1, w1, err := g.pipe()
	if err != nil {
		return err
	}
	_, w2, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.registerFiles(r1, w2); err != nil {
		return err
	}
	_, addr := g.alloc(8)
	splice := withSQEFlags(tagged(spliceOp(0, 1, 8), 2), ioSQEFixedFile)
	splice.OpFlags = spliceFFdInFixed
	if err := runOnExitingOSThread(func() error {
		return g.submit(withSQEFlags(pollOp(0, pollIn, 0, 1), ioSQEFixedFile), splice, readSlotOp(0, addr, 3))
	}); err != nil {
		return fmt.Errorf("submit: %w", err)
	}
	canceled := -int32(unix.ECANCELED)
	if err := g.all("thread exit", map[uint64]int32{2: canceled, 3: canceled}); err != nil {
		return err
	}
	if err := writeAll(w1, "x"); err != nil {
		return err
	}
	return g.next("POLL_ADD after the thread exit", ioUringCQE{UserData: 1, Res: canceled})
}
