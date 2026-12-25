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
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var orderSubtests = []subtest{
	{"link-order", testLinkOrder},
	{"link-break", testLinkBreak},
	{"hardlink", testHardlink},
	{"drain", testDrain},
	{"timeout-count", testTimeoutCount},
	{"timeout-abs", testTimeoutAbs},
	{"timeout-update", testTimeoutUpdate},
	{"timeout-multishot", testTimeoutMultishot},
	{"link-timeout-fires", testLinkTimeoutFires},
	{"link-timeout-cancelled", testLinkTimeoutCancelled},
	{"cancel-userdata", testCancelUserdata},
	{"cancel-fd", testCancelFD},
	{"cancel-op", testCancelOp},
	{"cancel-any", testCancelAny},
	{"cqe-skip", testCQESkip},
	{"sync-cancel", testSyncCancel},
	{"register-clock", testRegisterClock},
}

func readCQEsWithTimeout(r *probeRing, want int, d time.Duration) ([]ioUringCQE, error) {
	deadline := time.Now().Add(d)
	var out []ioUringCQE
	for len(out) < want {
		head := r.cqHead()
		tail := r.cqTail()
		for head != tail && len(out) < want {
			out = append(out, r.readCQE(head))
			head++
		}
		r.setCQHead(head)
		if len(out) >= want {
			return out, nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return out, fmt.Errorf("timed out waiting for %d CQEs, got %d: %+v", want, len(out), out)
		}
		errno := waitCQETimeout(r, uint32(want-len(out)), rem)
		if errno != 0 && errno != unix.ETIME && errno != unix.EINTR {
			return out, fmt.Errorf("waitCQETimeout: %w", errno)
		}
	}
	return out, nil
}

func testLinkOrder() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	payload := []byte("linked-pipe-ok")
	got := make([]byte, len(payload))

	// Link WRITE, READ, and NOP in one batch: READ cannot succeed unless
	// WRITE ran first.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEIOLink,
		FD:       int32(fds[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&payload[0]))),
		Len:      uint32(len(payload)),
		UserData: 1,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&got[0]))),
		Len:      uint32(len(got)),
		UserData: 2,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 3,
	})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter = (%d, %w), want (3, 0)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res != int32(len(payload)) ||
		cqes[1].UserData != 2 || cqes[1].Res != int32(len(payload)) ||
		cqes[2].UserData != 3 || cqes[2].Res != 0 {
		return fmt.Errorf("unexpected cqes = %+v", cqes)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("got %q, want %q", got, payload)
	}
	return nil
}

func testLinkBreak() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if err := linkBreakBadFD(r); err != nil {
		return err
	}
	if err := linkBreakShortRead(r); err != nil {
		return err
	}
	return linkBreakPrepFail(r)
}

// linkBreakBadFD requires that a failed head (EBADF) cancels its trailing
// linked NOP.
func linkBreakBadFD(r *probeRing) error {
	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       9999,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 10,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 11,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter EBADF link = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 10 || cqes[0].Res != -int32(unix.EBADF) {
		return fmt.Errorf("ebadf head cqe = %+v", cqes[0])
	}
	if cqes[1].UserData != 11 || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("ebadf linked cqe = %+v, want -ECANCELED", cqes[1])
	}
	return nil
}

// linkBreakShortRead requires that a short READ (16 bytes asked from a 4-byte
// file) breaks IOSQE_IO_LINK.
func linkBreakShortRead(r *probeRing) (err error) {
	f, err := os.CreateTemp("", "iouring-short-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write([]byte("abcd")); err != nil {
		return err
	}
	shortBuf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&shortBuf[0]))),
		Len:      uint32(len(shortBuf)),
		UserData: 20,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 21,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter short link = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 20 || cqes[0].Res != 4 {
		return fmt.Errorf("short read cqe = %+v, want {20 4}", cqes[0])
	}
	if cqes[1].UserData != 21 || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("short-link successor cqe = %+v, want -ECANCELED", cqes[1])
	}
	return nil
}

// linkBreakPrepFail requires that a prep failure in the middle of a chain
// cancels both earlier and later SQEs.
func linkBreakPrepFail(r *probeRing) error {
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEIOLink, UserData: 30})
	r.pushSQE(ioUringSQE{Opcode: 255, Flags: ioSQEIOLink, UserData: 31})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 32})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter prep-fail chain = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 30 || cqes[0].Res != -int32(unix.ECANCELED) ||
		cqes[1].UserData != 31 || cqes[1].Res != -int32(unix.EINVAL) ||
		cqes[2].UserData != 32 || cqes[2].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("prep-fail cqes = %+v", cqes)
	}
	return nil
}

func testHardlink() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOHardlink,
		FD:       9999,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 40,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 41,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter hardlink = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 40 || cqes[0].Res != -int32(unix.EBADF) {
		return fmt.Errorf("hardlink head cqe = %+v, want -EBADF", cqes[0])
	}
	if cqes[1].UserData != 41 || cqes[1].Res != 0 {
		return fmt.Errorf("hardlink successor cqe = %+v, want {41 0}", cqes[1])
	}
	return nil
}

func testDrain() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	buf := make([]byte, 4)
	// 1. Armed pipe read.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 50,
	})
	// 2. DRAIN NOP must wait for the pipe read.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		Flags:    ioSQEIODrain,
		UserData: 51,
	})
	// 3. Trailing NOP must wait behind the DRAIN NOP.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 52,
	})
	if n, errno := r.enter(3, 0, 0, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter drain batch = (%d, %w)", n, errno)
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("drain or trailing NOP completed before armed read")
	}

	// Unblock the pipe read; all three must finish in order 50, 51, 52.
	if _, err := unix.Write(fds[1], []byte("done")); err != nil {
		return err
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 50 || cqes[0].Res != 4 ||
		cqes[1].UserData != 51 || cqes[1].Res != 0 ||
		cqes[2].UserData != 52 || cqes[2].Res != 0 {
		return fmt.Errorf("drain cqes = %+v, want [50(4), 51(0), 52(0)]", cqes)
	}
	return nil
}

func testTimeoutCount() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	ts := kernelTimespec{Sec: 10, Nsec: 0}
	// Arm count=2 then count=1; 1st NOP must fire count=1 only, 2nd NOP fires count=2.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      2,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 62,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      1,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 61,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit count timeouts = (%d, %w)", n, errno)
	}

	if err := nopFiresCountTimeout(r, 1, 100, 61, "1st"); err != nil {
		return err
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("count=2 fired prematurely")
	}
	return nopFiresCountTimeout(r, 2, 101, 62, "2nd")
}

// nopFiresCountTimeout submits NOP number idx with nopUD and requires that it
// completes together with the count timeout timeoutUD.
func nopFiresCountTimeout(r *probeRing, idx int, nopUD, timeoutUD uint64, ord string) error {
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: nopUD})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter NOP %d = (%d, %w)", idx, n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != nopUD || cqes[1].UserData != timeoutUD || cqes[1].Res != 0 {
		return fmt.Errorf("after %s NOP: %+v", ord, cqes)
	}
	return nil
}

func testTimeoutAbs() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// 1. Absolute CLOCK_MONOTONIC deadline 15ms from now yields ETIME.
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return err
	}
	absMono := time.Duration(mono.Sec)*time.Second + time.Duration(mono.Nsec) + 15*time.Millisecond
	tsMono := kernelTimespec{Sec: int64(absMono / time.Second), Nsec: int64(absMono % time.Second)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&tsMono))),
		Len:      1,
		OpFlags:  ioRingTimeoutAbs,
		UserData: 70,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter abs mono = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 1, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 70 || cqes[0].Res != -int32(unix.ETIME) {
		return fmt.Errorf("abs mono cqe = %+v, want -ETIME", cqes[0])
	}

	// 2. Absolute CLOCK_REALTIME with ETIME_SUCCESS linked to a NOP: Linux
	// io_uring/timeout.c:io_timeout_fn always posts -ETIME in cqe.res, and
	// ETIME_SUCCESS keeps the linked NOP alive (liburing test/timeout.c:
	// test_not_failing_links).
	var realTS unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &realTS); err != nil {
		return err
	}
	absReal := time.Duration(realTS.Sec)*time.Second + time.Duration(realTS.Nsec) + 15*time.Millisecond
	tsReal := kernelTimespec{Sec: int64(absReal / time.Second), Nsec: int64(absReal % time.Second)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		Flags:    ioSQEIOLink,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&tsReal))),
		Len:      1,
		OpFlags:  ioRingTimeoutAbs | ioRingTimeoutRealtime | ioRingTimeoutEtimeSuccess,
		UserData: 71,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 72,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter abs real = (%d, %w)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[71] != -int32(unix.ETIME) || seen[72] != 0 {
		return fmt.Errorf("abs real etime_success+link got %+v, want 71:-ETIME 72:0", seen)
	}
	return nil
}

func testTimeoutUpdate() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	longTS := kernelTimespec{Sec: 30, Nsec: 0}
	shortTS := kernelTimespec{Sec: 0, Nsec: int64(15 * time.Millisecond)}
	if err := timeoutUpdateShortens(r, &longTS, &shortTS); err != nil {
		return err
	}
	if err := timeoutRemoveCancels(r, &longTS); err != nil {
		return err
	}
	return linkTimeoutUpdateShortens(r, &longTS, &shortTS)
}

// readResultsByUserData reads want CQEs from r and maps each user_data to its
// result.
func readResultsByUserData(r *probeRing, want int) (map[uint64]int32, error) {
	cqes, err := readCQEsWithTimeout(r, want, 2*time.Second)
	if err != nil {
		return nil, err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	return seen, nil
}

// timeoutUpdateShortens arms a longTS timeout, then updates it to shortTS via
// IORING_TIMEOUT_UPDATE.
func timeoutUpdateShortens(r *probeRing, longTS, shortTS *kernelTimespec) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(longTS))),
		Len:      1,
		UserData: 80,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm 30s timeout = (%d, %w)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     80,
		Off:      uint64(uintptr(unsafe.Pointer(shortTS))),
		OpFlags:  ioRingTimeoutUpdate,
		UserData: 81,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("update timeout = (%d, %w)", n, errno)
	}
	seen, err := readResultsByUserData(r, 2)
	if err != nil {
		return err
	}
	if seen[81] != 0 || seen[80] != -int32(unix.ETIME) {
		return fmt.Errorf("timeout update results = %+v, want 81:0 80:-ETIME", seen)
	}
	return nil
}

// timeoutRemoveCancels arms a longTS timeout, then removes it via
// IORING_OP_TIMEOUT_REMOVE.
func timeoutRemoveCancels(r *probeRing, longTS *kernelTimespec) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(longTS))),
		Len:      1,
		UserData: 82,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm removable timeout = (%d, %w)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     82,
		UserData: 83,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("remove timeout = (%d, %w)", n, errno)
	}
	seen, err := readResultsByUserData(r, 2)
	if err != nil {
		return err
	}
	if seen[83] != 0 || seen[82] != -int32(unix.ECANCELED) {
		return fmt.Errorf("timeout remove results = %+v, want 83:0 82:-ECANCELED", seen)
	}
	return nil
}

// linkTimeoutUpdateShortens arms a pipe READ with a longTS LINK_TIMEOUT, then
// shortens the link timeout to shortTS with both update flags, as liburing
// io_uring_prep_timeout_update sends.
func linkTimeoutUpdateShortens(r *probeRing, longTS, shortTS *kernelTimespec) error {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 84,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpLinkTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(longTS))),
		Len:      1,
		UserData: 85,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm link timeout = (%d, %w)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     85,
		Off:      uint64(uintptr(unsafe.Pointer(shortTS))),
		OpFlags:  ioRingTimeoutUpdate | ioRingLinkTimeoutUpdate,
		UserData: 86,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("update link timeout = (%d, %w)", n, errno)
	}
	seen, err := readResultsByUserData(r, 3)
	if err != nil {
		return err
	}
	if seen[86] != 0 || seen[85] != -int32(unix.ETIME) || seen[84] != -int32(unix.ECANCELED) {
		return fmt.Errorf("link timeout update results = %+v, want 86:0 85:-ETIME 84:-ECANCELED", seen)
	}
	return nil
}

func testTimeoutMultishot() error {
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	ts := kernelTimespec{Sec: 0, Nsec: int64(10 * time.Millisecond)}
	if err := boundedMultishotTimeout(r, &ts); err != nil {
		return err
	}
	return infiniteMultishotTimeoutRemove(r, &ts)
}

// boundedMultishotTimeout arms a bounded multishot timeout (off=3, period ts)
// and requires F_MORE on the first two completions but not the third.
func boundedMultishotTimeout(r *probeRing, ts *kernelTimespec) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      3,
		Addr:     uint64(uintptr(unsafe.Pointer(ts))),
		Len:      1,
		OpFlags:  ioRingTimeoutMultishot,
		UserData: 90,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter bounded multishot = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	for i := range 3 {
		if cqes[i].UserData != 90 || cqes[i].Res != -int32(unix.ETIME) {
			return fmt.Errorf("multishot cqe[%d] = %+v, want {90 -ETIME}", i, cqes[i])
		}
		wantMore := i < 2
		hasMore := cqes[i].Flags&ioRingCQEFMore != 0
		if hasMore != wantMore {
			return fmt.Errorf("multishot cqe[%d] F_MORE = %v, want %v", i, hasMore, wantMore)
		}
	}
	return nil
}

// infiniteMultishotTimeoutRemove arms an infinite multishot timeout (off=0)
// and stops it with TIMEOUT_REMOVE.
func infiniteMultishotTimeoutRemove(r *probeRing, ts *kernelTimespec) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(ts))),
		Len:      1,
		OpFlags:  ioRingTimeoutMultishot,
		UserData: 91,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter infinite multishot = (%d, %w)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("infinite multishot missing F_MORE: %+v", cqes[0])
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     91,
		UserData: 92,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("remove infinite multishot = (%d, %w)", n, errno)
	}
	// Drain until we observe both 92(0) and 91(-ECANCELED).
	return drainUntilMultishotRemoved(r)
}

// drainUntilMultishotRemoved reads CQEs from r until it sees both the
// TIMEOUT_REMOVE result 92(0) and the final 91(-ECANCELED) without F_MORE.
func drainUntilMultishotRemoved(r *probeRing) error {
	deadline := time.Now().Add(2 * time.Second)
	gotRemove := false
	gotCancel := false
	for !(gotRemove && gotCancel) {
		batch, err := readCQEsWithTimeout(r, 1, time.Until(deadline))
		if err != nil {
			return err
		}
		for _, c := range batch {
			if c.UserData == 92 && c.Res == 0 {
				gotRemove = true
			}
			if c.UserData == 91 && c.Res == -int32(unix.ECANCELED) && c.Flags&ioRingCQEFMore == 0 {
				gotCancel = true
			}
		}
	}
	return nil
}
