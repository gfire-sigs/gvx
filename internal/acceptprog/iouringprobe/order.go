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
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSubtest("order", "link-order", testLinkOrder)
	registerSubtest("order", "link-break", testLinkBreak)
	registerSubtest("order", "hardlink", testHardlink)
	registerSubtest("order", "drain", testDrain)
	registerSubtest("order", "timeout-count", testTimeoutCount)
	registerSubtest("order", "timeout-abs", testTimeoutAbs)
	registerSubtest("order", "timeout-update", testTimeoutUpdate)
	registerSubtest("order", "timeout-multishot", testTimeoutMultishot)
	registerSubtest("order", "link-timeout-fires", testLinkTimeoutFires)
	registerSubtest("order", "link-timeout-cancelled", testLinkTimeoutCancelled)
	registerSubtest("order", "cancel-userdata", testCancelUserdata)
	registerSubtest("order", "cancel-fd", testCancelFD)
	registerSubtest("order", "cancel-op", testCancelOp)
	registerSubtest("order", "cancel-any", testCancelAny)
	registerSubtest("order", "cqe-skip", testCQESkip)
	registerSubtest("order", "sync-cancel", testSyncCancel)
	registerSubtest("order", "register-clock", testRegisterClock)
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
			return out, fmt.Errorf("waitCQETimeout: %v", errno)
		}
	}
	return out, nil
}

func testLinkOrder() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter = (%d, %v), want (3, 0)", n, errno)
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
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// 1. Failed head (EBADF) cancels trailing linked NOP.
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
		return fmt.Errorf("enter EBADF link = (%d, %v)", n, errno)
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

	// 2. Short READ (asks 16 bytes from 4-byte file) breaks IOSQE_IO_LINK.
	f, err := os.CreateTemp("", "iouring-short-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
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
		return fmt.Errorf("enter short link = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 20 || cqes[0].Res != 4 {
		return fmt.Errorf("short read cqe = %+v, want {20 4}", cqes[0])
	}
	if cqes[1].UserData != 21 || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("short-link successor cqe = %+v, want -ECANCELED", cqes[1])
	}

	// 3. Prep failure in the middle of a chain cancels both earlier and later SQEs.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, Flags: ioSQEIOLink, UserData: 30})
	r.pushSQE(ioUringSQE{Opcode: 255, Flags: ioSQEIOLink, UserData: 31})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 32})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter prep-fail chain = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 3, 2*time.Second)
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
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter hardlink = (%d, %v)", n, errno)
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
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter drain batch = (%d, %v)", n, errno)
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
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit count timeouts = (%d, %v)", n, errno)
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 100})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter NOP 1 = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 100 || cqes[1].UserData != 61 || cqes[1].Res != 0 {
		return fmt.Errorf("after 1st NOP: %+v", cqes)
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("count=2 fired prematurely")
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 101})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter NOP 2 = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 101 || cqes[1].UserData != 62 || cqes[1].Res != 0 {
		return fmt.Errorf("after 2nd NOP: %+v", cqes)
	}
	return nil
}

func testTimeoutAbs() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter abs mono = (%d, %v)", n, errno)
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
		return fmt.Errorf("enter abs real = (%d, %v)", n, errno)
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
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// 1. Arm 30s timeout, then update it to 15ms via IORING_TIMEOUT_UPDATE.
	longTS := kernelTimespec{Sec: 30, Nsec: 0}
	shortTS := kernelTimespec{Sec: 0, Nsec: int64(15 * time.Millisecond)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&longTS))),
		Len:      1,
		UserData: 80,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm 30s timeout = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     80,
		Off:      uint64(uintptr(unsafe.Pointer(&shortTS))),
		OpFlags:  ioRingTimeoutUpdate,
		UserData: 81,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("update timeout = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[81] != 0 || seen[80] != -int32(unix.ETIME) {
		return fmt.Errorf("timeout update results = %+v, want 81:0 80:-ETIME", seen)
	}

	// 2. Arm 30s timeout, then remove it via IORING_OP_TIMEOUT_REMOVE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&longTS))),
		Len:      1,
		UserData: 82,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm removable timeout = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     82,
		UserData: 83,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("remove timeout = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	seen = map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[83] != 0 || seen[82] != -int32(unix.ECANCELED) {
		return fmt.Errorf("timeout remove results = %+v, want 83:0 82:-ECANCELED", seen)
	}

	// 3. Arm pipe READ + 30s LINK_TIMEOUT, then shorten link timeout to 15ms
	// with both update flags, as liburing io_uring_prep_timeout_update sends.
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
		Addr:     uint64(uintptr(unsafe.Pointer(&longTS))),
		Len:      1,
		UserData: 85,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm link timeout = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeoutRemove,
		Addr:     85,
		Off:      uint64(uintptr(unsafe.Pointer(&shortTS))),
		OpFlags:  ioRingTimeoutUpdate | ioRingLinkTimeoutUpdate,
		UserData: 86,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("update link timeout = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen = map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[86] != 0 || seen[85] != -int32(unix.ETIME) || seen[84] != -int32(unix.ECANCELED) {
		return fmt.Errorf("link timeout update results = %+v, want 86:0 85:-ETIME 84:-ECANCELED", seen)
	}
	return nil
}

func testTimeoutMultishot() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// 1. Bounded multishot (off=3, 10ms period): first 2 have F_MORE, 3rd does not.
	ts := kernelTimespec{Sec: 0, Nsec: int64(10 * time.Millisecond)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      3,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		OpFlags:  ioRingTimeoutMultishot,
		UserData: 90,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter bounded multishot = (%d, %v)", n, errno)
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

	// 2. Infinite multishot (off=0) stopped by TIMEOUT_REMOVE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		OpFlags:  ioRingTimeoutMultishot,
		UserData: 91,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter infinite multishot = (%d, %v)", n, errno)
	}
	cqes, err = readCQEsWithTimeout(r, 2, 2*time.Second)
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
		return fmt.Errorf("remove infinite multishot = (%d, %v)", n, errno)
	}
	// Drain until we observe both 92(0) and 91(-ECANCELED).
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

func testLinkTimeoutFires() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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

	buf := make([]byte, 8)
	ts := kernelTimespec{Sec: 0, Nsec: int64(20 * time.Millisecond)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 110,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpLinkTimeout,
		Flags:    ioSQEIOLink,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 111,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 112,
	})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter link-timeout-fires = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[110] != -int32(unix.ECANCELED) || seen[111] != -int32(unix.ETIME) || seen[112] != -int32(unix.ECANCELED) {
		return fmt.Errorf("link-timeout-fires = %+v, want 110:-ECANCELED 111:-ETIME 112:-ECANCELED", seen)
	}
	return nil
}

func testLinkTimeoutCancelled() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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
	ts := kernelTimespec{Sec: 10, Nsec: 0}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 120,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpLinkTimeout,
		Flags:    ioSQEIOLink,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 121,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 122,
	})
	if n, errno := r.enter(3, 0, 0, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter link-timeout-cancelled = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(fds[1], []byte("fast")); err != nil {
		return err
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[120] != 4 || seen[121] != -int32(unix.ECANCELED) || seen[122] != 0 {
		return fmt.Errorf("link-timeout-cancelled = %+v, want 120:4 121:-ECANCELED 122:0", seen)
	}
	return nil
}

func testCancelUserdata() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 200,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm read = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     200,
		UserData: 201,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     99999,
		UserData: 202,
	})
	if n, errno := r.enter(2, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter cancel = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[200] != -int32(unix.ECANCELED) || seen[201] != 0 || seen[202] != -int32(unix.ENOENT) {
		return fmt.Errorf("cancel-userdata = %+v", seen)
	}
	return nil
}

func testCancelFD() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	var pipeA, pipeB [2]int
	if err := unix.Pipe2(pipeA[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pipeA[0])
	defer unix.Close(pipeA[1])
	if err := unix.Pipe2(pipeB[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pipeB[0])
	defer unix.Close(pipeB[1])

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(pipeA[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 210})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(pipeA[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 211})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(pipeB[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 212})
	if n, errno := r.enter(3, 0, 0, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("arm pipe reads = (%d, %v)", n, errno)
	}

	// Cancel all reads on pipeA[0]; pipeB[0] must stay armed.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		FD:       int32(pipeA[0]),
		OpFlags:  ioRingAsyncCancelFD | ioRingAsyncCancelAll,
		UserData: 213,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel fd = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[213] != 2 || seen[210] != -int32(unix.ECANCELED) || seen[211] != -int32(unix.ECANCELED) {
		return fmt.Errorf("cancel-fd results = %+v", seen)
	}
	if _, err := unix.Write(pipeB[1], []byte("ok")); err != nil {
		return err
	}
	cqes, err = readCQEsWithTimeout(r, 1, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 212 || cqes[0].Res != 2 {
		return fmt.Errorf("pipeB read after pipeA cancel = %+v, want {212 2}", cqes[0])
	}
	return nil
}

func testCancelOp() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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

	buf := make([]byte, 8)
	ts := kernelTimespec{Sec: 30, Nsec: 0}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 220})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpTimeout, FD: -1, Addr: uint64(uintptr(unsafe.Pointer(&ts))), Len: 1, UserData: 221})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm read+timeout = (%d, %v)", n, errno)
	}

	// Cancel only TIMEOUT by opcode; pipe READ must remain armed.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Len:      ioRingOpTimeout,
		OpFlags:  ioRingAsyncCancelOp | ioRingAsyncCancelAll,
		UserData: 222,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel op = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[222] != 1 || seen[221] != -int32(unix.ECANCELED) {
		return fmt.Errorf("cancel-op results = %+v", seen)
	}
	if _, err := unix.Write(fds[1], []byte("hi")); err != nil {
		return err
	}
	cqes, err = readCQEsWithTimeout(r, 1, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 220 || cqes[0].Res != 2 {
		return fmt.Errorf("surviving read = %+v, want {220 2}", cqes[0])
	}
	return nil
}

func testCancelAny() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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

	buf := make([]byte, 8)
	ts := kernelTimespec{Sec: 30, Nsec: 0}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 230})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpTimeout, FD: -1, Addr: uint64(uintptr(unsafe.Pointer(&ts))), Len: 1, UserData: 231})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm 2 = (%d, %v)", n, errno)
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		OpFlags:  ioRingAsyncCancelAny,
		UserData: 232,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel any = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 3, 2*time.Second)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[232] != 2 || seen[230] != -int32(unix.ECANCELED) || seen[231] != -int32(unix.ECANCELED) {
		return fmt.Errorf("cancel-any = %+v", seen)
	}
	return nil
}

func testCQESkip() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.Features&ioRingFeatCQESkip == 0 {
		return fmt.Errorf("IORING_FEAT_CQE_SKIP not advertised: %#x", r.params.Features)
	}

	// Linked NOP(CQE_SKIP_SUCCESS|LINK) then NOP: only the second NOP posts a CQE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		Flags:    ioSQEIOLink | ioSQECQESkipSuccess,
		UserData: 240,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 241,
	})
	// Failed READ(bad fd) with CQE_SKIP_SUCCESS MUST still post its error CQE.
	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQECQESkipSuccess,
		FD:       9999,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      8,
		UserData: 242,
	})
	if n, errno := r.enter(3, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter cqe-skip = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("unexpected extra CQE posted when CQE_SKIP_SUCCESS set")
	}
	if cqes[0].UserData != 241 || cqes[0].Res != 0 {
		return fmt.Errorf("cqe[0] = %+v, want {241 0}", cqes[0])
	}
	if cqes[1].UserData != 242 || cqes[1].Res != -int32(unix.EBADF) {
		return fmt.Errorf("cqe[1] = %+v, want {242 -EBADF}", cqes[1])
	}
	return nil
}

func testSyncCancel() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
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

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 250})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 251})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm 2 reads = (%d, %v)", n, errno)
	}

	// Bad nr_args returns EINVAL.
	reg := ioUringSyncCancelReg{
		FD:      int32(fds[0]),
		Flags:   ioRingAsyncCancelFD | ioRingAsyncCancelAll,
		Timeout: kernelTimespec{Sec: -1, Nsec: -1},
	}
	if _, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 2); errno != unix.EINVAL {
		return fmt.Errorf("SYNC_CANCEL nrArgs=2 errno = %v, want EINVAL", errno)
	}

	// Cancel both reads synchronously.
	ret, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 1)
	if errno != 0 || ret != 2 {
		return fmt.Errorf("SYNC_CANCEL = (%d, %v), want (2, 0)", ret, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.ECANCELED) || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("sync-cancel cqes = %+v", cqes)
	}

	// Repeating returns ENOENT.
	if _, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 1); errno != unix.ENOENT {
		return fmt.Errorf("second SYNC_CANCEL errno = %v, want ENOENT", errno)
	}
	return nil
}

func testRegisterClock() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Switch to CLOCK_BOOTTIME.
	clk := ioUringClockRegister{ClockID: unix.CLOCK_BOOTTIME}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&clk), 1); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_CLOCK nrArgs=1 errno = %v, want EINVAL", errno)
	}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&clk), 0); errno != 0 {
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_BOOTTIME) errno = %v", errno)
	}

	// Reject CLOCK_REALTIME.
	bad := ioUringClockRegister{ClockID: unix.CLOCK_REALTIME}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&bad), 0); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_REALTIME) errno = %v, want EINVAL", errno)
	}

	// Relative timeout and enter wait work under CLOCK_BOOTTIME.
	ts := kernelTimespec{Sec: 0, Nsec: int64(15 * time.Millisecond)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 260,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("timeout under CLOCK_BOOTTIME = (%d, %v)", n, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 1, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 260 || cqes[0].Res != -int32(unix.ETIME) {
		return fmt.Errorf("boottime timeout cqe = %+v", cqes[0])
	}

	// Switch back to CLOCK_MONOTONIC.
	clk.ClockID = unix.CLOCK_MONOTONIC
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&clk), 0); errno != 0 {
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_MONOTONIC) errno = %v", errno)
	}
	return nil
}
