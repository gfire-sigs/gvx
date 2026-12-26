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
	"unsafe"

	"golang.org/x/sys/unix"
)

func testLinkTimeoutFires() error {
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
		return fmt.Errorf("enter link-timeout-fires = (%d, %w)", n, errno)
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
		return fmt.Errorf("enter link-timeout-cancelled = (%d, %w)", n, errno)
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

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 200,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm read = (%d, %w)", n, errno)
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
		return fmt.Errorf("enter cancel = (%d, %w)", n, errno)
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
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("arm pipe reads = (%d, %w)", n, errno)
	}

	// Cancel all reads on pipeA[0]; pipeB[0] must stay armed.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		FD:       int32(pipeA[0]),
		OpFlags:  ioRingAsyncCancelFD | ioRingAsyncCancelAll,
		UserData: 213,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel fd = (%d, %w)", n, errno)
	}
	return checkCancelFDResults(r, pipeB[1])
}

// checkCancelFDResults requires that the cancel by fd ended reads 210 and 211,
// and that read 212 still completes after a write to pipeBW.
func checkCancelFDResults(r *probeRing, pipeBW int) error {
	seen, err := readResultsByUserData(r, 3)
	if err != nil {
		return err
	}
	if seen[213] != 2 || seen[210] != -int32(unix.ECANCELED) || seen[211] != -int32(unix.ECANCELED) {
		return fmt.Errorf("cancel-fd results = %+v", seen)
	}
	if _, err := unix.Write(pipeBW, []byte("ok")); err != nil {
		return err
	}
	cqes, err := readCQEsWithTimeout(r, 1, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 212 || cqes[0].Res != 2 {
		return fmt.Errorf("pipeB read after pipeA cancel = %+v, want {212 2}", cqes[0])
	}
	return nil
}

func testCancelOp() error {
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

	buf := make([]byte, 8)
	ts := kernelTimespec{Sec: 30, Nsec: 0}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 220})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpTimeout, FD: -1, Addr: uint64(uintptr(unsafe.Pointer(&ts))), Len: 1, UserData: 221})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm read+timeout = (%d, %w)", n, errno)
	}

	// Cancel only TIMEOUT by opcode; pipe READ must remain armed.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Len:      ioRingOpTimeout,
		OpFlags:  ioRingAsyncCancelOp | ioRingAsyncCancelAll,
		UserData: 222,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel op = (%d, %w)", n, errno)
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

	buf := make([]byte, 8)
	ts := kernelTimespec{Sec: 30, Nsec: 0}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 230})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpTimeout, FD: -1, Addr: uint64(uintptr(unsafe.Pointer(&ts))), Len: 1, UserData: 231})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm 2 = (%d, %w)", n, errno)
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		OpFlags:  ioRingAsyncCancelAny,
		UserData: 232,
	})
	if n, errno := r.enter(1, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("cancel any = (%d, %w)", n, errno)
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
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter cqe-skip = (%d, %w)", n, errno)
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

	buf := make([]byte, 8)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 250})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, FD: int32(fds[0]), Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 251})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("arm 2 reads = (%d, %w)", n, errno)
	}

	// Bad nr_args returns EINVAL.
	reg := ioUringSyncCancelReg{
		FD:      int32(fds[0]),
		Flags:   ioRingAsyncCancelFD | ioRingAsyncCancelAll,
		Timeout: kernelTimespec{Sec: -1, Nsec: -1},
	}
	if _, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 2); errno != unix.EINVAL {
		return fmt.Errorf("SYNC_CANCEL nrArgs=2 errno = %w, want EINVAL", errno)
	}

	// Cancel both reads synchronously.
	ret, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 1)
	if errno != 0 || ret != 2 {
		return fmt.Errorf("SYNC_CANCEL = (%d, %w), want (2, 0)", ret, errno)
	}
	cqes, err := readCQEsWithTimeout(r, 2, 2*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.ECANCELED) || cqes[1].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("sync-cancel cqes = %+v", cqes)
	}

	// Repeating matches nothing. ALL then returns a count of 0, and a
	// single-target cancel returns ENOENT.
	if ret, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 1); errno != 0 || ret != 0 {
		return fmt.Errorf("second SYNC_CANCEL = (%d, %w), want (0, 0)", ret, errno)
	}
	reg.Flags = ioRingAsyncCancelFD
	if _, errno := r.register(ioRingRegisterSyncCancel, unsafe.Pointer(&reg), 1); errno != unix.ENOENT {
		return fmt.Errorf("single SYNC_CANCEL errno = %w, want ENOENT", errno)
	}
	return nil
}

func testRegisterClock() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Switch to CLOCK_BOOTTIME.
	clk := ioUringClockRegister{ClockID: unix.CLOCK_BOOTTIME}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&clk), 1); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_CLOCK nrArgs=1 errno = %w, want EINVAL", errno)
	}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&clk), 0); errno != 0 {
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_BOOTTIME) errno = %w", errno)
	}

	// Reject CLOCK_REALTIME.
	bad := ioUringClockRegister{ClockID: unix.CLOCK_REALTIME}
	if _, errno := r.register(ioRingRegisterClock, unsafe.Pointer(&bad), 0); errno != unix.EINVAL {
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_REALTIME) errno = %w, want EINVAL", errno)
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
		return fmt.Errorf("timeout under CLOCK_BOOTTIME = (%d, %w)", n, errno)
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
		return fmt.Errorf("REGISTER_CLOCK(CLOCK_MONOTONIC) errno = %w", errno)
	}
	return nil
}
