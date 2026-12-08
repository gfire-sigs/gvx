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
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSubtest("integration", "cancel-fd-fixed", testIntCancelFDFixed)
	registerSubtest("integration", "splice-tee-fixed", testIntSpliceTeeFixed)
	registerSubtest("integration", "pipe-direct-alloc", testIntPipeDirectAlloc)
	registerSubtest("integration", "fixed-file-poll-epoll-fileops", testIntFixedFilePollEpollFileOps)
	registerSubtest("integration", "link-poll-and-link-timeout-splice", testIntLinkPollAndLinkTimeoutSplice)
	registerSubtest("integration", "drain-multishot-poll", testIntDrainMultishotPoll)
	registerSubtest("integration", "cancel-all-kinds", testIntCancelAllKinds)
	registerSubtest("integration", "exit-poll-splice-fixed", testIntExitPollSpliceFixed)
}

func testIntCancelFDFixed() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)
	r2, w2, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r2)
	defer unix.Close(w2)

	fds := []int32{int32(r1), int32(r2)}
	reg := ioUringRsrcRegister{Nr: 2, Data: uint64(uintptr(unsafe.Pointer(&fds[0])))}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register files: %v", errno)
	}

	buf1 := make([]byte, 8)
	buf2 := make([]byte, 8)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf1[0]))),
		Len:      8,
		UserData: 100,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		Flags:    ioSQEFixedFile,
		FD:       0,
		OpFlags:  pollIn,
		UserData: 101,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       1,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf2[0]))),
		Len:      8,
		UserData: 102,
	})
	if n, errno := r.enter(3, 0, 0, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("submit 3 armed = (%d, %v)", n, errno)
	}

	// ASYNC_CANCEL with FD | FD_FIXED | ALL on slot 0 cancels 100 and 101.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		FD:       0,
		OpFlags:  ioRingAsyncCancelFD | ioRingAsyncCancelFDFixed | ioRingAsyncCancelAll,
		UserData: 200,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit cancel = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 3)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	wantCancel := -int32(unix.ECANCELED)
	if seen[200] != 2 || seen[100] != wantCancel || seen[101] != wantCancel {
		return fmt.Errorf("async cancel FD_FIXED got %+v", seen)
	}

	// SYNC_CANCEL with FD | FD_FIXED on slot 1 cancels 102.
	sc := ioUringSyncCancelReg{
		FD:    1,
		Flags: ioRingAsyncCancelFD | ioRingAsyncCancelFDFixed,
	}
	if _, errno := rawRegister(r.fd, ioRingRegisterSyncCancel, unsafe.Pointer(&sc), 1); errno != 0 {
		return fmt.Errorf("sync cancel FD_FIXED: %v", errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 102 || cqes[0].Res != wantCancel {
		return fmt.Errorf("after sync cancel got %+v, want 102(-ECANCELED)", cqes[0])
	}
	return nil
}

func testIntSpliceTeeFixed() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)
	r2, w2, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r2)
	defer unix.Close(w2)
	r3, w3, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r3)
	defer unix.Close(w3)

	const inTag = uint64(0xbeef1)
	fds := []int32{int32(r1), int32(w2), int32(w3)}
	tags := []uint64{inTag, 0, 0}
	reg := ioUringRsrcRegister{
		Nr:   3,
		Data: uint64(uintptr(unsafe.Pointer(&fds[0]))),
		Tags: uint64(uintptr(unsafe.Pointer(&tags[0]))),
	}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register files: %v", errno)
	}

	if _, err := unix.Write(w1, []byte("fixed6")); err != nil {
		return err
	}

	// TEE slot 0 -> slot 1 with SPLICE_F_FD_IN_FIXED + IOSQE_FIXED_FILE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTee,
		Flags:    ioSQEFixedFile,
		FD:       1,
		Len:      6,
		OpFlags:  spliceFFdInFixed,
		SpliceFD: 0,
		UserData: 1,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit fixed tee = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 6 {
		return fmt.Errorf("fixed tee = (%+v, %v), want 6", cqes, err)
	}

	// SPLICE slot 0 -> slot 2 with SPLICE_F_FD_IN_FIXED + IOSQE_FIXED_FILE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      6,
		OpFlags:  spliceFFdInFixed,
		SpliceFD: 0,
		UserData: 2,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit fixed splice = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 6 {
		return fmt.Errorf("fixed splice = (%+v, %v), want 6", cqes, err)
	}

	for name, rfd := range map[string]int{"p2": r2, "p3": r3} {
		b := make([]byte, 6)
		if n, err := unix.Read(rfd, b); err != nil || n != 6 || string(b) != "fixed6" {
			return fmt.Errorf("read %s = (%d, %q, %v)", name, n, b, err)
		}
	}

	// Arm a fixed splice on empty slot 0, close direct slot 0, then feed w1 and
	// verify both the splice CQE and resource tag CQE arrive.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      4,
		OpFlags:  spliceFFdInFixed,
		SpliceFD: 0,
		UserData: 3,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed fixed splice = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: 1, // direct slot 0
		UserData: 4,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit direct close = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].UserData != 4 || cqes[0].Res != 0 {
		return fmt.Errorf("direct close = (%+v, %v), want 4(0)", cqes, err)
	}
	if _, err := unix.Write(w1, []byte("tag!")); err != nil {
		return err
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[3] != 4 || seen[inTag] != 0 {
		return fmt.Errorf("armed fixed splice + tag got %+v, want 3:4 and %#x:0", seen, inTag)
	}
	return nil
}

func testIntPipeDirectAlloc() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	reg := ioUringRsrcRegister{Nr: 6, Flags: ioRingRsrcRegisterSparse}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register sparse: %v", errno)
	}

	var fds [2]int32
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		UserData: 1,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit direct pipe = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("direct pipe = (%+v, %v)", cqes, err)
	}

	msg := []byte("direct!!")
	buf := make([]byte, len(msg))
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile | ioSQEIOLink,
		FD:       fds[1],
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 2,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink,
		FD:       fds[0],
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 3,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		Flags:    ioSQEIOLink,
		SpliceFD: fds[0] + 1,
		UserData: 4,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: fds[1] + 1,
		UserData: 5,
	})
	if n, errno := r.enter(4, 0, 0, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("submit direct pipe chain = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 4)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[2] != 8 || seen[3] != 8 || seen[4] != 0 || seen[5] != 0 || string(buf) != "direct!!" {
		return fmt.Errorf("direct pipe chain got %+v buf=%q", seen, buf)
	}
	return nil
}

func testIntFixedFilePollEpollFileOps() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dir, err := os.MkdirTemp("", "iouring-int-fileops")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	regFD, err := unix.Open(filepath.Join(dir, "f"), unix.O_CREAT|unix.O_RDWR|unix.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(regFD)
	rPipe, wPipe, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rPipe)
	defer unix.Close(wPipe)
	epFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(epFD)

	fds := []int32{int32(regFD), int32(rPipe), int32(epFD)}
	reg := ioUringRsrcRegister{Nr: 3, Data: uint64(uintptr(unsafe.Pointer(&fds[0])))}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register files: %v", errno)
	}

	// File ops on fixed slot 0.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFallocate, Flags: ioSQEFixedFile | ioSQEIOLink, FD: 0, Addr: 4096, UserData: 1})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpSyncFileRange, Flags: ioSQEFixedFile | ioSQEIOLink, FD: 0, Len: 4096, UserData: 2})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFadvise, Flags: ioSQEFixedFile | ioSQEIOLink, FD: 0, Len: 4096, OpFlags: unix.FADV_WILLNEED, UserData: 3})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFtruncate, Flags: ioSQEFixedFile, FD: 0, Off: 256, UserData: 4})
	if n, errno := r.enter(4, 0, 0, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("submit fixed fileops = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 4)
	if err != nil {
		return err
	}
	for _, c := range cqes {
		if c.Res != 0 {
			return fmt.Errorf("fixed fileop %+v failed", c)
		}
	}

	// EPOLL_CTL (fixed slot 2), EPOLL_WAIT (fixed slot 2), POLL_ADD (fixed slot 1).
	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(rPipe)}
	var outEvs [4]unix.EpollEvent
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpEpollCtl,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Off:      uint64(rPipe),
		Len:      unix.EPOLL_CTL_ADD,
		Addr:     uint64(uintptr(unsafe.Pointer(&ev))),
		UserData: 10,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit fixed epoll_ctl = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("fixed epoll_ctl = (%+v, %v)", cqes, err)
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpEpollWait,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Addr:     uint64(uintptr(unsafe.Pointer(&outEvs[0]))),
		Len:      4,
		UserData: 11,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		Flags:    ioSQEFixedFile,
		FD:       1,
		OpFlags:  pollIn,
		UserData: 12,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit fixed epoll_wait + poll_add = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(wPipe, []byte("x")); err != nil {
		return err
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[11] != 1 || seen[12]&pollIn == 0 {
		return fmt.Errorf("fixed epoll_wait + poll_add got %+v", seen)
	}
	return nil
}

func testIntLinkPollAndLinkTimeoutSplice() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)
	r2, w2, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r2)
	defer unix.Close(w2)

	// Linked POLL_ADD -> READ on pipe 1.
	buf := make([]byte, 5)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		Flags:    ioSQEIOLink,
		FD:       int32(r1),
		OpFlags:  pollIn,
		UserData: 1,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(r1),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      5,
		UserData: 2,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit poll->read = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(w1, []byte("hello")); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res&pollIn == 0 || cqes[1].UserData != 2 || cqes[1].Res != 5 || string(buf) != "hello" {
		return fmt.Errorf("poll->read got %+v buf=%q", cqes, buf)
	}

	// LINK_TIMEOUT on armed SPLICE.
	ts := kernelTimespec{Nsec: 30_000_000}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		Flags:    ioSQEIOLink,
		FD:       int32(w2),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      8,
		SpliceFD: int32(r1),
		UserData: 3,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpLinkTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 4,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit splice+link_timeout = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[3] != -int32(unix.ECANCELED) || seen[4] != -int32(unix.ETIME) {
		return fmt.Errorf("splice+link_timeout got %+v", seen)
	}

	// LINK_TIMEOUT on multishot POLL_ADD.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		Flags:    ioSQEIOLink,
		FD:       int32(r1),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn,
		UserData: 5,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpLinkTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 6,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit multishot+link_timeout = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	seen = map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[5] != -int32(unix.ECANCELED) || seen[6] != -int32(unix.ETIME) {
		return fmt.Errorf("multishot+link_timeout got %+v", seen)
	}
	return nil
}

func testIntDrainMultishotPoll() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(r1),
		Len:      ioRingPollAddMulti,
		OpFlags:  pollIn,
		UserData: 10,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		Flags:    ioSQEIODrain,
		UserData: 11,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit multishot+drain = (%d, %v)", n, errno)
	}

	// Trigger one intermediate F_MORE completion; DRAIN NOP must NOT fire.
	if _, err := unix.Write(w1, []byte("a")); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 10 || cqes[0].Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("expected F_MORE CQE for 10, got %+v", cqes[0])
	}
	var b [1]byte
	if _, err := unix.Read(r1, b[:]); err != nil {
		return err
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("DRAIN NOP fired before multishot poll finished")
	}

	// Cancel multishot poll via SYNC_CANCEL (bypasses SQ drain barrier); DRAIN
	// NOP must now complete.
	sc := ioUringSyncCancelReg{Addr: 10}
	if _, errno := rawRegister(r.fd, ioRingRegisterSyncCancel, unsafe.Pointer(&sc), 1); errno != 0 {
		return fmt.Errorf("sync_cancel multishot poll: %v", errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	if seen[10] != -int32(unix.ECANCELED) || seen[11] != 0 {
		return fmt.Errorf("after sync_cancel got %+v", seen)
	}
	return nil
}

func testIntCancelAllKinds() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)
	r2, w2, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r2)
	defer unix.Close(w2)
	epFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(epFD)

	rTarget, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer rTarget.Close()

	var outEvs [2]unix.EpollEvent
	r.pushSQE(ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(r1), OpFlags: pollIn, UserData: 1})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpSplice, FD: int32(w2), Off: ^uint64(0), Addr: ^uint64(0), Len: 4, SpliceFD: int32(r1), UserData: 2})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpEpollWait, FD: int32(epFD), Addr: uint64(uintptr(unsafe.Pointer(&outEvs[0]))), Len: 2, UserData: 3})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(rTarget.fd), OpFlags: pollIn, UserData: 4})
	if n, errno := r.enter(4, 0, 0, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("submit 4 kinds = (%d, %v)", n, errno)
	}

	// Cancel: 1 by userdata, 2 by OP, 3 by FD, 4 by FD(rTarget).
	r.pushSQE(ioUringSQE{Opcode: ioRingOpAsyncCancel, Addr: 1, UserData: 10})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpAsyncCancel, OpFlags: ioRingAsyncCancelOp, Len: ioRingOpSplice, UserData: 11})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpAsyncCancel, FD: int32(epFD), OpFlags: ioRingAsyncCancelFD, UserData: 12})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpAsyncCancel, FD: int32(rTarget.fd), OpFlags: ioRingAsyncCancelFD, UserData: 13})
	if n, errno := r.enter(4, 0, 0, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("submit 4 cancels = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 8)
	if err != nil {
		return err
	}
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	wantCancel := -int32(unix.ECANCELED)
	for _, id := range []uint64{1, 2, 3, 4} {
		if seen[id] != wantCancel {
			return fmt.Errorf("target %d res = %d, want -ECANCELED (%+v)", id, seen[id], seen)
		}
	}
	for _, id := range []uint64{10, 11, 12, 13} {
		if seen[id] != 0 {
			return fmt.Errorf("cancel %d res = %d, want 0 (%+v)", id, seen[id], seen)
		}
	}
	return nil
}

func testIntExitPollSpliceFixed() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r1, w1, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r1)
	defer unix.Close(w1)
	r2, w2, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(r2)
	defer unix.Close(w2)

	fds := []int32{int32(r1), int32(w2)}
	reg := ioUringRsrcRegister{Nr: 2, Data: uint64(uintptr(unsafe.Pointer(&fds[0])))}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register files: %v", errno)
	}

	buf := make([]byte, 8)
	done := make(chan error, 1)
	var spawn func(parentRelease chan struct{})
	spawn = func(parentRelease chan struct{}) {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// Hold M0 (thread-group leader) locked until the child starts on a
			// non-M0 OS thread; Go's runtime parks M0 instead of calling SYS_exit.
			release := make(chan struct{})
			go spawn(release)
			<-release
			runtime.UnlockOSThread()
			return
		}
		if parentRelease != nil {
			close(parentRelease)
		}
		// Non-M0 thread: returning without UnlockOSThread forces Go's mexit to
		// terminate this OS thread via SYS_exit (real kernel.Task exit).
		r.pushSQE(ioUringSQE{Opcode: ioRingOpPollAdd, Flags: ioSQEFixedFile, FD: 0, OpFlags: pollIn, UserData: 5001})
		r.pushSQE(ioUringSQE{Opcode: ioRingOpSplice, Flags: ioSQEFixedFile, FD: 1, Off: ^uint64(0), Addr: ^uint64(0), Len: 8, OpFlags: spliceFFdInFixed, SpliceFD: 0, UserData: 5002})
		r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 0, Addr: uint64(uintptr(unsafe.Pointer(&buf[0]))), Len: 8, UserData: 5003})
		if n, errno := r.enter(3, 0, 0, nil, 0); errno != 0 || n != 3 {
			done <- fmt.Errorf("helper submit = (%d, %v)", n, errno)
			return
		}
		done <- nil
	}
	go spawn(nil)
	if err := <-done; err != nil {
		return err
	}

	// Thread exit cancels task-bound SPLICE (5002) and READ (5003) with -ECANCELED,
	// while non-ring POLL_ADD (5001) survives exit and completes with -ECANCELED
	// once pipe data wakes it (Linux v6.12 io_uring/poll.c:268-269 PF_EXITING).
	if errno := waitCQETimeout(r, 2, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait 2 ECANCELED after exit: %v", errno)
	}
	head := r.cqHead()
	seen := map[uint64]int32{}
	for i := uint32(0); i < 2; i++ {
		c := r.readCQE(head + i)
		seen[c.UserData] = c.Res
	}
	r.setCQHead(head + 2)
	wantCancel := -int32(unix.ECANCELED)
	for _, id := range []uint64{5002, 5003} {
		if seen[id] != wantCancel {
			return fmt.Errorf("exit CQE %d = %d, want -ECANCELED (%+v)", id, seen[id], seen)
		}
	}
	if _, err := unix.Write(w1, []byte("x")); err != nil {
		return fmt.Errorf("write pipe to wake surviving poll: %v", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait surviving POLL_ADD after exit: %v", errno)
	}
	c := r.readCQE(head + 2)
	r.setCQHead(head + 3)
	if c.UserData != 5001 || c.Res != wantCancel {
		return fmt.Errorf("surviving poll CQE = %+v, want UserData=5001 -ECANCELED (%d)", c, wantCancel)
	}
	return nil
}
