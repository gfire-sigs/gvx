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
	"os/signal"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type iovec struct {
	Base uintptr
	Len  uint64
}

func init() {
	registerSubtest("io", "read-regular", testReadRegular)
	registerSubtest("io", "write-regular", testWriteRegular)
	registerSubtest("io", "read-pipe-armed", testReadPipeArmed)
	registerSubtest("io", "readv-cur-pos", testReadvCurPos)
	registerSubtest("io", "write-socket", testWriteSocket)
	registerSubtest("io", "fsync", testFsync)
	registerSubtest("io", "submit-stable-iovec", testSubmitStableIovec)
	registerSubtest("io", "cross-thread-completion", testCrossThreadCompletion)
	registerSubtest("io", "coop-taskrun", testCoopTaskrun)
	registerSubtest("io", "taskrun-flag", testTaskrunFlag)
	registerSubtest("io", "defer-taskrun", testDeferTaskrun)
	registerSubtest("io", "single-issuer-eexist", testSingleIssuerEEXIST)
	registerSubtest("io", "async-flag", testAsyncFlag)
	registerSubtest("io", "waiter-thread-lockosthread", testWaiterThreadLockOSThread)
	registerSubtest("io", "defer-coop-epoll-eventfd", testDeferCoopEpollEventFD)
	registerSubtest("io", "nonblock-and-rwf-nowait", testNonblockAndRWFNowait)
	registerSubtest("io", "batch-issue-error-and-errnos", testBatchIssueErrorAndErrnos)
}

func waitCQETimeout(r *probeRing, minComplete uint32, d time.Duration) syscall.Errno {
	// Linux io_cqring_wait returns EINTR on a pending signal (such as Go's
	// async preemption SIGURG) when zero CQEs are ready, and returns 0 early
	// on a pending signal when at least one CQE is ready even if fewer than
	// minComplete are available. Retry with the remaining deadline until
	// minComplete CQEs are available or the deadline expires.
	deadline := time.Now().Add(d)
	for {
		rem := time.Until(deadline)
		if rem < 0 {
			rem = 0
		}
		ts := kernelTimespec{
			Sec:  int64(rem / time.Second),
			Nsec: int64(rem % time.Second),
		}
		arg := ioUringGeteventsArg{
			Ts: uint64(uintptr(unsafe.Pointer(&ts))),
		}
		_, errno := r.enter(0, minComplete, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		if minComplete == 0 || r.cqTail()-r.cqHead() >= minComplete {
			return 0
		}
		if time.Now().After(deadline) {
			return syscall.ETIME
		}
	}
}

func testReadRegular() error {
	f, err := os.CreateTemp("", "iouring-read-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	payload := make([]byte, 8192)
	for i := range payload {
		payload[i] = byte((i * 7) & 0xff)
	}
	if _, err := f.Write(payload); err != nil {
		return err
	}

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	wantFeats := uint32(ioRingFeatSubmitStable | ioRingFeatRWCurPos | ioRingFeatCurPersonality | ioRingFeatFastPoll | ioRingFeatNativeWorkers)
	if r.params.Features&wantFeats != wantFeats {
		return fmt.Errorf("features = %#x, missing M3 bits from %#x", r.params.Features, wantFeats)
	}

	buf := make([]byte, 4096)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(f.Fd()),
		Off:      2048,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 1,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 1 || cqe.Res != 4096 {
		return fmt.Errorf("cqe = %+v, want UserData=1 Res=4096", cqe)
	}
	if !bytes.Equal(buf, payload[2048:6144]) {
		return fmt.Errorf("read bytes mismatch at offset 2048")
	}
	return nil
}

func testWriteRegular() error {
	f, err := os.CreateTemp("", "iouring-write-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	msg := []byte("gvx-io-uring-regular-write")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(f.Fd()),
		Off:      64,
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 2,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 2 || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("cqe = %+v, want UserData=2 Res=%d", cqe, len(msg))
	}

	got := make([]byte, len(msg))
	if n, err := unix.Pread(int(f.Fd()), got, 64); err != nil || n != len(msg) {
		return fmt.Errorf("pread = (%d, %v), want (%d, nil)", n, err, len(msg))
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("file bytes = %q, want %q", got, msg)
	}
	return nil
}

func testReadPipeArmed() error {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Ask for 64 bytes from an empty pipe with a nonzero offset (pipes ignore
	// offset) and confirm short read returns the 13 written bytes immediately.
	buf := make([]byte, 64)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Off:      12345,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 3,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed pipe read = (%d, %v), want (1, 0)", n, errno)
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("cq.tail before pipe write = %d, want 0", r.cqTail())
	}

	msg := []byte("armed-pipe-ok")
	writeErr := make(chan error, 1)
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, err := unix.Write(fds[1], msg)
		writeErr <- err
	}()

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("pipe write: %w", err)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 3 || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("cqe = %+v, want UserData=3 Res=%d", cqe, len(msg))
	}
	if !bytes.Equal(buf[:len(msg)], msg) {
		return fmt.Errorf("pipe data = %q, want %q", buf[:len(msg)], msg)
	}
	return nil
}

func testReadvCurPos() error {
	f, err := os.CreateTemp("", "iouring-readv-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	if _, err := f.Write([]byte("AAAAABBBBBCCCCCDDDDD")); err != nil {
		return err
	}
	if _, err := unix.Seek(int(f.Fd()), 0, unix.SEEK_SET); err != nil {
		return err
	}

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	a1 := make([]byte, 2)
	a2 := make([]byte, 3)
	iov1 := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&a1[0])), Len: uint64(len(a1))},
		{Base: uintptr(unsafe.Pointer(&a2[0])), Len: uint64(len(a2))},
	}
	b1 := make([]byte, 3)
	b2 := make([]byte, 2)
	iov2 := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&b1[0])), Len: uint64(len(b1))},
		{Base: uintptr(unsafe.Pointer(&b2[0])), Len: uint64(len(b2))},
	}

	// Sequential READV with offset=-1 advances file offset cleanly.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		FD:       int32(f.Fd()),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&iov1[0]))),
		Len:      2,
		UserData: 10,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter 1 = (%d, %v), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(0); cqe.Res != 5 {
		return fmt.Errorf("cqe[0] = %+v, want Res=5", cqe)
	}
	r.setCQHead(1)
	if string(a1)+string(a2) != "AAAAA" {
		return fmt.Errorf("first readv = %q, want AAAAA", string(a1)+string(a2))
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		FD:       int32(f.Fd()),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&iov2[0]))),
		Len:      2,
		UserData: 11,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter 2 = (%d, %v), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(1); cqe.Res != 5 {
		return fmt.Errorf("cqe[1] = %+v, want Res=5", cqe)
	}
	r.setCQHead(2)
	if string(b1)+string(b2) != "BBBBB" {
		return fmt.Errorf("second readv = %q, want BBBBB", string(b1)+string(b2))
	}

	// Concurrent IOSQE_ASYNC READV with offset=-1 must serialize without overlap.
	cBuf := make([]byte, 5)
	dBuf := make([]byte, 5)
	iovC := [1]iovec{{Base: uintptr(unsafe.Pointer(&cBuf[0])), Len: 5}}
	iovD := [1]iovec{{Base: uintptr(unsafe.Pointer(&dBuf[0])), Len: 5}}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		Flags:    ioSQEAsync,
		FD:       int32(f.Fd()),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&iovC[0]))),
		Len:      1,
		UserData: 12,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		Flags:    ioSQEAsync,
		FD:       int32(f.Fd()),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&iovD[0]))),
		Len:      1,
		UserData: 13,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter concurrent readv = (%d, %v), want (2, 0)", n, errno)
	}
	sC, sD := string(cBuf), string(dBuf)
	if !((sC == "CCCCC" && sD == "DDDDD") || (sC == "DDDDD" && sD == "CCCCC")) {
		return fmt.Errorf("concurrent readv got (%q, %q), want CCCCC and DDDDD", sC, sD)
	}
	pos, err := unix.Seek(int(f.Fd()), 0, unix.SEEK_CUR)
	if err != nil {
		return fmt.Errorf("lseek: %w", err)
	}
	if pos != 20 {
		return fmt.Errorf("file offset = %d, want 20", pos)
	}
	return nil
}

func testWriteSocket() error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Write via IORING_OP_WRITEV on a stream socket (nonzero offset ignored).
	p1 := []byte("sock-")
	p2 := []byte("payload")
	iov := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&p1[0])), Len: uint64(len(p1))},
		{Base: uintptr(unsafe.Pointer(&p2[0])), Len: uint64(len(p2))},
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWritev,
		FD:       int32(fds[0]),
		Off:      999,
		Addr:     uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Len:      2,
		UserData: 20,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter writev socket = (%d, %v), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 20 || cqe.Res != 12 {
		return fmt.Errorf("cqe = %+v, want UserData=20 Res=12", cqe)
	}

	got := make([]byte, 32)
	n, err := unix.Read(fds[1], got)
	if err != nil {
		return fmt.Errorf("socket read: %w", err)
	}
	if string(got[:n]) != "sock-payload" {
		return fmt.Errorf("socket data = %q, want sock-payload", string(got[:n]))
	}
	return nil
}

func testFsync() error {
	f, err := os.CreateTemp("", "iouring-fsync-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write([]byte("sync-me")); err != nil {
		return err
	}

	r, _, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupSubmitAll, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), UserData: 30})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), OpFlags: ioRingFsyncDatasync, UserData: 31})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), OpFlags: 1 << 7, UserData: 32})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter fsync = (%d, %v), want (3, 0)", n, errno)
	}
	// Unlinked async submissions can complete in any order; match by UserData.
	got := make(map[uint64]int32, 3)
	for i := range uint32(3) {
		cqe := r.readCQE(i)
		got[cqe.UserData] = cqe.Res
	}
	if res, ok := got[30]; !ok || res != 0 {
		return fmt.Errorf("fsync (ud=30) = (%d, ok=%v), want (0, true)", res, ok)
	}
	if res, ok := got[31]; !ok || res != 0 {
		return fmt.Errorf("fdatasync (ud=31) = (%d, ok=%v), want (0, true)", res, ok)
	}
	if res, ok := got[32]; !ok || res != -int32(unix.EINVAL) {
		return fmt.Errorf("bad fsync flags (ud=32) = (%d, ok=%v), want (-EINVAL, true)", res, ok)
	}
	return nil
}

func testSubmitStableIovec() error {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	bufA := make([]byte, 6)
	bufB := make([]byte, 6)
	iov := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&bufA[0])), Len: 6},
		{Base: uintptr(unsafe.Pointer(&bufB[0])), Len: 6},
	}

	// Arm READV on empty pipe without waiting.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Len:      2,
		UserData: 40,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed readv = (%d, %v), want (1, 0)", n, errno)
	}

	// Overwrite the iovec array immediately after submit returns. Under
	// IORING_FEAT_SUBMIT_STABLE, the engine must already hold its own copy.
	iov[0] = iovec{Base: 0xdeadbeef0000, Len: 1 << 20}
	iov[1] = iovec{Base: 0xbadc0ffe0000, Len: 1 << 20}

	if _, err := unix.Write(fds[1], []byte("hello-stable")); err != nil {
		return fmt.Errorf("pipe write: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 40 || cqe.Res != 12 {
		return fmt.Errorf("cqe = %+v, want UserData=40 Res=12", cqe)
	}
	if string(bufA) != "hello-" || string(bufB) != "stable" {
		return fmt.Errorf("buffers = (%q, %q), want (hello-, stable)", string(bufA), string(bufB))
	}
	return nil
}

func testCrossThreadCompletion() error {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 50,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit = (%d, %v), want (1, 0)", n, errno)
	}

	doneWrite := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		time.Sleep(15 * time.Millisecond)
		_, err := unix.Write(fds[1], []byte("xthread-ok"))
		doneWrite <- err
	}()

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	if err := <-doneWrite; err != nil {
		return err
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 50 || cqe.Res != 10 {
		return fmt.Errorf("cqe = %+v, want UserData=50 Res=10", cqe)
	}
	if string(buf[:10]) != "xthread-ok" {
		return fmt.Errorf("data = %q, want xthread-ok", string(buf[:10]))
	}
	return nil
}

func testCoopTaskrun() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupCoopTaskrun|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 60,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit = (%d, %v), want (1, 0)", n, errno)
	}

	wroteCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		_, err := unix.Write(fds[1], []byte("coop-ok"))
		wroteCh <- err
	}()
	if err := <-wroteCh; err != nil {
		return err
	}

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 60 || cqe.Res != 7 {
		return fmt.Errorf("cqe = %+v, want UserData=60 Res=7", cqe)
	}
	if string(buf[:7]) != "coop-ok" {
		return fmt.Errorf("data = %q, want coop-ok", string(buf[:7]))
	}
	return nil
}

func testTaskrunFlag() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 70,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit = (%d, %v), want (1, 0)", n, errno)
	}

	if _, err := unix.Write(fds[1], []byte("flag-ok")); err != nil {
		return err
	}

	deadline := time.Now().Add(2 * time.Second)
	for r.sqFlags()&ioRingSQTaskrun == 0 {
		if time.Now().After(deadline) {
			return fmt.Errorf("IORING_SQ_TASKRUN never became set (sq.flags=%#x)", r.sqFlags())
		}
		runtime.Gosched()
	}

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	if r.sqFlags()&ioRingSQTaskrun != 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN stayed set after GETEVENTS (sq.flags=%#x)", r.sqFlags())
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 70 || cqe.Res != 7 {
		return fmt.Errorf("cqe = %+v, want UserData=70 Res=7", cqe)
	}
	return nil
}

func testDeferTaskrun() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 80,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit = (%d, %v), want (1, 0)", n, errno)
	}

	if _, err := unix.Write(fds[1], []byte("defer-ok")); err != nil {
		return err
	}
	// An unrelated syscall must NOT run deferred task work.
	_ = unix.Getpid()
	if tail := r.cqTail(); tail != 0 {
		return fmt.Errorf("cq.tail after unrelated syscall = %d, want 0 under DEFER_TASKRUN", tail)
	}

	// poll(2) on the ring fd must report POLLIN while deferred work is pending.
	pfds := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
	nPoll, err := unix.Poll(pfds, 0)
	if err != nil {
		return fmt.Errorf("poll(ringFD): %w", err)
	}
	if nPoll != 1 || pfds[0].Revents&unix.POLLIN == 0 {
		return fmt.Errorf("poll(ringFD) = (%d, revents=%#x), want POLLIN", nPoll, pfds[0].Revents)
	}

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 80 || cqe.Res != 8 {
		return fmt.Errorf("cqe = %+v, want UserData=80 Res=8", cqe)
	}
	if string(buf[:8]) != "defer-ok" {
		return fmt.Errorf("data = %q, want defer-ok", string(buf[:8]))
	}
	return nil
}

func testSingleIssuerEEXIST() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// 1. SINGLE_ISSUER binds the creator OS thread at setup time.
	r, _, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Another OS thread may call enter(0, 0, 0) and wait-only GETEVENTS,
	// but submitting (to_submit > 0) returns EEXIST even before creator enters.
	otherRes := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if _, e := r.enter(0, 0, 0, nil, 0); e != 0 {
			otherRes <- fmt.Errorf("other thread enter(0,0,0) errno = %v, want 0", e)
			return
		}
		if _, e := r.enter(0, 0, ioRingEnterGetEvents, nil, 0); e != 0 {
			otherRes <- fmt.Errorf("other thread wait-only GETEVENTS errno = %v, want 0", e)
			return
		}
		if _, e := r.enter(1, 0, 0, nil, 0); e != unix.EEXIST {
			otherRes <- fmt.Errorf("other thread submit errno = %v, want EEXIST", e)
			return
		}
		otherRes <- nil
	}()
	if err := <-otherRes; err != nil {
		return err
	}

	// Creator thread submits normally.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 90})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("creator enter = (%d, %v), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 90 || cqe.Res != 0 {
		return fmt.Errorf("cqe[0] = %+v, want {90 0 0}", cqe)
	}
	r.setCQHead(1)

	// 2. SINGLE_ISSUER | R_DISABLED binds the thread that calls ENABLE_RINGS.
	rd, _, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupRDisabled|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer rd.Close()
	enablerErr := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if _, e := rawRegister(rd.fd, ioRingRegisterEnableRings, nil, 0); e != 0 {
			enablerErr <- fmt.Errorf("other thread ENABLE_RINGS errno = %v, want 0", e)
			return
		}
		rd.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 91})
		if n, e := rd.enter(1, 1, ioRingEnterGetEvents, nil, 0); e != 0 || n != 1 {
			enablerErr <- fmt.Errorf("enabler submit = (%d, %v), want (1, 0)", n, e)
			return
		}
		enablerErr <- nil
	}()
	if err := <-enablerErr; err != nil {
		return err
	}
	if _, e := rd.enter(1, 0, 0, nil, 0); e != unix.EEXIST {
		return fmt.Errorf("creator submit after other enabled errno = %v, want EEXIST", e)
	}

	// 3. SINGLE_ISSUER | DEFER_TASKRUN refuses GETEVENTS from another thread with EEXIST.
	rdef, _, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer rdef.Close()
	deferErr := make(chan syscall.Errno, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		_, e := rdef.enter(0, 0, ioRingEnterGetEvents, nil, 0)
		deferErr <- e
	}()
	if e := <-deferErr; e != unix.EEXIST {
		return fmt.Errorf("DEFER_TASKRUN other thread GETEVENTS errno = %v, want EEXIST", e)
	}
	return nil
}

func testAsyncFlag() error {
	f, err := os.CreateTemp("", "iouring-async-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	msg := []byte("async-worker-write")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEAsync,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 100,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit async write = (%d, %v), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait async write: %v", errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 100 || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("async write cqe = %+v, want UserData=100 Res=%d", cqe, len(msg))
	}
	r.setCQHead(1)

	// Read back with IOSQE_ASYNC as well.
	buf := make([]byte, len(msg))
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEAsync,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 101,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit async read = (%d, %v), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait async read: %v", errno)
	}
	if cqe := r.readCQE(1); cqe.UserData != 101 || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("async read cqe = %+v, want UserData=101 Res=%d", cqe, len(msg))
	}
	if !bytes.Equal(buf, msg) {
		return fmt.Errorf("async read data = %q, want %q", buf, msg)
	}
	return nil
}

func testWaiterThreadLockOSThread() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	f, err := os.CreateTemp("", "iouring-waiter-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	ready := make(chan struct{})
	waitErr := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		close(ready)
		if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
			waitErr <- fmt.Errorf("waiter thread GETEVENTS: %v", errno)
			return
		}
		cqe := r.readCQE(0)
		if cqe.UserData != 110 || cqe.Res != 11 {
			waitErr <- fmt.Errorf("waiter cqe = %+v, want UserData=110 Res=11", cqe)
			return
		}
		waitErr <- nil
	}()
	<-ready
	time.Sleep(15 * time.Millisecond)

	msg := []byte("waiter-ping")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEAsync,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 110,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submitter enter = (%d, %v), want (1, 0)", n, errno)
	}
	return <-waitErr
}

func testDeferCoopEpollEventFD() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	modes := []struct {
		name  string
		flags uint32
	}{
		{"defer", ioRingSetupSingleIssuer | ioRingSetupDeferTaskrun | ioRingSetupTaskrunFlag | ioRingSetupNoSQArray},
		{"coop", ioRingSetupCoopTaskrun | ioRingSetupTaskrunFlag | ioRingSetupNoSQArray},
	}
	for _, m := range modes {
		var fds [2]int
		if err := unix.Pipe(fds[:]); err != nil {
			return fmt.Errorf("%s pipe: %w", m.name, err)
		}
		r, _, err := openRing(4, m.flags, 0)
		if err != nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s openRing: %w", m.name, err)
		}
		efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK)
		if err != nil {
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s eventfd: %w", m.name, err)
		}
		efd32 := int32(efd)
		if _, errno := rawRegister(r.fd, ioRingRegisterEventFD, unsafe.Pointer(&efd32), 1); errno != 0 {
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s REGISTER_EVENTFD: %v", m.name, errno)
		}
		epfd, err := unix.EpollCreate1(0)
		if err != nil {
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s epoll_create1: %w", m.name, err)
		}
		ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(r.fd)}
		if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, r.fd, &ev); err != nil {
			unix.Close(epfd)
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s epoll_ctl: %w", m.name, err)
		}

		buf := make([]byte, 16)
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpRead,
			FD:       int32(fds[0]),
			Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
			Len:      uint32(len(buf)),
			UserData: 120,
		})
		if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
			unix.Close(epfd)
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s submit = (%d, %v), want (1, 0)", m.name, n, errno)
		}

		wfd := fds[1]
		go func() {
			time.Sleep(20 * time.Millisecond)
			_, _ = unix.Write(wfd, []byte("epoll-ok"))
		}()

		var outEv [1]unix.EpollEvent
		nEv, err := unix.EpollWait(epfd, outEv[:], 3000)
		if m.name == "coop" && err == unix.EINTR {
			// COOP_TASKRUN interrupts a blocked owner independent of pollers;
			// retrying epoll_wait observes the ready EPOLLIN event immediately.
			nEv, err = unix.EpollWait(epfd, outEv[:], 3000)
		}
		if err != nil || nEv != 1 || outEv[0].Events&unix.EPOLLIN == 0 {
			unix.Close(epfd)
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s epoll_wait = (%d, %#x, %v), want (1, EPOLLIN, nil)", m.name, nEv, outEv[0].Events, err)
		}
		var efdBuf [8]byte
		if n, err := unix.Read(efd, efdBuf[:]); err != nil || n != 8 {
			unix.Close(epfd)
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s eventfd read = (%d, %v), want (8, nil)", m.name, n, err)
		}
		if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
			unix.Close(epfd)
			unix.Close(efd)
			r.Close()
			unix.Close(fds[0])
			unix.Close(fds[1])
			return fmt.Errorf("%s waitCQETimeout: %v", m.name, errno)
		}
		cqe := r.readCQE(0)
		unix.Close(epfd)
		unix.Close(efd)
		r.Close()
		unix.Close(fds[0])
		unix.Close(fds[1])
		if cqe.UserData != 120 || cqe.Res != 8 || string(buf[:8]) != "epoll-ok" {
			return fmt.Errorf("%s cqe = %+v data=%q, want Res=8 epoll-ok", m.name, cqe, string(buf[:8]))
		}
	}
	return nil
}

func testNonblockAndRWFNowait() error {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_NONBLOCK); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 130,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit O_NONBLOCK read = (%d, %v), want (1, 0)", n, errno)
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("O_NONBLOCK pipe read completed immediately with tail=%d", r.cqTail())
	}
	if _, err := unix.Write(fds[1], []byte("nb-data")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait O_NONBLOCK read: %v", errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 130 || cqe.Res != 7 {
		return fmt.Errorf("O_NONBLOCK read cqe = %+v, want UserData=130 Res=7", cqe)
	}
	r.setCQHead(1)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		OpFlags:  rwfNowait,
		UserData: 131,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit RWF_NOWAIT read = (%d, %v), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(1); cqe.UserData != 131 || cqe.Res != -int32(unix.EAGAIN) {
		return fmt.Errorf("RWF_NOWAIT cqe = %+v, want UserData=131 Res=-EAGAIN", cqe)
	}
	return nil
}

func testBatchIssueErrorAndErrnos() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// 1. Batch [READ bad fd, NOP] without SUBMIT_ALL returns 2.
	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       9999,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 140,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: 141,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("[READ bad fd, NOP] enter = (%d, %v), want (2, 0)", n, errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 140 || cqe.Res != -int32(unix.EBADF) {
		return fmt.Errorf("cqe[0] = %+v, want UserData=140 Res=-EBADF", cqe)
	}
	if cqe := r.readCQE(1); cqe.UserData != 141 || cqe.Res != 0 {
		return fmt.Errorf("cqe[1] = %+v, want UserData=141 Res=0", cqe)
	}
	r.setCQHead(2)

	// 2. EISDIR on directory read and EBADF on write-only fd read.
	dirFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("open /: %w", err)
	}
	defer unix.Close(dirFD)

	woFile, err := os.CreateTemp("", "iouring-wo-*")
	if err != nil {
		return err
	}
	woName := woFile.Name()
	woFile.Close()
	defer os.Remove(woName)
	woFD, err := unix.Open(woName, unix.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open O_WRONLY: %w", err)
	}
	defer unix.Close(woFD)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 142,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(woFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 143,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("[EISDIR, EBADF] enter = (%d, %v), want (2, 0)", n, errno)
	}
	gotByUD := make(map[uint64]int32, 2)
	for seq := uint32(2); seq < 4; seq++ {
		c := r.readCQE(seq)
		gotByUD[c.UserData] = c.Res
	}
	if got := gotByUD[142]; got != -int32(unix.EISDIR) {
		return fmt.Errorf("dir read Res = %d, want -EISDIR (%d)", got, -int32(unix.EISDIR))
	}
	if got := gotByUD[143]; got != -int32(unix.EBADF) {
		return fmt.Errorf("write-only read Res = %d, want -EBADF (%d)", got, -int32(unix.EBADF))
	}
	r.setCQHead(4)

	// 3. Inline RWF_NOWAIT write exceeding RLIMIT_FSIZE posts -EFBIG and delivers SIGXFSZ.
	fsizeFile, err := os.CreateTemp("", "iouring-fsize-*")
	if err != nil {
		return err
	}
	defer os.Remove(fsizeFile.Name())
	defer fsizeFile.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, unix.SIGXFSZ)
	defer signal.Stop(sigCh)

	var origLim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &origLim); err != nil {
		return fmt.Errorf("getrlimit: %w", err)
	}
	defer unix.Setrlimit(unix.RLIMIT_FSIZE, &origLim)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 16, Max: origLim.Max}); err != nil {
		return fmt.Errorf("setrlimit: %w", err)
	}

	payload := bytes.Repeat([]byte("A"), 32)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(fsizeFile.Fd()),
		Off:      16,
		Addr:     uint64(uintptr(unsafe.Pointer(&payload[0]))),
		Len:      uint32(len(payload)),
		OpFlags:  rwfNowait,
		UserData: 144,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("RLIMIT_FSIZE enter = (%d, %v), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(4); cqe.UserData != 144 || cqe.Res != -int32(unix.EFBIG) {
		return fmt.Errorf("RLIMIT_FSIZE cqe = %+v, want UserData=144 Res=-EFBIG", cqe)
	}
	select {
	case <-sigCh:
	case <-time.After(2 * time.Second):
		return fmt.Errorf("SIGXFSZ was not delivered on RLIMIT_FSIZE write")
	}
	return nil
}

func runWorkerInflight(mode string) bool {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		fmt.Printf("FAIL worker-inflight-%s: pipe: %v\n", mode, err)
		return false
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		fmt.Printf("FAIL worker-inflight-%s: openRing: %v\n", mode, err)
		return false
	}
	defer r.Close()

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 1,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		fmt.Printf("FAIL worker-inflight-%s: arm first read = (%d, %v)\n", mode, n, errno)
		return false
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		Flags:    ioSQEAsync,
		UserData: 2,
	})
	n, errno := r.enter(1, 0, 0, nil, 0)
	switch mode {
	case "capped":
		if errno != unix.EBUSY {
			fmt.Printf("FAIL worker-inflight-capped: second enter = (%d, %v), want EBUSY\n", n, errno)
			return false
		}
		fmt.Println("PASS worker-inflight-capped")
		return true
	case "ok":
		if errno != 0 || n != 1 {
			fmt.Printf("FAIL worker-inflight-ok: second enter = (%d, %v), want (1, 0)\n", n, errno)
			return false
		}
		if e := waitCQETimeout(r, 1, 3*time.Second); e != 0 {
			fmt.Printf("FAIL worker-inflight-ok: wait async NOP: %v\n", e)
			return false
		}
		if cqe := r.readCQE(0); cqe.UserData != 2 || cqe.Res != 0 {
			fmt.Printf("FAIL worker-inflight-ok: cqe = %+v, want {2 0 0}\n", cqe)
			return false
		}
		fmt.Println("PASS worker-inflight-ok")
		return true
	default:
		fmt.Printf("FAIL worker-inflight: unknown mode %q\n", mode)
		return false
	}
}
