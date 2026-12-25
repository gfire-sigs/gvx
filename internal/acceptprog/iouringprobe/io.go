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
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type iovec struct {
	Base uintptr
	Len  uint64
}

var ioSubtests = []subtest{
	{"read-regular", testReadRegular},
	{"write-regular", testWriteRegular},
	{"read-pipe-armed", testReadPipeArmed},
	{"readv-cur-pos", testReadvCurPos},
	{"write-socket", testWriteSocket},
	{"fsync", testFsync},
	{"submit-stable-iovec", testSubmitStableIovec},
	{"cross-thread-completion", testCrossThreadCompletion},
	{"coop-taskrun", testCoopTaskrun},
	{"taskrun-flag", testTaskrunFlag},
	{"defer-taskrun", testDeferTaskrun},
	{"single-issuer-eexist", testSingleIssuerEEXIST},
	{"async-flag", testAsyncFlag},
	{"waiter-thread-lockosthread", testWaiterThreadLockOSThread},
	{"defer-coop-epoll-eventfd", testDeferCoopEpollEventFD},
	{"nonblock-and-rwf-nowait", testNonblockAndRWFNowait},
	{"batch-issue-error-and-errnos", testBatchIssueErrorAndErrnos},
}

func waitCQETimeout(r *probeRing, minComplete uint32, d time.Duration) syscall.Errno {
	// Linux io_cqring_wait returns EINTR on a pending signal (such as Go's
	// async preemption SIGURG) when zero CQEs are ready, and returns 0 early
	// on a pending signal when at least one CQE is ready even if fewer than
	// minComplete are available. Retry with the remaining deadline until
	// minComplete CQEs are available or the deadline expires.
	deadline := time.Now().Add(d)
	for {
		rem := max(time.Until(deadline), 0)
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

func testReadRegular() (err error) {
	f, err := os.CreateTemp("", "iouring-read-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer func() { err = errors.Join(err, f.Close()) }()

	payload := make([]byte, 8192)
	for i := range payload {
		payload[i] = byte((i * 7) & 0xff)
	}
	if _, err := f.Write(payload); err != nil {
		return err
	}

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter = (%d, %w), want (1, 0)", n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter = (%d, %w), want (1, 0)", n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 2 || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("cqe = %+v, want UserData=2 Res=%d", cqe, len(msg))
	}

	got := make([]byte, len(msg))
	if n, err := unix.Pread(int(f.Fd()), got, 64); err != nil || n != len(msg) {
		return fmt.Errorf("pread = (%d, %w), want (%d, nil)", n, err, len(msg))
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit armed pipe read = (%d, %w), want (1, 0)", n, errno)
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
		return fmt.Errorf("waitCQETimeout: %w", errno)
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

// readvCurPosStep submits READV number step at the current file position of
// fd into two iovecs of n1 and n2 bytes, and requires want in them.
func readvCurPosStep(r *probeRing, fd int, step uint32, n1, n2 int, want string) error {
	label := [...]string{1: "first", 2: "second"}[step]
	b1 := make([]byte, n1)
	b2 := make([]byte, n2)
	iov := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&b1[0])), Len: uint64(len(b1))},
		{Base: uintptr(unsafe.Pointer(&b2[0])), Len: uint64(len(b2))},
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		FD:       int32(fd),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Len:      2,
		UserData: uint64(9 + step),
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter %d = (%d, %w), want (1, 0)", step, n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
	}
	if cqe := r.readCQE(step - 1); cqe.Res != 5 {
		return fmt.Errorf("cqe[%d] = %+v, want Res=5", step-1, cqe)
	}
	r.setCQHead(step)
	if got := string(b1) + string(b2); got != want {
		return fmt.Errorf("%s readv = %q, want %s", label, got, want)
	}
	return nil
}

// concurrentReadvCurPos submits two IOSQE_ASYNC READVs at the current file
// position of fd and requires that they read disjoint ranges.
func concurrentReadvCurPos(r *probeRing, fd int) error {
	cBuf := make([]byte, 5)
	dBuf := make([]byte, 5)
	iovC := [1]iovec{{Base: uintptr(unsafe.Pointer(&cBuf[0])), Len: 5}}
	iovD := [1]iovec{{Base: uintptr(unsafe.Pointer(&dBuf[0])), Len: 5}}
	for _, sub := range []struct {
		iov *[1]iovec
		ud  uint64
	}{{&iovC, 12}, {&iovD, 13}} {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpReadv,
			Flags:    ioSQEAsync,
			FD:       int32(fd),
			Off:      ^uint64(0),
			Addr:     uint64(uintptr(unsafe.Pointer(&sub.iov[0]))),
			Len:      1,
			UserData: sub.ud,
		})
	}
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter concurrent readv = (%d, %w), want (2, 0)", n, errno)
	}
	sC, sD := string(cBuf), string(dBuf)
	if !((sC == "CCCCC" && sD == "DDDDD") || (sC == "DDDDD" && sD == "CCCCC")) {
		return fmt.Errorf("concurrent readv got (%q, %q), want CCCCC and DDDDD", sC, sD)
	}
	return nil
}

func testReadvCurPos() (err error) {
	f, err := os.CreateTemp("", "iouring-readv-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer func() { err = errors.Join(err, f.Close()) }()

	if _, err := f.Write([]byte("AAAAABBBBBCCCCCDDDDD")); err != nil {
		return err
	}
	if _, err := unix.Seek(int(f.Fd()), 0, unix.SEEK_SET); err != nil {
		return err
	}

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Sequential READV with offset=-1 advances file offset cleanly.
	if err := readvCurPosStep(r, int(f.Fd()), 1, 2, 3, "AAAAA"); err != nil {
		return err
	}
	if err := readvCurPosStep(r, int(f.Fd()), 2, 3, 2, "BBBBB"); err != nil {
		return err
	}

	// Concurrent IOSQE_ASYNC READV with offset=-1 must serialize without overlap.
	if err := concurrentReadvCurPos(r, int(f.Fd())); err != nil {
		return err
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("enter writev socket = (%d, %w), want (1, 0)", n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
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

func testFsync() (err error) {
	f, err := os.CreateTemp("", "iouring-fsync-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write([]byte("sync-me")); err != nil {
		return err
	}

	r, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupSubmitAll, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), UserData: 30})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), OpFlags: ioRingFsyncDatasync, UserData: 31})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, FD: int32(f.Fd()), OpFlags: 1 << 7, UserData: 32})
	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("enter fsync = (%d, %w), want (3, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 3, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for 3 CQEs: %w", errno)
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit armed readv = (%d, %w), want (1, 0)", n, errno)
	}

	// Overwrite the iovec array immediately after submit returns. Under
	// IORING_FEAT_SUBMIT_STABLE, the engine must already hold its own copy.
	iov[0] = iovec{Base: 0xdeadbeef0000, Len: 1 << 20}
	iov[1] = iovec{Base: 0xbadc0ffe0000, Len: 1 << 20}

	if _, err := unix.Write(fds[1], []byte("hello-stable")); err != nil {
		return fmt.Errorf("pipe write: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout: %w", errno)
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
