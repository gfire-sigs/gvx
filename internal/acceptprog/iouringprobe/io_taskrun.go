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
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func testCrossThreadCompletion() error {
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

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 50,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit = (%d, %w), want (1, 0)", n, errno)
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
		return fmt.Errorf("waitCQETimeout: %w", errno)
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

	r, err := openRing(4, ioRingSetupCoopTaskrun|ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit = (%d, %w), want (1, 0)", n, errno)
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
		return fmt.Errorf("waitCQETimeout: %w", errno)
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

	r, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit = (%d, %w), want (1, 0)", n, errno)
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
		return fmt.Errorf("waitCQETimeout: %w", errno)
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

	r, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit = (%d, %w), want (1, 0)", n, errno)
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
		return fmt.Errorf("waitCQETimeout: %w", errno)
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
	r, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Another OS thread may call enter(0, 0, 0) and wait-only GETEVENTS,
	// but submitting (to_submit > 0) returns EEXIST even before creator enters.
	if err := runOnOtherOSThread(func() error {
		if _, e := r.enter(0, 0, 0, nil, 0); e != 0 {
			return fmt.Errorf("other thread enter(0,0,0) errno = %w, want 0", e)
		}
		if _, e := r.enter(0, 0, ioRingEnterGetEvents, nil, 0); e != 0 {
			return fmt.Errorf("other thread wait-only GETEVENTS errno = %w, want 0", e)
		}
		if _, e := r.enter(1, 0, 0, nil, 0); e != unix.EEXIST {
			return fmt.Errorf("other thread submit errno = %w, want EEXIST", e)
		}
		return nil
	}); err != nil {
		return err
	}

	// Creator thread submits normally.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 90})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("creator enter = (%d, %w), want (1, 0)", n, errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 90 || cqe.Res != 0 {
		return fmt.Errorf("cqe[0] = %+v, want {90 0 0}", cqe)
	}
	r.setCQHead(1)

	// 2. SINGLE_ISSUER | R_DISABLED binds the thread that calls ENABLE_RINGS.
	rd, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupRDisabled|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer rd.Close()
	if err := runOnOtherOSThread(func() error {
		if _, e := rawRegister(rd.fd, ioRingRegisterEnableRings, nil, 0); e != 0 {
			return fmt.Errorf("other thread ENABLE_RINGS errno = %w, want 0", e)
		}
		rd.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 91})
		if n, e := rd.enter(1, 1, ioRingEnterGetEvents, nil, 0); e != 0 || n != 1 {
			return fmt.Errorf("enabler submit = (%d, %w), want (1, 0)", n, e)
		}
		return nil
	}); err != nil {
		return err
	}
	if _, e := rd.enter(1, 0, 0, nil, 0); e != unix.EEXIST {
		return fmt.Errorf("creator submit after other enabled errno = %w, want EEXIST", e)
	}

	// 3. SINGLE_ISSUER | DEFER_TASKRUN refuses GETEVENTS from another thread with EEXIST.
	rdef, err := openRing(4, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer rdef.Close()
	return runOnOtherOSThread(func() error {
		if _, e := rdef.enter(0, 0, ioRingEnterGetEvents, nil, 0); e != unix.EEXIST {
			return fmt.Errorf("DEFER_TASKRUN other thread GETEVENTS errno = %w, want EEXIST", e)
		}
		return nil
	})
}

// runOnOtherOSThread runs f on a new goroutine locked to its own OS thread
// and returns the error of f.
func runOnOtherOSThread(f func() error) error {
	res := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		res <- f()
	}()
	return <-res
}

func testAsyncFlag() error {
	f, err := os.CreateTemp("", "iouring-async-*")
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
		return fmt.Errorf("submit async write = (%d, %w), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait async write: %w", errno)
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
		return fmt.Errorf("submit async read = (%d, %w), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait async read: %w", errno)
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
			waitErr <- fmt.Errorf("waiter thread GETEVENTS: %w", errno)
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
		return fmt.Errorf("submitter enter = (%d, %w), want (1, 0)", n, errno)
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
		if err := epollEventFDMode(m.name, m.flags); err != nil {
			return err
		}
	}
	return nil
}

// epollEventFDMode opens a ring with flags, registers an eventfd, and adds the
// ring to an epoll set. It then requires that a pipe READ completion wakes
// epoll and signals the eventfd.
func epollEventFDMode(name string, flags uint32) error {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("%s pipe: %w", name, err)
	}
	defer unix.Close(fds[1])
	defer unix.Close(fds[0])
	r, err := openRing(4, flags, 0)
	if err != nil {
		return fmt.Errorf("%s openRing: %w", name, err)
	}
	defer r.Close()
	efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK)
	if err != nil {
		return fmt.Errorf("%s eventfd: %w", name, err)
	}
	defer unix.Close(efd)
	efd32 := int32(efd)
	if _, errno := rawRegister(r.fd, ioRingRegisterEventFD, unsafe.Pointer(&efd32), 1); errno != 0 {
		return fmt.Errorf("%s REGISTER_EVENTFD: %w", name, errno)
	}
	epfd, err := unix.EpollCreate1(0)
	if err != nil {
		return fmt.Errorf("%s epoll_create1: %w", name, err)
	}
	defer unix.Close(epfd)
	ev := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(r.fd)}
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, r.fd, &ev); err != nil {
		return fmt.Errorf("%s epoll_ctl: %w", name, err)
	}

	buf := make([]byte, 16)
	if err := submitPipeRead(r, fds[0], buf, 120, name); err != nil {
		return err
	}

	wfd := fds[1]
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = unix.Write(wfd, []byte("epoll-ok"))
	}()

	if err := waitRingEpollAndEventFD(name, epfd, efd); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("%s waitCQETimeout: %w", name, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 120 || cqe.Res != 8 || string(buf[:8]) != "epoll-ok" {
		return fmt.Errorf("%s cqe = %+v data=%q, want Res=8 epoll-ok", name, cqe, string(buf[:8]))
	}
	return nil
}

// waitRingEpollAndEventFD waits for EPOLLIN on epfd and then reads one count
// from the eventfd efd.
func waitRingEpollAndEventFD(name string, epfd, efd int) error {
	var outEv [1]unix.EpollEvent
	nEv, err := unix.EpollWait(epfd, outEv[:], 3000)
	if name == "coop" && err == unix.EINTR {
		// COOP_TASKRUN interrupts a blocked owner independent of pollers;
		// retrying epoll_wait observes the ready EPOLLIN event immediately.
		nEv, err = unix.EpollWait(epfd, outEv[:], 3000)
	}
	if err != nil || nEv != 1 || outEv[0].Events&unix.EPOLLIN == 0 {
		return fmt.Errorf("%s epoll_wait = (%d, %#x, %w), want (1, EPOLLIN, nil)", name, nEv, outEv[0].Events, err)
	}
	var efdBuf [8]byte
	if n, err := unix.Read(efd, efdBuf[:]); err != nil || n != 8 {
		return fmt.Errorf("%s eventfd read = (%d, %w), want (8, nil)", name, n, err)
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

	r, err := openRing(4, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("submit O_NONBLOCK read = (%d, %w), want (1, 0)", n, errno)
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("O_NONBLOCK pipe read completed immediately with tail=%d", r.cqTail())
	}
	if _, err := unix.Write(fds[1], []byte("nb-data")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait O_NONBLOCK read: %w", errno)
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
		return fmt.Errorf("submit RWF_NOWAIT read = (%d, %w), want (1, 0)", n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
	}
	if cqe := r.readCQE(1); cqe.UserData != 131 || cqe.Res != -int32(unix.EAGAIN) {
		return fmt.Errorf("RWF_NOWAIT cqe = %+v, want UserData=131 Res=-EAGAIN", cqe)
	}
	return nil
}

func testBatchIssueErrorAndErrnos() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	buf := make([]byte, 16)
	if err := batchBadFDThenNOP(r, buf); err != nil {
		return err
	}
	if err := batchDirAndWriteOnlyReads(r, buf); err != nil {
		return err
	}
	return checkFSizeWriteEFBIG(r)
}

// batchBadFDThenNOP submits [READ bad fd, NOP] without SUBMIT_ALL and requires
// that enter returns 2.
func batchBadFDThenNOP(r *probeRing, buf []byte) error {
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
		return fmt.Errorf("[READ bad fd, NOP] enter = (%d, %w), want (2, 0)", n, errno)
	}
	if cqe := r.readCQE(0); cqe.UserData != 140 || cqe.Res != -int32(unix.EBADF) {
		return fmt.Errorf("cqe[0] = %+v, want UserData=140 Res=-EBADF", cqe)
	}
	if cqe := r.readCQE(1); cqe.UserData != 141 || cqe.Res != 0 {
		return fmt.Errorf("cqe[1] = %+v, want UserData=141 Res=0", cqe)
	}
	r.setCQHead(2)
	return nil
}

// batchDirAndWriteOnlyReads requires EISDIR on a directory read and EBADF on
// a write-only fd read.
func batchDirAndWriteOnlyReads(r *probeRing, buf []byte) error {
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
		return fmt.Errorf("[EISDIR, EBADF] enter = (%d, %w), want (2, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 2, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for 2 CQEs: %w", errno)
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
	return nil
}

// checkFSizeWriteEFBIG requires that a WRITE past RLIMIT_FSIZE posts -EFBIG
// and delivers SIGXFSZ.
func checkFSizeWriteEFBIG(r *probeRing) error {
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
		UserData: 144,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("RLIMIT_FSIZE enter = (%d, %w), want (1, 0)", n, errno)
	}
	// enter returns once the SQE is submitted if a signal, such as Go's
	// preemption SIGURG, ends its wait early. Wait for the CQE itself.
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait for CQE: %w", errno)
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
