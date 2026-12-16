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
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSubtest("io", "exit-cancels-armed-read", testExitCancelsArmedRead)
	registerSubtest("io", "exit-keeps-other-owner", testExitKeepsOtherOwner)
	registerSubtest("io", "exit-process-inherited-ring", testExitProcessInheritedRing)
	registerSubtest("io", "exec-cancels-armed-read", testExecCancelsArmedRead)
}

func clearCloexec(fd int) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags&^unix.FD_CLOEXEC)
	return err
}

// runOnExitingOSThread executes fn on a locked non-m0 OS thread (gettid !=
// getpid) that returns without unlocking so the Go runtime terminates that
// thread via SYS_exit. Go's runtime never terminates m0 on locked-goroutine
// exit, so if a spawned goroutine lands on m0 it holds m0 pinned while a
// recursive call executes fn on a non-m0 thread.
func runOnExitingOSThread(fn func() error) error {
	pid := unix.Getpid()
	errCh := make(chan error, 1)
	retryCh := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == pid {
			retryCh <- true
			<-errCh
			runtime.UnlockOSThread()
			return
		}
		retryCh <- false
		errCh <- fn()
	}()
	if <-retryCh {
		err := runOnExitingOSThread(fn)
		errCh <- nil
		return err
	}
	return <-errCh
}

func testExitCancelsArmedRead() error {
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
	if err := runOnExitingOSThread(func() error {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpRead,
			FD:       int32(fds[0]),
			Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
			Len:      uint32(len(buf)),
			UserData: 4001,
		})
		if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("exiting thread submit = (%d, %v), want (1, 0)", n, errno)
		}
		return nil
	}); err != nil {
		return err
	}

	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait for ECANCELED after thread exit: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 4001 || cqe.Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("cqe = %+v, want UserData=4001 Res=-ECANCELED (%d)", cqe, -int32(unix.ECANCELED))
	}
	return nil
}

func testExitKeepsOtherOwner() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var pSurvive, pExit [2]int
	if err := unix.Pipe(pSurvive[:]); err != nil {
		return fmt.Errorf("pipe survive: %w", err)
	}
	defer unix.Close(pSurvive[0])
	defer unix.Close(pSurvive[1])
	if err := unix.Pipe(pExit[:]); err != nil {
		return fmt.Errorf("pipe exit: %w", err)
	}
	defer unix.Close(pExit[0])
	defer unix.Close(pExit[1])

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	surviveBuf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(pSurvive[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&surviveBuf[0]))),
		Len:      uint32(len(surviveBuf)),
		UserData: 4010,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("surviving thread submit = (%d, %v), want (1, 0)", n, errno)
	}

	exitBuf := make([]byte, 16)
	if err := runOnExitingOSThread(func() error {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpRead,
			FD:       int32(pExit[0]),
			Addr:     uint64(uintptr(unsafe.Pointer(&exitBuf[0]))),
			Len:      uint32(len(exitBuf)),
			UserData: 4011,
		})
		if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("exiting thread submit = (%d, %v), want (1, 0)", n, errno)
		}
		return nil
	}); err != nil {
		return err
	}

	// Exiting thread's request cancels; surviving thread's request remains armed.
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait for exiting thread ECANCELED: %v", errno)
	}
	cqe0 := r.readCQE(0)
	if cqe0.UserData != 4011 || cqe0.Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("cqe[0] = %+v, want UserData=4011 Res=-ECANCELED", cqe0)
	}
	r.setCQHead(1)
	if tail := r.cqTail(); tail != 1 {
		return fmt.Errorf("cq.tail after other thread exit = %d, want 1", tail)
	}

	// Surviving thread's armed read completes normally when its pipe is written.
	if _, err := unix.Write(pSurvive[1], []byte("alive-ok")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait for surviving thread read: %v", errno)
	}
	cqe1 := r.readCQE(1)
	if cqe1.UserData != 4010 || cqe1.Res != 8 || string(surviveBuf[:8]) != "alive-ok" {
		return fmt.Errorf("cqe[1] = %+v data=%q, want UserData=4010 Res=8 alive-ok", cqe1, string(surviveBuf[:8]))
	}
	return nil
}

func testExitProcessInheritedRing() error {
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

	// Duplicate ring and pipe read end into os.File handles for ExtraFiles so
	// the child process inherits them at fds 3 and 4.
	ringDup, err := unix.Dup(r.fd)
	if err != nil {
		return err
	}
	pipeDup, err := unix.Dup(fds[0])
	if err != nil {
		unix.Close(ringDup)
		return err
	}
	ringFile := os.NewFile(uintptr(ringDup), "ring")
	pipeFile := os.NewFile(uintptr(pipeDup), "pipe-r")
	defer ringFile.Close()
	defer pipeFile.Close()

	cmd := exec.Command("/proc/self/exe", "exit-child",
		"3", "4",
		strconv.FormatUint(uint64(r.params.SQEntries), 10),
		strconv.FormatUint(uint64(r.params.SQOff.Tail), 10),
	)
	cmd.ExtraFiles = []*os.File{ringFile, pipeFile}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exit-child failed: %v\n%s", err, string(out))
	}

	// Child armed a read on the inherited ring and exited; parent receives ECANCELED.
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("parent wait after child exit: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 4020 || cqe.Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("cqe = %+v, want UserData=4020 Res=-ECANCELED", cqe)
	}
	return nil
}

func runExitChild(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("exit-child needs 4 args")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	pipeRFD, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	sqEntries, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil {
		return err
	}
	sqTailOff, err := strconv.ParseUint(args[3], 10, 32)
	if err != nil {
		return err
	}

	page := os.Getpagesize()
	ringMap, err := unix.Mmap(ringFD, ioRingOffSQRing, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap ring: %w", err)
	}
	defer unix.Munmap(ringMap)
	sqesMap, err := unix.Mmap(ringFD, ioRingOffSQEs, int(sqEntries)*64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap sqes: %w", err)
	}
	defer unix.Munmap(sqesMap)

	buf := make([]byte, 16)
	sqe := ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(pipeRFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 4020,
	}
	*(*ioUringSQE)(unsafe.Pointer(&sqesMap[0])) = sqe
	tailPtr := (*uint32)(unsafe.Pointer(&ringMap[sqTailOff]))
	atomic.AddUint32(tailPtr, 1)
	if n, errno := rawEnter(ringFD, 1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("child enter = (%d, %v), want (1, 0)", n, errno)
	}
	return nil
}

func testExecCancelsArmedRead() error {
	cmd := exec.Command("/proc/self/exe", "exec-stage1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exec-stage1 failed: %v\n%s", err, string(out))
	}
	return nil
}

func runExecStage1() error {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	if err := clearCloexec(fds[1]); err != nil {
		return err
	}

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	if err := clearCloexec(r.fd); err != nil {
		return err
	}

	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 4030,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("stage1 arm read = (%d, %v), want (1, 0)", n, errno)
	}

	// Replace this task's MemoryManager via real execve while ringFD and the
	// pipe write end survive across execve.
	return syscall.Exec("/proc/self/exe", []string{
		"/proc/self/exe", "exec-stage2",
		strconv.Itoa(r.fd),
		strconv.Itoa(fds[1]),
		strconv.FormatUint(uint64(r.params.CQOff.Cqes), 10),
	}, os.Environ())
}

func runExecStage2(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("exec-stage2 needs 3 args")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	pipeWFD, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	cqesOff, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil {
		return err
	}
	defer unix.Close(ringFD)
	defer unix.Close(pipeWFD)

	page := os.Getpagesize()
	ringMap, err := unix.Mmap(ringFD, ioRingOffSQRing, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("stage2 mmap ring: %w", err)
	}
	defer unix.Munmap(ringMap)

	// Linux io_uring_cancel_generic cancels armed requests immediately on
	// execve without waiting for a pipe wake; assert -ECANCELED before any
	// write to pipeWFD.
	ts := kernelTimespec{Sec: 3}
	arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&ts)))}
	if _, errno := rawEnter(ringFD, 0, 1, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg)); errno != 0 {
		return fmt.Errorf("stage2 wait without pipe wake: %v", errno)
	}
	cqe := *(*ioUringCQE)(unsafe.Pointer(&ringMap[cqesOff]))
	if cqe.UserData != 4030 || cqe.Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("stage2 cqe = %+v, want UserData=4030 Res=-ECANCELED", cqe)
	}
	return nil
}
