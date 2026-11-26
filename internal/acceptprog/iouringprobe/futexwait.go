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
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for FUTEX and WAITID from
// include/uapi/linux/io_uring.h, include/uapi/linux/futex.h,
// include/uapi/linux/wait.h, and include/uapi/asm-generic/siginfo.h (v6.12).
const (
	ioRingOpWaitid     = 50
	ioRingOpFutexWait  = 51
	ioRingOpFutexWake  = 52
	ioRingOpFutexWaitv = 53

	futex2SizeU32       = 0x02
	futex2Private       = 0x80
	futexWake           = 1
	futexWakePrivate    = 1 | 128
	futexBitsetMatchAny = 0xffffffff

	probePAll   = 0
	probePPid   = 1
	probePPgid  = 2
	probePPidfd = 3

	probeWNoHang    = 0x00000001
	probeWStopped   = 0x00000002
	probeWExited    = 0x00000004
	probeWContinued = 0x00000008
	probeWNoWait    = 0x01000000

	probeCldExited    = 1
	probeCldKilled    = 2
	probeCldStopped   = 5
	probeCldContinued = 6
)

type probeFutexWaitv struct {
	Val      uint64
	Uaddr    uint64
	Flags    uint32
	Reserved uint32
}

type probeSigInfo struct {
	Signo  int32
	Errno  int32
	Code   int32
	Pad0   int32
	PID    int32
	UID    uint32
	Status int32
	Rest   [100]byte
}

func init() {
	registerSubtest("msg", "futex-wait-wake", testFutexWaitWake)
	registerSubtest("msg", "futex-bitset", testFutexBitset)
	registerSubtest("msg", "futex-waitv", testFutexWaitv)
	registerSubtest("msg", "futex-cancel-and-exit", testFutexCancelAndExit)
	registerSubtest("msg", "futex-sqpoll", testFutexSQPoll)
	registerSubtest("msg", "waitid-exit", testWaitidExit)
	registerSubtest("msg", "waitid-stopped-continued", testWaitidStoppedContinued)
	registerSubtest("msg", "waitid-pidfd", testWaitidPIDFD)
	registerSubtest("msg", "waitid-cancel", testWaitidCancel)
	registerSubtest("msg", "waitid-sqpoll", testWaitidSQPoll)
}

func rawFutexWake(word *uint32, op uintptr, n uint32) (int, unix.Errno) {
	r1, _, e := unix.Syscall6(
		unix.SYS_FUTEX,
		uintptr(unsafe.Pointer(word)),
		op,
		uintptr(n),
		0, 0, 0,
	)
	return int(r1), e
}

func rawPidfdOpen(pid int, flags uint32) (int, unix.Errno) {
	r1, _, e := unix.Syscall(unix.SYS_PIDFD_OPEN, uintptr(pid), uintptr(flags), 0)
	return int(r1), e
}

// runWaitidChild implements the helper child process for waitid subtests.
func runWaitidChild(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing waitid-child mode")
	}
	switch args[0] {
	case "exit":
		code := 0
		if len(args) >= 2 {
			v, err := strconv.Atoi(args[1])
			if err != nil {
				return err
			}
			code = v
		}
		// Wait for stdin EOF so parent can arm waitid / open pidfd before exit.
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(code)
	case "sleep":
		// Signal readiness by writing one byte to stdout, then sleep until killed.
		_, _ = os.Stdout.Write([]byte("R"))
		time.Sleep(30 * time.Second)
		os.Exit(0)
	default:
		return fmt.Errorf("unknown waitid-child mode %q", args[0])
	}
	return nil
}

func testFutexWaitWake() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()

	var word uint32 = 17
	var cq uint32

	// 1. Mismatch returns -EAGAIN immediately.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      99,
		Addr3:    futexBitsetMatchAny,
		UserData: 1,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("mismatch enter = (%d, %v)", n, errno)
	}
	c := r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.Res != -int32(unix.EAGAIN) {
		return fmt.Errorf("mismatch res = %d, want -EAGAIN", c.Res)
	}

	// 2. Park private FUTEX_WAIT and wake via real SYS_FUTEX from another goroutine.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      17,
		Addr3:    futexBitsetMatchAny,
		UserData: 2,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("park enter = (%d, %v)", n, errno)
	}
	wakeErr := make(chan error, 1)
	go func() {
		n, errno := rawFutexWake(&word, futexWakePrivate, 1)
		if errno != 0 || n != 1 {
			wakeErr <- fmt.Errorf("SYS_FUTEX wake = (%d, %v), want (1, 0)", n, errno)
			return
		}
		wakeErr <- nil
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait woken futex: %v", errno)
	}
	if err := <-wakeErr; err != nil {
		return err
	}
	c = r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.UserData != 2 || c.Res != 0 {
		return fmt.Errorf("woken cqe = %+v, want {2 0 0}", c)
	}

	// 3. Park FUTEX_WAIT and wake via IORING_OP_FUTEX_WAKE.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      17,
		Addr3:    futexBitsetMatchAny,
		UserData: 3,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWake,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      1,
		Addr3:    futexBitsetMatchAny,
		UserData: 4,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("wait+wake enter = (%d, %v)", n, errno)
	}
	var sawWait, sawWake bool
	for range 2 {
		c := r.readCQE(cq)
		cq++
		switch c.UserData {
		case 3:
			if c.Res != 0 {
				return fmt.Errorf("wait cqe = %+v, want Res=0", c)
			}
			sawWait = true
		case 4:
			if c.Res != 1 {
				return fmt.Errorf("wake cqe = %+v, want Res=1", c)
			}
			sawWake = true
		}
	}
	r.setCQHead(cq)
	if !sawWait || !sawWake {
		return fmt.Errorf("missing CQEs wait=%v wake=%v", sawWait, sawWake)
	}
	return nil
}

func testFutexBitset() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()

	var word uint32 = 9
	var cq uint32

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      9,
		Addr3:    0x2,
		UserData: 10,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("park bitset = (%d, %v)", n, errno)
	}

	// Non-matching bitset returns 0.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWake,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      1,
		Addr3:    0x1,
		UserData: 11,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("non-match wake = (%d, %v)", n, errno)
	}
	c := r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.UserData != 11 || c.Res != 0 {
		return fmt.Errorf("non-match wake cqe = %+v, want {11 0 0}", c)
	}

	// Matching bitset 0x6 wakes waiter with mask 0x2.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWake,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      1,
		Addr3:    0x6,
		UserData: 12,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("match wake = (%d, %v)", n, errno)
	}
	var sawWait, sawWake bool
	for range 2 {
		c := r.readCQE(cq)
		cq++
		switch c.UserData {
		case 10:
			if c.Res != 0 {
				return fmt.Errorf("wait cqe = %+v, want Res=0", c)
			}
			sawWait = true
		case 12:
			if c.Res != 1 {
				return fmt.Errorf("wake cqe = %+v, want Res=1", c)
			}
			sawWake = true
		}
	}
	r.setCQHead(cq)
	if !sawWait || !sawWake {
		return fmt.Errorf("missing bitset CQEs wait=%v wake=%v", sawWait, sawWake)
	}
	return nil
}

func testFutexWaitv() error {
	if unsafe.Sizeof(probeFutexWaitv{}) != 24 {
		return fmt.Errorf("probeFutexWaitv size = %d, want 24", unsafe.Sizeof(probeFutexWaitv{}))
	}
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()

	words := [4]uint32{10, 20, 30, 40}
	waitv := [4]probeFutexWaitv{
		{Val: 10, Uaddr: uint64(uintptr(unsafe.Pointer(&words[0]))), Flags: futex2SizeU32 | futex2Private},
		{Val: 20, Uaddr: uint64(uintptr(unsafe.Pointer(&words[1]))), Flags: futex2SizeU32 | futex2Private},
		{Val: 30, Uaddr: uint64(uintptr(unsafe.Pointer(&words[2]))), Flags: futex2SizeU32 | futex2Private},
		{Val: 40, Uaddr: uint64(uintptr(unsafe.Pointer(&words[3]))), Flags: futex2SizeU32 | futex2Private},
	}

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWaitv,
		Addr:     uint64(uintptr(unsafe.Pointer(&waitv[0]))),
		Len:      4,
		UserData: 100,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit FUTEX_WAITV = (%d, %v)", n, errno)
	}

	// Mutate guest array post-submit to verify SUBMIT_STABLE copy at prep.
	for i := range waitv {
		waitv[i] = probeFutexWaitv{Val: 0xdead, Uaddr: 0x1234, Flags: 0xff, Reserved: 1}
	}

	// Wake word index 2 via real SYS_FUTEX.
	n, errno := rawFutexWake(&words[2], futexWakePrivate, 1)
	if errno != 0 || n != 1 {
		return fmt.Errorf("SYS_FUTEX wake[2] = (%d, %v), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait FUTEX_WAITV: %v", errno)
	}
	c := r.readCQE(0)
	r.setCQHead(1)
	if c.UserData != 100 || c.Res != 2 {
		return fmt.Errorf("FUTEX_WAITV cqe = %+v, want {100 2 0}", c)
	}

	// Confirm every waiter was unqueued.
	for i := range words {
		if n, errno := rawFutexWake(&words[i], futexWakePrivate, 10); errno != 0 || n != 0 {
			return fmt.Errorf("leaked waiter on words[%d]: wake=(%d, %v)", i, n, errno)
		}
	}
	runtime.KeepAlive(&words)
	return nil
}

func testFutexCancelAndExit() error {
	// Pin the calling goroutine to its OS thread (m0) so the helper goroutine
	// runs on a fresh non-m0 OS thread that terminates via SYS_exit on return.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()

	var word uint32 = 55
	var cq uint32

	// 1. ASYNC_CANCEL cancels parked FUTEX_WAIT and unqueues waiter.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      55,
		Addr3:    futexBitsetMatchAny,
		UserData: 201,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     201,
		UserData: 202,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("cancel enter = (%d, %v)", n, errno)
	}
	var sawTgt, sawCancel bool
	for range 2 {
		c := r.readCQE(cq)
		cq++
		switch c.UserData {
		case 201:
			if c.Res != -int32(unix.ECANCELED) {
				return fmt.Errorf("cancelled futex cqe = %+v, want -ECANCELED", c)
			}
			sawTgt = true
		case 202:
			if c.Res != 0 {
				return fmt.Errorf("cancel cqe = %+v, want Res=0", c)
			}
			sawCancel = true
		}
	}
	r.setCQHead(cq)
	if !sawTgt || !sawCancel {
		return fmt.Errorf("missing cancel CQEs tgt=%v cancel=%v", sawTgt, sawCancel)
	}
	if n, errno := rawFutexWake(&word, futexWakePrivate, 10); errno != 0 || n != 0 {
		return fmt.Errorf("leaked waiter after cancel: (%d, %v)", n, errno)
	}

	// 2. Submitting OS thread exits while its FUTEX_WAIT is parked -> -ECANCELED.
	// Returning from a goroutine with LockOSThread still held forces the Go
	// runtime to terminate a non-m0 OS thread via SYS_exit. If a helper lands
	// on m0 (tid == pid), hold m0 briefly and spawn another helper so the
	// submitter is guaranteed to run on a non-m0 thread.
	var exitWord uint32 = 77
	pid := unix.Getpid()
	var holdM0 chan struct{}
	defer func() {
		if holdM0 != nil {
			close(holdM0)
		}
	}()
	for {
		retry := make(chan bool, 1)
		subErr := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			if unix.Gettid() == pid {
				ch := make(chan struct{})
				holdM0 = ch
				retry <- true
				<-ch
				runtime.UnlockOSThread()
				return
			}
			retry <- false
			r.pushSQE(ioUringSQE{
				Opcode:   ioRingOpFutexWait,
				FD:       futex2SizeU32 | futex2Private,
				Addr:     uint64(uintptr(unsafe.Pointer(&exitWord))),
				Off:      77,
				Addr3:    futexBitsetMatchAny,
				UserData: 203,
			})
			if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
				runtime.UnlockOSThread()
				subErr <- fmt.Errorf("exiting thread submit = (%d, %v)", n, errno)
				return
			}
			subErr <- nil
			// Intentionally do NOT call UnlockOSThread so the non-m0 OS thread exits.
		}()
		if <-retry {
			continue
		}
		if err := <-subErr; err != nil {
			return err
		}
		break
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait thread-exit cancel: %v", errno)
	}
	c := r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.UserData != 203 || c.Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("thread-exit futex cqe = %+v, want {203 -ECANCELED}", c)
	}
	if n, errno := rawFutexWake(&exitWord, futexWakePrivate, 10); errno != 0 || n != 0 {
		return fmt.Errorf("leaked waiter after thread exit: (%d, %v)", n, errno)
	}
	atomic.LoadUint32(&word)
	atomic.LoadUint32(&exitWord)
	return nil
}

func testFutexSQPoll() error {
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	var word uint32 = 123
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      123,
		Addr3:    futexBitsetMatchAny,
		UserData: 301,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWake,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&word))),
		Off:      1,
		Addr3:    futexBitsetMatchAny,
		UserData: 302,
	})
	if err := waitCQTailSpin(r, 2, 5*time.Second); err != nil {
		return fmt.Errorf("SQPOLL futex wait/wake: %w", err)
	}
	var sawWait, sawWake bool
	for i := range uint32(2) {
		c := r.readCQE(i)
		switch c.UserData {
		case 301:
			if c.Res != 0 {
				return fmt.Errorf("SQPOLL wait cqe = %+v", c)
			}
			sawWait = true
		case 302:
			if c.Res != 1 {
				return fmt.Errorf("SQPOLL wake cqe = %+v", c)
			}
			sawWake = true
		}
	}
	r.setCQHead(2)
	if !sawWait || !sawWake {
		return fmt.Errorf("missing SQPOLL futex CQEs wait=%v wake=%v", sawWait, sawWake)
	}
	atomic.LoadUint32(&word)
	return nil
}

func startWaitidExitChild(code int) (*exec.Cmd, *os.File, error) {
	cmd := exec.Command("/proc/self/exe", "waitid-child", "exit", strconv.Itoa(code))
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdin = pr
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, err
	}
	_ = pr.Close()
	return cmd, pw, nil
}

func startWaitidSleepChild() (*exec.Cmd, error) {
	cmd := exec.Command("/proc/self/exe", "waitid-child", "sleep")
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = pw
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	_ = pw.Close()
	var b [1]byte
	if _, err := pr.Read(b[:]); err != nil {
		_ = pr.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return nil, fmt.Errorf("read sleep child ready: %w", err)
	}
	_ = pr.Close()
	return cmd, nil
}

func testWaitidExit() error {
	if unsafe.Sizeof(probeSigInfo{}) != 128 {
		return fmt.Errorf("probeSigInfo size = %d, want 128", unsafe.Sizeof(probeSigInfo{}))
	}
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	cmd, pw, err := startWaitidExitChild(42)
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid

	var si probeSigInfo
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWExited,
		UserData: 401,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		_ = pw.Close()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("arm WAITID = (%d, %v)", n, errno)
	}
	_ = pw.Close()

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait WAITID: %v", errno)
	}
	c := r.readCQE(0)
	r.setCQHead(1)
	if c.UserData != 401 || c.Res != 0 {
		return fmt.Errorf("WAITID exit cqe = %+v, want {401 0 0}", c)
	}
	if si.Signo != int32(unix.SIGCHLD) || si.Code != probeCldExited || si.PID != int32(pid) || si.Status != 42 {
		return fmt.Errorf("siginfo = {Signo=%d Code=%d PID=%d Status=%d}, want SIGCHLD/CLD_EXITED/%d/42", si.Signo, si.Code, si.PID, si.Status, pid)
	}
	return nil
}

func testWaitidStoppedContinued() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	cmd, err := startWaitidSleepChild()
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid
	reaped := false
	defer func() {
		if !reaped {
			_ = unix.Kill(pid, unix.SIGKILL)
			_, _ = cmd.Process.Wait()
		}
	}()

	var si probeSigInfo
	var cq uint32

	// 1. WSTOPPED via SIGSTOP.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWStopped,
		UserData: 501,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm WSTOPPED = (%d, %v)", n, errno)
	}
	if err := unix.Kill(pid, unix.SIGSTOP); err != nil {
		return fmt.Errorf("kill SIGSTOP: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait WSTOPPED: %v", errno)
	}
	c := r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.Res != 0 || si.Code != probeCldStopped || si.Status != int32(unix.SIGSTOP) || si.PID != int32(pid) {
		return fmt.Errorf("WSTOPPED cqe=%+v si={Code=%d Status=%d PID=%d}", c, si.Code, si.Status, si.PID)
	}

	// 2. WCONTINUED via SIGCONT.
	si = probeSigInfo{}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWContinued,
		UserData: 502,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm WCONTINUED = (%d, %v)", n, errno)
	}
	if err := unix.Kill(pid, unix.SIGCONT); err != nil {
		return fmt.Errorf("kill SIGCONT: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait WCONTINUED: %v", errno)
	}
	c = r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	if c.Res != 0 || si.Code != probeCldContinued || si.Status != int32(unix.SIGCONT) {
		return fmt.Errorf("WCONTINUED cqe=%+v si={Code=%d Status=%d}", c, si.Code, si.Status)
	}

	// 3. Reap via SIGKILL + WEXITED.
	si = probeSigInfo{}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWExited,
		UserData: 503,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm WEXITED = (%d, %v)", n, errno)
	}
	if err := unix.Kill(pid, unix.SIGKILL); err != nil {
		return fmt.Errorf("kill SIGKILL: %w", err)
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait WEXITED: %v", errno)
	}
	c = r.readCQE(cq)
	cq++
	r.setCQHead(cq)
	reaped = true
	if c.Res != 0 || si.Code != probeCldKilled || si.Status != int32(unix.SIGKILL) {
		return fmt.Errorf("WEXITED cqe=%+v si={Code=%d Status=%d}", c, si.Code, si.Status)
	}
	return nil
}

func testWaitidPIDFD() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	cmd, pw, err := startWaitidExitChild(7)
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid

	pfd, errno := rawPidfdOpen(pid, 0)
	if errno != 0 {
		_ = pw.Close()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("pidfd_open: %v", errno)
	}
	defer unix.Close(pfd)

	var si probeSigInfo
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pfd),
		Len:      probePPidfd,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWExited,
		UserData: 601,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		_ = pw.Close()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("arm P_PIDFD = (%d, %v)", n, errno)
	}
	_ = pw.Close()

	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait P_PIDFD: %v", errno)
	}
	c := r.readCQE(0)
	r.setCQHead(1)
	if c.UserData != 601 || c.Res != 0 {
		return fmt.Errorf("P_PIDFD cqe = %+v, want {601 0 0}", c)
	}
	if si.PID != int32(pid) || si.Code != probeCldExited || si.Status != 7 {
		return fmt.Errorf("P_PIDFD siginfo = {PID=%d Code=%d Status=%d}, want %d/CLD_EXITED/7", si.PID, si.Code, si.Status, pid)
	}
	return nil
}

func testWaitidCancel() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return err
	}
	defer r.Close()

	cmd, err := startWaitidSleepChild()
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid
	defer func() {
		_ = unix.Kill(pid, unix.SIGKILL)
		_, _ = cmd.Process.Wait()
	}()

	var si probeSigInfo
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWExited,
		UserData: 701,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     701,
		UserData: 702,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("cancel WAITID enter = (%d, %v)", n, errno)
	}
	var sawTgt, sawCancel bool
	for i := range uint32(2) {
		c := r.readCQE(i)
		switch c.UserData {
		case 701:
			if c.Res != -int32(unix.ECANCELED) {
				return fmt.Errorf("cancelled WAITID cqe = %+v, want -ECANCELED", c)
			}
			sawTgt = true
		case 702:
			if c.Res != 0 {
				return fmt.Errorf("cancel cqe = %+v, want Res=0", c)
			}
			sawCancel = true
		}
	}
	r.setCQHead(2)
	if !sawTgt || !sawCancel {
		return fmt.Errorf("missing WAITID cancel CQEs tgt=%v cancel=%v", sawTgt, sawCancel)
	}
	return nil
}

func testWaitidSQPoll() error {
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	cmd, pw, err := startWaitidExitChild(13)
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid

	var si probeSigInfo
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(pid),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&si))),
		SpliceFD: probeWExited,
		UserData: 801,
	})
	_ = pw.Close()

	if err := waitCQTailSpin(r, 1, 5*time.Second); err != nil {
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("SQPOLL WAITID: %w", err)
	}
	c := r.readCQE(0)
	r.setCQHead(1)
	if c.UserData != 801 || c.Res != 0 {
		return fmt.Errorf("SQPOLL WAITID cqe = %+v, want {801 0 0}", c)
	}
	if si.PID != int32(pid) || si.Code != probeCldExited || si.Status != 13 {
		return fmt.Errorf("SQPOLL WAITID siginfo = {PID=%d Code=%d Status=%d}, want %d/CLD_EXITED/13", si.PID, si.Code, si.Status, pid)
	}
	return nil
}
