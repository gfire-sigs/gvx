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

// Command eintrprobe checks that a blocking socket call survives a signal in a
// guest. Linux restarts a blocked call after a signal with a handler that has
// SA_RESTART and after a signal that the process ignores. It returns EINTR only
// for a handler without SA_RESTART. Each check prints "START name" before
// running, followed by "PASS name" or "FAIL name: reason".
//
// Usage:
//
//	eintrprobe checks [signals]         block in each call, send the given number
//	                                    of signals (default 100) to the blocked
//	                                    thread, release the call, then print DONE
//	eintrprobe futex-wake-race [rounds] stress FUTEX_WAIT_BITSET, FUTEX_WAIT, and
//	                                    FUTEX_LOCK_PI against concurrent SIGURG
//	                                    and wakeups, then print DONE
package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	defaultSignals = 100
	// enterWait bounds how long startCall waits for the thread to enter sleep.
	enterWait = 5 * time.Second
	// signalGap is the time between two signals.
	signalGap = time.Millisecond
	// releaseWait is the time that a released call gets to return.
	releaseWait = 20 * time.Second
	// eintrWait is the time that a call without SA_RESTART gets to return EINTR.
	eintrWait = 20 * time.Second
	// watchdog stays shorter than runParityProbe's 3-minute host deadline so a
	// hanging check emits its failure line before the host cancels the sandbox.
	watchdog = 2 * time.Minute
	payload  = "hello"
)

// outcome is the result of one blocking call.
type outcome struct {
	n   int
	err error
}

// call is one blocking socket call. open makes the sockets and returns the
// call, a function that lets the call finish, and a function that closes the
// sockets. The call returns the number of bytes that it moved. The release
// function makes that number want.
type call struct {
	name string
	open func() (block func() (int, error), release func() error, closeAll func(), want int, err error)
}

// signalSource is a signal that the checks send with tgkill(2).
type signalSource struct {
	name string
	sig  syscall.Signal
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: eintrprobe <checks|futex-wake-race> [count]")
		os.Exit(2)
	}
	mode := os.Args[1]
	if mode != "checks" && mode != "futex-wake-race" {
		fmt.Fprintln(os.Stderr, "usage: eintrprobe <checks|futex-wake-race> [count]")
		os.Exit(2)
	}
	count := defaultSignals
	if mode == "futex-wake-race" {
		count = 40
	}
	if len(os.Args) > 2 {
		n, err := strconv.Atoi(os.Args[2])
		if err != nil || n < 1 {
			fmt.Fprintln(os.Stderr, "invalid count", os.Args[2])
			os.Exit(2)
		}
		count = n
	}
	go func() {
		time.Sleep(watchdog)
		fmt.Println("FAIL watchdog: the checks did not finish in time")
		os.Exit(1)
	}()
	var ok bool
	if mode == "futex-wake-race" {
		ok = report("futex-wake-race", runFutexWakeRace(count))
	} else {
		ok = runChecks(count)
	}
	fmt.Println("DONE")
	if !ok {
		os.Exit(1)
	}
}

// runFutexWakeRace stresses FUTEX_WAIT_BITSET, FUTEX_WAIT, and FUTEX_LOCK_PI
// against concurrent wakeups and SA_RESTART SIGURG delivery. Every counted wake
// or PI transfer must complete cleanly across syscall interruption.
func runFutexWakeRace(rounds int) error {
	fmt.Println("START futex-wake-race")
	if err := runFutexWaitWakeRace(rounds, futexModeBitset); err != nil {
		return fmt.Errorf("bitset: %w", err)
	}
	if err := runFutexWaitWakeRace(rounds, futexModeWaitForever); err != nil {
		return fmt.Errorf("wait-forever: %w", err)
	}
	if err := runFutexWaitWakeRace(rounds, futexModeWaitRelative); err != nil {
		return fmt.Errorf("wait-relative: %w", err)
	}
	if err := runFutexLockPIRace(rounds); err != nil {
		return fmt.Errorf("lock-pi: %w", err)
	}
	return nil
}

type futexWaitMode int

const (
	futexModeBitset futexWaitMode = iota
	futexModeWaitForever
	futexModeWaitRelative
)

func runFutexWaitWakeRace(rounds int, mode futexWaitMode) error {
	const (
		futexWaitPrivate       = 0 | 128
		futexWakePrivate       = 1 | 128
		futexWaitBitsetPrivate = 9 | 128
		futexWakeBitsetPrivate = 10 | 128
		bitsetMask             = 0xdeadbeef
	)
	pid := os.Getpid()
	var word uint32
	var stop atomic.Bool
	var burstActive atomic.Bool
	var signalsSent atomic.Int64
	var sigErr atomic.Value

	tidCh := make(chan int, 1)
	nextRound := make(chan struct{}, 1)
	wokeCh := make(chan error, 1)
	waiterDone := make(chan struct{})

	go func() {
		defer close(waiterDone)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidCh <- unix.Gettid()
		relTimeout := unix.Timespec{Sec: 10}
		for range rounds {
			if _, ok := <-nextRound; !ok {
				return
			}
			for {
				var errno syscall.Errno
				switch mode {
				case futexModeWaitRelative:
					_, _, errno = syscall.Syscall6(
						syscall.SYS_FUTEX,
						uintptr(unsafe.Pointer(&word)),
						futexWaitPrivate,
						0,
						uintptr(unsafe.Pointer(&relTimeout)),
						0,
						0,
					)
					if errno == syscall.EINTR {
						continue
					}
				case futexModeWaitForever:
					_, _, errno = syscall.Syscall6(
						syscall.SYS_FUTEX,
						uintptr(unsafe.Pointer(&word)),
						futexWaitPrivate,
						0,
						0,
						0,
						0,
					)
				default:
					_, _, errno = syscall.Syscall6(
						syscall.SYS_FUTEX,
						uintptr(unsafe.Pointer(&word)),
						futexWaitBitsetPrivate,
						0,
						0,
						0,
						bitsetMask,
					)
				}
				if errno != 0 {
					wokeCh <- fmt.Errorf("wait errno=%v", errno)
					return
				}
				wokeCh <- nil
				break
			}
		}
	}()

	waiterTID := <-tidCh
	sigReady := make(chan struct{})
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		close(sigReady)
		for !stop.Load() {
			if !burstActive.Load() {
				time.Sleep(100 * time.Microsecond)
				continue
			}
			if err := unix.Tgkill(pid, waiterTID, unix.SIGURG); err != nil {
				sigErr.CompareAndSwap(nil, err)
				return
			}
			signalsSent.Add(1)
			time.Sleep(200 * time.Microsecond)
		}
	}()
	<-sigReady

	wakeOnce := func() (uintptr, syscall.Errno) {
		if mode != futexModeBitset {
			n, _, errno := syscall.Syscall6(
				syscall.SYS_FUTEX,
				uintptr(unsafe.Pointer(&word)),
				futexWakePrivate,
				1,
				0,
				0,
				0,
			)
			return n, errno
		}
		n, _, errno := syscall.Syscall6(
			syscall.SYS_FUTEX,
			uintptr(unsafe.Pointer(&word)),
			futexWakeBitsetPrivate,
			1,
			0,
			0,
			bitsetMask,
		)
		return n, errno
	}

	defer func() {
		burstActive.Store(false)
		stop.Store(true)
		sigWG.Wait()
		atomic.StoreUint32(&word, 1)
		close(nextRound)
		stopAt := time.Now().Add(2 * time.Second)
		for time.Now().Before(stopAt) {
			_, _ = wakeOnce()
			select {
			case <-waiterDone:
				return
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}()

	for i := range rounds {
		nextRound <- struct{}{}
		burstActive.Store(true)
		wakeDeadline := time.Now().Add(enterWait)
		for spins := 0; ; spins++ {
			select {
			case err := <-wokeCh:
				burstActive.Store(false)
				if err != nil {
					return fmt.Errorf("round %d: waiter exited early: %w", i, err)
				}
				return fmt.Errorf("round %d: waiter returned before wake", i)
			default:
			}
			if errVal := sigErr.Load(); errVal != nil {
				burstActive.Store(false)
				return fmt.Errorf("round %d: tgkill: %v", i, errVal)
			}
			// Alternate direct pre-wake SIGURG to target the Block/WaitComplete
			// race window without starving wakeOnce on slower trap backends.
			if spins%2 == 0 {
				if err := unix.Tgkill(pid, waiterTID, unix.SIGURG); err != nil {
					burstActive.Store(false)
					return fmt.Errorf("round %d: tgkill: %w", i, err)
				}
				signalsSent.Add(1)
			}
			n, errno := wakeOnce()
			if errno != 0 {
				burstActive.Store(false)
				return fmt.Errorf("round %d: wake errno=%v", i, errno)
			}
			if n >= 1 {
				break
			}
			if time.Now().After(wakeDeadline) {
				burstActive.Store(false)
				return fmt.Errorf("round %d: waiter never entered futex wait", i)
			}
			if spins < 8 {
				runtime.Gosched()
			} else {
				time.Sleep(100 * time.Microsecond)
			}
		}
		select {
		case err := <-wokeCh:
			burstActive.Store(false)
			if err != nil {
				return fmt.Errorf("round %d: %w", i, err)
			}
		case <-time.After(releaseWait):
			burstActive.Store(false)
			return fmt.Errorf("round %d: lost futex wakeup under SIGURG", i)
		}
	}
	if errVal := sigErr.Load(); errVal != nil {
		return fmt.Errorf("tgkill: %v", errVal)
	}
	if signalsSent.Load() == 0 {
		return errors.New("no SIGURG signals were delivered")
	}
	return nil
}

func runFutexLockPIRace(rounds int) error {
	const (
		futexLockPIPrivate   = 6 | 128
		futexUnlockPIPrivate = 7 | 128
		futexWaitersBit      = 0x80000000
		futexTIDMask         = 0x3fffffff
	)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	pid := os.Getpid()
	ownerTID := uint32(unix.Gettid())
	var piWord uint32
	var stop atomic.Bool
	var burstActive atomic.Bool
	var signalsSent atomic.Int64
	var sigErr atomic.Value

	tidCh := make(chan int, 1)
	nextRound := make(chan struct{}, 1)
	acquiredCh := make(chan error, 1)
	waiterDone := make(chan struct{})

	go func() {
		defer close(waiterDone)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		wtid := unix.Gettid()
		tidCh <- wtid
		for range rounds {
			if _, ok := <-nextRound; !ok {
				return
			}
			_, _, errno := syscall.Syscall6(
				syscall.SYS_FUTEX,
				uintptr(unsafe.Pointer(&piWord)),
				futexLockPIPrivate,
				0,
				0,
				0,
				0,
			)
			if errno != 0 {
				acquiredCh <- fmt.Errorf("FUTEX_LOCK_PI errno=%v", errno)
				return
			}
			if got := atomic.LoadUint32(&piWord) & futexTIDMask; got != uint32(wtid) {
				acquiredCh <- fmt.Errorf("FUTEX_LOCK_PI owner=%d want %d", got, wtid)
				return
			}
			_, _, errno = syscall.Syscall6(
				syscall.SYS_FUTEX,
				uintptr(unsafe.Pointer(&piWord)),
				futexUnlockPIPrivate,
				0,
				0,
				0,
				0,
			)
			if errno != 0 {
				acquiredCh <- fmt.Errorf("waiter FUTEX_UNLOCK_PI errno=%v", errno)
				return
			}
			acquiredCh <- nil
		}
	}()

	waiterTID := <-tidCh
	sigReady := make(chan struct{})
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		close(sigReady)
		for !stop.Load() {
			if !burstActive.Load() {
				time.Sleep(100 * time.Microsecond)
				continue
			}
			if err := unix.Tgkill(pid, waiterTID, unix.SIGURG); err != nil {
				sigErr.CompareAndSwap(nil, err)
				return
			}
			signalsSent.Add(1)
			time.Sleep(200 * time.Microsecond)
		}
	}()
	<-sigReady

	defer func() {
		burstActive.Store(false)
		stop.Store(true)
		sigWG.Wait()
		close(nextRound)
		stopAt := time.Now().Add(2 * time.Second)
		for time.Now().Before(stopAt) {
			if atomic.LoadUint32(&piWord)&futexTIDMask == ownerTID {
				_, _, _ = syscall.Syscall6(
					syscall.SYS_FUTEX,
					uintptr(unsafe.Pointer(&piWord)),
					futexUnlockPIPrivate,
					0,
					0,
					0,
					0,
				)
			}
			select {
			case <-waiterDone:
				return
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}()

	for i := range rounds {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_FUTEX,
			uintptr(unsafe.Pointer(&piWord)),
			futexLockPIPrivate,
			0,
			0,
			0,
			0,
		)
		if errno != 0 {
			return fmt.Errorf("round %d: owner FUTEX_LOCK_PI errno=%v", i, errno)
		}
		nextRound <- struct{}{}
		waitDeadline := time.Now().Add(enterWait)
		for spins := 0; atomic.LoadUint32(&piWord)&futexWaitersBit == 0; spins++ {
			select {
			case err := <-acquiredCh:
				if err != nil {
					return fmt.Errorf("round %d: waiter exited early: %w", i, err)
				}
				return fmt.Errorf("round %d: waiter acquired lock before unlock", i)
			default:
			}
			if time.Now().After(waitDeadline) {
				return fmt.Errorf("round %d: waiter never set FUTEX_WAITERS", i)
			}
			if spins < 8 {
				runtime.Gosched()
			} else {
				time.Sleep(100 * time.Microsecond)
			}
		}
		burstActive.Store(true)
		if err := unix.Tgkill(pid, waiterTID, unix.SIGURG); err != nil {
			burstActive.Store(false)
			return fmt.Errorf("round %d: tgkill: %w", i, err)
		}
		signalsSent.Add(1)
		_, _, errno = syscall.Syscall6(
			syscall.SYS_FUTEX,
			uintptr(unsafe.Pointer(&piWord)),
			futexUnlockPIPrivate,
			0,
			0,
			0,
			0,
		)
		if errno != 0 {
			burstActive.Store(false)
			return fmt.Errorf("round %d: owner FUTEX_UNLOCK_PI errno=%v", i, errno)
		}
		select {
		case err := <-acquiredCh:
			burstActive.Store(false)
			if err != nil {
				return fmt.Errorf("round %d: %w", i, err)
			}
		case <-time.After(releaseWait):
			burstActive.Store(false)
			return fmt.Errorf("round %d: lost FUTEX_LOCK_PI transfer under SIGURG", i)
		}
		if errVal := sigErr.Load(); errVal != nil {
			return fmt.Errorf("round %d: tgkill: %v", i, errVal)
		}
	}
	if errVal := sigErr.Load(); errVal != nil {
		return fmt.Errorf("tgkill: %v", errVal)
	}
	if signalsSent.Load() == 0 {
		return errors.New("no SIGURG signals were delivered")
	}
	return nil
}

// report prints the result of one check and returns whether it passed.
func report(name string, err error) bool {
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		return false
	}
	fmt.Printf("PASS %s\n", name)
	return true
}

func runChecks(count int) bool {
	// The Go runtime installs a handler with SA_RESTART for every signal that
	// it does not ignore. SIGURG is the signal of its preemption. A channel
	// for SIGUSR1 keeps the signal away from the default action. SIGUSR2 is
	// ignored.
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	go func() {
		for range usr1 {
		}
	}()
	signal.Ignore(syscall.SIGUSR2)

	calls := []call{
		{"recvfrom-peek-trunc-seqpacket", openRecvfromPeek},
		{"recvmsg-stream", openRecvmsg},
		{"accept-stream", openAccept},
		{"sendmsg-full-stream", openSendmsg},
	}
	sources := []signalSource{
		{"handler-restart-sigurg", syscall.SIGURG},
		{"handler-restart-sigusr1", syscall.SIGUSR1},
		{"handler-restart-sigchld", syscall.SIGCHLD},
		{"ignored-sigusr2", syscall.SIGUSR2},
	}
	ok := true
	for _, src := range sources {
		for _, c := range calls {
			name := c.name + "-" + src.name
			fmt.Printf("START %s\n", name)
			ok = report(name, checkRestarts(c, src.sig, count)) && ok
		}
	}
	// The negative control: without SA_RESTART the call must fail with EINTR.
	// A probe that never sees EINTR would pass every check above for any kernel.
	if err := clearRestartFlag(syscall.SIGUSR1); err != nil {
		return report("handler-without-restart-sigusr1", err) && ok
	}
	const negName = "recvfrom-peek-trunc-seqpacket-handler-without-restart-sigusr1"
	fmt.Printf("START %s\n", negName)
	ok = report(negName, checkInterrupts(calls[0], syscall.SIGUSR1)) && ok
	return ok
}

// startCall runs block on a locked OS thread, waits until the thread enters
// interruptible sleep inside block, and returns the thread ID, result channel,
// and a cleanup function that releases the locked OS thread.
func startCall(block func() (int, error)) (int, <-chan outcome, func(), error) {
	tidCh := make(chan int, 1)
	done := make(chan outcome, 1)
	releaseThread := make(chan struct{})
	var entered atomic.Bool
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidCh <- unix.Gettid()
		entered.Store(true)
		n, err := block()
		done <- outcome{n, err}
		<-releaseThread
	}()
	tid := <-tidCh
	statPath := fmt.Sprintf("/proc/self/task/%d/stat", tid)
	deadline := time.Now().Add(enterWait)
	for time.Now().Before(deadline) {
		select {
		case r := <-done:
			close(releaseThread)
			return 0, nil, func() {}, fmt.Errorf("call returned before blocking: n=%d, %w", r.n, orNone(r.err))
		default:
		}
		if entered.Load() {
			if data, err := os.ReadFile(statPath); err == nil {
				if idx := strings.LastIndexByte(string(data), ')'); idx >= 0 && idx+2 < len(data) && data[idx+2] == 'S' {
					return tid, done, func() { close(releaseThread) }, nil
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	close(releaseThread)
	return 0, nil, func() {}, fmt.Errorf("thread %d did not enter interruptible sleep within %v", tid, enterWait)
}

// checkRestarts blocks a thread in the call and sends it count signals. The call
// must stay blocked until the release, then return the expected count of bytes.
func checkRestarts(c call, sig syscall.Signal, count int) error {
	block, release, closeAll, want, err := c.open()
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer closeAll()
	tid, done, stopThread, err := startCall(block)
	if err != nil {
		return err
	}
	defer stopThread()
	pid := os.Getpid()
	for i := range count {
		if err := unix.Tgkill(pid, tid, sig); err != nil {
			return fmt.Errorf("tgkill at signal %d of %d: %w", i+1, count, err)
		}
		time.Sleep(signalGap)
		select {
		case r := <-done:
			return fmt.Errorf("the call returned after signal %d of %d, before the release: n=%d, %w",
				i+1, count, r.n, orNone(r.err))
		default:
		}
	}
	if err := release(); err != nil {
		return fmt.Errorf("release: %w", err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			return fmt.Errorf("the call failed after the release: %w", r.err)
		}
		if r.n != want {
			return fmt.Errorf("the call moved %d bytes, want %d", r.n, want)
		}
		return nil
	case <-time.After(releaseWait):
		return errors.New("the call did not return after the release")
	}
}

// checkInterrupts blocks a thread in the call and sends signals until the call
// returns. The call must return EINTR.
func checkInterrupts(c call, sig syscall.Signal) error {
	block, release, closeAll, _, err := c.open()
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer closeAll()
	tid, done, stopThread, err := startCall(block)
	if err != nil {
		return err
	}
	defer stopThread()
	pid := os.Getpid()
	deadline := time.NewTimer(eintrWait)
	defer deadline.Stop()
	gapTimer := time.NewTimer(signalGap)
	defer gapTimer.Stop()
	result := func(r outcome) error {
		if !errors.Is(r.err, syscall.EINTR) {
			return fmt.Errorf("the call returned n=%d, %w, want EINTR", r.n, orNone(r.err))
		}
		return nil
	}
	for {
		if err := unix.Tgkill(pid, tid, sig); err != nil {
			return fmt.Errorf("tgkill: %w", err)
		}
		gapTimer.Reset(signalGap)
		select {
		case r := <-done:
			return result(r)
		case <-deadline.C:
			_ = release()
			return errors.New("the call did not return EINTR for a handler without SA_RESTART")
		case <-gapTimer.C:
		}
	}
}

func orNone(err error) error {
	if err == nil {
		return errors.New("no error")
	}
	return err
}

// kernelSigaction is struct sigaction of the rt_sigaction(2) system call on
// the 64-bit Linux architectures.
type kernelSigaction struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

const saRestart = 0x10000000

// clearRestartFlag removes SA_RESTART from the handler that the Go runtime
// installed for sig. The handler address stays the same.
func clearRestartFlag(sig syscall.Signal) error {
	var act kernelSigaction
	if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(sig), 0, uintptr(unsafe.Pointer(&act)), 8, 0, 0); e != 0 {
		return fmt.Errorf("rt_sigaction read: %w", e)
	}
	if act.flags&saRestart == 0 {
		return errors.New("the handler of the Go runtime has no SA_RESTART")
	}
	act.flags &^= saRestart
	if _, _, e := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0); e != 0 {
		return fmt.Errorf("rt_sigaction write: %w", e)
	}
	return nil
}

func closeFDs(fds ...int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

// openRecvfromPeek is the call of runc when it reads a packet of its sync
// socket: the length of the next packet, without a buffer.
func openRecvfromPeek() (func() (int, error), func() error, func(), int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	block := func() (int, error) {
		n, _, err := unix.Recvfrom(fds[0], nil, unix.MSG_TRUNC|unix.MSG_PEEK)
		return n, err
	}
	release := func() error {
		_, err := unix.Write(fds[1], []byte(payload))
		return err
	}
	return block, release, func() { closeFDs(fds[0], fds[1]) }, len(payload), nil
}

func openRecvmsg() (func() (int, error), func() error, func(), int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	block := func() (int, error) {
		buf := make([]byte, 64)
		n, _, _, _, err := unix.Recvmsg(fds[0], buf, nil, 0)
		return n, err
	}
	release := func() error {
		_, err := unix.Write(fds[1], []byte(payload))
		return err
	}
	return block, release, func() { closeFDs(fds[0], fds[1]) }, len(payload), nil
}

func openAccept() (func() (int, error), func() error, func(), int, error) {
	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	addr := &unix.SockaddrUnix{Name: "@gvx-eintrprobe-" + strconv.Itoa(os.Getpid())}
	if err := unix.Bind(lfd, addr); err != nil {
		closeFDs(lfd)
		return nil, nil, nil, 0, fmt.Errorf("bind: %w", err)
	}
	if err := unix.Listen(lfd, 1); err != nil {
		closeFDs(lfd)
		return nil, nil, nil, 0, fmt.Errorf("listen: %w", err)
	}
	accepted := make(chan int, 1)
	var client int
	block := func() (int, error) {
		fd, _, err := unix.Accept(lfd)
		if err != nil {
			return 0, err
		}
		accepted <- fd
		return 1, nil
	}
	release := func() error {
		var err error
		client, err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		return unix.Connect(client, addr)
	}
	closeAll := func() {
		closeFDs(lfd)
		if client != 0 {
			closeFDs(client)
		}
		select {
		case fd := <-accepted:
			closeFDs(fd)
		default:
		}
	}
	return block, release, closeAll, 1, nil
}

// openSendmsg fills the send buffer of a stream socket, so that the next
// blocking send waits for the reader.
func openSendmsg() (func() (int, error), func() error, func(), int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		closeFDs(fds[0], fds[1])
		return nil, nil, nil, 0, err
	}
	chunk := make([]byte, 64<<10)
	for {
		if _, err := unix.Write(fds[0], chunk); err != nil {
			if errors.Is(err, syscall.EAGAIN) {
				break
			}
			closeFDs(fds[0], fds[1])
			return nil, nil, nil, 0, fmt.Errorf("fill: %w", err)
		}
	}
	if err := unix.SetNonblock(fds[0], false); err != nil {
		closeFDs(fds[0], fds[1])
		return nil, nil, nil, 0, err
	}
	msg := make([]byte, 4096)
	block := func() (int, error) {
		return unix.SendmsgN(fds[0], msg, nil, nil, 0)
	}
	release := func() error {
		buf := make([]byte, 1<<20)
		_, err := unix.Read(fds[1], buf)
		return err
	}
	return block, release, func() { closeFDs(fds[0], fds[1]) }, len(msg), nil
}
