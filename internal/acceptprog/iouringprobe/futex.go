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
	"runtime"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h and
// include/uapi/linux/futex.h.
const (
	ioRingOpFutexWait  = 51
	ioRingOpFutexWake  = 52
	ioRingOpFutexWaitv = 53

	futex2SizeU32       = 0x02
	futex2Private       = 0x80
	futexWakePrivate    = 1 | 128
	futexBitsetMatchAny = 0xffffffff
)

type probeFutexWaitv struct {
	Val      uint64
	Uaddr    uint64
	Flags    uint32
	Reserved uint32
}

var futexSubtests = []subtest{
	{"futex-wait-wake", withRing(0, testFutexWaitWake)},
	{"futex-bitset", withRing(0, testFutexBitset)},
	{"futex-waitv", withRing(0, testFutexWaitv)},
	{"futex-cancel", withRing(0, testFutexCancel)},
	{"futex-thread-exit", withRing(0, testFutexThreadExit)},
	{"futex-sqpoll", withRing(ioRingSetupSQPoll, testFutexWakePair)},
}

func futexWaitSQE(word *uint32, val uint32, mask, userData uint64) ioUringSQE {
	return ioUringSQE{
		Opcode: ioRingOpFutexWait, FD: futex2SizeU32 | futex2Private,
		Addr: userPtr(word), Off: uint64(val), Addr3: mask, UserData: userData,
	}
}

func futexWakeSQE(word *uint32, count, mask, userData uint64) ioUringSQE {
	return ioUringSQE{
		Opcode: ioRingOpFutexWake, FD: futex2SizeU32 | futex2Private,
		Addr: userPtr(word), Off: count, Addr3: mask, UserData: userData,
	}
}

// futexWakeAll wakes the waiters of word with futex(2) and verifies their
// number.
func futexWakeAll(word *uint32, want int) error {
	n, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(word)), futexWakePrivate, 10, 0, 0, 0)
	if errno != 0 || int(n) != want {
		return fmt.Errorf("futex(FUTEX_WAKE) = (%d, %w), want (%d, 0)", n, errno, want)
	}
	return nil
}

// wakeRestoredFutex changes word and wakes its waiter, a request that waited on
// word at a checkpoint. The engine arms such a request again after the guest
// resumes, so the wake can find no waiter. The changed word then completes the
// request. Only its CQE proves the result.
func wakeRestoredFutex(word *uint32) error {
	atomic.StoreUint32(word, 1)
	n, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(word)), futexWakePrivate, 10, 0, 0, 0)
	if errno != 0 || n > 1 {
		return fmt.Errorf("futex(FUTEX_WAKE) = (%d, %w), want (0 or 1, 0)", n, errno)
	}
	return nil
}

func testFutexWaitWake(r *probeRing) error {
	word := newShared[uint32]()
	*word = 17
	if err := runOp(r, "changed word", futexWaitSQE(word, 99, futexBitsetMatchAny, 1), probeErrno(unix.EAGAIN)); err != nil {
		return err
	}
	if err := submitOps(r, futexWaitSQE(word, 17, futexBitsetMatchAny, 2)); err != nil {
		return err
	}
	if err := futexWakeAll(word, 1); err != nil {
		return err
	}
	if err := expectOps(r, "wake by futex(2)", ioUringCQE{UserData: 2}); err != nil {
		return err
	}
	return testFutexWakePair(r)
}

// testFutexWakePair wakes a FUTEX_WAIT with a FUTEX_WAKE of the same ring.
func testFutexWakePair(r *probeRing) error {
	word := newShared[uint32]()
	*word = 123
	if err := submitOps(r, futexWaitSQE(word, 123, futexBitsetMatchAny, 3), futexWakeSQE(word, 1, futexBitsetMatchAny, 4)); err != nil {
		return err
	}
	return expectOps(r, "wait and wake", ioUringCQE{UserData: 3}, ioUringCQE{UserData: 4, Res: 1})
}

func testFutexBitset(r *probeRing) error {
	word := newShared[uint32]()
	if err := submitOps(r, futexWaitSQE(word, 0, 0x2, 10)); err != nil {
		return err
	}
	if err := runOp(r, "wake with another bit", futexWakeSQE(word, 1, 0x1, 11), 0); err != nil {
		return err
	}
	if err := submitOps(r, futexWakeSQE(word, 1, 0x6, 12)); err != nil {
		return err
	}
	return expectOps(r, "wake with a common bit", ioUringCQE{UserData: 10}, ioUringCQE{UserData: 12, Res: 1})
}

func testFutexWaitv(r *probeRing) error {
	words := newShared[[4]uint32]()
	entries := newShared[[4]probeFutexWaitv]()
	for i := range words {
		words[i] = uint32(10 * i)
		entries[i] = probeFutexWaitv{Val: uint64(10 * i), Uaddr: userPtr(&words[i]), Flags: futex2SizeU32 | futex2Private}
	}
	if err := submitOps(r, ioUringSQE{Opcode: ioRingOpFutexWaitv, Addr: userPtr(entries), Len: 4, UserData: 20}); err != nil {
		return err
	}
	// The kernel copied the entries during the submission.
	*entries = [4]probeFutexWaitv{}
	if err := futexWakeAll(&words[2], 1); err != nil {
		return err
	}
	if err := expectOps(r, "wake of entry 2", ioUringCQE{UserData: 20, Res: 2}); err != nil {
		return err
	}
	for i := range words {
		if err := futexWakeAll(&words[i], 0); err != nil {
			return fmt.Errorf("entry %d after the CQE: %w", i, err)
		}
	}
	return nil
}

func testFutexCancel(r *probeRing) error {
	word := newShared[uint32]()
	if err := submitOps(r,
		futexWaitSQE(word, 0, futexBitsetMatchAny, 30),
		ioUringSQE{Opcode: ioRingOpAsyncCancel, Addr: 30, UserData: 31}); err != nil {
		return err
	}
	// Linux io_futex_cancel returns the count of cancelled requests.
	if err := expectOps(r, "cancel",
		ioUringCQE{UserData: 30, Res: probeErrno(unix.ECANCELED)}, ioUringCQE{UserData: 31, Res: 1}); err != nil {
		return err
	}
	return futexWakeAll(word, 0)
}

// testFutexThreadExit verifies that the exit of the submitting thread cancels
// its FUTEX_WAIT.
func testFutexThreadExit(r *probeRing) error {
	word := newShared[uint32]()
	if err := runOnExitingThread(func() error {
		return submitOps(r, futexWaitSQE(word, 0, futexBitsetMatchAny, 40))
	}); err != nil {
		return err
	}
	if err := expectOps(r, "thread exit", ioUringCQE{UserData: 40, Res: probeErrno(unix.ECANCELED)}); err != nil {
		return err
	}
	return futexWakeAll(word, 0)
}

// runOnExitingThread runs fn on a thread that exits when fn returns.
func runOnExitingThread(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			// The main thread outlives its goroutine, so hold it while
			// another thread runs fn.
			done <- runOnExitingThread(fn)
			runtime.UnlockOSThread()
			return
		}
		done <- fn()
		// The Go runtime ends a thread that is still locked here.
	}()
	return <-done
}
