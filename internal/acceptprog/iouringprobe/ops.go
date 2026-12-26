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
	"unsafe"

	"golang.org/x/sys/unix"
)

// newShared returns a zeroed T on the heap. The stack of a goroutine can move,
// so a kernel request must not hold the address of a stack variable.
//
//go:noinline
func newShared[T any]() *T { return new(T) }

// userPtr returns the SQE representation of p.
func userPtr[T any](p *T) uint64 { return uint64(uintptr(unsafe.Pointer(p))) }

// probeErrno returns the CQE result for errno.
func probeErrno(errno unix.Errno) int32 { return -int32(errno) }

// submitOps submits sqes and does not wait for a completion.
func submitOps(r *probeRing, sqes ...ioUringSQE) error {
	for _, sqe := range sqes {
		r.pushSQE(sqe)
	}
	if r.params.Flags&ioRingSetupSQPoll != 0 {
		if r.sqFlags()&ioRingSQNeedWakeup == 0 {
			return nil
		}
		if _, errno := r.enter(uint32(len(sqes)), 0, ioRingEnterSQWakeup, nil, 0); errno != 0 {
			return fmt.Errorf("SQPOLL wakeup: %w", errno)
		}
		return nil
	}
	if n, errno := r.enter(uint32(len(sqes)), 0, 0, nil, 0); errno != 0 || n != len(sqes) {
		return fmt.Errorf("submit = (%d, %w), want (%d, 0)", n, errno, len(sqes))
	}
	return nil
}

// expectOps waits for one CQE for each element of want, in any order.
func expectOps(r *probeRing, step string, want ...ioUringCQE) error {
	cqes, err := probeWaitCQE(r, uint32(len(want)))
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	byUserData := make(map[uint64]ioUringCQE, len(want))
	for _, cqe := range want {
		byUserData[cqe.UserData] = cqe
	}
	for _, cqe := range cqes {
		if w, ok := byUserData[cqe.UserData]; !ok || cqe != w {
			return fmt.Errorf("%s: CQE %+v, want one of %+v", step, cqe, want)
		}
		delete(byUserData, cqe.UserData)
	}
	return nil
}

// runOp submits sqe and waits for its CQE with result res.
func runOp(r *probeRing, step string, sqe ioUringSQE, res int32) error {
	if err := submitOps(r, sqe); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return expectOps(r, step, ioUringCQE{UserData: sqe.UserData, Res: res})
}

// withRing runs fn on a new ring.
func withRing(flags uint32, fn func(r *probeRing) error) func() error {
	return func() error {
		r, err := openRingWithParams(16, ioUringParams{Flags: flags | ioRingSetupNoSQArray, SQThreadIdle: 200})
		if err != nil {
			return err
		}
		defer r.Close()
		return fn(r)
	}
}

// withPipe runs fn on both ends of a new pipe. fn may close the write end
// with closeW.
func withPipe(fn func(rfd, wfd int, closeW func()) error) error {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	open := true
	closeW := func() {
		if open {
			open = false
			_ = unix.Close(p[1])
		}
	}
	defer closeW()
	return fn(p[0], p[1], closeW)
}

func writeString(fd int, s string) error {
	if n, err := unix.Write(fd, []byte(s)); err != nil || n != len(s) {
		return fmt.Errorf("write(%d bytes) = (%d, %w)", len(s), n, err)
	}
	return nil
}
