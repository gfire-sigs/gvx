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
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func waitContinueLine() error {
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		if sc.Scan() {
			lineCh <- strings.TrimSpace(sc.Text())
		} else {
			lineCh <- ""
		}
	}()
	select {
	case line := <-lineCh:
		if line != "CONTINUE" {
			return fmt.Errorf("stdin line = %q, want CONTINUE", line)
		}
		return nil
	case <-time.After(30 * time.Second):
		return fmt.Errorf("timed out waiting for CONTINUE")
	}
}

// runCheckpointDeferTaskrun covers Required Test 3: DEFER_TASKRUN ring with
// pending local work queued before checkpoint retains IORING_SQ_TASKRUN across
// restore, runs on GETEVENTS, and clears the flag/counter to zero.
func runCheckpointDeferTaskrun() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, err := openRing(8, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 16)
	if err != nil {
		return fmt.Errorf("open DEFER_TASKRUN ring: %w", err)
	}
	defer r.Close()

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])

	if err := queueDeferredPoll(r, p[0], p[1]); err != nil {
		return err
	}

	fmt.Println("READY:defer-taskrun")
	if err := waitContinueLine(); err != nil {
		return err
	}
	if err := drainDeferredPoll(r); err != nil {
		return err
	}
	_, err = fmt.Println("VERIFIED:defer-taskrun")
	return err
}

// queueDeferredPoll arms a POLL_ADD on readFD and makes it ready by writing
// to writeFD without GETEVENTS, so its completion waits as deferred task work
// and IORING_SQ_TASKRUN is set.
func queueDeferredPoll(r *probeRing, readFD, writeFD int) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(readFD),
		OpFlags:  pollIn,
		UserData: 301,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit POLL_ADD = (%d, %w)", n, errno)
	}
	if _, err := unix.Write(writeFD, []byte("W")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	if r.sqFlags()&ioRingSQTaskrun == 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN not set before checkpoint (flags=%#x)", r.sqFlags())
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("cqTail before GETEVENTS = %d, want 0", r.cqTail())
	}
	return nil
}

// drainDeferredPoll verifies after restore that the deferred POLL_ADD of
// queueDeferredPoll still waits behind IORING_SQ_TASKRUN, then completes it
// with GETEVENTS.
func drainDeferredPoll(r *probeRing) error {
	if r.sqFlags()&ioRingSQTaskrun == 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN cleared across restore (flags=%#x)", r.sqFlags())
	}
	var errno syscall.Errno
	if err := withSignalsBlocked(func() { _, errno = r.enter(0, 1, ioRingEnterGetEvents, nil, 0) }); err != nil {
		return err
	}
	if errno != 0 {
		return fmt.Errorf("post-restore GETEVENTS errno = %w", errno)
	}
	if r.cqTail() != 1 {
		return fmt.Errorf("cqTail after GETEVENTS = %d, want 1", r.cqTail())
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 301 || cqe.Res < 0 || uint32(cqe.Res)&pollIn == 0 {
		return fmt.Errorf("deferred POLL_ADD cqe = %+v", cqe)
	}
	r.setCQHead(1)
	if r.sqFlags()&ioRingSQTaskrun != 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN still set after draining all deferred work (flags=%#x)", r.sqFlags())
	}
	return nil
}

// runCheckpointDeadSQPoll covers Required Test 5: an SQPOLL ring whose creator
// process exited before checkpoint saves, restores, stays dead (EOWNERDEAD),
// and releases cleanly on close.
func runCheckpointDeadSQPoll() error {
	// Pass a sync pipe write end down through creator to holder so PID 1 stays
	// alive until holder finishes and closes the pipe after restore.
	doneR, doneW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer doneR.Close()

	cmd := exec.Command("/proc/self/exe", "checkpoint-dead-sqpoll-creator")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{doneW}
	if err := cmd.Start(); err != nil {
		doneW.Close()
		return fmt.Errorf("start creator: %w", err)
	}
	doneW.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("creator failed: %w", err)
	}
	// Creator exited; wait for holder grandchild to finish and write OK.
	var buf [32]byte
	n, _ := doneR.Read(buf[:])
	if string(buf[:n]) != "HOLDER_OK\n" {
		return fmt.Errorf("dead-sqpoll holder result = %q, want HOLDER_OK", string(buf[:n]))
	}
	return nil
}

func runCheckpointDeadSQPollCreator() error {
	// ExtraFiles[0] is fd 3 (doneW sync pipe from parent).
	doneW := os.NewFile(3, "done-write")
	r, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 50,
	})
	if err != nil {
		doneW.Close()
		return fmt.Errorf("creator open SQPOLL: %w", err)
	}
	// Let the poller sleep first, so the request always needs a wakeup. On a slow
	// host, the setup alone takes longer than SQThreadIdle.
	if err := waitNeedWakeup(r, 3*time.Second); err != nil {
		doneW.Close()
		r.Close()
		return fmt.Errorf("creator idle poller: %w", err)
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 501})
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		doneW.Close()
		r.Close()
		return fmt.Errorf("creator NOP: %w", err)
	}
	dupFD, err := unix.Dup(r.fd)
	if err != nil {
		doneW.Close()
		r.Close()
		return fmt.Errorf("dup ring fd: %w", err)
	}
	ringFile := os.NewFile(uintptr(dupFD), "dead-sqpoll-ring")

	// Start holder grandchild with ExtraFiles = [ringFile (fd 3), doneW (fd 4)],
	// then immediately exit creator so creator's ThreadGroup dies.
	holder := exec.Command("/proc/self/exe", "checkpoint-dead-sqpoll-holder")
	holder.Stdin = os.Stdin
	holder.Stdout = os.Stdout
	holder.Stderr = os.Stderr
	holder.ExtraFiles = []*os.File{ringFile, doneW}
	if err := holder.Start(); err != nil {
		ringFile.Close()
		doneW.Close()
		r.Close()
		return fmt.Errorf("start holder: %w", err)
	}
	ringFile.Close()
	doneW.Close()
	r.Close()
	return nil
}

func runCheckpointDeadSQPollHolder() (retErr error) {
	const ringFD = 3
	doneW := os.NewFile(4, "done-write")
	defer func() { retErr = errors.Join(retErr, doneW.Close()) }()
	// Wait until creator exit has transitioned the SQPOLL ring to EOWNERDEAD.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0)
		if errno == unix.EOWNERDEAD {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pre-checkpoint SQPOLL never entered EOWNERDEAD (last errno=%w)", errno)
		}
		time.Sleep(5 * time.Millisecond)
	}

	fmt.Println("READY:dead-sqpoll")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// After restore, ring must stay dead and return EOWNERDEAD.
	if _, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EOWNERDEAD {
		return fmt.Errorf("post-restore dead SQPOLL errno = %w, want EOWNERDEAD", errno)
	}
	if err := unix.Close(ringFD); err != nil {
		return fmt.Errorf("close dead SQPOLL fd: %w", err)
	}
	fmt.Println("VERIFIED:dead-sqpoll")
	_, _ = doneW.WriteString("HOLDER_OK\n")
	return nil
}

// runCheckpointTwoRings covers C-6 in real restore: two open rings survive
// restore under MaxRings=1, new ring creation returns ENOMEM until both close,
// and counters drop cleanly to 0 without underflow.
func runCheckpointTwoRings() error {
	r1, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return fmt.Errorf("open r1: %w", err)
	}
	r2, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		r1.Close()
		return fmt.Errorf("open r2: %w", err)
	}
	defer func() {
		if r1 != nil {
			r1.Close()
		}
		if r2 != nil {
			r2.Close()
		}
	}()

	fmt.Println("READY:two-rings")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// Both saved rings remain usable under tighter MaxRings=1.
	for i, r := range []*probeRing{r1, r2} {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(700 + i)})
		if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("saved ring %d enter = (%d, %w)", i, n, errno)
		}
		r.setCQHead(1)
	}

	// 3rd ring must fail with ENOMEM (2 >= 1).
	var p ioUringParams
	if fd, errno := rawSetup(4, &p); errno != unix.ENOMEM {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("3rd ring under MaxRings=1 errno = %w, want ENOMEM", errno)
	}

	// Closing r1 leaves 1 ring (still at cap 1): still ENOMEM.
	r1.Close()
	r1 = nil
	if fd, errno := rawSetup(4, &p); errno != unix.ENOMEM {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("ring at cap 1 errno = %w, want ENOMEM", errno)
	}

	// Closing r2 drops usage to 0 without underflow; new ring succeeds.
	r2.Close()
	r2 = nil
	r3, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return fmt.Errorf("open ring after dropping below cap: %w", err)
	}
	r3.Close()
	_, err = fmt.Println("VERIFIED:two-rings")
	return err
}
