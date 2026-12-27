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
	"io"
	"os"
	"os/exec"
	"strconv"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h,
// include/uapi/linux/wait.h, and include/uapi/asm-generic/siginfo.h.
const (
	ioRingOpWaitid = 50

	probePPid   = 1
	probePPidfd = 3

	probeWStopped   = 0x2
	probeWExited    = 0x4
	probeWContinued = 0x8

	probeCldExited    = 1
	probeCldKilled    = 2
	probeCldStopped   = 5
	probeCldContinued = 6
)

// probeSigInfo is siginfo_t with the fields of SIGCHLD.
type probeSigInfo struct {
	Signo  int32
	Errno  int32
	Code   int32
	_      int32
	PID    int32
	UID    uint32
	Status int32
	_      [100]byte
}

var waitidSubtests = []subtest{
	{"waitid-exit", withRing(0, testWaitidExit)},
	{"waitid-stopped-continued", withRing(0, testWaitidStoppedContinued)},
	{"waitid-pidfd", withRing(0, testWaitidPIDFD)},
	{"waitid-cancel", withRing(0, testWaitidCancel)},
	{"waitid-sqpoll", withRing(ioRingSetupSQPoll, testWaitidExit)},
}

// runWaitidChild waits for the end of stdin and exits with the given code.
func runWaitidChild(arg string) error {
	code, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		return err
	}
	os.Exit(code)
	return nil
}

// waitidChild is a child that runs until its stdin closes.
type waitidChild struct {
	cmd   *exec.Cmd
	stdin io.Closer
}

func startWaitidChild(code int) (*waitidChild, error) {
	cmd := exec.Command("/proc/self/exe", "waitid-child", strconv.Itoa(code))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the child: %w", err)
	}
	return &waitidChild{cmd: cmd, stdin: stdin}, nil
}

func (c *waitidChild) pid() int { return c.cmd.Process.Pid }

// cleanup reaps the child if WAITID did not.
func (c *waitidChild) cleanup() {
	_ = c.stdin.Close()
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
}

func waitidSQE(idType uint32, id int, si *probeSigInfo, options int32, userData uint64) ioUringSQE {
	return ioUringSQE{
		Opcode: ioRingOpWaitid, FD: int32(id), Len: idType,
		Off: userPtr(si), SpliceFD: options, UserData: userData,
	}
}

func checkSigInfo(si *probeSigInfo, pid int, code, status int32) error {
	want := probeSigInfo{Signo: int32(unix.SIGCHLD), Code: code, PID: int32(pid), UID: uint32(unix.Getuid()), Status: status}
	if *si != want {
		return fmt.Errorf("siginfo = %+v, want %+v", *si, want)
	}
	return nil
}

func testWaitidExit(r *probeRing) error {
	child, err := startWaitidChild(42)
	if err != nil {
		return err
	}
	defer child.cleanup()
	si := newShared[probeSigInfo]()
	if err := submitOps(r, waitidSQE(probePPid, child.pid(), si, probeWExited, 1)); err != nil {
		return err
	}
	if err := child.stdin.Close(); err != nil {
		return err
	}
	if err := expectOps(r, "child exit", ioUringCQE{UserData: 1}); err != nil {
		return err
	}
	if err := checkSigInfo(si, child.pid(), probeCldExited, 42); err != nil {
		return err
	}
	// The first request reaped the child.
	return runOp(r, "reaped child", waitidSQE(probePPid, child.pid(), si, probeWExited, 2), probeErrno(unix.ECHILD))
}

func testWaitidStoppedContinued(r *probeRing) error {
	child, err := startWaitidChild(0)
	if err != nil {
		return err
	}
	defer child.cleanup()
	for i, step := range []struct {
		signal  unix.Signal
		options int32
		code    int32
	}{
		{signal: unix.SIGSTOP, options: probeWStopped, code: probeCldStopped},
		{signal: unix.SIGCONT, options: probeWContinued, code: probeCldContinued},
		{signal: unix.SIGKILL, options: probeWExited, code: probeCldKilled},
	} {
		si := newShared[probeSigInfo]()
		userData := uint64(10 + i)
		if err := submitOps(r, waitidSQE(probePPid, child.pid(), si, step.options, userData)); err != nil {
			return err
		}
		if err := unix.Kill(child.pid(), step.signal); err != nil {
			return fmt.Errorf("kill(%v): %w", step.signal, err)
		}
		if err := expectOps(r, step.signal.String(), ioUringCQE{UserData: userData}); err != nil {
			return err
		}
		if err := checkSigInfo(si, child.pid(), step.code, int32(step.signal)); err != nil {
			return fmt.Errorf("%v: %w", step.signal, err)
		}
	}
	return nil
}

func testWaitidPIDFD(r *probeRing) error {
	child, err := startWaitidChild(7)
	if err != nil {
		return err
	}
	defer child.cleanup()
	pidfd, err := unix.PidfdOpen(child.pid(), 0)
	if err != nil {
		return fmt.Errorf("pidfd_open: %w", err)
	}
	defer unix.Close(pidfd)
	si := newShared[probeSigInfo]()
	if err := submitOps(r, waitidSQE(probePPidfd, pidfd, si, probeWExited, 20)); err != nil {
		return err
	}
	if err := child.stdin.Close(); err != nil {
		return err
	}
	if err := expectOps(r, "child exit", ioUringCQE{UserData: 20}); err != nil {
		return err
	}
	return checkSigInfo(si, child.pid(), probeCldExited, 7)
}

func testWaitidCancel(r *probeRing) error {
	child, err := startWaitidChild(0)
	if err != nil {
		return err
	}
	defer child.cleanup()
	si := newShared[probeSigInfo]()
	if err := submitOps(r,
		waitidSQE(probePPid, child.pid(), si, probeWExited, 30),
		ioUringSQE{Opcode: ioRingOpAsyncCancel, Addr: 30, UserData: 31}); err != nil {
		return err
	}
	// Linux io_waitid_cancel returns the count of cancelled requests.
	return expectOps(r, "cancel",
		ioUringCQE{UserData: 30, Res: probeErrno(unix.ECANCELED)}, ioUringCQE{UserData: 31, Res: 1})
}
