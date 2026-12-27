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

//go:build linux && amd64

// Command segprobe verifies that a tracer can write the registers of a traced
// child without giving the child a segment selector that the platform rejects.
// A Go child has GS base 0 and GS selector 0. ptrace reports the selector 0x6b
// for such a GS. A tracer that writes the registers back must not give that
// selector to the child. Each case starts a child, attaches to it, writes the
// registers with one change, detaches, and requires that the child makes its
// system calls and exits with 0.
//
// The last case is a tracer view of ds and es across a signal. A child raises
// SIGUSR1, and its handler makes one system call. The tracer reads the registers
// at the system call stop before the signal and at the stop inside the handler.
// On whpx, a Sentry that changes ds or es at the signal fails this case.
//
// Each case prints "PASS name" or "FAIL name: reason". The last line is
// "DONE". The program exits with 1 when a case fails.
//
// Usage:
//
//	segprobe
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// spins is the number of system calls that the child makes after the write.
const spins = 1000

// userDataSelector is the user data selector. It is valid for GS.
const userDataSelector = 0x2b

func init() {
	// The tracer and the traced thread are the thread that runs main.
	runtime.LockOSThread()
}

// method changes the registers of a stopped child.
type method struct {
	name string
	edit func(regs *syscall.PtraceRegs)
}

var methods = []method{
	{"round trip", func(*syscall.PtraceRegs) {}},
	{"gs of zero", func(regs *syscall.PtraceRegs) { regs.Gs = 0 }},
	{"gs of user data selector", func(regs *syscall.PtraceRegs) { regs.Gs = userDataSelector }},
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		child()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "signal-child" {
		sigChild()
		return
	}
	failed := false
	for _, m := range methods {
		if err := check(m); err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", m.name, err)
			continue
		}
		fmt.Printf("PASS %s\n", m.name)
	}
	if err := checkSignalTracerView(); err != nil {
		failed = true
		fmt.Printf("FAIL signal segments in the tracer view: %v\n", err)
	} else {
		fmt.Println("PASS signal segments in the tracer view")
	}
	fmt.Println("DONE")
	if failed {
		os.Exit(1)
	}
}

// child signals that it runs, waits until its stdin closes, makes system
// calls, and exits with 0.
func child() {
	if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
		os.Exit(2)
	}
	if _, err := io.ReadAll(os.Stdin); err != nil {
		os.Exit(2)
	}
	for range spins {
		syscall.Getpid()
	}
	os.Exit(0)
}

// childProc is a running child of the probe with the pipe ends of the parent.
type childProc struct {
	pid    int
	stdin  *os.File // the write end of the standard input of the child
	stdout *os.File // the read end of the standard output of the child
}

// startChild runs this program with the argument arg, and waits until that
// child writes its readiness byte. The caller calls kill at the end.
func startChild(arg string) (*childProc, error) {
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}

	cmd := exec.Command(os.Args[0], arg) //nolint:gosec // The probe runs its own program, and arg is a constant of the probe.
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	err = cmd.Start()
	stdinR.Close()
	stdoutW.Close()
	if err != nil {
		stdoutR.Close()
		stdinW.Close()
		return nil, fmt.Errorf("start the child: %w", err)
	}
	c := &childProc{pid: cmd.Process.Pid, stdin: stdinW, stdout: stdoutR}

	var ready [1]byte
	if _, err := io.ReadFull(stdoutR, ready[:]); err != nil {
		c.kill()
		return nil, fmt.Errorf("wait for child readiness: %w", err)
	}
	return c, nil
}

// kill sends SIGKILL to the child, which can be gone already, and closes the
// pipe ends of the parent.
func (c *childProc) kill() {
	syscall.Kill(c.pid, syscall.SIGKILL)
	c.stdout.Close()
	c.stdin.Close()
}

// The check function runs a child, attaches to it when it is ready, writes its registers
// with m.edit, detaches, and requires that the child exits with 0.
func check(m method) error {
	c, err := startChild("child")
	if err != nil {
		return err
	}
	defer c.kill()
	pid := c.pid
	if err := attachStopped(pid); err != nil {
		return err
	}

	var regs syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
		return fmt.Errorf("PTRACE_GETREGS: %w", err)
	}
	m.edit(&regs)
	if err := syscall.PtraceSetRegs(pid, &regs); err != nil {
		return fmt.Errorf("PTRACE_SETREGS: %w", err)
	}
	if err := syscall.PtraceDetach(pid); err != nil {
		return fmt.Errorf("PTRACE_DETACH: %w", err)
	}
	if err := c.stdin.Close(); err != nil {
		return fmt.Errorf("close child stdin: %w", err)
	}

	var ws syscall.WaitStatus
	for {
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			return fmt.Errorf("wait for the exit: %w", err)
		}
		if ws.Exited() || ws.Signaled() {
			break
		}
	}
	return requireExitZero(ws)
}

// requireExitZero returns an error unless ws is an exit with 0.
func requireExitZero(ws syscall.WaitStatus) error {
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("the child did not exit with 0: %s", describe(ws))
	}
	return nil
}

// attachStopped attaches to pid and waits for its SIGSTOP. Other stops of the
// runtime, for example SIGURG, are forwarded.
func attachStopped(pid int) error {
	if err := syscall.PtraceAttach(pid); err != nil {
		return fmt.Errorf("PTRACE_ATTACH: %w", err)
	}
	for {
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			return fmt.Errorf("wait for the stop: %w", err)
		}
		if !ws.Stopped() {
			return fmt.Errorf("the child left before the stop: %s", describe(ws))
		}
		if ws.StopSignal() == syscall.SIGSTOP {
			return nil
		}
		if err := syscall.PtraceCont(pid, int(ws.StopSignal())); err != nil {
			return fmt.Errorf("PTRACE_CONT: %w", err)
		}
	}
}

// describe names the end state of a child.
func describe(ws syscall.WaitStatus) string {
	switch {
	case ws.Exited():
		return fmt.Sprintf("exit status %d", ws.ExitStatus())
	case ws.Signaled():
		return fmt.Sprintf("killed by signal %d (%v)", int(ws.Signal()), ws.Signal())
	default:
		return fmt.Sprintf("wait status %#x", uint32(ws))
	}
}
