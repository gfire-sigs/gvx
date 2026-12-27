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

// Command exitprobe verifies the exit of a traced child that has other threads. In
// the modes A and B, the tracer must learn of the exit. A Go child has
// runtime threads of its own, and only its main thread is traced, because the
// tracer does not set PTRACE_O_TRACECLONE. The child starts one more locked
// thread and then calls os.Exit(7).
//
// Each mode runs as a separate run of this program, so a hung mode does not stop the
// other modes. The modes are:
//
//	A  The tracer calls PTRACE_SYSCALL after each stop, and it blocks in wait4
//	   until the child exits.
//	B  The tracer calls PTRACE_CONT, waits for SIGCHLD, and calls wait4 with
//	   WNOHANG after each signal, until the child exits.
//	C  The parent ignores SIGCHLD. A thread of the parent traces the main thread
//	   of the child, and both threads exit. When the last thread of the child
//	   exits, the kernel must reap the child, and wait4 must give ECHILD.
//	D  As mode C, but the tracer thread exits after the last thread of the child.
//
// Each mode prints "PASS name" or "FAIL name: reason". A mode that gets no
// stop and no exit for 20 s prints FAIL and ends. The last line is "DONE".
// The program exits with 1 when a mode fails.
//
// The modes A and B are regression guards that depend on timing. The leader can reach
// its zombie state before or after the last sibling exits, and the probe cannot
// force the order. Before the fix, mode A failed on whpx in 8 of 8 runs, and mode B
// failed on whpx in 1 of 8 runs. On systrap, both modes failed in 4 of 4 runs.
// The unit tests in pkg/sentry/kernel are the exact proof. The modes C and D force
// their order.
//
// Usage:
//
//	exitprobe
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

// childStatus is the exit status of the traced child.
const childStatus = 7

// watchdogPeriod bounds the wait of a mode for a stop or an exit.
const watchdogPeriod = 20 * time.Second

// modeNames maps each mode to the name that the mode prints.
var modeNames = map[string]string{
	"A": "A blocking wait4",
	"B": "B SIGCHLD and WNOHANG",
	"C": "C ignored SIGCHLD",
	"D": "D ignored SIGCHLD and a tracer that exits last",
}

// tracedPID is the pid of the child of the running mode, or zero. The watchdog
// kills that child before it ends the mode.
var tracedPID atomic.Int32

func init() {
	// The main goroutine must stay on the main thread. The children end or trace that
	// thread, and the ptrace requests must come from the thread that forks the child.
	runtime.LockOSThread()
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		child()
	}
	if len(os.Args) > 1 && os.Args[1] == "leader-exit" {
		leaderExitChild()
	}
	if len(os.Args) > 2 && os.Args[1] == "run" {
		runMode(os.Args[2])
	}
	driver()
}

// child starts a locked thread, so that it has a thread besides the main
// thread, and then it exits with childStatus while that thread lives. The main
// goroutine holds the main thread, so the new goroutine runs on another thread. The
// main thread calls exit_group.
func child() {
	started := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		close(started)
		select {}
	}()
	<-started
	os.Exit(childStatus)
}

// selfCommand returns the command that runs this program with args. The command
// writes to the standard output and the standard error of the caller.
func selfCommand(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...) //nolint:gosec // The probe runs its own program, and the arguments are constants of the probe.
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd
}

// driver runs each mode as a separate run of this program, and it prints DONE last.
func driver() {
	failed := false
	for _, mode := range []string{"A", "B", "C", "D"} {
		if err := selfCommand("run", mode).Run(); err != nil {
			failed = true
		}
	}
	fmt.Println("DONE")
	if failed {
		os.Exit(1)
	}
	os.Exit(0)
}

// runMode runs one mode in this run, prints its result line, and exits.
func runMode(mode string) {
	name, ok := modeNames[mode]
	if !ok {
		fmt.Printf("FAIL mode %s: unknown mode\n", mode)
		os.Exit(2)
	}
	time.AfterFunc(watchdogPeriod, func() {
		fmt.Printf("FAIL %s: no stop and no exit for %d s\n", name, int(watchdogPeriod/time.Second))
		if pid := tracedPID.Load(); pid != 0 {
			_ = syscall.Kill(int(pid), syscall.SIGKILL)
		}
		os.Exit(1)
	})
	run := func() error { return runChild(mode) }
	if mode == "C" || mode == "D" {
		run = func() error { return waitIgnored(mode == "D") }
	}
	if err := run(); err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		os.Exit(1)
	}
	fmt.Printf("PASS %s\n", name)
	os.Exit(0)
}

// runChild starts the child under ptrace, waits for its exec stop, and runs the
// wait loop of mode.
func runChild(mode string) error {
	cmd := selfCommand("child")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the child: %w", err)
	}
	pid := cmd.Process.Pid
	tracedPID.Store(int32(pid))

	ok := false
	defer func() {
		if !ok {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()

	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return fmt.Errorf("wait4 for the exec stop: %w", err)
	}
	if !ws.Stopped() {
		return fmt.Errorf("the child left before the exec stop: %s", describe(ws))
	}

	var err error
	switch mode {
	case "A":
		err = waitSyscallStops(pid)
	case "B":
		err = waitSIGCHLD(pid)
	default:
		err = fmt.Errorf("unknown mode %s", mode)
	}
	if err == nil {
		ok = true
	}
	return err
}

// waitSyscallStops is mode A. It resumes the child with PTRACE_SYSCALL after
// each stop, and it blocks in wait4 until the child exits.
func waitSyscallStops(pid int) error {
	if err := syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACESYSGOOD); err != nil {
		return fmt.Errorf("PTRACE_SETOPTIONS: %w", err)
	}
	sig := 0
	for {
		// ESRCH means that the child is gone already. The wait4 below then
		// reports how it ended.
		if err := syscall.PtraceSyscall(pid, sig); err != nil && err != syscall.ESRCH {
			return fmt.Errorf("PTRACE_SYSCALL: %w", err)
		}
		sig = 0
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			return fmt.Errorf("wait4: %w", err)
		}
		if ws.Exited() {
			return exitError(ws)
		}
		if ws.Signaled() {
			return fmt.Errorf("the child was killed by signal %d", ws.Signal())
		}
		if ws.Stopped() {
			if s := ws.StopSignal(); !isTrapStop(s) {
				sig = int(s)
			}
		}
	}
}

// waitSIGCHLD is mode B. It resumes the child with PTRACE_CONT, waits for
// SIGCHLD, and calls wait4 with WNOHANG after each signal until the child exits.
func waitSIGCHLD(pid int) error {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGCHLD)
	defer signal.Stop(sigs)
	if err := syscall.PtraceCont(pid, 0); err != nil && err != syscall.ESRCH {
		return fmt.Errorf("PTRACE_CONT: %w", err)
	}
	for {
		<-sigs
		if ended, err := reapChanges(pid); ended || err != nil {
			return err
		}
	}
}

// reapChanges calls wait4 with WNOHANG until the child has no more changes. It
// resumes the child after each stop. It reports whether the child ended, and it
// returns an error when the child did not end as it must.
func reapChanges(pid int) (bool, error) {
	for {
		var ws syscall.WaitStatus
		n, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if err != nil {
			return false, fmt.Errorf("wait4 with WNOHANG: %w", err)
		}
		if n == 0 {
			return false, nil
		}
		if ws.Exited() {
			return true, exitError(ws)
		}
		if ws.Signaled() {
			return true, fmt.Errorf("the child was killed by signal %d", ws.Signal())
		}
		if !ws.Stopped() {
			continue
		}
		sig := 0
		if s := ws.StopSignal(); !isTrapStop(s) {
			sig = int(s)
		}
		if err := syscall.PtraceCont(pid, sig); err != nil && err != syscall.ESRCH {
			return false, fmt.Errorf("PTRACE_CONT: %w", err)
		}
	}
}

// isTrapStop reports whether s is a stop for an exec or a system call, which the
// tracer resumes without a signal.
func isTrapStop(s syscall.Signal) bool {
	return s == syscall.SIGTRAP || s == syscall.SIGTRAP|0x80
}

// exitError returns nil when the child exited with childStatus, and an error
// otherwise.
func exitError(ws syscall.WaitStatus) error {
	if !ws.Exited() {
		return fmt.Errorf("the child did not exit: %s", describe(ws))
	}
	if code := ws.ExitStatus(); code != childStatus {
		return fmt.Errorf("the child exited with %d, want %d", code, childStatus)
	}
	return nil
}

// describe returns the raw wait status of ws in hexadecimal.
func describe(ws syscall.WaitStatus) string {
	return fmt.Sprintf("wait status %#x", uint32(ws))
}
