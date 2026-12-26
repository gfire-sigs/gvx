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
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// ptraceSeize is PTRACE_SEIZE of ptrace(2), which package syscall does not define.
const ptraceSeize = 0x4206

// pollPeriod is the time between two reads of a state in /proc.
const pollPeriod = 5 * time.Millisecond

// Indexes of the result of statFields: the fields state and num_threads of
// proc_pid_stat(5).
const (
	statState   = 0
	statThreads = 17
)

// leaderExitChild is the child of the modes C and D. Its main thread exits when the parent
// writes one byte to the standard input. Another thread calls exit_group when the
// parent closes the standard input.
func leaderExitChild() {
	leaderExits := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		var b [1]byte
		_, _ = io.ReadFull(os.Stdin, b[:])
		close(leaderExits)
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(childStatus)
	}()
	<-leaderExits
	// The call ends only the main thread, so the thread group keeps a zombie leader.
	// Syscall, and not RawSyscall, lets the Go runtime give the processor of this
	// thread to the thread that calls exit_group.
	_, _, _ = syscall.Syscall(syscall.SYS_EXIT, 0, 0, 0)
}

// waitIgnored is mode C, and with tracerLast it is mode D. The parent ignores
// SIGCHLD, so its children must not become zombies (wait(2)). One thread of the
// parent traces the main thread of the child until that thread is a zombie. The
// last thread of the child calls exit_group after the tracer thread is gone, or
// before it with tracerLast. Then the kernel must reap the child, and wait4 must
// give ECHILD.
func waitIgnored(tracerLast bool) error {
	signal.Ignore(syscall.SIGCHLD)
	cmd := selfCommand("leader-exit")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("make the pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the child: %w", err)
	}
	pid := cmd.Process.Pid
	tracedPID.Store(int32(pid))
	err = runOnTracerThread(func() error {
		if err := seizeUntilZombie(pid, stdin); err != nil || !tracerLast {
			return err
		}
		return endLastThread(pid, stdin)
	})
	if err != nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		return err
	}
	if !tracerLast {
		if err := stdin.Close(); err != nil {
			return fmt.Errorf("close the pipe: %w", err)
		}
	}
	var ws syscall.WaitStatus
	got, err := syscall.Wait4(pid, &ws, 0, nil)
	if err == nil {
		return fmt.Errorf("wait4 gave the pid %d of the child, want ECHILD", got)
	}
	if !errors.Is(err, syscall.ECHILD) {
		return fmt.Errorf("wait4: %w, want ECHILD", err)
	}
	return nil
}

// runOnTracerThread runs trace on a new thread. It returns the error of trace, or nil
// after that thread is gone.
func runOnTracerThread(trace func() error) error {
	result := make(chan error, 1)
	tracer := make(chan int, 1)
	go func() {
		// The goroutine never unlocks the thread, so the thread exits with it.
		runtime.LockOSThread()
		tracer <- syscall.Gettid()
		result <- trace()
	}()
	if err := <-result; err != nil {
		return err
	}
	task := fmt.Sprintf("/proc/self/task/%d", <-tracer)
	for {
		if _, err := os.Stat(task); os.IsNotExist(err) {
			return nil
		}
		time.Sleep(pollPeriod)
	}
}

// endLastThread closes stdin, so that the last thread of pid calls exit_group. It
// returns when the zombie main thread is the only thread of pid.
func endLastThread(pid int, stdin io.Closer) error {
	if err := stdin.Close(); err != nil {
		return fmt.Errorf("close the pipe: %w", err)
	}
	for {
		fields, err := statFields(pid)
		if err != nil {
			return err
		}
		if fields[statThreads] == "1" {
			return nil
		}
		time.Sleep(pollPeriod)
	}
}

// statFields returns the fields of /proc/pid/stat after the name of the program.
func statFields(pid int) ([]string, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, fmt.Errorf("read the state of the child: %w", err)
	}
	// The name of the program is in parentheses, and it can have spaces.
	_, rest, _ := strings.Cut(string(stat), ") ")
	fields := strings.Fields(rest)
	if len(fields) <= statThreads {
		return nil, fmt.Errorf("the state of the child has %d fields: %q", len(fields), stat)
	}
	return fields, nil
}

// seizeUntilZombie calls PTRACE_SEIZE for pid and ends the main thread of pid. It
// resumes that thread after each stop, because the Go runtime of the child sends
// signals to its threads. It returns when that thread is a zombie.
func seizeUntilZombie(pid int, stdin io.Writer) error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE, ptraceSeize, uintptr(pid), 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("PTRACE_SEIZE: %w", errno)
	}
	if _, err := stdin.Write([]byte{0}); err != nil {
		return fmt.Errorf("write to the child: %w", err)
	}
	for {
		fields, err := statFields(pid)
		if err != nil {
			return err
		}
		if fields[statState] == "Z" {
			return nil
		}
		if err := resumeAfterStop(pid); err != nil {
			return err
		}
		time.Sleep(pollPeriod)
	}
}

// resumeAfterStop resumes the traced thread pid with its signal when it is stopped.
func resumeAfterStop(pid int) error {
	var ws syscall.WaitStatus
	n, err := syscall.Wait4(pid, &ws, syscall.WNOHANG|syscall.WALL, nil)
	if err != nil {
		return fmt.Errorf("wait4 for a stop: %w", err)
	}
	if n == 0 || !ws.Stopped() {
		return nil
	}
	if err := syscall.PtraceCont(pid, int(ws.StopSignal())); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("PTRACE_CONT: %w", err)
	}
	return nil
}
