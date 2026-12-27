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

// Command vsyscallprobe calls the vsyscall page of amd64 from a real guest. A
// vsyscall comes to the Sentry as an instruction fetch fault, so the registers
// hold the number of an earlier system call at that time.
//
// Each case runs a child that calls the gettimeofday vsyscall. In most cases, a
// seccomp filter of the child denies one value of the second argument with
// EPERM and returns SECCOMP_RET_TRACE for each other value. The parent traces
// the child when the case has an edit of the registers. It applies the edit at
// the PTRACE_EVENT_SECCOMP stop and detaches there, so the exit of the child does
// not depend on a tracer. The child exits with 0 when the call gives the result
// that the case wants.
//
// Each case prints "PASS name" or "FAIL name: reason". The last line is
// "DONE". The program exits with 1 when a case fails.
//
// Usage:
//
//	vsyscallprobe
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const (
	// vsyscallGettimeofday is the address of gettimeofday in the vsyscall page.
	vsyscallGettimeofday = 0xffffffffff600000
	// sysGettimeofday is the number that the filter and the tracer see.
	sysGettimeofday = 96
	// deniedArg is the second argument that the filter denies.
	deniedArg = 0xdead0
	// caseTimeout ends a child that repeats its vsyscall without an end.
	caseTimeout = 10 * time.Second
)

// Constants of prctl(2), seccomp(2), and ptrace(2).
const (
	prSetNoNewPrivs       = 38
	prSetSeccomp          = 22
	seccompModeFilter     = 2
	seccompRetErrno       = 0x00050000
	seccompRetTrace       = 0x7ff00000
	seccompRetAllow       = 0x7fff0000
	ptraceOTraceSeccomp   = 0x80
	ptraceEventSeccomp    = 7
	seccompDataNr         = 0
	seccompDataSecondArg  = 24
	bpfLdWAbs             = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
	bpfJeq                = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
	bpfRet                = syscall.BPF_RET | syscall.BPF_K
	epermReturn           = ^uintptr(0)  // -EPERM
	enosysReturn          = ^uintptr(37) // -ENOSYS
	skippedReturn         = 0x77
	skippedCall           = ^uint64(0) // orig_rax -1
	skippedCall32         = 0xffffffff // -1 as a 32-bit number
	exitWrong             = 3
	exitSetup             = 2
	childArg              = "child"
	childFilterArg        = "filter"
	childWithoutFilterArg = "none"
)

func init() {
	// The filter, the vsyscall, and the ptrace requests belong to one thread.
	runtime.LockOSThread()
}

// vsyscall calls the vsyscall at addr with two arguments and returns RAX.
func vsyscall(addr, a0, a1 uintptr) uintptr

// probeCase is one child and the wanted result of its vsyscall.
type probeCase struct {
	name   string
	filter bool
	arg    uintptr // the second argument of the vsyscall
	// edit changes the registers at the event stop. The parent traces the child
	// only when edit is not nil.
	edit func(regs *syscall.PtraceRegs)
	want uintptr // the wanted RAX
	runs bool    // the call must write the time
}

var cases = []probeCase{
	{name: "plain call", runs: true},
	{name: "traced call", filter: true, edit: func(*syscall.PtraceRegs) {}, runs: true},
	{
		name: "traced call with a denied argument", filter: true,
		edit: func(regs *syscall.PtraceRegs) { regs.Rsi = deniedArg }, want: epermReturn,
	},
	{name: "denied call", filter: true, arg: deniedArg, want: epermReturn},
	{
		name: "skipped call", filter: true,
		edit: func(regs *syscall.PtraceRegs) { regs.Orig_rax, regs.Rax = skippedCall, skippedReturn }, want: skippedReturn,
	},
	{
		name: "skipped call with a 32-bit number", filter: true,
		edit: func(regs *syscall.PtraceRegs) { regs.Orig_rax, regs.Rax = skippedCall32, skippedReturn }, want: skippedReturn,
	},
	{
		name: "skipped call without a new result", filter: true,
		edit: func(regs *syscall.PtraceRegs) { regs.Orig_rax = skippedCall }, want: enosysReturn,
	},
}

func main() {
	if len(os.Args) == 6 && os.Args[1] == childArg {
		child(os.Args[2:])
		return
	}
	failed := false
	for _, c := range cases {
		if err := run(c); err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", c.name, err)
			continue
		}
		fmt.Printf("PASS %s\n", c.name)
	}
	fmt.Println("DONE")
	if failed {
		os.Exit(1)
	}
}

// child runs the vsyscall of one case. Its arguments are the filter mode, the
// second argument, the wanted result, and whether the call must run.
func child(args []string) {
	var arg, want uintptr
	var runs bool
	if _, err := fmt.Sscan(args[1]+" "+args[2]+" "+args[3], &arg, &want, &runs); err != nil {
		fail(exitSetup, "parse the case: %v", err)
	}
	if args[0] == childFilterArg {
		if err := installFilter(); err != nil {
			fail(exitSetup, "install the filter: %v", err)
		}
	}
	if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
		fail(exitSetup, "report readiness: %v", err)
	}
	if _, err := io.ReadAll(os.Stdin); err != nil {
		fail(exitSetup, "wait for the parent: %v", err)
	}
	var tv syscall.Timeval
	got := vsyscall(vsyscallGettimeofday, uintptr(unsafe.Pointer(&tv)), arg)
	if got != want || (tv.Sec != 0) != runs {
		fail(exitWrong, "the vsyscall returned %#x and wrote %d seconds, want %#x and a time: %t", got, tv.Sec, want, runs)
	}
	os.Exit(0)
}

func fail(code int, format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(code)
}

// installFilter gives the calling thread the filter of the traced cases.
func installFilter() error {
	insns := []syscall.SockFilter{
		{Code: bpfLdWAbs, K: seccompDataNr},
		{Code: bpfJeq, K: sysGettimeofday, Jf: 4},
		{Code: bpfLdWAbs, K: seccompDataSecondArg},
		{Code: bpfJeq, K: deniedArg, Jf: 1},
		{Code: bpfRet, K: seccompRetErrno | uint32(syscall.EPERM)},
		{Code: bpfRet, K: seccompRetTrace},
		{Code: bpfRet, K: seccompRetAllow},
	}
	prog := syscall.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", errno)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("PR_SET_SECCOMP: %w", errno)
	}
	return nil
}

// run starts the child of c, traces it when c has an edit, and requires that it
// exits with 0 before caseTimeout.
func run(c probeCase) error {
	mode := childWithoutFilterArg
	if c.filter {
		mode = childFilterArg
	}
	cmd := exec.Command(os.Args[0], childArg, mode, fmt.Sprint(c.arg), fmt.Sprint(c.want), fmt.Sprint(c.runs)) //nolint:gosec // The probe runs its own program, and the arguments come from the case table.
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the child: %w", err)
	}
	pid := cmd.Process.Pid
	expired := make(chan struct{})
	timer := time.AfterFunc(caseTimeout, func() {
		close(expired)
		syscall.Kill(pid, syscall.SIGKILL)
	})
	defer timer.Stop()
	defer syscall.Kill(pid, syscall.SIGKILL)

	var ready [1]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil {
		return fmt.Errorf("wait for child readiness: %w", err)
	}
	ws, stops, err := follow(pid, stdin, c.edit)
	if err != nil {
		return err
	}
	select {
	case <-expired:
		return fmt.Errorf("the child did not end in %v", caseTimeout)
	default:
	}
	if c.edit != nil && stops != 1 {
		return fmt.Errorf("the child had %d event stops of the vsyscall and ended with %s, want 1 stop", stops, describe(ws))
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("the child did not exit with 0: %s", describe(ws))
	}
	return nil
}

// follow releases the child and waits for its end. When edit is not nil, it
// first attaches to the child. At the event stop of the vsyscall, it applies
// edit and detaches. It returns the wait status and the number of event stops.
func follow(pid int, release io.Closer, edit func(*syscall.PtraceRegs)) (syscall.WaitStatus, int, error) {
	var ws syscall.WaitStatus
	if edit != nil {
		if err := traceSeccomp(pid); err != nil {
			return ws, 0, err
		}
	}
	if err := release.Close(); err != nil {
		return ws, 0, fmt.Errorf("release the child: %w", err)
	}
	stops := 0
	for {
		if err := wait(pid, &ws); err != nil {
			return ws, stops, err
		}
		if !ws.Stopped() {
			return ws, stops, nil
		}
		if ws.TrapCause() == ptraceEventSeccomp {
			stops++
			if err := editAtStop(pid, edit); err != nil {
				return ws, stops, err
			}
			continue
		}
		// A signal of the Go runtime, for example SIGURG.
		if err := syscall.PtraceCont(pid, int(ws.StopSignal())); err != nil {
			return ws, stops, fmt.Errorf("PTRACE_CONT: %w", err)
		}
	}
}

// traceSeccomp attaches to pid, waits for its SIGSTOP, and continues it with the
// event stops of seccomp on. It passes on each other signal that stops the child
// before the SIGSTOP.
func traceSeccomp(pid int) error {
	if err := syscall.PtraceAttach(pid); err != nil {
		return fmt.Errorf("PTRACE_ATTACH: %w", err)
	}
	var ws syscall.WaitStatus
	for ws.StopSignal() != syscall.SIGSTOP {
		if ws.Stopped() {
			if err := syscall.PtraceCont(pid, int(ws.StopSignal())); err != nil {
				return fmt.Errorf("PTRACE_CONT: %w", err)
			}
		}
		if err := wait(pid, &ws); err != nil {
			return err
		}
		if !ws.Stopped() {
			return fmt.Errorf("the child left before the stop: %s", describe(ws))
		}
	}
	if err := syscall.PtraceSetOptions(pid, ptraceOTraceSeccomp); err != nil {
		return fmt.Errorf("PTRACE_SETOPTIONS: %w", err)
	}
	if err := syscall.PtraceCont(pid, 0); err != nil {
		return fmt.Errorf("PTRACE_CONT: %w", err)
	}
	return nil
}

// editAtStop verifies the tracer view of the vsyscall, applies edit, and
// detaches from the child.
func editAtStop(pid int, edit func(*syscall.PtraceRegs)) error {
	var regs syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
		return fmt.Errorf("PTRACE_GETREGS: %w", err)
	}
	if regs.Orig_rax != sysGettimeofday || regs.Rip != vsyscallGettimeofday {
		return fmt.Errorf("orig_rax, rip at the event stop = %d, %#x, want %d, %#x", int64(regs.Orig_rax), regs.Rip, sysGettimeofday, uint64(vsyscallGettimeofday))
	}
	if uintptr(regs.Rax) != enosysReturn {
		return fmt.Errorf("rax at the event stop = %d, want %d", int64(regs.Rax), int64(-int(syscall.ENOSYS)))
	}
	edit(&regs)
	if err := syscall.PtraceSetRegs(pid, &regs); err != nil {
		return fmt.Errorf("PTRACE_SETREGS: %w", err)
	}
	if err := syscall.PtraceDetach(pid); err != nil {
		return fmt.Errorf("PTRACE_DETACH: %w", err)
	}
	return nil
}

// wait waits for the next state change of pid.
func wait(pid int, ws *syscall.WaitStatus) error {
	for {
		_, err := syscall.Wait4(pid, ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("wait for the child: %w", err)
		}
		return nil
	}
}

// describe names the end state of a child.
func describe(ws syscall.WaitStatus) string {
	switch {
	case ws.Exited():
		return fmt.Sprintf("exit status %d", ws.ExitStatus())
	case ws.Signaled():
		return fmt.Sprintf("signal %d (%v)", int(ws.Signal()), ws.Signal())
	default:
		return fmt.Sprintf("wait status %#x", uint32(ws))
	}
}
