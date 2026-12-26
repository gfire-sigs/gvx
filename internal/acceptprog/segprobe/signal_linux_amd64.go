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

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// sysGetpid and sysGetppid are the system call numbers of getpid and getppid on
// amd64. The tracer finds the two stops of the signal child by these numbers.
const (
	sysGetpid  = 39
	sysGetppid = 110
)

// saOnStack makes the kernel run the handler on the signal stack that the Go
// runtime sets up for each thread.
const saOnStack = 0x08000000

// saRestorer makes the kernel return through the restorer of the action.
const saRestorer = 0x04000000

// segHandler is the SIGUSR1 handler in signal_linux_amd64.s. It is not called
// from Go code.
func segHandler()

// segRestorer is the rt_sigreturn trampoline in signal_linux_amd64.s. It is not
// called from Go code.
func segRestorer()

// handlerPC returns the address of segHandler.
func handlerPC() uintptr

// restorerPC returns the address of segRestorer.
func restorerPC() uintptr

// sigaction is the kernel layout of the argument of rt_sigaction on amd64.
type sigaction struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

// installSegHandler makes segHandler the handler of SIGUSR1 for the calling
// process.
func installSegHandler() error {
	act := sigaction{handler: handlerPC(), flags: saOnStack | saRestorer, restorer: restorerPC()}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(syscall.SIGUSR1),
		uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0); errno != 0 {
		return fmt.Errorf("install the handler: %w", errno)
	}
	return nil
}

// sigChild is the traced child of checkSignalTracerView. It installs the
// handler, reports readiness on stdout, and waits for one byte on stdin. Then it
// calls getpid, raises SIGUSR1 on its own thread, and exits with 0. The handler
// calls getppid.
func sigChild() {
	if err := installSegHandler(); err != nil {
		os.Exit(2)
	}
	if _, err := syscall.Write(1, []byte{'R'}); err != nil {
		os.Exit(2)
	}
	var b [1]byte
	for {
		n, err := syscall.Read(0, b[:])
		if err == syscall.EINTR {
			continue
		}
		if n != 1 || err != nil {
			os.Exit(2)
		}
		break
	}
	pid := syscall.Getpid()
	if err := syscall.Tgkill(pid, syscall.Gettid(), syscall.SIGUSR1); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

// segView holds the ds and es registers that the tracer reads at one stop.
type segView struct {
	ds, es uint64
}

// segViews holds the views of the two stops of the signal child. A view is nil
// until the tracer reads it.
type segViews struct {
	pre       *segView // at the getpid stop before the signal
	inHandler *segView // at the getppid stop inside the handler
}

// record keeps the view of regs when it is the first one of its system call.
func (v *segViews) record(regs *syscall.PtraceRegs) {
	view := segView{ds: regs.Ds, es: regs.Es}
	switch regs.Orig_rax {
	case sysGetpid:
		if v.pre == nil {
			v.pre = &view
		}
	case sysGetppid:
		if v.inHandler == nil {
			v.inHandler = &view
		}
	}
}

// complete reports whether the tracer has read both views.
func (v *segViews) complete() bool {
	return v.pre != nil && v.inHandler != nil
}

// requireEqual returns an error unless both views hold the same ds and es.
func (v *segViews) requireEqual() error {
	if !v.complete() {
		return fmt.Errorf("the tracer saw the getpid stop %t and the getppid stop in the handler %t, want both", v.pre != nil, v.inHandler != nil)
	}
	if *v.pre != *v.inHandler {
		return fmt.Errorf("ds, es at the getpid stop = %#x, %#x; in the handler = %#x, %#x; want the same values",
			v.pre.ds, v.pre.es, v.inHandler.ds, v.inHandler.es)
	}
	return nil
}

// checkSignalTracerView traces a child that raises SIGUSR1. The tracer steps the
// child with PTRACE_SYSCALL and reads its registers at each system call stop.
// It takes the view at the getpid stop before the signal and at the getppid stop
// inside the handler. Both views must hold the same ds and es, and the child must
// exit with 0. The tracer passes SIGUSR1 on, so that the handler runs.
//
// The tracer must be the thread that runs main, which init locks.
func checkSignalTracerView() error {
	c, err := startChild("signal-child")
	if err != nil {
		return err
	}
	defer c.kill()
	if err := attachStopped(c.pid); err != nil {
		return err
	}
	// The child waits for this byte, so the tracer is attached before the
	// child makes its first system call of the case.
	if _, err := c.stdin.Write([]byte{'G'}); err != nil {
		return fmt.Errorf("release the child: %w", err)
	}

	views, ws, err := readSegViews(c.pid)
	if err != nil {
		return err
	}
	for !ws.Exited() && !ws.Signaled() {
		if _, err := syscall.Wait4(c.pid, &ws, 0, nil); err != nil {
			return fmt.Errorf("wait for the exit: %w", err)
		}
	}
	if err := requireExitZero(ws); err != nil {
		return err
	}
	return views.requireEqual()
}

// readSegViews steps the attached child pid with PTRACE_SYSCALL until it has
// read both views, and then it detaches. It returns earlier when the child ends.
// It also returns the last wait status.
func readSegViews(pid int) (segViews, syscall.WaitStatus, error) {
	var views segViews
	var ws syscall.WaitStatus
	sig := 0
	for {
		if err := syscall.PtraceSyscall(pid, sig); err != nil {
			return views, ws, fmt.Errorf("PTRACE_SYSCALL: %w", err)
		}
		sig = 0
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			return views, ws, fmt.Errorf("wait for a stop: %w", err)
		}
		if ws.Exited() || ws.Signaled() {
			return views, ws, nil
		}
		if !ws.Stopped() {
			return views, ws, fmt.Errorf("the child left with %s", describe(ws))
		}
		if ws.StopSignal() != syscall.SIGTRAP {
			// A signal stop. Pass the signal on, so that the handler runs.
			sig = int(ws.StopSignal())
			continue
		}
		var regs syscall.PtraceRegs
		if err := syscall.PtraceGetRegs(pid, &regs); err != nil {
			return views, ws, fmt.Errorf("PTRACE_GETREGS: %w", err)
		}
		views.record(&regs)
		if views.complete() {
			// Detach once both views are known. The child then exits without a
			// tracer at its exit_group stop.
			if err := syscall.PtraceDetach(pid); err != nil {
				return views, ws, fmt.Errorf("PTRACE_DETACH: %w", err)
			}
			return views, ws, nil
		}
	}
}
