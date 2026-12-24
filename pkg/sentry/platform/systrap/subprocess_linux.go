// Copyright 2018 The gVisor Authors.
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
// +build linux

package systrap

import (
	"errors"
	"fmt"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/hostsyscall"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg"
)

// createStub creates a fresh stub processes.
//
// Precondition: the runtime OS thread must be locked.
func createStub() (*thread, error) {
	// When creating the new child process, we specify SIGKILL as the
	// signal to deliver when the child exits. We never expect a subprocess
	// to exit; they are pooled and reused. This is done to ensure that if
	// a subprocess is OOM-killed, this process (and all other stubs,
	// transitively) will be killed as well. It's simply not possible to
	// safely handle a single stub getting killed: the exact state of
	// execution is unknown and not recoverable.
	t, err := attachedThread(unix.CLONE_FILES|uintptr(unix.SIGCHLD), &archState)
	if err != nil {
		return nil, err
	}
	// On ARM, disable pointer authentication. This will be inherited by future
	// stub processes.
	//
	// TODO(gvisor.dev/issue/13542): Preserve PAC keys across checkpoint/restore.
	if err := t.disablePointerAuth(); err != nil {
		return nil, err
	}
	return t, nil
}

// attachedThread returns a new attached thread.
//
// Precondition: the runtime OS thread must be locked.
func attachedThread(flags uintptr, state *sysmsg.ArchState) (*thread, error) {
	vars := stubfilter.StubProcessVars(stubLayout())
	return forkStub(flags, renderStubFilter(stubProcessFilterName(state), vars))
}

// In the child, this function must not acquire any locks, because they might
// have been locked at the time of the fork. This means no rescheduling, no
// malloc calls, and no new stack segments.  For the same reason compiler does
// not race instrument it.
//
//go:norace
func forkStub(flags uintptr, instrs []bpf.Instruction) (*thread, error) {
	// Declare all variables up front in order to ensure that there's no
	// need for allocations between beforeFork & afterFork.
	var (
		pid             uintptr
		ppid            uintptr
		errno           unix.Errno
		disableDumpable bool
	)

	// Remember the current ppid for the pdeathsig race.
	ppid, _ = hostsyscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)

	// Only mark non-dumpable when we have CAP_SYS_PTRACE, otherwise
	// Linux will reject PTRACE_ATTACH (e.g. in unit tests).
	disableDumpable = hasCapSysPtrace()

	// Among other things, beforeFork masks all signals.
	beforeFork()

	// Do the clone.
	pid, errno = hostsyscall.RawSyscall(unix.SYS_CLONE, flags, 0, 0)
	if errno != 0 {
		afterFork()
		return nil, errno
	}

	// Is this the parent?
	if pid != 0 {
		// Among other things, restore signal mask.
		afterFork()

		// Initialize the first thread.
		t := &thread{
			tgid: int32(pid),
			tid:  int32(pid),
		}
		if sig, err := t.wait(stopped); err != nil {
			return nil, fmt.Errorf("wait failed: %w", err)
		} else if sig != unix.SIGSTOP {
			return nil, fmt.Errorf("wait failed: expected SIGSTOP, got %v", sig)
		}
		if err := t.attach(); err != nil {
			return nil, err
		}
		t.grabInitRegs()
		_, err := t.syscallIgnoreInterrupt(&t.initRegs, unix.SYS_MUNMAP,
			arch.SyscallArgument{Value: stubROMapEnd},
			arch.SyscallArgument{Value: maximumUserAddress - stubROMapEnd})
		if err != nil {
			return nil, err
		}

		return t, nil
	}

	// Move the stub to a new session (and thus a new process group). This
	// prevents the stub from getting PTY job control signals intended only
	// for the sentry process. We must call this before restoring signal
	// mask.
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_SETSID, 0, 0, 0); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// afterForkInChild resets all signals to their default dispositions
	// and restores the signal mask to its pre-fork state.
	afterForkInChild()

	if errno := sysmsgSigactions(stubSysmsgStart); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Explicitly unmask all signals to ensure that the tracer can see
	// them.
	if errno := unmaskAllSignals(); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Enable CPUID faulting and drop caps before applying seccomp filters.
	enableCpuidFault()
	if errno := dropAllCapsInChild(); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}
	if disableDumpable {
		if errno := disableDumpableInChild(); errno != 0 {
			hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
		}
	}

	// Set an aggressive BPF filter for the stub and all its children. See
	// stubfilter.StubProcess.
	if errno := seccomp.SetFilterInChild(instrs); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Call the stub; should not return.
	stubCall(stubInitProcess, ppid)
	panic("unreachable")
}

// detachForked waits for the first stop of a process that a traced thread
// created, and detaches from the process without a signal.
// If the first stop is not for `SIGSTOP`, the process is killed.
func detachForked(pid uintptr) error {
	child := &thread{
		tgid: int32(pid),
		tid:  int32(pid),
	}
	// With `PTRACE_O_TRACEFORK`, the tracer of a thread is also the tracer
	// of processes that the thread creates, and such processes start with a
	// pending `SIGSTOP`.
	if sig, err := child.wait(stopped); err != nil {
		return fmt.Errorf("cannot wait for the first stop of the new process: %w", err)
	} else if sig != unix.SIGSTOP {
		child.destroy()
		return fmt.Errorf("first stop of the new process: expected SIGSTOP, got %v", sig)
	}
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(child.tid), 0); errno != 0 {
		return fmt.Errorf("cannot detach from the new process: %w", errno)
	}
	return nil
}

// errNoForkEvent is returned when the kernel reports no new process for the
// clone of a stub process.
var errNoForkEvent = errors.New("the kernel reported no new process")

// createStub creates a stub processes as a child of an existing subprocesses.
//
// Precondition: the runtime OS thread must be locked.
//
// Postcondition: the returned thread is in group-stop and has no tracer.
func (t *thread) createStub() (*thread, error) {
	// There's no need to lock the runtime thread here, as this can only be
	// called from a context that is already locked.

	// Pass the expected PPID to the child via R15.
	regs := t.initRegs
	initChildProcessPPID(&regs, t.tgid)

	// Call fork in a subprocess.
	//
	// The new child must set up PDEATHSIG to ensure it dies if this
	// process dies. The child does this itself: it runs untraced after
	// the detach in t.syscall, does the PDEATHSIG setup and then stops
	// itself with SIGSTOP.
	//
	// See above re: SIGKILL.
	cloneRegs := createSyscallRegs(&regs, unix.SYS_CLONE,
		arch.SyscallArgument{Value: uintptr(unix.CLONE_FILES | unix.CLONE_PARENT | uintptr(unix.SIGCHLD))})
	_, childPID, err := t.syscall(&cloneRegs)
	if err != nil {
		return nil, fmt.Errorf("creating stub process: %w", err)
	}
	if childPID == 0 {
		return nil, fmt.Errorf("creating stub process: %w", errNoForkEvent)
	}
	childT := &thread{
		tgid: int32(childPID),
		tid:  int32(childPID),
	}

	// Wait for the child to enter group-stop, so that attaching later
	// doesn't stop its bootstrapping.
	if _, err := childT.wait(stopped); err != nil {
		return nil, fmt.Errorf("cannot wait for the group-stop of the new stub process: %w", err)
	}

	return childT, nil
}

func (s *subprocess) createStub() (*thread, error) {
	req := requestStub{}
	req.done = make(chan *thread, 1)
	s.requests <- req

	childT := <-req.done
	if childT == nil {
		return nil, fmt.Errorf("createStub: failed to get clone")
	}
	if err := childT.attach(); err != nil {
		return nil, err
	}
	childT.grabInitRegs()

	return childT, nil
}
