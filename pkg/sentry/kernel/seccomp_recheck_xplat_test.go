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

//go:build amd64

package kernel

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

// Values of the vsyscall tests. The vsyscall address is the base of the
// vsyscall page of amd64.
const (
	seccompRecheckVsyscallAddr = 0xffffffffff600000
	seccompRecheckReturnAddr   = 0x1234
	seccompRecheckGoodArg      = 1
	seccompRecheckEvilArg      = 0xdead
)

// seccompRecheckVsyscallFilter traces gettimeofday unless its first argument
// is seccompRecheckEvilArg. The filter denies that call with EPERM. The other
// system calls are allowed. Its result depends on the arguments, so it cannot
// use the fixed actions of seccompOrderFixedFilter.
func seccompRecheckVsyscallFilter(tb testing.TB) SyscallFilter {
	tb.Helper()
	insns := []bpf.Instruction{
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0), // A = system call number
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, seccompOrderGettimeofday, 0, 4),
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 16), // A = low word of the first argument
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, seccompRecheckEvilArg, 0, 1),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO|seccompOrderEPERM)),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_TRACE|0x44)),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}
	prog, err := bpf.Compile(insns, false)
	if err != nil {
		tb.Fatalf("bpf.Compile: %v", err)
	}
	return NewSyscallFilter(prog)
}

// seccompRecheckKillFilter kills the thread for getuid and allows the other
// system calls.
func seccompRecheckKillFilter() SyscallFilter {
	return seccompOrderFixedFilter(func(sysno int32) (linux.BPFAction, bool) {
		if sysno == seccompOrderGetuid {
			return linux.SECCOMP_RET_KILL_THREAD, true
		}
		return linux.SECCOMP_RET_ALLOW, true
	})
}

// seccompRecheckVsyscallEvent runs a gettimeofday vsyscall with an allowed
// first argument up to its PTRACE_EVENT_SECCOMP stop. It returns the state that
// continues after the stop. The stop is still active on return.
func seccompRecheckVsyscallEvent(t *testing.T) (*Task, *seccompOrderCalls, taskRunState) {
	t.Helper()
	task, calls := newVsyscallTask(t, true /* traced */, seccompRecheckVsyscallFilter(t), seccompRecheckGoodArg)
	next := task.emulateVsyscall(seccompRecheckVsyscallAddr, seccompOrderGettimeofday)
	if _, ok := next.(*runApp); ok {
		t.Fatalf("state = %T, want the state after the event stop", next)
	}
	return task, calls, next
}

// TestSeccompRecheckVsyscallArgs tests the filter run after the event stop of
// a vsyscall. A tracer that changes the first argument must not run the call
// with an argument that the filter denies. Linux runs the filters again after a
// PTRACE_EVENT_SECCOMP stop (seccomp(2)).
func TestSeccompRecheckVsyscallArgs(t *testing.T) {
	t.Run("unchanged arguments run", func(t *testing.T) {
		task, calls, ev := seccompRecheckVsyscallEvent(t)
		seccompOrderResume(task)
		next := ev.execute(task)
		if _, ok := next.(*runApp); !ok {
			t.Errorf("state = %T, want *runApp", next)
		}
		if got := calls.count(seccompOrderGettimeofday); got != 1 {
			t.Errorf("gettimeofday entry ran %d times, want 1", got)
		}
		if got, want := task.Arch().Return(), uintptr(seccompOrderRet); got != want {
			t.Errorf("return value = %d, want %d", got, want)
		}
		if got, want := task.Arch().IP(), uintptr(seccompRecheckReturnAddr); got != want {
			t.Errorf("IP = %#x, want the return address %#x", got, want)
		}
	})
	t.Run("changed arguments are filtered", func(t *testing.T) {
		task, calls, ev := seccompRecheckVsyscallEvent(t)
		seccompOrderResume(task)
		task.Arch().Regs.Rdi = seccompRecheckEvilArg
		next := ev.execute(task)
		if _, ok := next.(*runApp); !ok {
			t.Errorf("state = %T, want *runApp (return to the caller)", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(seccompOrderGettimeofday); got != 0 {
			t.Errorf("gettimeofday entry ran %d times, want 0: the filter denies the changed argument", got)
		}
		if got, want := task.Arch().IP(), uintptr(seccompRecheckReturnAddr); got != want {
			t.Errorf("IP = %#x, want the return address %#x", got, want)
		}
	})
}

// TestSeccompRecheckSysemuSkipsFilters tests that a call which a tracer skips
// with PTRACE_SYSEMU does not run the seccomp filters. ptrace(2) says that
// seccomp no longer runs, and no PTRACE_EVENT_SECCOMP is reported, when
// PTRACE_SYSEMU skips the system call. The filters below would deny the call
// with ERRNO, or kill the thread.
func TestSeccompRecheckSysemuSkipsFilters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		filter func() SyscallFilter
	}{
		{"errno", seccompOrderFilter},
		{"kill", seccompRecheckKillFilter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, calls := seccompOrderTaskWithFilter(t, true, tc.filter())
			task.ptraceSyscallMode = ptraceSyscallEmu
			seccompOrderSetNr(task, seccompOrderGetuid)
			next := task.doSyscall()
			if _, ok := next.(*runSyscallAfterSysemuStop); !ok {
				t.Fatalf("doSyscall returned %T, want *runSyscallAfterSysemuStop", next)
			}
			seccompOrderResume(task)
			next = next.execute(task)
			if _, ok := next.(*runApp); !ok {
				t.Errorf("state = %T, want *runApp: the filter must not run after PTRACE_SYSEMU", next)
			}
			seccompOrderExpectReturn(t, task, seccompOrderENOSYS)
			if got := calls.count(seccompOrderGetuid); got != 0 {
				t.Errorf("getuid entry ran %d times, want 0", got)
			}
		})
	}
}

// TestSeccompRecheckSkippedNumber tests a tracer which sets the number to -1
// at the syscall-enter-stop. Linux 4.8 and later run the filters after this
// stop on the number that the tracer left, so the filters also see -1. The
// filter denies -1 with EPERM, and the call does not run.
func TestSeccompRecheckSkippedNumber(t *testing.T) {
	task, calls := seccompOrderTaskWithFilter(t, true, seccompSkipFilter(t))
	seccompOrderSetNr(task, seccompOrderGetppid)
	next := task.doSyscall()
	if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
		t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
	}
	seccompOrderSetNr(task, ^uintptr(0))
	seccompOrderResume(task)
	next = next.execute(task)
	if _, ok := next.(*runSyscallExit); !ok {
		t.Errorf("state = %T, want *runSyscallExit (the call does not run)", next)
	}
	seccompOrderExpectReturn(t, task, seccompOrderEPERM)
	if got := calls.count(seccompOrderGetppid); got != 0 {
		t.Errorf("getppid entry ran %d times, want 0", got)
	}
}

// TestSeccompRecheckDetachedTracer tests a tracer that detaches between a stop
// and the filter run.
func TestSeccompRecheckDetachedTracer(t *testing.T) {
	t.Run("filter runs after detach", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		seccompOrderSetNr(task, seccompOrderGetppid)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
		}
		seccompOrderSetNr(task, seccompOrderGetuid)
		seccompOrderResume(task)
		task.ptraceTracer.Store(nil) // The tracer detaches.
		next = next.execute(task)
		if _, ok := next.(*runSyscallExit); !ok {
			t.Errorf("state = %T, want *runSyscallExit (the filter denies getuid)", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(seccompOrderGetuid); got != 0 {
			t.Errorf("getuid entry ran %d times, want 0", got)
		}
	})
	t.Run("trace without tracer gives ENOSYS", func(t *testing.T) {
		// seccomp(2): "If there is no tracer present, the system call is not
		// executed and returns a failure status with errno set to ENOSYS."
		task, calls := seccompOrderTask(t, true)
		seccompOrderSetNr(task, seccompOrderGetpid)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
		}
		seccompOrderResume(task)
		task.ptraceTracer.Store(nil) // The tracer detaches.
		next = next.execute(task)
		if _, ok := next.(*runSyscallExit); !ok {
			t.Errorf("state = %T, want *runSyscallExit", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderENOSYS)
		if got := calls.count(seccompOrderGetpid); got != 0 {
			t.Errorf("getpid entry ran %d times, want 0", got)
		}
	})
	t.Run("trace after event stop acts as allow", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		event := seccompOrderToEventStop(t, task)
		seccompOrderSetNr(task, seccompOrderGettid)
		seccompOrderResume(task)
		task.ptraceTracer.Store(nil) // The tracer detaches.
		next := event.execute(task)
		if _, ok := next.(*runApp); !ok {
			t.Errorf("state = %T, want *runApp after the exit stop", next)
		}
		if got := calls.count(seccompOrderGettid); got != 1 {
			t.Errorf("gettid entry ran %d times, want 1", got)
		}
		if got, want := task.Arch().Return(), uintptr(seccompOrderRet); got != want {
			t.Errorf("return value = %d, want %d", got, want)
		}
	})
}

// TestSeccompRecheckRestartBypass tests the restart_syscall bypass. A
// checkpoint arms the bypass for a restart that the guest did not issue. An
// internal stop abandons the bypass, because Linux filters a restart_syscall
// that follows a ptrace stop.
func TestSeccompRecheckRestartBypass(t *testing.T) {
	t.Run("untraced armed bypass skips the filter", func(t *testing.T) {
		task, calls := seccompOrderTask(t, false)
		task.bypassSeccompRestartSyscall = true
		seccompOrderSetNr(task, arch.RestartSyscallNr)
		next := task.doSyscall()
		if _, ok := next.(*runApp); !ok {
			t.Errorf("state = %T, want *runApp", next)
		}
		if got := calls.count(arch.RestartSyscallNr); got != 1 {
			t.Errorf("restart entry ran %d times, want 1", got)
		}
		if got, want := task.Arch().Return(), uintptr(seccompOrderRet); got != want {
			t.Errorf("return value = %d, want %d", got, want)
		}
	})
	t.Run("traced restart abandons the bypass", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		task.bypassSeccompRestartSyscall = true
		seccompOrderSetNr(task, arch.RestartSyscallNr)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
		}
		if task.bypassSeccompRestartSyscall {
			t.Errorf("bypass survived the syscall-enter-stop")
		}
		seccompOrderResume(task)
		next = next.execute(task)
		if _, ok := next.(*runSyscallExit); !ok {
			t.Errorf("state = %T, want *runSyscallExit (the filter denies the restart)", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(arch.RestartSyscallNr); got != 0 {
			t.Errorf("restart entry ran %d times, want 0", got)
		}
	})
	t.Run("traced restart with a changed number is filtered", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		task.bypassSeccompRestartSyscall = true
		seccompOrderSetNr(task, arch.RestartSyscallNr)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
		}
		seccompOrderSetNr(task, seccompOrderGetuid)
		seccompOrderResume(task)
		next = next.execute(task)
		if _, ok := next.(*runSyscallExit); !ok {
			t.Errorf("state = %T, want *runSyscallExit (the filter denies getuid)", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(seccompOrderGetuid); got != 0 {
			t.Errorf("getuid entry ran %d times, want 0", got)
		}
	})
}

// TestSeccompRecheckEventNumberNoSecondStop pins the rule of ptrace(2) for
// Linux 4.8 and later: "After a PTRACE_EVENT_SECCOMP stop, seccomp will be
// rerun, with a SECCOMP_RET_TRACE rule now functioning the same as a
// SECCOMP_RET_ALLOW." A tracer that changes the number to another TRACE number
// gets that call run, and the call does not stop with PTRACE_EVENT_SECCOMP
// again.
func TestSeccompRecheckEventNumberNoSecondStop(t *testing.T) {
	task, calls := seccompOrderTask(t, true)
	event := seccompOrderToEventStop(t, task)
	seccompOrderSetNr(task, seccompOrderGettid)
	seccompOrderResume(task)
	next := event.execute(task)
	if _, ok := next.(*runApp); !ok {
		t.Errorf("state = %T, want *runApp after the exit stop", next)
	}
	if got, want := task.ptraceCode, int32(linux.SIGTRAP)|0x80; got != want {
		t.Errorf("stop code = %#x, want the syscall-exit-stop code %#x: no second PTRACE_EVENT_SECCOMP stop", got, want)
	}
	if got := calls.count(seccompOrderGettid); got != 1 {
		t.Errorf("gettid entry ran %d times, want 1", got)
	}
	if got := calls.count(seccompOrderGetpid); got != 0 {
		t.Errorf("getpid entry ran %d times, want 0", got)
	}
	seccompOrderExpectReturnValue(t, task, seccompOrderRet)
}

// seccompOrderExpectReturnValue fails the test unless the return value of task
// is want.
func seccompOrderExpectReturnValue(t *testing.T, task *Task, want uintptr) {
	t.Helper()
	if got := task.Arch().Return(); got != want {
		t.Errorf("return value = %d, want %d", got, want)
	}
}
