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
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// Syscall numbers of amd64 that the seccomp test filters name.
const (
	seccompOrderGetpid       = 39  // traced by the filter
	seccompOrderGetuid       = 102 // denied by the filter
	seccompOrderGetppid      = 110 // allowed by the filter
	seccompOrderGettid       = 186 // traced by the filter, with another event message
	seccompOrderGettimeofday = 96  // vsyscall
)

// seccompOrderRet is the return value of each test system call entry.
const seccompOrderRet = 4242

// Linux errno values of amd64.
const (
	seccompOrderEPERM  = 1
	seccompOrderENOSYS = 38
)

// seccompOrderFixedFilter returns a filter whose actions depend on the system
// call number only.
func seccompOrderFixedFilter(fixed func(sysno int32) (linux.BPFAction, bool)) SyscallFilter {
	return NewSyscallFilterWithFixedActions(linux.AUDIT_ARCH_X86_64, bpf.Program{}, fixed)
}

// seccompOrderFilter traces getpid and gettid, denies getuid and the restart
// system call with EPERM, and allows the other system calls.
func seccompOrderFilter() SyscallFilter {
	return seccompOrderFixedFilter(func(sysno int32) (linux.BPFAction, bool) {
		switch sysno {
		case seccompOrderGetpid:
			return linux.SECCOMP_RET_TRACE | 0x42, true
		case seccompOrderGettid:
			return linux.SECCOMP_RET_TRACE | 0x43, true
		case seccompOrderGetuid, int32(arch.RestartSyscallNr):
			return linux.SECCOMP_RET_ERRNO | linux.BPFAction(seccompOrderEPERM), true
		}
		return linux.SECCOMP_RET_ALLOW, true
	})
}

// seccompOrderCalls counts the invocations of each test system call entry.
type seccompOrderCalls struct {
	counts map[uintptr]int
}

// count returns the number of invocations of system call nr.
func (c *seccompOrderCalls) count(nr uintptr) int {
	return c.counts[nr]
}

var seccompOrderCPUID sync.Once

// seccompOrderTaskWithFilter returns a task with registers, credentials, a
// syscall table whose entries count their calls, and filter. When traced is
// true, it also has a tracer that stops at each syscall-enter-stop and at each
// PTRACE_EVENT_SECCOMP stop.
func seccompOrderTaskWithFilter(tb testing.TB, traced bool, filter SyscallFilter) (*Task, *seccompOrderCalls) {
	tb.Helper()
	seccompOrderCPUID.Do(cpuid.Initialize)
	pidns := &PIDNamespace{owner: &TaskSet{}}
	newGroup := func() *ThreadGroup {
		actions := make(map[linux.Signal]linux.SigAction)
		actions[linux.SIGCHLD] = linux.SigAction{Handler: linux.SIG_IGN}
		return &ThreadGroup{pidns: pidns, signalHandlers: &SignalHandlers{actions: actions}}
	}

	calls := &seccompOrderCalls{counts: make(map[uintptr]int)}
	entries := make(map[uintptr]Syscall)
	for _, nr := range []uintptr{
		seccompOrderGetpid,
		seccompOrderGetuid,
		seccompOrderGetppid,
		seccompOrderGettid,
		seccompOrderGettimeofday,
		arch.RestartSyscallNr,
	} {
		entries[nr] = Syscall{
			Name: "seccomp-order-test",
			Fn: func(_ *Task, sysno uintptr, _ arch.SyscallArguments) (uintptr, *SyscallControl, error) {
				calls.counts[sysno]++
				return seccompOrderRet, nil, nil
			},
		}
	}
	table := &SyscallTable{AuditNumber: linux.AUDIT_ARCH_X86_64, Table: entries}
	table.Init()

	task := &Task{tg: newGroup()}
	task.image.Arch = arch.New(arch.Host)
	task.image.st = table
	task.creds.Store(auth.NewRootCredentials(auth.NewRootUserNamespace()))
	if err := task.AppendSyscallFilter(filter, false); err != nil {
		tb.Fatalf("AppendSyscallFilter: %v", err)
	}
	if traced {
		tracer := &Task{tg: newGroup()}
		tracer.creds.Store(auth.NewRootCredentials(auth.NewRootUserNamespace()))
		task.ptraceTracer.Store(tracer)
		task.ptraceOpts = ptraceOptions{SysGood: true, TraceSeccomp: true}
		task.ptraceSyscallMode = ptraceSyscallIntercept
	}
	return task, calls
}

// seccompOrderTask returns a task with seccompOrderFilter. See
// seccompOrderTaskWithFilter.
func seccompOrderTask(tb testing.TB, traced bool) (*Task, *seccompOrderCalls) {
	tb.Helper()
	return seccompOrderTaskWithFilter(tb, traced, seccompOrderFilter())
}

// seccompOrderSetNr sets the system call number in the registers of task,
// as a tracer does with PTRACE_SETREGS.
func seccompOrderSetNr(task *Task, nr uintptr) {
	task.Arch().Regs.Orig_rax = uint64(nr)
}

// seccompOrderResume ends the internal stop of task, as a tracer does with
// PTRACE_SYSCALL or PTRACE_CONT.
func seccompOrderResume(task *Task) {
	task.tg.signalHandlers.mu.Lock()
	task.endInternalStopLocked()
	task.tg.signalHandlers.mu.Unlock()
}

// seccompOrderExpectReturn fails the test unless the return value of task is
// -errno.
func seccompOrderExpectReturn(tb testing.TB, task *Task, errno int64) {
	tb.Helper()
	if got, want := int64(task.Arch().Return()), -errno; got != want {
		tb.Errorf("return value = %d, want %d", got, want)
	}
}

// seccompOrderToEventStop runs task from getpid to its PTRACE_EVENT_SECCOMP
// stop, and returns the state that continues after the stop. The stop is
// still active on return.
func seccompOrderToEventStop(tb testing.TB, task *Task) taskRunState {
	tb.Helper()
	seccompOrderSetNr(task, seccompOrderGetpid)
	next := task.doSyscall()
	if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
		tb.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
	}
	seccompOrderResume(task)
	next = next.execute(task)
	if _, ok := next.(*runSyscallAfterPtraceEventSeccomp); !ok {
		tb.Fatalf("state after enter-stop = %T, want *runSyscallAfterPtraceEventSeccomp", next)
	}
	return next
}

// TestSeccompOrderEnterStopFirst tests that the syscall-enter-stop comes
// before the PTRACE_EVENT_SECCOMP stop, as ptrace(2) describes for Linux 4.8
// and later. The filters do not run before the enter-stop.
func TestSeccompOrderEnterStopFirst(t *testing.T) {
	task, _ := seccompOrderTask(t, true)
	seccompOrderSetNr(task, seccompOrderGetpid)

	next := task.doSyscall()
	if _, ok := next.(*runSyscallAfterSyscallEnterStop); !ok {
		t.Fatalf("doSyscall returned %T, want *runSyscallAfterSyscallEnterStop", next)
	}
	if got, want := task.ptraceCode, int32(linux.SIGTRAP)|0x80; got != want {
		t.Errorf("stop code = %#x, want the syscall-enter-stop code %#x", got, want)
	}
}

// TestSeccompOrderEventAfterEnterStop tests the PTRACE_EVENT_SECCOMP stop
// that follows the syscall-enter-stop, and that the call stops once more with
// the event message of the filter.
func TestSeccompOrderEventAfterEnterStop(t *testing.T) {
	task, _ := seccompOrderTask(t, true)
	seccompOrderToEventStop(t, task)
	if got, want := task.ptraceCode, int32(linux.SIGTRAP)|(linux.PTRACE_EVENT_SECCOMP<<8); got != want {
		t.Errorf("stop code = %#x, want the seccomp event code %#x", got, want)
	}
	if got, want := task.ptraceEventMsg, uint64(0x42); got != want {
		t.Errorf("event message = %#x, want %#x", got, want)
	}
}

// TestSeccompOrderEnterStopEscape tests that a tracer which changes the
// system call at the syscall-enter-stop gets the result of the filter for the
// new number. The changed getuid call returns EPERM and does not run.
func TestSeccompOrderEnterStopEscape(t *testing.T) {
	task, calls := seccompOrderTask(t, true)
	seccompOrderSetNr(task, seccompOrderGetpid)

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
}

// TestSeccompOrderAllowedOriginEscape tests a call that starts as an allowed
// number. A tracer changes the number to getuid at the syscall-enter-stop. The
// filter denies getuid, so the changed call must not run.
func TestSeccompOrderAllowedOriginEscape(t *testing.T) {
	task, calls := seccompOrderTask(t, true)
	seccompOrderSetNr(task, seccompOrderGetppid)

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
}

// TestSeccompOrderEventStopEscape tests that a tracer which changes the
// system call at the PTRACE_EVENT_SECCOMP stop gets the result of the filter
// for the new number. The changed getuid call returns EPERM and does not run.
func TestSeccompOrderEventStopEscape(t *testing.T) {
	task, calls := seccompOrderTask(t, true)
	event := seccompOrderToEventStop(t, task)

	// The tracer changes the system call at the event stop, then resumes.
	seccompOrderSetNr(task, seccompOrderGetuid)
	seccompOrderResume(task)
	next := event.execute(task)
	if _, ok := next.(*runSyscallExit); !ok {
		t.Errorf("state after event stop = %T, want *runSyscallExit (the filter denies getuid)", next)
	}
	seccompOrderExpectReturn(t, task, seccompOrderEPERM)
	if got := calls.count(seccompOrderGetuid); got != 0 {
		t.Errorf("getuid entry ran %d times, want 0", got)
	}
	if got := calls.count(seccompOrderGetpid); got != 0 {
		t.Errorf("getpid entry ran %d times, want 0", got)
	}
}

// TestSeccompOrderEventRecheck tests the filter run after a
// PTRACE_EVENT_SECCOMP stop, through the state that continues after the stop.
// A SECCOMP_RET_TRACE result acts as SECCOMP_RET_ALLOW, so an unchanged call
// runs. A changed call that the filter denies gets the result of the filter.
func TestSeccompOrderEventRecheck(t *testing.T) {
	t.Run("unchanged trace allows", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		event := seccompOrderToEventStop(t, task)
		seccompOrderResume(task)
		next := event.execute(task)
		if _, ok := next.(*runApp); !ok {
			t.Fatalf("state = %T, want *runApp after the exit stop", next)
		}
		if got, want := calls.count(seccompOrderGetpid), 1; got != want {
			t.Errorf("getpid entry ran %d times, want %d", got, want)
		}
		if got, want := task.Arch().Return(), uintptr(seccompOrderRet); got != want {
			t.Errorf("return value = %d, want %d", got, want)
		}
	})
	t.Run("changed call is denied", func(t *testing.T) {
		task, calls := seccompOrderTask(t, true)
		event := seccompOrderToEventStop(t, task)
		seccompOrderSetNr(task, seccompOrderGetuid)
		seccompOrderResume(task)
		next := event.execute(task)
		if _, ok := next.(*runSyscallExit); !ok {
			t.Errorf("state = %T, want *runSyscallExit", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(seccompOrderGetuid); got != 0 {
			t.Errorf("getuid entry ran %d times, want 0", got)
		}
	})
}

// TestSeccompOrderUntraced tests that a task without a tracer keeps the
// filter result of Linux before 4.8: no stop, and the filter result at once.
func TestSeccompOrderUntraced(t *testing.T) {
	t.Run("trace without tracer gives ENOSYS", func(t *testing.T) {
		task, calls := seccompOrderTask(t, false)
		seccompOrderSetNr(task, seccompOrderGetpid)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallExit); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallExit", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderENOSYS)
		if got := calls.count(seccompOrderGetpid); got != 0 {
			t.Errorf("getpid entry ran %d times, want 0", got)
		}
	})
	t.Run("deny without tracer gives EPERM", func(t *testing.T) {
		task, calls := seccompOrderTask(t, false)
		seccompOrderSetNr(task, seccompOrderGetuid)
		next := task.doSyscall()
		if _, ok := next.(*runSyscallExit); !ok {
			t.Fatalf("doSyscall returned %T, want *runSyscallExit", next)
		}
		seccompOrderExpectReturn(t, task, seccompOrderEPERM)
		if got := calls.count(seccompOrderGetuid); got != 0 {
			t.Errorf("getuid entry ran %d times, want 0", got)
		}
	})
}

// BenchmarkSyscallDispatchNoFilter measures the dispatch of an untraced
// getpid call on a task without seccomp filters.
func BenchmarkSyscallDispatchNoFilter(b *testing.B) {
	task, _ := seccompOrderTask(b, false)
	task.seccomp.Store(nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seccompOrderSetNr(task, seccompOrderGetpid)
		_ = task.doSyscall()
	}
}
