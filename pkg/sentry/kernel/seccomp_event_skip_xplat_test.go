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
)

// seccompSkipMarker is the return value that a tracer sets with a skipped
// system call.
const seccompSkipMarker = 42

// seccompSkipFilter traces getpid and denies the system call number -1 with
// EPERM. The other system calls are allowed. The number -1 is outside the range
// of the fixed actions, so the filter is a BPF program.
func seccompSkipFilter(tb testing.TB) SyscallFilter {
	tb.Helper()
	insns := []bpf.Instruction{
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0),                         // A = system call number
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, 0xffffffff, 1, 0),         // -1: ERRNO
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, seccompOrderGetpid, 1, 2), // getpid: TRACE
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO|seccompOrderEPERM)),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_TRACE|0x42)),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}
	prog, err := bpf.Compile(insns, false)
	if err != nil {
		tb.Fatalf("bpf.Compile: %v", err)
	}
	return NewSyscallFilter(prog)
}

// TestSeccompRecheckEventStopSkipsMinusOne tests the skip rule of seccomp(2):
// "The tracer can skip the system call by changing the system call number to
// -1." A tracer that sets the number to -1 at the PTRACE_EVENT_SECCOMP stop
// skips the call. The filters do not run on the skipped call, so the EPERM
// result for -1 does not apply, and the return value that the tracer set stays.
func TestSeccompRecheckEventStopSkipsMinusOne(t *testing.T) {
	task, calls := seccompOrderTaskWithFilter(t, true, seccompSkipFilter(t))
	// The filter denies -1. This precondition shows that a run of the filters
	// on -1 would return EPERM, so the case fails when the filters run.
	if got := task.evaluateSyscallFilters(-1, task.Arch().SyscallArgs(), 0); got != uint32(linux.SECCOMP_RET_ERRNO|seccompOrderEPERM) {
		t.Fatalf("filter result for -1 = %#x, want SECCOMP_RET_ERRNO with EPERM", got)
	}
	event := seccompOrderToEventStop(t, task)

	// The tracer sets the number to -1 and its return value, then resumes.
	seccompOrderSetNr(task, ^uintptr(0))
	task.Arch().SetReturn(seccompSkipMarker)
	seccompOrderResume(task)
	next := event.execute(task)
	if _, ok := next.(*runApp); !ok {
		t.Errorf("state = %T, want *runApp after the exit stop", next)
	}
	seccompOrderExpectReturnValue(t, task, seccompSkipMarker)
	for nr, n := range calls.counts {
		if n != 0 {
			t.Errorf("entry of system call %d ran %d times, want 0: the call is skipped", nr, n)
		}
	}
}
