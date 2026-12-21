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
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/metric"
)

// emulateVsyscall emulates the vsyscall sysno at addr, and it replaces
// doVsyscall. It adds these rules of Linux for a vsyscall with a seccomp filter:
//
//   - The tracer sees the number of the vsyscall in orig_rax at the
//     PTRACE_EVENT_SECCOMP stop. A vsyscall comes as an instruction fetch fault,
//     so orig_rax holds the number of an earlier system call before this
//     function sets it. rax holds -ENOSYS, as at the stop of a system call.
//   - The filters run again after that stop. See runVsyscallAfterEventStop.
//   - A call that the filters deny or that the tracer skips returns to its
//     caller. Otherwise the thread faults on the vsyscall page again, without
//     an end.
func (t *Task) emulateVsyscall(addr hostarch.Addr, sysno uintptr) taskRunState {
	metric.WeirdnessMetric.Increment(&metric.WeirdnessTypeVsyscallCount)
	t.Arch().Regs.Orig_rax = uint64(sysno)

	// Read the return address first, to make sure that the stack is valid.
	caller := t.Arch().Native(uintptr(0))
	if _, err := caller.CopyIn(t, hostarch.Addr(t.Arch().Stack())); err != nil {
		t.Debugf("vsyscall %d: error reading return address from stack: %v", sysno, err)
		t.forceSignal(linux.SIGSEGV, false /* unconditional */)
		t.SendSignal(SignalInfoPriv(linux.SIGSEGV))
		return (*runApp)(nil)
	}

	if t.seccomp.Load() != nil && !t.consumeSeccompRestartSyscallBypass(sysno) {
		t.Arch().SetReturn(uintptr(-ExtractErrno(linuxerr.ENOSYS, int(sysno))))
		if next, done := t.filterVsyscall(addr, sysno, t.Arch().Value(caller), false /* recheckAfterTrace */); done {
			return next
		}
	}
	return t.doVsyscallInvoke(sysno, t.Arch().SyscallArgs(), caller)
}

// filterVsyscall runs the seccomp filters of t for the vsyscall sysno at addr.
// caller is the return address. recheckAfterTrace has the meaning that it has
// in checkSeccompSyscall: SECCOMP_RET_TRACE then acts as SECCOMP_RET_ALLOW.
//
// It returns the next run state and true when the call must not run now. It
// returns false when the call may run.
func (t *Task) filterVsyscall(addr hostarch.Addr, sysno, caller uintptr, recheckAfterTrace bool) (taskRunState, bool) {
	switch r := t.checkSeccompSyscall(int32(sysno), t.Arch().SyscallArgs(), addr, recheckAfterTrace); r {
	case linux.SECCOMP_RET_ERRNO, linux.SECCOMP_RET_TRAP:
		t.Debugf("vsyscall %d, caller %x: denied by seccomp", sysno, caller)
		return t.returnFromVsyscall(caller), true
	case linux.SECCOMP_RET_ALLOW:
		return nil, false
	case linux.SECCOMP_RET_TRACE:
		t.Debugf("vsyscall %d, caller %x: stopping for PTRACE_EVENT_SECCOMP", sysno, caller)
		return &runVsyscallAfterEventStop{addr: addr, sysno: sysno, caller: caller}, true
	case linux.SECCOMP_RET_KILL_PROCESS:
		t.Debugf("vsyscall %d: killed by seccomp (process)", sysno)
		t.PrepareGroupExit(linux.WaitStatusTerminationSignal(linux.SIGSYS))
		return (*runExit)(nil), true
	case linux.SECCOMP_RET_KILL_THREAD:
		t.Debugf("vsyscall %d: killed by seccomp", sysno)
		t.PrepareExit(linux.WaitStatusTerminationSignal(linux.SIGSYS))
		return (*runExit)(nil), true
	default:
		panic(fmt.Sprintf("Unknown seccomp result %d", r))
	}
}

// returnFromVsyscall returns from a vsyscall that did not run to the return
// address caller. The result register already has its value.
func (t *Task) returnFromVsyscall(caller uintptr) taskRunState {
	t.Arch().SetIP(caller)
	t.Arch().SetStack(t.Arch().Stack() + uintptr(t.Arch().Width()))
	return (*runApp)(nil)
}

// runVsyscallAfterEventStop continues a vsyscall after its PTRACE_EVENT_SECCOMP
// stop. The tracer can change the arguments at that stop, and the filters have
// not seen them. Linux 4.8 and later run the filters again after this stop
// (seccomp(2)). The tracer can also skip the call with orig_rax -1.
// runVsyscallAfterPtraceEventSeccomp rejects every other change of the call.
//
// A checkpoint saves this state. runVsyscallAfterPtraceEventSeccomp has no saved
// form, so this state holds plain values and builds the other one at the end.
//
// +stateify savable
type runVsyscallAfterEventStop struct {
	// addr is the address of the vsyscall.
	addr hostarch.Addr

	// sysno is the number of the vsyscall.
	sysno uintptr

	// caller is the return address.
	caller uintptr
}

func (r *runVsyscallAfterEventStop) execute(t *Task) taskRunState {
	if !t.killed() && hostarch.Addr(t.Arch().IP()) == r.addr {
		switch sysno := t.Arch().SyscallNo(); {
		case int32(sysno) == -1:
			// The number of a system call has 32 bits, so a tracer can write -1
			// without the upper bits.
			return t.returnFromVsyscall(r.caller)
		case sysno == r.sysno:
			if next, done := t.filterVsyscall(r.addr, r.sysno, r.caller, true /* recheckAfterTrace */); done {
				return next
			}
		}
	}
	next := runVsyscallAfterPtraceEventSeccomp{addr: r.addr, sysno: r.sysno, caller: t.Arch().Native(r.caller)}
	return next.execute(t)
}
