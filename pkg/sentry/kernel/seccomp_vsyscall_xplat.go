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
)

// emulateVsyscall emulates the vsyscall sysno at addr, as doVsyscall does. It
// adds two rules of Linux for the PTRACE_EVENT_SECCOMP stop of a vsyscall:
//
//   - The tracer sees the number of the vsyscall in orig_rax. A vsyscall comes
//     as an instruction fetch fault, so orig_rax holds the number of an earlier
//     system call before this function sets it. rax holds -ENOSYS, as at the
//     stop of a system call.
//   - The filters run again after the stop. See recheckVsyscallSeccomp.
func (t *Task) emulateVsyscall(addr hostarch.Addr, sysno uintptr) taskRunState {
	t.Arch().Regs.Orig_rax = uint64(sysno)
	next := t.doVsyscall(addr, sysno)
	if stop, ok := next.(*runVsyscallAfterPtraceEventSeccomp); ok {
		t.Arch().SetReturn(uintptr(-ExtractErrno(linuxerr.ENOSYS, int(sysno))))
		return &runVsyscallAfterEventStop{addr: stop.addr, sysno: stop.sysno, caller: t.Arch().Value(stop.caller)}
	}
	return next
}

// runVsyscallAfterEventStop continues a vsyscall after its PTRACE_EVENT_SECCOMP
// stop. It runs the filters again before runVsyscallAfterPtraceEventSeccomp
// verifies the registers and runs the call.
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
	sameCall := t.Arch().SyscallNo() == r.sysno && hostarch.Addr(t.Arch().IP()) == r.addr
	if sameCall && !t.killed() {
		if next, done := t.recheckVsyscallSeccomp(r.addr, r.sysno, r.caller); done {
			return next
		}
	}
	next := runVsyscallAfterPtraceEventSeccomp{addr: r.addr, sysno: r.sysno, caller: t.Arch().Native(r.caller)}
	return next.execute(t)
}

// recheckVsyscallSeccomp runs the seccomp filters of t again after the
// PTRACE_EVENT_SECCOMP stop of the vsyscall sysno at addr. The tracer can
// change the arguments at that stop, and the filters have not seen them. Linux
// 4.8 and later run the filters again after this stop (seccomp(2)), and
// SECCOMP_RET_TRACE then acts as SECCOMP_RET_ALLOW.
//
// It returns the next run state and true when the filters deny the call or kill
// t. A denied call returns to the return address ret with the result of the
// filter, and it does not run. It returns false when the call may run.
func (t *Task) recheckVsyscallSeccomp(addr hostarch.Addr, sysno, ret uintptr) (taskRunState, bool) {
	if t.seccomp.Load() == nil {
		return nil, false
	}
	switch r := t.checkSeccompSyscall(int32(sysno), t.Arch().SyscallArgs(), addr, true /* recheckAfterTrace */); r {
	case linux.SECCOMP_RET_ERRNO, linux.SECCOMP_RET_TRAP:
		t.Debugf("vsyscall %d, caller %x: denied by seccomp after the event stop", sysno, ret)
		t.Arch().SetIP(ret)
		t.Arch().SetStack(t.Arch().Stack() + uintptr(t.Arch().Width()))
		return (*runApp)(nil), true
	case linux.SECCOMP_RET_ALLOW:
		return nil, false
	case linux.SECCOMP_RET_KILL_PROCESS:
		t.Debugf("vsyscall %d: killed by seccomp (process) after the event stop", sysno)
		t.PrepareGroupExit(linux.WaitStatusTerminationSignal(linux.SIGSYS))
		return (*runExit)(nil), true
	case linux.SECCOMP_RET_KILL_THREAD:
		t.Debugf("vsyscall %d: killed by seccomp after the event stop", sysno)
		t.PrepareExit(linux.WaitStatusTerminationSignal(linux.SIGSYS))
		return (*runExit)(nil), true
	default:
		panic(fmt.Sprintf("Unknown seccomp result %d", r))
	}
}
