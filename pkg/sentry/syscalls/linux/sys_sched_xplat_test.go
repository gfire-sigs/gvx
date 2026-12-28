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

package linux

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// schedNegative is the argument -1. A scheduler call reads it as a negative
// pid or a negative policy.
const schedNegative = ^uintptr(0)

// schedGuests lists the kernels of the scheduler tests.
var schedGuests = []struct {
	name    string
	android bool
}{
	{"android", true},
	{"other", false},
}

// schedCall runs the handler fn on the task of w with the arguments args. It
// returns the result and the error of fn. The sysno is the amd64 number. The
// handler reports it only when it emits an unimplemented event.
func schedCall(w *sxWorker, fn kernel.SyscallFn, sysno uintptr, args ...uintptr) (uintptr, error) {
	var a arch.SyscallArguments
	for i, v := range args {
		a[i] = arch.SyscallArgument{Value: v}
	}
	var res uintptr
	var err error
	w.run(func(task *kernel.Task) {
		res, _, err = fn(task, sysno, a)
	})
	return res, err
}

// checkSchedResult fails the test when a scheduler call differs from the wanted
// result or the wanted error.
func checkSchedResult(t *testing.T, what string, res uintptr, err error, wantRes uintptr, wantErr error) {
	t.Helper()
	if err != wantErr {
		t.Errorf("%s: err = %v, want %v", what, err, wantErr)
	}
	if res != wantRes {
		t.Errorf("%s: result = %d, want %d", what, res, wantRes)
	}
}

// putSchedParam writes a sched_param with priority to guest memory at addr.
func putSchedParam(t *testing.T, w *sxWorker, addr hostarch.Addr, priority int32) {
	t.Helper()
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(priority))
	w.put(t, addr, b[:])
}

// readSchedParam returns the priority of the sched_param at addr.
func readSchedParam(t *testing.T, w *sxWorker, addr hostarch.Addr) int32 {
	t.Helper()
	return int32(binary.LittleEndian.Uint32(w.get(t, addr, 4)))
}

// setRTPrioLimit sets RLIMIT_RTPRIO of the process of w to cur.
func setRTPrioLimit(w *sxWorker, cur uint64) {
	w.tg.Limits().SetUnchecked(limits.RealTimePriority, limits.Limit{Cur: cur, Max: cur})
}

// TestSchedPriorityMaxAllGuests checks the maximum priority of each policy in
// an Android guest and in another guest.
func TestSchedPriorityMaxAllGuests(t *testing.T) {
	cases := []struct {
		name    string
		policy  uintptr
		wantRes uintptr
		wantErr error
	}{
		{"fifo", linux.SCHED_FIFO, 99, nil},
		{"rr", linux.SCHED_RR, 99, nil},
		{"normal", linux.SCHED_NORMAL, 0, nil},
		{"batch", linux.SCHED_BATCH, 0, nil},
		{"idle", linux.SCHED_IDLE, 0, nil},
		{"deadline", linux.SCHED_DEADLINE, 0, nil},
		{"unknown", 4, 0, linuxerr.EINVAL},
		{"negative", schedNegative, 0, linuxerr.EINVAL},
	}
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					res, err := schedCall(f.a, schedGetPriorityMaxXplat, amd64SchedGetPriorityMax, tc.policy)
					checkSchedResult(t, "sched_get_priority_max", res, err, tc.wantRes, tc.wantErr)
				})
			}
		})
	}
}

// TestSchedPriorityMinAllGuests checks the minimum priority of each policy in
// an Android guest and in another guest.
func TestSchedPriorityMinAllGuests(t *testing.T) {
	cases := []struct {
		name    string
		policy  uintptr
		wantRes uintptr
		wantErr error
	}{
		{"fifo", linux.SCHED_FIFO, 1, nil},
		{"rr", linux.SCHED_RR, 1, nil},
		{"normal", linux.SCHED_NORMAL, 0, nil},
		{"batch", linux.SCHED_BATCH, 0, nil},
		{"idle", linux.SCHED_IDLE, 0, nil},
		{"deadline", linux.SCHED_DEADLINE, 0, nil},
		{"unknown", 4, 0, linuxerr.EINVAL},
		{"negative", schedNegative, 0, linuxerr.EINVAL},
	}
	for _, g := range schedGuests {
		t.Run(g.name, func(t *testing.T) {
			f := newSxFixture(t, g.android)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					res, err := schedCall(f.a, schedGetPriorityMinXplat, amd64SchedGetPriorityMin, tc.policy)
					checkSchedResult(t, "sched_get_priority_min", res, err, tc.wantRes, tc.wantErr)
				})
			}
		})
	}
}

// TestSchedSetschedulerRTAndroid checks that an Android guest stores SCHED_FIFO
// and SCHED_RR, with or without SCHED_RESET_ON_FORK.
func TestSchedSetschedulerRTAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	out := f.a.scratch + 64
	cases := []struct {
		name   string
		policy uintptr
		want   uintptr
	}{
		{"fifo", linux.SCHED_FIFO, linux.SCHED_FIFO},
		{"rr", linux.SCHED_RR, linux.SCHED_RR},
		{"fifo with reset", linux.SCHED_FIFO | linux.SCHED_RESET_ON_FORK, linux.SCHED_FIFO},
		{"rr with reset", linux.SCHED_RR | linux.SCHED_RESET_ON_FORK, linux.SCHED_RR},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			putSchedParam(t, f.a, f.a.scratch, 50)
			res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, tc.policy, uintptr(f.a.scratch))
			checkSchedResult(t, "sched_setscheduler", res, err, 0, nil)

			res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
			checkSchedResult(t, "sched_getscheduler", res, err, tc.want, nil)

			res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
			checkSchedResult(t, "sched_getparam", res, err, 0, nil)
			if got := readSchedParam(t, f.a, out); got != 50 {
				t.Errorf("sched_getparam priority = %d, want 50", got)
			}
		})
	}
	res, err := schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, 0)
	checkSchedResult(t, "sched_getparam with null param", res, err, 0, linuxerr.EINVAL)
}

// TestSchedSetschedulerRTErrorsAndroid checks the errors of a real-time policy
// in an Android guest, and that a refused call stores no entry.
func TestSchedSetschedulerRTErrorsAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	cases := []struct {
		name     string
		pid      uintptr
		policy   uintptr
		priority int32
		wantErr  error
	}{
		{"negative pid", schedNegative, linux.SCHED_FIFO, 50, linuxerr.EINVAL},
		{"negative policy", 0, schedNegative, 50, linuxerr.EINVAL},
		{"unknown pid", 99999, linux.SCHED_FIFO, 50, linuxerr.ESRCH},
		{"priority zero", 0, linux.SCHED_FIFO, 0, linuxerr.EINVAL},
		{"priority above max", 0, linux.SCHED_RR, 100, linuxerr.EINVAL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			putSchedParam(t, f.a, f.a.scratch, tc.priority)
			res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, tc.pid, tc.policy, uintptr(f.a.scratch))
			checkSchedResult(t, "sched_setscheduler", res, err, 0, tc.wantErr)

			res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
			checkSchedResult(t, "sched_getscheduler after refusal", res, err, linux.SCHED_NORMAL, nil)
		})
	}
}

// TestSchedSetschedulerRTOtherGuest checks that another guest keeps the
// upstream result for a real-time policy: EINVAL.
func TestSchedSetschedulerRTOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	putSchedParam(t, f.a, f.a.scratch, 50)
	for _, policy := range []uintptr{linux.SCHED_FIFO, linux.SCHED_RR, linux.SCHED_FIFO | linux.SCHED_RESET_ON_FORK} {
		res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, policy, uintptr(f.a.scratch))
		checkSchedResult(t, "sched_setscheduler real-time", res, err, 0, linuxerr.EINVAL)
	}
	res, err := schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "sched_getscheduler", res, err, linux.SCHED_NORMAL, nil)
}

// TestSchedSetschedulerRTPermissionAndroid checks EPERM for a caller without
// CAP_SYS_NICE and with RLIMIT_RTPRIO 0. It also checks the target rule of
// canSetTaskNice, and that root may set a task of another user.
func TestSchedSetschedulerRTPermissionAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	u := f.newUserWorker(t, 1000)
	setRTPrioLimit(u, 0)

	putSchedParam(t, u, u.scratch, 50)
	res, err := schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "user on itself", res, err, 0, linuxerr.EPERM)

	putSchedParam(t, u, u.scratch, 50)
	res, err = schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, uintptr(f.a.task.ThreadID()), linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "user on root worker", res, err, 0, linuxerr.EPERM)

	putSchedParam(t, f.a, f.a.scratch, 50)
	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, uintptr(u.task.ThreadID()), linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "root on user worker", res, err, 0, nil)
}

// TestSchedSetschedulerRTPrioLimitAndroid checks that RLIMIT_RTPRIO allows a
// priority without CAP_SYS_NICE, and that the limit of the target counts.
func TestSchedSetschedulerRTPrioLimitAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	u := f.newUserWorker(t, 1000)
	setRTPrioLimit(u, 50)
	out := u.scratch + 64

	putSchedParam(t, u, u.scratch, 50)
	res, err := schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "priority at the limit", res, err, 0, nil)

	putSchedParam(t, u, u.scratch, 51)
	res, err = schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "priority above the limit", res, err, 0, linuxerr.EPERM)

	res, err = schedCall(u, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "sched_getparam after refusal", res, err, 0, nil)
	if got := readSchedParam(t, u, out); got != 50 {
		t.Errorf("priority after refusal = %d, want 50", got)
	}

	v := f.newUserWorker(t, 1000)
	setRTPrioLimit(v, 0)
	putSchedParam(t, u, u.scratch, 50)
	res, err = schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, uintptr(v.task.ThreadID()), linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "limit of the target", res, err, 0, linuxerr.EPERM)

	putSchedParam(t, f.a, f.a.scratch, 99)
	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, uintptr(v.task.ThreadID()), linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "root ignores the limit of the target", res, err, 0, nil)
}

// TestSchedSetschedulerOtherPolicyAndroid checks that an Android guest removes
// the entry of a task when it sets another policy, and that a refused call
// keeps the entry.
func TestSchedSetschedulerOtherPolicyAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	out := f.a.scratch + 64

	putSchedParam(t, f.a, f.a.scratch, 50)
	res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "set fifo", res, err, 0, nil)

	putSchedParam(t, f.a, f.a.scratch, 0)
	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_NORMAL|linux.SCHED_RESET_ON_FORK, uintptr(f.a.scratch))
	checkSchedResult(t, "set normal with reset flag", res, err, 0, nil)

	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "sched_getscheduler after normal", res, err, linux.SCHED_NORMAL, nil)
	res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "sched_getparam after normal", res, err, 0, nil)
	if got := readSchedParam(t, f.a, out); got != 0 {
		t.Errorf("priority after normal = %d, want 0", got)
	}

	putSchedParam(t, f.a, f.a.scratch, 0)
	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_BATCH, uintptr(f.a.scratch))
	checkSchedResult(t, "set batch", res, err, 0, nil)
	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "sched_getscheduler after batch", res, err, linux.SCHED_BATCH, nil)

	u := f.newUserWorker(t, 1000)
	setRTPrioLimit(u, 50)
	putSchedParam(t, u, u.scratch, 50)
	res, err = schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "user set fifo", res, err, 0, nil)

	o := f.newUserWorker(t, 2000)
	putSchedParam(t, o, o.scratch, 0)
	res, err = schedCall(o, schedSetschedulerXplat, amd64SchedSetscheduler, uintptr(u.task.ThreadID()), linux.SCHED_NORMAL, uintptr(o.scratch))
	checkSchedResult(t, "refused set normal", res, err, 0, linuxerr.EPERM)
	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, uintptr(u.task.ThreadID()))
	checkSchedResult(t, "entry kept after refusal", res, err, linux.SCHED_FIFO, nil)
}

// TestSchedSetschedulerOtherPolicyOtherGuest checks that another guest passes
// SCHED_RESET_ON_FORK to the upstream handler, which refuses it.
func TestSchedSetschedulerOtherPolicyOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	putSchedParam(t, f.a, f.a.scratch, 0)

	res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_NORMAL|linux.SCHED_RESET_ON_FORK, uintptr(f.a.scratch))
	checkSchedResult(t, "set normal with reset flag", res, err, 0, linuxerr.EINVAL)

	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_NORMAL, uintptr(f.a.scratch))
	checkSchedResult(t, "set normal", res, err, 0, nil)
}

// TestSchedSetparamAndroid checks that sched_setparam changes a task with an
// entry, and that the upstream handler answers a task without one.
func TestSchedSetparamAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	out := f.a.scratch + 64

	// Root has CAP_SYS_NICE, so the upstream handler answers ENOSYS.
	putSchedParam(t, f.a, f.a.scratch, 40)
	res, err := schedCall(f.a, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(f.a.scratch))
	checkSchedResult(t, "sched_setparam without entry", res, err, 0, linuxerr.ENOSYS)

	putSchedParam(t, f.a, f.a.scratch, 40)
	res, err = schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "set fifo", res, err, 0, nil)

	putSchedParam(t, f.a, f.a.scratch, 60)
	res, err = schedCall(f.a, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(f.a.scratch))
	checkSchedResult(t, "sched_setparam with entry", res, err, 0, nil)
	res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "sched_getparam after setparam", res, err, 0, nil)
	if got := readSchedParam(t, f.a, out); got != 60 {
		t.Errorf("priority after setparam = %d, want 60", got)
	}

	for _, priority := range []int32{0, 100} {
		putSchedParam(t, f.a, f.a.scratch, priority)
		res, err = schedCall(f.a, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(f.a.scratch))
		checkSchedResult(t, "sched_setparam out of range", res, err, 0, linuxerr.EINVAL)
	}
	res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "sched_getparam after refusal", res, err, 0, nil)
	if got := readSchedParam(t, f.a, out); got != 60 {
		t.Errorf("priority after refusal = %d, want 60", got)
	}
}

// TestSchedSetparamUnprivilegedAndroid checks the capability and the limit
// rules of sched_setparam for a task with an entry.
func TestSchedSetparamUnprivilegedAndroid(t *testing.T) {
	f := newSxFixture(t, true)
	u := f.newUserWorker(t, 1000)
	out := u.scratch + 64

	// Without an entry, the upstream handler answers EPERM for a caller
	// without CAP_SYS_NICE.
	putSchedParam(t, u, u.scratch, 50)
	res, err := schedCall(u, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(u.scratch))
	checkSchedResult(t, "sched_setparam without entry", res, err, 0, linuxerr.EPERM)

	setRTPrioLimit(u, 50)
	putSchedParam(t, u, u.scratch, 50)
	res, err = schedCall(u, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(u.scratch))
	checkSchedResult(t, "set fifo at the limit", res, err, 0, nil)

	putSchedParam(t, u, u.scratch, 60)
	res, err = schedCall(u, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(u.scratch))
	checkSchedResult(t, "sched_setparam above the limit", res, err, 0, linuxerr.EPERM)

	putSchedParam(t, u, u.scratch, 40)
	res, err = schedCall(u, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(u.scratch))
	checkSchedResult(t, "sched_setparam below the limit", res, err, 0, nil)
	res, err = schedCall(u, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "sched_getparam", res, err, 0, nil)
	if got := readSchedParam(t, u, out); got != 40 {
		t.Errorf("priority = %d, want 40", got)
	}
}

// TestSchedSetparamOtherGuest checks that another guest keeps the upstream
// result of sched_setparam.
func TestSchedSetparamOtherGuest(t *testing.T) {
	f := newSxFixture(t, false)
	putSchedParam(t, f.a, f.a.scratch, 40)
	res, err := schedCall(f.a, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(f.a.scratch))
	checkSchedResult(t, "root", res, err, 0, linuxerr.ENOSYS)

	u := f.newUserWorker(t, 1000)
	putSchedParam(t, u, u.scratch, 40)
	res, err = schedCall(u, schedSetparamXplat, amd64SchedSetparam, 0, uintptr(u.scratch))
	checkSchedResult(t, "user", res, err, 0, linuxerr.EPERM)
}

// TestSchedNewProcessHasNoEntry checks that a new process has no real-time
// entry, while the entry of another process stays in place.
func TestSchedNewProcessHasNoEntry(t *testing.T) {
	f := newSxFixture(t, true)
	putSchedParam(t, f.a, f.a.scratch, 50)
	res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "set fifo", res, err, 0, nil)

	n := f.newWorker(t)
	out := n.scratch + 64
	res, err = schedCall(n, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "new process sched_getscheduler", res, err, linux.SCHED_NORMAL, nil)
	res, err = schedCall(n, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(out))
	checkSchedResult(t, "new process sched_getparam", res, err, 0, nil)
	if got := readSchedParam(t, n, out); got != 0 {
		t.Errorf("new process priority = %d, want 0", got)
	}

	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "first process sched_getscheduler", res, err, linux.SCHED_FIFO, nil)
}

// TestSchedTwoSandboxes checks that an Android guest and another guest in one
// process keep their own real-time entries.
func TestSchedTwoSandboxes(t *testing.T) {
	android := newSxFixture(t, true)
	other := newSxFixture(t, false)

	putSchedParam(t, android.a, android.a.scratch, 50)
	res, err := schedCall(android.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(android.a.scratch))
	checkSchedResult(t, "android set fifo", res, err, 0, nil)

	putSchedParam(t, other.a, other.a.scratch, 50)
	res, err = schedCall(other.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(other.a.scratch))
	checkSchedResult(t, "other set fifo", res, err, 0, linuxerr.EINVAL)

	res, err = schedCall(other.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "other sched_getscheduler", res, err, linux.SCHED_NORMAL, nil)
	res, err = schedCall(android.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "android sched_getscheduler", res, err, linux.SCHED_FIFO, nil)
}

// TestSchedCloneInheritance checks that Task.Clone inherits scheduling policy,
// I/O priority, and NUMA memory policy for both process forks and threads.
func TestSchedCloneInheritance(t *testing.T) {
	const wantIOPrio = 2<<13 | 3
	cases := []struct {
		name string
		args linux.CloneArgs
	}{
		{"fork", linux.CloneArgs{ExitSignal: uint64(linux.SIGCHLD)}},
		{"thread", linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSxFixture(t, false)
			var (
				childTID  kernel.ThreadID
				child     *kernel.Task
				cloneErr  error
				gotSched  uint
				gotIOPrio int
				gotPolicy linux.NumaPolicy
				gotMask   uint64
			)
			f.a.run(func(task *kernel.Task) {
				task.SetScheduler(linux.SCHED_BATCH)
				task.SetIOPrio(wantIOPrio)
				task.SetNumaPolicy(linux.MPOL_BIND, 1)
				args := tc.args
				childTID, _, cloneErr = task.Clone(&args)
				if cloneErr != nil {
					return
				}
				child = task.PIDNamespace().TaskWithID(childTID)
				if child != nil {
					gotSched = child.GetScheduler()
					gotIOPrio = child.GetIOPrio()
					gotPolicy, gotMask = child.NumaPolicy()
				}
			})
			if cloneErr != nil {
				t.Fatalf("Clone(%s): %v", tc.name, cloneErr)
			}
			if child == nil {
				t.Fatalf("child tid %d not found in PIDNamespace", childTID)
			}
			if gotSched != linux.SCHED_BATCH {
				t.Errorf("child scheduler = %d, want %d", gotSched, linux.SCHED_BATCH)
			}
			if gotIOPrio != wantIOPrio {
				t.Errorf("child ioprio = %#x, want %#x", gotIOPrio, wantIOPrio)
			}
			if gotPolicy != linux.MPOL_BIND || gotMask != 1 {
				t.Errorf("child NumaPolicy = (%d, %#x), want (%d, 0x1)", gotPolicy, gotMask, linux.MPOL_BIND)
			}
			res, err := schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, uintptr(childTID))
			checkSchedResult(t, "child sched_getscheduler", res, err, linux.SCHED_BATCH, nil)
		})
	}
}

// TestSchedCloneRTAndroidNoStalePolicy checks that switching an Android task
// from SCHED_BATCH to SCHED_FIFO clears the upstream scheduler field so cloned
// children start in SCHED_NORMAL rather than inheriting stale SCHED_BATCH.
func TestSchedCloneRTAndroidNoStalePolicy(t *testing.T) {
	f := newSxFixture(t, true)
	f.a.run(func(task *kernel.Task) {
		task.SetScheduler(linux.SCHED_BATCH)
	})

	putSchedParam(t, f.a, f.a.scratch, 50)
	res, err := schedCall(f.a, schedSetschedulerXplat, amd64SchedSetscheduler, 0, linux.SCHED_FIFO, uintptr(f.a.scratch))
	checkSchedResult(t, "set fifo", res, err, 0, nil)

	var (
		childTID kernel.ThreadID
		cloneErr error
	)
	f.a.run(func(task *kernel.Task) {
		args := linux.CloneArgs{ExitSignal: uint64(linux.SIGCHLD)}
		childTID, _, cloneErr = task.Clone(&args)
	})
	if cloneErr != nil {
		t.Fatalf("Clone: %v", cloneErr)
	}

	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, uintptr(childTID))
	checkSchedResult(t, "child sched_getscheduler", res, err, linux.SCHED_NORMAL, nil)

	putSchedParam(t, f.a, f.a.scratch, 99)
	res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, uintptr(childTID), uintptr(f.a.scratch))
	checkSchedResult(t, "child sched_getparam", res, err, 0, nil)
	if got := readSchedParam(t, f.a, f.a.scratch); got != 0 {
		t.Errorf("child priority = %d, want 0", got)
	}

	res, err = schedCall(f.a, schedGetschedulerXplat, amd64SchedGetscheduler, 0)
	checkSchedResult(t, "parent sched_getscheduler", res, err, linux.SCHED_FIFO, nil)
	putSchedParam(t, f.a, f.a.scratch, 0)
	res, err = schedCall(f.a, schedGetparamXplat, amd64SchedGetparam, 0, uintptr(f.a.scratch))
	checkSchedResult(t, "parent sched_getparam", res, err, 0, nil)
	if got := readSchedParam(t, f.a, f.a.scratch); got != 50 {
		t.Errorf("parent priority = %d, want 50", got)
	}
}
