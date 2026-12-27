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
	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// An Android guest gets the real-time policies SCHED_FIFO and SCHED_RR. The
// calls store the policy and the priority of each task in rtPolicies. The
// Sentry does not read them to schedule a task, so a task runs the same way
// with or without an entry. A new thread has no entry, so it has the upstream
// policy. Every guest gets the priority limits of sched_get_priority_max and
// sched_get_priority_min.

const (
	// schedRTPrioMin and schedRTPrioMax bound the priority of SCHED_FIFO and
	// SCHED_RR.
	schedRTPrioMin = 1
	schedRTPrioMax = 99
)

// rtPolicy is the real-time state of a task that an Android guest set.
type rtPolicy struct {
	policy   uint32
	priority int32
}

// rtPolicies maps each task with a real-time entry to its state. The key is a
// task, and a task belongs to one kernel, so no sandbox reads another entry.
var rtPolicies weakmap.Map[kernel.Task, rtPolicy]

// schedHandlers holds the upstream handler of one scheduler call for each table.
type schedHandlers struct {
	amd64 kernel.SyscallFn
	arm64 kernel.SyscallFn
}

// handler returns the upstream handler for the table of t.
func (h schedHandlers) handler(t *kernel.Task) kernel.SyscallFn {
	if t.SyscallTable().Arch == arch.ARM64 {
		return h.arm64
	}
	return h.amd64
}

// The upstream handlers are saved before replaceSyscallFn changes the tables.
// The sched_setparam entries have no named function, so their Fn values are
// saved from the tables.
var (
	upstreamSchedSetparam     = schedHandlers{AMD64.Table[amd64SchedSetparam].Fn, ARM64.Table[arm64SchedSetparam].Fn}
	upstreamSchedGetparam     = schedHandlers{AMD64.Table[amd64SchedGetparam].Fn, ARM64.Table[arm64SchedGetparam].Fn}
	upstreamSchedSetscheduler = schedHandlers{AMD64.Table[amd64SchedSetscheduler].Fn, ARM64.Table[arm64SchedSetscheduler].Fn}
	upstreamSchedGetscheduler = schedHandlers{AMD64.Table[amd64SchedGetscheduler].Fn, ARM64.Table[arm64SchedGetscheduler].Fn}
)

// schedTarget returns the task that a scheduler call names with pid. Pid 0
// names the caller. It returns nil when pid is negative or names no task.
func schedTarget(t *kernel.Task, pid kernel.ThreadID) *kernel.Task {
	switch {
	case pid < 0:
		return nil
	case pid == 0:
		return t
	default:
		return t.PIDNamespace().TaskWithID(pid)
	}
}

// rtEntry returns the task that pid names and its stored state. It reports
// false when pid names no task or when that task has no entry.
func rtEntry(t *kernel.Task, pid kernel.ThreadID) (*kernel.Task, rtPolicy, bool) {
	task := schedTarget(t, pid)
	if task == nil {
		return nil, rtPolicy{}, false
	}
	rp, ok := rtPolicies.Load(task)
	return task, rp, ok
}

// setRealTimePriority reads the priority in the sched_param at param, checks
// it, and stores the policy and the priority of task. The caller needs the
// right to change task. The priority needs CAP_SYS_NICE of the caller, or an
// RLIMIT_RTPRIO of task that is at least the priority.
func setRealTimePriority(t, task *kernel.Task, policy uint32, param hostarch.Addr) error {
	if task != t && !canSetTaskNice(t, task) {
		return linuxerr.EPERM
	}
	var r SchedParam
	if _, err := r.CopyIn(t, param); err != nil {
		return linuxerr.EINVAL
	}
	if r.schedPriority < schedRTPrioMin || r.schedPriority > schedRTPrioMax {
		return linuxerr.EINVAL
	}
	rtprio := task.ThreadGroup().Limits().Get(limits.RealTimePriority).Cur
	if !t.HasRootCapability(linux.CAP_SYS_NICE) && rtprio < uint64(r.schedPriority) {
		return linuxerr.EPERM
	}
	task.SetScheduler(linux.SCHED_NORMAL)
	rtPolicies.Store(task, rtPolicy{policy: policy, priority: r.schedPriority})
	return nil
}

// schedGetPriorityMaxXplat implements sched_get_priority_max(2) for all guests.
func schedGetPriorityMaxXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	switch args[0].Int() {
	case linux.SCHED_FIFO, linux.SCHED_RR:
		return schedRTPrioMax, nil, nil
	case linux.SCHED_NORMAL, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE:
		return 0, nil, nil
	default:
		return 0, nil, linuxerr.EINVAL
	}
}

// schedGetPriorityMinXplat implements sched_get_priority_min(2) for all guests.
func schedGetPriorityMinXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	switch args[0].Int() {
	case linux.SCHED_FIFO, linux.SCHED_RR:
		return schedRTPrioMin, nil, nil
	case linux.SCHED_NORMAL, linux.SCHED_BATCH, linux.SCHED_IDLE, linux.SCHED_DEADLINE:
		return 0, nil, nil
	default:
		return 0, nil, linuxerr.EINVAL
	}
}

// schedSetschedulerXplat implements sched_setscheduler(2). An Android guest
// stores SCHED_FIFO and SCHED_RR. For another policy, it removes the entry of
// the task and calls the upstream handler without SCHED_RESET_ON_FORK. It keeps
// the entry when the upstream handler refuses the call.
func schedSetschedulerXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	upstream := upstreamSchedSetscheduler.handler(t)
	if !t.Kernel().AndroidGuest() {
		return upstream(t, sysno, args)
	}
	pid := kernel.ThreadID(args[0].Int())
	uPolicy := args[1].Int()
	if pid < 0 || uPolicy < 0 {
		return 0, nil, linuxerr.EINVAL
	}
	policy := uint32(uPolicy) &^ linux.SCHED_RESET_ON_FORK
	task := schedTarget(t, pid)
	if policy == linux.SCHED_FIFO || policy == linux.SCHED_RR {
		if task == nil {
			return 0, nil, linuxerr.ESRCH
		}
		return 0, nil, setRealTimePriority(t, task, policy, args[2].Pointer())
	}
	masked := args
	masked[1] = arch.SyscallArgument{Value: uintptr(policy)}
	res, ctl, err := upstream(t, sysno, masked)
	if err == nil {
		rtPolicies.Delete(task)
	}
	return res, ctl, err
}

// schedGetschedulerXplat implements sched_getscheduler(2). A task with an entry
// reports the stored policy. Any other task gets the upstream result.
func schedGetschedulerXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if _, rp, ok := rtEntry(t, kernel.ThreadID(args[0].Int())); ok {
		return uintptr(rp.policy), nil, nil
	}
	return upstreamSchedGetscheduler.handler(t)(t, sysno, args)
}

// schedGetparamXplat implements sched_getparam(2). A task with an entry reports
// the stored priority. Any other task gets the upstream result.
func schedGetparamXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	_, rp, ok := rtEntry(t, kernel.ThreadID(args[0].Int()))
	if !ok {
		return upstreamSchedGetparam.handler(t)(t, sysno, args)
	}
	param := args[1].Pointer()
	if param == 0 {
		return 0, nil, linuxerr.EINVAL
	}
	r := SchedParam{schedPriority: rp.priority}
	if _, err := r.CopyOut(t, param); err != nil {
		return 0, nil, err
	}
	return 0, nil, nil
}

// schedSetparamXplat implements sched_setparam(2). An Android guest changes the
// priority of a task with an entry. Any other task gets the upstream result.
func schedSetparamXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	task, rp, ok := rtEntry(t, kernel.ThreadID(args[0].Int()))
	if !ok || !t.Kernel().AndroidGuest() {
		return upstreamSchedSetparam.handler(t)(t, sysno, args)
	}
	return 0, nil, setRealTimePriority(t, task, rp.policy, args[1].Pointer())
}
