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

package kernel

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// refusingDomain is a Landlock domain that may trace no other domain.
type refusingDomain struct{}

// CanPtrace implements auth.LandlockDomain.CanPtrace.
func (refusingDomain) CanPtrace(auth.LandlockDomain) bool { return false }

// workerTestContext is a context without a task that works for the thread of id.
type workerTestContext struct {
	context.Context
	id    ThreadIdentity
	creds *auth.Credentials
}

// Value implements context.Context.Value.
func (c *workerTestContext) Value(key any) any {
	switch key {
	case CtxThreadIdentity:
		return c.id
	case CtxThreadGroup:
		return c.id.task.tg
	case auth.CtxCredentials:
		return c.creds
	default:
		return c.Context.Value(key)
	}
}

// TestLandlockTaskAccessEndsAtExec verifies that a worker with a Landlock domain
// may access its own thread group only until that group calls execve. The thread
// group in the context stays the same.
func TestLandlockTaskAccessEndsAtExec(t *testing.T) {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	target := &Task{tg: &ThreadGroup{}}
	target.creds.Store(creds)
	restricted := creds.Fork()
	restricted.LandlockDomain = refusingDomain{}
	ctx := &workerTestContext{Context: context.Background(), id: target.ThreadIdentity(), creds: restricted}
	if err := CheckLandlockTaskAccess(ctx, target); err != nil {
		t.Errorf("access to the own thread group before execve: err = %v, want nil", err)
	}
	target.tg.execGen.Add(1)
	if err := CheckLandlockTaskAccess(ctx, target); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("access to the own thread group after execve: err = %v, want EACCES", err)
	}
}

// TestExecEndsThreadIdentity runs the execve step of a thread that does not
// lead its group. Every identity taken before must end before the pre-exec
// hooks run, which is before execve changes the credentials, the descriptor
// table, or the MemoryManager. The identity of another group stays valid.
func TestExecEndsThreadIdentity(t *testing.T) {
	ts := &TaskSet{}
	pidns := &PIDNamespace{owner: ts}
	tg := &ThreadGroup{
		pidns:                   pidns,
		execveCredsMutexLocked:  true,
		execveCredsMutexWaiters: make(map[*Task]struct{}),
	}
	otherTG := &ThreadGroup{pidns: pidns}
	leader, other := &Task{tg: tg}, &Task{tg: otherTG}
	// A pending SIGKILL ends the step before it needs a real image.
	execing := &Task{
		tg:                    tg,
		execveCredsMutexOwner: tg,
		runState:              &runExecveAfterSiblingExitStop{image: &TaskImage{}},
	}
	execing.fsContext.Store(&FSContext{preventSharing: true})
	execing.pendingSignals.pendingSet.Store(uint64(linux.SignalSetOf(linux.SIGKILL)))
	tg.leader, tg.execing = leader, execing
	pidns.tgids = map[*ThreadGroup]ThreadID{tg: 1, otherTG: 2}
	pidns.tids = map[*Task]ThreadID{leader: 1, other: 2, execing: 3}

	ids := map[string]ThreadIdentity{"leader": leader.ThreadIdentity(), "execing": execing.ThreadIdentity()}
	otherID := other.ThreadIdentity()
	check := func(when string, want bool) {
		t.Helper()
		for name, id := range ids {
			if got := id.InThreadGroupOf(leader); got != want {
				t.Errorf("%s: InThreadGroupOf of the %s thread = %t, want %t", when, name, got, want)
			}
			if tgid, tid := id.IDsIn(pidns); (tgid != 0) != want || (tid != 0) != want {
				t.Errorf("%s: IDsIn of the %s thread = (%d, %d), want valid IDs: %t", when, name, tgid, tid, want)
			}
			if got := id.SetNameOf(leader, name); got != want {
				t.Errorf("%s: SetNameOf of the %s thread = %t, want %t", when, name, got, want)
			}
			if !id.Ok() {
				t.Errorf("%s: Ok of the %s thread = false, want true", when, name)
			}
		}
		if !otherID.InThreadGroupOf(other) || otherID.InThreadGroupOf(leader) {
			t.Errorf("%s: the identity of the other group changed", when)
		}
	}
	check("before execve", true)
	hookRan := false
	t.Cleanup(RegisterTaskPreExecHook(func(got *Task) {
		if got == execing {
			hookRan = true
			check("in the pre-exec hook", false)
		}
	}))
	execing.executeRunState()
	if !hookRan {
		t.Fatal("the pre-exec hook did not run")
	}
	check("after execve", false)
	if !execing.ThreadIdentity().InThreadGroupOf(execing) {
		t.Error("an identity taken after execve does not match its group")
	}
}

// TestThreadIdentityLivenessSurvivesRestore restores a group whose counter
// starts at zero again. A live identity stays live, and an ended one stays
// ended after any further execve.
func TestThreadIdentityLivenessSurvivesRestore(t *testing.T) {
	saved := &ThreadGroup{}
	saved.execGen.Store(2)
	task := &Task{tg: saved}
	live, ended := task.ThreadIdentity(), ThreadIdentity{task: task, execGen: 1}
	liveValue, endedValue := live.saveExecGen(), ended.saveExecGen()

	task.tg = &ThreadGroup{}
	live.loadExecGen(t.Context(), liveValue)
	ended.loadExecGen(t.Context(), endedValue)
	if !live.InThreadGroupOf(task) {
		t.Error("a live identity ended at the restore")
	}
	for execs := range 3 {
		if ended.InThreadGroupOf(task) {
			t.Errorf("an ended identity matches after %d further execve calls", execs)
		}
		task.tg.execGen.Add(1)
	}
	if live.InThreadGroupOf(task) {
		t.Error("a restored identity did not end at the next execve")
	}
}
