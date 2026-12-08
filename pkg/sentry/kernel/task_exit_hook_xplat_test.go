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
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// TestTaskExecHookDoesNotFireOnKilledExecve verifies that executeRunState
// skips registered exec hooks when runExecveAfterSiblingExitStop takes the
// killed path and returns (*runInterrupt)(nil) instead of (*runSyscallExit)(nil).
// Pre-exec hooks run once before that state executes, whether or not the exec
// then commits.
func TestTaskExecHookDoesNotFireOnKilledExecve(t *testing.T) {
	savedHooks := append([]TaskHook(nil), taskExecHooks...)
	savedPreHooks := append([]TaskHook(nil), taskPreExecHooks...)
	t.Cleanup(func() {
		taskExecHooks = savedHooks
		taskPreExecHooks = savedPreHooks
	})

	var hookCalls, preHookCalls atomic.Int32
	taskExecHooks = []TaskHook{
		func(*Task) {
			hookCalls.Add(1)
		},
	}
	taskPreExecHooks = []TaskHook{
		func(*Task) {
			preHookCalls.Add(1)
		},
	}

	ts := &TaskSet{}
	pidns := &PIDNamespace{owner: ts}
	tg := &ThreadGroup{
		pidns:                   pidns,
		execveCredsMutexLocked:  true,
		execveCredsMutexWaiters: make(map[*Task]struct{}),
	}
	fsCtx := &FSContext{preventSharing: true}

	task := &Task{
		tg:                    tg,
		execveCredsMutexOwner: tg,
		runState: &runExecveAfterSiblingExitStop{
			image: &TaskImage{},
		},
	}
	task.fsContext.Store(fsCtx)
	task.tg.execing = task
	task.pendingSignals.pendingSet.Store(uint64(linux.SignalSetOf(linux.SIGKILL)))

	task.executeRunState()

	if _, ok := task.runState.(*runInterrupt); !ok {
		t.Fatalf("runState after killed execve = %T, want *runInterrupt", task.runState)
	}
	if got := hookCalls.Load(); got != 0 {
		t.Fatalf("exec hook fired %d time(s) on killed execve path, want 0", got)
	}
	if got := preHookCalls.Load(); got != 1 {
		t.Fatalf("pre-exec hook fired %d time(s), want 1", got)
	}
}

// stepState is a taskRunState whose execute returns next.
type stepState struct {
	next taskRunState
}

func (s *stepState) execute(*Task) taskRunState { return s.next }

// TestTaskHooksIgnoreOtherStatesAndRunExitOnce verifies that executeRunState
// runs no pre-exec or exec hook for a state other than
// runExecveAfterSiblingExitStop, even when that state returns
// *runSyscallExit, and runs exit hooks once, on the step that returns nil.
func TestTaskHooksIgnoreOtherStatesAndRunExitOnce(t *testing.T) {
	savedExec := append([]TaskHook(nil), taskExecHooks...)
	savedPre := append([]TaskHook(nil), taskPreExecHooks...)
	savedExit := append([]TaskHook(nil), taskExitHooks...)
	t.Cleanup(func() {
		taskExecHooks = savedExec
		taskPreExecHooks = savedPre
		taskExitHooks = savedExit
	})

	var execCalls, preCalls, exitCalls atomic.Int32
	taskExecHooks = []TaskHook{func(*Task) { execCalls.Add(1) }}
	taskPreExecHooks = []TaskHook{func(*Task) { preCalls.Add(1) }}
	var exited *Task
	taskExitHooks = []TaskHook{func(task *Task) {
		exitCalls.Add(1)
		exited = task
	}}

	task := &Task{runState: &stepState{next: (*runSyscallExit)(nil)}}
	task.executeRunState()
	if execCalls.Load() != 0 || preCalls.Load() != 0 || exitCalls.Load() != 0 {
		t.Fatalf("hooks after a non-exec step = (exec %d, pre-exec %d, exit %d), want none",
			execCalls.Load(), preCalls.Load(), exitCalls.Load())
	}

	task.runState = &stepState{next: &stepState{}}
	task.executeRunState()
	if exitCalls.Load() != 0 {
		t.Fatalf("exit hooks ran %d time(s) while the run state is non-nil, want 0", exitCalls.Load())
	}
	task.executeRunState()
	if got := exitCalls.Load(); got != 1 || exited != task {
		t.Fatalf("exit hooks ran %d time(s) for %p, want once for %p", got, exited, task)
	}
}
