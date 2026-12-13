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
	"sync"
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

	var hookCalls, preHookCalls atomic.Int32
	t.Cleanup(RegisterTaskExecHook(func(got *Task) {
		if got == task {
			hookCalls.Add(1)
		}
	}))
	t.Cleanup(RegisterTaskPreExecHook(func(got *Task) {
		if got == task {
			preHookCalls.Add(1)
		}
	}))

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
	task := &Task{runState: &stepState{next: (*runSyscallExit)(nil)}}

	var execCalls, preCalls, exitCalls atomic.Int32
	t.Cleanup(RegisterTaskExecHook(func(got *Task) {
		if got == task {
			execCalls.Add(1)
		}
	}))
	t.Cleanup(RegisterTaskPreExecHook(func(got *Task) {
		if got == task {
			preCalls.Add(1)
		}
	}))
	var exited atomic.Pointer[Task]
	t.Cleanup(RegisterTaskExitHook(func(got *Task) {
		if got == task {
			exitCalls.Add(1)
			exited.Store(got)
		}
	}))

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
	if got := exitCalls.Load(); got != 1 || exited.Load() != task {
		t.Fatalf("exit hooks ran %d time(s) for %p, want once for %p", got, exited.Load(), task)
	}
}

// TestTaskHookRegisterNilAndUnregisterIdempotent verifies that nil hooks are
// ignored and that calling an unregister handle repeatedly removes only its
// own registration.
func TestTaskHookRegisterNilAndUnregisterIdempotent(t *testing.T) {
	var reg taskHookRegistry
	nilUnreg := reg.register(nil)
	nilUnreg()
	nilUnreg()

	var first, second atomic.Int32
	unreg1 := reg.register(func(*Task) { first.Add(1) })
	unreg2 := reg.register(func(*Task) { second.Add(1) })

	reg.run(nil)
	if first.Load() != 1 || second.Load() != 1 {
		t.Fatalf("after first run: first=%d second=%d, want 1, 1", first.Load(), second.Load())
	}

	unreg1()
	unreg1()
	reg.run(nil)
	if first.Load() != 1 || second.Load() != 2 {
		t.Fatalf("after unreg1 x2: first=%d second=%d, want 1, 2", first.Load(), second.Load())
	}

	unreg2()
	unreg2()
	reg.run(nil)
	if first.Load() != 1 || second.Load() != 2 {
		t.Fatalf("after unreg2 x2: first=%d second=%d, want 1, 2", first.Load(), second.Load())
	}
	if cur := reg.fns.Load(); cur != nil {
		t.Fatalf("fns pointer after removing all hooks = %v, want nil", cur)
	}
}

// TestTaskHookRegistryConcurrentRegisterUnregisterRun exercises concurrent
// registration, unregistration, and dispatch under the race detector.
func TestTaskHookRegistryConcurrentRegisterUnregisterRun(t *testing.T) {
	var reg taskHookRegistry
	var wg sync.WaitGroup
	var calls atomic.Int64

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				unreg := reg.register(func(*Task) { calls.Add(1) })
				reg.run(nil)
				unreg()
			}
		}()
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				reg.run(nil)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got < 400 {
		t.Fatalf("hook invocations = %d, want at least 400", got)
	}
	if cur := reg.fns.Load(); cur != nil {
		t.Fatalf("fns pointer after all goroutines unregistered = %v, want nil", cur)
	}
}
