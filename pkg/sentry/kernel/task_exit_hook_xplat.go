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

// TaskHook runs on the goroutine of the task t that it is called for.
//
// Hooks of different tasks can run concurrently. An exit hook runs after the
// task became a zombie and notified its parent, which may already have reaped
// it and reused its TID. A hook must therefore key any state on *Task, never
// on a TID.
type TaskHook func(t *Task)

// taskExitHooks and taskExecHooks are process-wide code-only registries filled
// once from package init functions. They hold no per-sandbox or guest-visible
// mutable state.
var (
	taskExitHooks    []TaskHook
	taskExecHooks    []TaskHook
	taskPreExecHooks []TaskHook
)

// RegisterTaskExitHook appends h to run once on the task goroutine after the
// task exited: it released its memory manager and file table, became a zombie,
// and notified its parent. A task that never started runs no exit hook. Call
// it only from package init functions.
func RegisterTaskExitHook(h TaskHook) {
	taskExitHooks = append(taskExitHooks, h)
}

// RegisterTaskExecHook appends h to run on the task goroutine immediately
// after execve replaces the task image. Call it only from package init.
func RegisterTaskExecHook(h TaskHook) {
	taskExecHooks = append(taskExecHooks, h)
}

// RegisterTaskPreExecHook appends h to run on the task goroutine before
// execve replaces the file table and image of the task. The exec can still
// fail, but only because the task was killed. Call it only from package init.
func RegisterTaskPreExecHook(h TaskHook) {
	taskPreExecHooks = append(taskPreExecHooks, h)
}

func (t *Task) runTaskExitHooks() {
	for _, h := range taskExitHooks {
		h(t)
	}
}

func (t *Task) runTaskExecHooks() {
	for _, h := range taskExecHooks {
		h(t)
	}
}

func (t *Task) runTaskPreExecHooks() {
	for _, h := range taskPreExecHooks {
		h(t)
	}
}

// executeRunState advances t by one taskRunState step and dispatches the
// registered exec and exit hooks once their transitions succeed. Pre-exec
// hooks run before runExecveAfterSiblingExitStop.execute unshares the file
// table.
//
// runExecveAfterSiblingExitStop.execute returns (*runSyscallExit)(nil) only on
// a successful image switch and (*runInterrupt)(nil) when t was killed before
// committing the new image, so matching *runSyscallExit runs exec hooks once
// and only on successful execve. They run after all exec locks release and
// before user code runs. A tracer may already have received the exec event,
// but the task has not entered its ptrace-exec stop yet.
func (t *Task) executeRunState() {
	prev := t.runState
	_, isExec := prev.(*runExecveAfterSiblingExitStop)
	if isExec {
		t.runTaskPreExecHooks()
	}
	t.runState = prev.execute(t)
	if isExec {
		if _, ok := t.runState.(*runSyscallExit); ok {
			t.runTaskExecHooks()
		}
	}
	if t.runState == nil {
		t.runTaskExitHooks()
	}
}
