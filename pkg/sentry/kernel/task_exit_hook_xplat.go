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

// TaskExitHook runs on the task goroutine after the task released its memory
// manager and file table and before the goroutine leaves the task set.
type TaskExitHook func(t *Task)

// taskExitHooks and taskExecHooks are process-wide code-only registries filled
// once from package init functions. They hold no per-sandbox or guest-visible
// mutable state.
var (
	taskExitHooks []TaskExitHook
	taskExecHooks []TaskExitHook
)

// RegisterTaskExitHook appends h. Call it only from package init functions.
func RegisterTaskExitHook(h TaskExitHook) {
	taskExitHooks = append(taskExitHooks, h)
}

// RegisterTaskExecHook appends h to run on the task goroutine immediately
// after execve replaces the task image. Call it only from package init.
func RegisterTaskExecHook(h TaskExitHook) {
	taskExecHooks = append(taskExecHooks, h)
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

// executeRunState advances t by one taskRunState step and dispatches the
// registered exec and exit hooks once their transitions succeed.
//
// runExecveAfterSiblingExitStop.execute returns (*runSyscallExit)(nil) only on
// a successful image switch and (*runInterrupt)(nil) when t was killed before
// committing the new image, so matching *runSyscallExit runs exec hooks once
// and only on successful execve, after all exec locks release and before user
// execution or a ptrace-exec stop.
func (t *Task) executeRunState() {
	prev := t.runState
	t.runState = prev.execute(t)
	if _, isExec := prev.(*runExecveAfterSiblingExitStop); isExec {
		if _, ok := t.runState.(*runSyscallExit); ok {
			t.runTaskExecHooks()
		}
	}
	if t.runState == nil {
		t.runTaskExitHooks()
	}
}
