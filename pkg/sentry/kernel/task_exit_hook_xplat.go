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

// taskExitHooks is a process-wide code-only registry filled once from package
// init functions. It holds no per-sandbox or guest-visible mutable state.
var taskExitHooks []TaskExitHook

// RegisterTaskExitHook appends h. Call it only from package init functions.
func RegisterTaskExitHook(h TaskExitHook) {
	taskExitHooks = append(taskExitHooks, h)
}

func (t *Task) runTaskExitHooks() {
	for _, h := range taskExitHooks {
		h(t)
	}
}
