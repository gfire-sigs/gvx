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

// Target of a write to cgroup.procs. The writer can be a context without a
// task, such as an io_uring worker or the sandbox control plane.

package cgroup2fs

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// migrationTarget returns a task of the process that a write of pid to
// cgroup.procs moves, or nil if there is none. A pid of 0 selects the process
// of the writer. Any other pid belongs to the PID namespace of the writer.
func migrationTarget(ctx context.Context, pid kernel.ThreadID) *kernel.Task {
	if pid != 0 {
		pidns := kernel.PIDNamespaceFromContext(ctx)
		if pidns == nil {
			return nil
		}
		return pidns.TaskWithID(pid)
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		return t
	}
	return liveTask(kernel.CallerThreadGroup(ctx))
}

// liveTask returns a task of tg that does not exit, or nil. An exited leader
// can keep a cgroup that the rest of tg left.
func liveTask(tg *kernel.ThreadGroup) *kernel.Task {
	if tg == nil {
		return nil
	}
	var live *kernel.Task
	tg.WithTaskSetRLock(func() {
		tg.ForEachTaskLocked(func(t *kernel.Task) bool {
			if t.ExitState() < kernel.TaskExitInitiated {
				live = t
			}
			return live == nil
		})
	})
	return live
}
