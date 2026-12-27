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

	"z.gfire.dev/gvx/pkg/sync"
)

// TaskHook runs on the goroutine of the task t that it is called for.
//
// Hooks of different tasks can run concurrently. A hook must never call
// t.Block or wait on guest or tracer progress, because doing so can violate
// ptrace stop invariants and deadlock a tracer waiting for the task goroutine
// to stop.
type TaskHook func(t *Task)

type taskHookEntry struct {
	fn TaskHook
}

type taskHookRegistry struct {
	mu  sync.Mutex
	fns atomic.Pointer[[]*taskHookEntry]
}

func (r *taskHookRegistry) register(h TaskHook) func() {
	if h == nil {
		return func() {}
	}
	entry := &taskHookEntry{fn: h}
	r.mu.Lock()
	var next []*taskHookEntry
	if cur := r.fns.Load(); cur != nil {
		next = append(next, *cur...)
	}
	next = append(next, entry)
	r.fns.Store(&next)
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			var rest []*taskHookEntry
			if cur := r.fns.Load(); cur != nil {
				for _, e := range *cur {
					if e != entry {
						rest = append(rest, e)
					}
				}
			}
			if len(rest) == 0 {
				r.fns.Store(nil)
			} else {
				r.fns.Store(&rest)
			}
			r.mu.Unlock()
		})
	}
}

func (r *taskHookRegistry) run(t *Task) {
	cur := r.fns.Load()
	if cur == nil {
		return
	}
	for _, e := range *cur {
		e.fn(t)
	}
}

// taskExitHooks, taskExecHooks, and taskPreExecHooks are process-wide atomic
// copy-on-write registries. Dispatch takes a single atomic load and holds no
// lock. Hooks must not store guest-visible global state; per-sandbox consumers
// must key state by *Kernel or *Task.
var (
	taskExitHooks    taskHookRegistry
	taskExecHooks    taskHookRegistry
	taskPreExecHooks taskHookRegistry
)

// RegisterTaskExitHook registers h to run once on the task goroutine after
// runExitNotify completes (t.runState becomes nil). A task that never started
// runs no exit hook.
//
// By the time h runs, t is TaskExitZombie or already TaskExitDead (reaped).
// Non-leader threads and thread-group leaders with live siblings do not notify
// a parent. A parent returning from wait4 or an execing sibling woken from
// siblingExitStop can race ahead of h, and t's TID may already be reused.
// runExitMain has already cleared t.image.MemoryManager and namespaces and
// called DecRef on fdTable and fsContext. Hooks must key state on *Task rather
// than TID and must not dereference torn-down task resources.
//
// The returned function removes h for future dispatches and is safe to call
// more than once. It does not wait for an in-flight dispatch that already
// loaded a snapshot containing h. A nil h is ignored and returns a no-op
// function.
func RegisterTaskExitHook(h TaskHook) func() {
	return taskExitHooks.register(h)
}

// RegisterTaskExecHook registers h to run on the task goroutine immediately
// after execve commits the new task image.
//
// h runs after runExecveAfterSiblingExitStop.execute releases exec locks,
// unstops any vfork parent, and triggers ptraceExec, and before t.doStop. A
// vfork parent or tracer may therefore run concurrently with h.
//
// The returned function removes h for future dispatches and is safe to call
// more than once. It does not wait for an in-flight dispatch that already
// loaded a snapshot containing h. A nil h is ignored and returns a no-op
// function.
func RegisterTaskExecHook(h TaskHook) func() {
	return taskExecHooks.register(h)
}

// RegisterTaskPreExecHook registers h to run on the task goroutine before
// runExecveAfterSiblingExitStop.execute checks t.killed, promotes a non-leader
// execing thread, or unshares the file table and replaces the task image.
// Execve locks remain held when h runs, and the exec can still abort if t was
// killed.
//
// The returned function removes h for future dispatches and is safe to call
// more than once. It does not wait for an in-flight dispatch that already
// loaded a snapshot containing h. A nil h is ignored and returns a no-op
// function.
func RegisterTaskPreExecHook(h TaskHook) func() {
	return taskPreExecHooks.register(h)
}

func (t *Task) runTaskExitHooks() {
	taskExitHooks.run(t)
}

func (t *Task) runTaskExecHooks() {
	taskExecHooks.run(t)
}

func (t *Task) runTaskPreExecHooks() {
	taskPreExecHooks.run(t)
}

// executeRunState advances t by one taskRunState step. Pre-exec hooks run
// before runExecveAfterSiblingExitStop.execute unshares the file table, even if
// t is killed before committing. The step before them ends every ThreadIdentity
// of the thread group, so none matches the new image. Exec and exit hooks run
// only after their transitions finish.
//
// runExecveAfterSiblingExitStop.execute returns (*runSyscallExit)(nil) on a
// committed image switch and (*runInterrupt)(nil) when t was killed first.
// Matching *runSyscallExit therefore runs exec hooks once per successful execve.
func (t *Task) executeRunState() {
	prev := t.runState
	_, isExec := prev.(*runExecveAfterSiblingExitStop)
	if isExec {
		t.tg.execGen.Add(1)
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
