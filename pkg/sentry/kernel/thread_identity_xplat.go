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
	gocontext "context"
	"math"

	"z.gfire.dev/gvx/pkg/context"
)

// xplatContextID is the type of the context.Context.Value keys that upstream
// does not define.
type xplatContextID int

// CtxThreadIdentity is a Context.Value key for a ThreadIdentity. A context that
// does work for a thread on another goroutine serves it, and serves no CtxTask.
const CtxThreadIdentity xplatContextID = iota

// ThreadIdentity names the thread that a context works for. It answers which
// thread and which thread group that is, and does not give access to the Task.
// Code that finds a Task in a context can block as that task, take its locks, or
// use its buffers, which only the task goroutine may do.
//
// The zero value names no thread.
//
// An identity ends when its thread group calls execve, because the new image
// can have other credentials. It then names no IDs and matches no thread group.
// Invariant: executeRunState increments ThreadGroup.execGen before execve
// changes the descriptor table, the credentials, or the MemoryManager. A caller
// that reads state of the target and then asks the identity therefore never
// accepts state of the new image. A caller that asks first and reads later must
// ask again after the read.
//
// +stateify savable
type ThreadIdentity struct {
	task *Task

	// execGen is the value of task.tg.execGen when the identity was taken.
	// The counter starts at zero after a restore, so a checkpoint saves only
	// whether the identity is live.
	execGen uint64 `state:".(bool)"`
}

// endedExecGen is the execGen of an identity that had ended at a checkpoint.
const endedExecGen = math.MaxUint64

// saveExecGen is invoked by stateify.
func (id *ThreadIdentity) saveExecGen() bool {
	return id.live()
}

// loadExecGen is invoked by stateify.
func (id *ThreadIdentity) loadExecGen(_ gocontext.Context, live bool) {
	id.execGen = 0
	if !live {
		id.execGen = endedExecGen
	}
}

// ThreadIdentity returns the identity of t. It is valid until the thread group
// of t calls execve.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) ThreadIdentity() ThreadIdentity {
	return ThreadIdentity{task: t, execGen: t.tg.execGen.Load()}
}

// ThreadIdentityFromContext returns the identity of the thread that ctx works
// for: the task of ctx, or the thread that a context without a task names.
func ThreadIdentityFromContext(ctx context.Context) ThreadIdentity {
	if t := TaskFromContext(ctx); t != nil {
		return t.ThreadIdentity()
	}
	id, _ := ctx.Value(CtxThreadIdentity).(ThreadIdentity)
	return id
}

// Ok reports whether id names a thread, also after an execve ended id.
func (id ThreadIdentity) Ok() bool {
	return id.task != nil
}

// live reports whether id names a thread whose thread group has not called
// execve since id was taken.
func (id ThreadIdentity) live() bool {
	return id.task != nil && id.task.tg.execGen.Load() == id.execGen
}

// InThreadGroupOf reports whether id names a thread in the thread group of
// target. It is false once that group has called execve.
func (id ThreadIdentity) InThreadGroupOf(target *Task) bool {
	return target != nil && id.live() && id.task.tg == target.tg
}

// SetNameOf changes the name of target if id is in its thread group, and
// reports whether it did. execve replaces the image under target.mu after it
// ends id, so the name of the new image never changes.
//
// +checklocksexclude:target.mu
func (id ThreadIdentity) SetNameOf(target *Task, name string) bool {
	target.mu.Lock()
	defer target.mu.Unlock()
	if !id.InThreadGroupOf(target) {
		return false
	}
	target.image.Name = name
	target.Debugf("Set thread name to %q", name)
	return true
}

// IDsIn returns the thread group ID and the thread ID of id in ns. Both are zero
// when ns does not contain the thread group, or when the group has called
// execve. If the thread has exited and its group has not, tid is the ID of the
// group leader.
func (id ThreadIdentity) IDsIn(ns *PIDNamespace) (tgid, tid ThreadID) {
	if id.task == nil {
		return 0, 0
	}
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	if !id.live() {
		return 0, 0
	}
	tgid, tid = ns.tgids[id.task.tg], ns.tids[id.task]
	if tid == 0 {
		tid = tgid
	}
	return tgid, tid
}
