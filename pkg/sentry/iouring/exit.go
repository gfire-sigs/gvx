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

package iouring

import (
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() {
	kernel.RegisterTaskExitHook(onTaskExit)
	kernel.RegisterTaskExecHook(onTaskExec)
}

// onTaskExit cancels every in-flight io_uring request owned by t across all
// live rings of t's sandbox, drops queued task work on t, and prunes t's
// taskCtx entry once idle.
//
// Task-exit cancellation invariant (M4):
// Before scanning live rings, markExitedAndDrain marks tc.exited = true under
// tc.mu and drains tc.pending and tc.deferred. Any concurrent NotifyEvent that
// calls tc.enqueue either:
//   - acquires tc.mu before markExitedAndDrain, publishing reqQueued before
//     onTaskExit scans Ring.inflight and cancels req, or
//   - acquires tc.mu after markExitedAndDrain, observes tc.exited == true,
//     skips queuing/RegisterWork, publishes reqQueued, and schedules
//     req.cancel off-callback.
//
// Consequently, no request owned by an exited task can remain armed or queued
// in tc or Ring.inflight, and every request posts exactly one CQE under
// Invariant I5.
//
// Callers:
//   - kernel.Task.runTaskExitHooks (pkg/sentry/kernel/task_run.go)
//   - Registry.snapshotRings, taskCtx.markExitedAndDrain, Request.cancel
func onTaskExit(t *kernel.Task) {
	if t == nil {
		return
	}
	k := t.Kernel()
	if k == nil || !k.IOUringEnabled {
		return
	}
	reg := registryFor(k)
	if reg == nil {
		return
	}

	sctx := k.SupervisorContext()

	// Mark tc exited, clear queued task work, and detach registered ring fds
	// before scanning live rings so no concurrent callback re-queues onto t.
	tc := reg.lookupTaskCtx(t)
	var regRings []*vfs.FileDescription
	if tc != nil {
		drained := tc.markExitedAndDrain()
		for _, req := range drained {
			if req.ring != nil && req.ring.vfsfd.TryIncRef() {
				req.ring.decPendingTaskWork()
				req.ring.vfsfd.DecRef(sctx)
			}
		}
		regRings = tc.detachRingFDs()
	}

	rings := reg.snapshotRings()
	for _, r := range rings {
		r.cancelTaskRequests(sctx, t)
		r.onSQPollTaskExit(sctx, t)
		r.vfsfd.DecRef(sctx)
	}
	dropRingFDRefs(sctx, regRings)

	if tc != nil {
		reg.pruneTaskCtxIfEmpty(tc)
	}
}

// onTaskExec cancels every in-flight io_uring request owned by t immediately
// after execve replaces t's address space, matching Linux io_uring_cancel_generic
// on exec so old MemoryManagers, files, and rings are never left pinned until a
// future wake or exit. Unlike onTaskExit, tc remains usable by the post-exec
// program.
func onTaskExec(t *kernel.Task) {
	if t == nil {
		return
	}
	k := t.Kernel()
	if k == nil || !k.IOUringEnabled {
		return
	}
	reg := registryFor(k)
	if reg == nil {
		return
	}
	sctx := k.SupervisorContext()

	tc := reg.lookupTaskCtx(t)
	var regRings []*vfs.FileDescription
	if tc != nil {
		drained := tc.drainAllWithoutExit()
		for _, req := range drained {
			if req.ring != nil && req.ring.vfsfd.TryIncRef() {
				req.ring.decPendingTaskWork()
				req.ring.vfsfd.DecRef(sctx)
			}
		}
		regRings = tc.detachRingFDs()
	}

	rings := reg.snapshotRings()
	for _, r := range rings {
		r.cancelTaskRequests(sctx, t)
		r.onSQPollTaskExec(sctx, t)
		r.vfsfd.DecRef(sctx)
	}
	dropRingFDRefs(sctx, regRings)

	if tc != nil {
		reg.pruneTaskCtxIfEmpty(tc)
	}
}
