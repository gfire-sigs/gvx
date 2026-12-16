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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

var (
	taskHooksMu sync.Mutex
	// +checklocks:taskHooksMu
	taskHooksRefs int
	// +checklocks:taskHooksMu
	unregisterExitHook func()
	// +checklocks:taskHooksMu
	unregisterExecHook func()
	// +checklocks:taskHooksMu
	unregisterPreExecHook func()
)

// TaskHookRefs returns the number of Registries that hold the process-wide
// task exit and exec hooks. A count that stays above zero after every
// sandbox ends shows a Registry that Shutdown never released.
func TaskHookRefs() int {
	taskHooksMu.Lock()
	defer taskHooksMu.Unlock()
	return taskHooksRefs
}

func acquireTaskHooks() {
	taskHooksMu.Lock()
	if taskHooksRefs == 0 {
		unregisterExitHook = kernel.RegisterTaskExitHook(onTaskExit)
		unregisterExecHook = kernel.RegisterTaskExecHook(onTaskExec)
		unregisterPreExecHook = kernel.RegisterTaskPreExecHook(onTaskPreExec)
	}
	taskHooksRefs++
	taskHooksMu.Unlock()
}

func releaseTaskHooks() {
	taskHooksMu.Lock()
	if taskHooksRefs <= 0 {
		taskHooksMu.Unlock()
		return
	}
	taskHooksRefs--
	var unExit, unExec, unPreExec func()
	if taskHooksRefs == 0 {
		unExit = unregisterExitHook
		unExec = unregisterExecHook
		unPreExec = unregisterPreExecHook
		unregisterExitHook = nil
		unregisterExecHook = nil
		unregisterPreExecHook = nil
	}
	taskHooksMu.Unlock()
	if unExit != nil {
		unExit()
	}
	if unExec != nil {
		unExec()
	}
	if unPreExec != nil {
		unPreExec()
	}
}

// onTaskExit cancels task-bound and inflight-tracked io_uring requests owned
// by t across all live rings of t's sandbox, drains queued task work on t, and
// prunes t's taskCtx entry once idle.
//
// Task-exit cancellation invariant (M4 / Linux io_uring_cancel_generic):
// Before scanning live rings, markExitedAndDrain sets tc.exited = true under
// tc.mu and drains tc.pending and tc.deferred. Surviving non-ring POLL_ADD
// requests stay armed across task exit and complete with -ECANCELED when their
// watched file next becomes ready (or immediately if already queued in tc),
// matching Linux v6.12 io_uring/poll.c:268-269 (PF_EXITING in
// io_poll_check_events). Standalone timeouts and regular-file worker requests
// (holding submit-time file and MM references in capturedIdentity) also survive
// normal thread exit while a sibling task lives and complete or cancel on
// Ring.Release. Every other request owned by t (including inflight-tracked
// ring-fd operations, linked chains containing one, and task-bound pollable
// I/O) either:
//   - acquires tc.mu before markExitedAndDrain, publishing reqQueued before
//     onTaskExit scans Ring.inflight and cancels req, or
//   - acquires tc.mu after markExitedAndDrain, observes tc.exited == true,
//     skips queuing/RegisterWork, publishes reqQueued, and schedules
//     req.cancel off-callback.
//
// Consequently, no request ever executes against an exited task, its FDTable,
// or an unpinned MM, and every request posts one CQE under Invariant I5.
//
// Lifetime invariant: no request keeps alive, directly or through its chain,
// the address space of a thread group with no live task, except for an active
// request in another live thread group transiently borrowing a fixed buffer
// registered by the exiting group (CLONE_BUFFERS), which releases bufMM upon
// request completion. When the last task of a thread group exits,
// cancelTaskRequests cancels every request on every ring whose chain holds
// that thread group's MemoryManager or FDTable regardless of ownerTask.
//
// Callers:
//   - kernel.Task.runTaskExitHooks (pkg/sentry/kernel/task_run.go)
//   - Registry.snapshotRings, taskCtx.markExitedAndDrain,
//     Ring.cancelTaskRequests, Request.cancel
func onTaskExit(t *kernel.Task) {
	if t == nil {
		return
	}
	k := t.Kernel()
	if k == nil || !k.IOUringEnabled {
		return
	}
	reg := existingRegistryFor(k)
	if reg == nil {
		return
	}
	if reg.ringCount() == 0 && reg.taskCount() == 0 {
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
				if req.SQE.Opcode == linux.IORING_OP_POLL_ADD && !req.trackInflight {
					// Already-woken surviving POLL_ADD completes with -ECANCELED
					// on owner exit (Linux io_uring/poll.c:268-269).
					req.spawnCancel()
				}
				req.ring.vfsfd.DecRef(sctx)
			}
		}
		regRings = tc.detachRingFDs()
	}

	rings := reg.snapshotRings()
	for _, r := range rings {
		r.closeSQPollAdmission(t, false)
		r.cancelTaskRequests(sctx, t, false)
		r.onSQPollTaskExit(t)
		r.vfsfd.DecRef(sctx)
	}
	dropRingFDRefs(sctx, regRings)

	if tc != nil {
		reg.pruneTaskCtxIfEmpty(tc)
	}
}

// onTaskPreExec publishes an execve of t before the exec replaces the file
// table of t. A descriptor install that reads the live table of t and then
// sees an unchanged execGen therefore read the pre-exec table (LC-10).
func onTaskPreExec(t *kernel.Task) {
	if t == nil {
		return
	}
	k := t.Kernel()
	if k == nil || !k.IOUringEnabled {
		return
	}
	reg := existingRegistryFor(k)
	if reg == nil || (reg.ringCount() == 0 && reg.taskCount() == 0) {
		return
	}
	if tc := reg.lookupTaskCtx(t); tc != nil {
		tc.execGen.Add(1)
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
	reg := existingRegistryFor(k)
	if reg == nil {
		return
	}
	if reg.ringCount() == 0 && reg.taskCount() == 0 {
		return
	}
	sctx := k.SupervisorContext()

	tc := reg.lookupTaskCtx(t)
	var regRings []*vfs.FileDescription
	if tc != nil {
		// Publish the exec before the ring sweep so a request bound
		// earlier is either swept or refused at admission (LC-6).
		tc.execGen.Add(1)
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
		r.closeSQPollAdmission(t, true)
		r.cancelTaskRequests(sctx, t, true)
		r.onSQPollTaskExec(t)
		r.vfsfd.DecRef(sctx)
	}
	dropRingFDRefs(sctx, regRings)

	if tc != nil {
		reg.pruneTaskCtxIfEmpty(tc)
	}
}
