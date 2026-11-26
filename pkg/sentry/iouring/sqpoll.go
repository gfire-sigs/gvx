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
	"runtime"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// sqPollActiveSpinMax bounds active-phase Gosched yielding after the last
	// consumed SQE before transitioning to timed polling (Section 7).
	sqPollActiveSpinMax = 50 * time.Microsecond

	// sqPollActiveMaxYields caps active-phase Gosched iterations so virtual
	// clocks in testing/synctest advance into timed polling without spinning.
	sqPollActiveMaxYields = 64

	// sqPollInterval is the timer cadence during the polling phase (Section 7).
	sqPollInterval = time.Millisecond

	// sqPollDefaultIdle is the idle duration selected when sq_thread_idle is 0.
	sqPollDefaultIdle = time.Second

	// sqPollMaxIOVecBytes matches Linux MAX_RW_COUNT (0x7ffff000).
	sqPollMaxIOVecBytes = 0x7ffff000
)

func init() {
	AllowSetupFlags(
		linux.IORING_SETUP_SQPOLL |
			linux.IORING_SETUP_SQ_AFF |
			linux.IORING_SETUP_ATTACH_WQ,
	)
	AdvertiseFeatures(linux.IORING_FEAT_SQPOLL_NONFIXED)
}

// sqPoll owns the per-ring SQPOLL goroutine state, creator identity metadata,
// and shutdown coordination.
//
// Lock order: mu is a leaf lock; callers never acquire any other engine or
// kernel lock while holding sqPoll.mu.
//
// Shutdown and non-self-deadlock invariant (B-1 / B-1a):
// Every Ring memory access by sqPoll.run occurs inside enterBusy/leaveBusy
// (tracked by busyWG). Each consumeOnce submission batch borrows its own Ring
// file reference (r.vfsfd.TryIncRef) after enterBusy succeeds and releases it
// only as the last step of batch.releaseAll after leaveBusy, so no nested
// DecRef inside busyWG or during external-drop teardown can drop the last ring
// reference. Release identifies the poller goroutine by context identity
// (sqPollDropCtx) rather than a shared flag: only a transitive Release invoked
// by the poller's own final DecRef skips waiting on <-sp.done; every external
// caller waits on both busyWG.Wait and <-sp.done. Inline opcodes under SQPOLL
// also defer external file/MM drops and offload target completions as defense
// in depth.
//
// Callers of sqPoll lifecycle helpers:
//   - validateAndInitSQPoll: New (ring.go)
//   - Ring.startSQPoll: New (ring.go), registerEnableRings (register.go)
//   - Ring.stopSQPoll: Ring.Release (ring.go), stopSQPollAndCancelPending (sqpoll.go)
//   - Ring.releaseSQPollResources: Ring.Release (ring.go)
//   - Ring.onSQPollTaskExit: onTaskExit (exit.go)
//   - Ring.onSQPollTaskExec: onTaskExec (exit.go)
//   - Ring.EnterSQPoll: ioUringEnterXplat (sys_iouring_xplat.go)
//   - sqPoll.enqueueTaskBound / removePendingTaskBound: issueChainFromSubmitterBatch,
//     issueDeferredFollowUp (link.go), finalizeCollect (request.go)
type sqPoll struct {
	ring    *Ring
	idleDur time.Duration
	sctx    context.Context
	dropCtx context.Context

	// Immutable creator identity metadata captured at io_uring_setup.
	// Refcounted objects (creatorMM, creatorFDTable, creatorFSContext,
	// creatorMntNS) are stored without holding long-lived references so no
	// reference cycle prevents Ring.Release on close, exit, or execve; each
	// batch or async request acquires temporary references via IncUsers or
	// TryIncRef.
	creatorTG        *kernel.ThreadGroup
	creatorCreds     *auth.Credentials
	creatorLimits    *limits.LimitSet
	creatorFutex     *futex.Manager
	creatorMemCgID   uint32
	creatorTGID      int32
	creatorMM        *mm.MemoryManager
	creatorFDTable   *kernel.FDTable
	creatorFSContext *kernel.FSContext
	creatorMntNS     *vfs.MountNamespace

	wakeCh chan struct{}
	stopCh chan struct{}
	done   chan struct{}

	dead          atomicbitops.Uint32
	backlogParked atomicbitops.Uint32

	busyWG sync.WaitGroup

	// mu is a leaf lock guarding started, stopped, stopClosed, capReleased,
	// ownerTask, and pendingTaskBound.
	mu sync.Mutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	stopped bool
	// +checklocks:mu
	stopClosed bool
	// +checklocks:mu
	capReleased bool
	// +checklocks:mu
	ownerTask *kernel.Task
	// +checklocks:mu
	pendingTaskBound []*Request
}

type sqPollDropCtxKey struct{}

// sqPollDropCtx tags the poller's own final Ring.vfsfd.DecRef so stopSQPoll
// recognizes self-teardown by per-call context identity without a shared flag.
type sqPollDropCtx struct {
	context.Context
	sp *sqPoll
}

func (c sqPollDropCtx) Value(key any) any {
	if key == (sqPollDropCtxKey{}) {
		return c.sp
	}
	return c.Context.Value(key)
}

func sqPollFromDropCtx(ctx context.Context) *sqPoll {
	if ctx == nil {
		return nil
	}
	sp, _ := ctx.Value(sqPollDropCtxKey{}).(*sqPoll)
	return sp
}

// sqPollBatch holds temporary references borrowed for one SQPOLL submission
// batch and external references deferred from inline completions.
type sqPollBatch struct {
	sp            *sqPoll
	sctx          context.Context
	ctx           *workerContext
	mm            *mm.MemoryManager
	fdTable       *kernel.FDTable
	deferredDrops []droppedRefs
	ringRef       bool
}

// sqPollPrepContext implements PrepContext using the creator's borrowed
// MemoryManager and credentials without requiring a *kernel.Task.
type sqPollPrepContext struct {
	context.Context
	mm    *mm.MemoryManager
	creds *auth.Credentials
}

func (p sqPollPrepContext) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	if p.mm == nil {
		return 0, linuxerr.EFAULT
	}
	return p.mm.CopyIn(p.Context, addr, dst, usermem.IOOpts{})
}

func (p sqPollPrepContext) CopyInString(addr hostarch.Addr, maxLen int) (string, error) {
	if p.mm == nil {
		return "", linuxerr.EFAULT
	}
	return usermem.CopyStringIn(p.Context, p.mm, addr, maxLen, usermem.IOOpts{})
}

func (p sqPollPrepContext) CopyInIovecs(addr hostarch.Addr, n int) ([]hostarch.AddrRange, error) {
	return copyIovecsFromMM(p.Context, p.mm, addr, n)
}

func (p sqPollPrepContext) AccessOK(addr hostarch.Addr, size uint64) bool {
	if size == 0 {
		return true
	}
	if size > (1<<63)-1 || p.mm == nil {
		return false
	}
	_, ok := p.mm.CheckIORange(addr, int64(size))
	return ok
}

func (p sqPollPrepContext) Credentials() *auth.Credentials {
	if p.creds != nil {
		return p.creds
	}
	return auth.CredentialsFromContext(p.Context)
}

// copyIovecsFromMM reads numIovecs Linux struct iovec entries from m at addr
// using the same bounds and MAX_RW_COUNT truncation as kernel.Task.
func copyIovecsFromMM(ctx context.Context, m *mm.MemoryManager, addr hostarch.Addr, numIovecs int) ([]hostarch.AddrRange, error) {
	if numIovecs < 0 || numIovecs > linux.UIO_MAXIOV {
		return nil, linuxerr.EINVAL
	}
	if numIovecs == 0 {
		return nil, nil
	}
	if m == nil {
		return nil, linuxerr.EFAULT
	}
	const iovecBytes = 16
	totalBytes := uint64(numIovecs) * iovecBytes
	if _, ok := addr.AddLength(totalBytes); !ok {
		return nil, linuxerr.EFAULT
	}
	buf := make([]byte, totalBytes)
	if _, err := m.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		return nil, err
	}

	out := make([]hostarch.AddrRange, 0, numIovecs)
	var totalLen uint64
	for i := range numIovecs {
		off := i * iovecBytes
		base := hostarch.Addr(hostarch.ByteOrder.Uint64(buf[off : off+8]))
		length := hostarch.ByteOrder.Uint64(buf[off+8 : off+16])
		if int64(length) < 0 {
			return nil, linuxerr.EINVAL
		}
		if length == 0 {
			continue
		}
		if _, ok := base.ToRange(length); !ok {
			return nil, linuxerr.EFAULT
		}
		if totalLen >= sqPollMaxIOVecBytes {
			continue
		}
		if length > sqPollMaxIOVecBytes-totalLen {
			length = sqPollMaxIOVecBytes - totalLen
		}
		ar, ok := base.ToRange(length)
		if !ok {
			return nil, linuxerr.EFAULT
		}
		totalLen += length
		out = append(out, ar)
	}
	return out, nil
}

func computeSQPollIdle(idleMS uint32, idleMax time.Duration) time.Duration {
	if idleMax <= 0 {
		idleMax = DefaultLimits().SQPollIdleMax
	}
	if idleMS == 0 {
		return min(sqPollDefaultIdle, idleMax)
	}
	return min(time.Duration(idleMS)*time.Millisecond, idleMax)
}

// validateAndInitSQPoll validates SQPOLL, SQ_AFF, and ATTACH_WQ flags and
// acquires a per-sandbox MaxSQPollRings slot when SQPOLL is requested.
func validateAndInitSQPoll(ctx context.Context, k *kernel.Kernel, reg *Registry, params *linux.IOUringParams) (*sqPoll, error) {
	isSQPoll := params.Flags&linux.IORING_SETUP_SQPOLL != 0
	if !isSQPoll && params.Flags&linux.IORING_SETUP_SQ_AFF != 0 {
		return nil, linuxerr.EINVAL
	}
	if isSQPoll {
		// Linux v6.12 forbids combining SQPOLL with COOP_TASKRUN, TASKRUN_FLAG,
		// or DEFER_TASKRUN. SINGLE_ISSUER is permitted.
		if params.Flags&(linux.IORING_SETUP_COOP_TASKRUN|linux.IORING_SETUP_TASKRUN_FLAG|linux.IORING_SETUP_DEFER_TASKRUN) != 0 {
			return nil, linuxerr.EINVAL
		}
		if params.Flags&linux.IORING_SETUP_SQ_AFF != 0 {
			onlineCPUs := k.ApplicationCores()
			if onlineCPUs == 0 {
				onlineCPUs = 1
			}
			if uint(params.SqThreadCPU) >= onlineCPUs {
				return nil, linuxerr.EINVAL
			}
		}
	}

	if params.Flags&linux.IORING_SETUP_ATTACH_WQ != 0 {
		t := kernel.TaskFromContext(ctx)
		if t == nil {
			return nil, linuxerr.ENXIO
		}
		attachFile := t.GetFile(int32(params.WqFd))
		if attachFile == nil {
			return nil, linuxerr.ENXIO
		}
		attachRing, ok := FromFile(attachFile)
		attachFile.DecRef(ctx)
		if !ok || attachRing.k != k {
			return nil, linuxerr.EINVAL
		}
		if isSQPoll && (!attachRing.IsSQPoll() || attachRing.isSQPollDead()) {
			return nil, linuxerr.EINVAL
		}
	}

	if !isSQPoll {
		return nil, nil
	}

	if err := reg.tryAcquireSQPollRing(); err != nil {
		return nil, err
	}

	idleMax := LimitsOf(k).SQPollIdleMax
	idleDur := computeSQPollIdle(params.SqThreadIdle, idleMax)

	sctx := k.SupervisorContext()
	if sctx == nil {
		sctx = context.Background()
	}

	sp := &sqPoll{
		idleDur: idleDur,
		sctx:    sctx,
		wakeCh:  make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
		done:    make(chan struct{}),
	}
	sp.dropCtx = sqPollDropCtx{Context: sctx, sp: sp}

	t := kernel.TaskFromContext(ctx)
	if t != nil {
		sp.creatorTG = t.ThreadGroup()
		sp.creatorCreds = t.Credentials()
		sp.creatorLimits = t.Limits()
		sp.creatorFutex = t.Futex()
		sp.creatorMemCgID = pgalloc.MemoryCgroupIDFromContext(t)
		sp.creatorTGID = int32(t.ThreadGroup().ID())
		sp.creatorMM = t.MemoryManager()
		sp.creatorFDTable = t.FDTable()
		sp.creatorFSContext = t.FSContext()
		if mntns := vfs.MountNamespaceFromContext(t); mntns != nil {
			sp.creatorMntNS = mntns
			mntns.DecRef(t)
		}
		sp.ownerTask = t
	} else {
		sp.creatorCreds = auth.CredentialsFromContext(ctx)
		sp.creatorMemCgID = pgalloc.MemoryCgroupIDFromContext(ctx)
	}

	return sp, nil
}

// IsSQPoll reports whether r was created with IORING_SETUP_SQPOLL.
func (r *Ring) IsSQPoll() bool {
	return r != nil && r.sqPoll != nil
}

func (r *Ring) isSQPollDead() bool {
	return r != nil && r.sqPoll != nil && r.sqPoll.dead.Load() != 0
}

// startSQPoll launches the SQPOLL goroutine once for an enabled SQPOLL ring.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) startSQPoll() {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	sp.mu.Lock()
	if sp.started || sp.stopped {
		sp.mu.Unlock()
		return
	}
	sp.started = true
	sp.mu.Unlock()

	r.registry.incSQPollActive()
	go sp.run()
}

// stopSQPoll signals the SQPOLL goroutine to exit and waits until it can no
// longer touch Ring memory. Every caller other than the poller's own final
// batch DecRef (identified by sqPollDropCtx) waits for <-sp.done as well.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) stopSQPoll(ctx context.Context) {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	waitFull := sqPollFromDropCtx(ctx) != sp
	sp.dead.Store(1)

	sp.mu.Lock()
	sp.stopped = true
	if !sp.stopClosed {
		sp.stopClosed = true
		close(sp.stopCh)
	}
	started := sp.started
	sp.mu.Unlock()

	r.wakeWaiters(waiter.WritableEvents | waiter.EventHUp)
	if !started {
		return
	}
	sp.busyWG.Wait()
	if waitFull {
		<-sp.done
	}
}

// releaseSQPollResources clears pending task-bound entries and releases the
// sandbox MaxSQPollRings cap slot once during Ring.Release.
func (r *Ring) releaseSQPollResources() {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	sp.mu.Lock()
	for _, req := range sp.pendingTaskBound {
		if req != nil {
			req.sqPollSlot = 0
		}
	}
	sp.pendingTaskBound = nil
	sp.ownerTask = nil
	releaseCap := !sp.capReleased
	sp.capReleased = true
	sp.mu.Unlock()

	if releaseCap {
		r.registry.releaseSQPollRing()
	}
}

// onSQPollTaskExit transfers task-bound ownership away from exiting task t and
// stops the SQPOLL goroutine when the creator thread group has no remaining
// live tasks.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) onSQPollTaskExit(ctx context.Context, t *kernel.Task) {
	sp := r.sqPoll
	if sp == nil || t == nil {
		return
	}

	// Reassign task-bound owner if t was the current owner.
	var fallback *kernel.Task
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG {
		fallback = sp.findLiveTGTaskExcluding(t)
	}
	sp.mu.Lock()
	if sp.ownerTask == t {
		sp.ownerTask = fallback
	}
	sp.mu.Unlock()

	// Stop the poller once the creator thread group has exited.
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG && !sp.creatorTG.HasNonExitingTasks() {
		r.stopSQPollAndCancelPending(ctx)
	}
}

// onSQPollTaskExec stops the SQPOLL poller immediately when the creator thread
// group replaces its address space via execve.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) onSQPollTaskExec(ctx context.Context, t *kernel.Task) {
	sp := r.sqPoll
	if sp == nil || t == nil {
		return
	}
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG {
		r.stopSQPollAndCancelPending(ctx)
	}
}

// stopSQPollAndCancelPending stops the SQPOLL goroutine, marks it dead so
// subsequent io_uring_enter calls return EOWNERDEAD, and cancels any queued
// task-bound requests that have not yet been adopted.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) stopSQPollAndCancelPending(ctx context.Context) {
	r.stopSQPoll(ctx)
	sp := r.sqPoll
	if sp == nil {
		return
	}
	sp.mu.Lock()
	pending := sp.pendingTaskBound
	for _, req := range pending {
		if req != nil {
			req.sqPollSlot = 0
		}
	}
	sp.pendingTaskBound = nil
	sp.mu.Unlock()
	for _, req := range pending {
		req.cancel(ctx)
	}
}

// taskMatchesCreatorSelf reports whether calling task t (running on its own
// goroutine) shares the creator's MemoryManager and FDTable.
func (sp *sqPoll) taskMatchesCreatorSelf(t *kernel.Task) bool {
	if sp == nil || t == nil {
		return false
	}
	if sp.creatorMM != nil && t.MemoryManager() != sp.creatorMM {
		return false
	}
	if sp.creatorFDTable != nil && t.FDTable() != sp.creatorFDTable {
		return false
	}
	return true
}

// taskMatchesCreatorOther safely reports whether another task cand shares the
// creator's MemoryManager and FDTable.
func (sp *sqPoll) taskMatchesCreatorOther(cand *kernel.Task) bool {
	if sp == nil || cand == nil {
		return false
	}
	var (
		curMM  *mm.MemoryManager
		curFDT *kernel.FDTable
	)
	cand.WithMuLocked(func(t *kernel.Task) {
		curMM = t.MemoryManager()
		curFDT = t.FDTable()
	})
	if sp.creatorMM != nil && curMM != sp.creatorMM {
		return false
	}
	if sp.creatorFDTable != nil && curFDT != sp.creatorFDTable {
		return false
	}
	return true
}

func (sp *sqPoll) findLiveTGTaskExcluding(exclude *kernel.Task) *kernel.Task {
	if sp.creatorTG == nil {
		return nil
	}
	var cands []*kernel.Task
	sp.creatorTG.ForEachTask(func(cand *kernel.Task) bool {
		if cand == exclude || cand.ExitState() != kernel.TaskExitNone {
			return true
		}
		cands = append(cands, cand)
		return true
	})
	for _, cand := range cands {
		if cand.ExitState() == kernel.TaskExitNone && sp.taskMatchesCreatorOther(cand) {
			return cand
		}
	}
	return nil
}

// creatorExeced reports whether the creator thread group replaced its address
// space through execve.
func (sp *sqPoll) creatorExeced() bool {
	if sp == nil || sp.creatorTG == nil || sp.creatorMM == nil {
		return false
	}
	leader := sp.creatorTG.Leader()
	if leader == nil {
		return false
	}
	var curMM *mm.MemoryManager
	leader.WithMuLocked(func(t *kernel.Task) {
		curMM = t.MemoryManager()
	})
	return curMM != nil && curMM != sp.creatorMM
}

func (sp *sqPoll) isStopping() bool {
	select {
	case <-sp.stopCh:
		return true
	default:
		return false
	}
}

func (sp *sqPoll) enterBusy() bool {
	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		return false
	}
	sp.busyWG.Add(1)
	sp.mu.Unlock()
	return true
}

func (sp *sqPoll) leaveBusy() {
	sp.busyWG.Done()
}

func (sp *sqPoll) wake() {
	select {
	case sp.wakeCh <- struct{}{}:
	default:
	}
}

// markBacklogParked publishes that sp is parking on an EBUSY inflight backlog.
// Setting sp.backlogParked before incrementing reg.sqPollBacklogParked ensures
// any releaseInflight scan that observes sqPollBacklogParked > 0 also observes
// sp.backlogParked != 0.
func (sp *sqPoll) markBacklogParked() {
	if sp.backlogParked.Swap(1) == 0 {
		sp.ring.registry.incSQPollBacklogParked()
	}
}

// clearBacklogParked clears sp's backlog-parked state and decrements the
// registry counter on the 1-to-0 transition.
func (sp *sqPoll) clearBacklogParked() {
	if sp.backlogParked.Swap(0) == 1 {
		sp.ring.registry.decSQPollBacklogParked()
	}
}

func drainSignal(ch <-chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

// resolveOwnerTask returns the current live task for task-bound SQPOLL
// operations, falling back to any non-exiting sibling in the creator thread
// group sharing the creator's MemoryManager and FDTable.
func (sp *sqPoll) resolveOwnerTask() *kernel.Task {
	sp.mu.Lock()
	owner := sp.ownerTask
	sp.mu.Unlock()
	if owner != nil && owner.ExitState() == kernel.TaskExitNone && sp.taskMatchesCreatorOther(owner) {
		return owner
	}
	fallback := sp.findLiveTGTaskExcluding(nil)
	sp.mu.Lock()
	if sp.ownerTask == owner {
		sp.ownerTask = fallback
	}
	owner = sp.ownerTask
	sp.mu.Unlock()
	return owner
}

// adoptOwnerTask installs t as the task-bound owner only when t shares the
// creator's MemoryManager and FDTable. When no compatible live owner remains,
// queued task-bound requests are cancelled with ECANCELED rather than run
// against a foreign address space or descriptor table (MJ-1).
func (sp *sqPoll) adoptOwnerTask(t *kernel.Task) {
	if sp == nil || t == nil {
		return
	}
	compatible := sp.taskMatchesCreatorSelf(t)

	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		return
	}
	owner := sp.ownerTask
	sp.mu.Unlock()

	ownerValid := owner != nil && owner.ExitState() == kernel.TaskExitNone &&
		((owner == t && compatible) || (owner != t && sp.taskMatchesCreatorOther(owner)))

	var fallback *kernel.Task
	if !ownerValid {
		if compatible {
			fallback = t
		} else {
			fallback = sp.findLiveTGTaskExcluding(nil)
		}
	}

	var (
		pending      []*Request
		targetOwner  *kernel.Task
		cancelOrphan bool
	)
	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		return
	}
	if !ownerValid && sp.ownerTask == owner {
		sp.ownerTask = fallback
	}
	curOwner := sp.ownerTask
	if len(sp.pendingTaskBound) > 0 {
		if curOwner != nil && curOwner.ExitState() == kernel.TaskExitNone {
			pending = sp.pendingTaskBound
			for _, req := range pending {
				if req != nil {
					req.sqPollSlot = 0
				}
			}
			sp.pendingTaskBound = nil
			targetOwner = curOwner
		} else if !compatible {
			pending = sp.pendingTaskBound
			for _, req := range pending {
				if req != nil {
					req.sqPollSlot = 0
				}
			}
			sp.pendingTaskBound = nil
			cancelOrphan = true
		}
	}
	sp.mu.Unlock()

	if len(pending) == 0 {
		return
	}
	if cancelOrphan {
		for _, req := range pending {
			req.cancel(t)
		}
		return
	}
	reg := sp.ring.registry
	for _, req := range pending {
		if req.cancelled.Load() != 0 {
			req.cancel(t)
			continue
		}
		if !req.tryEnterIssuingFromQueued() {
			continue
		}
		if req.ownerTaskCtx != nil {
			req.ownerTaskCtx.release(reg)
		}
		req.ownerTask = targetOwner
		req.ownerTaskCtx = reg.acquireTaskCtx(targetOwner)
		if req.tryEnqueueFromIssuing() {
			req.ownerTaskCtx.enqueue(req, targetOwner == t)
		}
	}
}

// enqueueTaskBound routes a task-bound SQPOLL request (in reqIssuing state) to
// the creator task's task work, or parks it in pendingTaskBound until a task
// enters the ring.
func (sp *sqPoll) enqueueTaskBound(req *Request) {
	r := sp.ring
	owner := sp.resolveOwnerTask()
	if owner != nil {
		if req.ownerTask != owner || req.ownerTaskCtx == nil {
			if req.ownerTaskCtx != nil {
				req.ownerTaskCtx.release(r.registry)
			}
			req.ownerTask = owner
			req.ownerTaskCtx = r.registry.acquireTaskCtx(owner)
		}
		if req.tryEnqueueFromIssuing() {
			req.ownerTaskCtx.enqueue(req, false)
		}
		return
	}

	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		req.finishFromIssuingTimer(sp.sctx, Result{Err: linuxerr.ECANCELED})
		return
	}
	if sp.ownerTask != nil && sp.ownerTask.ExitState() == kernel.TaskExitNone {
		owner = sp.ownerTask
		sp.mu.Unlock()
		if req.ownerTask != owner || req.ownerTaskCtx == nil {
			if req.ownerTaskCtx != nil {
				req.ownerTaskCtx.release(r.registry)
			}
			req.ownerTask = owner
			req.ownerTaskCtx = r.registry.acquireTaskCtx(owner)
		}
		if req.tryEnqueueFromIssuing() {
			req.ownerTaskCtx.enqueue(req, false)
		}
		return
	}
	if !req.tryQueueFromIssuing() {
		sp.mu.Unlock()
		return
	}
	sp.pendingTaskBound = append(sp.pendingTaskBound, req)
	req.sqPollSlot = len(sp.pendingTaskBound)
	sp.mu.Unlock()
}

// removePendingTaskBound removes req from sp.pendingTaskBound in O(1) when req
// is cancelled before an entering task adopts it.
//
// +checklocksexclude:sp.mu
func (sp *sqPoll) removePendingTaskBound(req *Request) {
	if sp == nil || req == nil {
		return
	}
	sp.mu.Lock()
	slot := req.sqPollSlot
	if slot > 0 && slot <= len(sp.pendingTaskBound) && sp.pendingTaskBound[slot-1] == req {
		idx := slot - 1
		last := len(sp.pendingTaskBound) - 1
		if idx != last {
			moved := sp.pendingTaskBound[last]
			sp.pendingTaskBound[idx] = moved
			moved.sqPollSlot = slot
		}
		sp.pendingTaskBound[last] = nil
		sp.pendingTaskBound = sp.pendingTaskBound[:last]
		req.sqPollSlot = 0
	}
	sp.mu.Unlock()
}

// borrowBatch acquires temporary references to the creator's MemoryManager and
// FDTable for one SQPOLL submission pass.
func (sp *sqPoll) borrowBatch() (*sqPollBatch, bool) {
	if sp.creatorExeced() {
		return nil, true
	}

	baseID := capturedIdentity{
		k:        sp.ring.k,
		tg:       sp.creatorTG,
		creds:    sp.creatorCreds,
		limits:   sp.creatorLimits,
		futexMgr: sp.creatorFutex,
		memCgID:  sp.creatorMemCgID,
		tgid:     sp.creatorTGID,
	}

	b := &sqPollBatch{
		sp:   sp,
		sctx: sp.sctx,
		ctx:  newWorkerContext(&baseID),
	}

	if sp.creatorMM != nil {
		if sp.creatorMM.IncUsers() {
			b.mm = sp.creatorMM
		} else if sp.creatorExeced() || (sp.creatorTG != nil && !sp.creatorTG.HasNonExitingTasks()) {
			return nil, true
		}
	}
	if sp.creatorFDTable != nil && sp.creatorFDTable.TryIncRef() {
		b.fdTable = sp.creatorFDTable
	}
	return b, false
}

func (b *sqPollBatch) prepContextWithCreds(creds *auth.Credentials) PrepContext {
	if creds == nil {
		creds = b.sp.creatorCreds
	}
	return sqPollPrepContext{
		Context: contextWithCreds(b.ctx, creds),
		mm:      b.mm,
		creds:   creds,
	}
}

func (b *sqPollBatch) deferDrop(d droppedRefs) {
	if !d.isEmpty() {
		b.deferredDrops = append(b.deferredDrops, d)
	}
}

// releaseAll drops every borrowed and deferred external reference, and drops
// the batch's borrowed Ring reference last via sp.dropCtx.
//
// Precondition: caller holds neither busyWG nor any Ring lock.
func (b *sqPollBatch) releaseAll() {
	if b == nil {
		return
	}
	for i := range b.deferredDrops {
		b.deferredDrops[i].release(b.sctx)
	}
	b.deferredDrops = nil
	if b.fdTable != nil {
		b.fdTable.DecRef(b.sctx)
		b.fdTable = nil
	}
	if b.mm != nil {
		b.mm.DecUsers(b.sctx)
		b.mm = nil
	}
	if b.ringRef {
		b.ringRef = false
		b.sp.ring.vfsfd.DecRef(b.sp.dropCtx)
	}
}

// captureSQPollIdentity snapshots creator identity for an async or deferred
// request submitted by SQPOLL.
func (r *Ring) captureSQPollIdentity(sub *sqPollBatch, req *Request, needMM, needFD, needFS bool) error {
	if req.idCaptured {
		return nil
	}
	sp := sub.sp
	creds := req.id.creds
	if creds == nil {
		creds = sp.creatorCreds
	}
	id := capturedIdentity{
		k:        r.k,
		tg:       sp.creatorTG,
		creds:    creds,
		limits:   sp.creatorLimits,
		futexMgr: sp.creatorFutex,
		memCgID:  sp.creatorMemCgID,
		tgid:     sp.creatorTGID,
	}

	if needMM {
		if sub.mm == nil || !sub.mm.IncUsers() {
			return linuxerr.EFAULT
		}
		id.mm = sub.mm
		id.hasMM = true
	}

	if needFD && sub.fdTable != nil && sub.fdTable.TryIncRef() {
		id.fdTable = sub.fdTable
		id.hasFD = true
	}

	if needFS {
		if sp.creatorFSContext != nil && sp.creatorFSContext.TryIncRef() {
			id.root = sp.creatorFSContext.RootDirectory()
			id.wd = sp.creatorFSContext.WorkingDirectory()
			id.umask = uint32(sp.creatorFSContext.Umask())
			id.hasFS = true
			// Drop the temporary FSContext reference through deferredDrops so
			// busyWG is never held across an external DecRef.
			fsCtx := sp.creatorFSContext
			sub.deferDrop(droppedRefs{args: fsCtxReleaseArg{fsCtx: fsCtx}})
		}
		if sp.creatorMntNS != nil && sp.creatorMntNS.TryIncRef() {
			id.mntns = sp.creatorMntNS
			id.hasMntNS = true
		}
	}

	req.id = id
	req.idCaptured = true
	if owner := sp.resolveOwnerTask(); owner != nil {
		req.ownerTask = owner
		req.ownerTaskCtx = r.registry.acquireTaskCtx(owner)
	}
	return nil
}

type fsCtxReleaseArg struct {
	fsCtx *kernel.FSContext
}

func (a fsCtxReleaseArg) Release(ctx context.Context) {
	if a.fsCtx != nil {
		a.fsCtx.DecRef(ctx)
	}
}

// hasPendingSQ reports whether at least one unconsumed SQE is visible in r.
//
// +checklocksexclude:r.submitMu
func (r *Ring) hasPendingSQ() bool {
	r.submitMu.Lock()
	pending := sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries) > 0
	r.submitMu.Unlock()
	return pending
}

// sqHasSpace reports whether the SQ ring has at least one free slot.
//
// +checklocksexclude:r.submitMu
func (r *Ring) sqHasSpace() bool {
	r.submitMu.Lock()
	hasRoom := sqPending(r.mem.loadSQTail(), r.sqHead, r.sqEntries) < r.sqEntries
	r.submitMu.Unlock()
	return hasRoom
}

// run executes the SQPOLL Active, Polling, and Idle phases until the ring
// closes, the creator thread group exits, or the creator calls execve.
func (sp *sqPoll) run() {
	r := sp.ring
	defer func() {
		sp.clearBacklogParked()
		sp.dead.Store(1)
		r.wakeWaiters(waiter.WritableEvents | waiter.EventHUp)
		r.registry.decSQPollActive()
		close(sp.done)
	}()

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	idleStart := time.Now()
	dropStreak := 0

	for {
		if sp.isStopping() {
			return
		}

		// Phase 1 (Active): consume pending SQEs while available.
		submitted, progressed, backlogFull, dead := sp.consumeOnce()
		if dead {
			return
		}
		if submitted > 0 {
			idleStart = time.Now()
			dropStreak = 0
			runtime.Gosched()
			continue
		}
		if progressed && !backlogFull {
			// Invalid SQ array slots were dropped without submitting a request.
			// Bound consecutive drop-only iterations so a hostile guest cannot
			// pin a host CPU by continuously advancing sq.tail with bad indices,
			// even after idleDur has elapsed (MN-6).
			dropStreak++
			if dropStreak < int(r.sqEntries) {
				runtime.Gosched()
				continue
			}
			if sp.sleepInterval(&timer, sqPollInterval) {
				return
			}
			dropStreak = 0
			continue
		}

		// After the last SQE, yield with runtime.Gosched for up to 50 us
		// (bounded by sqPollActiveMaxYields for deterministic synctest).
		if !backlogFull && dropStreak == 0 {
			activeFound, stopped := sp.activeSpin()
			if stopped {
				return
			}
			if activeFound {
				continue
			}
		}

		// Phase 2 (Polling): poll sq.tail every 1 ms until sq_thread_idle
		// elapses. Skip timed polling when backlogFull so Phase 3 parks
		// immediately on backlogParked and wakes as soon as releaseInflight
		// frees an in-flight slot (MN-2).
		if !backlogFull {
			pollFound, stopped := sp.pollUntilIdle(&timer, idleStart)
			if stopped {
				return
			}
			if pollFound {
				dropStreak = 0
				continue
			}
		}

		// Phase 3 (Idle): store IORING_SQ_NEED_WAKEUP, re-test sq.tail once to
		// eliminate the lost-submission window, and block until woken or
		// stopped.
		if !sp.enterBusy() {
			return
		}
		if sp.creatorExeced() {
			sp.leaveBusy()
			return
		}
		drainSignal(sp.wakeCh)
		// Store-flag-then-retest order (Dekker barrier against guest's
		// store-tail-then-read-flag and Registry.releaseInflight's
		// decrement-under-reg.mu-then-read-sqPollBacklogParked).
		r.mem.orSQFlags(linux.IORING_SQ_NEED_WAKEUP)
		hasWork := r.hasPendingSQ()
		if hasWork && !backlogFull {
			r.mem.andNotSQFlags(linux.IORING_SQ_NEED_WAKEUP)
			sp.leaveBusy()
			dropStreak = 0
			continue
		}
		if backlogFull {
			sp.markBacklogParked()
			if r.registry.hasInflightRoom() {
				sp.clearBacklogParked()
				r.mem.andNotSQFlags(linux.IORING_SQ_NEED_WAKEUP)
				sp.leaveBusy()
				dropStreak = 0
				continue
			}
		}
		sp.leaveBusy()

		select {
		case <-sp.stopCh:
			sp.clearBacklogParked()
			return
		case <-sp.wakeCh:
			sp.clearBacklogParked()
			if !sp.enterBusy() {
				return
			}
			r.mem.andNotSQFlags(linux.IORING_SQ_NEED_WAKEUP)
			sp.leaveBusy()
			idleStart = time.Now()
			dropStreak = 0
		}
	}
}

func (sp *sqPoll) sleepInterval(timerPtr **time.Timer, d time.Duration) (stopped bool) {
	if *timerPtr == nil {
		*timerPtr = time.NewTimer(d)
	} else {
		if !(*timerPtr).Stop() {
			select {
			case <-(*timerPtr).C:
			default:
			}
		}
		(*timerPtr).Reset(d)
	}
	select {
	case <-sp.stopCh:
		return true
	case <-(*timerPtr).C:
		return false
	}
}

func (sp *sqPoll) consumeOnce() (submitted int, progressed bool, backlogFull bool, dead bool) {
	r := sp.ring
	if !sp.enterBusy() {
		return 0, false, false, true
	}
	if !r.hasPendingSQ() {
		if sp.creatorExeced() {
			sp.leaveBusy()
			return 0, false, false, true
		}
		sp.leaveBusy()
		return 0, false, false, false
	}

	if !r.vfsfd.TryIncRef() {
		sp.leaveBusy()
		return 0, false, false, true
	}

	batch, isDead := sp.borrowBatch()
	if isDead {
		sp.leaveBusy()
		r.vfsfd.DecRef(sp.dropCtx)
		return 0, false, false, true
	}
	batch.ringRef = true

	headBefore := r.loadPrivateSQHead()
	n, err := r.submitInternal(batch.ctx, nil, batch, r.sqEntries)
	headAfter := r.loadPrivateSQHead()

	// Release borrowed and deferred references strictly after leaving busyWG.
	// batch.ringRef is dropped last via sp.dropCtx so no earlier DecRef inside
	// busyWG or releaseAll can drop the last reference to r (Invariant B-1a).
	sp.leaveBusy()
	batch.releaseAll()
	if sp.isStopping() {
		return n, headAfter != headBefore, false, true
	}

	if err == linuxerr.EBUSY {
		return n, headAfter != headBefore, true, false
	}
	return n, headAfter != headBefore, false, false
}

// +checklocksexclude:r.submitMu
func (r *Ring) loadPrivateSQHead() uint32 {
	r.submitMu.Lock()
	h := r.sqHead
	r.submitMu.Unlock()
	return h
}

func (sp *sqPoll) activeSpin() (found bool, stopped bool) {
	r := sp.ring
	spinEnd := time.Now().Add(sqPollActiveSpinMax)
	for range sqPollActiveMaxYields {
		if sp.isStopping() {
			return false, true
		}
		if !sp.enterBusy() {
			return false, true
		}
		hasWork := r.hasPendingSQ()
		sp.leaveBusy()
		if hasWork {
			return true, false
		}
		if !time.Now().Before(spinEnd) {
			return false, false
		}
		runtime.Gosched()
	}
	return false, false
}

func (sp *sqPoll) pollUntilIdle(timerPtr **time.Timer, idleStart time.Time) (found bool, stopped bool) {
	r := sp.ring
	deadline := idleStart.Add(sp.idleDur)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false, false
		}
		waitDur := min(sqPollInterval, rem)
		if *timerPtr == nil {
			*timerPtr = time.NewTimer(waitDur)
		} else {
			if !(*timerPtr).Stop() {
				select {
				case <-(*timerPtr).C:
				default:
				}
			}
			(*timerPtr).Reset(waitDur)
		}

		select {
		case <-sp.stopCh:
			return false, true
		case <-sp.wakeCh:
			if !sp.enterBusy() {
				return false, true
			}
			if sp.creatorExeced() {
				sp.leaveBusy()
				return false, true
			}
			hasWork := r.hasPendingSQ()
			sp.leaveBusy()
			if hasWork {
				return true, false
			}
			deadline = time.Now().Add(sp.idleDur)
		case <-(*timerPtr).C:
			if !sp.enterBusy() {
				return false, true
			}
			if sp.creatorExeced() {
				sp.leaveBusy()
				return false, true
			}
			hasWork := r.hasPendingSQ()
			sp.leaveBusy()
			if hasWork {
				return true, false
			}
		}
	}
}

// EnterSQPoll executes the io_uring_enter(2) submission, wakeup, and SQ_WAIT
// phase for an IORING_SETUP_SQPOLL ring without consuming SQEs on the caller.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) EnterSQPoll(t *kernel.Task, toSubmit uint32, flags uint32) (int, error) {
	sp := r.sqPoll
	if sp == nil {
		return 0, linuxerr.EINVAL
	}

	flushed := r.FlushOverflow(t)
	if flushed > 0 {
		sp.wake()
	}
	sp.adoptOwnerTask(t)

	if sp.creatorExeced() {
		r.stopSQPollAndCancelPending(t)
		return 0, linuxerr.EOWNERDEAD
	}
	if sp.dead.Load() != 0 {
		return 0, linuxerr.EOWNERDEAD
	}

	if flags&linux.IORING_ENTER_SQ_WAKEUP != 0 {
		sp.wake()
	}

	if flags&linux.IORING_ENTER_SQ_WAIT != 0 {
		if err := r.waitSQSpace(t); err != nil {
			return 0, err
		}
	}

	return int(toSubmit), nil
}

// waitSQSpace blocks t until the SQ ring has at least one free slot, the ring
// closes, the SQPOLL poller exits, or t is interrupted.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) waitSQSpace(t *kernel.Task) error {
	sp := r.sqPoll
	if sp == nil {
		return nil
	}

	checkDone := func() (done bool, err error) {
		r.mu.Lock()
		closed := r.closed
		r.mu.Unlock()
		if closed {
			return true, linuxerr.EBADF
		}
		if sp.creatorExeced() {
			r.stopSQPollAndCancelPending(t)
			return true, linuxerr.EOWNERDEAD
		}
		if sp.dead.Load() != 0 {
			return true, linuxerr.EOWNERDEAD
		}
		if r.sqHasSpace() {
			return true, nil
		}
		return false, nil
	}

	if done, err := checkDone(); done {
		return err
	}

	entry, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventHUp)
	r.cqQueue.EventRegister(&entry)
	defer r.cqQueue.EventUnregister(&entry)

	for {
		if done, err := checkDone(); done {
			return err
		}
		if t == nil {
			<-ch
			continue
		}
		if err := t.Block(ch); err != nil {
			if err == linuxerr.ErrInterrupted {
				// Linux io_sqpoll_wait_sq is void: breaking on a pending signal
				// returns to_submit from io_uring_enter rather than ERESTARTSYS.
				return nil
			}
			return err
		}
	}
}
