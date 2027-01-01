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
	goctx "context"
	"runtime"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/inet"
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
// reference. The poller goroutine holds a teardown reference from its spawn
// until its run exit defer (T-1), so Release never waits for it: Release and
// every other stopper except Shutdown call stopSQPollNoWait, and the exit
// defer clears the creator pointers. Inline opcodes under SQPOLL also defer
// external file/MM drops and offload target completions as defense in depth.
//
// Callers of sqPoll lifecycle helpers:
//   - validateAndInitSQPoll: New (ring.go)
//   - Ring.startSQPoll: New (ring.go), registerEnableRings (register.go)
//   - Ring.stopSQPoll: Shutdown (save.go)
//   - Ring.stopSQPollNoWait: Ring.Release (ring.go), onSQPollTaskExit,
//     onSQPollTaskExec, EnterSQPoll, waitSQSpace (sqpoll.go)
//   - Ring.signalSQPollStop: Ring.stopSQPoll, Ring.stopSQPollNoWait
//   - Ring.releaseSQPollResources: Ring.Release (ring.go)
//   - Ring.onSQPollTaskExit: onTaskExit (exit.go)
//   - Ring.onSQPollTaskExec: onTaskExec (exit.go)
//   - Ring.EnterSQPoll: ioUringEnterXplat (sys_iouring_xplat.go)
//   - sqPoll.enqueueTaskBound: issueChainFromSubmitterBatch,
//     issueDeferredFollowUp (link.go)
//
// +stateify savable
type sqPoll struct {
	ring    *Ring
	idleDur time.Duration
	sctx    context.Context `state:"nosave"`
	dropCtx context.Context `state:"nosave"`

	// Creator identity metadata captured at io_uring_setup. All fields except
	// creatorMM and creatorFDTable are immutable. Those two hold no long-lived
	// references, avoiding Ring.Release cycles; batches borrow temporary refs.
	// A permanent stop clears both pointers under mu (sqPoll.snapshot).
	// creatorFSContext, creatorMntNS, creatorUTSNS, creatorIPCNS,
	// creatorNetNS, and creatorCgroupNS hold real references for the life of
	// sqPoll (BL-1).
	creatorTG       *kernel.ThreadGroup
	creatorThread   kernel.ThreadIdentity
	creatorPIDNS    *kernel.PIDNamespace
	creatorUTSNS    *kernel.UTSNamespace
	creatorIPCNS    *kernel.IPCNamespace
	creatorNetNS    *inet.Namespace
	creatorCgroupNS *kernel.CgroupNamespace
	creatorCreds    *auth.Credentials
	creatorLimits   *limits.LimitSet
	creatorFutex    *futex.Manager
	creatorMemCgID  uint32
	creatorTGID     int32
	// +checklocks:mu
	creatorMM *mm.MemoryManager
	// +checklocks:mu
	creatorFDTable   *kernel.FDTable
	creatorFSContext *kernel.FSContext
	creatorMntNS     *vfs.MountNamespace

	wakeCh  chan struct{} `state:"nosave"`
	stopCh  chan struct{} `state:"nosave"`
	pauseCh chan struct{} `state:"nosave"`
	done    chan struct{} `state:"nosave"`

	dead          atomicbitops.Uint32
	backlogParked atomicbitops.Uint32 `state:"nosave"`

	busyWG sync.WaitGroup `state:"nosave"`

	// mu is a leaf lock guarding started, stopped, paused, stopClosed,
	// pauseClosed, capReleased, ownerTask, creatorMM, creatorFDTable, and gen.
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	started bool
	// +checklocks:mu
	stopped bool
	// +checklocks:mu
	paused bool
	// +checklocks:mu
	stopClosed bool `state:"nosave"`
	// +checklocks:mu
	pauseClosed bool `state:"nosave"`
	// +checklocks:mu
	capReleased bool
	// +checklocks:mu
	ownerTask *kernel.Task
	// pollerActive counts poller goroutines from their spawn until their
	// run exit defer. A paused poller that has not exited yet and the poller
	// that resumeSQPoll spawned behind it can both count. Whichever of a
	// stopper and an exit defer sees the poller stopped with no active
	// poller clears the creator pointers (M-7).
	//
	// +checklocks:mu
	pollerActive int `state:"nosave"`
	// +checklocks:mu
	gen uint64 `state:"nosave"`

	// creatorExecedOverride is set only by package unit tests running without a
	// platform-backed task image.
	creatorExecedOverride func(*mm.MemoryManager) bool `state:"nosave"`

	// busyHook is set only by package tests. The poller runs it inside every
	// busy section of consumeOnce. Tests set it after New starts the poller,
	// so it is atomic.
	busyHook atomic.Pointer[func()] `state:"nosave"`
}

// sqIdentity is a consistent snapshot of an SQPOLL poller's creator identity
// and liveness taken under sqPoll.mu.
type sqIdentity struct {
	mm      *mm.MemoryManager
	fdTable *kernel.FDTable
	gen     uint64
	live    bool
}

// +checklocks:sp.mu
func (sp *sqPoll) isLiveLocked() bool {
	return !sp.stopped && sp.dead.Load() == 0
}

// +checklocks:sp.mu
func (sp *sqPoll) snapshotLocked() sqIdentity {
	if !sp.isLiveLocked() {
		return sqIdentity{gen: sp.gen}
	}
	return sqIdentity{
		mm:      sp.creatorMM,
		fdTable: sp.creatorFDTable,
		gen:     sp.gen,
		live:    true,
	}
}

// snapshot returns a consistent view of sp's creator identity and liveness.
//
// +checklocksexclude:sp.mu
func (sp *sqPoll) snapshot() sqIdentity {
	if sp == nil {
		return sqIdentity{}
	}
	sp.mu.Lock()
	snap := sp.snapshotLocked()
	sp.mu.Unlock()
	return snap
}

// +checklocks:sp.mu
func (sp *sqPoll) clearCreatorPointersLocked() {
	sp.ownerTask = nil
	sp.creatorMM = nil
	sp.creatorFDTable = nil
	sp.gen++
}

// matchesTaskSelf reports whether calling task t (on its own goroutine) shares
// this live snapshot's non-nil MemoryManager and FDTable.
func (id sqIdentity) matchesTaskSelf(t *kernel.Task) bool {
	if t == nil || !id.live || id.mm == nil || id.fdTable == nil {
		return false
	}
	return t.MemoryManager() == id.mm && t.FDTable() == id.fdTable
}

// matchesTaskOther reports whether another task cand shares this live
// snapshot's non-nil MemoryManager and FDTable.
func (id sqIdentity) matchesTaskOther(cand *kernel.Task) bool {
	if cand == nil || !id.live || id.mm == nil || id.fdTable == nil {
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
	return curMM == id.mm && curFDT == id.fdTable
}

// afterLoad initializes only sp's own channels and pause flags (M-4).
// PrepareAfterRestore binds sctx and dropCtx after the graph loads.
func (sp *sqPoll) afterLoad(_ goctx.Context) {
	sp.wakeCh = make(chan struct{}, 1)
	sp.stopCh = make(chan struct{})
	sp.pauseCh = make(chan struct{})
	sp.done = make(chan struct{})
	sp.mu.Lock()
	if sp.stopped || sp.dead.Load() != 0 {
		sp.stopped = true
		sp.gen++
		sp.stopClosed = true
		close(sp.stopCh)
		sp.pauseClosed = true
		close(sp.pauseCh)
		close(sp.done)
	} else if sp.started {
		sp.paused = true
		sp.pauseClosed = true
		close(sp.pauseCh)
		close(sp.done)
	}
	sp.mu.Unlock()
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
		defer attachFile.DecRef(ctx)
		attachRing, ok := FromFile(attachFile)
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
		pauseCh: make(chan struct{}),
		done:    make(chan struct{}),
	}
	sp.dropCtx = sqPollDropCtx{Context: sctx, sp: sp}

	t := kernel.TaskFromContext(ctx)
	if t != nil {
		sp.creatorTG = t.ThreadGroup()
		sp.creatorThread = t.ThreadIdentity()
		sp.creatorPIDNS = t.PIDNamespace()
		sp.creatorUTSNS = t.GetUTSNamespace()
		sp.creatorIPCNS = t.GetIPCNamespace()
		sp.creatorNetNS = t.GetNetworkNamespace()
		sp.creatorCgroupNS = t.GetCgroupNamespace()
		sp.creatorCreds = t.Credentials()
		sp.creatorLimits = t.Limits()
		sp.creatorFutex = t.Futex()
		sp.creatorMemCgID = pgalloc.MemoryCgroupIDFromContext(t)
		sp.creatorTGID = int32(t.ThreadGroup().ID())
		sp.creatorMM = t.MemoryManager()
		sp.creatorFDTable = t.FDTable()
		if fsCtx := t.FSContext(); fsCtx != nil {
			fsCtx.IncRef()
			sp.creatorFSContext = fsCtx
		}
		if mntns := vfs.MountNamespaceFromContext(t); mntns != nil {
			// MountNamespaceFromContext already acquires a reference.
			sp.creatorMntNS = mntns
		}
		sp.ownerTask = t
	} else {
		sp.creatorTG = kernel.CallerThreadGroup(ctx)
		sp.creatorThread = kernel.ThreadIdentityFromContext(ctx)
		sp.creatorTGID, _ = auth.ThreadGroupIDFromContext(ctx)
		sp.creatorNetNS, _ = inet.NamespaceFromContext(ctx)
		sp.creatorPIDNS = kernel.PIDNamespaceFromContext(ctx)
		sp.creatorUTSNS = kernel.UTSNamespaceFromContext(ctx)
		sp.creatorIPCNS = kernel.IPCNamespaceFromContext(ctx)
		sp.creatorCgroupNS = kernel.GetCgroupNamespaceFromContext(ctx)
		sp.creatorCreds = auth.CredentialsFromContext(ctx)
		sp.creatorLimits = limits.FromContext(ctx)
		sp.creatorMemCgID = pgalloc.MemoryCgroupIDFromContext(ctx)
		sp.creatorMntNS = vfs.MountNamespaceFromContext(ctx)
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
	sp.pollerActive++
	stopCh, pauseCh, done := sp.stopCh, sp.pauseCh, sp.done
	// The poller holds a teardown reference until run exits (T-1).
	r.teardownRefs.Add(1)
	sp.mu.Unlock()

	r.registry.incSQPollActive()
	r.registry.spawn(goroutineSQPoll, func() { sp.run(nil, stopCh, pauseCh, done) })
}

// pauseSQPollUntil cleanly stops a running SQPOLL goroutine for checkpoint
// save before deadline without marking the poller dead or releasing its
// MaxSQPollRings budget slot (D-1).
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) pauseSQPollUntil(ctx goctx.Context, deadline time.Time) error {
	sp := r.sqPoll
	if sp == nil {
		return nil
	}
	sp.mu.Lock()
	if !sp.started || sp.stopped || sp.paused {
		sp.mu.Unlock()
		return nil
	}
	sp.paused = true
	if !sp.pauseClosed {
		sp.pauseClosed = true
		close(sp.pauseCh)
	}
	done := sp.done
	sp.mu.Unlock()

	return waitChanUntil(ctx, done, deadline)
}

// resumeSQPoll restarts an SQPOLL goroutine previously paused by pauseSQPollUntil
// or restored from a checkpoint bundle.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) resumeSQPoll() {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	sp.mu.Lock()
	if !sp.started || sp.stopped || !sp.paused || sp.dead.Load() != 0 {
		sp.mu.Unlock()
		return
	}
	prevDone := sp.done
	sp.paused = false
	sp.pauseCh = make(chan struct{})
	sp.pauseClosed = false
	sp.done = make(chan struct{})
	sp.pollerActive++
	stopCh, pauseCh, done := sp.stopCh, sp.pauseCh, sp.done
	r.teardownRefs.Add(1)
	sp.mu.Unlock()

	r.registry.incSQPollActive()
	r.registry.spawn(goroutineSQPoll, func() { sp.run(prevDone, stopCh, pauseCh, done) })
}

// stopSQPoll signals the SQPOLL goroutine to exit and waits until it can no
// longer touch Ring memory. Only Shutdown calls it: every other stopper uses
// stopSQPollNoWait.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) stopSQPoll(ctx context.Context) {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	started, done := r.signalSQPollStop()
	if !started {
		return
	}
	sp.busyWG.Wait()
	if sqPollFromDropCtx(ctx) != sp {
		<-done
	}
}

// stopSQPollNoWait signals the SQPOLL poller to stop without waiting for it
// and starts no goroutine. Release, creator exit and execve, and
// io_uring_enter after a creator execve call it: a poller batch may be
// blocked in a host call (a classification Stat, an opcode body, or a
// deferred file drop), and a task goroutine that waited would hold up
// Kernel.Pause. The poller clears the creator pointers and drops its
// teardown reference in its run exit defer.
//
// L-1: the dead creator's MemoryManager and FDTable stay pinned only by the
// running batch (borrowBatch IncUsers and TryIncRef). releaseAll drops both
// before the poller exits, and no new batch starts after the stop, so the pin
// lasts no longer than the host call already in progress, as for a worker.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) stopSQPollNoWait() {
	r.signalSQPollStop()
}

// signalSQPollStop marks the SQPOLL poller dead, closes its stop channel, and
// wakes SQ-space waiters without waiting for the poller. If no poller
// goroutine is active, it clears the creator pointers itself (M-7). It is
// idempotent.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) signalSQPollStop() (started bool, done chan struct{}) {
	sp := r.sqPoll
	if sp == nil {
		return false, nil
	}
	sp.dead.Store(1)

	sp.mu.Lock()
	sp.stopped = true
	if !sp.stopClosed {
		sp.stopClosed = true
		close(sp.stopCh)
	}
	sp.gen++
	if sp.pollerActive == 0 {
		sp.clearCreatorPointersLocked()
	}
	started = sp.started
	done = sp.done
	sp.mu.Unlock()

	r.wakeWaiters(waiter.WritableEvents | waiter.EventHUp)
	return started, done
}

// testReleaseCreatorRefsHook, when set by package tests, runs at the start of
// releaseCreatorRefs.
var testReleaseCreatorRefsHook atomic.Pointer[func()]

func setTestReleaseCreatorRefsHook(fn func()) {
	if fn == nil {
		testReleaseCreatorRefsHook.Store(nil)
		return
	}
	testReleaseCreatorRefsHook.Store(&fn)
}

// releaseCreatorRefs drops the long-lived creator FS and namespace references
// held by sp, using ctx for the drops. releaseResources calls it after the
// poller exited; New calls it on setup failure before startSQPoll runs.
func (sp *sqPoll) releaseCreatorRefs(ctx context.Context) {
	if sp == nil {
		return
	}
	if hp := testReleaseCreatorRefsHook.Load(); hp != nil && *hp != nil {
		(*hp)()
	}
	sp.mu.Lock()
	fsCtx := sp.creatorFSContext
	mntns := sp.creatorMntNS
	utsns := sp.creatorUTSNS
	ipcns := sp.creatorIPCNS
	netns := sp.creatorNetNS
	cgroupns := sp.creatorCgroupNS
	sp.creatorFSContext = nil
	sp.creatorMntNS = nil
	sp.creatorUTSNS = nil
	sp.creatorIPCNS = nil
	sp.creatorNetNS = nil
	sp.creatorCgroupNS = nil
	sp.mu.Unlock()

	if fsCtx != nil {
		fsCtx.DecRef(ctx)
	}
	if mntns != nil {
		mntns.DecRef(ctx)
	}
	if utsns != nil {
		utsns.DecRef(ctx)
	}
	if ipcns != nil {
		ipcns.DecRef(ctx)
	}
	if netns != nil {
		netns.DecRef(ctx)
	}
	if cgroupns != nil {
		cgroupns.DecRef(ctx)
	}
}

// releaseSQPollResources clears ownerTask, drops creator FS/mount namespace
// references, and releases the sandbox MaxSQPollRings cap slot once during
// Ring.Release. onDropLane is true only when the caller runs as a laneDrop
// job or with no registry.
func (r *Ring) releaseSQPollResources(ctx context.Context, onDropLane bool) {
	sp := r.sqPoll
	if sp == nil {
		return
	}
	sp.mu.Lock()
	sp.ownerTask = nil
	releaseCap := !sp.capReleased
	sp.capReleased = true
	sp.mu.Unlock()

	// A creator FS context or namespace drop can run filesystem release
	// code, so it runs on laneDrop: inline when releaseResources already
	// runs there, else as a job. A lanePin worker also has capDrop, so the
	// caller states the lane (LC-7). The SQPOLL slot returns at once. Use
	// the kernel supervisor context: sp.sctx is nil between afterLoad and
	// PrepareAfterRestore.
	if r.registry == nil || onDropLane {
		sp.releaseCreatorRefs(ctx)
	} else {
		r.registry.submitDrop(supervisorContext(r.k), func(dctx context.Context) { sp.releaseCreatorRefs(dctx) })
	}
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
func (r *Ring) onSQPollTaskExit(t *kernel.Task) {
	sp := r.sqPoll
	if sp == nil || t == nil {
		return
	}

	// Reassign task-bound owner if t was the current owner.
	var (
		fallback *kernel.Task
		snap     sqIdentity
	)
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG {
		snap = sp.snapshot()
		if snap.live {
			fallback = sp.findLiveTGTaskExcluding(t, snap)
		}
	}
	sp.mu.Lock()
	if sp.ownerTask == t {
		if sp.isLiveLocked() && sp.gen == snap.gen {
			sp.ownerTask = fallback
		} else {
			sp.ownerTask = nil
		}
	}
	sp.mu.Unlock()

	// Stop the poller once the creator thread group has exited, without
	// joining it from the exiting task.
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG && !sp.creatorTG.HasNonExitingTasks() {
		r.stopSQPollNoWait()
	}
}

// closeSQPollAdmission closes SQPOLL admission when t belongs to the creator
// thread group and that group execs or has no task left that is not exiting
// (LC-6). onTaskExit and onTaskExec call it just before cancelTaskRequests,
// so a batch request either joins r.inflight before admission closes and is
// swept, or is refused by revokedLocked.
//
// +checklocksexclude:r.mu
func (r *Ring) closeSQPollAdmission(t *kernel.Task, exec bool) {
	sp := r.sqPoll
	if sp == nil || t == nil || sp.creatorTG == nil || t.ThreadGroup() != sp.creatorTG {
		return
	}
	if !exec && sp.creatorTG.HasNonExitingTasks() {
		return
	}
	r.mu.Lock()
	r.sqPollAdmissionClosed.Store(1)
	r.mu.Unlock()
}

// onSQPollTaskExec stops the SQPOLL poller immediately when the creator thread
// group replaces its address space via execve.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) onSQPollTaskExec(t *kernel.Task) {
	sp := r.sqPoll
	if sp == nil || t == nil {
		return
	}
	if sp.creatorTG != nil && t.ThreadGroup() == sp.creatorTG {
		r.stopSQPollNoWait()
	}
}

func (sp *sqPoll) findLiveTGTaskExcluding(exclude *kernel.Task, snap sqIdentity) *kernel.Task {
	if sp == nil || sp.creatorTG == nil || !snap.live || snap.mm == nil || snap.fdTable == nil {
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
		if cand.ExitState() == kernel.TaskExitNone && snap.matchesTaskOther(cand) {
			return cand
		}
	}
	return nil
}

// creatorExecedWithMM reports whether the creator thread group replaced
// creatorMM through execve.
func (sp *sqPoll) creatorExecedWithMM(creatorMM *mm.MemoryManager) bool {
	if sp == nil {
		return false
	}
	if sp.creatorExecedOverride != nil {
		return sp.creatorExecedOverride(creatorMM)
	}
	if sp.creatorTG == nil || creatorMM == nil {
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
	return curMM != nil && curMM != creatorMM
}

func (sp *sqPoll) isStopping() bool {
	sp.mu.Lock()
	s := sp.stopped || sp.paused
	sp.mu.Unlock()
	return s
}

func (sp *sqPoll) isStoppingCh(stopCh, pauseCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return true
	case <-pauseCh:
		return true
	default:
		return false
	}
}

func (sp *sqPoll) enterBusy() bool {
	_, ok := sp.enterBusySnapshot()
	return ok
}

// +checklocksexclude:sp.mu
func (sp *sqPoll) enterBusySnapshot() (sqIdentity, bool) {
	sp.mu.Lock()
	if sp.stopped || sp.paused || sp.dead.Load() != 0 {
		sp.mu.Unlock()
		return sqIdentity{}, false
	}
	snap := sp.snapshotLocked()
	sp.busyWG.Add(1)
	sp.mu.Unlock()
	return snap, true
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
//
// +checklocksexclude:sp.mu
func (sp *sqPoll) resolveOwnerTask() *kernel.Task {
	if sp == nil {
		return nil
	}
	sp.mu.Lock()
	snap := sp.snapshotLocked()
	owner := sp.ownerTask
	sp.mu.Unlock()
	if !snap.live {
		return nil
	}
	if owner != nil && owner.ExitState() == kernel.TaskExitNone && snap.matchesTaskOther(owner) {
		return owner
	}
	fallback := sp.findLiveTGTaskExcluding(nil, snap)
	sp.mu.Lock()
	if !sp.isLiveLocked() || sp.gen != snap.gen {
		sp.mu.Unlock()
		return nil
	}
	if sp.ownerTask == owner {
		sp.ownerTask = fallback
	}
	owner = sp.ownerTask
	sp.mu.Unlock()
	return owner
}

// +checklocksexclude:sp.mu
func (sp *sqPoll) adoptOwnerTaskWithSnap(t *kernel.Task, snap sqIdentity, owner *kernel.Task) {
	if sp == nil || t == nil || !snap.live {
		return
	}
	compatible := snap.matchesTaskSelf(t)

	ownerValid := owner != nil && owner.ExitState() == kernel.TaskExitNone &&
		((owner == t && compatible) || (owner != t && snap.matchesTaskOther(owner)))
	if ownerValid {
		return
	}

	var fallback *kernel.Task
	if compatible {
		fallback = t
	} else {
		fallback = sp.findLiveTGTaskExcluding(nil, snap)
	}

	sp.mu.Lock()
	if sp.isLiveLocked() && sp.gen == snap.gen && sp.ownerTask == owner {
		sp.ownerTask = fallback
	}
	sp.mu.Unlock()
}

// enqueueTaskBound routes a task-bound SQPOLL request (in reqIssuing state) to
// a live compatible task sharing the creator's MemoryManager and FDTable.
//
// Rule (no ownerless park):
// A task-bound SQPOLL request never parks waiting for a future io_uring_enter
// caller to adopt it. When no live compatible owner exists (the creator thread
// group is exiting, execed, or unshared its FDTable, or no task created the
// ring), enqueueTaskBound completes the request immediately with ECANCELED off
// the SQPOLL busy section (Invariant B-1a). Parking an unadoptable request
// would race with an entering foreign peer that checks before the poller parks
// it, stranding the peer in Ring.Wait indefinitely.
// +checklocksexclude:sp.mu
func (sp *sqPoll) enqueueTaskBound(req *Request) {
	r := sp.ring
	if !sp.snapshot().live || req.cancelled.Load() != 0 {
		req.finishFromIssuingTimer(sp.sctx, req.canceledResult(sp.sctx, true))
		return
	}
	owner := sp.resolveOwnerTask()
	if owner == nil {
		sp.mu.Lock()
		snap := sp.snapshotLocked()
		if snap.live && sp.ownerTask != nil && sp.ownerTask.ExitState() == kernel.TaskExitNone {
			owner = sp.ownerTask
		}
		sp.mu.Unlock()
		if owner != nil && !snap.matchesTaskOther(owner) {
			owner = nil
		}
	}
	if owner == nil || !sp.snapshot().live {
		req.finishFromIssuingTimer(sp.sctx, req.canceledResult(sp.sctx, true))
		return
	}
	if req.ownerTask != owner || req.ownerTaskCtx == nil {
		oldTC := req.ownerTaskCtx
		newTC := r.registry.acquireTaskCtx(owner)
		// req is on r.inflight, so cancelTaskRequests reads its owner
		// under r.mu.
		r.mu.Lock()
		closed := r.closed
		revoked := closed
		if !closed {
			req.ownerTask = owner
			req.bindOwnerTaskCtx(newTC)
			revoked = r.revokedLocked(req)
		}
		r.mu.Unlock()
		if closed {
			newTC.release(r.registry)
		} else if oldTC != nil {
			oldTC.release(r.registry)
		}
		if revoked {
			req.finishFromIssuingTimer(sp.sctx, req.canceledResult(sp.sctx, true))
			return
		}
	}
	if req.tryEnqueueFromIssuing() {
		req.ownerTaskCtx.enqueue(req, false)
	}
}

// borrowBatch acquires temporary references to the creator's MemoryManager and
// FDTable for one SQPOLL submission pass. When dead is true, batch may still
// be non-nil to carry borrowed references that the caller must release via
// batch.releaseAll strictly after leaving busyWG.
//
// +checklocksexclude:sp.mu
func (sp *sqPoll) borrowBatch() (*sqPollBatch, bool) {
	var (
		snap      sqIdentity
		borrowedM *mm.MemoryManager
		borrowedF *kernel.FDTable
		mmFailed  bool
	)
	sp.mu.Lock()
	snap = sp.snapshotLocked()
	if snap.live {
		if snap.mm != nil {
			if snap.mm.IncUsers() {
				borrowedM = snap.mm
			} else {
				mmFailed = true
			}
		}
		if !mmFailed && snap.fdTable != nil && snap.fdTable.TryIncRef() {
			borrowedF = snap.fdTable
		}
	}
	sp.mu.Unlock()

	if !snap.live {
		return nil, true
	}
	if sp.creatorExecedWithMM(snap.mm) {
		if borrowedF != nil || borrowedM != nil {
			return &sqPollBatch{
				sp:      sp,
				sctx:    sp.sctx,
				mm:      borrowedM,
				fdTable: borrowedF,
			}, true
		}
		return nil, true
	}
	if mmFailed {
		return nil, true
	}

	baseID := capturedIdentity{
		k:        sp.ring.k,
		tg:       sp.creatorTG,
		thread:   sp.creatorThread,
		pidns:    sp.creatorPIDNS,
		utsns:    sp.creatorUTSNS,
		ipcns:    sp.creatorIPCNS,
		netns:    sp.creatorNetNS,
		cgroupns: sp.creatorCgroupNS,
		creds:    sp.creatorCreds,
		limits:   sp.creatorLimits,
		futexMgr: sp.creatorFutex,
		memCgID:  sp.creatorMemCgID,
		tgid:     sp.creatorTGID,
	}

	b := &sqPollBatch{
		sp:      sp,
		sctx:    sp.sctx,
		ctx:     newWorkerContext(&baseID),
		mm:      borrowedM,
		fdTable: borrowedF,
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
	// The poller has capNoBlock. sqPoll holds no reference to the creator's
	// memory manager or descriptor table, so the batch's references are the
	// last ones once the creator exits, execs, or unshares its table. A
	// reference that is not the last drops inline with one compare and
	// swap, which never tears the object down. The last reference goes to
	// lanePin, memory manager first, so the poller never closes a lingering
	// socket and a deferred file drop on laneDrop never delays it (LC-3,
	// LC-7).
	//
	// Drop the deferred references first, while the batch still holds its
	// own memory manager, descriptor table, and ring references, so that a
	// request's reference on those is never the last (merged-v2 v2.3). The
	// ring reference also keeps Ring.Release, which drops sp's creator
	// namespaces, from starting, so sp witnesses them.
	sp := b.sp
	reg := sp.ring.registry
	w := nsWitness{mnt: sp.creatorMntNS, uts: sp.creatorUTSNS, ipc: sp.creatorIPCNS, net: sp.creatorNetNS, cgroup: sp.creatorCgroupNS}
	for i := range b.deferredDrops {
		b.deferredDrops[i].dropNotLast(&w)
	}
	releaseDropped(b.sctx, reg, poolBase{sctx: b.sctx}, b.deferredDrops)
	b.deferredDrops = nil
	var pins refPins
	if b.mm != nil {
		if !b.mm.TryDecUsersNotLast() {
			pins.addMM(b.mm)
		}
		b.mm = nil
	}
	if b.fdTable != nil {
		if !b.fdTable.TryDecRefNotLast() {
			pins.addFDT(b.fdTable)
		}
		b.fdTable = nil
	}
	if !pins.empty() {
		pins.submit(reg, b.sctx)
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
		thread:   sp.creatorThread,
		pidns:    sp.creatorPIDNS,
		creds:    creds,
		limits:   sp.creatorLimits,
		futexMgr: sp.creatorFutex,
		memCgID:  sp.creatorMemCgID,
		tgid:     sp.creatorTGID,
	}
	if sp.creatorUTSNS != nil {
		sp.creatorUTSNS.IncRef()
		id.utsns = sp.creatorUTSNS
		id.hasUTSNS = true
	}
	if sp.creatorIPCNS != nil {
		sp.creatorIPCNS.IncRef()
		id.ipcns = sp.creatorIPCNS
		id.hasIPCNS = true
	}
	if sp.creatorNetNS != nil {
		sp.creatorNetNS.IncRef()
		id.netns = sp.creatorNetNS
		id.hasNetNS = true
	}
	if sp.creatorCgroupNS != nil {
		sp.creatorCgroupNS.IncRef()
		id.cgroupns = sp.creatorCgroupNS
		id.hasCgroupNS = true
	}

	if needMM {
		if sub.mm == nil || !sub.mm.IncUsers() {
			id.release(sp.sctx)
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
		if sp.creatorFSContext == nil || sp.creatorMntNS == nil {
			id.release(sp.sctx)
			return linuxerr.ENOENT
		}
		id.root = sp.creatorFSContext.RootDirectory()
		id.wd = sp.creatorFSContext.WorkingDirectory()
		id.umask = uint32(sp.creatorFSContext.Umask())
		id.hasFS = true
		if !id.root.Ok() || !id.wd.Ok() {
			id.release(sp.sctx)
			return linuxerr.ENOENT
		}
		sp.creatorMntNS.IncRef()
		id.mntns = sp.creatorMntNS
		id.hasMntNS = true
	}

	req.id = id
	req.idCaptured = true
	if owner := sp.resolveOwnerTask(); owner != nil {
		req.ownerTask = owner
		req.bindOwnerTaskCtx(r.registry.acquireTaskCtx(owner))
	}
	return nil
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
// closes, pauses for checkpoint, the creator thread group exits, or the creator
// calls execve.
func (sp *sqPoll) run(prevDone <-chan struct{}, stopCh, pauseCh <-chan struct{}, done chan struct{}) {
	r := sp.ring
	defer func() {
		sp.clearBacklogParked()
		wasPaused := false
		select {
		case <-pauseCh:
			wasPaused = true
		default:
		}
		sp.mu.Lock()
		isStopped := sp.stopped || sp.dead.Load() != 0
		markDead := !wasPaused || isStopped
		sp.pollerActive--
		if markDead {
			sp.dead.Store(1)
			sp.stopped = true
			if !sp.stopClosed {
				sp.stopClosed = true
				close(sp.stopCh)
			}
			sp.gen++
		}
		if sp.stopped && sp.pollerActive == 0 {
			// No batch can run now: every enterBusy runs on a poller
			// goroutine, and this was the last one (M-7).
			sp.clearCreatorPointersLocked()
		}
		sp.mu.Unlock()
		if markDead {
			r.wakeWaiters(waiter.WritableEvents | waiter.EventHUp)
		}
		r.registry.decSQPollActive()
		// Drop the poller's teardown reference before closing done so any
		// waiter woken by <-done observes teardownRefs already decremented
		// (for example, a subsequent Ring.Release taking the inline path).
		r.decTeardownRef()
		close(done)
	}()

	// If a previous pauseSQPollUntil timed out and rolled back before the prior
	// poller goroutine exited, wait for prevDone so at most one poller touches
	// ring memory at any instant (D-1), while remaining responsive to stop/pause.
	if prevDone != nil {
		select {
		case <-prevDone:
		case <-stopCh:
			return
		case <-pauseCh:
			return
		}
	}

	// Clear any stale IORING_SQ_NEED_WAKEUP left set by an idle phase that
	// exited on pauseCh during checkpoint quiesce.
	if !sp.enterBusy() {
		return
	}
	r.mem.andNotSQFlags(linux.IORING_SQ_NEED_WAKEUP)
	sp.leaveBusy()

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	idleStart := time.Now()
	dropStreak := 0

	for {
		if sp.isStoppingCh(stopCh, pauseCh) {
			return
		}

		// Phase 1 (Active): consume pending SQEs while available.
		submitted, progressed, backlogFull, dead := sp.consumeOnce(stopCh, pauseCh)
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
			if dropStreak < min(int(r.sqEntries), 64) {
				runtime.Gosched()
				continue
			}
			if sp.sleepInterval(&timer, sqPollInterval, stopCh, pauseCh) {
				return
			}
			dropStreak = 0
			if time.Since(idleStart) >= sp.idleDur {
				goto enterIdle
			}
			continue
		}

		// After the last SQE, yield with runtime.Gosched for up to 50 us
		// (bounded by sqPollActiveMaxYields for deterministic synctest).
		if !backlogFull && dropStreak == 0 {
			activeFound, stopped := sp.activeSpin(stopCh, pauseCh)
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
			pollFound, stopped := sp.pollUntilIdle(&timer, idleStart, stopCh, pauseCh)
			if stopped {
				return
			}
			if pollFound {
				dropStreak = 0
				continue
			}
		}

	enterIdle:
		// Phase 3 (Idle): store IORING_SQ_NEED_WAKEUP, re-test sq.tail once to
		// eliminate the lost-submission window, and block until woken, paused,
		// or stopped.
		snap, ok := sp.enterBusySnapshot()
		if !ok {
			return
		}
		if sp.creatorExecedWithMM(snap.mm) {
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
		case <-stopCh:
			sp.clearBacklogParked()
			return
		case <-pauseCh:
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

func (sp *sqPoll) sleepInterval(timerPtr **time.Timer, d time.Duration, stopCh, pauseCh <-chan struct{}) (stopped bool) {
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
	case <-stopCh:
		return true
	case <-pauseCh:
		return true
	case <-(*timerPtr).C:
		return false
	}
}

func (sp *sqPoll) consumeOnce(stopCh, pauseCh <-chan struct{}) (submitted int, progressed bool, backlogFull bool, dead bool) {
	r := sp.ring
	snap, ok := sp.enterBusySnapshot()
	if !ok {
		return 0, false, false, true
	}
	if h := sp.busyHook.Load(); h != nil {
		(*h)()
	}
	if !r.hasPendingSQ() {
		if sp.creatorExecedWithMM(snap.mm) {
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
		if batch != nil {
			batch.ringRef = true
			sp.leaveBusy()
			batch.releaseAll()
		} else {
			sp.leaveBusy()
			r.vfsfd.DecRef(sp.dropCtx)
		}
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
	if sp.isStoppingCh(stopCh, pauseCh) {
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

func (sp *sqPoll) activeSpin(stopCh, pauseCh <-chan struct{}) (found bool, stopped bool) {
	r := sp.ring
	spinEnd := time.Now().Add(sqPollActiveSpinMax)
	for range sqPollActiveMaxYields {
		if sp.isStoppingCh(stopCh, pauseCh) {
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

func (sp *sqPoll) pollUntilIdle(timerPtr **time.Timer, idleStart time.Time, stopCh, pauseCh <-chan struct{}) (found bool, stopped bool) {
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
		case <-stopCh:
			return false, true
		case <-pauseCh:
			return false, true
		case <-sp.wakeCh:
			snap, ok := sp.enterBusySnapshot()
			if !ok {
				return false, true
			}
			if sp.creatorExecedWithMM(snap.mm) {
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
			snap, ok := sp.enterBusySnapshot()
			if !ok {
				return false, true
			}
			if sp.creatorExecedWithMM(snap.mm) {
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
	if r.isDisabled() {
		return 0, linuxerr.EBADFD
	}
	sp := r.sqPoll
	if sp == nil {
		return 0, linuxerr.EINVAL
	}

	flushed := r.FlushOverflow(t)
	if flushed > 0 {
		sp.wake()
	}

	sp.mu.Lock()
	snap := sp.snapshotLocked()
	owner := sp.ownerTask
	sp.mu.Unlock()
	if !snap.live {
		return 0, linuxerr.EOWNERDEAD
	}
	if sp.creatorExecedWithMM(snap.mm) {
		r.stopSQPollNoWait()
		return 0, linuxerr.EOWNERDEAD
	}
	sp.adoptOwnerTaskWithSnap(t, snap, owner)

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
		snap := sp.snapshot()
		if !snap.live {
			return true, linuxerr.EOWNERDEAD
		}
		if sp.creatorExecedWithMM(snap.mm) {
			r.stopSQPollNoWait()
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
	qw := registerTransientQueueWaiter(&r.cqQueue, &entry, &r.unsavableCQWaiters)
	defer qw.unregister()
	var tc *taskCtx
	if t != nil {
		tc = r.registry.acquireTaskCtx(t)
		if tc != nil {
			tc.setEnterWakeCh(ch, false)
			defer func() {
				hasPending, deferredRings := tc.clearEnterWakeCh(ch)
				if hasPending {
					tc.drain(t, false)
				}
				for _, dr := range deferredRings {
					dr.scheduleTaskWorkNotify()
				}
				tc.release(r.registry)
			}()
		}
	}

	for {
		if tc != nil {
			tc.drain(t, false)
		}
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
