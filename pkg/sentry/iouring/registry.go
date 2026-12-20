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
	"context"
	"math"
	"time"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sync"
)

const kernelRegistryKey = "gvx.iouring"

// Limits bounds io_uring resources for one sandbox.
//
// +stateify savable
type Limits struct {
	MaxRings                 int
	MaxInflight              int
	MaxWorkers               int
	MaxSQPollRings           int
	MaxFixedFiles            int
	MaxFixedBuffers          int
	MaxPersonalities         int
	MaxPersonalitiesPerRing  int
	MaxRegisteredRingFDs     int
	MaxPbufGroups            int
	MaxPbufLegacyBuffers     int
	MaxPbufRingEntries       int
	MaxRegisteredBufferBytes uint64
	MaxPrepCopyBytes         uint64
	SQPollIdleMax            time.Duration
}

// DefaultLimits returns the default per-sandbox io_uring resource bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxRings:                 1024,
		MaxInflight:              65536,
		MaxWorkers:               64,
		MaxSQPollRings:           4,
		MaxFixedFiles:            65536,
		MaxFixedBuffers:          65536,
		MaxPersonalities:         65536,
		MaxPersonalitiesPerRing:  math.MaxUint16,
		MaxRegisteredRingFDs:     defaultMaxRegisteredRingFDs,
		MaxPbufGroups:            4096,
		MaxPbufLegacyBuffers:     65536,
		MaxPbufRingEntries:       262144,
		MaxRegisteredBufferBytes: 1 << 30,
		MaxPrepCopyBytes:         16 << 20,
		SQPollIdleMax:            time.Second,
	}
}

func normalizeLimits(l Limits) (Limits, error) {
	if l.MaxRings < 0 || l.MaxInflight < 0 || l.MaxWorkers < 0 || l.MaxSQPollRings < 0 ||
		l.MaxFixedFiles < 0 || l.MaxFixedBuffers < 0 || l.MaxPersonalities < 0 || l.MaxPersonalitiesPerRing < 0 || l.MaxRegisteredRingFDs < 0 ||
		l.MaxPbufGroups < 0 || l.MaxPbufLegacyBuffers < 0 ||
		l.MaxPbufRingEntries < 0 || l.SQPollIdleMax < 0 {
		return Limits{}, linuxerr.EINVAL
	}
	def := DefaultLimits()
	if l.MaxRings == 0 {
		l.MaxRings = def.MaxRings
	}
	if l.MaxInflight == 0 {
		l.MaxInflight = def.MaxInflight
	}
	if l.MaxWorkers == 0 {
		l.MaxWorkers = def.MaxWorkers
	}
	if l.MaxSQPollRings == 0 {
		l.MaxSQPollRings = def.MaxSQPollRings
	}
	if l.MaxFixedFiles == 0 {
		l.MaxFixedFiles = def.MaxFixedFiles
	}
	if l.MaxFixedBuffers == 0 {
		l.MaxFixedBuffers = def.MaxFixedBuffers
	}
	if l.MaxPersonalities == 0 {
		l.MaxPersonalities = def.MaxPersonalities
	}
	if l.MaxPersonalitiesPerRing == 0 {
		l.MaxPersonalitiesPerRing = def.MaxPersonalitiesPerRing
	} else if l.MaxPersonalitiesPerRing > math.MaxUint16 {
		l.MaxPersonalitiesPerRing = math.MaxUint16
	}
	if l.MaxRegisteredRingFDs == 0 {
		l.MaxRegisteredRingFDs = def.MaxRegisteredRingFDs
	}
	if l.MaxPbufGroups == 0 {
		l.MaxPbufGroups = def.MaxPbufGroups
	}
	if l.MaxPbufLegacyBuffers == 0 {
		l.MaxPbufLegacyBuffers = def.MaxPbufLegacyBuffers
	}
	if l.MaxPbufRingEntries == 0 {
		l.MaxPbufRingEntries = def.MaxPbufRingEntries
	}
	if l.MaxRegisteredBufferBytes == 0 {
		l.MaxRegisteredBufferBytes = def.MaxRegisteredBufferBytes
	}
	if l.MaxPrepCopyBytes == 0 {
		l.MaxPrepCopyBytes = def.MaxPrepCopyBytes
	}
	if l.SQPollIdleMax == 0 {
		l.SQPollIdleMax = def.SQPollIdleMax
	}
	return l, nil
}

// Registry tracks per-Kernel io_uring limits, active ring counts, in-flight
// plus overflow CQE reservations, per-task contexts, and the bounded worker
// pool.
//
// +stateify savable
type Registry struct {
	mu sync.Mutex `state:"nosave"`

	// +checklocks:mu
	limits Limits

	// +checklocks:mu
	rings int

	// +checklocks:mu
	ringSet map[*Ring]bool

	// +checklocks:mu
	inflight int

	// +checklocks:mu
	fixedFiles int

	// +checklocks:mu
	personalities int

	// +checklocks:mu
	pbufGroups int

	// +checklocks:mu
	pbufLegacyBuffers int

	// +checklocks:mu
	pbufRingEntries int

	// +checklocks:mu
	registeredBufferBytes uint64

	// +checklocks:mu
	prepCopyBytes uint64

	// +checklocks:mu
	fixedBuffers int

	// +checklocks:mu
	fixedBufLockedByUID map[auth.KUID]uint64

	// +checklocks:mu
	sqPollRings int

	// +checklocks:mu
	tasks map[*kernel.Task]*taskCtx

	sqPollActive        atomicbitops.Int32  `state:"nosave"`
	sqPollBacklogParked atomicbitops.Int32  `state:"nosave"`
	restoredPending     atomicbitops.Uint32 `state:"nosave"`
	restoredPrepared    atomicbitops.Uint32 `state:"nosave"`
	workerBlockWaiters  atomicbitops.Int32  `state:"nosave"`

	// teardownRings counts rings between Ring.Release and the end of
	// releaseResources. Such a ring has a zero reference count, so
	// snapshotRings skips it; checkpoint quiesce fails until it is zero.
	teardownRings atomicbitops.Int32 `state:"nosave"`

	// cbState packs the quiescing flag in bit 63 (cbQuiescingBit) and the
	// count of in-flight foreign pollCallback.NotifyEvent calls in bits 0..62.
	// enterForeignCallback acquires no locks and returns false once bit 63 is
	// set; beginQuiesceCallbacks sets bit 63 and waits on cbIdleCh until the
	// count reaches 0, joining every callback that passed before quiesce began.
	cbState atomicbitops.Uint64 `state:"nosave"`
	cbMu    sync.Mutex          `state:"nosave"`
	// +checklocks:cbMu
	cbIdleCh chan struct{} `state:"nosave"`

	// timerCbMu tracks in-flight ktime.Listener.NotifyTimer callbacks so
	// QuiesceForSave joins every timer expiry that fired before tm.Pause().
	timerCbMu sync.Mutex `state:"nosave"`
	// +checklocks:timerCbMu
	timerCbActive int `state:"nosave"`
	// +checklocks:timerCbMu
	timerCbIdleCh chan struct{} `state:"nosave"`

	workers *workerPool `state:"nosave"`

	// goroutines counts every live engine goroutine of this sandbox. Each
	// goroutine starts through Registry.spawn or goroutineTracker.spawn
	// (spawn.go), so QuiesceForSave and Shutdown wait on one count.
	goroutines goroutineTracker `state:"nosave"`

	// pool runs the off-task lifecycle work of this sandbox on three lanes
	// (pool.go). Its workers start through goroutines.
	pool lifecyclePool `state:"nosave"`

	// gatedWaiters counts req.waitEntry registrations made through
	// registerGatedWaiter or registerGatedChildWaiter (callbacks.go) and not
	// yet removed by unregisterWaiterOnce. verifyQuiesced matches it against
	// the requests with waitRegistered set. PrepareAfterRestore rebuilds it.
	gatedWaiters atomicbitops.Int64 `state:"nosave"`

	// futexWatchers counts live ParkFutexWait watcher goroutines, at most
	// maxFutexWatchers.
	futexWatchers atomicbitops.Int64 `state:"nosave"`

	// hooksHeld tracks whether this Registry holds a task-hook registration
	// refcount from acquireTaskHooks, released once in Shutdown.
	hooksHeld atomicbitops.Uint32 `state:"nosave"`

	// activeTasks mirrors len(tasks) for lock-free fast-path exits in
	// onTaskExit, onTaskPreExec, and onTaskExec.
	activeTasks atomicbitops.Int64 `state:"nosave"`
}

// maxFutexWatchers bounds the futex watcher goroutines of one sandbox. Each
// parked FUTEX_WAIT or FUTEX_WAITV runs one watcher, and MaxInflight alone
// would allow 65536 of them by default.
const maxFutexWatchers = 4096

// tryReserveFutexWatcher reserves one futex watcher goroutine. It reports
// false when the sandbox already runs maxFutexWatchers watchers.
func (reg *Registry) tryReserveFutexWatcher() bool {
	if reg == nil {
		return true
	}
	for {
		n := reg.futexWatchers.Load()
		if n >= maxFutexWatchers {
			return false
		}
		if reg.futexWatchers.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// releaseFutexWatcher returns a reservation of tryReserveFutexWatcher.
func (reg *Registry) releaseFutexWatcher() {
	if reg != nil {
		reg.futexWatchers.Add(-1)
	}
}

const cbQuiescingBit uint64 = 1 << 63

func (reg *Registry) afterLoad(_ context.Context) {
	reg.mu.Lock()
	maxW := reg.limits.MaxWorkers
	if reg.ringSet == nil {
		reg.ringSet = make(map[*Ring]bool)
	}
	if reg.tasks == nil {
		reg.tasks = make(map[*kernel.Task]*taskCtx)
	}
	taskCnt := int64(len(reg.tasks))
	reg.mu.Unlock()
	reg.activeTasks.Store(taskCnt)
	reg.workers = newWorkerPool(maxW, &reg.goroutines)
	reg.workers.closeGate()
	reg.pool.init(&reg.goroutines)
	reg.pool.lanes[laneDrop].onJobDone = reg.wakeBacklogParked
	reg.pool.lanes[lanePin].onJobDone = reg.wakeBacklogParked
	acquireTaskHooks()
	reg.hooksHeld.Store(1)
	reg.cbState.Store(cbQuiescingBit)
	reg.restoredPending.Store(1)
}

func (reg *Registry) isQuiescing() bool {
	return reg != nil && reg.cbState.Load()&cbQuiescingBit != 0
}

// enterForeignCallback attempts to enter a foreign pollCallback.NotifyEvent
// callback without blocking. Returns false once checkpoint quiesce begins.
func (reg *Registry) enterForeignCallback() bool {
	if reg == nil {
		return true
	}
	for {
		cur := reg.cbState.Load()
		if cur&cbQuiescingBit != 0 {
			return false
		}
		if reg.cbState.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// exitForeignCallback pairs with a true return from enterForeignCallback.
//
// +checklocksexclude:reg.cbMu
func (reg *Registry) exitForeignCallback() {
	if reg == nil {
		return
	}
	if reg.cbState.Add(^uint64(0)) == cbQuiescingBit {
		reg.cbMu.Lock()
		if reg.cbIdleCh != nil {
			close(reg.cbIdleCh)
			reg.cbIdleCh = nil
		}
		reg.cbMu.Unlock()
	}
}

// beginQuiesceCallbacksUntil sets cbQuiescingBit so future NotifyEvent calls
// return immediately without touching Request/Ring/taskCtx state, and waits
// until deadline for every mid-flight NotifyEvent that entered earlier to exit
// (D-1).
//
// +checklocksexclude:reg.cbMu
func (reg *Registry) beginQuiesceCallbacksUntil(ctx context.Context, deadline time.Time) error {
	if reg == nil {
		return nil
	}
	for {
		cur := reg.cbState.Load()
		if cur&cbQuiescingBit != 0 {
			break
		}
		if reg.cbState.CompareAndSwap(cur, cur|cbQuiescingBit) {
			break
		}
	}
	for {
		if reg.cbState.Load() == cbQuiescingBit {
			return nil
		}
		reg.cbMu.Lock()
		if reg.cbState.Load() == cbQuiescingBit {
			reg.cbMu.Unlock()
			return nil
		}
		ch := reg.cbIdleCh
		if ch == nil {
			ch = make(chan struct{})
			reg.cbIdleCh = ch
		}
		reg.cbMu.Unlock()
		if err := waitChanUntil(ctx, ch, deadline); err != nil {
			return err
		}
	}
}

// endQuiesceCallbacks clears cbQuiescingBit so foreign callbacks resume.
func (reg *Registry) endQuiesceCallbacks() {
	if reg == nil {
		return
	}
	for {
		cur := reg.cbState.Load()
		if cur&cbQuiescingBit == 0 {
			return
		}
		if reg.cbState.CompareAndSwap(cur, cur&^cbQuiescingBit) {
			return
		}
	}
}

// enterTimerCallback records an active ktime.Listener.NotifyTimer invocation.
//
// +checklocksexclude:reg.timerCbMu
func (reg *Registry) enterTimerCallback() {
	if reg == nil {
		return
	}
	reg.timerCbMu.Lock()
	reg.timerCbActive++
	reg.timerCbMu.Unlock()
}

// exitTimerCallback pairs with enterTimerCallback.
//
// +checklocksexclude:reg.timerCbMu
func (reg *Registry) exitTimerCallback() {
	if reg == nil {
		return
	}
	reg.timerCbMu.Lock()
	reg.timerCbActive--
	if reg.timerCbActive == 0 && reg.timerCbIdleCh != nil {
		close(reg.timerCbIdleCh)
		reg.timerCbIdleCh = nil
	}
	reg.timerCbMu.Unlock()
}

// waitTimerCallbacksIdle blocks until all in-flight NotifyTimer calls return.
//
// +checklocksexclude:reg.timerCbMu
func (reg *Registry) waitTimerCallbacksIdle() {
	if reg == nil {
		return
	}
	for {
		reg.timerCbMu.Lock()
		if reg.timerCbActive == 0 {
			reg.timerCbMu.Unlock()
			return
		}
		ch := reg.timerCbIdleCh
		if ch == nil {
			ch = make(chan struct{})
			reg.timerCbIdleCh = ch
		}
		reg.timerCbMu.Unlock()
		<-ch
	}
}

// waitTimerCallbacksIdleUntil blocks until all in-flight NotifyTimer calls
// return or deadline/ctx expires (D-1).
//
// +checklocksexclude:reg.timerCbMu
func (reg *Registry) waitTimerCallbacksIdleUntil(ctx context.Context, deadline time.Time) error {
	if reg == nil {
		return nil
	}
	for {
		reg.timerCbMu.Lock()
		if reg.timerCbActive == 0 {
			reg.timerCbMu.Unlock()
			return nil
		}
		ch := reg.timerCbIdleCh
		if ch == nil {
			ch = make(chan struct{})
			reg.timerCbIdleCh = ch
		}
		reg.timerCbMu.Unlock()
		if err := waitChanUntil(ctx, ch, deadline); err != nil {
			return err
		}
	}
}

// liveEngineGoroutines returns the count of live engine goroutines plus the
// foreign callbacks that are running inside the engine. After QuiesceForSave
// returns nil, this count must be 0.
//
// The goroutine part comes from Registry.goroutines, which counts every
// engine goroutine mechanically (spawn.go). The callback part covers
// pollCallback.NotifyEvent calls (cbState) and timeoutListener.NotifyTimer
// calls (timerCbActive) that foreign goroutines run (callbacks.go).
func (reg *Registry) liveEngineGoroutines() int {
	if reg == nil {
		return 0
	}
	n := reg.goroutines.count(0, true)
	n += int(reg.cbState.Load() &^ cbQuiescingBit)

	reg.timerCbMu.Lock()
	n += reg.timerCbActive
	reg.timerCbMu.Unlock()
	return n
}

func newRegistry() *Registry {
	def := DefaultLimits()
	reg := &Registry{
		limits:  def,
		ringSet: make(map[*Ring]bool),
		tasks:   make(map[*kernel.Task]*taskCtx),
	}
	reg.workers = newWorkerPool(def.MaxWorkers, &reg.goroutines)
	reg.pool.init(&reg.goroutines)
	reg.pool.lanes[laneDrop].onJobDone = reg.wakeBacklogParked
	reg.pool.lanes[lanePin].onJobDone = reg.wakeBacklogParked
	acquireTaskHooks()
	reg.hooksHeld.Store(1)
	return reg
}

func existingRegistryFor(k *kernel.Kernel) *Registry {
	if k == nil {
		return nil
	}
	v, ok := k.ExtensionState(kernelRegistryKey)
	if !ok || v == nil {
		return nil
	}
	return v.(*Registry)
}

func (reg *Registry) taskCount() int64 {
	if reg == nil {
		return 0
	}
	return reg.activeTasks.Load()
}

func registryFor(k *kernel.Kernel) *Registry {
	if k == nil {
		return nil
	}
	v := k.LoadOrStoreExtensionState(kernelRegistryKey, func() any {
		return newRegistry()
	})
	return v.(*Registry)
}

// SetLimits configures per-sandbox io_uring limits on k. Zero fields select
// defaults, and negative fields return EINVAL.
func SetLimits(k *kernel.Kernel, l Limits) error {
	if k == nil {
		return linuxerr.EINVAL
	}
	norm, err := normalizeLimits(l)
	if err != nil {
		return err
	}
	reg := registryFor(k)
	reg.mu.Lock()
	reg.limits = norm
	reg.mu.Unlock()
	reg.workers.setMaxWorkers(norm.MaxWorkers)
	return nil
}

// lookupTaskCtx returns an existing per-task context for t without allocating.
//
// +checklocksexclude:reg.mu
func (reg *Registry) lookupTaskCtx(t *kernel.Task) *taskCtx {
	if reg == nil || t == nil {
		return nil
	}
	reg.mu.Lock()
	tc := reg.tasks[t]
	reg.mu.Unlock()
	return tc
}

// acquireTaskCtx returns the per-task io_uring context for t with an active
// reference that the caller must release via tc.release(reg).
//
// Task-exit taskCtx invariant (NEW-4):
// Once t.ExitState() != kernel.TaskExitNone, t never returns to user space to
// drain TaskWork, and onTaskExit may already have run and pruned t's previous
// taskCtx. Every taskCtx returned for a task whose ExitState is not
// TaskExitNone sets tc.exited = true and tc.exitedAtomic = 1 before returning.
// Because Task.exitState leaves TaskExitNone strictly before onTaskExit calls
// markExitedAndDrain and prunes reg.tasks[t], a fresh taskCtx created after
// onTaskExit always enters exited state immediately so taskCtx.enqueue cancels
// requests via spawnCancel rather than stranding them until ring close.
//
// Callers audited:
//   - sqPoll.enqueueTaskBound (sqpoll.go): routes task-bound SQPOLL requests;
//     an exited tc triggers immediate cancel in tc.enqueue.
//   - Ring.captureSQPollIdentity (sqpoll.go): pins ownerTaskCtx for SQPOLL
//     requests; isExited reports true and tc.enqueue cancels.
//   - Ring.captureDeferredIdentity (link.go): submitter is live in enter.
//   - Ring.issueChainFromSubmitterBatch (link.go): submitter is live in enter.
//   - Ring.Wait (wait.go): caller is live in enter.
//   - Ring.registerRingFDs / unregisterRingFDs (ringfd.go): caller is live.
//
// +checklocksexclude:reg.mu
func (reg *Registry) acquireTaskCtx(t *kernel.Task) *taskCtx {
	if reg == nil || t == nil {
		return nil
	}
	for {
		reg.mu.Lock()
		if reg.tasks == nil {
			reg.tasks = make(map[*kernel.Task]*taskCtx)
		}
		tc, ok := reg.tasks[t]
		if !ok {
			tc = newTaskCtx(t, reg)
			reg.tasks[t] = tc
			reg.activeTasks.Store(int64(len(reg.tasks)))
		}
		reg.mu.Unlock()

		tc.mu.Lock()
		if tc.pruned {
			tc.mu.Unlock()
			continue
		}
		if t.ExitState() != kernel.TaskExitNone {
			tc.exited = true
			tc.exitedAtomic.Store(1)
		}
		tc.refs++
		tc.mu.Unlock()
		return tc
	}
}

// pruneTaskCtxIfEmpty removes tc from reg.tasks when it holds no queued work,
// no active wait channel, and no live references.
//
// Lock order: acquires tc.mu (rank 5) then leaf reg.mu.
//
// +checklocksexclude:tc.mu
// +checklocksexclude:reg.mu
func (reg *Registry) pruneTaskCtxIfEmpty(tc *taskCtx) {
	if reg == nil || tc == nil {
		return
	}
	tc.mu.Lock()
	if !tc.isEmptyLocked() || tc.pruned {
		tc.mu.Unlock()
		return
	}
	tc.pruned = true
	reg.mu.Lock()
	if reg.tasks[tc.task] == tc {
		delete(reg.tasks, tc.task)
		reg.activeTasks.Store(int64(len(reg.tasks)))
	}
	reg.mu.Unlock()
	tc.mu.Unlock()
}

// taskCtxCount returns the number of live per-task contexts for tests.
//
// +checklocksexclude:reg.mu
func (reg *Registry) taskCtxCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return len(reg.tasks)
}

// workerCount returns active running and queued worker items for this sandbox.
func (reg *Registry) workerCount() int {
	if reg == nil || reg.workers == nil {
		return 0
	}
	return reg.workers.activeCount()
}

// LimitsOf returns the active Limits for k, or DefaultLimits if k is nil or
// has no initialized Registry.
func LimitsOf(k *kernel.Kernel) Limits {
	reg := existingRegistryFor(k)
	if reg == nil {
		return DefaultLimits()
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.limits
}

// tryAcquireRing reserves one ring slot against MaxRings.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryAcquireRing() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.rings >= reg.limits.MaxRings {
		return linuxerr.ENOMEM
	}
	reg.rings++
	return nil
}

// registerRing records r in the sandbox's live ring set after initialization.
//
// +checklocksexclude:reg.mu
func (reg *Registry) registerRing(r *Ring) {
	if reg == nil || r == nil {
		return
	}
	reg.mu.Lock()
	if reg.ringSet == nil {
		reg.ringSet = make(map[*Ring]bool)
	}
	reg.ringSet[r] = true
	reg.mu.Unlock()
}

// unregisterRing removes r from the sandbox's live ring set during Release.
//
// +checklocksexclude:reg.mu
func (reg *Registry) unregisterRing(r *Ring) {
	if reg == nil || r == nil {
		return
	}
	reg.mu.Lock()
	delete(reg.ringSet, r)
	reg.mu.Unlock()
}

// snapshotRings returns every live ring in reg with an acquired vfsfd
// reference that the caller must release via DecRef.
//
// +checklocksexclude:reg.mu
func (reg *Registry) snapshotRings() []*Ring {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	if len(reg.ringSet) == 0 {
		reg.mu.Unlock()
		return nil
	}
	out := make([]*Ring, 0, len(reg.ringSet))
	for r := range reg.ringSet {
		if r.vfsfd.TryIncRef() {
			out = append(out, r)
		}
	}
	reg.mu.Unlock()
	return out
}

// beginRingTeardown counts a ring whose Release started.
func (reg *Registry) beginRingTeardown() {
	if reg != nil {
		reg.teardownRings.Add(1)
	}
}

// endRingTeardown ends the teardown that beginRingTeardown counted.
func (reg *Registry) endRingTeardown() {
	if reg != nil {
		reg.teardownRings.Add(-1)
	}
}

// releaseRing releases one ring slot back to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseRing() {
	if reg == nil {
		return
	}
	reg.mu.Lock()
	if reg.rings > 0 {
		reg.rings--
	}
	reg.mu.Unlock()
}

// tryReserveInflight reserves one slot against MaxInflight before consuming an
// SQE. The slot stays reserved while the request runs or while its CQE waits in
// the overflow list.
//
// Queued and running laneDrop jobs count against MaxInflight too (Invariant
// LC-12). A completed request can leave a drop job behind, and laneDrop jobs
// can block in host calls, so without the charge a guest could queue drop
// jobs without bound.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveInflight() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if !reg.hasInflightRoomLocked() {
		return linuxerr.EBUSY
	}
	reg.inflight++
	return nil
}

// hasInflightRoomLocked reports whether reserved slots and blocking lifecycle
// drop/pin jobs leave room under MaxInflight.
//
// +checklocks:reg.mu
func (reg *Registry) hasInflightRoomLocked() bool {
	return int64(reg.inflight)+reg.pool.dropJobs()+reg.pool.pinJobs() < int64(reg.limits.MaxInflight)
}

// wakeBacklogParked wakes SQPOLL pollers parked on a full inflight backlog
// after a laneDrop job finishes. The job count decrement and the load of
// sqPollBacklogParked are sequentially consistent. A poller stores
// backlogParked before hasInflightRoom loads the count, so either the poller
// sees the freed slot or this load sees the parked poller.
//
// +checklocksexclude:reg.mu
func (reg *Registry) wakeBacklogParked() {
	if reg.sqPollBacklogParked.Load() == 0 {
		return
	}
	reg.mu.Lock()
	toWake := reg.backlogParkedPollersLocked()
	reg.mu.Unlock()
	for _, sp := range toWake {
		sp.wake()
	}
}

// backlogParkedPollersLocked returns the parked SQPOLL pollers when the
// sandbox has inflight room.
//
// +checklocks:reg.mu
func (reg *Registry) backlogParkedPollersLocked() []*sqPoll {
	if !reg.hasInflightRoomLocked() || reg.sqPollBacklogParked.Load() == 0 {
		return nil
	}
	var toWake []*sqPoll
	for r := range reg.ringSet {
		if r.sqPoll != nil && r.sqPoll.backlogParked.Load() != 0 {
			toWake = append(toWake, r.sqPoll)
		}
	}
	return toWake
}

// hasInflightRoom reports whether the sandbox has at least one free inflight
// reservation slot.
//
// +checklocksexclude:reg.mu
func (reg *Registry) hasInflightRoom() bool {
	if reg == nil {
		return true
	}
	reg.mu.Lock()
	has := reg.hasInflightRoomLocked()
	reg.mu.Unlock()
	return has
}

// incSQPollBacklogParked records that an SQPOLL poller is parking on an EBUSY
// inflight backlog (N-1).
func (reg *Registry) incSQPollBacklogParked() {
	if reg != nil {
		reg.sqPollBacklogParked.Add(1)
	}
}

// decSQPollBacklogParked records that an SQPOLL poller left backlog-parked
// state (N-1).
func (reg *Registry) decSQPollBacklogParked() {
	if reg != nil {
		reg.sqPollBacklogParked.Add(-1)
	}
}

// releaseInflight releases n reserved slots back to the sandbox budget and
// wakes any SQPOLL poller parked after an EBUSY backlog (MN-2, N-1).
//
// No-lost-wake ordering (serialized on reg.mu):
// sqPoll.run calls markBacklogParked (setting sp.backlogParked=1 and
// incrementing reg.sqPollBacklogParked) before calling reg.hasInflightRoom
// (which locks reg.mu). releaseInflight decrements reg.inflight under reg.mu
// before reading reg.sqPollBacklogParked and r.sqPoll.backlogParked. Because
// reg.mu orders the two critical sections, either hasInflightRoom observes the
// freed slot and skips parking, or releaseInflight observes
// sqPollBacklogParked > 0 and sp.backlogParked != 0 and wakes the poller.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseInflight(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.inflight -= n
	if reg.inflight < 0 {
		reg.inflight = 0
	}
	toWake := reg.backlogParkedPollersLocked()
	reg.mu.Unlock()
	for _, sp := range toWake {
		sp.wake()
	}
}

// ringCount returns the active ring count for tests and diagnostics.
//
// +checklocksexclude:reg.mu
func (reg *Registry) ringCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.rings
}

// inflightCount returns the reserved in-flight and overflow count.
//
// +checklocksexclude:reg.mu
func (reg *Registry) inflightCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.inflight
}

// addInflight increments inflight without rejecting so auxiliary CQEs such as
// resource release tags stay balanced with postCQELocked releases.
//
// +checklocksexclude:reg.mu
func (reg *Registry) addInflight(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.inflight += n
	reg.mu.Unlock()
}

// tryReserveFixedFiles reserves n fixed file slots against MaxFixedFiles.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveFixedFiles(n int) error {
	if reg == nil || n <= 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxFixedFiles || reg.fixedFiles > reg.limits.MaxFixedFiles-n {
		return linuxerr.ENFILE
	}
	reg.fixedFiles += n
	return nil
}

// releaseFixedFiles returns n fixed file slots to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseFixedFiles(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.fixedFiles -= n
	if reg.fixedFiles < 0 {
		reg.fixedFiles = 0
	}
	reg.mu.Unlock()
}

// fixedFileCount returns the total registered fixed file slots across all
// rings in this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) fixedFileCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.fixedFiles
}

// tryReservePersonality reserves one personality slot against the sandbox-wide
// MaxPersonalities cap (MN-3).
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReservePersonality() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.personalities >= reg.limits.MaxPersonalities {
		return linuxerr.ENOMEM
	}
	reg.personalities++
	return nil
}

// releasePersonality returns one personality slot to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePersonality() {
	reg.releasePersonalitiesN(1)
}

// releasePersonalitiesN returns n personality slots to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePersonalitiesN(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.personalities -= n
	if reg.personalities < 0 {
		reg.personalities = 0
	}
	reg.mu.Unlock()
}

// personalityCount returns the total registered personalities across all rings
// in this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) personalityCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.personalities
}

// +checklocksexclude:reg.mu
func (reg *Registry) maxPersonalitiesLimit() int {
	if reg == nil {
		return math.MaxUint16
	}
	reg.mu.Lock()
	n := reg.limits.MaxPersonalitiesPerRing
	reg.mu.Unlock()
	if n <= 0 || n > math.MaxUint16 {
		return math.MaxUint16
	}
	return n
}

// +checklocksexclude:reg.mu
func (reg *Registry) maxRegisteredRingFDsLimit() int {
	if reg == nil {
		return defaultMaxRegisteredRingFDs
	}
	reg.mu.Lock()
	n := reg.limits.MaxRegisteredRingFDs
	reg.mu.Unlock()
	if n <= 0 {
		return defaultMaxRegisteredRingFDs
	}
	return n
}

// +checklocksexclude:reg.mu
func (reg *Registry) maxWorkersLimit() int {
	if reg == nil {
		return DefaultLimits().MaxWorkers
	}
	reg.mu.Lock()
	n := reg.limits.MaxWorkers
	reg.mu.Unlock()
	if n <= 0 {
		return DefaultLimits().MaxWorkers
	}
	return n
}

func (reg *Registry) cleanupExecedTask(t *kernel.Task) {
	if reg == nil || t == nil {
		return
	}
	if tc := reg.lookupTaskCtx(t); tc != nil {
		tc.clearRingFDsIfExeced(t)
	}
}

// tryReservePbufGroup reserves one provided buffer group slot against
// MaxPbufGroups.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReservePbufGroup() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.pbufGroups >= reg.limits.MaxPbufGroups {
		return linuxerr.ENOMEM
	}
	reg.pbufGroups++
	return nil
}

// releasePbufGroup returns one provided buffer group slot to the sandbox
// budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePbufGroup() {
	reg.releasePbufGroupN(1)
}

// releasePbufGroupN returns n provided buffer group slots to the sandbox
// budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePbufGroupN(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.pbufGroups -= n
	if reg.pbufGroups < 0 {
		reg.pbufGroups = 0
	}
	reg.mu.Unlock()
}

// tryReservePbufLegacy reserves n legacy provided buffer entries against
// MaxPbufLegacyBuffers.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReservePbufLegacy(n int) error {
	if reg == nil || n <= 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxPbufLegacyBuffers || reg.pbufLegacyBuffers > reg.limits.MaxPbufLegacyBuffers-n {
		return linuxerr.ENOMEM
	}
	reg.pbufLegacyBuffers += n
	return nil
}

// releasePbufLegacy returns n legacy provided buffer entries to the sandbox
// budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePbufLegacy(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.pbufLegacyBuffers -= n
	if reg.pbufLegacyBuffers < 0 {
		reg.pbufLegacyBuffers = 0
	}
	reg.mu.Unlock()
}

// tryReservePbufRingEntries reserves n buffer ring entries against
// MaxPbufRingEntries.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReservePbufRingEntries(n int) error {
	if reg == nil || n <= 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxPbufRingEntries || reg.pbufRingEntries > reg.limits.MaxPbufRingEntries-n {
		return linuxerr.ENOMEM
	}
	reg.pbufRingEntries += n
	return nil
}

// releasePbufRingEntries returns n buffer ring entries to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePbufRingEntries(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.pbufRingEntries -= n
	if reg.pbufRingEntries < 0 {
		reg.pbufRingEntries = 0
	}
	reg.mu.Unlock()
}

// tryReserveRegisteredBufferBytes reserves n bytes against
// MaxRegisteredBufferBytes.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveRegisteredBufferBytes(n uint64) error {
	if reg == nil || n == 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxRegisteredBufferBytes || reg.registeredBufferBytes > reg.limits.MaxRegisteredBufferBytes-n {
		return linuxerr.ENOMEM
	}
	reg.registeredBufferBytes += n
	return nil
}

// releaseRegisteredBufferBytes returns n bytes to the sandbox registered buffer
// byte budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseRegisteredBufferBytes(n uint64) {
	if reg == nil || n == 0 {
		return
	}
	reg.mu.Lock()
	if reg.registeredBufferBytes >= n {
		reg.registeredBufferBytes -= n
	} else {
		reg.registeredBufferBytes = 0
	}
	reg.mu.Unlock()
}

// +checklocksexclude:reg.mu
func (reg *Registry) pbufCounts() (groups, legacy, ringEntries int, mappedBytes uint64) {
	if reg == nil {
		return 0, 0, 0, 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.pbufGroups, reg.pbufLegacyBuffers, reg.pbufRingEntries, reg.registeredBufferBytes
}

// tryAcquireSQPollRing reserves one SQPOLL ring slot against MaxSQPollRings.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryAcquireSQPollRing() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.sqPollRings >= reg.limits.MaxSQPollRings {
		return linuxerr.EPERM
	}
	reg.sqPollRings++
	return nil
}

// releaseSQPollRing returns one SQPOLL ring slot to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseSQPollRing() {
	if reg == nil {
		return
	}
	reg.mu.Lock()
	if reg.sqPollRings > 0 {
		reg.sqPollRings--
	}
	reg.mu.Unlock()
}

// Stats reports live per-sandbox io_uring counts without mutating engine state.
type Stats struct {
	Rings       int
	Inflight    int
	Workers     int
	SQPollRings int
	// InterruptibleWorkers counts running workers whose body checkpoint
	// quiesce may soft-interrupt now. An OPENAT with O_CREAT or O_TRUNC joins
	// it while it blocks in a FIFO open wait (Section 9.2.2).
	InterruptibleWorkers int
}

// SandboxStats returns the current live io_uring counts for k.
func SandboxStats(k *kernel.Kernel) Stats {
	reg := existingRegistryFor(k)
	if reg == nil {
		return Stats{}
	}
	reg.mu.Lock()
	s := Stats{
		Rings:       reg.rings,
		Inflight:    reg.inflight,
		SQPollRings: reg.sqPollRings,
	}
	reg.mu.Unlock()
	if reg.workers != nil {
		s.Workers = reg.workers.runningCount()
		s.InterruptibleWorkers = reg.workers.interruptibleCount()
	}
	return s
}

// sqPollRingCount returns the number of open SQPOLL rings in this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) sqPollRingCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.sqPollRings
}

func (reg *Registry) incSQPollActive() {
	if reg != nil {
		reg.sqPollActive.Add(1)
	}
}

func (reg *Registry) decSQPollActive() {
	if reg != nil {
		reg.sqPollActive.Add(-1)
	}
}

func (reg *Registry) sqPollActiveCount() int {
	if reg == nil {
		return 0
	}
	return int(reg.sqPollActive.Load())
}

// tryReserveFixedBuffers reserves n fixed buffer slots against MaxFixedBuffers.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveFixedBuffers(n int) error {
	if reg == nil || n <= 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxFixedBuffers || reg.fixedBuffers > reg.limits.MaxFixedBuffers-n {
		return linuxerr.ENOMEM
	}
	reg.fixedBuffers += n
	return nil
}

// releaseFixedBuffers returns n fixed buffer slots to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseFixedBuffers(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.fixedBuffers -= n
	if reg.fixedBuffers < 0 {
		reg.fixedBuffers = 0
	}
	reg.mu.Unlock()
}

// fixedBufferCount returns the total registered fixed buffer slots across all
// rings in this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) fixedBufferCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.fixedBuffers
}

// tryReserveFixedBufBytes atomically verifies and reserves bytes against
// MaxRegisteredBufferBytes and, when checkMemlock is true, against RLIMIT_MEMLOCK
// for uid.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveFixedBufBytes(bytes uint64, checkMemlock bool, uid auth.KUID, memlockLimit uint64) error {
	if reg == nil || bytes == 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if bytes > reg.limits.MaxRegisteredBufferBytes || reg.registeredBufferBytes > reg.limits.MaxRegisteredBufferBytes-bytes {
		return linuxerr.ENOMEM
	}
	if checkMemlock && memlockLimit != limits.Infinity {
		cur := reg.fixedBufLockedByUID[uid]
		if bytes > memlockLimit || cur > memlockLimit-bytes {
			return linuxerr.ENOMEM
		}
	}
	reg.registeredBufferBytes += bytes
	if checkMemlock {
		if reg.fixedBufLockedByUID == nil {
			reg.fixedBufLockedByUID = make(map[auth.KUID]uint64)
		}
		reg.fixedBufLockedByUID[uid] += bytes
	}
	return nil
}

// releaseFixedBufBytes returns bytes to MaxRegisteredBufferBytes and, when
// memlockCharged is true, to the per-UID RLIMIT_MEMLOCK tally.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseFixedBufBytes(bytes uint64, memlockCharged bool, uid auth.KUID) {
	if reg == nil || bytes == 0 {
		return
	}
	reg.mu.Lock()
	if reg.registeredBufferBytes >= bytes {
		reg.registeredBufferBytes -= bytes
	} else {
		reg.registeredBufferBytes = 0
	}
	if memlockCharged && reg.fixedBufLockedByUID != nil {
		if cur := reg.fixedBufLockedByUID[uid]; cur > bytes {
			reg.fixedBufLockedByUID[uid] = cur - bytes
		} else {
			delete(reg.fixedBufLockedByUID, uid)
		}
	}
	reg.mu.Unlock()
}

// registeredBufferBytesCount returns total bytes charged to
// MaxRegisteredBufferBytes across this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) registeredBufferBytesCount() uint64 {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.registeredBufferBytes
}

// tryReservePrepCopyBytes reserves n bytes of prep-time copied guest data
// against the per-sandbox MaxPrepCopyBytes cap.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReservePrepCopyBytes(n uint64) error {
	if reg == nil || n == 0 {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if n > reg.limits.MaxPrepCopyBytes || reg.prepCopyBytes > reg.limits.MaxPrepCopyBytes-n {
		return linuxerr.ENOMEM
	}
	reg.prepCopyBytes += n
	return nil
}

// releasePrepCopyBytes returns n bytes of prep-time copied guest data to the
// per-sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releasePrepCopyBytes(n uint64) {
	if reg == nil || n == 0 {
		return
	}
	reg.mu.Lock()
	if reg.prepCopyBytes >= n {
		reg.prepCopyBytes -= n
	} else {
		reg.prepCopyBytes = 0
	}
	reg.mu.Unlock()
}

// prepCopyBytesCount returns total bytes currently charged to
// MaxPrepCopyBytes across this sandbox.
//
// +checklocksexclude:reg.mu
func (reg *Registry) prepCopyBytesCount() uint64 {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.prepCopyBytes
}
