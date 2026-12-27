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
	"time"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sync"
)

// Lifecycle pool.
//
// lifecyclePool runs the off-task lifecycle work of one sandbox: follow-ups
// that a callback or poller cannot run inline, memory manager and file table
// releases, and file drops. It is separate from workerPool, which runs guest
// ClassWorker bodies. PreQuiesceForSave closes the workerPool gate, and guest
// bodies can fill every workerPool slot with blocked calls, so lifecycle work
// that cancels or completes those bodies cannot queue behind them.
//
// The pool has three lanes. Each lane starts its workers on demand through
// goroutineTracker.spawn and keeps a few idle workers for idleTimeout:
//
//   - laneCont runs non-blocking continuations in FIFO order.
//   - lanePin releases memory managers (mmQueue) strictly ahead of file
//     tables (fdtQueue). At most pinMaxFDTWorkers workers run fdtQueue jobs,
//     so two workers always stay free for memory manager releases.
//   - laneDrop runs file drops and other jobs that can block in a host call.
//
// A job never waits for another engine goroutine or pool job, so a wedged
// laneDrop never delays laneCont or lanePin.

// poolLaneID names one lane of a lifecyclePool.
type poolLaneID uint8

const (
	laneCont poolLaneID = iota
	lanePin
	laneDrop

	numPoolLanes
)

// Lane limits (merged-v2 Section 2.2).
const (
	contMaxWorkers   = 4
	contMaxIdle      = 1
	pinMaxWorkers    = 8
	pinMaxFDTWorkers = 6
	pinMaxIdle       = 1
	dropMaxWorkers   = 32
	dropMaxIdle      = 2

	// poolIdleTimeout is how long an idle worker waits for a job before it
	// exits.
	poolIdleTimeout = 10 * time.Millisecond
)

// Queue indexes inside one lane. Lanes other than lanePin use only
// queueHigh.
const (
	queueHigh = iota // laneCont and laneDrop jobs; lanePin mmQueue
	queueLow         // lanePin fdtQueue
	numLaneQueues
)

// poolJob is one value-typed unit of pool work. Exactly one of fn, contFn,
// dropFn, refs, mm, and fdt is set.
type poolJob struct {
	// fn runs a laneCont continuation.
	fn func()
	// contFn runs a laneCont continuation under the worker's contContext
	// over ctx.
	contFn func(context.Context)
	// dropFn runs a laneDrop job under the worker's dropContext.
	dropFn func(context.Context)
	// refs are Pass 3 request references (files, arguments, file system
	// and namespace references) to drop on laneDrop.
	refs []droppedRefs
	// ctx is the base context of a lanePin or laneDrop job. The worker
	// runs the job under its reusable dropContext over ctx.
	ctx context.Context
	// mm is a memory manager whose user references n drops on lanePin.
	mm *mm.MemoryManager
	// fdt is a descriptor table whose references n drops on lanePin.
	fdt *kernel.FDTable
	// n is the reference count that an mm or fdt job drops.
	n int
}

// run executes j on a worker of p. dctx and cctx are the worker's reusable
// drop and continuation contexts.
func (j *poolJob) run(p *lifecyclePool, dctx *dropContext, cctx *contContext) {
	if j.fn != nil {
		j.fn()
		return
	}
	if j.contFn != nil {
		cctx.reset(j.ctx)
		j.contFn(cctx)
		cctx.Context = nil
		return
	}
	dctx.reset(j.ctx, p.abortChan())
	switch {
	case j.dropFn != nil:
		j.dropFn(dctx)
	case j.refs != nil:
		for i := range j.refs {
			j.refs[i].releaseRest(dctx)
		}
	case j.mm != nil:
		for range j.n {
			j.mm.DecUsers(dctx)
		}
	case j.fdt != nil:
		for range j.n {
			j.fdt.DecRef(dctx)
		}
	}
	// Drop the job's base context so the idle worker keeps no reference.
	*dctx = dropContext{}
}

// jobRing is a FIFO of poolJob values in a reusable ring buffer.
type jobRing struct {
	buf  []poolJob
	head int
	n    int
}

func (q *jobRing) push(j poolJob) {
	if q.n == len(q.buf) {
		size := 2 * len(q.buf)
		if size == 0 {
			size = 8
		}
		buf := make([]poolJob, size)
		for i := 0; i < q.n; i++ {
			buf[i] = q.buf[(q.head+i)%len(q.buf)]
		}
		q.buf = buf
		q.head = 0
	}
	q.buf[(q.head+q.n)%len(q.buf)] = j
	q.n++
}

func (q *jobRing) pop() poolJob {
	j := q.buf[q.head]
	q.buf[q.head] = poolJob{}
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	if q.n == 0 && len(q.buf) > 64 {
		q.buf = nil
		q.head = 0
	}
	return j
}

// poolLane is one lane of a lifecyclePool.
//
// Lock order: mu is a leaf lock, except that it precedes lifecyclePool.mu
// and goroutineTracker.mu.
type poolLane struct {
	pool *lifecyclePool
	kind goroutineKind
	// maxWorkers bounds the live workers of the lane.
	maxWorkers int
	// maxLow bounds the workers that run queueLow jobs at once.
	maxLow int
	// maxIdle bounds the workers that wait for a job.
	maxIdle int
	// wakeCh carries one token per wake of an idle worker. Its capacity is
	// maxIdle.
	wakeCh chan struct{}
	// onJobDone, if set, runs after each job without a lock held. It is set
	// once before the first submit.
	onJobDone func()

	mu sync.Mutex
	// +checklocks:mu
	queues [numLaneQueues]jobRing
	// workers counts live worker goroutines, including idle ones.
	// +checklocks:mu
	workers int
	// busy counts workers that run a job.
	// +checklocks:mu
	busy int
	// lowBusy counts workers that run a queueLow job.
	// +checklocks:mu
	lowBusy int
	// idle counts workers that wait on wakeCh.
	// +checklocks:mu
	idle int
	// jobs counts queued and running jobs of the lane. Registry charges the
	// laneDrop count against MaxInflight (Invariant LC-12).
	jobs atomicbitops.Int64
}

func (l *poolLane) init(p *lifecyclePool, kind goroutineKind, maxWorkers, maxLow, maxIdle int) {
	l.pool = p
	l.kind = kind
	l.maxWorkers = maxWorkers
	l.maxLow = maxLow
	l.maxIdle = maxIdle
	l.wakeCh = make(chan struct{}, maxIdle)
}

// runnableLocked returns the queued jobs that a free worker may start now.
//
// +checklocks:l.mu
func (l *poolLane) runnableLocked() int {
	n := l.queues[queueHigh].n
	if low := l.queues[queueLow].n; low > 0 {
		n += min(low, max(l.maxLow-l.lowBusy, 0))
	}
	return n
}

// popLocked removes the next job that a worker may start. queueHigh always
// goes first; queueLow waits while maxLow workers run queueLow jobs.
//
// +checklocks:l.mu
func (l *poolLane) popLocked() (job poolJob, low bool, ok bool) {
	if l.queues[queueHigh].n > 0 {
		return l.queues[queueHigh].pop(), false, true
	}
	if l.queues[queueLow].n > 0 && l.lowBusy < l.maxLow {
		return l.queues[queueLow].pop(), true, true
	}
	return poolJob{}, false, false
}

// submit queues j on queue q and wakes or starts a worker for it.
//
// +checklocksexclude:l.mu
func (l *poolLane) submit(q int, j poolJob) {
	l.pool.pending.Add(1)
	l.jobs.Add(1)
	l.mu.Lock()
	l.queues[q].push(j)
	// Wake an idle worker only for a job that it may start now. A queueLow
	// job that waits for maxLow would only make the worker spin back to idle.
	if l.idle > 0 && l.runnableLocked() > 0 {
		select {
		case l.wakeCh <- struct{}{}:
		default:
		}
	}
	if l.workers < l.maxWorkers && l.workers-l.busy < l.runnableLocked() {
		l.workers++
		l.pool.goroutines.spawn(l.kind, l.workerLoop)
	}
	l.mu.Unlock()
}

// workerLoop runs jobs until the lane has no runnable job and the worker
// may not stay idle.
//
// +checklocksexclude:l.mu
func (l *poolLane) workerLoop() {
	var dctx dropContext
	var cctx contContext
	var timer *time.Timer
	expired := false
	l.mu.Lock()
	for {
		if job, low, ok := l.popLocked(); ok {
			expired = false
			l.busy++
			if low {
				l.lowBusy++
			}
			l.mu.Unlock()
			job.run(l.pool, &dctx, &cctx)
			l.jobs.Add(-1)
			if l.onJobDone != nil {
				l.onJobDone()
			}
			l.mu.Lock()
			l.busy--
			if low {
				l.lowBusy--
			}
			l.pool.jobDone()
			continue
		}
		drainCh, draining := l.pool.drainState()
		if expired || draining || l.idle >= l.maxIdle {
			break
		}
		l.idle++
		l.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(l.pool.idleTimeout)
		} else {
			timer.Reset(l.pool.idleTimeout)
		}
		select {
		case <-l.wakeCh:
			timer.Stop()
		case <-drainCh:
			timer.Stop()
		case <-timer.C:
			expired = true
		}
		l.mu.Lock()
		l.idle--
	}
	l.workers--
	l.mu.Unlock()
}

// counts returns the live workers and queued jobs of the lane.
//
// +checklocksexclude:l.mu
func (l *poolLane) counts() (workers, queued int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.workers, l.queues[queueHigh].n + l.queues[queueLow].n
}

// lifecyclePool is the per-sandbox lifecycle pool (see the comment at the
// top of this file). Registry owns one; it holds no saved state.
//
// Lock order: poolLane.mu precedes mu; mu is otherwise a leaf lock.
type lifecyclePool struct {
	goroutines  *goroutineTracker
	idleTimeout time.Duration
	lanes       [numPoolLanes]poolLane

	// pending counts queued and running jobs of every lane.
	pending atomicbitops.Int64
	// aborted is non-zero between abortDrops and resumeDrops.
	aborted atomicbitops.Uint32

	mu sync.Mutex
	// draining is true between beginDrain and endDrain. Idle workers exit
	// instead of waiting while it is set.
	// +checklocks:mu
	draining bool
	// drainCh closes at beginDrain to evict idle workers at once.
	// +checklocks:mu
	drainCh chan struct{}
	// idleCh closes when pending reaches zero.
	// +checklocks:mu
	idleCh chan struct{}
	// abortCh closes to interrupt every blocking wait of lanePin and
	// laneDrop jobs and of inline worker drops (dropContext).
	// PreQuiesceForSave, QuiesceForSave, and Shutdown close it;
	// ResumeAfterSave and a PreQuiesceForSave rollback replace it.
	// +checklocks:mu
	abortCh chan struct{}
}

// init prepares an idle pool with no workers. goroutines tracks every
// worker; it is nil only for a pool without a Registry.
func (p *lifecyclePool) init(goroutines *goroutineTracker) {
	p.goroutines = goroutines
	p.idleTimeout = poolIdleTimeout
	p.lanes[laneCont].init(p, goroutineContWorker, contMaxWorkers, 0, contMaxIdle)
	p.lanes[lanePin].init(p, goroutinePinWorker, pinMaxWorkers, pinMaxFDTWorkers, pinMaxIdle)
	p.lanes[laneDrop].init(p, goroutineDropWorker, dropMaxWorkers, 0, dropMaxIdle)
	p.mu.Lock()
	p.draining = false
	p.drainCh = make(chan struct{})
	p.abortCh = make(chan struct{})
	p.mu.Unlock()
}

// submitCont queues fn on laneCont. fn must not block on guest or host I/O.
func (p *lifecyclePool) submitCont(fn func()) {
	p.lanes[laneCont].submit(queueHigh, poolJob{fn: fn})
}

// submitContCtx queues fn on laneCont. fn receives the worker's
// contContext over base, so callerCap reports capCont inside fn. fn must
// not block on guest or host I/O.
func (p *lifecyclePool) submitContCtx(base context.Context, fn func(context.Context)) {
	p.lanes[laneCont].submit(queueHigh, poolJob{ctx: base, contFn: fn})
}

// submitDrop queues fn on laneDrop. fn receives the worker's dropContext over
// base. It may block in a host call but must not wait for another engine
// goroutine or pool job.
func (p *lifecyclePool) submitDrop(base context.Context, fn func(context.Context)) {
	p.lanes[laneDrop].submit(queueHigh, poolJob{ctx: base, dropFn: fn})
}

// submitRefs queues the Pass 3 references of refs on laneDrop.
func (p *lifecyclePool) submitRefs(base context.Context, refs []droppedRefs) {
	p.lanes[laneDrop].submit(queueHigh, poolJob{ctx: base, refs: refs})
}

// submitMMRelease queues n DecUsers of m on the lanePin mmQueue.
func (p *lifecyclePool) submitMMRelease(base context.Context, m *mm.MemoryManager, n int) {
	p.lanes[lanePin].submit(queueHigh, poolJob{ctx: base, mm: m, n: n})
}

// submitFDTableRelease queues n DecRefs of fdt on the lanePin fdtQueue.
func (p *lifecyclePool) submitFDTableRelease(base context.Context, fdt *kernel.FDTable, n int) {
	p.lanes[lanePin].submit(queueLow, poolJob{ctx: base, fdt: fdt, n: n})
}

// dropJobs returns the queued and running laneDrop jobs.
func (p *lifecyclePool) dropJobs() int64 {
	return p.lanes[laneDrop].jobs.Load()
}

// pinJobs returns the queued and running lanePin jobs.
func (p *lifecyclePool) pinJobs() int64 {
	return p.lanes[lanePin].jobs.Load()
}

// abortChan returns the current drop abort channel.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) abortChan() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.abortCh
}

// abortDrops interrupts every blocking wait of running and later lanePin and
// laneDrop jobs until resumeDrops.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) abortDrops() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.aborted.Store(1)
	select {
	case <-p.abortCh:
	default:
		close(p.abortCh)
	}
}

// isAbortingDrops reports whether abortDrops is active.
func (p *lifecyclePool) isAbortingDrops() bool {
	return p.aborted.Load() != 0
}

// resumeDrops undoes abortDrops after a checkpoint rollback or a save that
// leaves the sandbox running.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) resumeDrops() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.aborted.Store(0)
	select {
	case <-p.abortCh:
		p.abortCh = make(chan struct{})
	default:
	}
}

// +checklocksexclude:p.mu
func (p *lifecyclePool) jobDone() {
	if p.pending.Add(-1) != 0 {
		return
	}
	p.mu.Lock()
	if p.idleCh != nil && p.pending.Load() == 0 {
		close(p.idleCh)
		p.idleCh = nil
	}
	p.mu.Unlock()
}

// +checklocksexclude:p.mu
func (p *lifecyclePool) drainState() (<-chan struct{}, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.drainCh, p.draining
}

// beginDrain makes every idle worker exit at once and makes workers exit as
// soon as their lane has no runnable job. Queued and new jobs still run.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) beginDrain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.draining {
		return
	}
	p.draining = true
	close(p.drainCh)
}

// endDrain undoes beginDrain after a checkpoint rollback or a save that
// leaves the sandbox running.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) endDrain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.draining {
		return
	}
	p.draining = false
	p.drainCh = make(chan struct{})
}

// activeJobs returns the queued and running jobs of every lane.
func (p *lifecyclePool) activeJobs() int64 {
	return p.pending.Load()
}

// idleChan returns nil when no job is queued or running, or a channel that
// closes when that count next reaches zero.
//
// +checklocksexclude:p.mu
func (p *lifecyclePool) idleChan() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending.Load() == 0 {
		return nil
	}
	if p.idleCh == nil {
		p.idleCh = make(chan struct{})
	}
	return p.idleCh
}

// waitIdle blocks until no job is queued or running. Jobs never wait for
// one another, so the wait ends once every running job returns.
func (p *lifecyclePool) waitIdle(blocker) {
	for {
		ch := p.idleChan()
		if ch == nil {
			return
		}
		<-ch
	}
}

// waitIdleUntil is waitIdle bounded by deadline and ctx. It returns ErrBusy
// at deadline.
func (p *lifecyclePool) waitIdleUntil(ctx goctx.Context, deadline time.Time) error {
	for {
		ch := p.idleChan()
		if ch == nil {
			return nil
		}
		if err := waitChanUntil(ctx, ch, deadline); err != nil {
			if p.activeJobs() == 0 {
				return nil
			}
			return err
		}
	}
}

// blocker is the capability to wait without a deadline for engine
// goroutines or pool jobs. Only Shutdown mints one; the checkquiesce
// analyzer of tools/gvisorlint rejects a blocker literal anywhere else.
// Code that runs on a guest task, a callback, a poller, or a pool worker
// therefore cannot join the engine.
type blocker struct{}

// submitCont queues fn on reg's laneCont. Without a Registry (package tests
// only) fn runs on an untracked goroutine.
func (reg *Registry) submitCont(fn func()) {
	if reg == nil {
		reg.spawn(goroutineContWorker, fn)
		return
	}
	reg.pool.submitCont(fn)
}

// submitContCtx queues fn on reg's laneCont (see
// lifecyclePool.submitContCtx). Without a Registry (package tests only) fn
// runs on an untracked goroutine under base.
func (reg *Registry) submitContCtx(base context.Context, fn func(context.Context)) {
	if reg == nil {
		reg.spawn(goroutineContWorker, func() { fn(base) })
		return
	}
	reg.pool.submitContCtx(base, fn)
}

// submitDrop queues fn on reg's laneDrop (see lifecyclePool.submitDrop).
// Without a Registry (package tests only) fn runs on an untracked goroutine
// under base.
func (reg *Registry) submitDrop(base context.Context, fn func(context.Context)) {
	if reg == nil {
		reg.spawn(goroutineDropWorker, func() { fn(base) })
		return
	}
	reg.pool.submitDrop(base, fn)
}
