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
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/goid"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Execution capability.
//
// An execCap states what the calling goroutine may block on when it drops
// request references. callerCap is its only source. It never infers the
// goroutine from the context type alone: a task capability requires the
// caller to run on that task's goroutine, a worker capability requires the
// caller to run on the workerPool goroutine that runs the request attempt,
// and a drop capability requires the caller to run on the lane worker that
// owns the dropContext.

// capKind names the blocking policy of a goroutine.
type capKind uint8

const (
	// capNoBlock never blocks on guest or host I/O. It submits memory
	// manager and file table releases to lanePin and other drops to
	// laneDrop. Pollers, callbacks, task exit and execve hooks,
	// Ring.Release, and the checkpoint goroutine use it.
	capNoBlock capKind = iota
	// capTask runs on a task goroutine and drops inline under that task, so
	// a signal or Kernel.Pause interrupts a blocking release.
	capTask
	// capDrop runs on a lanePin or laneDrop worker and drops under that
	// worker's abortable dropContext.
	capDrop
	// capWorker runs on the workerPool goroutine of a request attempt. It
	// drops inline the memory manager and descriptor table references that
	// are not the last, and the files of a regular-file request, in pass
	// order under a drop context, as Linux io-wq runs the final fput on its
	// worker. It sends a last memory manager or descriptor table reference
	// to lanePin and every other file drop to laneDrop, so a lingering
	// socket never holds an io-wq slot that
	// IORING_REGISTER_IOWQ_MAX_WORKERS may have limited to one. Its waits end
	// when PreQuiesceForSave, QuiesceForSave, or Shutdown aborts drops. A
	// worker blocked in a drop holds only its own workerPool slot and its
	// ring's worker cap slot.
	capWorker
	// capCont runs a laneCont job. It runs follow-ups inline, as their
	// bodies already run off the guest task, but drops like capNoBlock:
	// memory managers and descriptor tables go to lanePin and other drops
	// to laneDrop, so a lingering socket never holds laneCont.
	capCont
)

// execCap is the execution capability of one goroutine for one call.
type execCap struct {
	kind capKind
	// t is the running task for capTask.
	t *kernel.Task
	// dctx is the worker context for capDrop.
	dctx *dropContext
	// w is the request attempt context for capWorker.
	w *workerContext
}

// callerCap returns the capability of the calling goroutine. ctx is the
// context the caller holds.
func callerCap(ctx context.Context) execCap {
	if ctx == nil {
		return execCap{kind: capNoBlock}
	}
	switch c := ctx.(type) {
	case *dropContext:
		if c.goid == goid.Get() {
			return execCap{kind: capDrop, dctx: c}
		}
		return execCap{kind: capNoBlock}
	case *workerContext:
		if id := c.goid.Load(); id != 0 && id == goid.Get() {
			return execCap{kind: capWorker, w: c}
		}
		return execCap{kind: capNoBlock}
	case *contContext:
		if c.goid == goid.Get() {
			return execCap{kind: capCont}
		}
		return execCap{kind: capNoBlock}
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		if id := t.GoroutineID(); id != 0 && id == goid.Get() {
			return execCap{kind: capTask, t: t}
		}
	}
	return execCap{kind: capNoBlock}
}

// dropContext is the context of a lanePin or laneDrop job, or of an inline
// drop on a workerPool worker. Value delegates to the base context, which is
// the supervisor context. An inline worker drop must not use the attempt's
// workerContext for Value: the request's captured identity, which serves
// those keys, has already moved into the dropped references, and a
// filesystem such as fuse needs credentials in Release. Every blocking
// method returns early once the sandbox's drop abort channel closes, which
// PreQuiesceForSave, QuiesceForSave, and Shutdown do. A SO_LINGER wait in a
// socket release therefore never holds checkpoint or shutdown.
//
// A dropContext is reused: each lane worker owns one for all its jobs, and
// each workerContext embeds one. A job must not keep it after it returns.
type dropContext struct {
	context.Context
	// abort closes to interrupt every wait.
	abort <-chan struct{}
	// goid is the goroutine ID of the worker that runs the drop.
	goid int64
}

// contContext is the context of a laneCont job. Value and every other
// method delegate to the base context, the supervisor context. Each
// laneCont worker owns one for all its jobs; a job must not keep it after
// it returns.
type contContext struct {
	context.Context
	// goid is the goroutine ID of the laneCont worker.
	goid int64
}

// reset prepares c for one job under base, or context.Background for a
// nil base, on the calling goroutine.
func (c *contContext) reset(base context.Context) {
	if base == nil {
		base = context.Background()
	}
	c.Context = base
	if c.goid == 0 {
		c.goid = goid.Get()
	}
}

// reset prepares d for one drop under base on the calling goroutine.
func (d *dropContext) reset(base context.Context, abort <-chan struct{}) {
	if base == nil {
		base = context.Background()
	}
	*d = dropContext{Context: base, abort: abort, goid: goid.Get()}
}

// Interrupt implements context.Blocker.Interrupt. A drop has no interrupt
// source other than its abort channel.
func (*dropContext) Interrupt() {}

// Interrupted implements context.Blocker.Interrupted.
func (d *dropContext) Interrupted() bool {
	select {
	case <-d.abort:
		return true
	default:
		return false
	}
}

// Killed implements context.Blocker.Killed.
func (*dropContext) Killed() bool { return false }

// Block implements context.Blocker.Block.
func (d *dropContext) Block(c <-chan struct{}) error {
	select {
	case <-c:
		return nil
	case <-d.abort:
		return linuxerr.ErrInterrupted
	}
}

// BlockOn implements context.Blocker.BlockOn.
func (d *dropContext) BlockOn(w waiter.Waitable, mask waiter.EventMask) bool {
	e, ch := waiter.NewChannelEntry(mask)
	unregister, err := registerTransientWaiter(w, &e, nil)
	if err != nil {
		return false
	}
	defer unregister()
	return d.Block(ch) == nil
}

// BlockWithTimeout implements context.Blocker.BlockWithTimeout.
func (d *dropContext) BlockWithTimeout(c chan struct{}, haveTimeout bool, timeout time.Duration) (time.Duration, error) {
	if !haveTimeout {
		return timeout, d.Block(c)
	}
	start := time.Now()
	remaining := func() time.Duration { return max(timeout-time.Since(start), 0) }
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c:
		return remaining(), nil
	case <-d.abort:
		return remaining(), linuxerr.ErrInterrupted
	case <-timer.C:
		return 0, linuxerr.ETIMEDOUT
	}
}

// BlockWithTimeoutOn implements context.Blocker.BlockWithTimeoutOn.
func (d *dropContext) BlockWithTimeoutOn(w waiter.Waitable, mask waiter.EventMask, timeout time.Duration) (time.Duration, bool) {
	e, ch := waiter.NewChannelEntry(mask)
	unregister, err := registerTransientWaiter(w, &e, nil)
	if err != nil {
		return timeout, false
	}
	defer unregister()
	left, err := d.BlockWithTimeout(ch, true, timeout)
	return left, err == nil
}

// UninterruptibleSleepStart implements context.Blocker.
func (*dropContext) UninterruptibleSleepStart() {}

// UninterruptibleSleepFinish implements context.Blocker.
func (*dropContext) UninterruptibleSleepFinish() {}

// dropCtx returns the drop context of w for an inline drop on its worker
// goroutine: reg's drop context over the supervisor context that w embeds,
// stored in w so the drop allocates nothing. Its waits end when reg's drop
// abort channel closes. Only the worker goroutine of w may call it.
func (w *workerContext) dropCtx(reg *Registry) *dropContext {
	if reg == nil {
		reg = w.reg
	}
	var abort <-chan struct{}
	if reg != nil {
		abort = reg.pool.abortChan()
	}
	w.drop.reset(w.Context, abort)
	return &w.drop
}
