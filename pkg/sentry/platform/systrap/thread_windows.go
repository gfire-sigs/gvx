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

//go:build windows

package systrap

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"z.gfire.dev/gvx/pkg/sentry/arch"
)

// thread is one guest thread: a thread of a stub process.
//
// A thread is parked or running. A parked thread has a suspend count of one,
// and its registers live in the Sentry. A running thread has a count of zero.
// The thread stops by raising an exception that the debugger delivers to
// events. The Sentry parks the thread before it replies to the event, so the
// rest of the stub process runs while the Sentry serves a long system call.
type thread struct {
	sp  *stubProc
	h   windows.Handle
	tid uint32

	// events receives the exceptions that the debugger routes to this thread.
	events chan debugEvent

	// mu serializes every operation on the registers and the suspend count of
	// the thread. Switch holds it while it owns the thread, and a forced stop
	// holds it for the whole stop.
	mu sync.Mutex
	// ctx is the scratch CONTEXT record of the thread. Callers hold mu.
	ctx *hostContext
	// parked is true while the thread is suspended and no exception waits for
	// a reply. Callers hold mu.
	parked bool
	// stepping is true while the thread runs with the single-step flag that a
	// forced stop set. Callers hold mu.
	stepping bool

	// lastExecPC and execRepeats count the execute faults at one pc that the
	// engine retried without a patch. Callers hold mu.
	lastExecPC  uint64
	execRepeats int

	// storeStep is the store that the thread single-steps through a page that
	// it also executes, or nil. storeFaults counts the write faults that opened
	// a window since the last completed step. Callers hold mu.
	storeStep   *storeStep
	storeFaults int

	// staleAt and stale count the faults at one pc that the engine retried
	// because the view already allowed the access. Callers hold mu.
	staleAt  uint64
	staleGen uint64
	stale    int

	// staleTrapPC and staleTrapGen cap stale patched-trap retries to one
	// attempt per (address, non-zero generation). Callers hold mu.
	staleTrapPC  uint64
	staleTrapGen uint64

	// closeOnce makes sure that the handle closes once. The stub process and
	// the context can both release the thread, and a second CloseHandle could
	// close a new object that reuses the handle value.
	closeOnce sync.Once
	// handleClosed is true after closeHandle closed h. A forced stop then
	// does not use h, because Windows can give its value to a new object.
	// Callers hold mu.
	handleClosed bool

	// fast is the fast path state of the thread. It is nil when the platform
	// runs without the fast path.
	fast atomic.Pointer[fastThread]
	// teb is the address of the thread environment block in the stub process.
	teb uint64
	// evQueued counts the events in the channel, so that a Sentry thread that
	// polls the handoff word sees a stop that the debugger delivered.
	evQueued atomic.Int32
	// barrierStops counts the stops that GlobalMemoryBarrier made.
	barrierStops atomic.Uint64

	archThread
}

func newThread(sp *stubProc, h windows.Handle, tid uint32) *thread {
	th := &thread{
		sp:     sp,
		h:      h,
		tid:    tid,
		events: make(chan debugEvent, eventSlots),
		ctx:    newHostContext(),
	}
	th.initArch()
	return th
}

// waitEvent blocks until the debugger delivers an exception, the stub dies, or
// limit passes. A zero limit waits without a time limit.
func (th *thread) waitEvent(limit time.Duration) (debugEvent, error) {
	return th.waitEventUntil(limit, nil)
}

// errWaitAborted is the result of waitEventUntil when abort closes first.
var errWaitAborted = errors.New("the wait for the event was aborted")

// waitEventUntil is waitEvent that also returns errWaitAborted when abort
// closes. A nil abort never closes.
func (th *thread) waitEventUntil(limit time.Duration, abort <-chan struct{}) (debugEvent, error) {
	var timeout <-chan time.Time
	if limit > 0 {
		t := time.NewTimer(limit)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case ev := <-th.events:
		th.evQueued.Add(-1)
		return ev, nil
	case <-th.sp.deadCh:
		select {
		case ev := <-th.events:
			// Prefer an exception that arrived before the death.
			th.evQueued.Add(-1)
			return ev, nil
		default:
		}
		return debugEvent{}, th.sp.deathError()
	case <-abort:
		return debugEvent{}, errWaitAborted
	case <-timeout:
		return debugEvent{}, fmt.Errorf("no stop within %v", limit)
	}
}

// getContext reads the registers of the thread into th.ctx. Callers hold mu.
func (th *thread) getContext(flags uint32) error {
	th.ctx.setFlags(flags)
	if err := th.ctx.prepareGet(flags); err != nil {
		return th.ctxErr("SetXStateFeaturesMask", err)
	}
	r, _, e := procGetThreadContext.Call(uintptr(th.h), th.ctx.ptr())
	if r == 0 {
		return th.ctxErr("GetThreadContext", e)
	}
	return nil
}

// setContext writes th.ctx to the thread. Callers hold mu.
func (th *thread) setContext() error {
	r, _, e := procSetThreadContext.Call(uintptr(th.h), th.ctx.ptr())
	if r == 0 {
		return th.ctxErr("SetThreadContext", e)
	}
	if traceEvents {
		want := th.ctx.pc()
		flags := th.ctx.u32(ctxOffFlags)
		if err := th.getContext(flags); err == nil && th.ctx.pc() != want {
			tracef("thread %d: SetThreadContext wrote pc %#x but the thread reads back %#x", th.tid, want, th.ctx.pc())
		}
	}
	return nil
}

func (th *thread) ctxErr(op string, err error) error {
	if th.sp.dead.Load() {
		return th.sp.deathError()
	}
	return fmt.Errorf("%s of thread %d: %w", op, th.tid, err)
}

// park suspends a thread that stopped at an exception and replies to the
// exception. The thread stays suspended afterwards. Callers hold mu.
func (th *thread) park(ev debugEvent) error {
	if err := ntSuspendThread(th.h); err != nil {
		return th.ctxErr("NtSuspendThread", err)
	}
	th.parked = true
	if f := th.fast.Load(); f != nil {
		// The thread is suspended, and resumeParked replaces its registers, so
		// it cannot be inside a slot until it runs again. A thread that stops
		// inside a slot, such as a fault in a relocated instruction of a
		// post-window slot, reports the slot address, and the Sentry can
		// start the thread there again. The pin keeps the slot until the
		// thread stops somewhere else.
		f.slot.reader.goOffline(th.stopPin())
	}
	if err := th.sp.p.dbg.reply(ev); err != nil {
		return th.ctxErr("NtDebugContinue", err)
	}
	return nil
}

// resumeParked starts a parked thread with the registers in th.ctx. Callers
// hold mu.
func (th *thread) resumeParked() error {
	if err := th.setContext(); err != nil {
		return err
	}
	th.parked = false
	if f := th.fast.Load(); f != nil {
		f.slot.reader.goOnline()
		// The Sentry waits for this thread now, so the next trap spins first.
		f.slot.sm.sleepHint().Store(0)
	}
	if err := ntResumeThread(th.h); err != nil {
		return th.ctxErr("NtResumeThread", err)
	}
	return nil
}

// continueEvent applies th.ctx to a thread that waits at an exception and
// lets it run on. Callers hold mu.
func (th *thread) continueEvent(ev debugEvent) error {
	if th.storeStep != nil {
		// The trap clears the single-step flag, and the step needs it until
		// the store retires.
		th.ctx.setSingleStep(true)
	}
	if err := th.setContext(); err != nil {
		return err
	}
	if err := th.sp.p.dbg.reply(ev); err != nil {
		return th.ctxErr("NtDebugContinue", err)
	}
	return nil
}

// continueUnchanged lets a thread run on after an exception that the engine
// resolved without a change to the registers. The kernel context of the thread
// already equals th.ctx, so the call skips NtSetContextThread. Callers hold mu.
func (th *thread) continueUnchanged(ev debugEvent) error {
	if th.storeStep != nil {
		return th.continueEvent(ev)
	}
	if err := th.sp.p.dbg.reply(ev); err != nil {
		return th.ctxErr("NtDebugContinue", err)
	}
	return nil
}

// closeHandle closes the thread handle. It is safe to call more than once.
// The caller must not hold th.mu. closeHandle takes th.mu, so a forced stop
// never uses the handle while it closes or after it closed.
func (th *thread) closeHandle() {
	th.closeOnce.Do(func() {
		th.mu.Lock()
		defer th.mu.Unlock()
		th.handleClosed = true
		_ = windows.CloseHandle(th.h)
	})
}

// destroy terminates the thread and forgets it.
func (th *thread) destroy() {
	sp := th.sp
	sp.mu.Lock()
	if _, ok := sp.threads[th.tid]; !ok {
		sp.mu.Unlock()
		return
	}
	delete(sp.threads, th.tid)
	sp.freeThreads = slices.DeleteFunc(sp.freeThreads, func(o *thread) bool { return o == th })
	sp.mu.Unlock()
	th.abortStoreStep()
	th.releaseArch()
	if !sp.dead.Load() {
		_ = ntTerminateThread(th.h)
	}
	th.releaseFast()
	th.closeHandle()
}

// releaseOrRecycle returns a clean, idle guest thread to sp.freeThreads for
// reuse, or destroys the thread when the stub is closing or the thread has
// pending debug state.
func (th *thread) releaseOrRecycle() {
	sp := th.sp
	if sp.dead.Load() {
		th.destroy()
		return
	}
	th.mu.Lock()
	f := th.fast.Load()
	inSpill := f != nil && f.inSpill
	clean := (th.parked || inSpill) &&
		!th.stepping &&
		th.storeStep == nil &&
		th.evQueued.Load() == 0 &&
		len(th.events) == 0 &&
		(!sp.p.fast || f != nil)
	if !clean {
		th.mu.Unlock()
		th.destroy()
		return
	}
	th.lastExecPC, th.execRepeats = 0, 0
	th.storeFaults = 0
	th.staleAt, th.staleGen, th.stale = 0, 0, 0
	th.clearStaleTrap()
	th.barrierStops.Store(0)
	th.clearRestart()
	th.resetArch()
	if f != nil {
		f.slot.sm.sleepHint().Store(1)
		f.slot.reader.goOffline(0)
		f.trap = winTrap{}
		f.resume = 0
		f.handoff = winHandoffState{}
		f.recycled = inSpill
		f.traps.Store(0)
		f.colds.Store(0)
		f.stops.Store(0)
	}
	sp.mu.Lock()
	if sp.closed || sp.dead.Load() || len(sp.freeThreads) >= maxFreeThreads {
		sp.mu.Unlock()
		th.mu.Unlock()
		th.destroy()
		return
	}
	sp.freeThreads = append(sp.freeThreads, th)
	sp.mu.Unlock()
	th.mu.Unlock()
}

// acquireGuestThread returns a recycled guest thread from sp.freeThreads or
// creates and attaches a new one.
func (as *addressSpace) acquireGuestThread() (*thread, error) {
	sp := as.sp
	sp.mu.Lock()
	if sp.closed || sp.dead.Load() {
		sp.mu.Unlock()
		return nil, sp.deathError()
	}
	if n := len(sp.freeThreads); n > 0 {
		th := sp.freeThreads[n-1]
		sp.freeThreads[n-1] = nil
		sp.freeThreads = sp.freeThreads[:n-1]
		sp.mu.Unlock()
		return th, nil
	}
	sp.mu.Unlock()
	th, err := sp.newGuestThread()
	if err != nil {
		return nil, err
	}
	if as.p.fast {
		// Every thread of a stub that runs patched code needs its slot, because
		// the spill routine finds the winSysmsg of the thread through the TEB.
		if err := as.attachFast(th); err != nil {
			th.destroy()
			return nil, err
		}
	}
	return th, nil
}

// start loads the guest registers of ac into the scratch record of a parked
// thread. It loads the vector state only when loadFP is true, because the
// thread keeps its own vector registers while it is parked. The arch code adds
// the state that CONTEXT cannot carry.
func (th *thread) start(ac *arch.Context64, loadFP bool) error {
	th.mu.Lock()
	defer th.mu.Unlock()
	th.storeFaults, th.stale = 0, 0
	th.clearStaleTrap()
	if f := th.fast.Load(); f != nil && f.inSpill {
		return th.fastStart(f, ac, loadFP)
	}
	if err := th.ctx.loadFrom(ac, loadFP); err != nil {
		return err
	}
	th.stepping = false
	th.lastExecPC, th.execRepeats = 0, 0
	// A step that an earlier stop left open would keep a page writable.
	_ = th.closeStoreStepLocked()
	return th.archStart(ac)
}

func (th *thread) clearStaleTrap() {
	th.staleTrapPC, th.staleTrapGen = 0, 0
}

// allowStaleTrapRetry allows at most one retry per non-zero generation at addr.
func (th *thread) allowStaleTrapRetry(addr, gen uint64) bool {
	if gen != 0 && th.staleTrapPC == addr && th.staleTrapGen == gen {
		th.clearStaleTrap()
		return false
	}
	th.staleTrapPC, th.staleTrapGen = addr, gen
	return true
}

// run starts the thread with the registers that start loaded. A parked thread
// resumes. A thread that waits in the spill routine gets its resume state.
func (th *thread) run() error {
	th.mu.Lock()
	defer th.mu.Unlock()
	if f := th.fast.Load(); f != nil && f.inSpill {
		return th.fastRun(f)
	}
	return th.resumeParked()
}

// forceStop makes a running thread stop at the next instruction boundary. It
// sets the single-step flag, so the thread raises a single-step exception
// after one more instruction. It returns false when the thread runs the code
// of a trap, which publishes its own stop. The caller tries again.
//
// WHY: a thread that runs a tight loop raises no exception by itself. Windows
// has no signal to interrupt it. The step exception also reaches the Sentry
// through the same event path as every other stop, so no stop can overtake an
// exception that the thread raised before the Sentry suspended it.
func (th *thread) forceStop(c *Context) bool {
	th.mu.Lock()
	defer th.mu.Unlock()
	if c != nil && c.th.Load() != th {
		return true
	}
	if th.parked || th.stepping || th.handleClosed || th.sp.dead.Load() {
		return true
	}
	if f := th.fast.Load(); f != nil && f.inSpill {
		// The thread waits in the spill routine. Switch sees the trap.
		return true
	}
	if err := ntSuspendThread(th.h); err != nil {
		return true
	}
	defer func() { _ = ntResumeThread(th.h) }()
	if err := th.getContext(ctxFlagControl); err != nil {
		return true
	}
	if th.inFastCode(th.ctx.pc()) {
		return false
	}
	th.ctx.setSingleStep(true)
	if err := th.setContext(); err != nil {
		return true
	}
	th.stepping = true
	return true
}
