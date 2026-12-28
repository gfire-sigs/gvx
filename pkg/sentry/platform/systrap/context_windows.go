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
	"runtime"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
	"z.gfire.dev/gvx/pkg/sentry/platform/interrupt"
)

var errDeadContext = &platform.ContextError{Err: errStubDead, Errno: unix.ECHILD}

// Context implements platform.Context with one stub thread for each context.
type Context struct {
	platform.NoCPUNumbers

	p         *Platform
	interrupt interrupt.Forwarder
	// kicked records an Interrupt call that Switch has not consumed.
	kicked atomic.Bool
	th     atomic.Pointer[thread]

	// needRestoreFP is true when the thread must load the vector state of ac at
	// the next start: the Sentry changed it, or the thread is new.
	needRestoreFP bool
	// fpInStub is true while the vector state of the guest lives in the
	// thread only, and ac holds an older copy. PullFullState reads it.
	fpInStub bool
}

// releaseThread detaches the thread of c and returns it to the stub pool when
// clean.
func (c *Context) releaseThread() {
	c.fpInStub = false
	if th := c.th.Swap(nil); th != nil {
		th.releaseOrRecycle()
	}
}

// threadIn returns the thread of c in as. It creates or reuses a thread on
// first use and replaces a thread of an earlier address space.
func (c *Context) threadIn(as *addressSpace) (*thread, error) {
	th := c.th.Load()
	if th != nil && th.sp == as.sp {
		return th, nil
	}
	if th != nil {
		c.releaseThread()
	}
	th, err := as.acquireGuestThread()
	if err != nil {
		return nil, err
	}
	c.th.Store(th)
	c.needRestoreFP = true
	c.fpInStub = false
	return th, nil
}

// outcome is the result of one stop of a guest thread.
type outcome struct {
	// done is true when Switch returns. A thread that is not done runs on, and
	// Switch waits for its next stop.
	done bool
	si   *linux.SignalInfo
	at   hostarch.AccessType
	err  error
}

var running = outcome{}

func fatal(err error, errno unix.Errno) outcome {
	return outcome{done: true, err: &platform.ContextError{Err: err, Errno: errno}}
}

// Switch implements platform.Context.Switch.
func (c *Context) Switch(ctx context.Context, mm platform.MemoryManager, ac *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	if fn := c.p.threadInit.Load(); fn != nil && *fn != nil {
		if err := (*fn)(); err != nil {
			return nil, hostarch.NoAccess, &platform.ContextError{Err: err, Errno: unix.EPERM}
		}
	}
	var as *addressSpace
	if mm != nil {
		as, _ = mm.AddressSpace().(*addressSpace)
	}
	if as == nil {
		return nil, hostarch.NoAccess, errNoAddressSpace
	}
	if as.sp.dead.Load() {
		return nil, hostarch.NoAccess, errDeadContext
	}
	th, err := c.threadIn(as)
	if err != nil {
		return nil, hostarch.NoAccess, &platform.ContextError{Err: err, Errno: unix.ENOMEM}
	}
	c.kicked.Store(false)
	if !c.interrupt.Enable() {
		return nil, hostarch.NoAccess, platform.ErrContextInterrupt
	}
	defer func() {
		c.interrupt.Disable()
		c.kicked.Store(false)
	}()

	// fpInStub stays as it is until the thread runs. A return before the run
	// leaves the vector state where it was, so PullFullState must still read
	// it from the thread.
	loadFP := c.needRestoreFP
	c.needRestoreFP = false
	if err := th.start(ac, loadFP); err != nil {
		if loadFP {
			c.needRestoreFP = true
		}
		return nil, hostarch.NoAccess, c.runErr(as, err)
	}
	for {
		if c.kicked.Load() {
			// The thread is parked and ac still holds its state. It will not
			// run at the address that start chose.
			if loadFP {
				c.needRestoreFP = true
			}
			th.clearRestart()
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}
		if err := th.run(); err != nil {
			if loadFP {
				c.needRestoreFP = true
			}
			th.clearRestart()
			return nil, hostarch.NoAccess, c.runErr(as, err)
		}
		loadFP = false
		c.fpInStub = false
		// Switch tests the flag after it starts the thread, and a kick tests the
		// state of the thread after it sets the flag, so one of the two sees the other.
		if c.kicked.Load() {
			c.stopThread(th)
		}
		for {
			var waited time.Time
			if traceEvents {
				waited = time.Now()
			}
			ev, trapped, err := th.waitNext()
			if err != nil {
				return nil, hostarch.NoAccess, errDeadContext
			}
			var out outcome
			if trapped {
				out = c.fastTrap(as, th, ac)
			} else {
				if traceEvents {
					stopStats.waitNs[kindOf(ev)].Add(uint64(time.Since(waited)))
				}
				out = c.handleEvent(ctx, mm, as, th, ac, ev)
			}
			if out.done {
				if traceAll && !traceMuted.Load() {
					tracef("pid %d thread %d: switch returns, signal %v, error %v", th.sp.pid, th.tid, out.si != nil, out.err)
				}
				// The stop copied the general-purpose registers. The vector
				// registers stay in the parked thread until PullFullState.
				c.fpInStub = true
				return out.si, out.at, out.err
			}
			// The thread runs on after an event that the engine served. A kick
			// that stopThread left while the thread waited at the event must stop
			// the thread now.
			if c.kicked.Load() {
				c.stopThread(th)
			}
		}
	}
}

func (c *Context) runErr(as *addressSpace, err error) error {
	if as.sp.dead.Load() {
		return errDeadContext
	}
	return &platform.ContextError{Err: err, Errno: unix.EFAULT}
}

// handleEvent serves one exception of the thread.
func (c *Context) handleEvent(ctx context.Context, mm platform.MemoryManager, as *addressSpace, th *thread, ac *arch.Context64, ev debugEvent) outcome {
	th.mu.Lock()
	defer th.mu.Unlock()
	if err := th.getContext(th.ctx.gprFlags()); err != nil {
		return fatal(err, unix.EFAULT)
	}
	if f := th.fast.Load(); f != nil && (!f.recycled || !th.isFastExit(ev)) {
		f.stops.Add(1)
	}
	if traceEvents {
		kind := kindOf(ev)
		stopStats.count[kind].Add(1)
		start := time.Now()
		defer func() { stopStats.handleNs[kind].Add(uint64(time.Since(start))) }()
	}
	if traceAll && !traceMuted.Load() {
		th.traceStop(as, ev)
	}
	if out, ok := th.archEvent(as, ac, ev); ok {
		return out
	}
	if ev.State == dbgStateSingleStep || ev.Code == statusSingleStep {
		if out, ok := th.storeStepStop(ev); ok {
			return out
		}
	}
	switch ev.State {
	case dbgStateSingleStep:
		return c.stepStop(th, ac, ev)
	}
	// A fault in a relocated instruction stops in a slot. The guest sees the
	// address that the instruction has in the original code.
	pc := th.guestPC(th.ctx.pc())
	switch ev.Code {
	case statusAccessViol, statusInPageError:
		return c.faultStop(ctx, mm, as, th, ac, ev)
	case statusIllegalInsn, statusPrivInsn:
		sig, code := th.illegalSignal(as, pc)
		return c.signalStop(as, th, ac, ev, linux.Signal(sig), code, pc)
	case statusBreakpoint:
		return c.signalStop(as, th, ac, ev, linux.SIGTRAP, linux.TRAP_BRKPT, pc)
	case statusSingleStep:
		return c.stepStop(th, ac, ev)
	case statusDatatypeMis:
		return c.signalStop(as, th, ac, ev, linux.SIGBUS, busAdrAln, pc)
	case statusIntDivZero:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeIntDiv, pc)
	case statusIntOverflow:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeIntOvf, pc)
	case statusFltDivZero:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeFltDiv, pc)
	case statusFltOverflow:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeFltOvf, pc)
	case statusFltUnderflow:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeFltUnd, pc)
	case statusFltInexact:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeFltRes, pc)
	case statusFltInvalid, statusFltDenormal, statusFltStack:
		return c.signalStop(as, th, ac, ev, linux.SIGFPE, fpeFltInv, pc)
	}
	return fatal(fmt.Errorf("the stub reported exception %#x at %#x (pc %#x)", ev.Code, ev.Addr, th.ctx.pc()), unix.EFAULT)
}

// traceStop prints one stop for GVX_SYSTRAP_TRACE.
func (th *thread) traceStop(as *addressSpace, ev debugEvent) {
	tracef("pid %d thread %d: state %d code %#x addr %#x info %#x first %d, pc %#x sp %#x code bytes % x",
		th.sp.pid, th.tid, ev.State, ev.Code, ev.Addr, ev.Info, ev.FirstChance, th.ctx.pc(), th.ctx.sp(), as.codeBytes(th.ctx.pc(), 16))
}

// stopAndPull parks the thread at an exception and copies its registers into
// ac. Callers hold th.mu and have read the full context.
func (th *thread) stopAndPull(ac *arch.Context64, ev debugEvent) error {
	stored := th.storeStep != nil
	if err := th.closeStoreStepLocked(); err != nil {
		return err
	}
	if th.stepping || stored {
		// A forced stop or a store step set the flag. The guest never sees it.
		th.ctx.setSingleStep(false)
	}
	// The thread can be inside a slot. park ends the hold of a slot, so the
	// conversion of a slot address to a guest address comes first.
	th.ctx.storeTo(ac)
	th.pullArch(ac)
	if err := th.park(ev); err != nil {
		return err
	}
	th.stepping = false
	return nil
}

// stepStop serves a single-step stop. The stop belongs to a forced stop of the
// thread, so the Sentry reports an interrupt.
func (c *Context) stepStop(th *thread, ac *arch.Context64, ev debugEvent) outcome {
	if th.stepping && !th.rewindToSite() {
		pc := th.ctx.pc()
		if th.inTrapFlow(pc) {
			// The thread is already inside a syscall slot entry or the spill
			// routine. Clear single-stepping so TF=1 never reaches spill's
			// pushfq or ntdll; the spill routine publishes its own stop, and
			// Switch re-arms stopThread if the thread is leaving spill.
			th.stepping = false
			th.ctx.setSingleStep(false)
			if err := th.continueEvent(ev); err != nil {
				return fatal(err, unix.EFAULT)
			}
			return running
		}
		if th.inEngineCode(pc) {
			// The thread runs engine code that the Sentry planted. Step on until
			// it reaches guest code, where its registers are the guest registers.
			// The step exception cleared the single-step flag, so set it again.
			// Without it the thread runs on, th.stepping stays true, and every
			// later Interrupt returns at once without a stop.
			th.ctx.setSingleStep(true)
			if err := th.continueEvent(ev); err != nil {
				return fatal(err, unix.EFAULT)
			}
			return running
		}
	}
	if err := th.stopAndPull(ac, ev); err != nil {
		return fatal(err, unix.EFAULT)
	}
	return outcome{done: true, err: platform.ErrContextInterrupt}
}

// signalStop reports a signal of the guest at pc.
func (c *Context) signalStop(as *addressSpace, th *thread, ac *arch.Context64, ev debugEvent, sig linux.Signal, code int32, addr uint64) outcome {
	if traceEvents && !traceMuted.Load() {
		tracef("signal %d code %d to the guest", sig, code)
		th.traceStop(as, ev)
	}
	if err := th.stopAndPull(ac, ev); err != nil {
		return fatal(err, unix.EFAULT)
	}
	si := &linux.SignalInfo{Signo: int32(sig), Code: code}
	si.SetAddr(addr)
	return outcome{done: true, si: si, err: platform.ErrContextSignal}
}

// linuxSig is a Linux signal number that the engine reports.
type linuxSig = linux.Signal

const (
	sigILL  = linux.SIGILL
	sigTRAP = linux.SIGTRAP
)

// Linux siginfo codes that the engine reports. The values are the Linux ABI.
const (
	illIllOpc  = hvcommon.IllIllOpc
	trapBrkpt  = hvcommon.TrapBrkpt
	busAdrAln  = hvcommon.BusAdrAln
	busAdrErr  = hvcommon.BusAdrErr
	segvMapErr = hvcommon.SegvMapErr
	segvAccErr = hvcommon.SegvAccErr
	fpeIntDiv  = hvcommon.FpeIntDiv
	fpeIntOvf  = hvcommon.FpeIntOvf
	fpeFltDiv  = hvcommon.FpeFltDiv
	fpeFltOvf  = hvcommon.FpeFltOvf
	fpeFltUnd  = hvcommon.FpeFltUnd
	fpeFltRes  = hvcommon.FpeFltRes
	fpeFltInv  = hvcommon.FpeFltInv
)

// Access kinds of ExceptionInformation[0] of an access violation.
const (
	avRead    = 0
	avWrite   = 1
	avExecute = 8
)

// execRetryLimit is the number of faults at one pc that the engine retries
// without a patch before it reports SIGSEGV.
const execRetryLimit = 3

// faultStop serves an access violation. The engine repairs a fault that its
// own page state caused and reports every other fault as SIGSEGV.
func (c *Context) faultStop(ctx context.Context, mm platform.MemoryManager, as *addressSpace, th *thread, ac *arch.Context64, ev debugEvent) outcome {
	fromSlot, err := th.recoverIslandFault(as, ac, &ev)
	if err != nil {
		return fatal(err, unix.EFAULT)
	}
	continueFault := th.continueUnchanged
	if fromSlot {
		continueFault = th.continueEvent
	}
	kind, addr := ev.Info[0], ev.Info[1]
	pc := th.ctx.pc()
	switch kind {
	case avExecute:
		addr = pc
		if _, _, ok := as.blockStateOf(blockRound(pc)); ok {
			// An instruction can cross into the next block. The fault then
			// names an address in the next block, and pc stays in the block
			// that is already executable. The loop patches every block that
			// the fetch window of the instruction touches.
			patched, raced := false, false
			for base := blockRound(pc); base < pc+fetchWindow; base += blockSize {
				if st, _, ok := as.blockStateOf(base); !ok || st != blockData {
					continue
				}
				if err := as.patchBlock(ctx, mm, base); errors.Is(err, errPatchRaced) {
					// Writes through another view of the frame kept changing it
					// while the engine copied it. The thread fetches again.
					raced = true
					continue
				} else if err != nil {
					return fatal(fmt.Errorf("patch the code page at %#x: %w", base, err), unix.ENOMEM)
				}
				patched = true
			}
			if raced && !patched {
				if next := th.resumePC(pc); next != pc {
					th.ctx.setPC(next)
					if err := th.continueEvent(ev); err != nil {
						return fatal(err, unix.EFAULT)
					}
					return running
				}
				if err := th.continueUnchanged(ev); err != nil {
					return fatal(err, unix.EFAULT)
				}
				return running
			}
			// A fault of a thread that waited for the lock of the address space
			// can be stale: another thread mapped the executable copy first, or
			// a store step swapped the view. The thread fetches again and does
			// not count the fault.
			stale := !patched && as.viewAllows(ev.Info[1], avExecute) && th.staleRetry(as, pc)
			if patched {
				th.execRepeats = 0
			} else if stale {
				th.lastExecPC = pc
			} else if th.lastExecPC == pc {
				th.execRepeats++
			} else {
				th.lastExecPC, th.execRepeats = pc, 1
			}
			// Without a patch, the fault can come from another thread that
			// patched the block after this thread faulted, so the thread retries.
			// A fault that repeats means that the fetch reaches a block that
			// the guest did not map for execution.
			if patched || stale || th.execRepeats <= execRetryLimit {
				if next := th.resumePC(pc); next != pc {
					th.ctx.setPC(next)
					if err := th.continueEvent(ev); err != nil {
						return fatal(err, unix.EFAULT)
					}
					return running
				}
				if err := th.continueUnchanged(ev); err != nil {
					return fatal(err, unix.EFAULT)
				}
				return running
			}
			if a := ev.Info[1]; a >= pc && a-pc < fetchWindow {
				addr = a
			}
		}
	case avWrite:
		if !fromSlot {
			if out, ok := th.serveStoreFault(as, ev, addr); ok {
				return out
			}
		}
		if as.lowersOwnFrame(addr, th.guestPC(pc)) {
			// The guest writes the frame that it runs, through another view,
			// and no store step can serve the write: the store comes from a
			// trampoline slot, the thread already spent its faults on this
			// store, or the instruction cannot run twice. Dropping the copy
			// would send the thread back to this store, and the fetch would
			// copy the page and lower the view again. The engine reports the
			// fault instead.
			break
		}
		if handled, err := as.aliasWriteFault(addr); err != nil {
			return fatal(err, unix.ENOMEM)
		} else if handled {
			// The write hit a view that the engine lowered because another view
			// holds a patched copy of the frame. The copy is gone now.
			if err := continueFault(ev); err != nil {
				return fatal(err, unix.EFAULT)
			}
			return running
		}
		base := blockRound(addr)
		if blockRound(th.guestPC(pc)) == base {
			// The guest writes to the page that it executes, and no store step
			// can serve the write. It comes from a trampoline slot, the page is
			// not writable, the thread already spent its faults on this store,
			// or the instruction cannot run twice. Restoring the original frame
			// removes the execute permission under the instruction, and the
			// next fetch maps the patched copy that removes the write permission
			// again. The thread would loop, so the engine reports the fault
			// instead.
			break
		}
		if ok, err := as.restoreData(base); err != nil {
			return fatal(err, unix.ENOMEM)
		} else if ok {
			if err := continueFault(ev); err != nil {
				return fatal(err, unix.EFAULT)
			}
			return running
		}
		// A writable data state means that another thread restored the block
		// after this thread faulted, so the write retries. A block with an open
		// store window accepts the write too. An executable copy without a
		// window means that the window closed unchanged after restoreData
		// refused, and the repeated write faults again and restores the block.
		if st, at, ok := as.blockStateOf(base); ok && at.Write && (st == blockData || as.storeWindowOpen(base) || ((st == blockExec || as.viewAllows(addr, avWrite)) && th.staleRetry(as, pc))) {
			if err := continueFault(ev); err != nil {
				return fatal(err, unix.EFAULT)
			}
			return running
		}
	}
	if kind == avRead && ev.Code == statusAccessViol && as.viewAllows(addr, avRead) && th.staleRetry(as, pc) {
		// A write of the Sentry unmapped and mapped the page again while this
		// thread read it. Linux gives no fault there.
		if err := continueFault(ev); err != nil {
			return fatal(err, unix.EFAULT)
		}
		return running
	}
	if th.archFault(as, ac, ev) {
		if err := th.continueEvent(ev); err != nil {
			return fatal(err, unix.EFAULT)
		}
		return running
	}
	return c.reportFault(th, ac, ev, kind, addr, as)
}

// reportFault converts a memory fault into SIGSEGV or SIGBUS for the guest.
func (c *Context) reportFault(th *thread, ac *arch.Context64, ev debugEvent, kind, addr uint64, as *addressSpace) outcome {
	var at hostarch.AccessType
	switch kind {
	case avExecute:
		at = hostarch.Execute
	case avWrite:
		at = hostarch.Write
	default:
		at = hostarch.Read
	}
	sig, code := linux.Signal(linux.SIGSEGV), int32(segvMapErr)
	if ev.Code == statusInPageError {
		sig, code = linux.SIGBUS, busAdrErr
	} else if as.mapped(addr) {
		code = segvAccErr
	}
	if err := th.stopAndPull(ac, ev); err != nil {
		return fatal(err, unix.EFAULT)
	}
	si := &linux.SignalInfo{Signo: int32(sig), Code: code}
	si.SetAddr(addr)
	return outcome{done: true, si: si, at: at, err: platform.ErrContextSignal}
}

// staleRetryLimit is the number of stale faults at one pc that the engine
// retries while no view changed. A fault is stale when the view allows the
// access at the time the handler runs. A view that the host refuses although
// the map allows it would repeat the fault forever, so a long run of stale
// faults at one pc with no change of a view becomes a signal.
const staleRetryLimit = 4096

// staleRetry counts a stale fault at pc and reports whether the thread may
// retry it. A fault after a change of a view starts a new count, because the
// change explains it. Callers hold th.mu.
func (th *thread) staleRetry(as *addressSpace, pc uint64) bool {
	gen := as.win.generation()
	if th.staleAt != pc || th.staleGen != gen {
		th.staleAt, th.staleGen, th.stale = pc, gen, 0
	}
	th.stale++
	return th.stale <= staleRetryLimit
}

// viewAllows reports whether the view at addr allows the access that kind
// names: avRead, avWrite, or avExecute. The handler of a fault that waited for
// the lock of the address space can find that another thread already changed
// the view.
func (as *addressSpace) viewAllows(addr, kind uint64) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	vi, _, ok := as.win.Lookup(addr)
	if !ok {
		return false
	}
	switch kind {
	case avExecute:
		return vi.prot == viewReadExec || vi.prot == viewReadWriteExec
	case avWrite:
		return vi.prot == viewReadWrite || vi.prot == viewReadWriteExec
	}
	return vi.prot != viewNone
}

// mapped reports whether addr lies in a view of the window.
func (as *addressSpace) mapped(addr uint64) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	_, _, ok := as.win.Lookup(addr)
	return ok
}

// NotifyInterrupt implements interrupt.Receiver.NotifyInterrupt. The flag is
// set before the state check, and Switch tests the flag after it starts the
// thread, so one of the two sides always sees the other.
func (c *Context) NotifyInterrupt() {
	c.kicked.Store(true)
	if th := c.th.Load(); th != nil {
		c.stopThread(th)
	}
}

// stopThread forces a stop of a running thread. A thread can run the code of a
// trap, which publishes its own stop. The call tries again until the thread
// leaves that code, publishes the trap, or raises an exception. Switch serves
// the trap and the exception.
//
// A thread that raised an exception in the code of a trap stays frozen until
// Switch replies to the exception. A cold resume does this at its BRK or INT3.
// Switch calls stopThread before it waits for events, so the call must return
// when an event is queued, or the two would wait for each other. Switch then
// tests the flag again after it served the event.
func (c *Context) stopThread(th *thread) {
	for i := 0; !th.forceStop(c); i++ {
		if c.th.Load() != th {
			return
		}
		if f := th.fast.Load(); f != nil && f.slot.sm.loadState() == winStateTrapped {
			return
		}
		if th.evQueued.Load() > 0 || th.sp.dead.Load() {
			return
		}
		if !c.kicked.Load() {
			return
		}
		if i < 64 {
			runtime.Gosched()
		} else {
			time.Sleep(10 * time.Microsecond)
		}
	}
}

// PullFullState implements platform.Context.PullFullState. A stop copies only
// the general-purpose registers, so this call reads the vector state from the
// parked thread.
func (c *Context) PullFullState(_ platform.AddressSpace, ac *arch.Context64) error {
	if !c.fpInStub {
		return nil
	}
	th := c.th.Load()
	if th == nil {
		return nil
	}
	th.mu.Lock()
	defer th.mu.Unlock()
	if f := th.fast.Load(); f != nil && f.inSpill {
		// The thread waits in the spill routine. The arch code reads the vector
		// state where the routine keeps it.
		if err := th.archFastGetFP(f, ac); err != nil {
			return err
		}
	} else {
		if err := th.getContext(th.ctx.fpFlags()); err != nil {
			return err
		}
		if err := th.ctx.storeFP(ac); err != nil {
			return err
		}
	}
	c.fpInStub = false
	return nil
}
