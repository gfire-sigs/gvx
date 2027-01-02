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

package whpx

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
	"z.gfire.dev/gvx/pkg/sentry/platform/interrupt"
)

// fpWhere tells where the current floating-point state of a Context lives.
type fpWhere uint8

const (
	// fpInAC means the arch.Context64 holds the state. A new Context and a
	// Context after FullStateChanged start here.
	fpInAC fpWhere = iota

	// fpOnVP means the registers of a virtual processor hold the state.
	fpOnVP

	// fpSaved means the Context saved the state in its own buffer after
	// another Context took over its virtual processor.
	fpSaved
)

// runResult is what a Switch returns to the Sentry.
type runResult struct {
	sig *linux.SignalInfo
	at  hostarch.AccessType
	err error
}

// cancelAction tells the run loop what to do after a cancelled run.
type cancelAction uint8

const (
	// cancelContinue runs the virtual processor again.
	cancelContinue cancelAction = iota

	// cancelInterrupt returns ErrContextInterrupt to the Sentry.
	cancelInterrupt
)

// rootStale reports whether the processor may hold a translation root other
// than the current one of as. prepareRun writes the root register of the
// processor on the host when it returns true.
func rootStale(st *vpState, as *AddressSpace, gen uint64) bool {
	return !st.valid || st.asID != as.id || st.asGen != gen
}

// Context implements platform.Context for one application thread.
type Context struct {
	platform.NoCPUNumbers

	p         *Platform
	interrupt interrupt.Forwarder

	// vp is the virtual processor that runs this Context, or nil.
	vp atomic.Pointer[vcpu]

	// kicked records an interrupt that arrived while the Context prepared to
	// enter the guest.
	kicked atomic.Bool

	// lastVP is the virtual processor of the last Switch. Only the task
	// goroutine and acquire (under Platform.mu) read it.
	lastVP *vcpu

	// waiter is the reusable FIFO queue node for acquireForAS.
	waiter acquireWaiter

	// use is one of the use constants. It ends when the thread leaves the guest
	// without an interrupt.
	use atomic.Int32

	// useTime is the processor time of earlier runs since use is useCounted. It
	// belongs to Platform.mu.
	useTime time.Duration

	// parkDirty tells the next Switch that the Sentry changed register state
	// that lives inside the virtual processor.
	parkDirty bool

	// fpMu guards the floating-point residency below. A goroutine that
	// holds Platform.mu may take fpMu. The reverse order never happens.
	// fpWhere, fpVP, fpACFresh and fpHasErr are updated under fpMu and read
	// atomically by affinityVP and the ensureFP fast path.
	fpMu      sync.Mutex
	fpWhere   atomic.Uint32
	fpVP      atomic.Pointer[vcpu]
	fpSaved   []byte
	fpACFresh atomic.Bool
	fpHasErr  atomic.Bool
	fpErr     error
}

func newContext(p *Platform) *Context {
	c := &Context{p: p}
	c.waiter.c = c
	c.fpACFresh.Store(true)
	c.interrupt.Dst = c
	return c
}

// NotifyInterrupt implements interrupt.Receiver. It stops the virtual
// processor of a running Switch or wakes a Context waiting for a free vCPU.
func (c *Context) NotifyInterrupt() {
	c.kicked.Store(true)
	if v := c.vp.Load(); v != nil {
		v.kickRunning()
		return
	}
	c.p.mu.Lock()
	c.p.wakeWaiterLocked(&c.waiter, platform.ErrContextInterrupt)
	c.p.mu.Unlock()
}

// The values of Context.use.
const (
	useUnknown int32 = iota // no clock tick found the thread in the guest
	useCounted              // the Platform counts the processor time
	useBusy                 // the thread used busyTime
)

// busy reports whether the thread used much processor time without a return to
// the Sentry.
func (c *Context) busy() bool { return c.use.Load() == useBusy }

// affinityVP returns the virtual processor that Switch must use, or the one
// it prefers. The caller holds Platform.mu.
func (c *Context) affinityVP() *vcpu {
	if fpWhere(c.fpWhere.Load()) == fpOnVP {
		if v := c.fpVP.Load(); v != nil {
			return v
		}
	}
	return c.lastVP
}

// residentVP returns the idle processor that holds the floating-point state of c,
// or nil. A thread that waits for the share of the busy threads can have one, and
// Switch must use it. The caller holds Platform.mu.
func (c *Context) residentVP() *vcpu {
	if fpWhere(c.fpWhere.Load()) != fpOnVP {
		return nil
	}
	if v := c.fpVP.Load(); v != nil && !v.busy {
		return v
	}
	return nil
}

// evictLocked moves the floating-point state of c out of v. The caller holds
// c.fpMu and has marked v busy and cleared v.fpOwner, so no guest code runs
// on v and Platform.mu is not held across the slow hypervisor state read.
func (c *Context) evictLocked(v *vcpu) {
	if fpWhere(c.fpWhere.Load()) == fpOnVP && c.fpVP.Load() == v {
		if c.fpSaved == nil {
			c.fpSaved = make([]byte, c.p.fpSize)
		}
		if err := v.readFP(c.fpSaved); err != nil {
			c.fpErr = platform.NewIOContextError(fmt.Errorf("whpx: save floating-point state: %w", err))
			c.fpHasErr.Store(true)
		} else {
			c.fpWhere.Store(uint32(fpSaved))
		}
		c.fpVP.Store(nil)
	}
}

// Switch implements platform.Context.Switch.
func (c *Context) Switch(_ pkgcontext.Context, mm platform.MemoryManager, ac *arch.Context64, _ int32) (sig *linux.SignalInfo, at hostarch.AccessType, retErr error) {
	as, ok := mm.AddressSpace().(*AddressSpace)
	if !ok || as == nil || as.p != c.p {
		return nil, hostarch.NoAccess, fmt.Errorf("whpx: address space does not belong to this platform")
	}
	if as.dead.Load() {
		return nil, hostarch.NoAccess, fmt.Errorf("whpx: address space is released")
	}
	// Clear the flag before Enable, so that an interrupt after Enable keeps it.
	c.kicked.Store(false)
	if !c.interrupt.Enable() {
		return nil, hostarch.NoAccess, platform.ErrContextInterrupt
	}
	defer func() {
		c.interrupt.Disable()
		if retErr != platform.ErrContextInterrupt && c.kicked.Swap(false) {
			c.interrupt.NotifyInterrupt()
		}
	}()

	// The hypervisor runs a virtual processor on the calling thread, and the
	// restricted token binds to that thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if init := c.p.opts.ThreadInit; init != nil {
		if err := init(); err != nil {
			return nil, hostarch.NoAccess, fmt.Errorf("whpx: initialize vCPU thread: %w", err)
		}
	}

	v, err := c.p.acquireForAS(c, as.id)
	if err != nil {
		return nil, hostarch.NoAccess, err
	}
	defer c.p.release(v)
	c.lastVP = v
	c.vp.Store(v)
	defer c.vp.Store(nil)

	r := c.run(v, as, ac)
	if r.err != platform.ErrContextInterrupt && c.use.Load() != useUnknown {
		c.use.Store(useUnknown)
	}
	return r.sig, r.at, r.err
}

// run enters the guest on v and returns when the guest needs the Sentry.
func (c *Context) run(v *vcpu, as *AddressSpace, ac *arch.Context64) runResult {
	// Register with the address space before reading its generation. An
	// invalidation then either kicks this processor or finds the new
	// generation on entry.
	as.addActive(v)
	defer as.removeActive(v)
	v.enter()
	defer v.leave()
	if v.p.closing.Load() {
		return runResult{err: errClosed}
	}
	if as.dead.Load() {
		return runResult{err: fmt.Errorf("whpx: address space is released")}
	}

	if r, done := c.prepareRun(v, as, ac); done {
		return r
	}
	if c.kicked.Swap(false) {
		// The run did not happen, so the processor never executed the
		// reload path that prepareRun set up. Forget the state, so that the
		// next entry writes the root register again.
		v.st.invalidate()
		return runResult{err: platform.ErrContextInterrupt}
	}
	for {
		// The guest changes its vector registers.
		v.xsaveCurrent = false
		if err := v.p.be.run(v.index, v.exit); err != nil {
			v.st.invalidate()
			return runResult{err: fmt.Errorf("whpx: run virtual processor %d: %w", v.index, err)}
		}
		ex, err := v.decodeExit()
		if err != nil {
			v.st.invalidate()
			return runResult{err: err}
		}
		switch ex.kind {
		case exitStub:
			r, resume := c.onStubExit(v, ex, ac)
			if resume {
				continue
			}
			return r
		case exitCanceled:
			if ExitReason(v.comm.ExitReason.Load()) != ExitNone {
				// The stub finished spilling guest state into the CommPage
				// right as WHvCancelRunVirtualProcessor stopped the vCPU at
				// its exit instruction. Serve the completed stub exit instead
				// of treating it as a partial register spill.
				r, resume := c.onStubExit(v, ex, ac)
				if resume {
					continue
				}
				return r
			}
			action, err := c.onCancel(v, ex, ac)
			if err != nil {
				v.st.invalidate()
				return runResult{err: err}
			}
			if action == cancelContinue {
				continue
			}
			return runResult{err: platform.ErrContextInterrupt}
		case exitMemory:
			return c.onMemoryFault(v, ex, ac)
		default:
			v.st.invalidate()
			return runResult{err: fmt.Errorf("whpx: virtual processor %d stopped unexpectedly: %v", v.index, ex)}
		}
	}
}

// decodeExit decodes the exit context of the last run.
func (v *vcpu) decodeExit() (exitInfo, error) {
	if v.p.arm64 {
		ex, err := decodeExitA64(v.exit)
		if err == nil && ex.kind == exitMemory && ex.gpa == 0 && ex.inKernel(true) &&
			ex.pc == v.p.kernel.layout.code()+uint64(v.p.kernel.a64.Exit) &&
			ExitReason(v.comm.ExitReason.Load()) == ExitException {
			ex.kind = exitStub
		}
		return ex, err
	}
	return decodeExitX64(v.exit)
}

// onMemoryFault converts a guest physical access fault into SIGBUS.
func (c *Context) onMemoryFault(v *vcpu, ex exitInfo, ac *arch.Context64) runResult {
	if ex.inKernel(v.p.arm64) {
		v.st.invalidate()
		return runResult{err: fmt.Errorf("whpx: virtual processor %d faulted on guest physical address %#x in the stub at %#x", v.index, ex.gpa, ex.pc)}
	}
	if err := c.saveUserRegs(v, ac); err != nil {
		return runResult{err: err}
	}
	v.st.parked = false
	log.Warningf("whpx: guest physical fault at gpa %#x, gva %#x, pc %#x", ex.gpa, ex.gva, ex.pc)
	t := trap{kind: trapSignal, signo: linux.SIGBUS, code: hvcommon.BusAdrErr, hasAddr: true, addr: ex.gva}
	if !ex.gvaValid {
		t.addr = 0
	}
	t.access = hostarch.AccessType{Read: !ex.write && !ex.execute, Write: ex.write, Execute: ex.execute}
	return t.result()
}

// acImage returns the floating-point image of ac.
func acImage(ac *arch.Context64) []byte {
	return []byte(*ac.FloatingPointData())
}

// PullFullState implements platform.Context.PullFullState. It copies the
// floating-point state out of the virtual processor into ac.
func (c *Context) PullFullState(_ platform.AddressSpace, ac *arch.Context64) error {
	c.fpMu.Lock()
	defer c.fpMu.Unlock()
	if c.fpErr != nil {
		return c.fpErr
	}
	where := fpWhere(c.fpWhere.Load())
	if where == fpInAC || c.fpACFresh.Load() {
		return nil
	}
	image := acImage(ac)
	switch where {
	case fpOnVP:
		if err := c.fpVP.Load().readFP(image); err != nil {
			return platform.NewIOContextError(fmt.Errorf("whpx: pull floating-point state: %w", err))
		}
	case fpSaved:
		copy(image, c.fpSaved)
	}
	c.fpACFresh.Store(true)
	return nil
}

// FullStateChanged implements platform.Context.FullStateChanged.
func (c *Context) FullStateChanged() {
	c.fpMu.Lock()
	c.fpWhere.Store(uint32(fpInAC))
	c.fpVP.Store(nil)
	c.fpACFresh.Store(true)
	c.fpHasErr.Store(false)
	c.fpErr = nil
	c.fpMu.Unlock()
	c.parkDirty = true
}

// ensureFP loads the floating-point state of c into v when v does not hold it.
func (c *Context) ensureFP(v *vcpu, ac *arch.Context64) error {
	if !c.fpHasErr.Load() && fpWhere(c.fpWhere.Load()) == fpOnVP && c.fpVP.Load() == v && !c.fpACFresh.Load() {
		return nil
	}
	claimed, err := c.loadFP(v, ac)
	if claimed {
		// Platform.mu guards fpOwner. v is busy, so no other Context takes it.
		c.p.mu.Lock()
		v.fpOwner = c
		c.p.mu.Unlock()
	}
	return err
}

// loadFP does the work of ensureFP under fpMu. It reports whether the state
// moved onto v.
func (c *Context) loadFP(v *vcpu, ac *arch.Context64) (claimed bool, err error) {
	c.fpMu.Lock()
	defer c.fpMu.Unlock()
	if c.fpErr != nil {
		return false, c.fpErr
	}
	where := fpWhere(c.fpWhere.Load())
	switch {
	case where == fpOnVP && c.fpVP.Load() == v:
		c.fpACFresh.Store(false)
		return false, nil
	case where == fpOnVP:
		return false, fmt.Errorf("whpx: floating-point state is on virtual processor %d, not %d", c.fpVP.Load().index, v.index)
	}
	image := acImage(ac)
	if where == fpSaved {
		image = c.fpSaved
	}
	if err := v.writeFP(image); err != nil {
		return false, fmt.Errorf("whpx: load floating-point state: %w", err)
	}
	c.fpVP.Store(v)
	c.fpWhere.Store(uint32(fpOnVP))
	c.fpACFresh.Store(false)
	return true, nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *Context) Interrupt() { c.interrupt.NotifyInterrupt() }

// Preempt implements platform.Context.Preempt. It stops the thread only when
// another thread waits for the processor, or when too many busy threads run.
func (c *Context) Preempt() {
	c.p.mu.Lock()
	yield := c.p.yieldLocked(c)
	c.p.mu.Unlock()
	if yield {
		c.interrupt.Preempt()
	}
}

// Release implements platform.Context.Release.
func (c *Context) Release() {
	c.fpMu.Lock()
	v := c.fpVP.Load()
	c.fpWhere.Store(uint32(fpInAC))
	c.fpVP.Store(nil)
	c.fpSaved = nil
	c.fpErr = nil
	c.fpHasErr.Store(false)
	c.fpMu.Unlock()
	c.p.mu.Lock()
	if v != nil && v.fpOwner == c {
		v.fpOwner = nil
	}
	c.lastVP = nil
	c.p.mu.Unlock()
}

// PrepareSleep implements platform.Context.PrepareSleep.
func (*Context) PrepareSleep() {}

// PrepareUninterruptibleSleep implements platform.Context.PrepareUninterruptibleSleep.
func (*Context) PrepareUninterruptibleSleep() {}

// PrepareStop implements platform.Context.PrepareStop.
func (*Context) PrepareStop() {}

// PrepareExecve implements platform.Context.PrepareExecve.
func (*Context) PrepareExecve() {}

// PrepareExit implements platform.Context.PrepareExit.
func (*Context) PrepareExit() {}
