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
	"unsafe"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// rekickInterval is how long kickAndWait waits before it sends the cancel
// again. A cancel that reaches a processor before it enters the guest ends
// the next run, so the second kick only covers a lost cancel.
const rekickInterval = 10 * time.Millisecond

// addrRange is the half-open range [start, end) of guest addresses.
type addrRange struct{ start, end uint64 }

func (r addrRange) contains(addr uint64) bool { return addr >= r.start && addr < r.end }

// invalidate forgets everything about the processor.
func (s *vpState) invalidate() { *s = vpState{} }

// vcpu is one virtual processor of the partition.
//
// A Context uses a vcpu only while it runs Switch. The Context that last used
// the vcpu may still own its floating-point state, which stays inside the
// processor until another Context needs the vcpu.
type vcpu struct {
	p      *Platform
	index  uint32
	comm   *CommPage
	commVA uint64

	// regs, exit and xsave are scratch buffers for the holder of the vcpu.
	// xsave holds the compacted XSAVE state of an amd64 processor in its
	// first xsaveLen bytes. xsaveCurrent reports that the processor ran no
	// guest code since xsave was read or written.
	regs         *regBatch
	exit         []byte
	xsave        []byte
	xsaveLen     int
	xsaveCurrent bool

	// busy and fpOwner belong to Platform.mu.
	busy    bool
	fpOwner *Context

	// st is the architecture state that only the holder uses.
	st  vpState
	ids hvcommon.IDRegisters

	// curAS points to the AddressSpace currently executing on this processor,
	// or nil outside Context.run. Replacing per-AddressSpace maps avoids mutex
	// and Go map traffic on every Switch.
	curAS atomic.Pointer[AddressSpace]

	// inGuest, epoch and kickWaiters form the lock-free enter/leave fast path.
	// runMu guards alive and serializes cancelLocked and cond.Wait/Broadcast.
	inGuest     atomic.Bool
	epoch       atomic.Uint64
	kickWaiters atomic.Int32
	runMu       sync.Mutex
	cond        *sync.Cond
	alive       bool
}

// alignedBuf returns n bytes aligned to align, which is a power of two.
func alignedBuf(n, align int) []byte {
	buf := make([]byte, n+align)
	off := 0
	if rem := int(uintptr(unsafe.Pointer(&buf[0])) & uintptr(align-1)); rem != 0 {
		off = align - rem
	}
	return buf[off : off+n]
}

// newVP creates virtual processor index and prepares it to run the stub.
func newVP(p *Platform, index uint32) (*vcpu, error) {
	v := &vcpu{
		p:      p,
		index:  index,
		comm:   p.kernel.commPage(int(index)),
		commVA: p.kernel.layout.comm(int(index)),
		regs:   newRegBatch(regBatchCap),
		exit:   alignedBuf(exitCtxBufSize, 16),
		ids:    hvcommon.DefaultIDRegisters(),
		alive:  true,
	}
	v.cond = sync.NewCond(&v.runMu)
	if err := p.be.createVP(index); err != nil {
		return nil, fmt.Errorf("whpx: create virtual processor %d: %w", index, err)
	}
	if err := v.archBringUp(); err != nil {
		if derr := p.be.deleteVP(index); derr != nil {
			err = fmt.Errorf("%w (delete failed: %v)", err, derr)
		}
		return nil, fmt.Errorf("whpx: bring up virtual processor %d: %w", index, err)
	}
	if index > 0 {
		p.verifyNewVPCounter(v)
	}
	return v, nil
}

// destroy deletes the virtual processor. No goroutine may use it afterwards.
func (v *vcpu) destroy() error {
	v.runMu.Lock()
	v.alive = false
	v.runMu.Unlock()
	if err := v.p.be.deleteVP(v.index); err != nil {
		return fmt.Errorf("whpx: delete virtual processor %d: %w", v.index, err)
	}
	return nil
}

// enter marks the processor as running guest code with a full memory barrier.
func (v *vcpu) enter() {
	v.inGuest.Swap(true)
}

// leave marks the processor as outside the guest with a full memory barrier
// and wakes kickAndWait when any waiter is active.
func (v *vcpu) leave() {
	v.inGuest.Store(false)
	v.epoch.Add(1)
	if v.kickWaiters.Load() > 0 {
		v.runMu.Lock()
		v.cond.Broadcast()
		v.runMu.Unlock()
	}
}

// cancelLocked sends WHvCancelRunVirtualProcessor. The caller holds runMu.
func (v *vcpu) cancelLocked() {
	if !v.alive {
		return
	}
	if err := v.p.be.cancel(v.index); err != nil {
		log.Warningf("whpx: cancel virtual processor %d: %v", v.index, err)
	}
}

// kickRunning asks a processor that runs guest code to return.
func (v *vcpu) kickRunning() {
	if !v.inGuest.Load() {
		return
	}
	v.runMu.Lock()
	if v.inGuest.Load() {
		v.cancelLocked()
	}
	v.runMu.Unlock()
}

// kickAndWait stops guest execution on the processor and returns after the
// run call has returned. Callers use it to invalidate stale translations: a
// processor that enters the guest later reads the new translation state.
func (v *vcpu) kickAndWait() {
	if !v.inGuest.Load() {
		return
	}
	epoch := v.epoch.Load()
	if !v.inGuest.Load() {
		return
	}
	v.runMu.Lock()
	v.kickWaiters.Add(1)
	defer func() {
		v.kickWaiters.Add(-1)
		v.runMu.Unlock()
	}()
	for v.inGuest.Load() && v.epoch.Load() == epoch {
		v.cancelLocked()
		v.runMu.Unlock()
		for range 64 {
			if !v.inGuest.Load() || v.epoch.Load() != epoch {
				v.runMu.Lock()
				return
			}
			runtime.Gosched()
		}
		v.runMu.Lock()
		if !v.inGuest.Load() || v.epoch.Load() != epoch {
			return
		}
		t := time.AfterFunc(rekickInterval, func() {
			v.runMu.Lock()
			v.cond.Broadcast()
			v.runMu.Unlock()
		})
		v.cond.Wait()
		t.Stop()
	}
}

// acquireWaiter links a Context waiting for a virtual processor into Platform's
// FIFO handoff queue. Queue linkage and queued belong to Platform.mu. Once a
// wakeup unlinks the waiter (queued: true -> false) under Platform.mu, that
// goroutine owns v and err exclusively until it signals ready.
type acquireWaiter struct {
	c      *Context
	prev   *acquireWaiter
	next   *acquireWaiter
	queued bool
	v      *vcpu
	err    error
	ready  chan struct{}
}

func (p *Platform) pushWaiterLocked(w *acquireWaiter) {
	if w.ready == nil {
		w.ready = make(chan struct{}, 1)
	}
	w.v = nil
	w.err = nil
	w.prev = p.waitTail
	w.next = nil
	if p.waitTail != nil {
		p.waitTail.next = w
	} else {
		p.waitHead = w
	}
	p.waitTail = w
	w.queued = true
	p.waiters++
}

func (p *Platform) unlinkWaiterLocked(w *acquireWaiter) {
	if w.prev != nil {
		w.prev.next = w.next
	} else {
		p.waitHead = w.next
	}
	if w.next != nil {
		w.next.prev = w.prev
	} else {
		p.waitTail = w.prev
	}
	w.prev = nil
	w.next = nil
	w.queued = false
	p.waiters--
}

func (p *Platform) popWaiterLocked() *acquireWaiter {
	w := p.waitHead
	if w != nil {
		p.unlinkWaiterLocked(w)
	}
	return w
}

func (p *Platform) wakeWaiterLocked(w *acquireWaiter, err error) {
	if !w.queued {
		return
	}
	p.unlinkWaiterLocked(w)
	w.v = nil
	w.err = err
	w.ready <- struct{}{}
}

func (p *Platform) wakeCreatorLocked() {
	if p.closed || p.creating || len(p.freeIdx) == 0 || p.waitHead == nil {
		return
	}
	w := p.popWaiterLocked()
	w.v = nil
	w.err = nil
	w.ready <- struct{}{}
}

func (p *Platform) wakeAllWaitersLocked(err error) {
	for p.waitHead != nil {
		w := p.popWaiterLocked()
		w.v = nil
		w.err = err
		w.ready <- struct{}{}
	}
}

// acquire returns a virtual processor that no other Switch uses, without an
// address-space preference.
func (p *Platform) acquire(c *Context) (*vcpu, error) {
	return p.acquireForAS(c, 0)
}

// acquireForAS returns a virtual processor that no other Switch uses. It prefers
// the processor that holds the floating-point state of c, then an idle
// processor without foreign FP state matching asID, then any idle processor. It
// creates processors up to the partition limit and joins a FIFO handoff queue
// when all are busy.
func (p *Platform) acquireForAS(c *Context, asID uint64) (*vcpu, error) {
	p.mu.Lock()
	for {
		if p.closed {
			p.mu.Unlock()
			return nil, errClosed
		}
		// Invariant: while !p.closed and p.waitHead != nil, every v in p.vps
		// has v.busy == true because release hands off directly to p.waitHead.
		if p.waitHead == nil {
			v := c.affinityVP()
			if v == nil || v.busy {
				v = p.pickIdle(c, asID)
			}
			if v != nil {
				v.busy = true
				if owner := v.fpOwner; owner != nil && owner != c {
					v.fpOwner = nil
					// Acquire owner.fpMu before dropping p.mu (preserving lock
					// order p.mu -> fpMu) so slow FP reads never block other
					// vCPUs on p.mu while preventing owner from entering loadFP
					// before eviction completes.
					owner.fpMu.Lock()
					p.mu.Unlock()
					owner.evictLocked(v)
					owner.fpMu.Unlock()
					return v, nil
				}
				p.mu.Unlock()
				return v, nil
			}
		}
		if c.kicked.Swap(false) {
			p.wakeCreatorLocked()
			p.mu.Unlock()
			return nil, platform.ErrContextInterrupt
		}
		// Windows on arm64 bugchecks the host hypervisor (HYPERVISOR_ERROR)
		// when two threads call WHvCreateVirtualProcessor concurrently on one
		// partition. Serialize creation with p.creating so indices also bring
		// up in monotonic order and Close waits before deleting the partition.
		if !p.creating && len(p.freeIdx) > 0 {
			n := len(p.freeIdx)
			index := p.freeIdx[n-1]
			p.freeIdx = p.freeIdx[:n-1]
			p.creating = true
			p.mu.Unlock()
			v, err := newVP(p, index)
			p.mu.Lock()
			if err != nil {
				p.creating = false
				p.freeIdx = append(p.freeIdx, index)
				p.wakeCreatorLocked()
				p.cond.Broadcast()
				p.mu.Unlock()
				return nil, err
			}
			if p.closed {
				p.mu.Unlock()
				derr := v.destroy()
				p.mu.Lock()
				p.creating = false
				p.freeIdx = append(p.freeIdx, index)
				p.cond.Broadcast()
				p.mu.Unlock()
				return nil, fmt.Errorf("%w%s", errClosed, joinErr(derr))
			}
			p.creating = false
			p.vps = append(p.vps, v)
			v.busy = true
			p.wakeCreatorLocked()
			p.cond.Broadcast()
			p.mu.Unlock()
			return v, nil
		}
		w := &c.waiter
		p.pushWaiterLocked(w)
		p.mu.Unlock()
		<-w.ready
		v, werr := w.v, w.err
		w.v, w.err = nil, nil
		if v != nil {
			if p.closing.Load() {
				p.release(v)
				return nil, errClosed
			}
			if c.kicked.Swap(false) {
				p.release(v)
				return nil, platform.ErrContextInterrupt
			}
			return v, nil
		}
		if werr != nil {
			if werr == platform.ErrContextInterrupt {
				c.kicked.Store(false)
			}
			return nil, werr
		}
		p.mu.Lock()
	}
}

func joinErr(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf(" (%v)", err)
}

// pickIdle returns an idle processor, or nil when all are busy. It prefers an
// idle processor without foreign FP state and matching asID to keep hardware
// page-table roots and TLBs warm.
func (p *Platform) pickIdle(c *Context, asID uint64) *vcpu {
	var cleanAny, dirtySameAS, fallback *vcpu
	for _, v := range p.vps {
		if v.busy {
			continue
		}
		clean := v.fpOwner == nil || v.fpOwner == c
		sameAS := asID != 0 && v.st.valid && v.st.asID == asID
		if clean {
			if sameAS {
				return v
			}
			if cleanAny == nil {
				cleanAny = v
			}
			continue
		}
		if sameAS && dirtySameAS == nil {
			dirtySameAS = v
		}
		if fallback == nil {
			fallback = v
		}
	}
	if cleanAny != nil {
		return cleanAny
	}
	if dirtySameAS != nil {
		return dirtySameAS
	}
	return fallback
}

// release returns a virtual processor after a Switch. When waiters are queued,
// it hands v directly to the oldest waiter while keeping v.busy set, preventing
// fast-cycling callers from barging ahead of queued waiters and eliminating
// broadcast thundering herds.
func (p *Platform) release(v *vcpu) {
	p.mu.Lock()
	if !p.closed && p.waitHead != nil {
		w := p.popWaiterLocked()
		if owner := v.fpOwner; owner != nil && owner != w.c {
			v.fpOwner = nil
			// Acquire owner.fpMu before dropping p.mu (preserving lock order
			// p.mu -> fpMu) so owner cannot enter loadFP on another vCPU before
			// eviction completes, while slow FP reads run outside p.mu.
			owner.fpMu.Lock()
			p.mu.Unlock()
			owner.evictLocked(v)
			owner.fpMu.Unlock()
		} else {
			p.mu.Unlock()
		}
		w.v = v
		w.ready <- struct{}{}
		return
	}
	v.busy = false
	if p.closed {
		p.cond.Broadcast()
	}
	p.mu.Unlock()
}
