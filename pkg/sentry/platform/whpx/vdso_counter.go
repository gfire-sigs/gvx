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
	"math"
	"math/bits"
	"time"
)

const (
	// counterCalibInterval is the wall-clock span between startup counter
	// brackets used to confirm guest and host counters advance at the same rate.
	counterCalibInterval = 5 * time.Millisecond

	// counterCalibAttempts is the number of bracket attempts per sample so a
	// preempted hypercall does not inflate the bracket width.
	counterCalibAttempts = 5

	// counterCalibMaxBracketDiv rejects startup calibration samples whose best
	// hypercall bracket exceeds 1/20 of the calibration span (250 us over 5 ms)
	// so noisy brackets cannot mask counter frequency scaling.
	counterCalibMaxBracketDiv = 20

	// counterMaxSkewDiv bounds the allowed relative drift between guest and
	// host counters beyond half-bracket measurement error (1/1000 = 0.1%).
	counterMaxSkewDiv = 1000

	// counterDriftMinCyclesX64 and counterDriftMinCyclesA64 floor the 50 us
	// drift trigger per architecture so low-frequency ARM64 counters do not
	// inherit x86 cycle constants.
	counterDriftMinCyclesX64 = 10_000
	counterDriftMinCyclesA64 = 1_000

	// counterSignedHeadroom keeps guest counter values well below math.MaxInt64
	// so two's-complement int64 deltas in gVisor's VDSO never wrap.
	counterSignedHeadroom = 1 << 50
)

// counterDomainState is an immutable snapshot published atomically on Platform
// so concurrent readers never see a torn calibration state.
type counterDomainState struct {
	offset      int64
	gen         uint64
	ok          bool
	driftCycles uint64
	exactOffset bool
	reason      string
}

func (p *Platform) guestCounterReg() uint32 {
	if p.arm64 {
		return a64RegCntvct
	}
	return x64RegTsc
}

func (p *Platform) readHostTicks() uint64 {
	if p.opts.hostCounter != nil {
		return p.opts.hostCounter()
	}
	return readHostCounter()
}

func (p *Platform) sampleVPCounter(v *vcpu) (hostMid, guest, bracket uint64, ok bool) {
	reg := p.guestCounterReg()
	b := v.regs
	bestBracket := uint64(math.MaxUint64)
	for range counterCalibAttempts {
		b.reset()
		b.want(reg)
		h0 := p.readHostTicks()
		err := p.be.getRegs(v.index, b)
		h1 := p.readHostTicks()
		if err != nil || h1 < h0 {
			continue
		}
		br := h1 - h0
		if !ok || br < bestBracket {
			bestBracket = br
			hostMid = h0 + br/2
			guest = b.u64(0)
			bracket = br
			ok = true
		}
	}
	return hostMid, guest, bracket, ok
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}

func guestCounterInSafeSignedRange(guest uint64) bool {
	return guest < uint64(math.MaxInt64-counterSignedHeadroom)
}

func (p *Platform) setCounterCalibrationFailed(reason string) {
	p.counterUpdateMu.Lock()
	p.counterState.Store(&counterDomainState{
		ok:     false,
		reason: reason,
	})
	p.counterUpdateMu.Unlock()
}

func (p *Platform) counterCalibReason() string {
	st := p.counterState.Load()
	if st == nil {
		return "not calibrated"
	}
	return st.reason
}

// calibrateCounter measures the per-partition offset (guest - host) on v
// during platform startup and verifies that guest and host counters advance at
// the same rate. Any scaling, negative delta, excessive bracket noise, or
// register error fails closed with SupportsHostVDSO() == false.
func (p *Platform) calibrateCounter(v *vcpu) {
	h1, g1, br1, ok := p.sampleVPCounter(v)
	if !ok {
		p.setCounterCalibrationFailed("initial counter sample failed")
		return
	}
	t1 := time.Now()
	if p.opts.counterCalibWait != nil {
		p.opts.counterCalibWait()
	} else {
		time.Sleep(counterCalibInterval)
	}
	h2, g2, br2, ok := p.sampleVPCounter(v)
	t2 := time.Now()
	if !ok {
		p.setCounterCalibrationFailed("second counter sample failed")
		return
	}
	if h2 <= h1 || g2 <= g1 {
		p.setCounterCalibrationFailed("non-monotonic counter during calibration")
		return
	}
	if !guestCounterInSafeSignedRange(g2) {
		p.setCounterCalibrationFailed("guest counter outside safe signed range")
		return
	}
	dHost := h2 - h1
	if dHost < 1000 {
		p.setCounterCalibrationFailed("insufficient host counter delta")
		return
	}
	if br1 >= dHost/counterCalibMaxBracketDiv || br2 >= dHost/counterCalibMaxBracketDiv {
		p.setCounterCalibrationFailed("hypercall bracket noise exceeded calibration limit")
		return
	}

	delta1 := int64(g1 - h1)
	delta2 := int64(g2 - h2)
	// hostMid is centered in [h0, h1], so each sample's half-bracket error is
	// at most br/2 + 1. Bound guest/host rate mismatch to 0.1% beyond brackets.
	maxSkew := dHost/counterMaxSkewDiv + br1/2 + br2/2 + 2
	if absDiffInt64(delta2, delta1) > maxSkew {
		p.setCounterCalibrationFailed("guest counter rate skew exceeded tolerance")
		return
	}

	// Average delta1 and delta2 without signed overflow.
	offset := delta1 + (delta2-delta1)/2
	usedExactOffset := false
	if !p.arm64 {
		b := v.regs
		b.reset()
		b.want(x64RegTscVirtualOffset)
		if err := p.be.getRegs(v.index, b); err == nil {
			voff := int64(b.u64(0))
			if absDiffInt64(delta1, voff) <= br1/2+10_000 && absDiffInt64(delta2, voff) <= br2/2+10_000 {
				offset = voff
				usedExactOffset = true
			}
		}
	}

	// Estimate counter frequency to convert the 50 us drift threshold to cycles.
	estFreq := uint64(2_000_000_000)
	minDriftCycles := uint64(counterDriftMinCyclesX64)
	if p.arm64 {
		estFreq = 24_000_000
		minDriftCycles = counterDriftMinCyclesA64
	}
	if elapsed := t2.Sub(t1); elapsed >= time.Millisecond {
		hi, lo := bits.Mul64(dHost, uint64(time.Second))
		if hi < uint64(elapsed) {
			estFreq, _ = bits.Div64(hi, lo, uint64(elapsed))
		}
	}
	driftCycles := max(estFreq/20_000, minDriftCycles)

	p.counterUpdateMu.Lock()
	p.counterState.Store(&counterDomainState{
		offset:      offset,
		gen:         1,
		ok:          true,
		driftCycles: driftCycles,
		exactOffset: usedExactOffset,
		reason:      "ok",
	})
	p.counterUpdateMu.Unlock()
}

// verifyNewVPCounter checks that a newly created secondary vCPU shares the
// calibrated partition counter offset. If Hyper-V exposes unsynchronized per-VP
// counters, VDSO publishing fails closed.
func (p *Platform) verifyNewVPCounter(v *vcpu) {
	st := p.counterState.Load()
	if st == nil || !st.ok {
		return
	}
	if !p.arm64 && st.exactOffset {
		b := v.regs
		b.reset()
		b.want(x64RegTscVirtualOffset)
		if err := p.be.getRegs(v.index, b); err != nil || int64(b.u64(0)) != st.offset {
			p.disableCounterVDSO("secondary VP TSC virtual offset mismatch")
			return
		}
	}
	h, g, br, ok := p.sampleVPCounter(v)
	if !ok {
		p.disableCounterVDSO("secondary VP counter sample failed")
		return
	}
	delta := int64(g - h)
	tol := st.driftCycles*2 + br
	if !guestCounterInSafeSignedRange(g) || absDiffInt64(delta, st.offset) > tol {
		p.disableCounterVDSO("secondary VP counter offset diverged")
	}
}

func (p *Platform) disableCounterVDSO(reason string) {
	p.counterUpdateMu.Lock()
	defer p.counterUpdateMu.Unlock()
	prev := p.counterState.Load()
	nextGen := uint64(1)
	if prev != nil {
		if !prev.ok {
			return
		}
		nextGen = prev.gen + 1
	}
	p.counterState.Store(&counterDomainState{
		offset: 0,
		gen:    nextGen,
		ok:     false,
		reason: reason,
	})
}

// SupportsHostVDSO reports whether this partition calibrated a synchronized
// guest counter offset suitable for publishing VDSO timekeeping parameters.
func (p *Platform) SupportsHostVDSO() bool {
	if p == nil {
		return false
	}
	st := p.counterState.Load()
	return st != nil && st.ok
}

// GuestCounterState implements sentrytime.GuestCounterDomain.
func (p *Platform) GuestCounterState() (offset int64, gen uint64, ok bool) {
	if p == nil {
		return 0, 0, false
	}
	st := p.counterState.Load()
	if st == nil || !st.ok {
		if st != nil {
			return 0, st.gen, false
		}
		return 0, 0, false
	}
	return st.offset, st.gen, true
}

// CheckCounterDrift implements sentrytime.GuestCounterDomain. It samples an
// idle VP immediately when one is free, or arms a one-shot check on the next
// stub exit or user-mode cancel if all VPs are actively running guest code.
func (p *Platform) CheckCounterDrift() {
	if p == nil || p.closing.Load() || !p.SupportsHostVDSO() {
		return
	}
	if v := p.tryAcquireIdleVP(); v != nil {
		p.checkVPCounterDrift(v)
		p.release(v)
		return
	}
	p.counterCheckDue.Store(true)
}

// tryAcquireIdleVP claims an idle virtual processor without blocking. It
// prefers an idle VP with no resident FP owner and evicts any foreign owner
// under the p.mu -> owner.fpMu lock order before returning so CheckCounterDrift
// never races with Context.Switch or Context.PullFullState on v.regs or FP state.
func (p *Platform) tryAcquireIdleVP() *vcpu {
	p.mu.Lock()
	if p.closed || p.queue.head != nil {
		p.mu.Unlock()
		return nil
	}
	for _, v := range p.vps {
		if !v.busy && v.fpOwner == nil {
			v.busy = true
			p.mu.Unlock()
			return v
		}
	}
	for _, v := range p.vps {
		if !v.busy {
			v.busy = true
			owner := v.fpOwner
			v.fpOwner = nil
			owner.fpMu.Lock()
			p.mu.Unlock()
			owner.evictLocked(v)
			owner.fpMu.Unlock()
			return v
		}
	}
	p.mu.Unlock()
	return nil
}

// checkVPCounterDrift verifies that v's guest counter still matches
// host + offset within the drift budget. On host sleep or hypervisor offset
// shift, it updates the offset and advances gen so Timekeeper clears VDSO
// ready flags for one tick and recalibrates cleanly.
func (p *Platform) checkVPCounterDrift(v *vcpu) {
	st := p.counterState.Load()
	if st == nil || !st.ok {
		return
	}
	h, g, br, ok := p.sampleVPCounter(v)
	if !ok {
		return
	}
	// Discard preempted host brackets instead of falsely shifting the offset.
	if br > st.driftCycles {
		return
	}
	if !guestCounterInSafeSignedRange(g) {
		p.disableCounterVDSO("guest counter exceeded safe signed range")
		return
	}
	measured := int64(g - h)
	if absDiffInt64(measured, st.offset) <= st.driftCycles+br {
		return
	}
	newOffset := measured
	usedExactOffset := false
	if !p.arm64 && st.exactOffset {
		b := v.regs
		b.reset()
		b.want(x64RegTscVirtualOffset)
		if err := p.be.getRegs(v.index, b); err == nil {
			voff := int64(b.u64(0))
			if absDiffInt64(measured, voff) <= br/2+10_000 {
				newOffset = voff
				usedExactOffset = true
			}
		}
	}
	p.counterUpdateMu.Lock()
	defer p.counterUpdateMu.Unlock()
	cur := p.counterState.Load()
	if cur == nil || !cur.ok {
		return
	}
	if absDiffInt64(measured, cur.offset) <= cur.driftCycles+br {
		return
	}
	p.counterState.Store(&counterDomainState{
		offset:      newOffset,
		gen:         cur.gen + 1,
		ok:          true,
		driftCycles: cur.driftCycles,
		exactOffset: usedExactOffset,
		reason:      "ok",
	})
}
