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

package time

import (
	"z.gfire.dev/gvx/internal/xsys/unix"
)

// GuestCounterDomain maps host hardware counters into a per-sandbox guest
// counter domain (for example, Windows WHPX virtual TSC or CNTVCT_EL0 offsets).
type GuestCounterDomain interface {
	// GuestCounterState returns the additive offset (guest - host), a
	// monotonically increasing generation bumped on any shift, and whether the
	// guest counter is synchronized for VDSO publishing.
	GuestCounterState() (offset int64, gen uint64, ok bool)

	// CheckCounterDrift checks for host-sleep or hypervisor counter shifts.
	CheckCounterDrift()
}

type domainReferenceClocks struct {
	domain     GuestCounterDomain
	hostCycles func() TSCValue
}

func (sc domainReferenceClocks) readHost() TSCValue {
	if sc.hostCycles != nil {
		return sc.hostCycles()
	}
	return Rdtsc()
}

func (sc domainReferenceClocks) Cycles() TSCValue {
	offset, _, ok := sc.domain.GuestCounterState()
	if !ok {
		return sc.readHost()
	}
	return TSCValue(int64(sc.readHost()) + offset)
}

func (sc domainReferenceClocks) Sample(c ClockID) (sample, error) {
	// Capture one offset across both reads so a concurrent offset shift cannot
	// distort sampler.overhead or trigger spurious backward-TSC warnings.
	offset, _, ok := sc.domain.GuestCounterState()
	if !ok {
		offset = 0
	}
	var s sample
	s.before = TSCValue(int64(sc.readHost()) + offset)
	var ts unix.Timespec
	vdsoClockGettime(c, &ts)
	s.after = TSCValue(int64(sc.readHost()) + offset)
	s.ref = ReferenceNS(ts.Nano())
	return s, nil
}

func newCalibratedClockWithRef(c ClockID, ref referenceClocks) *CalibratedClock {
	return &CalibratedClock{
		ref: &sampler{
			clockID:  c,
			clocks:   ref,
			overhead: defaultOverheadCycles,
		},
	}
}

func newCalibratedClocksWithRef(monotonicRawEnabled bool, ref referenceClocks) *CalibratedClocks {
	c := &CalibratedClocks{
		monotonic: newCalibratedClockWithRef(Monotonic, ref),
		realtime:  newCalibratedClockWithRef(Realtime, ref),
	}
	if monotonicRawEnabled {
		c.monotonicRaw = newCalibratedClockWithRef(MonotonicRaw, ref)
	}
	return c
}

// NewPrimedCalibratedClocksForDomain constructs a PrimedCalibratedClocks whose
// samples and published VDSO BaseCycles use domain's per-sandbox counter offset.
func NewPrimedCalibratedClocksForDomain(monotonicRawEnabled bool, domain GuestCounterDomain) *PrimedCalibratedClocks {
	if domain == nil {
		return NewPrimedCalibratedClocks(monotonicRawEnabled)
	}
	return newPrimedCalibratedClocksForDomain(monotonicRawEnabled, domain, nil, knownCounterFrequency())
}

func newPrimedCalibratedClocksForDomain(monotonicRawEnabled bool, domain GuestCounterDomain, hostCycles func() TSCValue, knownFreq uint64) *PrimedCalibratedClocks {
	ref := domainReferenceClocks{domain: domain, hostCycles: hostCycles}
	inner := newCalibratedClocksWithRef(monotonicRawEnabled, ref)
	p := &PrimedCalibratedClocks{
		inner:     inner,
		knownFreq: knownFreq,
		domain:    domain,
	}
	_, gen, ok := domain.GuestCounterState()
	p.domainGen.Store(gen)
	if ok && knownFreq == 0 {
		samp := captureBootSample(inner.monotonic)
		p.bootMu.Lock()
		p.bootMonotonic = samp
		p.bootMu.Unlock()
	}
	return p
}

// +checklocksexclude:c.mu
func resetClockIfPopulated(c *CalibratedClock, reason string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.ready || len(c.ref.samples) > 0 {
		c.resetLocked("%s", reason)
	}
	c.mu.Unlock()
}
