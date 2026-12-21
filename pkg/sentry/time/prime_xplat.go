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
	"sync"
	"sync/atomic"
	stdtime "time"
)

const (
	// minBootSampleInterval is the shortest span accepted when seeding an
	// initial frequency on architectures without a fixed counter register.
	minBootSampleInterval = 2 * stdtime.Millisecond

	// maxBootSampleAge caps the elapsed span between sandbox creation and first
	// Update accepted for boot-time frequency seeding so long image pulls or
	// host suspends fall back to normal calibration.
	maxBootSampleAge = 10 * stdtime.Second

	// minRecalibrationInterval prevents back-to-back Update calls (such as
	// Timekeeper.endRestore followed microseconds later by Resume unparking)
	// from running CalibratedClock.Update over a sub-millisecond span.
	minRecalibrationInterval = 500 * stdtime.Millisecond

	// maxBootRelSpreadDiv caps the allowed relative spread (maxHz-minHz)/minHz
	// for boot-time frequency seeding at 0.5% (at most ~5 ms drift over the
	// first 1 s interval, well inside MaxClockError = 250 ms).
	maxBootRelSpreadDiv = 200

	// maxParkedFreqDeviationDiv caps the allowed relative deviation (1%)
	// between a parked Update's two-sample frequency and a known reference
	// frequency. When the host sleeps while a sandbox is parked, wall-clock
	// CLOCK_REALTIME jumps while a sleep-pausing guest counter pauses, which
	// would otherwise install a collapsed frequency because CalibratedClock
	// bypasses errorAdjust and MaxClockError when parked is true.
	maxParkedFreqDeviationDiv = 100

	// maxUnverifiedCalibratedAge is the longest cycle-counter span since
	// BaseRef trusted in GetTime without cross-checking the reference clock.
	// Timekeeper updates every ApproxUpdateInterval (1 s), so an age beyond
	// ApproxUpdateInterval + MaxClockError (1.25 s) indicates a stalled updater
	// or host suspend (such as Linux s2idle, where RDTSC advances while
	// CLOCK_MONOTONIC pauses).
	maxUnverifiedCalibratedAge = ReferenceNS(ApproxUpdateInterval) + MaxClockError
)

type bootClockSample struct {
	samp  sample
	valid bool
}

// PrimedCalibratedClocks wraps CalibratedClocks so VDSO timekeeping parameters
// become ready on the initial startup update instead of waiting one full
// ApproxUpdateInterval (1 s) for two samples. Subsequent updates delegate to
// CalibratedClock.Update, where errorAdjust maintains monotonic continuity.
type PrimedCalibratedClocks struct {
	inner       *CalibratedClocks
	knownFreq   uint64
	learnedFreq atomic.Uint64
	resets      atomic.Uint64
	domain      GuestCounterDomain
	domainGen   atomic.Uint64

	bootMu sync.Mutex
	// +checklocks:bootMu
	bootMonotonic bootClockSample
}

func (p *PrimedCalibratedClocks) refFreq() uint64 {
	if p.knownFreq > 0 {
		return p.knownFreq
	}
	return p.learnedFreq.Load()
}

func (p *PrimedCalibratedClocks) recordLearnedFreq(freq uint64) {
	if p.knownFreq != 0 || freq == 0 {
		return
	}
	p.learnedFreq.Store(freq)
}

// ResetCount returns the number of calibration resets triggered by GetTime
// divergence checks or overflow recovery.
func (p *PrimedCalibratedClocks) ResetCount() uint64 {
	return p.resets.Load()
}

// NewPrimedCalibratedClocks constructs a PrimedCalibratedClocks backed by
// NewCalibratedClocks(monotonicRawEnabled). On architectures without a fixed
// counter register (amd64), it records a startup monotonic reference sample so
// the first Update can seed initial parameters if enough time elapsed during
// sandbox setup.
func NewPrimedCalibratedClocks(monotonicRawEnabled bool) *PrimedCalibratedClocks {
	return newPrimedCalibratedClocks(NewCalibratedClocks(monotonicRawEnabled), knownCounterFrequency())
}

func newPrimedCalibratedClocks(inner *CalibratedClocks, knownFreq uint64) *PrimedCalibratedClocks {
	p := &PrimedCalibratedClocks{
		inner:     inner,
		knownFreq: knownFreq,
	}
	if knownFreq == 0 {
		samp := captureBootSample(inner.monotonic)
		p.bootMu.Lock()
		p.bootMonotonic = samp
		p.bootMu.Unlock()
	}
	return p
}

// +checklocksexclude:c.mu
func captureBootSample(c *CalibratedClock) bootClockSample {
	c.mu.Lock()
	samp, err := c.ref.lowOverheadSample()
	c.mu.Unlock()
	if err != nil {
		return bootClockSample{}
	}
	return bootClockSample{samp: samp, valid: true}
}

// +checklocksexclude:p.bootMu
func (p *PrimedCalibratedClocks) takeBootMonotonic() bootClockSample {
	p.bootMu.Lock()
	b := p.bootMonotonic
	p.bootMonotonic = bootClockSample{}
	p.bootMu.Unlock()
	return b
}

// Update implements Clocks.Update.
func (p *PrimedCalibratedClocks) Update(parked bool) UpdateResult {
	var domainGenBefore uint64
	if p.domain != nil {
		p.domain.CheckCounterDrift()
		_, gen, ok := p.domain.GuestCounterState()
		if !ok {
			p.resetAll("guest counter domain unavailable")
			p.domainGen.Store(gen)
			return UpdateResult{}
		}
		prev := p.domainGen.Load()
		if prev != 0 && prev != gen {
			p.resetAll("guest counter offset shifted")
			p.domainGen.Store(gen)
			return UpdateResult{}
		}
		if prev == 0 {
			p.domainGen.Store(gen)
		}
		domainGenBefore = gen
	}

	var res UpdateResult

	// Update and prime CLOCK_MONOTONIC first. On architectures without a fixed
	// counter frequency register, CLOCK_REALTIME and CLOCK_MONOTONIC_RAW share
	// the same hardware counter and reuse monotonic's validated boot frequency
	// so wall-clock NTP steps during boot cannot distort realtime frequency.
	res.Monotonic, res.MonotonicOk = p.updateMonotonic(parked)

	seedFreq := p.knownFreq
	if seedFreq == 0 && res.MonotonicOk {
		seedFreq = res.Monotonic.Frequency
	}
	res.Realtime, res.RealtimeOk = updateClockWithSeedFreq(p.inner.realtime, parked, seedFreq)
	if p.inner.monotonicRaw != nil {
		res.MonotonicRaw, res.MonotonicRawOk = updateClockWithSeedFreq(p.inner.monotonicRaw, parked, seedFreq)
	}

	if p.domain != nil {
		_, genAfter, okAfter := p.domain.GuestCounterState()
		if !okAfter || genAfter != domainGenBefore {
			p.resetAll("guest counter domain changed during update")
			p.domainGen.Store(genAfter)
			return UpdateResult{}
		}
	}
	return res
}

func (p *PrimedCalibratedClocks) resetAll(reason string) {
	_ = p.takeBootMonotonic()
	resetClockIfPopulated(p.inner.monotonic, reason)
	resetClockIfPopulated(p.inner.realtime, reason)
	resetClockIfPopulated(p.inner.monotonicRaw, reason)
}

func (p *PrimedCalibratedClocks) updateMonotonic(parked bool) (Parameters, bool) {
	c := p.inner.monotonic
	if params, ok, skip := reuseRecentSingleSample(c); skip {
		return params, ok
	}
	refFreq := p.refFreq()
	params, ok := c.Update(parked)
	if ok {
		if parked && refFreq > 0 && freqDeviatesBeyond(params.Frequency, refFreq, maxParkedFreqDeviationDiv) {
			return reprimeClockWithSeedFreq(c, refFreq, params.Frequency)
		}
		if p.knownFreq == 0 && params.Frequency > 0 {
			c.mu.RLock()
			errMag := c.errorNS.Magnitude()
			c.mu.RUnlock()
			if p.learnedFreq.Load() == 0 || (!parked && errMag < ReferenceNS(5*stdtime.Millisecond)) {
				p.recordLearnedFreq(params.Frequency)
			}
		}
		return params, true
	}
	if refFreq > 0 {
		return primeOrReprimeWithSeedFreq(c, parked, refFreq)
	}
	b := p.takeBootMonotonic()
	if !b.valid {
		return Parameters{}, false
	}
	params, ok = primeClockFromBootSample(c, b.samp)
	if ok {
		p.recordLearnedFreq(params.Frequency)
	}
	return params, ok
}

func updateClockWithSeedFreq(c *CalibratedClock, parked bool, seedFreq uint64) (Parameters, bool) {
	if params, ok, skip := reuseRecentSingleSample(c); skip {
		return params, ok
	}
	params, ok := c.Update(parked)
	if ok {
		if parked && seedFreq > 0 && freqDeviatesBeyond(params.Frequency, seedFreq, maxParkedFreqDeviationDiv) {
			return reprimeClockWithSeedFreq(c, seedFreq, params.Frequency)
		}
		return params, true
	}
	if seedFreq == 0 {
		return Parameters{}, false
	}
	return primeOrReprimeWithSeedFreq(c, parked, seedFreq)
}

func freqDeviatesBeyond(got, ref, maxRelDiv uint64) bool {
	if ref == 0 {
		return false
	}
	var diff uint64
	if got >= ref {
		diff = got - ref
	} else {
		diff = ref - got
	}
	return diff > ref/maxRelDiv
}

// reprimeClockWithSeedFreq discards stale pre-sleep or pre-step samples after
// a parked Update measured an implausible frequency, collects one fresh sample,
// and immediately primes c with seedFreq so VDSO timekeeping resumes without
// installing a distorted rate.
//
// +checklocksexclude:c.mu
func reprimeClockWithSeedFreq(c *CalibratedClock, seedFreq, measuredFreq uint64) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked("Parked clock frequency %d Hz diverged from reference frequency %d Hz.", measuredFreq, seedFreq)
	if err := c.ref.Sample(); err != nil {
		c.Warningf("Unable to resample clock after parked reset: %v.", err)
		return Parameters{}, false
	}
	if len(c.ref.samples) != 1 {
		return Parameters{}, false
	}
	newest := c.ref.samples[0]
	c.params = Parameters{
		Frequency:  seedFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	return c.params, true
}

// reuseRecentSingleSample guards a clock holding only one freshly collected
// sample against back-to-back Update calls separated by less than
// minRecalibrationInterval (for example Timekeeper.endRestore followed
// microseconds later by Resume unparking). Running CalibratedClock.Update over
// a microsecond span can either divide by zero and reset the clock or install
// a jitter-corrupted frequency when parked is true.
//
// +checklocksexclude:c.mu
func reuseRecentSingleSample(c *CalibratedClock) (params Parameters, ok bool, skip bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.ref.samples) != 1 {
		return Parameters{}, false, false
	}
	newest := c.ref.samples[0]
	if c.ready && c.params.Frequency > 0 {
		nowCycles := c.ref.Cycles()
		if nowCycles < newest.after {
			return Parameters{}, false, false
		}
		elapsedCycles := uint64(nowCycles - newest.after)
		elapsedNS, mulOK := muldiv64(elapsedCycles, uint64(stdtime.Second.Nanoseconds()), c.params.Frequency)
		if mulOK && elapsedNS < uint64(minRecalibrationInterval.Nanoseconds()) {
			if c.ref.clockID == Realtime {
				// Host sleep or an NTP step can advance CLOCK_REALTIME while a
				// sleep-pausing guest counter barely moved since the single
				// boot sample. Require wall time to stay within the same bound
				// before reusing the cached sample.
				if nowRef, err := c.ref.Syscall(); err != nil || nowRef < newest.ref || uint64(nowRef-newest.ref) >= uint64(minRecalibrationInterval.Nanoseconds()) {
					return Parameters{}, false, false
				}
			}
			return c.params, true, true
		}
		return Parameters{}, false, false
	}

	nowRef, err := c.ref.Syscall()
	if err == nil && nowRef >= newest.ref && uint64(nowRef-newest.ref) < uint64(minRecalibrationInterval.Nanoseconds()) {
		return Parameters{}, false, true
	}
	return Parameters{}, false, false
}

// primeOrReprimeWithSeedFreq seeds c from its first collected sample and a
// validated counter frequency (hardware CNTFRQ_EL0 on arm64, or monotonic's
// validated boot frequency on amd64). If a parked Update reset c (for example
// after a backward CLOCK_REALTIME step or zero-interval muldiv64 overflow),
// it resamples once and primes immediately. The sample remains in c.ref.samples
// so the next Update refines the clock with errorAdjust without backward jumps.
//
// +checklocksexclude:c.mu
func primeOrReprimeWithSeedFreq(c *CalibratedClock, parked bool, freq uint64) (Parameters, bool) {
	if freq == 0 {
		return Parameters{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return c.params, true
	}
	if len(c.ref.samples) == 0 {
		if err := c.ref.Sample(); err != nil {
			c.Warningf("Unable to resample clock after reset: %v.", err)
			return Parameters{}, false
		}
	}
	if len(c.ref.samples) != 1 {
		return Parameters{}, false
	}
	newest := c.ref.samples[0]
	c.params = Parameters{
		Frequency:  freq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	return c.params, true
}

// primeClockFromBootSample seeds c using an earlier startup monotonic sample
// and the first sample collected by Update when their interval and frequency
// spread stay inside strict bounds.
//
// +checklocksexclude:c.mu
func primeClockFromBootSample(c *CalibratedClock, boot sample) (Parameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready || len(c.ref.samples) != 1 {
		return c.params, c.ready
	}
	newest := c.ref.samples[0]
	if newest.before <= boot.after || newest.ref <= boot.ref {
		return Parameters{}, false
	}
	refInterval := uint64(newest.ref - boot.ref)
	if refInterval < uint64(minBootSampleInterval.Nanoseconds()) || refInterval > uint64(maxBootSampleAge.Nanoseconds()) {
		return Parameters{}, false
	}
	nsPerS := uint64(stdtime.Second.Nanoseconds())
	minCount := uint64(newest.before - boot.after)
	maxCount := uint64(newest.after - boot.before)
	minHz, ok := muldiv64(minCount, nsPerS, refInterval)
	if !ok || minHz == 0 {
		return Parameters{}, false
	}
	maxHz, ok := muldiv64(maxCount, nsPerS, refInterval)
	if !ok || maxHz < minHz || maxHz-minHz > minHz/maxBootRelSpreadDiv {
		return Parameters{}, false
	}
	c.params = Parameters{
		Frequency:  minHz + (maxHz-minHz)/2,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.ready = true
	return c.params, true
}

// getCalibratedTimeGuarded reads c like CalibratedClock.GetTime, but when the
// cycle counter has advanced more than maxUnverifiedCalibratedAge beyond
// BaseRef without an Update (for example across Linux s2idle suspend where
// RDTSC advances while CLOCK_MONOTONIC pauses), it cross-checks the reference
// clock before returning so Timekeeper.monotonicLowerBound never latches ahead.
//
// +checklocksexclude:c.mu
func getCalibratedTimeGuarded(c *CalibratedClock, resets *atomic.Uint64) (int64, error) {
	c.mu.RLock()
	if !c.ready {
		now, err := c.ref.Syscall()
		c.mu.RUnlock()
		return int64(now), err
	}

	now := c.ref.Cycles()
	v, ok := c.params.ComputeTime(now)
	if !ok {
		params := c.params
		c.mu.RUnlock()
		c.mu.Lock()
		if c.ready && c.params == params {
			c.resetLocked("Time computation overflowed. params = %+v, now = %v.", params, now)
			resets.Add(1)
		}
		refNow, err := c.ref.Syscall()
		c.mu.Unlock()
		return int64(refNow), err
	}

	if uint64(v)-uint64(c.params.BaseRef) > uint64(maxUnverifiedCalibratedAge) {
		params := c.params
		c.mu.RUnlock()
		refNow, err := c.ref.Syscall()
		if err != nil {
			return 0, err
		}
		if v < int64(params.BaseRef) || (ReferenceNS(v)-refNow).Magnitude() >= MaxClockError {
			c.mu.Lock()
			if c.ready && c.params == params {
				c.resetLocked("Calibrated clock diverged from reference by %v ns.", ReferenceNS(v)-refNow)
				resets.Add(1)
			}
			c.mu.Unlock()
		}
		return int64(refNow), nil
	}

	c.mu.RUnlock()
	return v, nil
}

func (p *PrimedCalibratedClocks) getInnerTime(id ClockID) (int64, error) {
	switch id {
	case Monotonic:
		return getCalibratedTimeGuarded(p.inner.monotonic, &p.resets)
	case Realtime:
		return getCalibratedTimeGuarded(p.inner.realtime, &p.resets)
	case MonotonicRaw:
		if p.inner.monotonicRaw != nil {
			return getCalibratedTimeGuarded(p.inner.monotonicRaw, &p.resets)
		}
		return p.inner.GetTime(id)
	default:
		return p.inner.GetTime(id)
	}
}

// GetTime implements Clocks.GetTime.
func (p *PrimedCalibratedClocks) GetTime(c ClockID) (int64, error) {
	if p.domain == nil {
		return p.getInnerTime(c)
	}
	switch c {
	case Monotonic, Realtime:
	case MonotonicRaw:
		if p.inner.monotonicRaw == nil {
			return p.inner.GetTime(c)
		}
	default:
		return p.inner.GetTime(c)
	}
	calibratedGen := p.domainGen.Load()
	_, gen1, ok1 := p.domain.GuestCounterState()
	if !ok1 || calibratedGen == 0 || gen1 != calibratedGen {
		now, err := clockGettime(c)
		return int64(now), err
	}
	v, err := p.getInnerTime(c)
	if err != nil {
		return 0, err
	}
	_, gen2, ok2 := p.domain.GuestCounterState()
	if !ok2 || gen2 != gen1 || p.domainGen.Load() != calibratedGen {
		now, err := clockGettime(c)
		return int64(now), err
	}
	return v, nil
}

// MonotonicRawEnabled implements Clocks.MonotonicRawEnabled.
func (p *PrimedCalibratedClocks) MonotonicRawEnabled() bool {
	return p.inner.MonotonicRawEnabled()
}

// TSCSnapshot implements Clocks.TSCSnapshot.
func (p *PrimedCalibratedClocks) TSCSnapshot() (TSCSnapshot, bool) {
	if p.domain == nil {
		return p.inner.TSCSnapshot()
	}
	calibratedGen := p.domainGen.Load()
	_, gen1, ok1 := p.domain.GuestCounterState()
	if !ok1 || calibratedGen == 0 || gen1 != calibratedGen {
		return TSCSnapshot{}, false
	}
	snap, ok := p.inner.TSCSnapshot()
	if !ok {
		return TSCSnapshot{}, false
	}
	_, gen2, ok2 := p.domain.GuestCounterState()
	if !ok2 || gen2 != gen1 || p.domainGen.Load() != calibratedGen {
		return TSCSnapshot{}, false
	}
	return snap, true
}
