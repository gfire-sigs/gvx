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

// PrimedCalibratedClocks primes VDSO clock calibration at startup and guards
// calibrated reads against counter jumps across host suspend.
package time

import (
	"math"
	"sync"
	"sync/atomic"
	stdtime "time"
)

const (
	// minBootSampleInterval is the shortest span accepted when seeding an
	// initial frequency on architectures without a fixed counter register.
	minBootSampleInterval = 2 * stdtime.Millisecond

	// maxBootSampleAge caps the startup span accepted for boot-time seeding.
	// Longer spans fall back to normal two-sample calibration.
	maxBootSampleAge = 10 * stdtime.Second

	// minRecalibrationInterval prevents back-to-back Update calls from running
	// two-sample calibration over a sub-millisecond span.
	minRecalibrationInterval = 500 * stdtime.Millisecond

	// maxBootRelSpreadDiv caps the allowed relative spread (maxHz-minHz)/minHz
	// for boot-time frequency seeding at 0.5%.
	maxBootRelSpreadDiv = 200

	// maxParkedFreqDeviationDiv caps the allowed relative deviation (1%)
	// between an uncorrected Update frequency and a trusted reference rate.
	maxParkedFreqDeviationDiv = 100

	// maxUnverifiedCalibratedAge is the longest cycle span since BaseRef
	// trusted in GetTime without cross-checking the reference clock.
	maxUnverifiedCalibratedAge = ReferenceNS(ApproxUpdateInterval) + MaxClockError

	// minSuspendJump is the smallest CLOCK_BOOTTIME - CLOCK_MONOTONIC increase
	// treated as a host suspend on Linux.
	minSuspendJump = 1 * stdtime.Millisecond

	// suspendCheckIntervalDiv sets the suspend probe cadence in GetTime to
	// 1 ms of counter cycles (1/1000 s).
	suspendCheckIntervalDiv = 1000

	// maxSuspendBracketAttempts bounds retries when tightening the suspend
	// baseline bracket.
	maxSuspendBracketAttempts = 3

	// maxLearnedFreqError is the largest steady-state errorAdjust magnitude
	// accepted when promoting a learned frequency on amd64.
	maxLearnedFreqError = ReferenceNS(5 * stdtime.Millisecond)
)

const (
	preparedNone uint32 = iota
	preparedOK
	preparedAmbiguous
)

type bootClockSample struct {
	samp  sample
	valid bool
}

type suspendBaseline struct {
	epoch uint64
	upper int64
}

type suspendProbe uint8

const (
	suspendNone suspendProbe = iota
	suspendDetected
	suspendAmbiguous
)

type clockUpdateResult struct {
	params         Parameters
	ok             bool
	steadyVerified bool
	errMag         ReferenceNS
	measuredFreq   uint64
	errorReset     bool
	wasSeeded      bool
	hadRefFreq     bool
}

type learnedFreqAction struct {
	promoteFreq  uint64
	clearLearned bool
}

// PrimedCalibratedClocks wraps CalibratedClocks so VDSO timekeeping parameters
// become ready on startup and recover quickly after host suspend jumps.
type PrimedCalibratedClocks struct {
	inner             *CalibratedClocks
	knownFreq         uint64
	learnedFreq       atomic.Uint64
	seededFromLearned atomic.Bool
	resets            atomic.Uint64
	domain            GuestCounterDomain
	domainGen         atomic.Uint64
	notifiedDomainGen atomic.Uint64

	suspendBounds func() (lower, upper int64, ok bool)
	suspendState  atomic.Pointer[suspendBaseline]
	suspendMu     sync.Mutex
	preparedState atomic.Uint32

	// Isolate the frequently written probe timestamp on its own cache line.
	_                      [56]byte
	lastSuspendCheckCycles atomic.Int64
	_                      [56]byte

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

// ResetCount returns the number of calibration resets or domain shifts
// detected outside Update that require a VDSO parameter refresh.
func (p *PrimedCalibratedClocks) ResetCount() uint64 {
	return p.resets.Load()
}

// NewPrimedCalibratedClocks constructs a PrimedCalibratedClocks backed by
// NewCalibratedClocks(monotonicRawEnabled).
func NewPrimedCalibratedClocks(monotonicRawEnabled bool) *PrimedCalibratedClocks {
	return newPrimedCalibratedClocksWithSuspend(
		NewCalibratedClocks(monotonicRawEnabled),
		knownCounterFrequency(),
		defaultHostSuspendBounds,
	)
}

func newPrimedCalibratedClocks(inner *CalibratedClocks, knownFreq uint64) *PrimedCalibratedClocks {
	return newPrimedCalibratedClocksWithSuspend(inner, knownFreq, nil)
}

func newPrimedCalibratedClocksWithSuspend(inner *CalibratedClocks, knownFreq uint64, suspendBounds func() (int64, int64, bool)) *PrimedCalibratedClocks {
	p := &PrimedCalibratedClocks{
		inner:         inner,
		knownFreq:     knownFreq,
		suspendBounds: suspendBounds,
	}
	p.initSuspendTracker()
	if knownFreq == 0 {
		samp := captureBootSample(inner.monotonic)
		p.bootMu.Lock()
		p.bootMonotonic = samp
		p.bootMu.Unlock()
	}
	return p
}

func bracketWidth(lower, upper int64) uint64 {
	return uint64(upper) - uint64(lower)
}

func suspendThreshold(upper int64) int64 {
	jump := int64(minSuspendJump)
	if upper > math.MaxInt64-jump {
		return math.MaxInt64
	}
	return upper + jump
}

func (p *PrimedCalibratedClocks) initSuspendTracker() {
	if p.suspendBounds == nil {
		return
	}
	_, upper, ok := p.readTightSuspendBounds()
	if !ok {
		return
	}
	p.suspendState.Store(&suspendBaseline{epoch: 1, upper: upper})
	p.lastSuspendCheckCycles.Store(int64(p.inner.monotonic.ref.Cycles()))
}

func (p *PrimedCalibratedClocks) readTightSuspendBounds() (bestLower, bestUpper int64, ok bool) {
	if p.suspendBounds == nil {
		return 0, 0, false
	}
	for range maxSuspendBracketAttempts {
		lower, upper, valid := p.suspendBounds()
		if !valid || upper < lower {
			continue
		}
		if !ok || bracketWidth(lower, upper) < bracketWidth(bestLower, bestUpper) {
			bestLower, bestUpper, ok = lower, upper, true
		}
		if bracketWidth(lower, upper) <= uint64(minSuspendJump) {
			return bestLower, bestUpper, true
		}
	}
	return bestLower, bestUpper, ok
}

func shouldCheckHostSuspend(now TSCValue, lastCheck int64, freq uint64) bool {
	if freq == 0 {
		return false
	}
	step := freq / suspendCheckIntervalDiv
	if step == 0 {
		step = 1
	}
	prev := TSCValue(lastCheck)
	if now < prev {
		return true
	}
	return uint64(now)-uint64(prev) >= step
}

func (p *PrimedCalibratedClocks) advanceSuspendCheckCycles(now TSCValue, epoch uint64) {
	for {
		cur := p.suspendState.Load()
		if cur == nil || cur.epoch != epoch {
			return
		}
		prev := p.lastSuspendCheckCycles.Load()
		if int64(now) <= prev {
			return
		}
		if p.lastSuspendCheckCycles.CompareAndSwap(prev, int64(now)) {
			return
		}
	}
}

func (p *PrimedCalibratedClocks) tightenSuspendUpper(epoch uint64, upper int64) {
	p.suspendMu.Lock()
	defer p.suspendMu.Unlock()
	cur := p.suspendState.Load()
	if cur != nil && cur.epoch == epoch && upper < cur.upper {
		p.suspendState.Store(&suspendBaseline{epoch: cur.epoch, upper: upper})
	}
}

// probeSuspend classifies cumulative Linux suspend time against base.
func (p *PrimedCalibratedClocks) probeSuspend(base *suspendBaseline) (suspendProbe, int64, int64) {
	threshold := suspendThreshold(base.upper)
	lower, upper, ok := p.suspendBounds()
	if ok && upper >= lower {
		if upper <= threshold {
			if upper < base.upper {
				p.tightenSuspendUpper(base.epoch, upper)
			}
			return suspendNone, lower, upper
		}
		if lower > threshold {
			return suspendDetected, lower, upper
		}
	}

	// Retry ambiguous or failed brackets to distinguish preemption from suspend.
	bestLower, bestUpper, bestOK := p.readTightSuspendBounds()
	cur := p.suspendState.Load()
	if cur.epoch != base.epoch {
		return suspendDetected, 0, 0
	}
	if !bestOK {
		return suspendAmbiguous, 0, 0
	}
	threshold = suspendThreshold(cur.upper)
	if bestUpper <= threshold {
		if bestUpper < cur.upper {
			p.tightenSuspendUpper(cur.epoch, bestUpper)
		}
		return suspendNone, bestLower, bestUpper
	}
	if bestLower > threshold {
		return suspendDetected, bestLower, bestUpper
	}
	return suspendAmbiguous, bestLower, bestUpper
}

// commitHostSuspendResetLocked resets every clock and publishes the next
// suspend baseline atomically with respect to GetTime and Update.
//
// +checklocks:p.suspendMu
func (p *PrimedCalibratedClocks) commitHostSuspendResetLocked(lower, upper int64, countReset bool) {
	if bracketWidth(lower, upper) > uint64(minSuspendJump) {
		if tightLower, tightUpper, tightOK := p.readTightSuspendBounds(); tightOK {
			if tightLower > upper {
				lower, upper = tightLower, tightUpper
			} else if tightUpper >= lower && tightUpper < upper {
				upper = tightUpper
				if tightLower > lower {
					lower = tightLower
				}
			}
		}
	}
	cur := p.suspendState.Load()
	if lower <= suspendThreshold(cur.upper) {
		return
	}
	p.resetAllAtomic("host suspend detected", countReset, &suspendBaseline{
		epoch: cur.epoch + 1,
		upper: upper,
	})
}

// checkHostSuspend probes cumulative Linux suspend time against baseBefore and
// commits a reset under suspendMu when a suspend is detected.
func (p *PrimedCalibratedClocks) checkHostSuspend(now TSCValue, baseBefore *suspendBaseline, countReset bool) suspendProbe {
	cur := p.suspendState.Load()
	if cur.epoch != baseBefore.epoch {
		return suspendDetected
	}

	status, lower, upper := p.probeSuspend(cur)
	switch status {
	case suspendNone:
		p.advanceSuspendCheckCycles(now, baseBefore.epoch)
		if p.suspendState.Load().epoch != baseBefore.epoch {
			return suspendDetected
		}
		return suspendNone
	case suspendAmbiguous:
		return suspendAmbiguous
	}

	p.suspendMu.Lock()
	defer p.suspendMu.Unlock()
	cur = p.suspendState.Load()
	if cur.epoch != baseBefore.epoch {
		return suspendDetected
	}
	if lower > suspendThreshold(cur.upper) {
		p.commitHostSuspendResetLocked(lower, upper, countReset)
	}
	return suspendDetected
}

// checkHostSuspendForUpdate checks for a Linux host suspend around Update.
func (p *PrimedCalibratedClocks) checkHostSuspendForUpdate(countReset bool) suspendProbe {
	base := p.suspendState.Load()
	if base == nil {
		return suspendNone
	}
	// Capture cycles before probing so a suspend during probeSuspend cannot
	// stamp post-suspend cycles into lastSuspendCheckCycles.
	now := p.inner.monotonic.ref.Cycles()
	return p.checkHostSuspend(now, base, countReset)
}

// checkHostSuspendAndReset checks for a Linux host suspend during GetTime.
func (p *PrimedCalibratedClocks) checkHostSuspendAndReset(now TSCValue, baseBefore *suspendBaseline) suspendProbe {
	return p.checkHostSuspend(now, baseBefore, true)
}

// PrepareUpdate runs slow pre-update host drift and suspend checks outside
// VDSOParamPage's seqlock write window.
func (p *PrimedCalibratedClocks) PrepareUpdate() {
	if p.domain != nil {
		p.domain.CheckCounterDrift()
	}
	// Count resets when PrepareUpdate resets clocks outside VDSOParamPage.Write
	// so concurrent GetTime callers wait on Timekeeper.updateMu for the refresh.
	if p.checkHostSuspendForUpdate(true) == suspendAmbiguous {
		p.preparedState.Store(preparedAmbiguous)
		return
	}
	p.preparedState.Store(preparedOK)
}

// ClearPreparedUpdate drops unconsumed PrepareUpdate state if a caller aborts
// before invoking Update.
func (p *PrimedCalibratedClocks) ClearPreparedUpdate() {
	p.preparedState.Store(preparedNone)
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
	prep := p.preparedState.Swap(preparedNone)
	prepared := prep != preparedNone
	ambiguous := prep == preparedAmbiguous

	var domainGenBefore uint64
	if p.domain != nil {
		if !prepared {
			p.domain.CheckCounterDrift()
		}
		_, gen, ok := p.domain.GuestCounterState()
		if !ok {
			p.resetAllAtomic("guest counter domain unavailable", false, nil)
			p.domainGen.Store(0)
			p.notifiedDomainGen.Store(0)
			return UpdateResult{}
		}
		prev := p.domainGen.Load()
		if prev != 0 && prev != gen {
			p.resetAllAtomic("guest counter offset shifted", false, nil)
			p.domainGen.Store(gen)
			p.notifiedDomainGen.Store(0)
			return UpdateResult{}
		}
		if prev == 0 {
			p.domainGen.Store(gen)
			p.notifiedDomainGen.Store(0)
		}
		domainGenBefore = gen
	}

	if !prepared {
		ambiguous = p.checkHostSuspendForUpdate(false) == suspendAmbiguous
	}
	if ambiguous {
		return UpdateResult{}
	}

	var suspendEpochBefore uint64
	if base := p.suspendState.Load(); base != nil {
		suspendEpochBefore = base.epoch
	}

	var res UpdateResult

	// Update and prime CLOCK_MONOTONIC first so secondary clocks reuse its
	// validated frequency rather than calibrating across wall-clock NTP steps.
	var learnedAct learnedFreqAction
	res.Monotonic, res.MonotonicOk, learnedAct = p.updateMonotonic(parked)

	if learnedAct.clearLearned {
		// Reset secondary clocks instead of re-seeding them with the rejected
		// learned frequency. Keep learnedFreq unchanged until post-update
		// guards confirm no suspend or domain shift caused the error.
		p.resetSecondaryClocks("monotonic learned frequency invalidated")
	} else {
		seedFreq := p.refFreq()
		if seedFreq == 0 && res.MonotonicOk {
			seedFreq = res.Monotonic.Frequency
		}
		res.Realtime, res.RealtimeOk = p.updateSecondaryClock(p.inner.realtime, parked, seedFreq)
		if p.inner.monotonicRaw != nil {
			res.MonotonicRaw, res.MonotonicRawOk = p.updateSecondaryClock(p.inner.monotonicRaw, parked, seedFreq)
		}
	}

	if baseAfter := p.suspendState.Load(); baseAfter != nil {
		if baseAfter.epoch != suspendEpochBefore || p.checkHostSuspendForUpdate(false) != suspendNone {
			p.resetAllAtomic("host suspend occurred during update", false, nil)
			return UpdateResult{}
		}
	}

	if p.domain != nil {
		_, genAfter, okAfter := p.domain.GuestCounterState()
		if !okAfter || genAfter != domainGenBefore {
			p.resetAllAtomic("guest counter domain changed during update", false, nil)
			if !okAfter {
				p.domainGen.Store(0)
			} else {
				p.domainGen.Store(genAfter)
			}
			p.notifiedDomainGen.Store(0)
			return UpdateResult{}
		}
	}

	if learnedAct.clearLearned {
		p.learnedFreq.Store(0)
	} else if learnedAct.promoteFreq > 0 {
		p.learnedFreq.Store(learnedAct.promoteFreq)
	}
	return res
}

// Preconditions: c.seq is in a writer critical section.
//
// +checklocks:c.mu
func resetClockLockedIfPopulated(c *CalibratedClock, reason string) {
	if c.ready || len(c.ref.samples) > 0 {
		c.resetLocked("%s", reason)
	}
}

// resetAllAtomic locks clocks in canonical order and resets all populated
// clocks. It updates resets and suspend state while holding each clock's
// SeqCount writer section so lockless readers see resets before !ready.
//
// +checklocksexclude:p.inner.monotonic.mu
// +checklocksexclude:p.inner.realtime.mu
// +checklocksexclude:p.inner.monotonicRaw.mu
func (p *PrimedCalibratedClocks) resetAllAtomic(reason string, countReset bool, nextSuspend *suspendBaseline) {
	p.inner.monotonic.mu.Lock()
	defer p.inner.monotonic.mu.Unlock()
	p.inner.realtime.mu.Lock()
	defer p.inner.realtime.mu.Unlock()
	if p.inner.monotonicRaw != nil {
		p.resetAllWithRawLocked(reason, countReset, nextSuspend)
		return
	}
	p.inner.monotonic.seq.BeginWrite()
	p.inner.realtime.seq.BeginWrite()
	p.resetAllCoreLocked(reason, countReset, nextSuspend)
	p.inner.realtime.seq.EndWrite()
	p.inner.monotonic.seq.EndWrite()
}

// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
// +checklocksexclude:p.inner.monotonicRaw.mu
func (p *PrimedCalibratedClocks) resetAllWithRawLocked(reason string, countReset bool, nextSuspend *suspendBaseline) {
	p.inner.monotonicRaw.mu.Lock()
	defer p.inner.monotonicRaw.mu.Unlock()
	p.inner.monotonic.seq.BeginWrite()
	p.inner.realtime.seq.BeginWrite()
	p.inner.monotonicRaw.seq.BeginWrite()
	resetClockLockedIfPopulated(p.inner.monotonicRaw, reason)
	p.resetAllCoreLocked(reason, countReset, nextSuspend)
	p.inner.monotonicRaw.seq.EndWrite()
	p.inner.realtime.seq.EndWrite()
	p.inner.monotonic.seq.EndWrite()
}

// Preconditions: monotonic.seq and realtime.seq are in writer critical sections.
//
// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
func (p *PrimedCalibratedClocks) resetAllCoreLocked(reason string, countReset bool, nextSuspend *suspendBaseline) {
	resetClockLockedIfPopulated(p.inner.monotonic, reason)
	resetClockLockedIfPopulated(p.inner.realtime, reason)
	_ = p.takeBootMonotonic()
	p.seededFromLearned.Store(false)
	if countReset {
		p.resets.Add(1)
	}
	if nextSuspend != nil {
		p.suspendState.Store(nextSuspend)
		p.lastSuspendCheckCycles.Store(int64(p.inner.monotonic.ref.Cycles()))
	}
}

// resetDivergedClock locks clocks in canonical order and verifies that clock
// id still holds params. On match, it clears unverified learned frequency,
// resets all clocks, and increments resets before ending SeqCount writes.
//
// +checklocksexclude:p.inner.monotonic.mu
// +checklocksexclude:p.inner.realtime.mu
// +checklocksexclude:p.inner.monotonicRaw.mu
func (p *PrimedCalibratedClocks) resetDivergedClock(id ClockID, params Parameters, msg string, args ...any) {
	p.inner.monotonic.mu.Lock()
	defer p.inner.monotonic.mu.Unlock()
	p.inner.realtime.mu.Lock()
	defer p.inner.realtime.mu.Unlock()
	if p.inner.monotonicRaw != nil {
		p.resetDivergedWithRawLocked(id, params, msg, args...)
		return
	}
	if !p.divergedClockMatchesPrimaryLocked(id, params) {
		return
	}
	p.inner.monotonic.seq.BeginWrite()
	p.inner.realtime.seq.BeginWrite()
	p.resetDivergedPrimaryLocked(id, msg, args...)
	p.finishDivergedResetLocked()
	p.inner.realtime.seq.EndWrite()
	p.inner.monotonic.seq.EndWrite()
}

// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
func (p *PrimedCalibratedClocks) divergedClockMatchesPrimaryLocked(id ClockID, params Parameters) bool {
	switch id {
	case Monotonic:
		return p.inner.monotonic.ready && p.inner.monotonic.params == params
	case Realtime:
		return p.inner.realtime.ready && p.inner.realtime.params == params
	default:
		return false
	}
}

// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
// +checklocksexclude:p.inner.monotonicRaw.mu
func (p *PrimedCalibratedClocks) resetDivergedWithRawLocked(id ClockID, params Parameters, msg string, args ...any) {
	p.inner.monotonicRaw.mu.Lock()
	defer p.inner.monotonicRaw.mu.Unlock()
	if id == MonotonicRaw {
		if !p.inner.monotonicRaw.ready || p.inner.monotonicRaw.params != params {
			return
		}
		p.inner.monotonic.seq.BeginWrite()
		p.inner.realtime.seq.BeginWrite()
		p.inner.monotonicRaw.seq.BeginWrite()
		p.inner.monotonicRaw.resetLocked(msg, args...)
		resetClockLockedIfPopulated(p.inner.monotonic, "sibling calibrated clock diverged")
		resetClockLockedIfPopulated(p.inner.realtime, "sibling calibrated clock diverged")
		p.finishDivergedResetLocked()
		p.inner.monotonicRaw.seq.EndWrite()
		p.inner.realtime.seq.EndWrite()
		p.inner.monotonic.seq.EndWrite()
		return
	}
	if !p.divergedClockMatchesPrimaryLocked(id, params) {
		return
	}
	p.inner.monotonic.seq.BeginWrite()
	p.inner.realtime.seq.BeginWrite()
	p.inner.monotonicRaw.seq.BeginWrite()
	p.resetDivergedPrimaryLocked(id, msg, args...)
	resetClockLockedIfPopulated(p.inner.monotonicRaw, "sibling calibrated clock diverged")
	p.finishDivergedResetLocked()
	p.inner.monotonicRaw.seq.EndWrite()
	p.inner.realtime.seq.EndWrite()
	p.inner.monotonic.seq.EndWrite()
}

// Preconditions: monotonic.seq and realtime.seq are in writer critical sections.
//
// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
func (p *PrimedCalibratedClocks) resetDivergedPrimaryLocked(id ClockID, msg string, args ...any) {
	switch id {
	case Monotonic:
		p.inner.monotonic.resetLocked(msg, args...)
		resetClockLockedIfPopulated(p.inner.realtime, "sibling calibrated clock diverged")
	case Realtime:
		p.inner.realtime.resetLocked(msg, args...)
		resetClockLockedIfPopulated(p.inner.monotonic, "sibling calibrated clock diverged")
	}
}

// +checklocks:p.inner.monotonic.mu
// +checklocks:p.inner.realtime.mu
func (p *PrimedCalibratedClocks) finishDivergedResetLocked() {
	if p.knownFreq == 0 && p.seededFromLearned.Load() {
		p.learnedFreq.Store(0)
	}
	_ = p.takeBootMonotonic()
	p.seededFromLearned.Store(false)
	p.resets.Add(1)
}

// +checklocksexclude:p.inner.realtime.mu
// +checklocksexclude:p.inner.monotonicRaw.mu
func (p *PrimedCalibratedClocks) resetSecondaryClocks(reason string) {
	p.inner.realtime.mu.Lock()
	p.inner.realtime.seq.BeginWrite()
	resetClockLockedIfPopulated(p.inner.realtime, reason)
	p.inner.realtime.seq.EndWrite()
	p.inner.realtime.mu.Unlock()
	if p.inner.monotonicRaw != nil {
		p.inner.monotonicRaw.mu.Lock()
		p.inner.monotonicRaw.seq.BeginWrite()
		resetClockLockedIfPopulated(p.inner.monotonicRaw, reason)
		p.inner.monotonicRaw.seq.EndWrite()
		p.inner.monotonicRaw.mu.Unlock()
	}
}

func (p *PrimedCalibratedClocks) updateMonotonic(parked bool) (Parameters, bool, learnedFreqAction) {
	c := p.inner.monotonic
	if params, ok, skip := reuseRecentSingleSample(c); skip {
		return params, ok, learnedFreqAction{}
	}
	out := p.updateClockWithGuard(c, parked, p.knownFreq, p.knownFreq == 0)
	if out.ok {
		var act learnedFreqAction
		if p.knownFreq == 0 && out.steadyVerified && out.measuredFreq > 0 && out.errMag < maxLearnedFreqError {
			act.promoteFreq = out.measuredFreq
		}
		return out.params, true, act
	}

	// Defer clearing learnedFreq until Update's post-update guards pass so a
	// mid-update suspend or domain shift does not wipe a valid frequency.
	if out.errorReset && out.wasSeeded {
		return Parameters{}, false, learnedFreqAction{clearLearned: true}
	}

	if out.hadRefFreq {
		return Parameters{}, false, learnedFreqAction{}
	}
	b := p.takeBootMonotonic()
	if !b.valid {
		return Parameters{}, false, learnedFreqAction{}
	}
	// Do not promote boot-sample frequency into learnedFreq until a steady-state
	// non-parked errorAdjust confirms it against CLOCK_MONOTONIC.
	params, ok := primeClockFromBootSample(c, b.samp)
	return params, ok, learnedFreqAction{}
}

func (p *PrimedCalibratedClocks) updateSecondaryClock(c *CalibratedClock, parked bool, seedFreq uint64) (Parameters, bool) {
	if params, ok, skip := reuseRecentSingleSample(c); skip {
		return params, ok
	}
	out := p.updateClockWithGuard(c, parked, seedFreq, false)
	return out.params, out.ok
}

func measureRangeFrequency(oldest, newest sample) (uint64, string, bool) {
	if newest.before <= oldest.after || newest.ref <= oldest.ref {
		return 0, "Non-monotonic clock sample range.", false
	}
	minCount := uint64(newest.before - oldest.after)
	maxCount := uint64(newest.after - oldest.before)
	refInterval := uint64(newest.ref - oldest.ref)
	nsPerS := uint64(stdtime.Second.Nanoseconds())

	minHz, minOK := muldiv64(minCount, nsPerS, refInterval)
	maxHz, maxOK := muldiv64(maxCount, nsPerS, refInterval)
	if !minOK || !maxOK {
		return 0, "Unable to update calibrated clock: frequency computation overflowed.", false
	}
	measuredFreq := minHz/2 + maxHz/2 + (minHz & maxHz & 1)
	if measuredFreq == 0 {
		return 0, "Measured zero clock frequency.", false
	}
	return measuredFreq, "", true
}

func (p *PrimedCalibratedClocks) resolveSeedConfig(fixedSeed uint64, trackLearned bool) (seedFreq uint64, seededFlag *atomic.Bool, wasSeeded bool) {
	if trackLearned {
		return p.learnedFreq.Load(), &p.seededFromLearned, p.seededFromLearned.Load()
	}
	return fixedSeed, nil, false
}

// updateClockWithGuard samples and calibrates c under one exclusive c.mu hold.
// For monotonic on amd64, it reads learnedFreq and seededFromLearned under
// c.mu so concurrent diverged resets cannot race with re-seeding.
//
// +checklocksexclude:c.mu
func (p *PrimedCalibratedClocks) updateClockWithGuard(c *CalibratedClock, parked bool, fixedSeed uint64, trackLearned bool) clockUpdateResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Hold c.seq across the update, matching CalibratedClock.Update so readers
	// using old parameters finished reading the TSC or reference clock before
	// the new sample.
	c.seq.BeginWrite()
	defer c.seq.EndWrite()

	seedFreq, seededFlag, wasSeeded := p.resolveSeedConfig(fixedSeed, trackLearned)
	hadRefFreq := seedFreq > 0
	allowReprimeOnError := hadRefFreq && !wasSeeded

	wasReady := c.ready
	if err := c.ref.Sample(); err != nil {
		c.resetLocked("Unable to update calibrated clock: %v.", err)
		clearBoolFlag(seededFlag)
		return clockUpdateResult{wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
	}

	oldest, newest, ok := c.ref.Range()
	if !ok {
		if seedFreq > 0 && len(c.ref.samples) == 1 {
			installSeedLocked(c, c.ref.samples[0], seedFreq, seededFlag)
			return clockUpdateResult{params: c.params, ok: true, wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
		}
		return clockUpdateResult{wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
	}

	measuredFreq, reason, freqOK := measureRangeFrequency(oldest, newest)
	if !freqOK {
		c.resetLocked("%s", reason)
		return reprimeOrResetLocked(c, seedFreq, allowReprimeOnError, seededFlag, wasSeeded, hadRefFreq)
	}
	if (parked || !wasReady) && freqDeviatesBeyond(measuredFreq, seedFreq) {
		c.resetLocked("Uncorrected clock frequency %d Hz diverged from reference frequency %d Hz.", measuredFreq, seedFreq)
		return reprimeOrResetLocked(c, seedFreq, allowReprimeOnError, seededFlag, wasSeeded, hadRefFreq)
	}

	c.updateParams(Parameters{
		Frequency:  measuredFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}, parked)
	if !c.ready {
		return reprimeOrResetLocked(c, seedFreq, allowReprimeOnError, seededFlag, wasSeeded, hadRefFreq)
	}
	steadyVerified := !parked && wasReady
	if steadyVerified {
		clearBoolFlag(seededFlag)
	}
	return clockUpdateResult{
		params:         c.params,
		ok:             true,
		steadyVerified: steadyVerified,
		errMag:         c.errorNS.Magnitude(),
		measuredFreq:   measuredFreq,
		wasSeeded:      wasSeeded,
		hadRefFreq:     hadRefFreq,
	}
}

func clearBoolFlag(flag *atomic.Bool) {
	if flag != nil {
		flag.Store(false)
	}
}

// Preconditions: c.seq is in a writer critical section.
//
// +checklocks:c.mu
func reprimeOrResetLocked(c *CalibratedClock, seedFreq uint64, allowReprime bool, seededFlag *atomic.Bool, wasSeeded, hadRefFreq bool) clockUpdateResult {
	if !allowReprime || seedFreq == 0 {
		if seededFlag != nil {
			seededFlag.Store(false)
		}
		return clockUpdateResult{errorReset: true, wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
	}
	if err := c.ref.Sample(); err != nil {
		c.Warningf("Unable to resample clock after reset: %v.", err)
		if seededFlag != nil {
			seededFlag.Store(false)
		}
		return clockUpdateResult{errorReset: true, wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
	}
	if len(c.ref.samples) != 1 {
		if seededFlag != nil {
			seededFlag.Store(false)
		}
		return clockUpdateResult{errorReset: true, wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
	}
	installSeedLocked(c, c.ref.samples[0], seedFreq, seededFlag)
	return clockUpdateResult{params: c.params, ok: true, wasSeeded: wasSeeded, hadRefFreq: hadRefFreq}
}

// Preconditions: c.seq is in a writer critical section.
//
// +checklocks:c.mu
func installSeedLocked(c *CalibratedClock, newest sample, seedFreq uint64, seededFlag *atomic.Bool) {
	c.params = Parameters{
		Frequency:  seedFreq,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.errorNS = 0
	c.ready = true
	if seededFlag != nil {
		seededFlag.Store(true)
	}
}

func freqDeviatesBeyond(got, ref uint64) bool {
	if ref == 0 {
		return false
	}
	var diff uint64
	if got >= ref {
		diff = got - ref
	} else {
		diff = ref - got
	}
	return diff > ref/maxParkedFreqDeviationDiv
}

// reuseRecentSingleSample guards a clock holding one fresh sample against
// back-to-back Update calls separated by less than minRecalibrationInterval.
// It verifies both reference-clock and cycle-counter elapsed spans.
//
// +checklocksexclude:c.mu
func reuseRecentSingleSample(c *CalibratedClock) (params Parameters, ok bool, skip bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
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
		if !mulOK || elapsedNS >= uint64(minRecalibrationInterval.Nanoseconds()) {
			return Parameters{}, false, false
		}
	}
	samp, err := c.ref.clocks.Sample(c.ref.clockID)
	if err != nil || samp.before > samp.after || samp.ref < newest.ref {
		return Parameters{}, false, false
	}
	refElapsed := uint64(samp.ref - newest.ref)
	if refElapsed >= uint64(minRecalibrationInterval.Nanoseconds()) {
		return Parameters{}, false, false
	}
	if c.ready && c.params.Frequency > 0 {
		if samp.after < newest.after {
			return Parameters{}, false, false
		}
		elapsedCycles := uint64(samp.after - newest.after)
		elapsedNS, mulOK := muldiv64(elapsedCycles, uint64(stdtime.Second.Nanoseconds()), c.params.Frequency)
		if !mulOK || elapsedNS >= uint64(minRecalibrationInterval.Nanoseconds()) {
			return Parameters{}, false, false
		}
		if sampleDiverged(c.params, samp) {
			return Parameters{}, false, false
		}
		return c.params, true, true
	}
	return Parameters{}, false, true
}

// primeClockFromBootSample seeds c from an earlier startup monotonic sample
// and the first sample collected by Update within strict interval bounds.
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
	c.seq.BeginWrite()
	c.params = Parameters{
		Frequency:  minHz + (maxHz-minHz)/2,
		BaseRef:    newest.ref,
		BaseCycles: newest.after,
	}
	c.ready = true
	c.seq.EndWrite()
	return c.params, true
}

func unsignedDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a) - uint64(b)
	}
	return uint64(b) - uint64(a)
}

func refOutsideBracket(ref ReferenceNS, lo, hi int64, tol uint64) bool {
	if hi < lo {
		lo, hi = hi, lo
	}
	r := int64(ref)
	if r < lo {
		return unsignedDiffInt64(lo, r) >= tol
	}
	if r > hi {
		return unsignedDiffInt64(r, hi) >= tol
	}
	return false
}

func sampleDiverged(params Parameters, samp sample) bool {
	vBefore, okBefore := params.ComputeTime(samp.before)
	vAfter, okAfter := params.ComputeTime(samp.after)
	return !okBefore || !okAfter || refOutsideBracket(samp.ref, vBefore, vAfter, uint64(MaxClockError))
}

// checkMonotonicDivergence verifies the monotonic clock with a bracketed
// sample when a secondary clock observes a stale unverified age.
//
// +checklocksexclude:p.inner.monotonic.mu
func (p *PrimedCalibratedClocks) checkMonotonicDivergence() {
	c := p.inner.monotonic
	params, ok := c.Params()
	if !ok {
		return
	}

	samp, err := c.ref.clocks.Sample(c.ref.clockID)
	if err != nil || samp.before > samp.after {
		return
	}
	if sampleDiverged(params, samp) {
		p.resetDivergedClock(Monotonic, params, "Calibrated clock diverged from reference clock.")
	}
}

func (p *PrimedCalibratedClocks) verifyStaleCalibratedClock(id ClockID, c *CalibratedClock, params Parameters) (int64, error) {
	samp, err := c.ref.clocks.Sample(c.ref.clockID)
	if err != nil {
		return 0, err
	}
	if samp.before <= samp.after && sampleDiverged(params, samp) {
		p.resetDivergedClock(id, params, "Calibrated clock diverged from reference clock.")
		return int64(samp.ref), nil
	}
	if id != Monotonic {
		p.checkMonotonicDivergence()
	}
	return int64(samp.ref), nil
}

// getCalibratedTimeGuarded reads c locklessly via SeqCount and guards against
// host suspend jumps. It runs a throttled Linux suspend check and a bracketed
// reference check whenever counter age exceeds maxUnverifiedCalibratedAge.
//
// +checklocksexclude:c.mu
func (p *PrimedCalibratedClocks) getCalibratedTimeGuarded(id ClockID, c *CalibratedClock) (int64, error) {
	var (
		now        TSCValue
		params     Parameters
		baseBefore *suspendBaseline
		lastCheck  int64
	)
	for {
		epoch := c.seq.BeginRead()
		var ok bool
		params, ok = SeqAtomicTryLoadParameters(&c.seq, epoch, &c.params)
		if !ok {
			continue
		}
		if params.Frequency == 0 {
			refNow, err := c.ref.Syscall()
			if !c.seq.ReadOk(epoch) {
				continue
			}
			return int64(refNow), err
		}
		now = c.ref.Cycles()
		baseBefore = p.suspendState.Load()
		lastCheck = p.lastSuspendCheckCycles.Load()
		if !c.seq.ReadOk(epoch) {
			continue
		}
		break
	}

	v, ok := params.ComputeTime(now)
	if !ok {
		p.resetDivergedClock(id, params, "Time computation overflowed. params = %+v, now = %v.", params, now)
		refNow, err := c.ref.Syscall()
		return int64(refNow), err
	}

	needSuspendCheck := baseBefore != nil && shouldCheckHostSuspend(now, lastCheck, params.Frequency)
	staleAge := v < int64(params.BaseRef) || uint64(v)-uint64(params.BaseRef) > uint64(maxUnverifiedCalibratedAge)

	if needSuspendCheck {
		switch p.checkHostSuspendAndReset(now, baseBefore) {
		case suspendDetected:
			refNow, err := c.ref.Syscall()
			return int64(refNow), err
		case suspendAmbiguous:
			if !staleAge {
				refNow, err := c.ref.Syscall()
				return int64(refNow), err
			}
		}
	}
	if !staleAge {
		return v, nil
	}
	return p.verifyStaleCalibratedClock(id, c, params)
}

func (p *PrimedCalibratedClocks) clockFor(id ClockID) *CalibratedClock {
	switch id {
	case Monotonic:
		return p.inner.monotonic
	case Realtime:
		return p.inner.realtime
	case MonotonicRaw:
		return p.inner.monotonicRaw
	default:
		return nil
	}
}

func (p *PrimedCalibratedClocks) notifyDomainShift(calibratedGen uint64) {
	if calibratedGen == 0 {
		return
	}
	for {
		cur := p.notifiedDomainGen.Load()
		if cur >= calibratedGen {
			return
		}
		if p.notifiedDomainGen.CompareAndSwap(cur, calibratedGen) {
			p.resets.Add(1)
			return
		}
	}
}

// GetTime implements Clocks.GetTime.
func (p *PrimedCalibratedClocks) GetTime(c ClockID) (int64, error) {
	clk := p.clockFor(c)
	if clk == nil {
		return p.inner.GetTime(c)
	}
	if p.domain == nil {
		return p.getCalibratedTimeGuarded(c, clk)
	}
	calibratedGen := p.domainGen.Load()
	_, gen1, ok1 := p.domain.GuestCounterState()
	if !ok1 || calibratedGen == 0 || gen1 != calibratedGen {
		p.notifyDomainShift(calibratedGen)
		now, err := clockGettime(c)
		return int64(now), err
	}
	v, err := p.getCalibratedTimeGuarded(c, clk)
	if err != nil {
		return 0, err
	}
	_, gen2, ok2 := p.domain.GuestCounterState()
	if !ok2 || gen2 != gen1 || p.domainGen.Load() != calibratedGen {
		p.notifyDomainShift(calibratedGen)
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
