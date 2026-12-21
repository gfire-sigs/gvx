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
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	stdtime "time"
)

type fakePrimedRefClocks struct {
	mu            sync.Mutex
	cycles        TSCValue
	monoNS        ReferenceNS
	realNS        ReferenceNS
	rawNS         ReferenceNS
	overhead      TSCValue
	sampleErr     error
	sampleCalls   atomic.Int64
	onCycles      func()
	onSampleStart func()
}

func (f *fakePrimedRefClocks) Cycles() TSCValue {
	f.mu.Lock()
	c := f.cycles
	cb := f.onCycles
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return c
}

func (f *fakePrimedRefClocks) Sample(c ClockID) (sample, error) {
	f.sampleCalls.Add(1)
	f.mu.Lock()
	cb := f.onSampleStart
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sampleErr != nil {
		return sample{}, f.sampleErr
	}
	before := f.cycles
	f.cycles += f.overhead
	after := f.cycles
	var ref ReferenceNS
	switch c {
	case Monotonic:
		ref = f.monoNS
	case Realtime:
		ref = f.realNS
	case MonotonicRaw:
		ref = f.rawNS
	default:
		ref = f.monoNS
	}
	return sample{before: before, after: after, ref: ref}, nil
}

func (f *fakePrimedRefClocks) advance(dt stdtime.Duration, freq uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ns := dt.Nanoseconds()
	f.monoNS += ReferenceNS(ns)
	f.realNS += ReferenceNS(ns)
	f.rawNS += ReferenceNS(ns)
	cycles, ok := muldiv64(uint64(ns), freq, uint64(stdtime.Second.Nanoseconds()))
	if !ok {
		panic("advance overflow")
	}
	f.cycles += TSCValue(cycles)
}

func (f *fakePrimedRefClocks) stepRealtime(delta stdtime.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realNS += ReferenceNS(delta.Nanoseconds())
}

// advanceCyclesOnly models Linux s2idle suspend where hardware RDTSC advances
// while CLOCK_MONOTONIC pauses.
func (f *fakePrimedRefClocks) advanceCyclesOnly(dt stdtime.Duration, freq uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cycles, ok := muldiv64(uint64(dt.Nanoseconds()), freq, uint64(stdtime.Second.Nanoseconds()))
	if !ok {
		panic("advanceCyclesOnly overflow")
	}
	f.cycles += TSCValue(cycles)
}

func newFakeCalibratedClocks(fake *fakePrimedRefClocks, monotonicRaw bool) *CalibratedClocks {
	mk := func(id ClockID) *CalibratedClock {
		return &CalibratedClock{
			ref: &sampler{
				clockID:  id,
				clocks:   fake,
				overhead: defaultOverheadCycles,
			},
		}
	}
	cc := &CalibratedClocks{
		monotonic: mk(Monotonic),
		realtime:  mk(Realtime),
	}
	if monotonicRaw {
		cc.monotonicRaw = mk(MonotonicRaw)
	}
	return cc
}

func TestPrimeClockWithKnownFreqAndErrorAdjustContinuity(t *testing.T) {
	const trueFreq = 24_000_000
	fake := &fakePrimedRefClocks{
		cycles:   1_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		rawNS:    5_000_000_000,
		overhead: 2,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), trueFreq)

	res1 := p.Update(true)
	if !res1.MonotonicOk || !res1.RealtimeOk || !res1.MonotonicRawOk {
		t.Fatalf("first Update not immediately primed: mono=%v real=%v raw=%v",
			res1.MonotonicOk, res1.RealtimeOk, res1.MonotonicRawOk)
	}
	if res1.Monotonic.Frequency != trueFreq || res1.Realtime.Frequency != trueFreq || res1.MonotonicRaw.Frequency != trueFreq {
		t.Fatalf("seeded frequencies = (%d, %d, %d), want %d",
			res1.Monotonic.Frequency, res1.Realtime.Frequency, res1.MonotonicRaw.Frequency, trueFreq)
	}

	tBefore, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime before second update: %v", err)
	}

	// Advance 1 s and run a regular Update; CalibratedClock.Update and
	// errorAdjust must preserve monotonic continuity.
	fake.advance(stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk || !res2.MonotonicRawOk {
		t.Fatalf("second Update failed: mono=%v real=%v raw=%v",
			res2.MonotonicOk, res2.RealtimeOk, res2.MonotonicRawOk)
	}
	tAfter, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime after second update: %v", err)
	}
	if tAfter < tBefore {
		t.Fatalf("monotonic jumped backwards across calibration update: before=%d after=%d", tBefore, tAfter)
	}
	if diff := tAfter - tBefore - stdtime.Second.Nanoseconds(); diff < -1000 || diff > 1000 {
		t.Fatalf("elapsed monotonic drift = %d ns, want within 1 us", diff)
	}
}

func TestPrimeClockBackToBackParkedUpdatesPreserveCalibration(t *testing.T) {
	const trueFreq = 24_000_000
	for _, tc := range []struct {
		name      string
		knownFreq uint64
		bootWait  stdtime.Duration
		gap       stdtime.Duration
		wantReady bool
	}{
		{
			name:      "known_freq_zero_gap",
			knownFreq: trueFreq,
			bootWait:  0,
			gap:       0,
			wantReady: true,
		},
		{
			name:      "known_freq_microsecond_gap",
			knownFreq: trueFreq,
			bootWait:  0,
			gap:       5 * stdtime.Microsecond,
			wantReady: true,
		},
		{
			name:      "boot_sample_microsecond_gap",
			knownFreq: 0,
			bootWait:  15 * stdtime.Millisecond,
			gap:       5 * stdtime.Microsecond,
			wantReady: true,
		},
		{
			name:      "unprimed_fast_restore_microsecond_gap",
			knownFreq: 0,
			bootWait:  500 * stdtime.Microsecond,
			gap:       5 * stdtime.Microsecond,
			wantReady: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{
				cycles:   5_000_000,
				monoNS:   2_000_000_000,
				realNS:   1_700_000_000_000_000_000,
				overhead: 5,
			}
			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), tc.knownFreq)
			if tc.bootWait > 0 {
				fake.advance(tc.bootWait, trueFreq)
			}

			// First Update simulates Timekeeper.endRestore().
			res1 := p.Update(true)
			if res1.MonotonicOk != tc.wantReady || res1.RealtimeOk != tc.wantReady {
				t.Fatalf("first Update ready = (%v, %v), want %v", res1.MonotonicOk, res1.RealtimeOk, tc.wantReady)
			}

			// Immediate second Update(true) simulates Resume calling GetTime and addRef().
			if tc.gap > 0 {
				fake.advance(tc.gap, trueFreq)
			}
			res2 := p.Update(true)
			if res2.MonotonicOk != tc.wantReady || res2.RealtimeOk != tc.wantReady {
				t.Fatalf("back-to-back Update(true) ready = (%v, %v), want %v", res2.MonotonicOk, res2.RealtimeOk, tc.wantReady)
			}
			if tc.wantReady {
				if res2.Monotonic != res1.Monotonic || res2.Realtime != res1.Realtime {
					t.Fatalf("back-to-back Update(true) altered primed params: before=%+v after=%+v", res1, res2)
				}
			}

			// After 1 s, periodic Update(false) must refine or finish calibrating normally.
			fake.advance(stdtime.Second, trueFreq)
			res3 := p.Update(false)
			if !res3.MonotonicOk || !res3.RealtimeOk {
				t.Fatalf("1 s follow-up Update failed: mono=%v real=%v", res3.MonotonicOk, res3.RealtimeOk)
			}
			if diff := int64(res3.Monotonic.Frequency) - int64(trueFreq); diff < -200_000 || diff > 200_000 {
				t.Fatalf("1 s follow-up frequency = %d, want near %d", res3.Monotonic.Frequency, trueFreq)
			}
		})
	}
}

func TestPrimeClockFromBootSampleAcceptsValidIntervalAndMaintainsMonotonicity(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   1_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		rawNS:    1_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)

	// Simulate 15 ms of sandbox startup and an NTP step on CLOCK_REALTIME
	// during startup. Monotonic frequency must remain accurate and realtime
	// must adopt monotonic's frequency with the post-step BaseRef.
	fake.advance(15*stdtime.Millisecond, trueFreq)
	fake.stepRealtime(250 * stdtime.Millisecond)

	res1 := p.Update(true)
	if !res1.MonotonicOk || !res1.RealtimeOk || !res1.MonotonicRawOk {
		t.Fatalf("boot sample did not prime clocks: mono=%v real=%v raw=%v",
			res1.MonotonicOk, res1.RealtimeOk, res1.MonotonicRawOk)
	}
	if res1.Realtime.Frequency != res1.Monotonic.Frequency {
		t.Fatalf("realtime frequency = %d, want monotonic frequency %d",
			res1.Realtime.Frequency, res1.Monotonic.Frequency)
	}
	if diff := int64(res1.Monotonic.Frequency) - int64(trueFreq); diff < -15_000_000 || diff > 15_000_000 {
		t.Fatalf("primed frequency = %d, want within 0.5%% of %d", res1.Monotonic.Frequency, trueFreq)
	}
	expectedReal := ReferenceNS(1_700_000_000_000_000_000 + (265 * stdtime.Millisecond).Nanoseconds())
	if res1.Realtime.BaseRef != expectedReal {
		t.Fatalf("realtime BaseRef = %d, want post-NTP %d", res1.Realtime.BaseRef, expectedReal)
	}

	fake.advance(500*stdtime.Millisecond, trueFreq)
	tMid, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime mid-interval: %v", err)
	}
	fake.advance(500*stdtime.Millisecond, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk || !res2.MonotonicRawOk {
		t.Fatalf("second Update after boot prime failed: mono=%v real=%v raw=%v",
			res2.MonotonicOk, res2.RealtimeOk, res2.MonotonicRawOk)
	}
	tAfter, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime after second update: %v", err)
	}
	if tAfter < tMid {
		t.Fatalf("monotonic jumped backwards: mid=%d after=%d", tMid, tAfter)
	}
}

func TestPrimeClockFromBootSampleRejectsInvalidIntervalsAndRecoversAtOneSecond(t *testing.T) {
	const trueFreq = 3_000_000_000

	t.Run("interval_below_2ms_minimum", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(500*stdtime.Microsecond, trueFreq)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected sub-2ms interval to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})

	t.Run("interval_above_10s_maximum", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.advance(11*stdtime.Second, trueFreq)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected stale >10s interval to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})

	t.Run("overhead_spread_above_0.5_percent", func(t *testing.T) {
		// Pick an overhead below maxOverheadCycles so lowOverheadSample
		// succeeds, while producing ~2% relative frequency spread over 2 ms.
		highOverhead := TSCValue(maxOverheadCycles / 2)
		freqForSpread := uint64(highOverhead) * 50_000
		fake := &fakePrimedRefClocks{cycles: 1_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 1}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.overhead = highOverhead
		fake.advance(2*stdtime.Millisecond, freqForSpread)
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected noisy sample to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.overhead = 1
		fake.advance(stdtime.Second, freqForSpread)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})

	t.Run("cycles_went_backwards", func(t *testing.T) {
		fake := &fakePrimedRefClocks{cycles: 50_000_000, monoNS: 1_000_000, realNS: 1_000_000, overhead: 20}
		p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
		fake.cycles = 10_000
		fake.monoNS += ReferenceNS((10 * stdtime.Millisecond).Nanoseconds())
		fake.realNS += ReferenceNS((10 * stdtime.Millisecond).Nanoseconds())
		res := p.Update(true)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("expected backward cycles to stay unprimed, got mono=%v real=%v", res.MonotonicOk, res.RealtimeOk)
		}
		fake.advance(stdtime.Second, trueFreq)
		res2 := p.Update(false)
		if !res2.MonotonicOk || !res2.RealtimeOk {
			t.Fatalf("expected 1 s fallback update to succeed, got mono=%v real=%v", res2.MonotonicOk, res2.RealtimeOk)
		}
	})
}

func TestPrimeClockRecoveryAfterReset(t *testing.T) {
	const trueFreq = 24_000_000
	fake := &fakePrimedRefClocks{
		cycles:   1_000_000,
		monoNS:   1_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 2,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial prime failed: %+v", res)
	}
	// Simulate an upstream resetLocked on monotonic.
	p.inner.monotonic.reset("synthetic reset")
	fake.advance(100*stdtime.Millisecond, trueFreq)
	res := p.Update(false)
	if !res.MonotonicOk || res.Monotonic.Frequency != trueFreq {
		t.Fatalf("known-freq clock did not re-prime immediately after reset: %+v", res.Monotonic)
	}
}

func TestNewPrimedCalibratedClocksConcurrentReadAndUpdate(t *testing.T) {
	p := NewPrimedCalibratedClocks(false)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := p.GetTime(Monotonic); err != nil {
						t.Errorf("GetTime(Monotonic): %v", err)
						return
					}
					if _, err := p.GetTime(Realtime); err != nil {
						t.Errorf("GetTime(Realtime): %v", err)
						return
					}
					_, _ = p.TSCSnapshot()
				}
			}
		}()
	}
	for i := range 10 {
		_ = p.Update(i == 0)
	}
	close(stop)
	wg.Wait()
}

func TestPrimedCalibratedClocksGetTimeDetectsS2IdleJumpBeforeUpdate(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)

	// Boot prime + steady 1 s calibration so learnedFreq is recorded on amd64.
	fake.advance(15*stdtime.Millisecond, trueFreq)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("boot prime failed: %+v", res)
	}
	fake.advance(stdtime.Second, trueFreq)
	if res := p.Update(false); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("1 s update failed: %+v", res)
	}

	// Simulate 1-hour Linux s2idle suspend: RDTSC and CLOCK_REALTIME advance by
	// 1 hour while CLOCK_MONOTONIC pauses.
	resetsBefore := p.ResetCount()
	wantMono := int64(fake.monoNS)
	fake.advanceCyclesOnly(stdtime.Hour, trueFreq)
	fake.stepRealtime(stdtime.Hour)

	// GetTime(Monotonic) BEFORE Update must not return +1 hour (which would
	// latch Timekeeper.monotonicLowerBound).
	got, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) after s2idle: %v", err)
	}
	if got != wantMono {
		t.Fatalf("GetTime(Monotonic) after s2idle = %d, want paused host monotonic %d (jump=%d ns)",
			got, wantMono, got-wantMono)
	}
	if p.ResetCount() <= resetsBefore {
		t.Fatalf("ResetCount() did not increment after s2idle jump: before=%d after=%d",
			resetsBefore, p.ResetCount())
	}

	// Immediate follow-up Update(false) must re-prime VDSO at trueFreq using learnedFreq.
	fake.advance(5*stdtime.Millisecond, trueFreq)
	resAfter := p.Update(false)
	if !resAfter.MonotonicOk || !resAfter.RealtimeOk {
		t.Fatalf("post-s2idle Update(false) did not re-prime: %+v", resAfter)
	}
	if diff := int64(resAfter.Monotonic.Frequency) - int64(trueFreq); diff < -30_000_000 || diff > 30_000_000 {
		t.Fatalf("re-primed frequency = %d, want within 1%% of %d", resAfter.Monotonic.Frequency, trueFreq)
	}
	got2, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) after re-prime: %v", err)
	}
	wantMono2 := int64(fake.monoNS)
	if diff := got2 - wantMono2; diff < -1_000_000 || diff > 1_000_000 {
		t.Fatalf("GetTime(Monotonic) after re-prime = %d, want near %d", got2, wantMono2)
	}
}

func TestPrimedCalibratedClocksGetTimeStaleWithoutJumpDoesNotReset(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(15*stdtime.Millisecond, trueFreq)
	if res := p.Update(true); !res.MonotonicOk {
		t.Fatalf("boot prime failed: %+v", res)
	}

	// Advance both cycles and CLOCK_MONOTONIC cleanly by 3 s without Update.
	resetsBefore := p.ResetCount()
	fake.advance(3*stdtime.Second, trueFreq)
	got, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) after 3 s without jump: %v", err)
	}
	want := int64(fake.monoNS)
	if diff := got - want; diff < -1_000_000 || diff > 1_000_000 {
		t.Fatalf("GetTime(Monotonic) = %d, want near %d", got, want)
	}
	if p.ResetCount() != resetsBefore {
		t.Fatalf("spurious reset on stale clock without drift: before=%d after=%d", resetsBefore, p.ResetCount())
	}
}

func TestPrimedCalibratedClocksAMD64ParkedWakeAfterS2Idle(t *testing.T) {
	const trueFreq = 2_400_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   10_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	// knownFreq = 0 models amd64 (no fixed CNTFRQ_EL0 register).
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)
	fake.advance(15*stdtime.Millisecond, trueFreq)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial boot prime failed: %+v", res)
	}
	fake.advance(stdtime.Second, trueFreq)
	if res := p.Update(false); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("steady update failed: %+v", res)
	}

	// Simulate host sleep while parked. RDTSC and CLOCK_REALTIME advance by
	// 1 hour while CLOCK_MONOTONIC pauses, then a parked Update runs.
	fake.advanceCyclesOnly(stdtime.Hour, trueFreq)
	fake.stepRealtime(stdtime.Hour)
	fake.advance(10*stdtime.Millisecond, trueFreq)

	res := p.Update(true)
	if !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("parked wake Update(true) failed: %+v", res)
	}
	maxDev := int64(trueFreq / maxParkedFreqDeviationDiv)
	if diff := int64(res.Monotonic.Frequency) - int64(trueFreq); diff < -maxDev || diff > maxDev {
		t.Fatalf("parked wake monotonic frequency = %d, want within 1%% of %d", res.Monotonic.Frequency, trueFreq)
	}
	if diff := int64(res.Realtime.Frequency) - int64(trueFreq); diff < -maxDev || diff > maxDev {
		t.Fatalf("parked wake realtime frequency = %d, want within 1%% of %d", res.Realtime.Frequency, trueFreq)
	}

	// Subsequent normal 50 ms advance must progress monotonic time accurately.
	t0, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) t0: %v", err)
	}
	fake.advance(50*stdtime.Millisecond, trueFreq)
	t1, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) t1: %v", err)
	}
	dt := stdtime.Duration(t1 - t0)
	if dt < 45*stdtime.Millisecond || dt > 55*stdtime.Millisecond {
		t.Fatalf("monotonic elapsed over 50ms = %v, want ~50ms", dt)
	}
}

func TestPrimedCalibratedClocksAMD64BootS2IdleDoesNotPoisonLearnedFreq(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	// Boot sample captured before s2idle.
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)

	// Host sleeps 2 s in s2idle during a 20 ms boot span: RDTSC advances 2.02 s
	// while CLOCK_MONOTONIC advances 20 ms, inflating boot-sample Hz ~101x.
	fake.advance(20*stdtime.Millisecond, trueFreq)
	fake.advanceCyclesOnly(2*stdtime.Second, trueFreq)

	res1 := p.Update(true)
	if !res1.MonotonicOk {
		t.Fatalf("expected boot prime with inflated cycles to seed temporarily")
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("boot sample poisoned learnedFreq = %d, want 0", got)
	}

	// Next steady 1 s Update must detect errorAdjust divergence, reset cleanly,
	// and never re-install the corrupted frequency.
	fake.advance(stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if res2.MonotonicOk {
		t.Fatalf("expected corrupted boot-primed clock to reset on steady update, got %+v", res2.Monotonic)
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("learnedFreq polluted after reset = %d, want 0", got)
	}

	// Normal two-sample calibration + one steady verification recovers trueFreq.
	fake.advance(stdtime.Second, trueFreq)
	_ = p.Update(false)
	fake.advance(stdtime.Second, trueFreq)
	res3 := p.Update(false)
	if !res3.MonotonicOk {
		t.Fatalf("two-sample recovery failed: %+v", res3)
	}
	fake.advance(stdtime.Second, trueFreq)
	res4 := p.Update(false)
	if !res4.MonotonicOk {
		t.Fatalf("steady verification failed: %+v", res4)
	}
	if freqDeviatesBeyond(p.learnedFreq.Load(), trueFreq, maxParkedFreqDeviationDiv) {
		t.Fatalf("recovered learnedFreq = %d, want within 1%% of %d", p.learnedFreq.Load(), trueFreq)
	}
}

func TestPrimedCalibratedClocksAMD64TwoSampleS2IdleDoesNotPoisonLearnedFreq(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)

	// Exceed maxBootSampleAge so boot priming is skipped and Update 1 collects sample 1.
	fake.advance(11*stdtime.Second, trueFreq)
	if res := p.Update(true); res.MonotonicOk {
		t.Fatalf("expected stale boot sample to stay unprimed, got %+v", res)
	}

	// Host s2idle occurs between sample 1 and sample 2; Update 2 installs a
	// corrupted frequency because c.ready was false (errorAdjust bypassed).
	fake.advance(stdtime.Second, trueFreq)
	fake.advanceCyclesOnly(10*stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if !res2.MonotonicOk {
		t.Fatalf("expected two-sample initial calibration to mark ready")
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("unverified initial calibration poisoned learnedFreq = %d, want 0", got)
	}

	// Update 3 runs errorAdjust, rejects the corrupted rate, and keeps learnedFreq clean.
	fake.advance(stdtime.Second, trueFreq)
	res3 := p.Update(false)
	if res3.MonotonicOk {
		t.Fatalf("expected steady update to reset corrupted initial rate, got %+v", res3.Monotonic)
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("learnedFreq = %d after reset, want 0", got)
	}
}

func TestPrimedCalibratedClocksAMD64LearnedFreqSelfHealsWhenWrong(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)

	// Inject a wrong learned frequency (10x trueFreq) and re-prime from it.
	p.learnedFreq.Store(10 * trueFreq)
	res1 := p.Update(false)
	if !res1.MonotonicOk || !res1.RealtimeOk || !res1.MonotonicRawOk || res1.Monotonic.Frequency != 10*trueFreq {
		t.Fatalf("initial seed from learnedFreq failed: %+v", res1)
	}
	if !p.seededFromLearned.Load() {
		t.Fatal("expected seededFromLearned == true after seeding from learnedFreq")
	}

	// 1 s later, reuseRecentSingleSample must not skip recalibration based on
	// elapsedCycles / (10*trueFreq) = 100 ms. ErrorAdjust must clear learnedFreq.
	fake.advance(stdtime.Second, trueFreq)
	res2 := p.Update(false)
	if res2.MonotonicOk || res2.RealtimeOk || res2.MonotonicRawOk {
		t.Fatalf("expected bad learnedFreq to reset all clocks instead of re-seeding: %+v", res2)
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("learnedFreq did not self-heal: got %d, want 0", got)
	}

	// Subsequent two-sample calibration + steady check learns trueFreq.
	fake.advance(stdtime.Second, trueFreq)
	_ = p.Update(false)
	fake.advance(stdtime.Second, trueFreq)
	res3 := p.Update(false)
	if !res3.MonotonicOk {
		t.Fatalf("recovery two-sample update failed: %+v", res3)
	}
	fake.advance(stdtime.Second, trueFreq)
	res4 := p.Update(false)
	if !res4.MonotonicOk {
		t.Fatalf("recovery steady update failed: %+v", res4)
	}
	if freqDeviatesBeyond(p.learnedFreq.Load(), trueFreq, maxParkedFreqDeviationDiv) {
		t.Fatalf("self-healed learnedFreq = %d, want near %d", p.learnedFreq.Load(), trueFreq)
	}
}

func TestPrimedCalibratedClocksGetTimeBracketedPreemptionNoSpuriousReset(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk {
		t.Fatalf("initial prime failed: %+v", res)
	}

	// Advance 2 s cleanly, then inject a 500 ms preemption between Cycles() and
	// Sample(). An unbracketed comparison would falsely report 500 ms drift.
	fake.advance(2*stdtime.Second, trueFreq)
	var preemptOnce atomic.Bool
	fake.onSampleStart = func() {
		if preemptOnce.CompareAndSwap(false, true) {
			fake.advance(500*stdtime.Millisecond, trueFreq)
		}
	}

	resetsBefore := p.ResetCount()
	got, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime with preemption: %v", err)
	}
	if p.ResetCount() != resetsBefore {
		t.Fatalf("spurious reset on 500 ms preemption: before=%d after=%d", resetsBefore, p.ResetCount())
	}
	if got != int64(fake.monoNS) {
		t.Fatalf("GetTime = %d, want %d", got, fake.monoNS)
	}

	// Verify preemption inside Sample() (high overhead) without drift does not
	// reset, while high overhead WITH real 1-hour s2idle drift still resets.
	fake.onSampleStart = nil
	fake.overhead = maxOverheadCycles + 100
	fake.advance(2*stdtime.Second, trueFreq)
	if _, err := p.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime with high sample overhead: %v", err)
	}
	if p.ResetCount() != resetsBefore {
		t.Fatalf("spurious reset on high-overhead sample: before=%d after=%d", resetsBefore, p.ResetCount())
	}

	fake.advanceCyclesOnly(stdtime.Hour, trueFreq)
	if _, err := p.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime with high sample overhead after s2idle: %v", err)
	}
	if p.ResetCount() <= resetsBefore {
		t.Fatalf("high sample overhead suppressed real s2idle reset: before=%d after=%d", resetsBefore, p.ResetCount())
	}
}

func TestPrimedCalibratedClocksGetTimeRealtimeWakeRefreshesMonotonic(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial prime failed: %+v", res)
	}

	// Simulate 1-hour s2idle where RDTSC and CLOCK_REALTIME advance by 1 hour
	// while CLOCK_MONOTONIC pauses, and caller reads Realtime FIRST.
	resetsBefore := p.ResetCount()
	fake.advanceCyclesOnly(stdtime.Hour, trueFreq)
	fake.stepRealtime(stdtime.Hour)

	if _, err := p.GetTime(Realtime); err != nil {
		t.Fatalf("GetTime(Realtime) after s2idle: %v", err)
	}
	if p.ResetCount() <= resetsBefore {
		t.Fatalf("GetTime(Realtime) did not detect monotonic divergence: resets before=%d after=%d",
			resetsBefore, p.ResetCount())
	}
	if _, ready := p.inner.monotonic.Params(); ready {
		t.Fatal("monotonic remained ready after Realtime-first s2idle wake")
	}
}

func TestPrimedCalibratedClocksLinuxSubThresholdS2IdleDetected(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}

	var suspendMu sync.Mutex
	suspendLower := int64(10_000_000_000)
	suspendUpper := int64(10_000_000_100)
	suspendFn := func() (int64, int64, bool) {
		suspendMu.Lock()
		defer suspendMu.Unlock()
		return suspendLower, suspendUpper, true
	}

	p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
	if res := p.Update(true); !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial prime failed: %+v", res)
	}

	// Wide bracket caused by preemption without suspend must NOT reset.
	resetsBefore := p.ResetCount()
	suspendMu.Lock()
	suspendLower = 10_000_000_000 - int64(500*stdtime.Millisecond)
	suspendUpper = 10_000_000_000 + int64(500*stdtime.Millisecond)
	suspendMu.Unlock()
	fake.advance(50*stdtime.Millisecond, trueFreq)
	if _, err := p.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime with wide suspend bracket: %v", err)
	}
	if p.ResetCount() != resetsBefore {
		t.Fatalf("spurious reset on preempted suspend bracket: before=%d after=%d", resetsBefore, p.ResetCount())
	}

	// Restore tight bracket, then simulate a 300 ms s2idle suspend (well below
	// maxUnverifiedCalibratedAge = 1.25 s, above MaxClockError = 250 ms).
	wantMono := int64(fake.monoNS)
	suspendMu.Lock()
	suspendLower = 10_000_000_000 + int64(300*stdtime.Millisecond)
	suspendUpper = suspendLower + 100
	suspendMu.Unlock()
	fake.advanceCyclesOnly(300*stdtime.Millisecond, trueFreq)
	fake.stepRealtime(300 * stdtime.Millisecond)

	got, err := p.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime(Monotonic) after 300 ms s2idle: %v", err)
	}
	if got != wantMono {
		t.Fatalf("GetTime(Monotonic) after 300 ms s2idle = %d, want paused %d (jump=%d ns)",
			got, wantMono, got-wantMono)
	}
	if p.ResetCount() <= resetsBefore {
		t.Fatalf("sub-1.25s Linux suspend did not increment ResetCount: before=%d after=%d",
			resetsBefore, p.ResetCount())
	}
}

func TestPrimedCalibratedClocksParkedWakeSingleLockNeverExposesDistortedFreq(t *testing.T) {
	const trueFreq = 2_400_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   10_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk {
		t.Fatalf("initial prime failed: %+v", res)
	}
	fake.advance(stdtime.Second, trueFreq)
	if res := p.Update(false); !res.MonotonicOk {
		t.Fatalf("steady update failed: %+v", res)
	}

	fake.advanceCyclesOnly(stdtime.Hour, trueFreq)
	fake.stepRealtime(stdtime.Hour)
	fake.advance(10*stdtime.Millisecond, trueFreq)

	stop := make(chan struct{})
	var badFreq atomic.Uint64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if params, ready := p.inner.monotonic.Params(); ready {
					if freqDeviatesBeyond(params.Frequency, trueFreq, maxParkedFreqDeviationDiv) {
						badFreq.Store(params.Frequency)
						return
					}
				}
			}
		}
	}()

	res := p.Update(true)
	close(stop)
	wg.Wait()

	if !res.MonotonicOk || freqDeviatesBeyond(res.Monotonic.Frequency, trueFreq, maxParkedFreqDeviationDiv) {
		t.Fatalf("parked wake result = %+v, want frequency near %d", res.Monotonic, trueFreq)
	}
	if got := badFreq.Load(); got != 0 {
		t.Fatalf("concurrent reader observed distorted transient frequency %d Hz (want %d Hz)", got, trueFreq)
	}
}

func TestPrimedCalibratedClocksSampleFailureDoesNotDoubleSample(t *testing.T) {
	const trueFreq = 24_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 2,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), trueFreq)
	if res := p.Update(true); !res.MonotonicOk {
		t.Fatalf("initial prime failed: %+v", res)
	}
	fake.advance(stdtime.Second, trueFreq)

	// Force Sample() failure; Update must fail fast without retrying Sample().
	fake.mu.Lock()
	fake.sampleErr = errOverheadTooHigh
	fake.mu.Unlock()
	fake.sampleCalls.Store(0)

	res := p.Update(false)
	if res.MonotonicOk || res.RealtimeOk {
		t.Fatalf("expected not-ready result on Sample error, got %+v", res)
	}
	// Monotonic and Realtime each attempt Sample() once (2 total, not 4).
	if got := fake.sampleCalls.Load(); got != 2 {
		t.Fatalf("Sample calls on error = %d, want 2 (1 per clock, no double-sampling)", got)
	}
}

func TestPrimedCalibratedClocksAMD64LowLearnedFreqSelfHealsOnGetTime(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)

	// Inject a learnedFreq 10x too low so ComputeTime runs 10x fast and crosses
	// maxUnverifiedCalibratedAge (1.25 s) after 150 ms.
	p.learnedFreq.Store(trueFreq / 10)
	res1 := p.Update(false)
	if !res1.MonotonicOk || res1.Monotonic.Frequency != trueFreq/10 {
		t.Fatalf("seed from low learnedFreq failed: %+v", res1)
	}

	fake.advance(150*stdtime.Millisecond, trueFreq)
	if _, err := p.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime with low learnedFreq: %v", err)
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("low learnedFreq did not clear on GetTime divergence: got %d, want 0", got)
	}

	// Follow-up Update(false) must not re-install the cleared bad frequency.
	fake.advance(5*stdtime.Millisecond, trueFreq)
	if res2 := p.Update(false); res2.MonotonicOk {
		t.Fatalf("Update re-installed cleared low learnedFreq: %+v", res2.Monotonic)
	}
}

func TestPrimedCalibratedClocksAMD64ParkedBadLearnedFreqSelfHeals(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, true), 0)

	p.learnedFreq.Store(10 * trueFreq)
	if res := p.Update(false); !res.MonotonicOk || !res.RealtimeOk || !res.MonotonicRawOk {
		t.Fatalf("initial seed failed: %+v", res)
	}

	// Parked wake detects deviation against the unverified learned seed and
	// must clear learnedFreq instead of re-seeding any clock.
	fake.advance(stdtime.Second, trueFreq)
	res := p.Update(true)
	if res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk {
		t.Fatalf("parked wake re-seeded bad learnedFreq: %+v", res)
	}
	if got := p.learnedFreq.Load(); got != 0 {
		t.Fatalf("learnedFreq = %d after parked self-heal, want 0", got)
	}
}

func TestPrimedCalibratedClocksAMD64UnprimedSecondaryClockGuardsNTPStep(t *testing.T) {
	const trueFreq = 3_000_000_000
	fake := &fakePrimedRefClocks{
		cycles:   10_000_000,
		monoNS:   5_000_000_000,
		realNS:   1_700_000_000_000_000_000,
		overhead: 20,
	}
	p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), 0)

	// Skip boot priming by exceeding maxBootSampleAge.
	fake.advance(11*stdtime.Second, trueFreq)
	if res := p.Update(true); res.MonotonicOk || res.RealtimeOk {
		t.Fatalf("expected unprimed first update, got %+v", res)
	}

	// Step CLOCK_REALTIME by +10 s before the second non-parked update.
	// Monotonic calibrates accurately; realtime must adopt monotonic's rate
	// instead of publishing a 10x distorted NTP frequency.
	fake.advance(stdtime.Second, trueFreq)
	fake.stepRealtime(10 * stdtime.Second)
	res := p.Update(false)
	if !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("second update failed: %+v", res)
	}
	if freqDeviatesBeyond(res.Realtime.Frequency, trueFreq, maxParkedFreqDeviationDiv) {
		t.Fatalf("realtime Frequency = %d Hz after NTP step, want near %d Hz", res.Realtime.Frequency, trueFreq)
	}
}

func TestPrimedCalibratedClocksLinuxSuspendBracketAmbiguousAndUpdateGuard(t *testing.T) {
	const trueFreq = 3_000_000_000

	t.Run("ambiguous_bracket_resolves_on_retry_and_tightens", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		lower := int64(10_000_000_000)
		upper := int64(10_050_000_000) // Wide 50 ms initial boot bracket.
		var injectAmbiguousOnce atomic.Bool
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			l, u := lower, upper
			mu.Unlock()
			if injectAmbiguousOnce.CompareAndSwap(true, false) {
				return 10_000_000_000, u, true
			}
			return l, u, true
		}

		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("initial prime failed: %+v", res)
		}

		// A clean tight read shrinks the wide initial baseline upper bound.
		mu.Lock()
		lower = 10_000_000_000
		upper = 10_000_000_100
		mu.Unlock()
		fake.advance(5*stdtime.Millisecond, trueFreq)
		if _, err := p.GetTime(Monotonic); err != nil {
			t.Fatalf("GetTime tighten: %v", err)
		}
		if got := p.suspendState.Load().upper; got != 10_000_000_100 {
			t.Fatalf("baseline upper did not tighten: got %d, want 10000000100", got)
		}

		// Simulate 20 ms suspend where the first probe returns an ambiguous
		// preempted bracket (lower <= threshold < upper) and retry returns tight.
		wantMono := int64(fake.monoNS)
		resetsBefore := p.ResetCount()
		mu.Lock()
		lower = 10_000_000_000 + int64(20*stdtime.Millisecond)
		upper = lower + 100
		mu.Unlock()
		injectAmbiguousOnce.Store(true)

		fake.advanceCyclesOnly(20*stdtime.Millisecond, trueFreq)
		got, err := p.GetTime(Monotonic)
		if err != nil {
			t.Fatalf("GetTime after ambiguous retry: %v", err)
		}
		if got != wantMono {
			t.Fatalf("GetTime = %d, want paused %d (ambiguous retry missed suspend)", got, wantMono)
		}
		if p.ResetCount() <= resetsBefore {
			t.Fatalf("ResetCount did not advance after retry resolved suspend")
		}
	})

	t.Run("persistent_ambiguous_bracket_falls_back_without_advancing_check", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		lower := int64(10_000_000_000)
		upper := int64(10_000_000_100)
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			defer mu.Unlock()
			return lower, upper, true
		}

		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("initial prime failed: %+v", res)
		}

		// Simulate 200 ms suspend masked by persistent preemption (ambiguous).
		checkBefore := p.lastSuspendCheckCycles.Load()
		resetsBefore := p.ResetCount()
		wantMono := int64(fake.monoNS)
		mu.Lock()
		lower = 10_000_000_000
		upper = 10_000_000_000 + int64(200*stdtime.Millisecond)
		mu.Unlock()
		fake.advanceCyclesOnly(200*stdtime.Millisecond, trueFreq)

		got, err := p.GetTime(Monotonic)
		if err != nil {
			t.Fatalf("GetTime on persistent ambiguous bracket: %v", err)
		}
		if got != wantMono {
			t.Fatalf("GetTime = %d, want syscall fallback %d", got, wantMono)
		}
		if p.ResetCount() != resetsBefore {
			t.Fatalf("unexpected reset on ambiguous bracket: before=%d after=%d", resetsBefore, p.ResetCount())
		}
		if p.lastSuspendCheckCycles.Load() != checkBefore {
			t.Fatalf("lastSuspendCheckCycles advanced on ambiguous bracket: before=%d after=%d",
				checkBefore, p.lastSuspendCheckCycles.Load())
		}
		if res := p.Update(false); res.MonotonicOk {
			t.Fatalf("Update installed params across ambiguous suspend bracket: %+v", res.Monotonic)
		}

		// When cycle age exceeds maxUnverifiedCalibratedAge (> 1.25 s) under a
		// persistently ambiguous suspend bracket, GetTime falls through to
		// sampleDiverged. That path resets all clocks and bumps resets.
		fake.advanceCyclesOnly(2*stdtime.Second, trueFreq)
		gotStale, err := p.GetTime(Monotonic)
		if err != nil {
			t.Fatalf("GetTime on ambiguous bracket with staleAge: %v", err)
		}
		if gotStale != wantMono {
			t.Fatalf("GetTime on ambiguous+stale = %d, want paused %d", gotStale, wantMono)
		}
		if p.ResetCount() <= resetsBefore {
			t.Fatalf("ambiguous+stale fallthrough did not reset clocks: resets before=%d after=%d",
				resetsBefore, p.ResetCount())
		}
		if _, ready := p.inner.monotonic.Params(); ready {
			t.Fatal("monotonic remained ready after ambiguous+stale divergence reset")
		}
	})

	t.Run("update_pre_and_mid_suspend_guards", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		lower := int64(10_000_000_000)
		upper := int64(10_000_000_100)
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			defer mu.Unlock()
			return lower, upper, true
		}

		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("initial prime failed: %+v", res)
		}

		// Pre-update suspend (50 ms) resets and cleanly re-primes during Update.
		mu.Lock()
		lower += int64(50 * stdtime.Millisecond)
		upper = lower + 100
		mu.Unlock()
		fake.advanceCyclesOnly(50*stdtime.Millisecond, trueFreq)
		fake.advance(5*stdtime.Millisecond, trueFreq)
		res := p.Update(false)
		if !res.MonotonicOk {
			t.Fatalf("Update after pre-update suspend failed to re-prime: %+v", res)
		}
		if diff := int64(res.Monotonic.BaseRef) - int64(fake.monoNS); diff < -int64(stdtime.Millisecond) || diff > int64(stdtime.Millisecond) {
			t.Fatalf("re-primed BaseRef = %d, want near %d", res.Monotonic.BaseRef, fake.monoNS)
		}

		// Mid-update suspend injected during Sample() must abort publication
		// via the post-update suspend guard instead of returning stale params.
		var injectOnce atomic.Bool
		fake.mu.Lock()
		fake.onSampleStart = func() {
			if injectOnce.CompareAndSwap(false, true) {
				mu.Lock()
				lower += int64(200 * stdtime.Millisecond)
				upper = lower + 100
				mu.Unlock()
				fake.advanceCyclesOnly(200*stdtime.Millisecond, trueFreq)
			}
		}
		fake.mu.Unlock()
		fake.advance(stdtime.Second, trueFreq)

		midRes := p.Update(false)
		if midRes.MonotonicOk || midRes.RealtimeOk {
			t.Fatalf("mid-update suspend still published ready params: %+v", midRes)
		}
	})
}

func TestPrimedCalibratedClocksLinuxDefaultSuspendBounds(t *testing.T) {
	if runtime.GOOS != "linux" {
		if defaultHostSuspendBounds != nil {
			t.Fatal("defaultHostSuspendBounds is non-nil on non-Linux host")
		}
		return
	}
	if defaultHostSuspendBounds == nil {
		t.Fatal("defaultHostSuspendBounds is nil on Linux")
	}
	lower, upper, ok := defaultHostSuspendBounds()
	if !ok || upper < lower {
		t.Fatalf("defaultHostSuspendBounds() = (%d, %d, %v), want ok with lower <= upper", lower, upper, ok)
	}
	p := NewPrimedCalibratedClocks(false)
	if p.suspendState.Load() == nil {
		t.Fatal("NewPrimedCalibratedClocks did not initialize Linux suspend tracking")
	}
}

func TestPrimedCalibratedClocksPrepareUpdateAndHandoff(t *testing.T) {
	const trueFreq = 3_000_000_000

	t.Run("suspend_reset_in_prepare_counts_reset_and_update_reprimes", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		lower := int64(10_000_000_000)
		upper := int64(10_000_000_100)
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			defer mu.Unlock()
			return lower, upper, true
		}
		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("initial prime failed: %+v", res)
		}

		resetsBefore := p.ResetCount()
		mu.Lock()
		lower += int64(30 * stdtime.Millisecond)
		upper = lower + 100
		mu.Unlock()
		fake.advanceCyclesOnly(30*stdtime.Millisecond, trueFreq)

		p.PrepareUpdate()
		if p.ResetCount() != resetsBefore+1 {
			t.Fatalf("PrepareUpdate did not count suspend reset: before=%d after=%d", resetsBefore, p.ResetCount())
		}
		if _, ready := p.inner.monotonic.Params(); ready {
			t.Fatal("PrepareUpdate left monotonic ready after suspend")
		}
		res := p.Update(false)
		if !res.MonotonicOk || !res.RealtimeOk {
			t.Fatalf("Update after PrepareUpdate suspend reset failed to re-prime: %+v", res)
		}
	})

	t.Run("suspend_between_prepare_and_update_aborts_without_wiping_learned_freq", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		lower := int64(10_000_000_000)
		upper := int64(10_000_000_100)
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			defer mu.Unlock()
			return lower, upper, true
		}
		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), 0, suspendFn)
		p.learnedFreq.Store(trueFreq)
		if res := p.Update(false); !res.MonotonicOk {
			t.Fatalf("seed from learnedFreq failed: %+v", res)
		}

		// PrepareUpdate sees no suspend; suspend then happens before Update.
		fake.advance(stdtime.Second, trueFreq)
		p.PrepareUpdate()
		mu.Lock()
		lower += int64(500 * stdtime.Millisecond)
		upper = lower + 100
		mu.Unlock()
		fake.advanceCyclesOnly(500*stdtime.Millisecond, trueFreq)

		res := p.Update(false)
		if res.MonotonicOk || res.RealtimeOk {
			t.Fatalf("Update published params across suspend after PrepareUpdate: %+v", res)
		}
		if got := p.learnedFreq.Load(); got != trueFreq {
			t.Fatalf("mid-update suspend wiped valid learnedFreq: got %d, want %d", got, trueFreq)
		}
	})

	t.Run("prepare_deduplicates_domain_drift_check_and_clear_resets_state", func(t *testing.T) {
		dom := newFakeGuestCounterDomain(-1_000_000)
		var hostNow atomic.Int64
		hostNow.Store(5_000_000)
		p := newPrimedCalibratedClocksForDomain(false, dom, func() TSCValue { return TSCValue(hostNow.Add(10)) }, 24_000_000)

		p.PrepareUpdate()
		if got := dom.checks.Load(); got != 1 {
			t.Fatalf("CheckCounterDrift after PrepareUpdate = %d, want 1", got)
		}
		_ = p.Update(true)
		if got := dom.checks.Load(); got != 1 {
			t.Fatalf("Update called CheckCounterDrift twice after PrepareUpdate: got %d, want 1", got)
		}

		// ClearPreparedUpdate drops unconsumed prepared state so a direct Update
		// still runs CheckCounterDrift.
		p.PrepareUpdate()
		p.ClearPreparedUpdate()
		_ = p.Update(false)
		if got := dom.checks.Load(); got != 3 {
			t.Fatalf("CheckCounterDrift after ClearPreparedUpdate + Update = %d, want 3", got)
		}
	})

	t.Run("commit_suspend_never_regresses_proven_lower_bound", func(t *testing.T) {
		fake := &fakePrimedRefClocks{
			cycles:   10_000_000,
			monoNS:   5_000_000_000,
			realNS:   1_700_000_000_000_000_000,
			overhead: 20,
		}
		var mu sync.Mutex
		step := 0
		suspendFn := func() (int64, int64, bool) {
			mu.Lock()
			defer mu.Unlock()
			switch step {
			case 0:
				return 10_000_000_000, 10_000_000_100, true
			case 1:
				// Proven suspend (lower = 10.002 s > 10.001 s) with 100 ms width.
				step = 2
				return 10_002_000_000, 10_102_000_000, true
			default:
				// Retry has tighter 60 ms width but lower = 10.000 s <= threshold.
				return 10_000_000_000, 10_060_000_000, true
			}
		}
		p := newPrimedCalibratedClocksWithSuspend(newFakeCalibratedClocks(fake, false), trueFreq, suspendFn)
		if res := p.Update(true); !res.MonotonicOk {
			t.Fatalf("initial prime failed: %+v", res)
		}

		resetsBefore := p.ResetCount()
		mu.Lock()
		step = 1
		mu.Unlock()
		fake.advanceCyclesOnly(50*stdtime.Millisecond, trueFreq)
		if _, err := p.GetTime(Monotonic); err != nil {
			t.Fatalf("GetTime: %v", err)
		}
		if p.ResetCount() != resetsBefore+1 {
			t.Fatalf("retry regressed proven lower bound and dropped reset: resets before=%d after=%d",
				resetsBefore, p.ResetCount())
		}
		if got := p.suspendState.Load().upper; got != 10_060_000_000 {
			t.Fatalf("suspend upper = %d, want tightened 10060000000", got)
		}
	})
}
