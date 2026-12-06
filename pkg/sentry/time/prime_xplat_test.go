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
	"testing"
	stdtime "time"
)

type fakePrimedRefClocks struct {
	mu       sync.Mutex
	cycles   TSCValue
	monoNS   ReferenceNS
	realNS   ReferenceNS
	rawNS    ReferenceNS
	overhead TSCValue
}

func (f *fakePrimedRefClocks) Cycles() TSCValue {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cycles
}

func (f *fakePrimedRefClocks) Sample(c ClockID) (sample, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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
	f.cycles += TSCValue((uint64(ns) * freq) / uint64(stdtime.Second.Nanoseconds()))
}

func (f *fakePrimedRefClocks) stepRealtime(delta stdtime.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realNS += ReferenceNS(delta.Nanoseconds())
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
