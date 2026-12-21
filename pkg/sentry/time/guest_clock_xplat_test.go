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
	"errors"
	"sync/atomic"
	"testing"
	stdtime "time"
)

type fakeGuestCounterDomain struct {
	offset atomic.Int64
	gen    atomic.Uint64
	ok     atomic.Bool
	checks atomic.Int32
}

func newFakeGuestCounterDomain(offset int64) *fakeGuestCounterDomain {
	d := &fakeGuestCounterDomain{}
	d.offset.Store(offset)
	d.gen.Store(1)
	d.ok.Store(true)
	return d
}

func (d *fakeGuestCounterDomain) GuestCounterState() (int64, uint64, bool) {
	return d.offset.Load(), d.gen.Load(), d.ok.Load()
}

func (d *fakeGuestCounterDomain) CheckCounterDrift() {
	d.checks.Add(1)
}

func TestPrimedCalibratedClocksForDomainOffsetTranslationAndIsolation(t *testing.T) {
	const (
		freq  uint64 = 24_000_000
		host0 int64  = 9_000_000_000_000
		offA  int64  = -8_000_000_000_000
		offB  int64  = -4_000_000_000_000
	)
	var hostNow atomic.Int64
	hostNow.Store(host0)
	hostReader := func() TSCValue { return TSCValue(hostNow.Add(10)) }

	domA := newFakeGuestCounterDomain(offA)
	domB := newFakeGuestCounterDomain(offB)

	clocksA := newPrimedCalibratedClocksForDomain(false, domA, hostReader, freq)
	clocksB := newPrimedCalibratedClocksForDomain(false, domB, hostReader, freq)

	resA := clocksA.Update(true)
	resB := clocksB.Update(true)

	if !resA.MonotonicOk || !resA.RealtimeOk {
		t.Fatalf("clocksA not ready: %+v", resA)
	}
	if !resB.MonotonicOk || !resB.RealtimeOk {
		t.Fatalf("clocksB not ready: %+v", resB)
	}
	wantBaseA := host0 + offA
	wantBaseB := host0 + offB
	if diff := int64(resA.Monotonic.BaseCycles) - wantBaseA; diff < 0 || diff > 1000 {
		t.Errorf("clocksA BaseCycles = %d, want near %d (host+offA)", resA.Monotonic.BaseCycles, wantBaseA)
	}
	if diff := int64(resB.Monotonic.BaseCycles) - wantBaseB; diff < 0 || diff > 1000 {
		t.Errorf("clocksB BaseCycles = %d, want near %d (host+offB)", resB.Monotonic.BaseCycles, wantBaseB)
	}
	if domA.checks.Load() != 1 || domB.checks.Load() != 1 {
		t.Errorf("CheckCounterDrift calls = (%d, %d), want (1, 1)", domA.checks.Load(), domB.checks.Load())
	}
}

func TestPrimedCalibratedClocksForDomainResetsOnShiftAndRecalibrates(t *testing.T) {
	const (
		freq  uint64 = 24_000_000
		host0 int64  = 5_000_000_000_000
		off1  int64  = -4_000_000_000_000
		off2  int64  = -3_500_000_000_000
	)
	var hostNow atomic.Int64
	hostNow.Store(host0)
	hostReader := func() TSCValue { return TSCValue(hostNow.Add(10)) }

	dom := newFakeGuestCounterDomain(off1)
	clocks := newPrimedCalibratedClocksForDomain(false, dom, hostReader, freq)

	res1 := clocks.Update(true)
	if !res1.MonotonicOk || !res1.RealtimeOk {
		t.Fatalf("initial Update not ready: %+v", res1)
	}
	tBefore, err := clocks.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime before shift: %v", err)
	}

	// Simulate a host sleep shifting the guest counter offset and bumping gen.
	dom.offset.Store(off2)
	dom.gen.Store(2)

	resShift := clocks.Update(false)
	if resShift.MonotonicOk || resShift.RealtimeOk {
		t.Fatalf("Update immediately after shift returned ready: %+v, want not-ready for 1 tick", resShift)
	}
	// Syscall fallback inside GetTime must remain monotonic and error-free while reset.
	stdtime.Sleep(1 * stdtime.Millisecond)
	tDuring, err := clocks.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime while reset: %v", err)
	}
	if tDuring < tBefore {
		t.Fatalf("GetTime went backwards during reset: before=%d during=%d", tBefore, tDuring)
	}

	// Next Update recalibrates cleanly in the new offset domain.
	res2 := clocks.Update(false)
	if !res2.MonotonicOk || !res2.RealtimeOk {
		t.Fatalf("Update after reset not ready: %+v", res2)
	}
	wantBase2 := hostNow.Load() + off2
	if diff := int64(res2.Monotonic.BaseCycles) - wantBase2; diff < -1000 || diff > 1000 {
		t.Errorf("recalibrated BaseCycles = %d, want near %d", res2.Monotonic.BaseCycles, wantBase2)
	}

	// Disabling the domain clears ready flags and keeps GetTime working.
	dom.ok.Store(false)
	dom.gen.Store(3)
	resOff := clocks.Update(false)
	if resOff.MonotonicOk || resOff.RealtimeOk {
		t.Fatalf("Update when domain disabled returned ready: %+v", resOff)
	}
	if _, err := clocks.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime when domain disabled: %v", err)
	}
}

func TestPrimedCalibratedClocksForDomainGetTimeFallsBackBeforeUpdate(t *testing.T) {
	// Model a Windows host with ~10 hours uptime whose WHPX partition starts
	// near cycle 0 (huge negative offset). If GetTime mixed stale BaseCycles
	// with a shifted offset or raw host cycles before the next 1 Hz Update, it
	// would jump hours ahead and latch Timekeeper.monotonicLowerBound.
	const (
		freq   uint64 = 2_500_000_000
		host0  int64  = 90_000_000_000_000
		off1   int64  = -89_999_999_000_000
		offPos int64  = -10_000_000_000_000 // +80e12 cycle positive jump
	)
	var hostNow atomic.Int64
	hostNow.Store(host0)
	hostReader := func() TSCValue { return TSCValue(hostNow.Add(10)) }

	dom := newFakeGuestCounterDomain(off1)
	clocks := newPrimedCalibratedClocksForDomain(false, dom, hostReader, freq)

	res := clocks.Update(true)
	if !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial Update not ready: %+v", res)
	}
	if _, ok := clocks.TSCSnapshot(); !ok {
		t.Fatal("TSCSnapshot() = false after calibration, want true")
	}

	assertNearHost := func(stage string, id ClockID) {
		t.Helper()
		refBefore, err := clockGettime(id)
		if err != nil {
			t.Fatalf("%s: clockGettime(%v): %v", stage, id, err)
		}
		got, err := clocks.GetTime(id)
		if err != nil {
			t.Fatalf("%s: GetTime(%v): %v", stage, id, err)
		}
		refAfter, err := clockGettime(id)
		if err != nil {
			t.Fatalf("%s: clockGettime(%v) after: %v", stage, id, err)
		}
		const slackNS = int64(50 * stdtime.Millisecond)
		if got < int64(refBefore)-slackNS || got > int64(refAfter)+slackNS {
			t.Fatalf("%s: GetTime(%v) = %d, outside host reference [%d, %d] +- 50ms",
				stage, id, got, refBefore, refAfter)
		}
	}

	// Shift offset upward and bump gen WITHOUT calling Update yet.
	resetsBeforeShift := clocks.ResetCount()
	dom.offset.Store(offPos)
	dom.gen.Store(2)
	assertNearHost("after positive shift before Update", Monotonic)
	assertNearHost("after positive shift before Update", Realtime)
	if got := clocks.ResetCount(); got != resetsBeforeShift+1 {
		t.Fatalf("ResetCount() after domain shift = %d, want %d", got, resetsBeforeShift+1)
	}
	if _, ok := clocks.TSCSnapshot(); ok {
		t.Fatal("TSCSnapshot() remained ok=true after offset shift before Update")
	}

	// Disable domain WITHOUT calling Update yet.
	dom.ok.Store(false)
	dom.gen.Store(3)
	assertNearHost("after disable before Update", Monotonic)
	assertNearHost("after disable before Update", Realtime)
	if _, ok := clocks.TSCSnapshot(); ok {
		t.Fatal("TSCSnapshot() remained ok=true after domain disable before Update")
	}

	// Invalid or disabled clock IDs must return the same error as CalibratedClocks.
	_, wantErr := NewCalibratedClocks(false).GetTime(MonotonicRaw)
	if wantErr == nil {
		t.Fatal("NewCalibratedClocks(false).GetTime(MonotonicRaw) returned nil error")
	}
	if _, err := clocks.GetTime(MonotonicRaw); !errors.Is(err, wantErr) {
		t.Fatalf("GetTime(MonotonicRaw) = %v, want %v", err, wantErr)
	}
	if _, err := clocks.GetTime(ClockID(99)); !errors.Is(err, wantErr) {
		t.Fatalf("GetTime(99) = %v, want %v", err, wantErr)
	}

	// Starting with ok == false and gen > 0 must not record a calibrated gen or
	// bump ResetCount on GetTime before Update.
	disabledDom := newFakeGuestCounterDomain(off1)
	disabledDom.ok.Store(false)
	disabledDom.gen.Store(2)
	disabledClocks := newPrimedCalibratedClocksForDomain(false, disabledDom, hostReader, freq)
	if _, err := disabledClocks.GetTime(Monotonic); err != nil {
		t.Fatalf("disabled domain initial GetTime: %v", err)
	}
	if got := disabledClocks.ResetCount(); got != 0 {
		t.Fatalf("ResetCount() for initially disabled domain = %d, want 0", got)
	}
}

type fakeDirectGuestCounterDomain struct {
	fakeGuestCounterDomain
	cycles atomic.Int64
}

func (d *fakeDirectGuestCounterDomain) GuestCycles() (int64, bool) {
	if !d.ok.Load() {
		return 0, false
	}
	return d.cycles.Add(10), true
}

func TestPrimedCalibratedClocksForDomainDirectGuestCounterReader(t *testing.T) {
	const (
		freq   uint64 = 24_000_000
		guest0 int64  = 3_800_000_000_000
	)
	dom := &fakeDirectGuestCounterDomain{}
	dom.offset.Store(-10_000_000_000_000) // Simulated 5-day host sleep gap.
	dom.gen.Store(1)
	dom.ok.Store(true)
	dom.cycles.Store(guest0)

	// hostCycles == nil selects GuestCounterReader directly.
	clocks := newPrimedCalibratedClocksForDomain(false, dom, nil, freq)

	res := clocks.Update(true)
	if !res.MonotonicOk || !res.RealtimeOk {
		t.Fatalf("initial Update not ready: %+v", res)
	}
	if diff := int64(res.Monotonic.BaseCycles) - guest0; diff < 0 || diff > 1000 {
		t.Fatalf("BaseCycles = %d, want near guest domain %d", res.Monotonic.BaseCycles, guest0)
	}

	// Simulate host sleep shifting raw Rdtsc by +3 hours (changing cached offset)
	// while guest cycles and CLOCK_UPTIME_RAW stay continuous without gen bump.
	dom.offset.Store(-10_259_200_000_000)
	refBefore, err := clockGettime(Monotonic)
	if err != nil {
		t.Fatalf("clockGettime before: %v", err)
	}
	got, err := clocks.GetTime(Monotonic)
	if err != nil {
		t.Fatalf("GetTime after host sleep: %v", err)
	}
	refAfter, err := clockGettime(Monotonic)
	if err != nil {
		t.Fatalf("clockGettime after: %v", err)
	}
	const slackNS = int64(50 * stdtime.Millisecond)
	if got < int64(refBefore)-slackNS || got > int64(refAfter)+slackNS {
		t.Fatalf("GetTime = %d, outside host reference [%d, %d] +- 50ms", got, refBefore, refAfter)
	}

	// Disabling the domain clears ready flags and falls back to syscalls cleanly.
	dom.ok.Store(false)
	dom.gen.Store(2)
	if _, ok := clocks.TSCSnapshot(); ok {
		t.Fatal("TSCSnapshot() = ok after disable, want false")
	}
	resOff := clocks.Update(false)
	if resOff.MonotonicOk || resOff.RealtimeOk {
		t.Fatalf("Update when disabled returned ready: %+v", resOff)
	}
	if _, err := clocks.GetTime(Monotonic); err != nil {
		t.Fatalf("GetTime when disabled: %v", err)
	}
}

func TestPrimedCalibratedClocksParkedWakeAfterHostSleepPreservesFrequency(t *testing.T) {
	const trueFreq uint64 = 24_000_000

	for _, tc := range []struct {
		name              string
		knownFreq         uint64
		preSleepUpdates   int
		postBootAwakeSpan stdtime.Duration
		sleepWallJump     stdtime.Duration
	}{
		{
			name:              "multi_sample_three_hour_sleep",
			knownFreq:         trueFreq,
			preSleepUpdates:   3,
			postBootAwakeSpan: 2 * stdtime.Second,
			sleepWallJump:     3 * stdtime.Hour,
		},
		{
			name:              "single_sample_short_awake_three_hour_sleep",
			knownFreq:         trueFreq,
			preSleepUpdates:   1,
			postBootAwakeSpan: 100 * stdtime.Millisecond,
			sleepWallJump:     3 * stdtime.Hour,
		},
		{
			name:              "backward_ntp_step_while_parked",
			knownFreq:         trueFreq,
			preSleepUpdates:   3,
			postBootAwakeSpan: 2 * stdtime.Second,
			sleepWallJump:     -10 * stdtime.Minute,
		},
		{
			name:              "exact_zero_ref_interval_while_parked",
			knownFreq:         trueFreq,
			preSleepUpdates:   3,
			postBootAwakeSpan: 2 * stdtime.Second,
			sleepWallJump:     -4 * stdtime.Second,
		},
		{
			name:              "unknown_freq_amd64_backward_ntp_step_while_parked",
			knownFreq:         0,
			preSleepUpdates:   3,
			postBootAwakeSpan: 2 * stdtime.Second,
			sleepWallJump:     -10 * stdtime.Minute,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePrimedRefClocks{
				cycles:   5_000_000,
				monoNS:   10_000_000_000,
				realNS:   1_700_000_000_000_000_000,
				overhead: 2,
			}
			dom := &fakeDirectGuestCounterDomain{}
			dom.gen.Store(1)
			dom.ok.Store(true)

			p := newPrimedCalibratedClocks(newFakeCalibratedClocks(fake, false), tc.knownFreq)
			p.domain = dom
			p.domainGen.Store(1)

			// Run initial boot Update(true) and optional periodic updates before parking.
			for i := range tc.preSleepUpdates {
				if i > 0 || tc.knownFreq == 0 {
					fake.advance(stdtime.Second, trueFreq)
				}
				res := p.Update(i == 0)
				if !res.MonotonicOk || !res.RealtimeOk {
					t.Fatalf("pre-sleep Update #%d not ready: %+v", i, res)
				}
			}

			monoBefore, err := p.GetTime(Monotonic)
			if err != nil {
				t.Fatalf("GetTime(Monotonic) before sleep: %v", err)
			}

			// Simulate a host sleep while Timekeeper is parked:
			// GuestCycles (mach_absolute_time) and CLOCK_MONOTONIC (CLOCK_UPTIME_RAW)
			// pause during sleep and advance only by postBootAwakeSpan, while
			// CLOCK_REALTIME jumps by sleepWallJump.
			fake.advance(tc.postBootAwakeSpan, trueFreq)
			fake.stepRealtime(tc.sleepWallJump)

			// First Update after waking from parked state passes parked=true.
			resWake := p.Update(true)
			if !resWake.MonotonicOk || !resWake.RealtimeOk {
				t.Fatalf("post-sleep parked Update not ready: %+v", resWake)
			}
			// CLOCK_REALTIME must NOT install a collapsed (~4,443 Hz) or zero frequency.
			if freqDeviatesBeyond(resWake.Realtime.Frequency, trueFreq, maxParkedFreqDeviationDiv) {
				t.Fatalf("post-sleep realtime Frequency = %d Hz, want near %d Hz", resWake.Realtime.Frequency, trueFreq)
			}
			if freqDeviatesBeyond(resWake.Monotonic.Frequency, trueFreq, maxParkedFreqDeviationDiv) {
				t.Fatalf("post-sleep monotonic Frequency = %d Hz, want near %d Hz", resWake.Monotonic.Frequency, trueFreq)
			}

			// CLOCK_REALTIME BaseRef must match the post-sleep wall clock immediately,
			// and advancing 500 ms after wake must advance realtime by ~500 ms (not hours).
			realAtWake, err := p.GetTime(Realtime)
			if err != nil {
				t.Fatalf("GetTime(Realtime) at wake: %v", err)
			}
			if diff := realAtWake - int64(fake.realNS); diff < -int64(stdtime.Millisecond) || diff > int64(stdtime.Millisecond) {
				t.Fatalf("GetTime(Realtime) at wake = %d, want near %d (diff=%d ns)", realAtWake, fake.realNS, diff)
			}

			fake.advance(500*stdtime.Millisecond, trueFreq)
			realAfter500ms, err := p.GetTime(Realtime)
			if err != nil {
				t.Fatalf("GetTime(Realtime) +500ms: %v", err)
			}
			realElapsed := stdtime.Duration(realAfter500ms - realAtWake)
			if realElapsed < 490*stdtime.Millisecond || realElapsed > 510*stdtime.Millisecond {
				t.Fatalf("realtime advanced %v over 500ms after wake, want ~500ms (freq=%d Hz)",
					realElapsed, resWake.Realtime.Frequency)
			}

			monoAfter, err := p.GetTime(Monotonic)
			if err != nil {
				t.Fatalf("GetTime(Monotonic) after wake: %v", err)
			}
			if monoAfter < monoBefore {
				t.Fatalf("monotonic jumped backwards across parked wake: before=%d after=%d", monoBefore, monoAfter)
			}
			wantMonoAdvance := tc.postBootAwakeSpan + 500*stdtime.Millisecond
			gotMonoAdvance := stdtime.Duration(monoAfter - monoBefore)
			if diff := gotMonoAdvance - wantMonoAdvance; diff < -5*stdtime.Millisecond || diff > 5*stdtime.Millisecond {
				t.Fatalf("monotonic advanced %v, want near %v", gotMonoAdvance, wantMonoAdvance)
			}
		})
	}
}
