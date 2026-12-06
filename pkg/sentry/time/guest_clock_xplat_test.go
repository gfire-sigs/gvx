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
	dom.offset.Store(offPos)
	dom.gen.Store(2)
	assertNearHost("after positive shift before Update", Monotonic)
	assertNearHost("after positive shift before Update", Realtime)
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
}
