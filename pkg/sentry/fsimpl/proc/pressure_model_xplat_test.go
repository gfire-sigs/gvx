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

package proc

import (
	"math"
	"testing"
	"time"
)

// pressureTestEpoch is the start of the fake clock of the model tests.
var pressureTestEpoch = time.Unix(1800000000, 0)

// pressureNear reports whether got is within a relative tolerance of want.
func pressureNear(got, want float64) bool {
	return math.Abs(got-want) <= 1e-9*math.Max(1, math.Abs(want))
}

// TestPressureStallRateCorners verifies the stall rates at the corners of the
// fill ramps. The some ramp starts at 80% and the full ramp at 90%.
func TestPressureStallRateCorners(t *testing.T) {
	cases := []struct {
		name        string
		used, total uint64
		some, full  float64
	}{
		{"fill 0.79", 790, 1000, 0, 0},
		{"fill 0.80", 800, 1000, 0, 0},
		{"fill 0.85 some only", 850, 1000, 0.25, 0},
		{"fill 0.90", 900, 1000, 0.5, 0},
		{"fill 0.95", 950, 1000, 0.75, 0.5},
		{"fill 1.00", 1000, 1000, 1, 1},
		{"fill above 1", 1500, 1000, 1, 1},
		{"no total", 1, 0, 0, 0},
	}
	for _, c := range cases {
		if got := someStallRate(c.used, c.total); got != c.some {
			t.Errorf("%s: someStallRate(%d, %d) = %v, want %v", c.name, c.used, c.total, got, c.some)
		}
		if got := fullStallRate(c.used, c.total); got != c.full {
			t.Errorf("%s: fullStallRate(%d, %d) = %v, want %v", c.name, c.used, c.total, got, c.full)
		}
	}
}

// TestPressureAveragesFollowExponentialDecay verifies the averages against the
// closed form. Ten seconds of full stall give 100 * (1 - e^(-t/window)), and
// ten seconds without stall multiply the value by e^(-t/window).
func TestPressureAveragesFollowExponentialDecay(t *testing.T) {
	const step = 100 * time.Millisecond
	var a stallAccount
	for range 100 {
		a.add(1, step)
	}
	want10 := 100 * (1 - math.Exp(-1))
	want60 := 100 * (1 - math.Exp(-10.0/60))
	want300 := 100 * (1 - math.Exp(-10.0/300))
	if !pressureNear(a.avg10, want10) {
		t.Errorf("avg10 after 10 s of stall = %v, want %v", a.avg10, want10)
	}
	if !pressureNear(a.avg60, want60) {
		t.Errorf("avg60 after 10 s of stall = %v, want %v", a.avg60, want60)
	}
	if !pressureNear(a.avg300, want300) {
		t.Errorf("avg300 after 10 s of stall = %v, want %v", a.avg300, want300)
	}
	if got := a.totalUS(); got != 10000000 {
		t.Errorf("total after 10 s of stall = %d, want 10000000", got)
	}

	for range 100 {
		a.add(0, step)
	}
	if want := want10 * math.Exp(-1); !pressureNear(a.avg10, want) {
		t.Errorf("avg10 after 10 s without stall = %v, want %v", a.avg10, want)
	}
	if got := a.totalUS(); got != 10000000 {
		t.Errorf("total after 10 s without stall = %d, want 10000000", got)
	}
}

// TestPressureMeterAddsStallOnlyBetweenSamples verifies that the first sample of
// a session adds no stall, and that a restart does not add the gap.
func TestPressureMeterAddsStallOnlyBetweenSamples(t *testing.T) {
	var m stallMeter
	t0 := pressureTestEpoch
	m.sample(t0, 1000, 1000)
	if got := m.some.totalUS(); got != 0 {
		t.Fatalf("total after the first sample = %d, want 0", got)
	}
	m.sample(t0.Add(100*time.Millisecond), 1000, 1000)
	if got := m.some.totalUS(); got != 100000 {
		t.Errorf("some total after one interval of full stall = %d, want 100000", got)
	}
	if got := m.full.totalUS(); got != 100000 {
		t.Errorf("full total after one interval of full stall = %d, want 100000", got)
	}

	m.restart()
	m.sample(t0.Add(10*time.Second), 1000, 1000)
	if got := m.some.totalUS(); got != 100000 {
		t.Errorf("some total after a restart and a gap = %d, want 100000", got)
	}

	m.sample(t0.Add(10*time.Second+100*time.Millisecond), 900, 1000)
	if got := m.some.totalUS(); got != 150000 {
		t.Errorf("some total after a half-rate interval = %d, want 150000", got)
	}
	if got := m.full.totalUS(); got != 100000 {
		t.Errorf("full total below 90%% = %d, want 100000", got)
	}
}

// TestPressureTriggerFiresOncePerWindow verifies that a trigger fires when the
// growth in its window reaches the threshold. It does not fire again inside
// that window, and it fires again when the next window starts. The stall grows
// by 100 ms for each 100 ms sample.
func TestPressureTriggerFiresOncePerWindow(t *testing.T) {
	tr := newPressureTrigger(500000, time.Second, pressureTestEpoch, 0)
	var total uint64
	var fired []int
	for i := 1; i <= 20; i++ {
		total += 100000
		now := pressureTestEpoch.Add(time.Duration(i) * 100 * time.Millisecond)
		if tr.observe(now, total) {
			fired = append(fired, i)
		}
	}
	want := []int{5, 15}
	if len(fired) != len(want) {
		t.Fatalf("trigger fired at samples %v, want %v", fired, want)
	}
	for i := range want {
		if fired[i] != want[i] {
			t.Fatalf("trigger fired at samples %v, want %v", fired, want)
		}
	}
}

// TestPressureTriggerNeverFiresBelowEightyPercent verifies that no stall grows
// at a fill below 80%, so a trigger with the smallest threshold does not fire.
// A full trigger does not fire at 85%.
func TestPressureTriggerNeverFiresBelowEightyPercent(t *testing.T) {
	for _, c := range []struct {
		name        string
		used, total uint64
		full        bool
	}{
		{"some at 0.79", 790, 1000, false},
		{"some at 0.80", 800, 1000, false},
		{"full at 0.85", 850, 1000, true},
	} {
		var m stallMeter
		tr := newPressureTrigger(1, time.Second, pressureTestEpoch, 0)
		for i := 0; i <= 200; i++ {
			now := pressureTestEpoch.Add(time.Duration(i) * 100 * time.Millisecond)
			m.sample(now, c.used, c.total)
			total := m.some.totalUS()
			if c.full {
				total = m.full.totalUS()
			}
			if tr.observe(now, total) {
				t.Fatalf("%s: trigger fired at sample %d", c.name, i)
			}
		}
	}
}

// TestPressureTriggerNeedsGrowthInsideWindow verifies that stall spread over
// more than one window does not fire. Four intervals of full stall make 400
// ms, which never reaches a 500 ms threshold inside one second.
func TestPressureTriggerNeedsGrowthInsideWindow(t *testing.T) {
	var m stallMeter
	tr := newPressureTrigger(500000, time.Second, pressureTestEpoch, 0)
	m.sample(pressureTestEpoch, 1000, 1000)
	for i := 1; i <= 100; i++ {
		now := pressureTestEpoch.Add(time.Duration(i) * 100 * time.Millisecond)
		used := uint64(0)
		if i <= 4 {
			used = 1000
		}
		m.sample(now, used, 1000)
		if tr.observe(now, m.some.totalUS()) {
			t.Fatalf("trigger fired at sample %d with 400 ms of stall", i)
		}
	}
	if got := m.some.totalUS(); got != 400000 {
		t.Fatalf("total stall = %d, want 400000", got)
	}
}

// TestPressureMeterIgnoresSampleWithoutForwardTime verifies that a sample at
// the time of the previous sample, or at an earlier time, adds no stall and
// changes no average. The next normal sample adds only the interval after the
// latest sample. A reference meter receives only the normal samples. Its state
// must equal the state of the meter that also receives the two odd samples.
func TestPressureMeterIgnoresSampleWithoutForwardTime(t *testing.T) {
	at := func(ms int) time.Time {
		return pressureTestEpoch.Add(time.Duration(ms) * time.Millisecond)
	}
	var m, ref stallMeter
	for _, meter := range []*stallMeter{&m, &ref} {
		meter.sample(at(0), 1000, 1000)
		meter.sample(at(100), 1000, 1000)
	}

	m.sample(at(100), 1000, 1000)
	if m.some != ref.some || m.full != ref.full {
		t.Fatalf("same-time sample changed the meter: some %+v, want %+v", m.some, ref.some)
	}
	m.sample(at(50), 1000, 1000)
	if m.some != ref.some || m.full != ref.full {
		t.Fatalf("earlier sample changed the meter: some %+v, want %+v", m.some, ref.some)
	}

	for _, meter := range []*stallMeter{&m, &ref} {
		meter.sample(at(200), 1000, 1000)
	}
	if got := m.some.totalUS(); got != 200000 {
		t.Errorf("some total after the next normal sample = %d, want 200000", got)
	}
	if m.some != ref.some || m.full != ref.full {
		t.Errorf("next normal sample: some %+v, want %+v", m.some, ref.some)
	}
}

// TestPressureTriggerNeedsGrowthInsideWindowAcrossGap verifies that stall which
// passes the threshold only across a gap longer than the window does not fire.
// The threshold is 500 ms and the window is 1 s. The sandbox stalls for 300 ms,
// has no stall for 1.2 s, and stalls for 300 ms more. The total of 600 ms passes
// the threshold, but no window holds more than 300 ms of stall.
func TestPressureTriggerNeedsGrowthInsideWindowAcrossGap(t *testing.T) {
	var m stallMeter
	tr := newPressureTrigger(500000, time.Second, pressureTestEpoch, 0)
	m.sample(pressureTestEpoch, 1000, 1000)
	for i := 1; i <= 18; i++ {
		now := pressureTestEpoch.Add(time.Duration(i) * 100 * time.Millisecond)
		used := uint64(0)
		if i <= 3 || i >= 16 {
			used = 1000
		}
		m.sample(now, used, 1000)
		if tr.observe(now, m.some.totalUS()) {
			t.Fatalf("trigger fired at %d ms, with its stall split by a gap", i*100)
		}
	}
	if got := m.some.totalUS(); got != 600000 {
		t.Fatalf("total stall = %d, want 600000", got)
	}
}
