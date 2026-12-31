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

package kernel

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/hostcpu"
)

// The tests in this file tie the model of tools/formal/cpu_bandwidth.py to the
// code. They check every state inside the bounds that they state, and they prove
// nothing outside them.

// Bound: quotas 1..6, debts and budgets -30..6, and 1..12 periods, in slacks, so
// that a debt can start a throttle and end it.
func TestFormalAdvancePeriodsEqualsSingleRefills(t *testing.T) {
	const unit = bandwidthSlackNS
	for quota := int64(1); quota <= 6; quota++ {
		for remaining := int64(-30); remaining <= quota; remaining++ {
			for n := int64(1); n <= 12; n++ {
				node := func() *CPUBandwidth {
					var c fakeBandwidthClock
					b := newCPUBandwidth(nil, c.clock())
					b.counters = &cpuBandwidthCounters{}
					b.quotaNS.Store(quota * unit)
					b.periodNS = 10 * unit
					b.periodEnd = 10 * unit
					b.remainingNS = remaining * unit
					b.throttled.Store(b.remainingNS < -bandwidthSlackNS)
					return b
				}
				once, steps := node(), node()
				once.advancePeriodsLocked(n, 0)
				want := remaining * unit
				for range n {
					steps.advancePeriodsLocked(1, 0)
					if want >= 0 {
						want = quota * unit
					} else {
						want = min(quota*unit, want+quota*unit)
					}
				}
				if once.remainingNS != want || steps.remainingNS != want {
					t.Fatalf("quota %d, remaining %d, n %d: one call leaves %d, single calls leave %d, the model %d",
						quota, remaining, n, once.remainingNS, steps.remainingNS, want)
				}
				if once.throttled.Load() != steps.throttled.Load() || once.periodEnd != steps.periodEnd {
					t.Fatalf("quota %d, remaining %d, n %d: one call and single calls differ in throttle or period", quota, remaining, n)
				}
			}
		}
	}
}

// Bound: a span of 1..12 ns that starts at 0..11, and every way to cut its
// interval at one point.
func TestFormalSpanPartsAddUp(t *testing.T) {
	const end, maxSpan = 12, 1000
	for from := int64(0); from < end; from++ {
		for ns := int64(1); ns <= 12; ns++ {
			span := bandwidthSpan{from: from, ns: ns}
			last := int64(0)
			for cut := int64(-1); cut <= end; cut++ {
				got := span.before(cut, end, maxSpan)
				if got < last {
					t.Fatalf("span %+v: the part before %d is %d, less than the %d before it", span, cut, got, last)
				}
				last = got
			}
			if last != ns {
				t.Fatalf("span %+v: the parts add up to %d", span, last)
			}
		}
	}
}

// Bound: three tasks that ran 0..6 ns each, and bills of 0..20 ns.
func TestFormalSplitAddsUpToTheBill(t *testing.T) {
	node := NewCPUBandwidth(nil)
	for a := range int64(7) {
		for b := range int64(7) {
			for c := range int64(7) {
				for bill := range int64(21) {
					wall := a + b + c
					if wall == 0 {
						continue
					}
					var runs []bandwidthRun
					for _, ns := range []int64{a, b, c} {
						runs = append(runs, bandwidthRun{node: node, bandwidthSpan: bandwidthSpan{ns: ns}})
					}
					splitBill(runs, wall, bill)
					got := int64(0)
					for _, r := range runs {
						got += r.ns
					}
					if got > bill || got <= bill-int64(len(runs)) && bill > 0 {
						t.Fatalf("ran %d, %d, %d: billed %d of %d", a, b, c, got, bill)
					}
				}
			}
		}
	}
}

// Bound: every sequence of 4 ticks with 0..2 units of wall time, every split of
// it into use and wait, and every lag of 0..2 units of the report. One unit is
// half the lag bound, so the lag stays inside it.
func TestFormalBillFollowsALateReport(t *testing.T) {
	unit := hostCPULagNS / 2
	var step func(c cpuBandwidthCounters, tick int, lag, used, reported, billed int64)
	states := 0
	step = func(c cpuBandwidthCounters, tick int, lag, used, reported, billed int64) {
		states++
		if behind := used - billed; behind > hostCPULagNS {
			t.Fatalf("tick %d: the bill is %d units behind the use", tick, behind/unit)
		}
		if billed > reported {
			t.Fatalf("tick %d: billed %d units, and the host reported %d", tick, billed/unit, reported/unit)
		}
		if tick == 4 {
			return
		}
		for wall := range int64(3) {
			for real := range wall + 1 {
				for next := range int64(3) {
					host := real*unit - next*unit + lag
					if host < 0 {
						continue
					}
					cc := c
					bill := cc.billable(wall*unit, host)
					step(cc, tick+1, next*unit, used+real*unit, reported+host, billed+bill)
				}
			}
		}
	}
	step(cpuBandwidthCounters{}, 0, 0, 0, 0, 0)
	if states < 1000 {
		t.Fatalf("checked only %d states", states)
	}
}

// newBilledNode returns a node with a quota of half a CPU, and a function that
// runs one task for a tick of 10 ms in which the host reports hostNS.
func newBilledNode(t *testing.T) (*CPUBandwidth, func(hostNS int64)) {
	var clock fakeBandwidthClock
	b := newTestBandwidth(t, &clock, nil, 50*time.Millisecond)
	var c cpuBandwidthCounters
	return b, func(hostNS int64) {
		clock.advance(10 * time.Millisecond)
		runs := appendBandwidthRuns(nil, b, clock.now-10*ms, 10*ms)
		splitBill(runs, 10*ms, c.billable(10*ms, hostNS))
		chargeBandwidthRuns(clock.now, runs)
	}
}

// A task on a busy host runs one third of its wall time, 33 ms in each period.
// Its quota of 50 ms must allow that.
func TestCPUBandwidthDoesNotBillTheWaitForAHostCPU(t *testing.T) {
	b, tick := newBilledNode(t)
	for i := range 200 {
		tick(10 * ms / 3)
		if b.Throttled() {
			t.Fatalf("throttled at tick %d, with 33 ms of CPU time in each period and a quota of 50 ms", i)
		}
	}
}

// A task uses a full CPU, and the host reports it in lumps of two ticks. The
// budget must take all of it.
func TestCPUBandwidthBillsCPUTimeReportedInLumps(t *testing.T) {
	var c cpuBandwidthCounters
	billed := int64(0)
	for i := range 200 {
		billed += c.billable(10*ms, int64(i%2)*20*ms)
	}
	if want := 200 * 10 * ms; billed != want {
		t.Errorf("billed %v of %v", time.Duration(billed), time.Duration(want))
	}
}

// A task that woke from a throttle waits 30 ms for its turn, and the ticker sees
// it wait. The time that it runs after that must count from its start.
func TestCPUMeterKeepsTheRunOfAWokenTask(t *testing.T) {
	if !hostcpu.ReportsProcessTime {
		t.Skip("this host bills wall time and drops the wake")
	}
	var m cpuMeter
	m.skipToApp = true
	m.start(100 * ms)
	seen := m.measured(130*ms, true)
	m.restart(130 * ms)
	if got := m.measured(140*ms, true); got != seen+10*ms {
		t.Errorf("measured %v after 10 ms of work, want %v", time.Duration(got), time.Duration(seen+10*ms))
	}
}

// Two sandboxes in one process see the CPU time of both. Neither may be billed
// less than its own use, and neither changes the bill of the other.
func TestCPUBandwidthBillsTwoSandboxesOfOneProcess(t *testing.T) {
	var a, b cpuBandwidthCounters
	billedA, billedB := int64(0), int64(0)
	for range 100 {
		// Sandbox a runs 8 of 10 ms on a CPU and b runs 2 of 10 ms.
		billedA += a.billable(10*ms, 10*ms)
		billedB += b.billable(10*ms, 10*ms)
	}
	if billedA < 800*ms || billedA > 1000*ms || billedB < 200*ms || billedB > 1000*ms {
		t.Errorf("billed %v and %v, want at least 800ms and 200ms, and at most 1s", time.Duration(billedA), time.Duration(billedB))
	}
}

func TestHostCPUTimeCountsWorkAndNotSleep(t *testing.T) {
	start, ok := hostcpu.ProcessTime()
	if !ok {
		t.Skip("this host does not report CPU time")
	}
	time.Sleep(200 * time.Millisecond)
	slept, _ := hostcpu.ProcessTime()
	if idle := slept - start; idle > 100*ms {
		t.Errorf("a sleep of 200 ms used %v of CPU time", time.Duration(idle))
	}
	for begin := time.Now(); time.Since(begin) < 300*time.Millisecond; {
	}
	worked, _ := hostcpu.ProcessTime()
	if busy := worked - slept; busy < 10*ms {
		t.Errorf("a busy loop of 300 ms used %v of CPU time", time.Duration(busy))
	}
}

func BenchmarkHostCPUTime(b *testing.B) {
	for b.Loop() {
		hostcpu.ProcessTime()
	}
}
