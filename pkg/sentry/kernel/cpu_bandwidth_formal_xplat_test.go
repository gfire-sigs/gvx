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
	"runtime"
	"sync"
	"testing"
	"time"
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

// Bound: three tasks that ran 0..6 ns each, and 0..20 ns of host CPU time.
func TestFormalBillStaysBetweenUseAndWallTime(t *testing.T) {
	node := NewCPUBandwidth(nil)
	for a := int64(0); a <= 6; a++ {
		for b := int64(0); b <= 6; b++ {
			for c := int64(0); c <= 6; c++ {
				for host := int64(0); host <= 20; host++ {
					ran := []int64{a, b, c}
					wall := a + b + c
					var runs []bandwidthRun
					for _, ns := range ran {
						runs = append(runs, bandwidthRun{node: node, bandwidthSpan: bandwidthSpan{ns: ns}})
					}
					limitRunsToHostCPU(runs, wall, host)
					billed := int64(0)
					for i, r := range runs {
						if r.ns < 0 || r.ns > ran[i] {
							t.Fatalf("ran %v, host %d: task %d is billed %d", ran, host, i, r.ns)
						}
						billed += r.ns
					}
					// The tasks used at most min(wall, host) of CPU time.
					if most := min(wall, host); billed > most || billed <= most-int64(len(runs)) && most > 0 {
						t.Fatalf("ran %v, host %d: billed %d, want at most %d and less than 1 ns for each task below it", ran, host, billed, most)
					}
				}
			}
		}
	}
}

// A task on a busy host runs one third of its wall time. Its budget must allow
// it a full quota of CPU time, not a third of it.
func TestCPUBandwidthDoesNotBillTheWaitForAHostCPU(t *testing.T) {
	var clock fakeBandwidthClock
	b := newTestBandwidth(t, &clock, nil, 50*time.Millisecond)
	tick := func(hostShare int64) {
		clock.advance(10 * time.Millisecond)
		runs := appendBandwidthRuns(nil, b, clock.now-10*ms, 10*ms)
		limitRunsToHostCPU(runs, 10*ms, 10*ms/hostShare)
		chargeBandwidthRuns(clock.now, runs)
	}
	for i := range 100 {
		tick(3)
		if b.Throttled() {
			t.Fatalf("throttled at tick %d, with 33 ms of CPU time in each period and a quota of 50 ms", i)
		}
	}
	throttled := false
	for range 30 {
		tick(1)
		throttled = throttled || b.Throttled()
	}
	if !throttled {
		t.Fatal("a task that uses a full CPU is not held to a quota of half a CPU")
	}
}

func TestHostCPUTimeCountsWorkAndNotSleep(t *testing.T) {
	c := &cpuBandwidthCounters{}
	if _, ok := hostCPUTime(); !ok {
		t.Skip("this host does not report CPU time")
	}
	c.hostCPUSinceLastTick()
	time.Sleep(200 * time.Millisecond)
	if idle := c.hostCPUSinceLastTick(); idle > 100*ms {
		t.Errorf("a sleep of 200 ms used %v of CPU time", time.Duration(idle))
	}
	var wg sync.WaitGroup
	threads := min(2, runtime.GOMAXPROCS(0))
	for range threads {
		wg.Go(func() {
			for start := time.Now(); time.Since(start) < 300*time.Millisecond; {
			}
		})
	}
	wg.Wait()
	busy := c.hostCPUSinceLastTick()
	if busy < 20*ms || busy > int64(threads+1)*400*ms {
		t.Errorf("%d busy threads used %v of CPU time in 300 ms", threads, time.Duration(busy))
	}
}

func BenchmarkHostCPUTime(b *testing.B) {
	for b.Loop() {
		hostCPUTime()
	}
}
