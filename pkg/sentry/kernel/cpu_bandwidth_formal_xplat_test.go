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
