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
	"time"
)

const (
	// pressureSomeStartPercent is the fill, in percent, where the some stall
	// starts to grow.
	pressureSomeStartPercent = 80
	// pressureFullStartPercent is the fill, in percent, where the full stall
	// starts to grow.
	pressureFullStartPercent = 90
	// pressureSampleInterval is the time between two samples of the fill.
	pressureSampleInterval = 100 * time.Millisecond
)

// pressureSpec is a parsed trigger. A trigger names the stall kind, the stall
// in microseconds, and the window in microseconds.
type pressureSpec struct {
	full     bool
	stallUS  uint64
	windowUS uint64
}

// stallRate returns the share of time, from 0 to 1, in which a stall grows at
// the fill used/total. The rate is 0 up to startPercent. It then rises in a
// straight line, and it is 1 from a full fill on.
func stallRate(used, total, startPercent uint64) float64 {
	if total == 0 {
		return 0
	}
	if used >= total {
		return 1
	}
	scaled := used * 100
	base := total * startPercent
	if scaled <= base {
		return 0
	}
	return float64(scaled-base) / float64(total*(100-startPercent))
}

// someStallRate returns the rate of the some stall at the fill used/total.
func someStallRate(used, total uint64) float64 {
	return stallRate(used, total, pressureSomeStartPercent)
}

// fullStallRate returns the rate of the full stall at the fill used/total.
func fullStallRate(used, total uint64) float64 {
	return stallRate(used, total, pressureFullStartPercent)
}

// decayAverage moves avg toward sample. The step depends on the interval dt
// and the window. After one window, the old value keeps a weight of 1/e.
func decayAverage(avg, sample float64, dt, window time.Duration) float64 {
	weight := 1 - math.Exp(-dt.Seconds()/window.Seconds())
	return avg + (sample-avg)*weight
}

// stallAccount holds the total stall and the exponential averages of one stall
// kind. The averages are percentages, from 0 to 100.
type stallAccount struct {
	// stallUS is the total stall in microseconds.
	stallUS float64
	avg10   float64
	avg60   float64
	avg300  float64
}

// add adds the stall of an interval of length dt. The rate applies to the
// whole interval. This function generates the averages.
//
// This is a known limit. Without an armed trigger, no monitor runs, so add is
// not called. The averages and totals then keep their last values.
func (a *stallAccount) add(rate float64, dt time.Duration) {
	if dt <= 0 {
		return
	}
	a.stallUS += rate * float64(dt.Microseconds())
	pct := rate * 100
	a.avg10 = decayAverage(a.avg10, pct, dt, 10*time.Second)
	a.avg60 = decayAverage(a.avg60, pct, dt, 60*time.Second)
	a.avg300 = decayAverage(a.avg300, pct, dt, 300*time.Second)
}

// totalUS returns the total stall in whole microseconds.
func (a stallAccount) totalUS() uint64 {
	return uint64(math.Round(a.stallUS))
}

// stallMeter integrates the memory stall of one sandbox over time. It holds no
// clock. The caller gives the time of each sample.
type stallMeter struct {
	// started reports whether a previous sample time is known. The first
	// sample of a session starts the clock and adds no stall.
	started bool
	last    time.Time
	some    stallAccount
	full    stallAccount
}

// sample adds the stall of the interval since the previous sample. The fill
// of this sample gives the rate of that interval.
func (m *stallMeter) sample(now time.Time, used, total uint64) {
	if !m.started {
		m.started = true
		m.last = now
		return
	}
	dt := now.Sub(m.last)
	// Only a later sample moves the clock. A sample at the same time or at an
	// earlier time adds no stall, because add ignores the interval.
	if dt > 0 {
		m.last = now
	}
	m.some.add(someStallRate(used, total), dt)
	m.full.add(fullStallRate(used, total), dt)
}

// restart forgets the previous sample time. The next sample starts a session,
// so the time without samples adds no stall.
func (m *stallMeter) restart() {
	m.started = false
}

// stallSample is the total stall at one time.
type stallSample struct {
	at    time.Time
	total uint64
}

// pressureTrigger decides when a trigger fires. A trigger fires when the stall
// growth in its window reaches its threshold. It fires at most once in each
// window.
type pressureTrigger struct {
	thresholdUS uint64
	window      time.Duration
	// history holds the samples since the trigger was armed, oldest first. The
	// newest sample at or before the start of the window is the baseline.
	history  []stallSample
	fired    bool
	lastFire time.Time
}

// newPressureTrigger returns a trigger that is armed at time now, when the
// stall total is total.
func newPressureTrigger(thresholdUS uint64, window time.Duration, now time.Time, total uint64) pressureTrigger {
	return pressureTrigger{
		thresholdUS: thresholdUS,
		window:      window,
		history:     []stallSample{{at: now, total: total}},
	}
}

// observe records the stall total at time now. It reports whether the trigger
// fires at now.
func (tr *pressureTrigger) observe(now time.Time, total uint64) bool {
	tr.history = append(tr.history, stallSample{at: now, total: total})
	start := now.Add(-tr.window)
	for len(tr.history) > 1 && !tr.history[1].at.After(start) {
		tr.history = tr.history[1:]
	}
	var growth uint64
	if base := tr.history[0].total; total > base {
		growth = total - base
	}
	if growth < tr.thresholdUS {
		return false
	}
	if tr.fired && now.Sub(tr.lastFire) < tr.window {
		return false
	}
	tr.fired = true
	tr.lastFire = now
	return true
}
