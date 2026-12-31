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

import "time"

// CPUBandwidthProvider is the optional interface of a Cgroup2 node that has
// a CPU budget. The node returns the budget of its nearest ancestor with the
// cpu controller, or nil when it has none.
type CPUBandwidthProvider interface {
	CPUBandwidth() *CPUBandwidth
}

// cpuBandwidth returns the CPU budget that limits t, or nil if none exists.
func (t *Task) cpuBandwidth() *CPUBandwidth {
	node := t.Cgroup2()
	if node == nil {
		return nil
	}
	p, ok := node.(CPUBandwidthProvider)
	if !ok {
		return nil
	}
	return p.CPUBandwidth()
}

// bandwidthCounters returns the CPU bandwidth counters of the Kernel of t.
func (t *Task) bandwidthCounters() *cpuBandwidthCounters {
	if c := t.cpuMeter.counters.Load(); c != nil {
		return c
	}
	c := bandwidthCountersOf(t.k)
	t.cpuMeter.counters.Store(c)
	return c
}

// cpuBandwidthLimited returns true while a cgroup of k has a finite quota.
func (k *Kernel) cpuBandwidthLimited() bool {
	return bandwidthCountersOf(k).limited.Load() != 0
}

// cpuBandwidthThrottled returns true while a cgroup of the Kernel of t holds
// its tasks back.
func (t *Task) cpuBandwidthThrottled() bool {
	return t.bandwidthCounters().throttled.Load() != 0
}

// accountCPUBandwidth runs once for each CPU clock tick while a cgroup has a
// quota. It charges the time that each task ran since its last charge to the
// budget of the cgroup of the task, and to the budget of every ancestor with a
// limit. A task can pause between two charges, so the budgets spread its time
// over the interval since the last charge. The function gives all charges of
// one tick to the budgets together, so that a stall of the ticker is split over
// the periods that it covers.
//
// The meter of a task reads the wall clock. On a busy host a task that runs
// application code also waits for a host CPU, and Linux does not charge such a
// wait. So the function subtracts the wait that the platform measured for that
// task. Time in the Sentry counts in full. The bill of a task never depends on
// other tasks.
//
// The function then interrupts the tasks that run application code in a
// throttled cgroup. The interrupted task returns to its run loop, which blocks
// it in throttleCPUBandwidth.
//
// A task in a system call is not interrupted. It stops when it returns to the
// application, as in Linux, so system time counts toward the quota.
//
// Preconditions: The caller must be the CPU clock ticker.
func (k *Kernel) accountCPUBandwidth(all []*Task) {
	now := meterNow()
	counters := bandwidthCountersOf(k)
	gen := counters.generation.Load()
	var stack [32]bandwidthRun
	runs := stack[:0]
	for _, t := range all {
		m := &t.cpuMeter
		running := t.running()
		total := m.total.Load()
		if !running && total == m.seenTotal {
			m.billedAt = now
			continue
		}
		m.seenTotal = total
		// The wait comes first: a Switch that ends between the two reads then
		// makes the bill too high for one tick, and never too low.
		wait := t.hostWaitNS()
		cur := m.measured(now, running) - wait
		if m.billedGen != gen {
			// The first limit appeared after the task last ran under a limit.
			// The time before then belongs to no budget.
			m.billed, m.billedGen, m.billedAt = cur, gen, now
			continue
		}
		if cur <= m.billed {
			m.billedAt = now
			continue
		}
		runs = appendBandwidthRuns(runs, t.cpuBandwidth(), m.billedAt, cur-m.billed)
		if rootBW := counters.sandboxRoot.Load(); rootBW != nil && rootBW.limited() {
			runs = append(runs, bandwidthRun{node: rootBW, bandwidthSpan: bandwidthSpan{from: m.billedAt, ns: cur - m.billed}})
		}
		m.billed, m.billedAt = cur, now
	}
	chargeBandwidthRuns(now, runs)
	if counters.throttled.Load() == 0 {
		return
	}
	rootBW := counters.sandboxRoot.Load()
	rootThrottled := rootBW != nil && rootBW.Throttled()
	for _, t := range all {
		if t.TaskGoroutineState() != TaskGoroutineRunningApp {
			continue
		}
		if rootThrottled {
			t.interrupt()
			continue
		}
		if bw := t.cpuBandwidth(); bw != nil && bw.Throttled() {
			t.interrupt()
		}
	}
}

// WakeCPUBandwidth makes t read the CPU budget of its cgroup again. A task that
// moves to another cgroup calls it, so that the task does not wait for the
// period end of the budget that it left.
func (t *Task) WakeCPUBandwidth() {
	t.interrupt()
}

// throttleCPUBandwidth blocks t while its cgroup has no CPU quota left. It
// returns true if it blocked. The caller must then run the interrupt checks of
// the run loop again, because a signal or a stop can end the block, and
// because the budget can still be empty.
//
// Preconditions: The caller must be running on the task goroutine.
func (t *Task) throttleCPUBandwidth() bool {
	if rootBW := t.bandwidthCounters().sandboxRoot.Load(); rootBW != nil {
		if wake := rootBW.throttleWake(); wake != nil {
			t.Block(wake)
			t.cpuMeter.skipToApp = true
			return true
		}
	}
	bw := t.cpuBandwidth()
	if bw == nil {
		return false
	}
	wake := bw.throttleWake()
	if wake == nil {
		return false
	}
	t.Block(wake)
	t.cpuMeter.skipToApp = true
	return true
}

// SetSandboxCPULimit configures the host-managed per-sandbox CPU bandwidth cap
// on k. A negative quota removes the cap. Guest cgroup writes cannot bypass or
// raise this cap.
//
// +checklocksexclude:k.checkpointMu
// +checklocksexclude:k.CheckpointWait.mu
func (k *Kernel) SetSandboxCPULimit(quota, period time.Duration) {
	if k == nil {
		return
	}
	e := k.ensureExtState()
	e.mu.Lock()
	bw := e.sandboxCPU
	if bw == nil {
		if quota < 0 {
			e.mu.Unlock()
			return
		}
		bw = NewCPUBandwidth(nil)
		e.sandboxCPU = bw
		bandwidthCountersOf(k).sandboxRoot.Store(bw)
	}
	e.mu.Unlock()
	bw.SetLimits(k, quota, period)
}

// SandboxCPULimit returns the host-managed per-sandbox CPU quota and period.
//
// +checklocksexclude:k.checkpointMu
// +checklocksexclude:k.CheckpointWait.mu
func (k *Kernel) SandboxCPULimit() (quota, period time.Duration, limited bool) {
	if k == nil {
		return -1, 0, false
	}
	bw := bandwidthCountersOf(k).sandboxRoot.Load()
	if bw == nil {
		return -1, 0, false
	}
	return bw.Limit()
}

// SandboxCPUBandwidthStats returns throttling counters for the per-sandbox CPU
// cap on k.
func (k *Kernel) SandboxCPUBandwidthStats() CPUBandwidthStats {
	if k == nil {
		return CPUBandwidthStats{}
	}
	bw := bandwidthCountersOf(k).sandboxRoot.Load()
	if bw == nil {
		return CPUBandwidthStats{}
	}
	return bw.Stats()
}

// ActivateRestoredSandboxCPUBandwidth rebases and activates any saved
// per-sandbox CPU bandwidth cap after state.Load completes.
//
// +checklocksexclude:k.checkpointMu
// +checklocksexclude:k.CheckpointWait.mu
func (k *Kernel) ActivateRestoredSandboxCPUBandwidth(now int64) {
	if k == nil {
		return
	}
	bw := bandwidthCountersOf(k).sandboxRoot.Load()
	if bw != nil {
		bw.ActivateRestored(k, now)
	}
}
