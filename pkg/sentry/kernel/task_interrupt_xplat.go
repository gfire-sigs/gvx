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

import "z.gfire.dev/gvx/pkg/abi/linux"

// ClearSpuriousInterrupt clears a pending interrupt on t when no signal, stop,
// freeze, kill, exit, or CPU-bandwidth throttle requires t to leave a blocking
// wait. Callers invoke this only after draining a synthetic wakeup source (such
// as io_uring task work) that called t.Interrupt.
//
// Preconditions: The caller must run on t's task goroutine.
func (t *Task) ClearSpuriousInterrupt() {
	t.assertTaskGoroutine()
	if !t.interrupted() {
		return
	}
	// Clear t.interruptChan before inspecting kernel interrupt conditions.
	// Every kernel interrupt producer publishes its condition before calling
	// t.interrupt, so this store-load order never drops a concurrent signal,
	// stop, freeze, kill, or throttle wakeup.
	t.unsetInterrupted()
	if t.hasPendingRealInterrupt() {
		t.interruptSelf()
	}
}

func (t *Task) hasPendingRealInterrupt() bool {
	if t.StopRequested() || t.ExitState() != TaskExitNone || t.killed() || t.taskWorkCount.Load() > 0 {
		return true
	}
	if t.k != nil && t.isSelfCPUBandwidthThrottled() {
		return true
	}
	if t.tg == nil || t.tg.signalHandlers == nil {
		return false
	}
	t.tg.signalHandlers.mu.Lock()
	defer t.tg.signalHandlers.mu.Unlock()
	if t.stop != nil || t.tg.groupContNotify || t.groupStopPending || t.trapStopPending || t.trapNotifyPending || t.freezeOrdered {
		return true
	}
	mask := linux.SignalSet(t.signalMask.Load())
	pending := linux.SignalSet(t.pendingSignals.pendingSet.Load() | t.tg.pendingSignals.pendingSet.Load())
	return pending&^mask != 0
}

// isSelfCPUBandwidthThrottled reports whether t itself is subject to an active
// CPU bandwidth throttle (either the sandbox root budget or t's own cgroup
// chain), rather than an unrelated cgroup elsewhere in the same Kernel.
func (t *Task) isSelfCPUBandwidthThrottled() bool {
	if !t.cpuBandwidthThrottled() {
		return false
	}
	if rootBW := t.bandwidthCounters().sandboxRoot.Load(); rootBW != nil && rootBW.Throttled() {
		return true
	}
	if bw := t.cpuBandwidth(); bw != nil && bw.Throttled() {
		return true
	}
	return false
}
