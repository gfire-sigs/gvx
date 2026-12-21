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

type clockResetCounter interface {
	ResetCount() uint64
}

func clockResets(c any) uint64 {
	if rc, ok := c.(clockResetCounter); ok {
		return rc.ResetCount()
	}
	return 0
}

// recordClockResetsLocked records the clock's current reset count after a VDSO
// parameter update.
//
// +checklocks:t.updateMu
func (t *Timekeeper) recordClockResetsLocked() {
	t.lastRefreshResets = clockResets(t.clocks)
}

// maybeRefreshAfterClockReset immediately refreshes VDSO parameters when a
// GetTime call detected a clock divergence (for example after Linux s2idle
// suspend), so guest VDSO reads do not keep using stale pre-sleep parameters
// until the next 1 Hz updater tick.
func (t *Timekeeper) maybeRefreshAfterClockReset(resetsBefore uint64, updateInterval time.Duration) {
	resetsAfter := clockResets(t.clocks)
	if resetsAfter == resetsBefore {
		return
	}
	t.updateMu.Lock()
	defer t.updateMu.Unlock()
	if t.updaterState.Load() == updaterStopped || t.params == nil || resetsAfter <= t.lastRefreshResets {
		return
	}
	if t.timer != nil {
		t.timer.Reset(updateInterval)
	}
	t.update(false)
}
