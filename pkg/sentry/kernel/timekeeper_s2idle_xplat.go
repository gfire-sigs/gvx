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

// Timekeeper refreshes VDSO parameters after clock resets detected during
// GetTime so post-suspend reads do not wait for the next updater tick.
package kernel

import "time"

type clockResetCounter interface {
	ResetCount() uint64
}

type clockUpdatePreparer interface {
	PrepareUpdate()
	ClearPreparedUpdate()
}

type clockVDSOConfig interface {
	VDSOEnabled() bool
}

func asClockResetCounter(c any) clockResetCounter {
	rc, _ := c.(clockResetCounter)
	return rc
}

func prepareClockUpdate(c any) {
	if prep, ok := c.(clockUpdatePreparer); ok {
		prep.PrepareUpdate()
	}
}

func clearClockUpdate(c any) {
	if prep, ok := c.(clockUpdatePreparer); ok {
		prep.ClearPreparedUpdate()
	}
}

func clockVDSOEnabled(c any) bool {
	if cfg, ok := c.(clockVDSOConfig); ok {
		return cfg.VDSOEnabled()
	}
	return true
}

func (t *Timekeeper) clockResets() uint64 {
	if t.resetCounter != nil {
		return t.resetCounter.ResetCount()
	}
	return 0
}

// recordClockResetsLocked advances lastRefreshResets to resets after writing
// updated parameters to the VDSO page.
//
// +checklocks:t.updateMu
func (t *Timekeeper) recordClockResetsLocked(resets uint64) {
	if resets > t.lastRefreshResets.Load() {
		t.lastRefreshResets.Store(resets)
	}
}

// maybeRefreshAfterClockReset refreshes VDSO parameters when GetTime observes
// an unreflected clock reset. Concurrent GetTime callers wait on updateMu
// until the refresh finishes publishing updated parameters. Pure guest VDSO
// reads before any Sentry entry still wait at most one updateInterval.
func (t *Timekeeper) maybeRefreshAfterClockReset(updateInterval time.Duration) {
	resetsAfter := t.clockResets()
	if resetsAfter <= t.lastRefreshResets.Load() {
		return
	}
	t.updateMu.Lock()
	defer t.updateMu.Unlock()
	state := t.updaterState.Load()
	if state == updaterStopped || t.params == nil || resetsAfter <= t.lastRefreshResets.Load() {
		return
	}
	if state == updaterParked {
		t.update(true)
		return
	}
	if state == updaterActive && t.timer != nil {
		t.timer.Reset(updateInterval)
	}
	t.update(false)
}
