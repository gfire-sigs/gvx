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

package gvx

import (
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// fakeResetClocks simulates a PrimedCalibratedClocks whose GetTime detects a
// host s2idle jump (advancing cycles without advancing CLOCK_MONOTONIC), resets
// calibration, and immediately re-primes on the next Update.
type fakeResetClocks struct {
	mu      sync.Mutex
	cycles  sentrytime.TSCValue
	monoNS  sentrytime.ReferenceNS
	realNS  sentrytime.ReferenceNS
	freq    uint64
	jumped  bool
	resets  atomic.Uint64
	updates atomic.Int64
}

func (f *fakeResetClocks) Update(parked bool) sentrytime.UpdateResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates.Add(1)
	f.jumped = false
	return sentrytime.UpdateResult{
		Monotonic: sentrytime.Parameters{
			BaseCycles: f.cycles,
			BaseRef:    f.monoNS,
			Frequency:  f.freq,
		},
		MonotonicOk: true,
		Realtime: sentrytime.Parameters{
			BaseCycles: f.cycles,
			BaseRef:    f.realNS,
			Frequency:  f.freq,
		},
		RealtimeOk: true,
	}
}

func (f *fakeResetClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jumped {
		f.jumped = false
		f.resets.Add(1)
	}
	if id == sentrytime.Realtime {
		return int64(f.realNS), nil
	}
	return int64(f.monoNS), nil
}

func (f *fakeResetClocks) MonotonicRawEnabled() bool { return false }

func (f *fakeResetClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

func (f *fakeResetClocks) ResetCount() uint64 { return f.resets.Load() }

func TestTimekeeperRefreshesVDSOAfterClockResetAndKeepsMonotonicProgressing(t *testing.T) {
	fd, err := memutil.CreateMemFD("timekeeper-s2idle-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "timekeeper-s2idle-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	paramsRange, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	vdsoParams := kernel.NewVDSOParamPage(mf, paramsRange)

	const freq = 3_000_000_000
	clocks := &fakeResetClocks{
		cycles: 10_000_000,
		monoNS: 5_000_000_000,
		realNS: 1_700_000_000_000_000_000,
		freq:   freq,
	}

	tk := kernel.NewTimekeeper()
	tk.SetClocks(clocks, vdsoParams)
	t.Cleanup(tk.Destroy)

	tBefore, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime before sleep: %v", err)
	}
	updatesBefore := clocks.updates.Load()

	// Simulate 1-hour s2idle jump while updater is active: cycles and realtime
	// jump +1 hour while CLOCK_MONOTONIC pauses.
	clocks.mu.Lock()
	clocks.cycles += sentrytime.TSCValue(uint64(time.Hour/time.Second) * freq)
	clocks.realNS += sentrytime.ReferenceNS(time.Hour.Nanoseconds())
	clocks.jumped = true
	clocks.mu.Unlock()

	tWake, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime on wake: %v", err)
	}
	if tWake-tBefore > int64(10*time.Millisecond) {
		t.Fatalf("monotonic jumped across s2idle: before=%d wake=%d delta=%v",
			tBefore, tWake, time.Duration(tWake-tBefore))
	}
	if clocks.updates.Load() <= updatesBefore {
		t.Fatalf("expected immediate VDSO refresh on reset: updates before=%d after=%d",
			updatesBefore, clocks.updates.Load())
	}

	// Verify monotonicLowerBound was not latched ahead: a normal 10 ms advance
	// must advance GetTime(Monotonic) by 10 ms rather than freezing.
	clocks.mu.Lock()
	clocks.monoNS += sentrytime.ReferenceNS((10 * time.Millisecond).Nanoseconds())
	clocks.cycles += sentrytime.TSCValue(uint64((10 * time.Millisecond).Nanoseconds()) * freq / uint64(time.Second.Nanoseconds()))
	clocks.mu.Unlock()

	tAfter, err := tk.GetTime(sentrytime.Monotonic)
	if err != nil {
		t.Fatalf("GetTime after 10ms: %v", err)
	}
	if got := time.Duration(tAfter - tWake); got != 10*time.Millisecond {
		t.Fatalf("monotonic advance after wake = %v, want 10ms (frozen lower bound?)", got)
	}
}
