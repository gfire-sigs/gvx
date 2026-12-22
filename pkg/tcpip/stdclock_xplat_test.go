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

package tcpip

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
)

func newTestHostClock(t *testing.T) *hostClock {
	t.Helper()
	hc, ok := NewHostClock().(*hostClock)
	if !ok {
		t.Fatalf("NewHostClock returned %T, want *hostClock", hc)
	}
	return hc
}

func waitChan(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", label)
	}
}

func assertChanQuiet(t *testing.T, ch <-chan struct{}, d time.Duration, label string) {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
		t.Fatalf("%s fired unexpectedly while paused", label)
	case <-timer.C:
	}
}

func TestHostClockPauseDrainsActiveCallbackWithoutDeadlock(t *testing.T) {
	hc := newTestHostClock(t)

	started := make(chan struct{})
	release := make(chan struct{})
	resetFired := make(chan struct{}, 1)
	nestedFired := make(chan struct{}, 1)
	stoppedFired := make(chan struct{}, 1)

	toStop := hc.AfterFunc(time.Hour, func() { stoppedFired <- struct{}{} })
	toReset := hc.AfterFunc(time.Hour, func() { resetFired <- struct{}{} })
	hc.AfterFunc(0, func() {
		close(started)
		<-release
		// Exercise Stop, Reset, and AfterFunc while Pause waits for active == 0.
		if !toStop.Stop() {
			t.Errorf("toStop.Stop() = false, want true")
		}
		toReset.Reset(time.Millisecond)
		hc.AfterFunc(0, func() { nestedFired <- struct{}{} })
	})

	waitChan(t, started, "active callback start")

	pauseDone := make(chan struct{})
	go func() {
		hc.Pause()
		close(pauseDone)
	}()

	assertChanQuiet(t, pauseDone, 25*time.Millisecond, "Pause before active callback completes")

	close(release)
	waitChan(t, pauseDone, "Pause after active callback completes")

	assertChanQuiet(t, resetFired, 30*time.Millisecond, "reset timer")
	assertChanQuiet(t, nestedFired, 30*time.Millisecond, "nested AfterFunc timer")

	hc.Resume()
	waitChan(t, resetFired, "reset timer after Resume")
	waitChan(t, nestedFired, "nested AfterFunc timer after Resume")
	assertChanQuiet(t, stoppedFired, 20*time.Millisecond, "stopped timer after Resume")
}

func TestHostClockPauseParksAndResumesTimers(t *testing.T) {
	hc := newTestHostClock(t)

	preFired := make(chan struct{}, 1)
	parkedZeroFired := make(chan struct{}, 1)
	canceledFired := make(chan struct{}, 1)

	var (
		inPause     atomic.Bool
		preFiredBad atomic.Bool
	)
	pre := hc.AfterFunc(80*time.Millisecond, func() {
		if inPause.Load() {
			preFiredBad.Store(true)
		}
		select {
		case preFired <- struct{}{}:
		default:
		}
	})
	defer pre.Stop()
	canceled := hc.AfterFunc(time.Hour, func() { canceledFired <- struct{}{} })

	hc.Pause()
	inPause.Store(true)
	if !canceled.Stop() {
		t.Fatal("first Stop() while paused = false, want true")
	}
	if canceled.Stop() {
		t.Fatal("second Stop() while paused = true, want false")
	}

	parkedZero := hc.AfterFunc(0, func() { parkedZeroFired <- struct{}{} })
	defer parkedZero.Stop()

	assertChanQuiet(t, parkedZeroFired, 30*time.Millisecond, "zero-delay timer armed during Pause")
	// Hold pause past pre's original 80ms deadline so unparked timers fail.
	time.Sleep(150 * time.Millisecond)
	if preFiredBad.Load() {
		t.Fatal("pre-armed timer fired while clock was paused")
	}

	inPause.Store(false)
	hc.Resume()
	waitChan(t, parkedZeroFired, "parked zero-delay timer after Resume")
	waitChan(t, preFired, "pre-armed timer after Resume")
	assertChanQuiet(t, canceledFired, 25*time.Millisecond, "canceled timer after Resume")
}

func TestHostClockPauseFreezesNowMonotonic(t *testing.T) {
	hc := newTestHostClock(t)
	time.Sleep(10 * time.Millisecond)

	hc.Pause()
	frozen := hc.NowMonotonic()
	time.Sleep(80 * time.Millisecond)
	later := hc.NowMonotonic()
	if later != frozen {
		t.Fatalf("NowMonotonic advanced during Pause: got %v, want %v", later, frozen)
	}

	var buf bytes.Buffer
	var saved Clock = hc
	if _, err := state.Save(context.Background(), &buf, &saved); err != nil {
		t.Fatalf("state.Save(paused hostClock): %v", err)
	}
	loadStart := time.Now()
	var restored Clock
	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load(paused hostClock): %v", err)
	}
	restoredNow := restored.NowMonotonic()
	loadWindow := time.Since(loadStart)
	if restoredNow.Before(frozen) {
		t.Fatalf("restored NowMonotonic went backward: %v < %v", restoredNow, frozen)
	}
	if jump := restoredNow.Sub(frozen); jump > loadWindow+25*time.Millisecond {
		t.Fatalf("restored NowMonotonic jumped by %v past frozen time (load window %v)", jump, loadWindow)
	}

	resumeStart := time.Now()
	hc.Resume()
	afterResume := hc.NowMonotonic()
	resumeWindow := time.Since(resumeStart)
	if afterResume.Before(frozen) {
		t.Fatalf("NowMonotonic went backward on Resume: %v < %v", afterResume, frozen)
	}
	if jump := afterResume.Sub(frozen); jump > resumeWindow+25*time.Millisecond {
		t.Fatalf("NowMonotonic jumped by %v on Resume (resume window %v)", jump, resumeWindow)
	}
	time.Sleep(15 * time.Millisecond)
	if ticked := hc.NowMonotonic(); !ticked.After(afterResume) {
		t.Fatalf("NowMonotonic did not resume ticking: %v <= %v", ticked, afterResume)
	}
}

func TestHostClockResetSuppressesEarlierDeadline(t *testing.T) {
	hc := newTestHostClock(t)

	var fires atomic.Int64
	fired := make(chan struct{}, 4)
	tm := hc.AfterFunc(100*time.Millisecond, func() {
		fires.Add(1)
		fired <- struct{}{}
	})
	defer tm.Stop()

	// Repeatedly pushing the deadline forward must prevent early firings.
	for range 5 {
		time.Sleep(15 * time.Millisecond)
		tm.Reset(120 * time.Millisecond)
	}
	if got := fires.Load(); got != 0 {
		t.Fatalf("timer fired %d times before final Reset deadline, want 0", got)
	}

	tm.Reset(10 * time.Millisecond)
	waitChan(t, fired, "final Reset timer fire")
	assertChanQuiet(t, fired, 80*time.Millisecond, "spurious duplicate fire after Reset")
	if got := fires.Load(); got != 1 {
		t.Fatalf("timer fired %d times total, want 1", got)
	}
}

func TestHostClockPauseRefcounted(t *testing.T) {
	hc := newTestHostClock(t)

	// Extra Resume on an unpaused clock must be a safe no-op.
	hc.Resume()

	fired := make(chan struct{}, 1)
	hc.Pause()
	hc.Pause()
	tm := hc.AfterFunc(0, func() { fired <- struct{}{} })
	defer tm.Stop()

	hc.Resume()
	assertChanQuiet(t, fired, 30*time.Millisecond, "timer while outer Pause still held")

	hc.Resume()
	waitChan(t, fired, "timer after final Resume")
}

func TestHostClockPauseConcurrentStress(t *testing.T) {
	hc := newTestHostClock(t)

	var (
		wg         sync.WaitGroup
		stop       atomic.Bool
		pausedNow  atomic.Bool
		badFires   atomic.Int64
		totalFires atomic.Int64
		regressed  atomic.Bool
	)

	wg.Go(func() {
		prev := hc.NowMonotonic()
		for !stop.Load() {
			cur := hc.NowMonotonic()
			if cur.Before(prev) {
				regressed.Store(true)
			}
			prev = cur
		}
	})

	const (
		workers      = 4
		slotsPerWork = 4
	)
	for range workers {
		wg.Go(func() {
			var slots [slotsPerWork]Timer
			cb := func() {
				totalFires.Add(1)
				if pausedNow.Load() {
					badFires.Add(1)
				}
			}
			for i := 0; !stop.Load(); i++ {
				idx := i % slotsPerWork
				if slots[idx] == nil || i%7 == 0 {
					if slots[idx] != nil {
						slots[idx].Stop()
					}
					slots[idx] = hc.AfterFunc(100*time.Microsecond, cb)
				} else {
					slots[idx].Reset(100 * time.Microsecond)
				}
				if i%3 == 0 {
					slots[idx].Stop()
				}
				time.Sleep(250 * time.Microsecond)
			}
			for _, tm := range slots {
				if tm != nil {
					tm.Stop()
				}
			}
		})
	}

	for range 20 {
		time.Sleep(3 * time.Millisecond)
		hc.Pause()
		pausedNow.Store(true)
		time.Sleep(2 * time.Millisecond)
		pausedNow.Store(false)
		hc.Resume()
	}

	stop.Store(true)
	wg.Wait()
	// Drain any straggler timers before asserting so none outlive the test.
	hc.Pause()
	if got := badFires.Load(); got != 0 {
		t.Fatalf("observed %d timer callbacks running during paused windows, want 0", got)
	}
	if got := totalFires.Load(); got == 0 {
		t.Fatal("expected at least one timer callback to fire during unpaused windows")
	}
	if regressed.Load() {
		t.Fatal("NowMonotonic moved backward across concurrent Pause/Resume transitions")
	}
}
