// Copyright 2027 The gVisor Authors.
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

//go:build windows

package whpx

import (
	"errors"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// runBusyGuests runs n threads that never leave the guest without an interrupt. It preempts them in the way of the
// Sentry: each clock tick, when they and one more thread do not fit on the platform. It returns the number of exits of
// each thread.
func runBusyGuests(t *testing.T, p *Platform, n int) []atomic.Int64 {
	t.Helper()
	exits := make([]atomic.Int64, n)
	var wg sync.WaitGroup
	done := make(chan struct{})
	contexts := make([]*Context, n)
	for i := range n {
		c, mm, ac := realGuest(t, p, guestLoopCode)
		contexts[i] = c
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, _, err := c.Switch(nil, mm, ac, -1); !errors.Is(err, platform.ErrContextInterrupt) {
					t.Errorf("a busy guest returned %v", err)
					return
				}
				exits[i].Add(1)
			}
		})
	}
	wg.Go(func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				for _, c := range contexts {
					c.Interrupt()
				}
				return
			case <-tick.C:
			}
			if n+1 > p.ConcurrencyCount() {
				for _, c := range contexts {
					c.Preempt()
				}
			}
		}
	})
	t.Cleanup(func() {
		close(done)
		wg.Wait()
	})
	return exits
}

// More busy threads than host processors take turns, and the processor time of the host marks them as busy.
func TestRealBusyGuestsTakeTurns(t *testing.T) {
	p := newRealPlatform(t)
	exits := runBusyGuests(t, p, 2*runtime.NumCPU())
	busy, waiting := 0, len(exits)
	for begin := time.Now(); (busy < p.busyLimit || waiting > 0) && time.Since(begin) < 10*time.Second; {
		time.Sleep(time.Millisecond)
		p.mu.Lock()
		busy = max(busy, p.busyRunning)
		p.mu.Unlock()
		waiting = 0
		for i := range exits {
			if exits[i].Load() < 5 {
				waiting++
			}
		}
	}
	// A thread that becomes busy can be above the limit until the next clock tick.
	if busy < p.busyLimit {
		t.Errorf("at most %d busy threads had a processor, want at least %d", busy, p.busyLimit)
	}
	if waiting > 0 {
		t.Errorf("%d of %d busy threads do not continue", waiting, len(exits))
	}
}

// A thread that wakes up finishes some system calls soon, while as many busy threads run as the host has processors.
func TestRealBusyGuestsLeaveTimeForSystemCalls(t *testing.T) {
	p := newRealPlatform(t)
	c, mm, ac := realGuest(t, p, guestSyscallCode)
	runBusyGuests(t, p, runtime.NumCPU())
	time.Sleep(200 * time.Millisecond)
	bursts := make([]time.Duration, 101)
	for i := range bursts {
		time.Sleep(3 * time.Millisecond)
		begin := time.Now()
		for calls := 0; calls < 20; {
			sig, _, err := c.Switch(nil, mm, ac, -1)
			if errors.Is(err, platform.ErrContextInterrupt) {
				continue
			}
			if err != nil || sig != nil {
				t.Fatalf("Switch returned %v, %v", sig, err)
			}
			calls++
			setGuestEntry(ac, guestCodeAddr)
		}
		bursts[i] = time.Since(begin)
	}
	slices.Sort(bursts)
	t.Logf("20 system calls: median %v, longest %v, %d processors", bursts[50], bursts[100], p.ConcurrencyCount())
	if bursts[50] > 5*time.Millisecond {
		t.Errorf("20 system calls need %v next to %d busy threads", bursts[50], runtime.NumCPU())
	}
}
