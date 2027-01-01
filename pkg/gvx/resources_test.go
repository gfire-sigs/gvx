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
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
)

func TestParseMemory(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"512m", 512 << 20},
		{"512M", 512 << 20},
		{"512MB", 512 << 20},
		{"1g", 1 << 30},
		{"1.5g", 3 << 29},
		{"8192k", 8 << 20},
		{"6291456", 6 << 20},
		{"6291456b", 6 << 20},
		{"1t", 1 << 40},
		{"0", 0},
		{"0m", 0},
		{"0.0", 0},
		{"0.", 0},
		{".0", 0},
		{"0B", 0},
		{"0.0b", 0},
		{"0.00m", 0},
		{" 64m ", 64 << 20},
	} {
		got, err := ParseMemory(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseMemory(%q) = (%d, %v), want %d", tc.in, got, err, tc.want)
		}
	}
}

func TestParseMemoryRejectsBadSizes(t *testing.T) {
	for _, in := range []string{"", "m", "abc", "-1m", "1x", "1.2.3m", "5m", "6291455", "9999999999t", "nan", "inf"} {
		if got, err := ParseMemory(in); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ParseMemory(%q) = (%d, %v), want an ErrInvalidConfig error", in, got, err)
		}
	}
}

func TestParseMemoryRejectsNonZeroBelowOneByte(t *testing.T) {
	cases := []string{
		"0.5b",
		"0.5",
		"0.9b",
		".5",
		".5b",
		" 0.5B ",
		"0.0005k",
		"0.0005kb",
		"0.0000005m",
		"0.0000005mb",
		"0.0000000005g",
		"0.0000000005gb",
		"0.0000000000005t",
		"0.0000000000005tb",
		"0." + strings.Repeat("0", 323) + "2",
		"0." + strings.Repeat("0", 324) + "1",
		"0." + strings.Repeat("0", 324) + "1b",
		"0." + strings.Repeat("0", 324) + "1m",
	}
	for _, in := range cases {
		got, err := ParseMemory(in)
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ParseMemory(%q) = (%d, %v), want an ErrInvalidConfig error", in, got, err)
		}
		if got != 0 {
			t.Errorf("ParseMemory(%q) = %d on the error path, want 0", in, got)
		}
	}
}

func TestParseCPUs(t *testing.T) {
	for _, tc := range []struct {
		in   string
		host int
		want int64
	}{
		{"1", 4, 1000},
		{"1.5", 4, 1500},
		{"0.25", 4, 250},
		{"0.001", 4, 1},
		{"4", 4, 4000},
		{"0", 4, 0},
		{"1", math.MaxInt, 1000},
	} {
		got, err := ParseCPUs(tc.in, tc.host)
		if err != nil || got != tc.want {
			t.Errorf("ParseCPUs(%q, %d) = (%d, %v), want %d", tc.in, tc.host, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		in   string
		host int
	}{
		{"", 4}, {"x", 4}, {"-1", 4}, {"-0", 4}, {"-0.0", 4},
		{"4.001", 4}, {"0.0004", 4}, {"0.0005", 4}, {"nan", 4},
		{"1e17", 4}, {"1e308", 4}, {"1", 0}, {"1", -1},
		{"1e16", math.MaxInt},
		{"9223372036854776", math.MaxInt64 / 1000},
	} {
		if got, err := ParseCPUs(tc.in, tc.host); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ParseCPUs(%q, %d) = (%d, %v), want an ErrInvalidConfig error", tc.in, tc.host, got, err)
		}
	}
}

func TestGuestCPUs(t *testing.T) {
	for _, tc := range []struct {
		quota int64
		host  int
		want  int
	}{
		{0, 8, 8},
		{1, 8, 1},
		{1000, 8, 1},
		{1001, 8, 2},
		{2500, 8, 3},
		{8000, 8, 8},
		{9000, 8, 8},
		{500, 0, 1},
	} {
		if got := guestCPUs(tc.quota, tc.host); got != tc.want {
			t.Errorf("guestCPUs(%d, %d) = %d, want %d", tc.quota, tc.host, got, tc.want)
		}
	}
}

func TestMemoryGuardKillsWhenUseCrossesLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var use atomic.Uint64
		var kills atomic.Int32
		g := memoryGuard{
			limit:    100,
			used:     use.Load,
			interval: 10 * time.Millisecond,
			kill:     func() { kills.Add(1) },
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan bool, 1)
		go func() { result <- g.run(ctx) }()

		use.Store(100) // The limit itself is allowed.
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if got := kills.Load(); got != 0 {
			t.Fatalf("kill called %d times while the use equals the limit, want 0", got)
		}
		use.Store(101)
		if exceeded := <-result; !exceeded {
			t.Fatalf("run returned false, want true after the use passed the limit")
		}
		if got := kills.Load(); got != 1 {
			t.Errorf("kill called %d times, want exactly 1", got)
		}
	})
}

func TestMemoryGuardStopsWhenContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := memoryGuard{limit: 100, used: func() uint64 { return 1 }, interval: time.Millisecond, kill: func() { t.Error("kill called") }}
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan bool, 1)
		go func() { result <- g.run(ctx) }()
		time.Sleep(10 * time.Millisecond)
		cancel()
		if exceeded := <-result; exceeded {
			t.Fatalf("run returned true for a guest below the limit")
		}
	})
}

func TestMemoryGuardParksWhileKernelIsIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var scans, flushes atomic.Int32
		var use atomic.Uint64
		activityCh := make(chan struct{})
		var idle atomic.Bool
		idle.Store(true)

		g := memoryGuard{
			limit: 100,
			used: func() uint64 {
				scans.Add(1)
				return use.Load()
			},
			flushScan: func() {
				flushes.Add(1)
			},
			idleActivity: func() (<-chan struct{}, bool) {
				if idle.Load() {
					return activityCh, true
				}
				return nil, false
			},
			interval: 10 * time.Millisecond,
			kill:     func() {},
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan bool, 1)
		go func() { result <- g.run(ctx) }()

		// One post-idle scan runs at 10ms, then the guard parks on activityCh.
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		if got := scans.Load(); got != 1 {
			t.Fatalf("scans during 500ms of idle = %d, want 1", got)
		}
		if got := flushes.Load(); got != 1 {
			t.Fatalf("flushes during 500ms of idle = %d, want 1", got)
		}

		// Waking the kernel resumes periodic scans and catches an over-limit allocation.
		idle.Store(false)
		use.Store(101)
		close(activityCh)
		if exceeded := <-result; !exceeded {
			t.Fatalf("run returned false after activity resumed over limit, want true")
		}
	})
}

// boundedGuard is a memoryGuard with a limit of 100, a maxUsed below it, and
// a refresh that copies committed to accounted unless throttled is set.
type boundedGuard struct {
	memoryGuard
	bound, committed, accounted atomic.Uint64
	attempts, refreshes, scans  atomic.Int32
	throttled                   atomic.Bool
	refreshNS                   atomic.Int64
	wake                        chan struct{}
	mu                          sync.Mutex
	idleCh                      chan struct{} // nil while a task runs
}

func newBoundedGuard() *boundedGuard {
	b := &boundedGuard{wake: make(chan struct{}, 1)}
	b.bound.Store(100) // The limit itself is allowed.
	b.refreshNS.Store(int64(500 * time.Millisecond))
	b.memoryGuard = memoryGuard{
		limit:   100,
		maxUsed: b.bound.Load,
		used: func() uint64 {
			b.scans.Add(1)
			b.accounted.Store(b.committed.Load())
			return b.accounted.Load()
		},
		refresh: func() (uint64, bool) {
			b.attempts.Add(1)
			if b.throttled.Load() {
				return 0, false
			}
			b.refreshes.Add(1)
			b.accounted.Store(b.committed.Load())
			return b.accounted.Load(), true
		},
		refreshInterval: func() time.Duration { return time.Duration(b.refreshNS.Load()) },
		idleActivity: func() (<-chan struct{}, bool) {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.idleCh, b.idleCh != nil
		},
		interval: 5 * time.Millisecond,
		wakeCh:   b.wake,
		kill:     func() {},
	}
	return b
}

func (b *boundedGuard) setIdle(idle bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !idle {
		close(b.idleCh)
		b.idleCh = nil
		return
	}
	b.idleCh = make(chan struct{})
}

func (b *boundedGuard) start(t *testing.T) <-chan bool {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	result := make(chan bool, 1)
	go func() { result <- b.run(ctx) }()
	return result
}

func after(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestMemoryGuardChecksRefreshBeforeParking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.setIdle(true)
		b.maxUsed = func() uint64 {
			bound := b.bound.Load()
			b.committed.Store(101) // A worker allocates without waking a task.
			return bound
		}
		result := b.start(t)
		after(10 * time.Millisecond)
		select {
		case exceeded := <-result:
			if !exceeded {
				t.Fatal("guard exited without reporting the overrun")
			}
		default:
			t.Fatal("guard parked after accounting for an overrun")
		}
	})
}

func TestMemoryGuardSkipsScansWhileTheBoundIsBelowTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		result := b.start(t)

		// Refreshes run at 5 ms, 505 ms, and 1005 ms.
		after(1200 * time.Millisecond)
		if r, s := b.refreshes.Load(), b.scans.Load(); r != 3 || s != 0 {
			t.Fatalf("after 1.2s below the bound: %d refreshes and %d scans, want 3 and 0", r, s)
		}

		// A bound above the limit restores the scan at each interval.
		b.bound.Store(101)
		after(50 * time.Millisecond)
		if got := b.scans.Load(); got < 9 {
			t.Fatalf("scans after the bound passed the limit = %d, want at least 9", got)
		}
		b.committed.Store(101)
		start := time.Now()
		if exceeded := <-result; !exceeded {
			t.Fatalf("run returned false, want true after the use passed the limit")
		}
		if d := time.Since(start); d > 5*time.Millisecond {
			t.Errorf("kill came %v after the use passed the limit, want at most 5ms", d)
		}
	})
}

// TestMemoryGuardLimitsTheCostOfTheBound checks that a slow bound, as many
// small allocations cause, does not run at every poll.
func TestMemoryGuardLimitsTheCostOfTheBound(t *testing.T) {
	for _, tc := range []struct {
		bound uint64
		cost  time.Duration
		run   time.Duration
		want  int64
	}{
		// The first call starts after 1 ms. Each other one starts 45 ms later.
		{100, 5 * time.Millisecond, 200 * time.Millisecond, 5},
		{101, 5 * time.Millisecond, 200 * time.Millisecond, 5}, // Above the limit, the guard also scans.
		// Each other one starts 1.1 s later, not 9 s.
		{100, time.Second, 5 * time.Second, 5},
	} {
		synctest.Test(t, func(t *testing.T) {
			b := newBoundedGuard()
			var calls atomic.Int64
			b.interval = time.Millisecond
			b.maxUsed = func() uint64 {
				calls.Add(1)
				ctx, cancel := context.WithTimeout(t.Context(), tc.cost)
				defer cancel()
				<-ctx.Done()
				return tc.bound
			}
			b.start(t)
			after(tc.run)
			if got := calls.Load(); got != tc.want {
				t.Errorf("bound %d, cost %v: %d calls in %v, want %d", tc.bound, tc.cost, got, tc.run, tc.want)
			}
		})
	}
}

// A task can allocate and then sleep between the two readings. The guard must
// read the bound after the idle state, or it parks with a guest over the limit.
func TestMemoryGuardReadsTheBoundAfterTheIdleState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.refreshNS.Store(int64(time.Hour))
		var polls atomic.Int32
		activityCh := make(chan struct{})
		b.idleActivity = func() (<-chan struct{}, bool) {
			if polls.Add(1) < 3 {
				return nil, false
			}
			b.bound.Store(200)
			b.committed.Store(200)
			return activityCh, true
		}
		result := b.start(t)
		after(time.Second)
		select {
		case exceeded := <-result:
			if !exceeded {
				t.Fatal("run returned false, want true")
			}
		default:
			t.Fatal("run parked with a guest over the limit")
		}
	})
}

// A page that commits right after a refresh, just before a long sleep, must
// still reach the accounting, and then the guard must stop polling.
func TestMemoryGuardRefreshesOnceMoreBeforeItParks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.start(t)
		after(12 * time.Millisecond) // The first refresh ran at 5 ms.
		b.committed.Store(40)
		b.setIdle(true)
		after(400 * time.Millisecond)
		if got := b.accounted.Load(); got != 0 {
			t.Fatalf("accounted = %d before the refresh deadline, want 0", got)
		}
		after(100 * time.Millisecond)
		if got := b.accounted.Load(); got != 40 {
			t.Fatalf("accounted = %d after the refresh deadline, want 40", got)
		}
		n := b.attempts.Load()
		after(time.Hour)
		if got := b.attempts.Load(); got != n {
			t.Fatalf("the parked guard refreshed %d more times, want 0", got-n)
		}
		b.setIdle(false)
		after(20 * time.Millisecond)
		if got := b.attempts.Load(); got != n+1 {
			t.Fatalf("refreshes after the guest woke = %d, want 1", got-n)
		}
	})
}

// A throttled refresh must not count: the guard retries it, and it does not
// park without a time limit before one succeeds.
func TestMemoryGuardRetriesAThrottledRefresh(t *testing.T) {
	for _, idle := range []bool{false, true} {
		t.Run(fmt.Sprintf("idle=%t", idle), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBoundedGuard()
				b.throttled.Store(true)
				b.committed.Store(40)
				if idle {
					b.setIdle(true)
				}
				b.start(t)
				after(52 * time.Millisecond)
				if a, r := b.attempts.Load(), b.refreshes.Load(); a < 8 || r != 0 {
					t.Fatalf("while throttled: %d attempts and %d refreshes, want at least 8 and 0", a, r)
				}
				b.throttled.Store(false)
				after(10 * time.Millisecond)
				if a, r := b.accounted.Load(), b.refreshes.Load(); a != 40 || r != 1 {
					t.Fatalf("after the throttle: accounted %d with %d refreshes, want 40 with 1", a, r)
				}
			})
		})
	}
}

func TestMemoryGuardRefreshBeforeLongPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.interval = 10 * time.Second
		b.refreshNS.Store(int64(100 * time.Millisecond))
		b.start(t)
		after(110 * time.Millisecond)
		b.committed.Store(63)
		after(100 * time.Millisecond)
		if got := b.accounted.Load(); got != 63 {
			t.Fatalf("accounted after two refresh intervals = %d, want 63", got)
		}
	})
}

func TestMemoryGuardBriefIdleKeepsRefreshDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.interval = 90 * time.Millisecond
		b.refreshNS.Store(int64(100 * time.Millisecond))
		b.start(t)
		after(91 * time.Millisecond)
		b.committed.Store(63)
		b.setIdle(true)
		after(98 * time.Millisecond)
		b.setIdle(false)
		after(2 * time.Millisecond)
		if got := b.accounted.Load(); got != 63 {
			t.Fatalf("accounted after waking just before refresh = %d, want 63", got)
		}
	})
}

func TestMemoryGuardRefreshAfterRaisingParkedLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		var limit atomic.Uint64
		limit.Store(50)
		b.limitFn = limit.Load
		b.interval = 10 * time.Second
		b.refreshNS.Store(int64(100 * time.Millisecond))
		b.setIdle(true)
		b.start(t)
		after(150 * time.Millisecond)
		limit.Store(200)
		b.wake <- struct{}{}
		synctest.Wait()
		b.setIdle(false)
		b.committed.Store(65)
		after(110 * time.Millisecond)
		if got := b.accounted.Load(); got != 65 {
			t.Fatalf("accounted after raising parked limit = %d, want 65", got)
		}
	})
}

func TestMemoryGuardFollowsALiveRefreshInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		b.start(t)
		set := func(d time.Duration) {
			b.refreshNS.Store(int64(d))
			b.wake <- struct{}{}
			after(12 * time.Millisecond)
			b.refreshes.Store(0)
		}
		after(7 * time.Millisecond)
		set(100 * time.Millisecond)
		after(time.Second)
		if got := b.refreshes.Load(); got < 9 || got > 10 {
			t.Errorf("refreshes in 1s at 100ms = %d, want 9 or 10", got)
		}
		set(2 * time.Second)
		after(1500 * time.Millisecond)
		if got := b.refreshes.Load(); got != 0 {
			t.Errorf("refreshes in 1.5s at 2s = %d, want 0", got)
		}
		// A shorter interval must also reach a guard that waits on an idle guest.
		b.setIdle(true)
		after(12 * time.Millisecond)
		b.committed.Store(60)
		b.refreshNS.Store(int64(20 * time.Millisecond))
		b.wake <- struct{}{}
		after(50 * time.Millisecond)
		if got := b.refreshes.Load(); got != 1 {
			t.Errorf("refreshes of an idle guest after a shorter interval = %d, want 1", got)
		}
	})
}

// A lower limit must reach a guard that waits on an idle guest.
func TestMemoryGuardChecksALowerLimitWhileParked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBoundedGuard()
		var lim atomic.Uint64
		lim.Store(100)
		b.limitFn = lim.Load
		b.committed.Store(80)
		b.setIdle(true)
		result := b.start(t)
		after(time.Minute)
		lim.Store(50)
		b.wake <- struct{}{}
		after(time.Millisecond) // Less than the poll interval.
		select {
		case exceeded := <-result:
			if !exceeded {
				t.Fatal("run returned false, want true")
			}
		default:
			t.Fatal("the parked guard ignored the lower limit")
		}
	})
}

// A live update of the tuning must reach the refresh interval of a sandbox
// that has an explicit memory limit.
func TestResourceUpdateChangesTheRefreshInterval(t *testing.T) {
	s := &Sandbox{liveMemoryWake: make(chan struct{}, 1)}
	s.liveMemoryBytes.Store(1 << 30)
	for _, want := range []time.Duration{100 * time.Millisecond, 2 * time.Second} {
		req := control.ResourceUpdateRequest{Tuning: map[string]string{"memory.guard.host_poll_interval": want.String()}}
		if err := s.applyResourceUpdate(nil, req, false); err != nil {
			t.Fatalf("applyResourceUpdate(%v): %v", want, err)
		}
		if got := time.Duration(s.liveMemoryRefreshNS.Load()); got != want {
			t.Errorf("refresh interval = %v, want %v", got, want)
		}
		if got := time.Duration(s.liveMemoryIntNS.Load()); got != 5*time.Millisecond {
			t.Errorf("poll interval = %v, want 5ms", got)
		}
		select {
		case <-s.liveMemoryWake:
		default:
			t.Error("the update did not wake the guard")
		}
	}
}

func TestStoreMemoryIntervalsFollowsTheTuning(t *testing.T) {
	var s Sandbox
	for _, want := range []time.Duration{100 * time.Millisecond, 2 * time.Second} {
		v, err := (tuning.Values{}).Set("memory.guard.host_poll_interval", want.String())
		if err != nil {
			t.Fatalf("Set: %v", err)
		}
		_, interval := effectiveMemoryLimit(1<<30, 64<<30, v)
		s.storeMemoryIntervals(interval, v)
		if got := time.Duration(s.liveMemoryRefreshNS.Load()); got != want {
			t.Errorf("refresh interval = %v, want %v", got, want)
		}
		if got := time.Duration(s.liveMemoryIntNS.Load()); got != 5*time.Millisecond {
			t.Errorf("poll interval with an explicit limit = %v, want 5ms", got)
		}
	}
}

func TestMemoryGuardDefersFlushAcrossTransientIdleBounces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flushes, killed atomic.Int32
		var use atomic.Uint64
		var mu sync.Mutex
		activityCh := make(chan struct{})

		g := memoryGuard{
			limit: 100,
			used: func() uint64 {
				return use.Load()
			},
			flushScan: func() {
				flushes.Add(1)
				use.Store(101)
			},
			flushDelay: func() time.Duration {
				return 200 * time.Millisecond
			},
			idleActivity: func() (<-chan struct{}, bool) {
				mu.Lock()
				ch := activityCh
				mu.Unlock()
				return ch, true
			},
			interval: 5 * time.Millisecond,
			kill: func() {
				killed.Add(1)
			},
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan bool, 1)
		go func() { result <- g.run(ctx) }()

		// Repeated transient idle/wake cycles shorter than flushDelay (200ms)
		// must never invoke flushScan and bypass commitScanIntervalRatio.
		for range 20 {
			time.Sleep(15 * time.Millisecond)
			synctest.Wait()
			mu.Lock()
			old := activityCh
			activityCh = make(chan struct{})
			mu.Unlock()
			close(old)
		}
		if got := flushes.Load(); got != 0 {
			t.Fatalf("flushes during transient idle bounces = %d, want 0", got)
		}

		// Once the guest stays continuously idle through flushDelay, the guard
		// performs the deferred flush scan and enforces the memory limit.
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if exceeded := <-result; !exceeded {
			t.Fatalf("run returned false after sustained idle over limit, want true")
		}
		if got := flushes.Load(); got != 1 {
			t.Fatalf("flushes after sustained idle = %d, want 1", got)
		}
		if got := killed.Load(); got != 1 {
			t.Fatalf("kill count = %d, want 1", got)
		}
	})
}

func TestMemoryGuardWakeDuringDeferredFlush(t *testing.T) {
	t.Run("disable_limit_skips_flush", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var flushes, killed atomic.Int32
			var lim, usedVal atomic.Uint64
			lim.Store(100)
			usedVal.Store(50)
			wakeCh := make(chan struct{}, 1)
			activityCh := make(chan struct{})

			g := memoryGuard{
				limitFn: lim.Load,
				wakeCh:  wakeCh,
				used:    usedVal.Load,
				flushScan: func() {
					flushes.Add(1)
				},
				flushDelay: func() time.Duration {
					return 200 * time.Millisecond
				},
				idleActivity: func() (<-chan struct{}, bool) {
					return activityCh, true
				},
				interval: 5 * time.Millisecond,
				kill: func() {
					killed.Add(1)
				},
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan bool, 1)
			go func() { result <- g.run(ctx) }()

			// Wait until the guard has entered the deferred flush wait.
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()

			// Clearing the limit to 0 during deferFlush skips flushScan and parks.
			usedVal.Store(200)
			lim.Store(0)
			wakeCh <- struct{}{}
			time.Sleep(300 * time.Millisecond)
			synctest.Wait()
			if got := flushes.Load(); got != 0 {
				t.Fatalf("flushes after clearing limit to 0 = %d, want 0", got)
			}
			if got := killed.Load(); got != 0 {
				t.Fatalf("kills after clearing limit to 0 = %d, want 0", got)
			}
			cancel()
			if exceeded := <-result; exceeded {
				t.Fatal("run returned true after limit cleared to 0")
			}
		})
	})

	t.Run("lower_limit_flushes_and_kills", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var flushes, killed atomic.Int32
			var lim, usedVal atomic.Uint64
			lim.Store(100)
			usedVal.Store(80)
			wakeCh := make(chan struct{}, 1)
			activityCh := make(chan struct{})

			g := memoryGuard{
				limitFn: lim.Load,
				wakeCh:  wakeCh,
				used:    usedVal.Load,
				flushScan: func() {
					flushes.Add(1)
					usedVal.Store(85)
				},
				flushDelay: func() time.Duration {
					return 200 * time.Millisecond
				},
				idleActivity: func() (<-chan struct{}, bool) {
					return activityCh, true
				},
				interval: 5 * time.Millisecond,
				kill: func() {
					killed.Add(1)
				},
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan bool, 1)
			go func() { result <- g.run(ctx) }()

			// Wait until the guard is parked in deferFlush.
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()

			// Lowering the limit below current usage triggers an immediate flushScan and kill.
			lim.Store(80)
			wakeCh <- struct{}{}
			if exceeded := <-result; !exceeded {
				t.Fatal("run returned false after lowering limit below usage")
			}
			if got := flushes.Load(); got != 1 {
				t.Fatalf("flushes after lowering limit = %d, want 1", got)
			}
			if got := killed.Load(); got != 1 {
				t.Fatalf("kills after lowering limit = %d, want 1", got)
			}
		})
	})
}
