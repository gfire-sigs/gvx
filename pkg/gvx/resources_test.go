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
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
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
