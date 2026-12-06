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

//go:build darwin

package hvf

import (
	"math"
	"testing"
	"time"
)

func TestCounterAssemblyAndSpinTicks(t *testing.T) {
	freq := readCounterFreq()
	if freq == 0 {
		t.Fatal("readCounterFreq() = 0, want > 0")
	}
	t0 := readSystemCounter()
	cpuYield()
	time.Sleep(time.Millisecond)
	t1 := readSystemCounter()
	if t1 <= t0 {
		t.Fatalf("readSystemCounter() did not advance: before=%d after=%d", t0, t1)
	}

	cases := []struct {
		name   string
		d      time.Duration
		freqHz uint64
		want   uint64
	}{
		{name: "zero_duration", d: 0, freqHz: 24_000_000, want: 0},
		{name: "negative_duration", d: -time.Microsecond, freqHz: 24_000_000, want: 0},
		{name: "zero_freq", d: 40 * time.Microsecond, freqHz: 0, want: 0},
		{name: "sub_tick_clamps_to_one", d: time.Nanosecond, freqHz: 24_000_000, want: 1},
		{name: "24MHz_40us", d: 40 * time.Microsecond, freqHz: 24_000_000, want: 960},
		{name: "1GHz_40us", d: 40 * time.Microsecond, freqHz: 1_000_000_000, want: 40_000},
		{name: "overflow_saturates", d: time.Duration(math.MaxInt64), freqHz: math.MaxUint64, want: math.MaxUint64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := spinTicks(tc.d, tc.freqHz); got != tc.want {
				t.Errorf("spinTicks(%v, %d) = %d, want %d", tc.d, tc.freqHz, got, tc.want)
			}
		})
	}
}

func TestSpinWaitRequestAndDone(t *testing.T) {
	freq := readCounterFreq()
	shortBudget := spinTicks(200*time.Microsecond, freq)

	// Immediate return when a request or quit flag is already visible.
	w := &vcpuWorker{wake: make(chan struct{}, 1)}
	req := &switchReq{wake: make(chan struct{}, 1)}
	if w.spinWaitRequest(0) {
		t.Fatal("spinWaitRequest(0) = true on idle worker, want false")
	}
	if w.spinWaitRequest(shortBudget) {
		t.Fatal("spinWaitRequest(shortBudget) = true on idle worker, want false")
	}

	w.req.Store(req)
	if !w.spinWaitRequest(shortBudget) {
		t.Fatal("spinWaitRequest = false with pending req, want true")
	}
	w.req.Store(nil)
	w.quit.Store(true)
	if !w.spinWaitRequest(0) {
		t.Fatal("spinWaitRequest(0) = false with quit set, want true")
	}

	// Concurrent wakeup during spinWaitRequest.
	w2 := &vcpuWorker{wake: make(chan struct{}, 1)}
	longBudget := spinTicks(200*time.Millisecond, freq)
	go func() {
		time.Sleep(time.Millisecond)
		w2.req.Store(req)
	}()
	if !w2.spinWaitRequest(longBudget) {
		t.Fatal("spinWaitRequest missed concurrent req store")
	}

	// spinWaitDone timeout and concurrent completion.
	if req.spinWaitDone(0) {
		t.Fatal("spinWaitDone(0) = true before finish, want false")
	}
	if req.spinWaitDone(shortBudget) {
		t.Fatal("spinWaitDone(shortBudget) = true before finish, want false")
	}
	go func() {
		time.Sleep(time.Millisecond)
		req.done.Store(1)
	}()
	if !req.spinWaitDone(longBudget) {
		t.Fatal("spinWaitDone missed concurrent done store")
	}
}

func TestSubmitAndAdaptiveAwait(t *testing.T) {
	// submit reports woke=true only when the worker had parked (asleep=true).
	w := &vcpuWorker{wake: make(chan struct{}, 1)}
	req := &switchReq{wake: make(chan struct{}, 1)}
	if woke := w.submit(req); woke {
		t.Fatal("submit on awake worker reported woke=true, want false")
	}
	w.req.Store(nil)

	w.asleep.Store(true)
	if woke := w.submit(req); !woke {
		t.Fatal("submit on asleep worker reported woke=false, want true")
	}
	select {
	case <-w.wake:
	default:
		t.Fatal("submit on asleep worker did not signal wake channel")
	}

	// await(true) resets hotHits and completes immediately if done is already set.
	req.hotHits = 2
	req.done.Store(1)
	req.await(true)
	if req.hotHits != 0 {
		t.Fatalf("await(true) left hotHits=%d, want 0", req.hotHits)
	}

	// await(true) parks without missed wakeups when finish arrives asynchronously.
	req.done.Store(0)
	go func() {
		time.Sleep(time.Millisecond)
		req.finish()
	}()
	req.await(true)
	if req.done.Load() != 1 {
		t.Fatal("await(true) returned before done was set")
	}

	// await(false) promotes hotHits on fast hit and resets on miss.
	req.hotHits = 0
	req.done.Store(1)
	req.await(false)
	if req.hotHits != 1 {
		t.Fatalf("await(false) fast hit left hotHits=%d, want 1", req.hotHits)
	}
	req.done.Store(0)
	go func() {
		time.Sleep(5 * time.Millisecond)
		req.finish()
	}()
	req.await(false)
	if req.hotHits != 0 {
		t.Fatalf("await(false) slow completion left hotHits=%d, want 0", req.hotHits)
	}
}
