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
	"sync/atomic"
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

func spinDelay(d time.Duration) {
	ticks := spinTicks(d, readCounterFreq())
	start := readSystemCounter()
	for readSystemCounter()-start < ticks {
		cpuYield()
	}
}

func TestWorkerBurstPromotionAndColdPark(t *testing.T) {
	// Scale the spin and burst windows above virtualized CI scheduler jitter
	// while preserving cold < delay < hot < burstWindow so promotion from cold
	// sleep is tested deterministically without mutating package globals.
	freq := readCounterFreq()
	policy := handoffPolicy{
		workerCold:  spinTicks(100*time.Microsecond, freq),
		workerSpin:  spinTicks(10*time.Millisecond, freq),
		callerCold:  spinTicks(100*time.Microsecond, freq),
		callerSpin:  spinTicks(10*time.Millisecond, freq),
		burstWindow: spinTicks(50*time.Millisecond, freq),
	}
	const midLatencyDelay = 500 * time.Microsecond

	w := &vcpuWorker{wake: make(chan struct{}, 1)}
	req := &switchReq{wake: make(chan struct{}, 1)}

	var workerParkedReplies atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			r := w.nextRequestWith(policy)
			if r == nil {
				return
			}
			// Simulate a mid-latency guest slice: 5x longer than the cold spin
			// budget, 20x shorter than the promoted hot spin budget.
			spinDelay(midLatencyDelay)
			if r.parked.Load() != 0 {
				workerParkedReplies.Add(1)
			}
			r.finish()
		}
	}()
	defer func() {
		w.quit.Store(true)
		w.poke()
		<-done
	}()

	waitAsleep := func(label string) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for !w.asleep.Load() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: worker did not park within 1s", label)
			}
			time.Sleep(time.Millisecond)
		}
	}

	// Wait for the worker to park cold after startup.
	waitAsleep("initial idle")

	// Start a mid-latency burst from cold sleep: 500us inter-request spacing
	// (longer than workerCold=100us, shorter than workerSpin=10ms) and 500us
	// worker execution time (longer than callerCold=100us, shorter than
	// callerSpin=10ms). After handoffBurstThreshold warm-up iterations, both
	// sides must promote to the hot budget instead of locking into cold-park
	// ping-pong.
	const burstIters = 40
	var wokeCount, hotHandOffs int
	for i := range burstIters {
		req.done.Store(0)
		woke := w.submit(req)
		if i == 0 && !woke {
			t.Fatal("first request after initial park reported woke=false, want true")
		}
		if woke {
			wokeCount++
		} else {
			hotHandOffs++
		}
		req.awaitWith(woke, policy)
		if req.done.Load() != 1 {
			t.Fatalf("iter %d: await returned with done=0", i)
		}
		spinDelay(midLatencyDelay)
	}
	wantHot := (burstIters - handoffBurstThreshold) / 2
	if hotHandOffs < wantHot {
		t.Fatalf("burst hot hand-offs = %d/%d (woke=%d), want at least %d; cold-wake promotion stalled",
			hotHandOffs, burstIters, wokeCount, wantHot)
	}

	// After an idle gap longer than policy.burstWindow (50ms), the worker must
	// park again and the next isolated request must observe woke=true and
	// complete without missed wakeups.
	time.Sleep(80 * time.Millisecond)
	waitAsleep("post-burst idle")

	req.done.Store(0)
	woke := w.submit(req)
	if !woke {
		t.Fatal("isolated request after idle gap reported woke=false, want true")
	}
	req.awaitWith(woke, policy)
	if req.done.Load() != 1 {
		t.Fatal("isolated await returned with done=0")
	}
	waitAsleep("post-isolated idle")

	// Verify that caller-side hot promotion also avoided parking on the bulk of
	// the post-warmup mid-latency burst slices.
	maxParked := int32(handoffBurstThreshold + (burstIters-handoffBurstThreshold)/2 + 2)
	if parked := workerParkedReplies.Load(); parked > maxParked {
		t.Fatalf("caller parked on %d/%d burst+isolated slices (max %d), want caller to promote to hot spin",
			parked, burstIters+1, maxParked)
	}
}
