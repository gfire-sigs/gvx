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
	"errors"
	"fmt"
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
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

// One P runs one side of a hand-off at a time, so neither side may spin.
func TestHandoffPolicySpinsOnlyWithSeveralPs(t *testing.T) {
	const freq = 24_000_000
	want := handoffPolicy{
		burstWindow:   spinTicks(handoffBurstWindow, freq),
		yieldInterval: spinTicks(handoffYieldInterval, freq),
	}
	if got := newHandoffPolicy(freq, 1); got != want {
		t.Errorf("newHandoffPolicy(%d, 1) = %+v, want %+v with no spin budget", freq, got, want)
	}
	want.workerSpin = spinTicks(workerSpin, freq)
	want.workerCold = spinTicks(workerColdSpin, freq)
	want.callerSpin = spinTicks(callerSpin, freq)
	want.callerCold = spinTicks(callerColdSpin, freq)
	if got := newHandoffPolicy(freq, 2); got != want {
		t.Errorf("newHandoffPolicy(%d, 2) = %+v, want %+v", freq, got, want)
	}
}

// The active policy must follow a change of GOMAXPROCS at run time.
func TestHandoffPolicyFollowsGOMAXPROCS(t *testing.T) {
	refresh := func() *handoffPolicy {
		handoffPolicyChecked.Store(0)
		refreshHandoffPolicy(readSystemCounter())
		return activeHandoffPolicy.Load()
	}
	procs := runtime.GOMAXPROCS(1)
	defer func() {
		runtime.GOMAXPROCS(procs)
		refresh()
	}()
	if got := refresh(); got != &parkHandoffPolicy {
		t.Errorf("active policy with GOMAXPROCS=1 = %+v, want parkHandoffPolicy", *got)
	}
	runtime.GOMAXPROCS(2)
	if got := refresh(); got != &spinHandoffPolicy {
		t.Errorf("active policy with GOMAXPROCS=2 = %+v, want spinHandoffPolicy", *got)
	}
	// A second call inside handoffPolicyRefresh must not read GOMAXPROCS.
	runtime.GOMAXPROCS(1)
	refreshHandoffPolicy(handoffPolicyChecked.Load() + 1)
	if got := activeHandoffPolicy.Load(); got != &spinHandoffPolicy {
		t.Errorf("active policy changed inside the refresh interval, got %+v", *got)
	}
	// A caller can read the counter before another caller refreshes. Its
	// older value must not move the refresh time back or read GOMAXPROCS.
	last := handoffPolicyChecked.Load()
	refreshHandoffPolicy(last - 1)
	if got := handoffPolicyChecked.Load(); got != last {
		t.Errorf("refresh time after an older counter value = %d, want %d", got, last)
	}
	if got := activeHandoffPolicy.Load(); got != &spinHandoffPolicy {
		t.Errorf("active policy changed for an older counter value, got %+v", *got)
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

	// spinWaitDone timeout.
	if req.spinWaitDone(0) {
		t.Fatal("spinWaitDone(0) = true before finish, want false")
	}
	if req.spinWaitDone(shortBudget) {
		t.Fatal("spinWaitDone(shortBudget) = true before finish, want false")
	}

	// A spin sees a store from another goroutine only when that goroutine has
	// a P of its own.
	needTwoPs(t)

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

	// Concurrent completion during spinWaitDone.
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

// needTwoPs skips a test of a spinning hand-off when the Go runtime has one P.
// The two sides then never run at the same time, and newHandoffPolicy gives
// them no spin budget.
func needTwoPs(t *testing.T) {
	t.Helper()
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("a spinning hand-off needs two Ps")
	}
}

func TestWorkerBurstPromotionAndColdPark(t *testing.T) {
	needTwoPs(t)
	// A spinning side that loses its CPU to another process lets its budget
	// expire. Such a run shows nothing about promotion, so the test runs the
	// burst again. A run that kept its CPU fails at once.
	const attempts = 5
	for attempt := 1; ; attempt++ {
		problem, stolen := burstPromotionAndColdPark(t)
		if problem == "" {
			return
		}
		if !stolen || attempt == attempts {
			t.Fatal(problem)
		}
		t.Logf("the host took the CPU during burst %d: %s", attempt, problem)
	}
}

// burstPromotionAndColdPark runs one burst from cold sleep and one isolated
// request. It returns the promotion problem that it found, if any. The result
// stolen is true when the burst took far longer than its work, because the
// host then took the CPU away.
func burstPromotionAndColdPark(t *testing.T) (problem string, stolen bool) {
	t.Helper()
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
	burstStart := time.Now()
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
	// Each iteration spins for midLatencyDelay on each side. A burst that
	// took half as long again lost its CPU for a time above the hot budget.
	stolen = time.Since(burstStart) > 3*burstIters*midLatencyDelay
	wantHot := (burstIters - handoffBurstThreshold) / 2
	if hotHandOffs < wantHot {
		return fmt.Sprintf("burst hot hand-offs = %d/%d (woke=%d), want at least %d; cold-wake promotion stalled",
			hotHandOffs, burstIters, wokeCount, wantHot), stolen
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
		return fmt.Sprintf("caller parked on %d/%d burst+isolated slices (max %d), want caller to promote to hot spin",
			parked, burstIters+1, maxParked), stolen
	}
	return "", stolen
}

// schedulerRuns returns how many goroutine runs the Go scheduler sampled so
// far. The runtime samples one of every eight times that a goroutine stops
// and runs again. A spin that stays out of the scheduler adds none.
func schedulerRuns(t *testing.T) uint64 {
	t.Helper()
	sample := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindFloat64Histogram {
		t.Fatal("the Go runtime does not report /sched/latencies:seconds")
	}
	var runs uint64
	for _, count := range sample[0].Value.Float64Histogram().Counts {
		runs += count
	}
	return runs
}

// handoffPair is a Switch caller and a worker that owns a locked OS thread, as
// in production. The worker spins for guestSlice in place of a guest run.
type handoffPair struct {
	w      *vcpuWorker
	req    *switchReq
	policy handoffPolicy
}

func newHandoffPair(t *testing.T, policy handoffPolicy, guestSlice time.Duration) *handoffPair {
	t.Helper()
	h := &handoffPair{
		w:      &vcpuWorker{wake: make(chan struct{}, 1)},
		req:    &switchReq{wake: make(chan struct{}, 1)},
		policy: policy,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for {
			r := h.w.nextRequestWith(policy)
			if r == nil {
				return
			}
			spinDelay(guestSlice)
			r.finish()
		}
	}()
	t.Cleanup(func() {
		h.w.quit.Store(true)
		h.w.poke()
		<-done
	})
	return h
}

// roundTrip makes one hand-off and then spins for sentryWork. It reports
// whether the worker was parked.
func (h *handoffPair) roundTrip(t *testing.T, sentryWork time.Duration) bool {
	t.Helper()
	h.req.done.Store(0)
	woke := h.w.submit(h.req)
	h.req.awaitWith(woke, h.policy)
	if h.req.done.Load() != 1 {
		t.Fatal("await returned with done=0")
	}
	spinDelay(sentryWork)
	return woke
}

// hotHandoffPolicy has budgets far above the scheduler jitter of a virtualized
// CI host, so a hot side does not park.
func hotHandoffPolicy(yieldInterval uint64) handoffPolicy {
	freq := readCounterFreq()
	return handoffPolicy{
		workerCold:    spinTicks(time.Millisecond, freq),
		workerSpin:    spinTicks(50*time.Millisecond, freq),
		callerCold:    spinTicks(time.Millisecond, freq),
		callerSpin:    spinTicks(50*time.Millisecond, freq),
		burstWindow:   spinTicks(200*time.Millisecond, freq),
		yieldInterval: yieldInterval,
	}
}

// Each side of a hot round trip waits for several thousand spin iterations,
// also with the race detector, and far less than the hot budget.
const (
	hotSentryWork = 100 * time.Microsecond
	hotGuestSlice = 100 * time.Microsecond
	hotRoundTrips = 1000
)

// measureHotRoundTrips promotes both sides to the hot budget. Then it returns
// the scheduler runs that hotRoundTrips round trips add, and their duration.
func measureHotRoundTrips(t *testing.T, policy handoffPolicy) (runs uint64, elapsed time.Duration) {
	t.Helper()
	h := newHandoffPair(t, policy, hotGuestSlice)
	for range 4 * handoffBurstThreshold {
		h.roundTrip(t, hotSentryWork)
	}
	before := schedulerRuns(t)
	start := time.Now()
	woken := 0
	for range hotRoundTrips {
		if h.roundTrip(t, hotSentryWork) {
			woken++
		}
	}
	elapsed = time.Since(start)
	runs = schedulerRuns(t) - before
	t.Logf("hot round trips: %d in %v, worker wake-ups: %d, sampled scheduler runs: %d",
		hotRoundTrips, elapsed, woken, runs)
	return runs, elapsed
}

// A hot hand-off must not enter the Go scheduler before the yield interval
// ends. A yield in the spin loop of the worker parks its locked thread. A yield
// in the caller can wake an idle thread that parks again.
func TestHotHandoffStaysOutOfScheduler(t *testing.T) {
	needTwoPs(t)
	policy := hotHandoffPolicy(spinTicks(time.Hour, readCounterFreq()))
	runs, elapsed := measureHotRoundTrips(t, policy)
	// The runtime preempts a goroutine that runs for 10ms, and a loaded host
	// stretches the test, so the limit grows with the elapsed time. A yield
	// every 1,024 iterations adds about one sampled run for each round trip.
	limit := uint64(hotRoundTrips/10) + uint64(elapsed/(20*time.Millisecond))
	if runs > limit {
		t.Fatalf("the scheduler sampled %d goroutine runs in %d hot round trips, want at most %d: the hand-off yields or parks",
			runs, hotRoundTrips, limit)
	}
}

// A hot side must yield when the yield interval ends. Without that yield, a
// hot caller and a hot worker keep their Ps until sysmon preempts them.
func TestHotHandoffYieldsAfterInterval(t *testing.T) {
	needTwoPs(t)
	// An interval of one tick ends before each round trip, so each side yields
	// one time for each round trip. The runtime samples one yield in eight.
	runs, _ := measureHotRoundTrips(t, hotHandoffPolicy(1))
	if floor := uint64(hotRoundTrips / 8); runs < floor {
		t.Fatalf("the scheduler sampled %d goroutine runs in %d hot round trips, want at least %d: a hot side does not yield",
			runs, hotRoundTrips, floor)
	}
}

// A policy without a spin budget, as with one P, must complete each hand-off
// through the park and wake-up path for any number of Ps.
func TestHandoffWithoutSpinBudget(t *testing.T) {
	policy := newHandoffPolicy(readCounterFreq(), 1)
	for _, work := range []time.Duration{0, 5 * time.Microsecond, 300 * time.Microsecond} {
		h := newHandoffPair(t, policy, work)
		for range 500 {
			h.roundTrip(t, work)
		}
	}
}

func newTestWorkerPool(max int, startLimit int) (*workerPool, *[kernelCommPages]atomic.Int32) {
	var p workerPool
	p.init(nil, max)
	var active [kernelCommPages]atomic.Int32
	var created atomic.Int32
	p.startFn = func(slot int) (*vcpuWorker, error) {
		defer p.wg.Done()
		if startLimit > 0 && int(created.Add(1)) > startLimit {
			return nil, &hvError{fn: "hv_vcpu_create", code: hvErrNoRes}
		}
		w := &vcpuWorker{
			slot: slot,
			wake: make(chan struct{}, 1),
		}
		w.busy.Store(true)
		return w, nil
	}
	return &p, &active
}

func newTestContext() *Context {
	c := &Context{}
	c.hw.init()
	return c
}

func TestWorkerPoolStickyPTAffinityAndLRUFallback(t *testing.T) {
	p, _ := newTestWorkerPool(4, 0)
	defer func() {
		if err := p.stop(); err != nil {
			t.Fatalf("pool.stop: %v", err)
		}
	}()

	cA := newTestContext()
	cB := newTestContext()
	cC := newTestContext()

	// Start three distinct workers simultaneously.
	w0, err := p.acquire(cA, 10)
	if err != nil {
		t.Fatalf("acquire w0: %v", err)
	}
	w1, err := p.acquire(cB, 10)
	if err != nil {
		t.Fatalf("acquire w1: %v", err)
	}
	w2, err := p.acquire(cC, 20)
	if err != nil {
		t.Fatalf("acquire w2: %v", err)
	}
	cA.hw.lastWorker = w0
	cB.hw.lastWorker = w1
	cC.hw.lastWorker = w2
	if w0 == w1 || w1 == w2 || w0 == w2 {
		t.Fatal("concurrent acquires returned duplicate workers")
	}

	// Release w0 and w1 with the same ptID=10; cB's sticky lastWorker (w1) must
	// win over scanning slot 0 (w0).
	p.release(w0, 10)
	p.release(w1, 10)
	p.release(w2, 20)

	gotB, err := p.acquire(cB, 10)
	if err != nil {
		t.Fatalf("sticky acquire cB: %v", err)
	}
	if gotB != w1 {
		t.Fatalf("cB sticky acquire with shared ptID=10 got slot %d, want sticky slot %d", gotB.slot, w1.slot)
	}
	p.release(gotB, 10)

	// Fresh context with ptID=20 prefers w2 whose lastPT matches 20.
	cFresh := newTestContext()
	gotFresh, err := p.acquire(cFresh, 20)
	if err != nil {
		t.Fatalf("acquire cFresh(ptID=20): %v", err)
	}
	if gotFresh != w2 {
		t.Fatalf("cFresh ptID=20 acquire got slot %d, want slot %d", gotFresh.slot, w2.slot)
	}
	p.release(gotFresh, 20)

	// On a lastPT miss, tryClaimForPT must select the least recently used idle
	// worker (smallest lastUse), not always slot 0.
	w0.lastUse.Store(300)
	w1.lastUse.Store(100)
	w2.lastUse.Store(200)
	cMiss := newTestContext()
	gotLRU, err := p.acquire(cMiss, 999)
	if err != nil {
		t.Fatalf("acquire cMiss(ptID=999): %v", err)
	}
	if gotLRU != w1 {
		t.Fatalf("lastPT miss picked slot %d (lastUse=%d), want oldest LRU slot %d (lastUse=100)",
			gotLRU.slot, gotLRU.lastUse.Load(), w1.slot)
	}
	p.release(gotLRU, 999)
}

func TestWorkerPoolStrictFIFOWakeOrder(t *testing.T) {
	p, _ := newTestWorkerPool(1, 0)
	defer func() {
		if err := p.stop(); err != nil {
			t.Fatalf("pool.stop: %v", err)
		}
	}()

	holder := newTestContext()
	held, err := p.acquire(holder, 1)
	if err != nil {
		t.Fatalf("holder acquire: %v", err)
	}

	const numWaiters = 3
	wokeOrder := make(chan int, numWaiters)
	releaseGate := make(chan struct{})
	var wg sync.WaitGroup
	for id := range numWaiters {
		c := newTestContext()
		wg.Add(1)
		go func(id int, c *Context) {
			defer wg.Done()
			w, err := p.acquire(c, uint64(10+id))
			if err != nil {
				wokeOrder <- -1
				return
			}
			wokeOrder <- id
			<-releaseGate
			p.release(w, uint64(10+id))
		}(id, c)
		// Wait until this waiter is queued before launching the next one.
		deadline := time.Now().Add(5 * time.Second)
		for int(p.waiterCount.Load()) < id+1 {
			if time.Now().After(deadline) {
				close(releaseGate)
				wg.Wait()
				t.Fatalf("waiter %d did not enqueue", id)
			}
			runtime.Gosched()
		}
	}

	p.release(held, 1)
	for want := range numWaiters {
		got := <-wokeOrder
		if got != want {
			close(releaseGate)
			wg.Wait()
			t.Fatalf("FIFO wake %d got waiter %d, want %d", want, got, want)
		}
		releaseGate <- struct{}{}
	}
	wg.Wait()
}

func TestWorkerPoolOversubscriptionFIFOFairnessAndMutualExclusion(t *testing.T) {
	const (
		numWorkers  = 4
		numContexts = 16
		iters       = 250
	)
	p, active := newTestWorkerPool(numWorkers, 0)
	defer func() {
		if err := p.stop(); err != nil {
			t.Fatalf("pool.stop: %v", err)
		}
	}()

	var (
		wg          sync.WaitGroup
		totalActive atomic.Int32
		errCh       = make(chan error, numContexts)
	)
	for id := range numContexts {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := newTestContext()
			ptID := uint64(100 + id%4)
			for range iters {
				w, err := p.acquire(c, ptID)
				if err != nil {
					errCh <- fmt.Errorf("context %d acquire: %w", id, err)
					return
				}
				c.hw.lastWorker = w
				c.hw.worker.Store(w)
				if got := active[w.slot].Add(1); got != 1 {
					errCh <- fmt.Errorf("worker slot %d concurrent owners = %d, want 1", w.slot, got)
					return
				}
				if got := totalActive.Add(1); got > numWorkers {
					errCh <- fmt.Errorf("total active workers = %d > %d", got, numWorkers)
					return
				}
				runtime.Gosched()
				totalActive.Add(-1)
				active[w.slot].Add(-1)
				c.hw.worker.Store(nil)
				p.release(w, ptID)
			}
		}(id)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("oversubscribed workerPool stalled (possible lost wakeup)")
	}
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestWorkerPoolInterruptCancelWaitAndStop(t *testing.T) {
	t.Run("interrupt_waiters", func(t *testing.T) {
		p, _ := newTestWorkerPool(2, 0)
		defer func() {
			if err := p.stop(); err != nil {
				t.Fatalf("pool.stop: %v", err)
			}
		}()

		holders := [2]*Context{newTestContext(), newTestContext()}
		var held [2]*vcpuWorker
		for i := range holders {
			w, err := p.acquire(holders[i], uint64(i+1))
			if err != nil {
				t.Fatalf("holder %d acquire: %v", i, err)
			}
			held[i] = w
		}

		// Launch 6 waiters and interrupt all of them while both workers are busy.
		const numWaiters = 6
		waitCtxs := make([]*Context, numWaiters)
		errs := make(chan error, numWaiters)
		for i := range numWaiters {
			waitCtxs[i] = newTestContext()
			go func(c *Context) {
				w, err := p.acquire(c, 99)
				if err == nil {
					p.release(w, 99)
				}
				errs <- err
			}(waitCtxs[i])
		}

		deadline := time.Now().Add(5 * time.Second)
		for p.waiterCount.Load() < numWaiters {
			if time.Now().After(deadline) {
				t.Fatalf("waiterCount = %d, want %d", p.waiterCount.Load(), numWaiters)
			}
			runtime.Gosched()
		}

		for _, c := range waitCtxs {
			c.Interrupt()
		}
		for range numWaiters {
			err := <-errs
			if !errors.Is(err, errInterruptedWait) {
				t.Fatalf("interrupted waiter err = %v, want %v", err, errInterruptedWait)
			}
		}
		if got := p.waiterCount.Load(); got != 0 {
			t.Fatalf("waiterCount after interrupting all waiters = %d, want 0", got)
		}

		// Releasing the held workers must leave both cleanly claimable.
		for i := range held {
			p.release(held[i], uint64(i+1))
		}
		cCheck := newTestContext()
		w, err := p.acquire(cCheck, 1)
		if err != nil {
			t.Fatalf("post-interrupt acquire: %v", err)
		}
		p.release(w, 1)
	})

	t.Run("stop_wakes_waiters_and_rejects_new_acquires", func(t *testing.T) {
		p, _ := newTestWorkerPool(1, 0)
		holder := newTestContext()
		held, err := p.acquire(holder, 1)
		if err != nil {
			t.Fatalf("holder acquire: %v", err)
		}

		waiter := newTestContext()
		waitErr := make(chan error, 1)
		go func() {
			_, err := p.acquire(waiter, 2)
			waitErr <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		for p.waiterCount.Load() < 1 {
			if time.Now().After(deadline) {
				t.Fatal("waiter did not enqueue")
			}
			runtime.Gosched()
		}

		if err := p.stop(); err != nil {
			t.Fatalf("pool.stop: %v", err)
		}
		if err := <-waitErr; !errors.Is(err, errPlatformClosed) {
			t.Fatalf("waiter err after stop = %v, want %v", err, errPlatformClosed)
		}
		p.release(held, 1)
		if _, err := p.acquire(newTestContext(), 1); !errors.Is(err, errPlatformClosed) {
			t.Fatalf("acquire after stop = %v, want %v", err, errPlatformClosed)
		}
	})
}

func TestWorkerPoolNoResClampsLimitAndSharesWorkers(t *testing.T) {
	t.Run("nores_while_started_is_zero_waits_for_inflight_siblings", func(t *testing.T) {
		// Deterministically force hvErrNoRes while p.started == 0 and two
		// sibling startFn calls are still in flight.
		var p workerPool
		p.init(nil, 6)
		defer func() {
			if err := p.stop(); err != nil {
				t.Fatalf("pool.stop: %v", err)
			}
		}()

		var startedCalls atomic.Int32
		siblingsInFlight := make(chan struct{}, 2)
		releaseSiblings := make(chan struct{})
		p.startFn = func(slot int) (*vcpuWorker, error) {
			defer p.wg.Done()
			n := startedCalls.Add(1)
			if n <= 2 {
				siblingsInFlight <- struct{}{}
				<-releaseSiblings
				w := &vcpuWorker{slot: slot, wake: make(chan struct{}, 1)}
				w.busy.Store(true)
				return w, nil
			}
			return nil, &hvError{fn: "hv_vcpu_create", code: hvErrNoRes}
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 3)
		for id := range 2 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				c := newTestContext()
				w, err := p.acquire(c, uint64(id+1))
				if err != nil {
					errCh <- err
					return
				}
				p.release(w, uint64(id+1))
			}(id)
		}
		<-siblingsInFlight
		<-siblingsInFlight

		// Launch caller 3 while p.started == 0 and p.starting == 2; it must
		// hit hvErrNoRes, clamp without failing, and wait for a sibling release.
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newTestContext()
			w, err := p.acquire(c, 3)
			if err != nil {
				errCh <- err
				return
			}
			p.release(w, 3)
		}()
		deadline := time.Now().Add(5 * time.Second)
		for p.waiterCount.Load() < 1 {
			if time.Now().After(deadline) {
				close(releaseSiblings)
				t.Fatal("third caller did not park after hvErrNoRes while siblings were starting")
			}
			runtime.Gosched()
		}

		// ConcurrencyCount must never drop to 0 while clamped before started > 0.
		p.mu.Lock()
		midLimit := p.limit
		p.mu.Unlock()
		if midLimit <= 0 {
			close(releaseSiblings)
			t.Fatalf("limit dropped to %d while started == 0", midLimit)
		}

		close(releaseSiblings)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("acquire failed under cold-start hvErrNoRes: %v", err)
		}
		p.mu.Lock()
		started, limit := p.started, p.limit
		p.mu.Unlock()
		if started != 2 || limit != 2 {
			t.Fatalf("started=%d limit=%d after cold-start hvErrNoRes, want 2 and 2", started, limit)
		}
	})

	t.Run("nores_while_started_is_one_clamps_limit_to_final_started", func(t *testing.T) {
		var p workerPool
		p.init(nil, 6)
		defer func() {
			if err := p.stop(); err != nil {
				t.Fatalf("pool.stop: %v", err)
			}
		}()

		var startedCalls atomic.Int32
		secondInFlight := make(chan struct{}, 1)
		releaseSecond := make(chan struct{})
		p.startFn = func(slot int) (*vcpuWorker, error) {
			defer p.wg.Done()
			switch startedCalls.Add(1) {
			case 1:
				w := &vcpuWorker{slot: slot, wake: make(chan struct{}, 1)}
				w.busy.Store(true)
				return w, nil
			case 2:
				secondInFlight <- struct{}{}
				<-releaseSecond
				w := &vcpuWorker{slot: slot, wake: make(chan struct{}, 1)}
				w.busy.Store(true)
				return w, nil
			default:
				return nil, &hvError{fn: "hv_vcpu_create", code: hvErrNoRes}
			}
		}

		// Start and hold worker 1 so p.started == 1.
		c1 := newTestContext()
		w1, err := p.acquire(c1, 1)
		if err != nil {
			t.Fatalf("acquire 1: %v", err)
		}

		// Start worker 2 and hold it inside startFn.
		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		wg.Add(1)
		go func() {
			defer wg.Done()
			w2, err := p.acquire(newTestContext(), 2)
			if err != nil {
				errCh <- err
				return
			}
			p.release(w2, 2)
		}()
		<-secondInFlight

		// Caller 3 hits hvErrNoRes while p.started == 1 and p.starting == 1.
		wg.Add(1)
		go func() {
			defer wg.Done()
			w3, err := p.acquire(newTestContext(), 3)
			if err != nil {
				errCh <- err
				return
			}
			p.release(w3, 3)
		}()
		deadline := time.Now().Add(5 * time.Second)
		for p.waiterCount.Load() < 1 {
			if time.Now().After(deadline) {
				close(releaseSecond)
				p.release(w1, 1)
				t.Fatal("caller 3 did not park after hvErrNoRes")
			}
			runtime.Gosched()
		}

		close(releaseSecond)
		p.release(w1, 1)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("acquire failed: %v", err)
		}
		p.mu.Lock()
		started, limit := p.started, p.limit
		p.mu.Unlock()
		if started != 2 || limit != 2 {
			t.Fatalf("started=%d limit=%d, want 2 and 2", started, limit)
		}
	})

	t.Run("all_inflight_starts_fail_wakes_parked_waiter", func(t *testing.T) {
		var p workerPool
		p.init(nil, 4)
		defer func() {
			if err := p.stop(); err != nil {
				t.Fatalf("pool.stop: %v", err)
			}
		}()

		var calls atomic.Int32
		firstInFlight := make(chan struct{}, 1)
		releaseFirst := make(chan struct{})
		p.startFn = func(slot int) (*vcpuWorker, error) {
			defer p.wg.Done()
			if calls.Add(1) == 1 {
				firstInFlight <- struct{}{}
				<-releaseFirst
			}
			return nil, &hvError{fn: "hv_vcpu_create", code: hvErrNoRes}
		}

		err1 := make(chan error, 1)
		go func() {
			_, err := p.acquire(newTestContext(), 1)
			err1 <- err
		}()
		<-firstInFlight

		err2 := make(chan error, 1)
		go func() {
			_, err := p.acquire(newTestContext(), 2)
			err2 <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		for p.waiterCount.Load() < 1 {
			if time.Now().After(deadline) {
				close(releaseFirst)
				t.Fatal("second caller did not park")
			}
			runtime.Gosched()
		}

		close(releaseFirst)
		for i, ch := range []chan error{err1, err2} {
			select {
			case err := <-ch:
				code, ok := hvCode(err)
				if !ok || code != hvErrNoRes {
					t.Fatalf("caller %d err = %v, want hvErrNoRes", i+1, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("caller %d deadlocked when all in-flight starts failed", i+1)
			}
		}
	})
}
