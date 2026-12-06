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

//go:build (darwin || windows) && (amd64 || arm64)

package systrap

import (
	"errors"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func TestWinSysmsgHeaderLayout(t *testing.T) {
	var h winSysmsgHeader
	for _, c := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"State", unsafe.Offsetof(h.State), winOffState},
		{"SentryWaiter", unsafe.Offsetof(h.SentryWaiter), winOffSentryWaiter},
		{"StubWaiter", unsafe.Offsetof(h.StubWaiter), winOffStubWaiter},
		{"GuestEvent", unsafe.Offsetof(h.GuestEvent), winOffGuestEvent},
		{"HostEvent", unsafe.Offsetof(h.HostEvent), winOffHostEvent},
		{"NtSetEvent", unsafe.Offsetof(h.NtSetEvent), winOffNtSetEvent},
		{"NtWaitForSingleObject", unsafe.Offsetof(h.NtWaitForSingleObject), winOffNtWait},
		{"Tail", unsafe.Offsetof(h.Tail), winOffTail},
		{"Target", unsafe.Offsetof(h.Target), winOffTarget},
		{"TLS", unsafe.Offsetof(h.TLS), winOffTLS},
		{"SpinTicks", unsafe.Offsetof(h.SpinTicks), winOffSpinTicks},
		{"SleepHint", unsafe.Offsetof(winSysmsg{}.SleepHint), winOffSleepHint},
		{"size", unsafe.Sizeof(h), winOffRegs},
	} {
		if c.got != c.want {
			t.Errorf("offset of %s is %#x, the spill routine uses %#x", c.name, c.got, c.want)
		}
	}
}

// testSpinPolls is the spin window of the Sentry in the tests, in polls.
const testSpinPolls = 512

func TestWinSysmsgFitsItsPage(t *testing.T) {
	if got := unsafe.Sizeof(winSysmsg{}); got > winSysmsgSize {
		t.Fatalf("winSysmsg has %#x bytes, the page holds %#x", got, winSysmsgSize)
	}
	if winStubStackTop%16 != 0 || winStubStackTop > winThreadMapSize {
		t.Fatalf("stub stack top %#x is not aligned or lies outside the mapped area", winStubStackTop)
	}
	if winArenaSize%0x10000 != 0 {
		t.Fatalf("arena size %#x is not a multiple of the 64KB allocation granularity", uint64(winArenaSize))
	}
	if winSpillOffset >= winCodeSize {
		t.Fatalf("spill offset %#x lies outside the code pages of %#x bytes", winSpillOffset, winCodeSize)
	}
}

func TestWinStatesOrder(t *testing.T) {
	// The spill routine compares the state with winStateRunHot to tell a
	// resume from a wait, so both resume states must compare above the rest.
	if winStateIdle >= winStateRunHot || winStateTrapped >= winStateRunHot {
		t.Fatal("a wait state compares at or above a resume state")
	}
	if winStateRunHot+1 != winStateRunCold {
		t.Fatal("the resume states are not adjacent")
	}
}

// chanSignals is a pair of auto-reset events that channels back. A signal
// sets a flag that a wait takes, and a second signal before the wait changes
// nothing, which matches an auto-reset event.
type chanSignals struct {
	guest, host chan struct{}
	// guestSets and hostSets count the signals, to prove that the spin path
	// needed no signal.
	guestSets, hostSets atomic.Int32
}

func newChanSignals() *chanSignals {
	return &chanSignals{guest: make(chan struct{}, 1), host: make(chan struct{}, 1)}
}

func (s *chanSignals) signalHost() error {
	s.hostSets.Add(1)
	select {
	case s.host <- struct{}{}:
	default:
	}
	return nil
}

func (s *chanSignals) waitGuest() error {
	<-s.guest
	return nil
}

func (s *chanSignals) signalGuest() {
	s.guestSets.Add(1)
	select {
	case s.guest <- struct{}{}:
	default:
	}
}

func (s *chanSignals) waitHost() { <-s.host }

// stubPark is the reference model of the wait of the spill routine. It mirrors
// the machine code: publish Trapped, wake a sleeping Sentry, poll, then set the
// flag, test the state again, and sleep. It returns the resume state.
func stubPark(h *winSysmsgHeader, spin int, s *chanSignals) uint32 {
	h.state().Store(winStateTrapped)
	if h.sentryWaiter().Load() != 0 {
		s.signalGuest()
	}
	for range spin {
		if st := h.loadState(); st >= winStateRunHot {
			return st
		}
	}
	for {
		h.stubWaiter().Store(1)
		if st := h.loadState(); st >= winStateRunHot {
			h.stubWaiter().Store(0)
			return st
		}
		s.waitHost()
		h.stubWaiter().Store(0)
		if st := h.loadState(); st >= winStateRunHot {
			return st
		}
	}
}

func TestHandoffRoundTrips(t *testing.T) {
	for _, c := range []struct {
		name               string
		stubSpin, sentSpin int
	}{
		{"sleep on both sides", 0, 0},
		{"spin on both sides", 4096, 4096},
		{"stub sleeps", 0, 4096},
		{"Sentry sleeps", 4096, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			const rounds = 300
			var h winSysmsgHeader
			sig := newChanSignals()
			got := make(chan uint32)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range rounds {
					got <- stubPark(&h, c.stubSpin, sig)
				}
			}()
			sentry := (*sentrySide)(sig)
			for i := range rounds {
				res, err := h.await(winSpin{polls: c.sentSpin}, sentry, func() bool { return false })
				if err != nil || res != winAwaitTrapped {
					t.Fatalf("round %d: await = %v, %v, want trapped", i, res, err)
				}
				want := winStateRunHot
				if i%3 == 0 {
					want = winStateRunCold
				}
				if _, err := h.release(want, sentry); err != nil {
					t.Fatalf("round %d: release: %v", i, err)
				}
				if st := <-got; st != want {
					t.Fatalf("round %d: the stub resumed with state %d, want %d", i, st, want)
				}
			}
			wg.Wait()
		})
	}
}

// sentrySide gives the Sentry view of chanSignals.
type sentrySide chanSignals

func (s *sentrySide) signalHost() error { return (*chanSignals)(s).signalHost() }
func (s *sentrySide) waitGuest() error  { return (*chanSignals)(s).waitGuest() }

func TestHandoffSpinHitNeedsNoSignal(t *testing.T) {
	var h winSysmsgHeader
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)
	h.state().Store(winStateTrapped)
	if res, err := h.await(winSpin{polls: testSpinPolls}, sentry, func() bool { return false }); err != nil || res != winAwaitTrapped {
		t.Fatalf("await = %v, %v", res, err)
	}
	h.stubWaiter().Store(0)
	woke, err := h.release(winStateRunHot, sentry)
	if err != nil || woke {
		t.Fatalf("release woke a stub that does not sleep: woke %v, err %v", woke, err)
	}
	if n := sig.hostSets.Load(); n != 0 {
		t.Fatalf("the hot path set the host event %d times", n)
	}
}

func TestHandoffReleaseWakesSleepingStub(t *testing.T) {
	var h winSysmsgHeader
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)
	h.state().Store(winStateTrapped)
	h.stubWaiter().Store(1)
	woke, err := h.release(winStateRunCold, sentry)
	if err != nil || !woke {
		t.Fatalf("release did not wake a sleeping stub: woke %v, err %v", woke, err)
	}
	select {
	case <-sig.host:
	default:
		t.Fatal("release did not set the host event")
	}
	if got := h.loadState(); got != winStateRunCold {
		t.Fatalf("state after release = %d, want %d", got, winStateRunCold)
	}
}

func TestHandoffAwaitReturnsOnPendingReason(t *testing.T) {
	for _, spin := range []int{0, testSpinPolls} {
		var h winSysmsgHeader
		sig := newChanSignals()
		sentry := (*sentrySide)(sig)
		h.state().Store(winStateIdle)
		res, err := h.await(winSpin{polls: spin}, sentry, func() bool { return true })
		if err != nil || res != winAwaitPending {
			t.Fatalf("spin %d: await = %v, %v, want pending", spin, res, err)
		}
		if h.sentryWaiter().Load() != 0 {
			t.Fatalf("spin %d: await returned with the waiter flag set", spin)
		}
	}
}

func TestHandoffAwaitWakesOnPendingSignal(t *testing.T) {
	var h winSysmsgHeader
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)
	var pend atomic.Bool
	done := make(chan winAwait)
	go func() {
		res, _ := h.await(winSpin{}, sentry, pend.Load)
		done <- res
	}()
	// A source of a pending reason sets the condition after the Sentry sleeps,
	// then wakes the sleeper when it reads a non-zero flag.
	deadline := time.Now().Add(10 * time.Second)
	for h.sentryWaiter().Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("await did not set sentryWaiter within 10s")
		}
		runtime.Gosched()
	}
	pend.Store(true)
	if h.sentryWaiter().Load() != 0 {
		sig.signalGuest()
	}
	if res := <-done; res != winAwaitPending {
		t.Fatalf("await = %v, want pending", res)
	}
}

func TestHandoffAwaitIgnoresStaleSignal(t *testing.T) {
	var h winSysmsgHeader
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)
	// A signal from an earlier round is still set. The state is not Trapped,
	// so await must sleep again until the stub publishes the state.
	sig.signalGuest()
	done := make(chan winAwait)
	go func() {
		res, _ := h.await(winSpin{}, sentry, func() bool { return false })
		done <- res
	}()
	deadline := time.Now().Add(10 * time.Second)
	for h.loadState() == winStateTrapped || h.sentryWaiter().Load() == 0 || len(sig.guest) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("await did not drain stale signal and park within 10s")
		}
		runtime.Gosched()
	}
	h.state().Store(winStateTrapped)
	sig.signalGuest()
	if res := <-done; res != winAwaitTrapped {
		t.Fatalf("await = %v, want trapped", res)
	}
}

type failingSignals struct{ err error }

func (f failingSignals) signalHost() error { return f.err }
func (f failingSignals) waitGuest() error  { return f.err }

func TestHandoffPropagatesWaitFailure(t *testing.T) {
	var h winSysmsgHeader
	boom := errors.New("the stub died")
	if _, err := h.await(winSpin{}, failingSignals{boom}, func() bool { return false }); !errors.Is(err, boom) {
		t.Fatalf("await error = %v, want %v", err, boom)
	}
	if h.sentryWaiter().Load() != 0 {
		t.Fatal("await returned with the waiter flag set")
	}
	h.stubWaiter().Store(1)
	if _, err := h.release(winStateRunHot, failingSignals{boom}); !errors.Is(err, boom) {
		t.Fatalf("release error = %v, want %v", err, boom)
	}
}

func TestWinSysmsgHeaderAtomicFieldsAndSnapshot(t *testing.T) {
	var sm winSysmsg
	sm.tail().Store(0x123456789abcdef0)
	sm.target().Store(0xfeedface00001000)
	sm.tls().Store(0x7fff00001234)
	if got := sm.tail().Load(); got != 0x123456789abcdef0 {
		t.Fatalf("tail().Load() = %#x", got)
	}
	if got := sm.target().Load(); got != 0xfeedface00001000 {
		t.Fatalf("target().Load() = %#x", got)
	}
	if got := sm.tls().Load(); got != 0x7fff00001234 {
		t.Fatalf("tls().Load() = %#x", got)
	}

	// Concurrent mutation of shared winRegs while snapshot() runs must never
	// race or tear 64-bit register words under -race.
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		p := (*uint64)(unsafe.Pointer(&sm.Regs))
		for i := uint64(1); !stop.Load(); i++ {
			atomic.StoreUint64(p, uint64(byte(i))*0x0101010101010101)
		}
	}()
	for range 1000 {
		snap := sm.Regs.snapshot()
		first := *(*uint64)(unsafe.Pointer(&snap))
		if b := byte(first); first != uint64(b)*0x0101010101010101 {
			t.Fatalf("torn 64-bit register word in snapshot: %#x", first)
		}
	}
	stop.Store(true)
	wg.Wait()
}

func winSchedulerRuns(t *testing.T) uint64 {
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

func TestWinHandoffStaysOutOfScheduler(t *testing.T) {
	winSpinPause()
	var h winSysmsgHeader
	h.state().Store(winStateTrapped)
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)

	var tick uint64 = 100
	nowFn := func() uint64 {
		tick++
		return tick
	}
	var handoff winHandoffState
	const rounds = 2000
	before := winSchedulerRuns(t)
	start := time.Now()
	for range rounds {
		res, err := h.await(winSpin{
			ticks:      1000,
			yieldTicks: 1_000_000_000,
			handoff:    &handoff,
			now:        nowFn,
		}, sentry, func() bool { return false })
		if err != nil || res != winAwaitTrapped {
			t.Fatalf("await = (%v, %v), want trapped", res, err)
		}
	}
	elapsed := time.Since(start)
	runs := winSchedulerRuns(t) - before
	limit := uint64(rounds/20) + uint64(elapsed/(20*time.Millisecond))
	if runs > limit {
		t.Fatalf("scheduler sampled %d runs across %d hot await calls, want at most %d", runs, rounds, limit)
	}
}

func TestWinHandoffYieldsAfterInterval(t *testing.T) {
	var h winSysmsgHeader
	h.state().Store(winStateTrapped)
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)

	var tick uint64 = 100
	nowFn := func() uint64 {
		tick++
		return tick
	}
	var handoff winHandoffState
	const rounds = 1000
	before := winSchedulerRuns(t)
	for range rounds {
		res, err := h.await(winSpin{
			ticks:      1000,
			yieldTicks: 1,
			handoff:    &handoff,
			now:        nowFn,
		}, sentry, func() bool { return false })
		if err != nil || res != winAwaitTrapped {
			t.Fatalf("await = (%v, %v), want trapped", res, err)
		}
	}
	runs := winSchedulerRuns(t) - before
	// Go samples 1 in 8 scheduler entries (~125 expected for 999 yields).
	if floor := uint64(rounds / 16); runs < floor {
		t.Fatalf("scheduler sampled %d runs across %d interval-expired awaits, want at least %d", runs, rounds, floor)
	}
}

type notifyWaitSignaler struct {
	inner   *sentrySide
	entered chan struct{}
	once    sync.Once
}

func (n *notifyWaitSignaler) signalHost() error { return n.inner.signalHost() }

func (n *notifyWaitSignaler) waitGuest() error {
	n.once.Do(func() { close(n.entered) })
	return n.inner.waitGuest()
}

func TestWinHandoffSlowYieldDoesNotDegradeToYieldEveryCall(t *testing.T) {
	var h winSysmsgHeader
	h.state().Store(winStateTrapped)
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)

	// Simulate Call 0 anchoring at 100, Call 1 expiring at 200 and experiencing
	// a 500-tick scheduler delay across runtime.Gosched() (returning at 700),
	// followed by 1,000 hot calls advancing 1 tick every 20 calls (well within
	// yieldTicks = 100). If hotSince were anchored pre-yield at 200, every call
	// after resuming at 700 would immediately yield again.
	const yieldTicks uint64 = 100
	var tick uint64 = 100
	calls := 0
	nowFn := func() uint64 {
		calls++
		switch calls {
		case 1:
			return 100 // Call 0 anchor.
		case 2:
			return 200 // Call 1 triggers yield (200 - 100 >= 100).
		case 3:
			tick = 700 // Post-yield re-anchor after 500-tick scheduler pause.
			return tick
		default:
			if calls%20 == 0 {
				tick++
			}
			return tick
		}
	}

	var handoff winHandoffState
	spin := winSpin{ticks: 1000, yieldTicks: yieldTicks, handoff: &handoff, now: nowFn}
	for range 2 {
		if res, err := h.await(spin, sentry, func() bool { return false }); err != nil || res != winAwaitTrapped {
			t.Fatalf("warmup await = (%v, %v), want trapped", res, err)
		}
	}
	if calls != 3 {
		t.Fatalf("expected post-yield re-anchor read (3 now calls), got %d", calls)
	}

	const rounds = 1000
	before := winSchedulerRuns(t)
	start := time.Now()
	for range rounds {
		if res, err := h.await(spin, sentry, func() bool { return false }); err != nil || res != winAwaitTrapped {
			t.Fatalf("post-yield await = (%v, %v), want trapped", res, err)
		}
	}
	elapsed := time.Since(start)
	runs := winSchedulerRuns(t) - before
	limit := uint64(rounds/20) + uint64(elapsed/(20*time.Millisecond))
	if runs > limit {
		t.Fatalf("scheduler sampled %d runs across %d post-yield calls, want at most %d", runs, rounds, limit)
	}
}

func TestWinHandoffBackwardCounterDoesNotSpuriouslyYield(t *testing.T) {
	var h winSysmsgHeader
	h.state().Store(winStateTrapped)
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)

	// Decreasing counter ticks would underflow (start - hotSince) into a huge
	// unsigned value and call runtime.Gosched() on every round (~125 sampled
	// scheduler runs across 1,000 rounds) without the backward-counter guard.
	const rounds = 1000
	var tick uint64 = 10_000
	nowFn := func() uint64 {
		tick--
		return tick
	}
	var handoff winHandoffState
	before := winSchedulerRuns(t)
	start := time.Now()
	for range rounds {
		res, err := h.await(winSpin{
			ticks:      1000,
			yieldTicks: 100,
			handoff:    &handoff,
			now:        nowFn,
		}, sentry, func() bool { return false })
		if err != nil || res != winAwaitTrapped {
			t.Fatalf("backward-tick await = (%v, %v), want trapped", res, err)
		}
	}
	elapsed := time.Since(start)
	runs := winSchedulerRuns(t) - before
	limit := uint64(rounds/20) + uint64(elapsed/(20*time.Millisecond))
	if runs > limit {
		t.Fatalf("scheduler sampled %d runs across %d decreasing-counter calls, want at most %d", runs, rounds, limit)
	}
}

func TestWinHandoffSleepResetsYieldWindow(t *testing.T) {
	var h winSysmsgHeader
	sig := newChanSignals()
	sentry := (*sentrySide)(sig)

	var tick uint64 = 500
	nowFn := func() uint64 { return tick }
	var handoff winHandoffState

	// First round hits spin path and anchors the yield window at 500.
	h.state().Store(winStateTrapped)
	if res, err := h.await(winSpin{ticks: 10, yieldTicks: 100, handoff: &handoff, now: nowFn}, sentry, func() bool { return false }); err != nil || res != winAwaitTrapped {
		t.Fatalf("first await = (%v, %v), want trapped", res, err)
	}

	// Force actual entry into waitGuest() and synchronize on entered so the
	// blocking path definitely executes before winStateTrapped is published.
	h.state().Store(winStateIdle)
	notify := &notifyWaitSignaler{inner: sentry, entered: make(chan struct{})}
	done := make(chan winAwait, 1)
	go func() {
		res, err := h.await(winSpin{ticks: 0, yieldTicks: 100, handoff: &handoff, now: nowFn}, notify, func() bool { return false })
		if err != nil {
			t.Errorf("blocking await error: %v", err)
		}
		done <- res
	}()
	select {
	case <-notify.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("await did not enter waitGuest within 10s")
	}
	h.state().Store(winStateTrapped)
	sig.signalGuest()
	if res := <-done; res != winAwaitTrapped {
		t.Fatalf("blocking await = %v, want trapped", res)
	}

	// After waking at tick 9000, the post-wake await must re-anchor at 9000 in
	// a single clock read rather than expiring against the pre-sleep anchor 500
	// (which would yield and perform a second post-yield clock read).
	tick = 9000
	postWakeNowCalls := 0
	postWakeNow := func() uint64 {
		postWakeNowCalls++
		return tick
	}
	if res, err := h.await(winSpin{ticks: 10, yieldTicks: 100, handoff: &handoff, now: postWakeNow}, sentry, func() bool { return false }); err != nil || res != winAwaitTrapped {
		t.Fatalf("post-wake await = (%v, %v), want trapped", res, err)
	}
	if postWakeNowCalls != 1 {
		t.Fatalf("post-wake await read clock %d times, want 1 (sleep did not reset yield window)", postWakeNowCalls)
	}
}
