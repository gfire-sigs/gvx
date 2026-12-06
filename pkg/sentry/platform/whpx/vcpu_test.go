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

// limitVPs shrinks the processor pool of a fresh platform to n processors.
func limitVPs(p *Platform, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.vpCount = n
	rem := max(n-len(p.vps), 0)
	p.freeIdx = p.freeIdx[len(p.freeIdx)-rem:]
}

func TestAcquireCreatesProcessorsLazilyUpToTheLimit(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)
	wantInitial := 0
	if !p.arm64 {
		// amd64 retains probe VP 0 from startup.
		wantInitial = 1
	}
	if len(fb.vps) != wantInitial {
		t.Fatalf("%d processors exist before the first Switch, want %d", len(fb.vps), wantInitial)
	}
	a, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	if a.index == b.index || len(fb.vps) != 2 {
		t.Fatalf("processors %d and %d, %d created", a.index, b.index, len(fb.vps))
	}

	// With both processors busy, a third acquire blocks until a release.
	got := make(chan *vcpu)
	go func() {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Error(err)
		}
		got <- v
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		n := p.waiters
		p.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("third acquire did not queue a waiter within 10s")
		}
		runtime.Gosched()
	}
	select {
	case v := <-got:
		t.Fatalf("acquire returned processor %d while all were busy", v.index)
	default:
	}
	p.release(a)
	v := <-got
	if v != a {
		t.Errorf("waiter got processor %d, want the released processor %d", v.index, a.index)
	}
	if len(fb.vps) != 2 {
		t.Errorf("%d processors exist, limit is 2", len(fb.vps))
	}
	p.release(v)
	p.release(b)
}

func TestAcquirePrefersTheLastProcessor(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 3)
	c := newContext(p)
	first, _ := p.acquire(c)
	c.lastVP = first
	other, _ := p.acquire(newContext(p))
	p.release(other)
	p.release(first)
	again, err := p.acquire(c)
	if err != nil || again != first {
		t.Errorf("acquire returned %v, %v, want the last processor %d", again, err, first.index)
	}
	p.release(again)
}

func TestFailedProcessorCreationReturnsTheIndex(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	base := len(fb.vps)
	limitVPs(p, base+1)
	var held []*vcpu
	for range base {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, v)
	}
	defer func() {
		for _, v := range held {
			p.release(v)
		}
	}()
	boom := errors.New("create vp boom")
	fb.vpErr = func(uint32) error { return boom }
	if _, err := p.acquire(newContext(p)); !errors.Is(err, boom) {
		t.Fatalf("acquire returned %v", err)
	}
	fb.vpErr = nil
	v, err := p.acquire(newContext(p))
	if err != nil || v == nil {
		t.Fatalf("the index was lost after a failed creation: %v", err)
	}
	if len(fb.vps) != base+1 {
		t.Errorf("%d processors exist, want %d", len(fb.vps), base+1)
	}
	p.release(v)
}

func TestFailedBringUpDeletesTheProcessor(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	base := len(fb.vps)
	limitVPs(p, base+1)
	var held []*vcpu
	for range base {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, v)
	}
	defer func() {
		for _, v := range held {
			p.release(v)
		}
	}()
	boom := errors.New("set registers boom")
	fb.setErr = func(uint32) error { return boom }
	if _, err := p.acquire(newContext(p)); !errors.Is(err, boom) {
		t.Fatalf("acquire returned %v", err)
	}
	if len(fb.vps) != base {
		t.Errorf("a processor that failed bring-up stays in the partition (%d vs %d)", len(fb.vps), base)
	}
}

func TestCloseCancelsRunningProcessorsAndWaits(t *testing.T) {
	fb := newFakeBackend()
	p, err := newPlatform(fb, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	as := newTestAS(t, p)
	v, leave := activeVP(t, p, fb, as)
	closed := make(chan error)
	go func() { closed <- p.Close() }()
	waitCancels(fb, v, 1)
	select {
	case <-closed:
		t.Fatal("Close returned while a processor ran guest code")
	default:
	}
	leave()
	if err := <-closed; err != nil {
		t.Errorf("Close returned %v", err)
	}
	if len(fb.vps) != 0 {
		t.Error("a processor survives Close")
	}
}

func TestKickAndWaitReSendsALostCancel(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	as := newTestAS(t, p)
	v, leave := activeVP(t, p, fb, as)
	done := make(chan struct{})
	go func() {
		v.kickAndWait()
		close(done)
	}()
	// The first cancel brings no reaction, as if it arrived too early. The
	// timer sends a second one.
	waitCancels(fb, v, 2)
	leave()
	<-done
}

func TestAcquireSerializesProcessorCreationInOrder(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{processors: 4})
	base := len(fb.vps)
	held := make([]*vcpu, base)
	for i := range held {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		held[i] = v
	}
	defer func() {
		for _, v := range held {
			if v != nil {
				p.release(v)
			}
		}
	}()

	workers := 4 - base
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unblockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var orderMu sync.Mutex
	var order []uint32

	fb.onCreateVP = func(index uint32) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		orderMu.Lock()
		order = append(order, index)
		first := len(order) == 1
		orderMu.Unlock()

		if first {
			close(firstEntered)
			<-releaseFirst
		}
	}

	got := make([]*vcpu, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	defer func() {
		unblockFirst()
		wg.Wait()
		for i, v := range got {
			if v != nil {
				p.release(v)
				got[i] = nil
			}
		}
	}()

	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i], errs[i] = p.acquire(newContext(p))
		}(i)
	}

	<-firstEntered
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		w := p.waiters
		p.mu.Unlock()
		if w == workers-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d waiters during in-flight createVP, got %d", workers-1, w)
		}
		runtime.Gosched()
	}
	unblockFirst()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("acquire[%d] returned %v", i, err)
		}
	}
	if peak := maxInFlight.Load(); peak != 1 {
		t.Fatalf("max concurrent createVP calls = %d, want 1", peak)
	}
	wantOrder := make([]uint32, workers)
	for i := range wantOrder {
		wantOrder[i] = uint32(base + i)
	}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("createVP index order = %v, want %v", order, wantOrder)
	}
}

func TestCloseWaitsForInFlightProcessorCreation(t *testing.T) {
	fb := newFakeBackend()
	p, err := newPlatform(fb, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	base := len(fb.vps)
	held := make([]*vcpu, base)
	for i := range held {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		held[i] = v
	}
	releaseHeld := func() {
		for i, v := range held {
			if v != nil {
				p.release(v)
				held[i] = nil
			}
		}
	}
	defer releaseHeld()

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	fb.onCreateVP = func(uint32) {
		close(entered)
		<-release
	}

	acqErr := make(chan error, 1)
	go func() {
		v, err := p.acquire(newContext(p))
		if v != nil {
			p.release(v)
		}
		acqErr <- err
	}()
	<-entered
	// Release pre-existing VPs so Close waits exclusively on the in-flight createVP.
	releaseHeld()

	closeErr := make(chan error, 1)
	go func() {
		closeErr <- p.Close()
	}()
	acqDone, closeDone := false, false
	defer func() {
		unblock()
		if !acqDone {
			<-acqErr
		}
		if !closeDone {
			<-closeErr
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Close did not mark platform closed within 10s")
		}
		runtime.Gosched()
	}
	select {
	case err := <-closeErr:
		closeDone = true
		t.Fatalf("Close returned %v while createVP was still in flight", err)
	default:
	}

	unblock()
	acqDone = true
	if err := <-acqErr; !errors.Is(err, errClosed) {
		t.Fatalf("acquire returned %v, want %v", err, errClosed)
	}
	closeDone = true
	if err := <-closeErr; err != nil {
		t.Fatalf("Close returned %v", err)
	}
	fb.mu.Lock()
	remaining := len(fb.vps)
	open := fb.partitionOpen
	fb.mu.Unlock()
	if remaining != 0 || open {
		t.Fatalf("after Close: %d processors remain, partitionOpen=%v", remaining, open)
	}
}

func TestAcquireWaiterRetriesIndexAfterFailedCreation(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{processors: 3})
	base := len(fb.vps)
	limitVPs(p, base+2)
	held := make([]*vcpu, base)
	for i := range held {
		v, err := p.acquire(newContext(p))
		if err != nil {
			t.Fatal(err)
		}
		held[i] = v
	}
	defer func() {
		for _, v := range held {
			if v != nil {
				p.release(v)
			}
		}
	}()

	boom := errors.New("transient createVP failure")
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unblockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	var calls atomic.Int32

	fb.onCreateVP = func(uint32) {
		if calls.Add(1) == 1 {
			close(firstEntered)
			<-releaseFirst
		}
	}
	fb.vpErr = func(uint32) error {
		if calls.Load() == 1 {
			return boom
		}
		return nil
	}

	type result struct {
		v   *vcpu
		err error
	}
	firstRes := make(chan result, 1)
	secondRes := make(chan result, 1)
	firstDone, secondDone := false, false
	defer func() {
		unblockFirst()
		if !firstDone {
			if r := <-firstRes; r.v != nil {
				p.release(r.v)
			}
		}
		if !secondDone {
			if r := <-secondRes; r.v != nil {
				p.release(r.v)
			}
		}
	}()

	go func() {
		v, err := p.acquire(newContext(p))
		firstRes <- result{v: v, err: err}
	}()
	<-firstEntered

	go func() {
		v, err := p.acquire(newContext(p))
		secondRes <- result{v: v, err: err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		w := p.waiters
		p.mu.Unlock()
		if w == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 1 waiter during failed createVP, got %d", w)
		}
		runtime.Gosched()
	}

	unblockFirst()
	firstDone = true
	r1 := <-firstRes
	if r1.v != nil {
		p.release(r1.v)
	}
	if !errors.Is(r1.err, boom) {
		t.Fatalf("first acquire = (%v, %v), want %v", r1.v, r1.err, boom)
	}
	secondDone = true
	r2 := <-secondRes
	if r2.v != nil {
		defer p.release(r2.v)
	}
	if r2.err != nil || r2.v == nil {
		t.Fatalf("second acquire = (%v, %v), want valid vcpu", r2.v, r2.err)
	}
	if r2.v.index != uint32(base) {
		t.Fatalf("retried processor index = %d, want %d", r2.v.index, base)
	}
}

func waitForWaiters(t *testing.T, p *Platform, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.mu.Lock()
		got := p.waiters
		p.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiters = %d, want %d within 10s", got, want)
		}
		runtime.Gosched()
	}
}

func TestAcquireDirectHandoffFIFO(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)

	v0, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := p.acquire(newContext(p))
	if err != nil {
		p.release(v0)
		t.Fatal(err)
	}
	held := map[*vcpu]bool{v0: true, v1: true}
	release := func(v *vcpu) {
		delete(held, v)
		p.release(v)
	}

	type res struct {
		v   *vcpu
		err error
	}
	ch := make([]chan res, 3)
	ctxs := []*Context{newContext(p), newContext(p), newContext(p)}
	done := make([]bool, 3)
	for i := range ch {
		ch[i] = make(chan res, 1)
		go func(i int, c *Context) {
			v, err := p.acquireForAS(c, 1)
			ch[i] <- res{v: v, err: err}
		}(i, ctxs[i])
		waitForWaiters(t, p, i+1)
	}
	defer func() {
		for i, c := range ctxs {
			if !done[i] {
				c.NotifyInterrupt()
			}
		}
		for i := range ch {
			if done[i] {
				continue
			}
			if r := <-ch[i]; r.v != nil {
				held[r.v] = true
			}
		}
		for v := range held {
			p.release(v)
		}
	}()

	release(v0)
	select {
	case r := <-ch[0]:
		done[0] = true
		if r.v != nil {
			held[r.v] = true
		}
		if r.err != nil || r.v != v0 {
			t.Fatalf("waiter 0 got (%v, %v), want v0", r.v, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter 0 did not receive v0")
	}

	release(v1)
	select {
	case r := <-ch[1]:
		done[1] = true
		if r.v != nil {
			held[r.v] = true
		}
		if r.err != nil || r.v != v1 {
			t.Fatalf("waiter 1 got (%v, %v), want v1", r.v, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter 1 did not receive v1")
	}

	release(v0)
	select {
	case r := <-ch[2]:
		done[2] = true
		if r.v != nil {
			held[r.v] = true
		}
		if r.err != nil || r.v != v0 {
			t.Fatalf("waiter 2 got (%v, %v), want v0", r.v, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter 2 did not receive v0")
	}
}

func TestAcquireWaiterNotStarvedByFastBargeIn(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)

	// Pre-create both VPs so all goroutines compete in the steady-state pool.
	init0, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	init1, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	p.release(init0)
	p.release(init1)

	var stop atomic.Bool
	var callerAcqs atomic.Int64
	var started sync.WaitGroup
	var callers sync.WaitGroup
	for range 2 {
		started.Add(1)
		callers.Add(1)
		c := newContext(p)
		go func() {
			defer callers.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			first := true
			for !stop.Load() {
				v, err := p.acquireForAS(c, 1)
				if err != nil {
					t.Errorf("caller acquire: %v", err)
					return
				}
				c.lastVP = v
				if first {
					started.Done()
					first = false
				}
				// Hold the vCPU briefly outside p.mu, matching a fast guest
				// syscall run (~15us), so p.mu stays uncontended and release
				// followed immediately by acquire exercises barge-in behavior.
				until := time.Now().Add(15 * time.Microsecond)
				for time.Now().Before(until) {
				}
				callerAcqs.Add(1)
				p.release(v)
			}
		}()
	}
	started.Wait()

	const wantRounds = 200
	toggler := newContext(p)
	var waitedCallerAcqs atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for range wantRounds {
			// Measure caller acquisitions strictly while toggler is waiting
			// inside acquireForAS so host OS preemption outside acquireForAS
			// cannot skew the fairness check on busy CI runners.
			before := callerAcqs.Load()
			v, err := p.acquireForAS(toggler, 1)
			waitedCallerAcqs.Add(callerAcqs.Load() - before)
			if err != nil {
				t.Errorf("toggler acquire: %v", err)
				return
			}
			toggler.lastVP = v
			p.release(v)
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		stop.Store(true)
		callers.Wait()
		t.Fatalf("toggler starved for 5s (callers completed %d acquisitions)", callerAcqs.Load())
	}
	stop.Store(true)
	callers.Wait()

	delta := waitedCallerAcqs.Load()
	// With 2 callers and 1 toggler sharing 2 VPs in FIFO handoff, callers must
	// not barge ahead by orders of magnitude while the toggler waits.
	if delta > wantRounds*25 {
		t.Fatalf("callers completed %d acquisitions while toggler waited across %d rounds (ratio %.1fx > 25x): barge-in starvation",
			delta, wantRounds, float64(delta)/float64(wantRounds))
	}
}

func TestAcquireWaiterInterruptUnlinksFromMiddle(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 1)

	v0, err := p.acquire(newContext(p))
	if err != nil {
		t.Fatal(err)
	}
	held := map[*vcpu]bool{v0: true}
	release := func(v *vcpu) {
		delete(held, v)
		p.release(v)
	}

	type res struct {
		v   *vcpu
		err error
	}
	ctxs := []*Context{newContext(p), newContext(p), newContext(p)}
	ch := make([]chan res, 3)
	done := make([]bool, 3)
	for i, c := range ctxs {
		ch[i] = make(chan res, 1)
		go func(i int, c *Context) {
			v, err := p.acquireForAS(c, 1)
			ch[i] <- res{v: v, err: err}
		}(i, c)
		waitForWaiters(t, p, i+1)
	}
	defer func() {
		for i, c := range ctxs {
			if !done[i] {
				c.NotifyInterrupt()
			}
		}
		for i := range ch {
			if done[i] {
				continue
			}
			if r := <-ch[i]; r.v != nil {
				held[r.v] = true
			}
		}
		for v := range held {
			p.release(v)
		}
	}()

	ctxs[1].NotifyInterrupt()
	select {
	case r := <-ch[1]:
		done[1] = true
		if r.v != nil {
			held[r.v] = true
		}
		if !errors.Is(r.err, platform.ErrContextInterrupt) || r.v != nil {
			t.Fatalf("interrupted waiter = (%v, %v), want (nil, ErrContextInterrupt)", r.v, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interrupted middle waiter did not return")
	}
	waitForWaiters(t, p, 2)

	release(v0)
	r0 := <-ch[0]
	done[0] = true
	if r0.v != nil {
		held[r0.v] = true
	}
	if r0.err != nil || r0.v != v0 {
		t.Fatalf("waiter 0 got (%v, %v), want v0", r0.v, r0.err)
	}
	release(v0)
	r2 := <-ch[2]
	done[2] = true
	if r2.v != nil {
		held[r2.v] = true
	}
	if r2.err != nil || r2.v != v0 {
		t.Fatalf("waiter 2 got (%v, %v), want v0", r2.v, r2.err)
	}
}

func TestAcquireHandoffEvictsFPOutsidePlatformMutex(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 2)

	owner := newContext(p)
	bystander := newContext(p)
	waiter := newContext(p)

	v0, err := p.acquire(owner)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := p.acquire(bystander)
	if err != nil {
		p.release(v0)
		t.Fatal(err)
	}
	v0Released := false
	v1Released := false
	defer func() {
		if !v0Released {
			p.release(v0)
		}
		if !v1Released {
			p.release(v1)
		}
	}()

	owner.fpVP.Store(v0)
	owner.fpWhere.Store(uint32(fpOnVP))
	p.mu.Lock()
	v0.fpOwner = owner
	p.mu.Unlock()

	waiterDone := make(chan *vcpu, 1)
	go func() {
		v, err := p.acquire(waiter)
		if err != nil {
			t.Errorf("waiter acquire: %v", err)
			waiterDone <- nil
			return
		}
		waiterDone <- v
	}()
	waitForWaiters(t, p, 1)

	inEvict := make(chan struct{})
	releaseEvict := make(chan struct{})
	var unblockOnce sync.Once
	unblockEvict := func() { unblockOnce.Do(func() { close(releaseEvict) }) }
	defer unblockEvict()
	var blockedOnce atomic.Bool
	blockHook := func(index uint32) error {
		if index == v0.index && blockedOnce.CompareAndSwap(false, true) {
			close(inEvict)
			<-releaseEvict
		}
		return nil
	}
	if p.arm64 {
		fb.getErr = blockHook
	} else {
		v0.xsaveCurrent = false
		fb.onGetXsave = blockHook
	}

	releaseDone := make(chan struct{})
	v0Released = true
	go func() {
		defer close(releaseDone)
		p.release(v0)
	}()

	select {
	case <-inEvict:
	case <-time.After(5 * time.Second):
		unblockEvict()
		<-releaseDone
		if got := <-waiterDone; got != nil {
			p.release(got)
		}
		t.Fatal("release handoff did not enter owner.evictLocked(v0)")
	}

	// While owner's release handoff is blocked inside readFP(v0), bystander
	// must be able to release and re-acquire v1 without blocking on p.mu.
	bystanderDone := make(chan error, 1)
	v1Released = true
	go func() {
		p.release(v1)
		v, err := p.acquire(bystander)
		if err != nil {
			bystanderDone <- err
			return
		}
		p.release(v)
		bystanderDone <- nil
	}()
	select {
	case err := <-bystanderDone:
		if err != nil {
			unblockEvict()
			<-releaseDone
			if got := <-waiterDone; got != nil {
				p.release(got)
			}
			t.Fatalf("bystander release/acquire failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		unblockEvict()
		<-releaseDone
		if got := <-waiterDone; got != nil {
			p.release(got)
		}
		t.Fatal("bystander blocked on Platform.mu during handoff FP eviction")
	}

	unblockEvict()
	<-releaseDone
	got := <-waiterDone
	if got != nil {
		defer p.release(got)
	}
	if got != v0 {
		t.Fatalf("waiter got %v, want v0", got)
	}
	if fpWhere(owner.fpWhere.Load()) != fpSaved {
		t.Errorf("owner fpWhere = %d, want fpSaved", owner.fpWhere.Load())
	}
}

func TestAcquireHandoffRespectsCloseDuringEvict(t *testing.T) {
	fb := newFakeBackend()
	p, err := newPlatform(fb, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	limitVPs(p, 1)

	owner := newContext(p)
	waiter1 := newContext(p)
	waiter2 := newContext(p)

	v0, err := p.acquire(owner)
	if err != nil {
		t.Fatal(err)
	}
	owner.fpVP.Store(v0)
	owner.fpWhere.Store(uint32(fpOnVP))
	p.mu.Lock()
	v0.fpOwner = owner
	p.mu.Unlock()

	err1 := make(chan error, 1)
	go func() {
		v, err := p.acquire(waiter1)
		if v != nil {
			p.release(v)
		}
		err1 <- err
	}()
	waitForWaiters(t, p, 1)

	err2 := make(chan error, 1)
	go func() {
		v, err := p.acquire(waiter2)
		if v != nil {
			p.release(v)
		}
		err2 <- err
	}()
	waitForWaiters(t, p, 2)

	inEvict := make(chan struct{})
	releaseEvict := make(chan struct{})
	var blockedOnce atomic.Bool
	blockHook := func(index uint32) error {
		if index == v0.index && blockedOnce.CompareAndSwap(false, true) {
			close(inEvict)
			<-releaseEvict
		}
		return nil
	}
	if p.arm64 {
		fb.getErr = blockHook
	} else {
		v0.xsaveCurrent = false
		fb.onGetXsave = blockHook
	}

	releaseDone := make(chan struct{})
	go func() {
		defer close(releaseDone)
		p.release(v0)
	}()
	<-inEvict

	closeErr := make(chan error, 1)
	go func() {
		closeErr <- p.Close()
	}()

	// waiter2 is still queued and must return errClosed immediately.
	select {
	case err := <-err2:
		if !errors.Is(err, errClosed) {
			close(releaseEvict)
			t.Fatalf("waiter2 = %v, want errClosed", err)
		}
	case <-time.After(5 * time.Second):
		close(releaseEvict)
		t.Fatal("queued waiter2 did not wake on Close")
	}

	// Close must wait for v0 to finish handoff and release.
	select {
	case err := <-closeErr:
		close(releaseEvict)
		t.Fatalf("Close returned %v while handoff eviction was still in flight", err)
	default:
	}

	close(releaseEvict)
	<-releaseDone
	if err := <-err1; !errors.Is(err, errClosed) {
		t.Fatalf("waiter1 = %v, want errClosed", err)
	}
	if err := <-closeErr; err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
}

func TestAcquireReleaseDoesNotBargeAheadOfQueuedWaiter(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 1)

	caller := newContext(p)
	waiter := newContext(p)

	v0, err := p.acquireForAS(caller, 1)
	if err != nil {
		t.Fatal(err)
	}
	caller.lastVP = v0

	waiterGot := make(chan *vcpu, 1)
	waiterRelease := make(chan struct{})
	var releaseWaiterOnce sync.Once
	unblockWaiter := func() { releaseWaiterOnce.Do(func() { close(waiterRelease) }) }
	waiterDone := make(chan struct{})
	go func() {
		defer close(waiterDone)
		v, err := p.acquireForAS(waiter, 1)
		if err != nil {
			t.Errorf("waiter acquire: %v", err)
			waiterGot <- nil
			return
		}
		waiterGot <- v
		<-waiterRelease
		p.release(v)
	}()
	waitForWaiters(t, p, 1)

	// Releasing v0 and immediately calling acquireForAS on the same goroutine
	// must hand v0 to the queued waiter instead of barging ahead.
	callerReacquired := make(chan *vcpu, 1)
	callerDone := false
	go func() {
		p.release(v0)
		v, err := p.acquireForAS(caller, 1)
		if err != nil {
			t.Errorf("caller reacquire: %v", err)
			callerReacquired <- nil
			return
		}
		callerReacquired <- v
	}()
	defer func() {
		unblockWaiter()
		<-waiterDone
		if !callerDone {
			if cv := <-callerReacquired; cv != nil {
				p.release(cv)
			}
		}
	}()

	var wv *vcpu
	select {
	case wv = <-waiterGot:
		if wv != v0 {
			t.Fatalf("waiter got %v, want v0", wv)
		}
	case cv := <-callerReacquired:
		callerDone = true
		if cv != nil {
			p.release(cv)
		}
		t.Fatal("caller barged ahead of queued waiter")
	case <-time.After(5 * time.Second):
		t.Fatal("neither waiter nor caller acquired v0")
	}

	// While waiter holds v0, caller must remain queued.
	select {
	case cv := <-callerReacquired:
		callerDone = true
		if cv != nil {
			p.release(cv)
		}
		t.Fatal("caller acquired a vCPU while waiter held the only vCPU")
	default:
	}

	unblockWaiter()
	<-waiterDone
	select {
	case cv := <-callerReacquired:
		callerDone = true
		if cv != nil {
			defer p.release(cv)
		}
		if cv != v0 {
			t.Fatalf("caller reacquired %v, want v0", cv)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("caller did not reacquire v0 after waiter released it")
	}
}

func TestAcquireHandoffForwardsOnInterruptDuringEvict(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{})
	limitVPs(p, 1)

	owner := newContext(p)
	waiter1 := newContext(p)
	waiter2 := newContext(p)

	v0, err := p.acquire(owner)
	if err != nil {
		t.Fatal(err)
	}
	owner.fpVP.Store(v0)
	owner.fpWhere.Store(uint32(fpOnVP))
	p.mu.Lock()
	v0.fpOwner = owner
	p.mu.Unlock()

	type res struct {
		v   *vcpu
		err error
	}
	res1 := make(chan res, 1)
	go func() {
		v, err := p.acquire(waiter1)
		res1 <- res{v: v, err: err}
	}()
	waitForWaiters(t, p, 1)

	res2 := make(chan res, 1)
	go func() {
		v, err := p.acquire(waiter2)
		res2 <- res{v: v, err: err}
	}()
	waitForWaiters(t, p, 2)

	inEvict := make(chan struct{})
	releaseEvict := make(chan struct{})
	var unblockOnce sync.Once
	unblockEvict := func() { unblockOnce.Do(func() { close(releaseEvict) }) }
	defer unblockEvict()
	var blockedOnce atomic.Bool
	blockHook := func(index uint32) error {
		if index == v0.index && blockedOnce.CompareAndSwap(false, true) {
			close(inEvict)
			<-releaseEvict
		}
		return nil
	}
	if p.arm64 {
		fb.getErr = blockHook
	} else {
		v0.xsaveCurrent = false
		fb.onGetXsave = blockHook
	}

	releaseDone := make(chan struct{})
	go func() {
		defer close(releaseDone)
		p.release(v0)
	}()
	<-inEvict

	// Interrupt waiter1 after release already dequeued it for handoff.
	// Once eviction finishes, waiter1 must return ErrContextInterrupt and
	// forward v0 to waiter2.
	waiter1.NotifyInterrupt()
	unblockEvict()
	<-releaseDone

	r1 := <-res1
	if r1.v != nil {
		defer p.release(r1.v)
	}
	if !errors.Is(r1.err, platform.ErrContextInterrupt) || r1.v != nil {
		t.Fatalf("waiter1 = (%v, %v), want (nil, ErrContextInterrupt)", r1.v, r1.err)
	}
	r2 := <-res2
	if r2.v != nil {
		defer p.release(r2.v)
	}
	if r2.err != nil || r2.v != v0 {
		t.Fatalf("waiter2 = (%v, %v), want (v0, nil)", r2.v, r2.err)
	}
}
