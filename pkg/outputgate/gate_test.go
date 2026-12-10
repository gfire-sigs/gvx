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

package outputgate

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// waitResult starts a wait for t and returns a function that reports whether
// the wait ended, and its error.
func waitResult(g *Gate, t Ticket) func() (done bool, err error) {
	ch := make(chan error, 1)
	go func() { ch <- g.Wait(context.Background(), t) }()
	return func() (bool, error) {
		synctest.Wait()
		select {
		case err := <-ch:
			return true, err
		default:
			return false, nil
		}
	}
}

func TestIdleGateHoldsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		g.NewSource("data")
		if !g.Idle() {
			t.Errorf("a gate without a promise is not idle")
		}
		if err := g.WaitNow(context.Background()); err != nil {
			t.Errorf("WaitNow on an idle gate: %v", err)
		}
		if done, err := waitResult(&g, g.Ticket())(); !done || err != nil {
			t.Errorf("wait for an empty ticket: done %v, error %v", done, err)
		}
	})
}

func TestWaitEndsWhenThePromiseIsDurable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		s.Promised(1)
		if g.Idle() {
			t.Fatalf("the gate is idle while a promise waits")
		}
		result := waitResult(&g, g.Ticket())
		if done, _ := result(); done {
			t.Fatalf("the wait ended before the promise was durable")
		}
		s.Durable(1)
		if done, err := result(); !done || err != nil {
			t.Errorf("after the durable event: done %v, error %v", done, err)
		}
		if !g.Idle() {
			t.Errorf("the gate is not idle after the last promise is durable")
		}
	})
}

// TestTicketNeedsOnlyThePromisesOfItsMoment checks that an output does not
// wait for a sync call that returned after the guest produced the output.
func TestTicketNeedsOnlyThePromisesOfItsMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		s.Promised(1)
		early := g.Ticket()
		s.Promised(2)
		late := g.Ticket()
		earlyResult, lateResult := waitResult(&g, early), waitResult(&g, late)
		s.Durable(1)
		if done, err := earlyResult(); !done || err != nil {
			t.Errorf("ticket of promise 1 after durable 1: done %v, error %v", done, err)
		}
		if done, _ := lateResult(); done {
			t.Errorf("ticket of promise 2 ended at durable 1")
		}
		s.Durable(2)
		if done, err := lateResult(); !done || err != nil {
			t.Errorf("ticket of promise 2 after durable 2: done %v, error %v", done, err)
		}
	})
}

func TestTicketNeedsEverySource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		a, b := g.NewSource("a"), g.NewSource("b")
		a.Promised(3)
		b.Promised(1)
		result := waitResult(&g, g.Ticket())
		a.Durable(3)
		if done, _ := result(); done {
			t.Fatalf("the wait ended while volume b had a promise")
		}
		// A source that joins later does not change the ticket.
		c := g.NewSource("c")
		c.Promised(1)
		b.Durable(1)
		if done, err := result(); !done || err != nil {
			t.Errorf("after both volumes are durable: done %v, error %v", done, err)
		}
		if g.Idle() {
			t.Errorf("the gate is idle while volume c has a promise")
		}
	})
}

// TestDurableCanArriveBeforePromised checks the order that a volume can
// produce: its flusher reports an epoch before the sync call reports it.
func TestDurableCanArriveBeforePromised(t *testing.T) {
	var g Gate
	s := g.NewSource("data")
	s.Durable(1)
	s.Promised(1)
	if !g.Idle() {
		t.Errorf("the gate waits for a promise that is durable")
	}
	s.Promised(2)
	s.Durable(1)
	if g.Idle() {
		t.Errorf("the gate is idle while promise 2 waits")
	}
	if promised, durable := s.Epochs(); promised != 2 || durable != 1 {
		t.Errorf("Epochs() = (%d, %d), want (2, 1)", promised, durable)
	}
}

func TestFailureClosesTheGateForGood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		lost := errors.New("flush failed")
		var mu sync.Mutex
		var reported []error
		g.OnFailure(func(err error) {
			mu.Lock()
			reported = append(reported, err)
			mu.Unlock()
		})
		s.Promised(1)
		result := waitResult(&g, g.Ticket())
		s.Failed(lost)
		s.Failed(errors.New("second failure"))
		if done, err := result(); !done || !errors.Is(err, lost) {
			t.Errorf("wait after the failure: done %v, error %v, want the failure", done, err)
		}
		// A later flush must not open the gate again.
		s.Durable(1)
		if g.Idle() {
			t.Errorf("the gate is idle after a failure")
		}
		if err := g.WaitNow(context.Background()); !errors.Is(err, lost) {
			t.Errorf("WaitNow after the failure = %v, want the failure", err)
		}
		if err := g.Wait(context.Background(), Ticket{}); !errors.Is(err, lost) {
			t.Errorf("wait for an empty ticket after the failure = %v, want the failure", err)
		}
		if !errors.Is(g.Err(), lost) {
			t.Errorf("Err() = %v, want the failure", g.Err())
		}
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(reported) != 1 || !errors.Is(reported[0], lost) {
			t.Errorf("the failure function got %v, want one call with the failure", reported)
		}
	})
}

func TestCloseEndsWaitsWithoutAFailureReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		called := false
		g.OnFailure(func(error) { called = true })
		s.Promised(1)
		result := waitResult(&g, g.Ticket())
		g.Close()
		if done, err := result(); !done || !errors.Is(err, ErrClosed) {
			t.Errorf("wait after Close: done %v, error %v, want ErrClosed", done, err)
		}
		synctest.Wait()
		if called {
			t.Errorf("Close ran the failure function")
		}
	})
}

func TestWaitEndsWithTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		s.Promised(1)
		ctx, cancel := context.WithCancel(context.Background())
		ch := make(chan error, 1)
		go func() { ch <- g.Wait(ctx, g.Ticket()) }()
		synctest.Wait()
		cancel()
		if err := <-ch; !errors.Is(err, context.Canceled) {
			t.Errorf("wait with a canceled context = %v", err)
		}
	})
}

// TestWaitStoredDoesNotEndWithTheClose makes sure that the close of the gate
// does not end the wait of an output for a store of the host. The sandbox
// closes the gate before it releases its mounts, and the last pages of a
// mapping must not be lost then.
func TestWaitStoredDoesNotEndWithTheClose(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	src.Promised(1)
	done := make(chan error, 1)
	go func() { done <- g.WaitStored(context.Background()) }()
	g.Close()
	select {
	case err := <-done:
		t.Fatalf("WaitStored returned %v at the close, while its promise waits", err)
	case <-time.After(20 * time.Millisecond):
	}
	if err := g.WaitNow(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("WaitNow on the closed gate = %v, want ErrClosed", err)
	}
	// The unmount of the volume flushes it after the close of the gate.
	src.Durable(1)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WaitStored after the durable event: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("WaitStored did not return after the durable event")
	}
	if err := g.WaitStored(context.Background()); err != nil {
		t.Fatalf("WaitStored on a closed gate without a promise: %v", err)
	}
}

// TestWaitStoredEndsWithALostChange makes sure that the wait ends with an
// error when a volume loses a promise, before and after the close of the
// gate.
func TestWaitStoredEndsWithALostChange(t *testing.T) {
	lostErr := errors.New("flush failed")
	for _, closeFirst := range []bool{false, true} {
		var g Gate
		src := g.NewSource("data")
		src.Promised(1)
		done := make(chan error, 1)
		go func() { done <- g.WaitStored(context.Background()) }()
		if closeFirst {
			g.Close()
		}
		time.Sleep(10 * time.Millisecond)
		src.Failed(lostErr)
		select {
		case err := <-done:
			if !errors.Is(err, lostErr) {
				t.Fatalf("close first %t: WaitStored = %v, want the lost change", closeFirst, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("close first %t: WaitStored did not return after a lost change", closeFirst)
		}
		if err := g.WaitStored(context.Background()); !errors.Is(err, lostErr) {
			t.Fatalf("close first %t: a later WaitStored = %v, want the lost change", closeFirst, err)
		}
	}
}

// TestWaitStoredEndsWithTheContext makes sure that the context of the caller
// ends the wait.
func TestWaitStoredEndsWithTheContext(t *testing.T) {
	var g Gate
	src := g.NewSource("data")
	src.Promised(1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.WaitStored(ctx) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("WaitStored = %v, want the end of its context", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("WaitStored did not return after its context ended")
	}
	src.Durable(1)
}

// demands records the calls of a demand function.
type demands struct {
	mu     sync.Mutex
	epochs []uint64
}

func (d *demands) record(epoch uint64) {
	d.mu.Lock()
	d.epochs = append(d.epochs, epoch)
	d.mu.Unlock()
}

func (d *demands) max() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	var m uint64
	for _, e := range d.epochs {
		m = max(m, e)
	}
	return m
}

// TestWaitTellsTheVolumeThatAnOutputWaits makes sure that the gate reports a
// wait for a promise to the volume of the promise, with the promise that the
// output needs, and that it reports nothing while no output waits. The
// volume starts its host flush on this report.
func TestWaitTellsTheVolumeThatAnOutputWaits(t *testing.T) {
	for _, stored := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var g Gate
			a, b := g.NewSource("a"), g.NewSource("b")
			var da, db demands
			a.SetDemand(da.record)
			b.SetDemand(db.record)
			a.Promised(1)
			a.Promised(2)
			synctest.Wait()
			if got := da.max(); got != 0 {
				t.Fatalf("stored %t: the gate reported an output for promise %d while no output waits", stored, got)
			}
			done := make(chan error, 1)
			go func() {
				if stored {
					done <- g.WaitStored(context.Background())
				} else {
					done <- g.WaitNow(context.Background())
				}
			}()
			synctest.Wait()
			if got := da.max(); got != 2 {
				t.Fatalf("stored %t: the volume heard of an output for promise %d, want 2", stored, got)
			}
			if got := db.max(); got != 0 {
				t.Fatalf("stored %t: a volume without a promise heard of an output for promise %d", stored, got)
			}
			// A later promise is not a part of the wait.
			a.Promised(3)
			a.Durable(2)
			if err := <-done; err != nil {
				t.Fatalf("stored %t: the wait returned %v", stored, err)
			}
			if got := da.max(); got != 2 {
				t.Fatalf("stored %t: the volume heard of an output for promise %d, want 2", stored, got)
			}
			a.Durable(3)
		})
	}
}

// TestWaitNamesThePromiseOfTheOutput makes sure that the report names the
// promise that the output depends on, and that a volume whose promises are
// durable gets no report.
func TestWaitNamesThePromiseOfTheOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		a, b := g.NewSource("a"), g.NewSource("b")
		var da, db demands
		a.SetDemand(da.record)
		b.SetDemand(db.record)
		b.Promised(1)
		b.Durable(1)
		a.Promised(1)
		ticket := g.Ticket()
		a.Promised(2)
		done := make(chan error, 1)
		go func() { done <- g.Wait(context.Background(), ticket) }()
		synctest.Wait()
		if got := da.max(); got != 1 {
			t.Fatalf("the volume heard of an output for promise %d, want 1", got)
		}
		db.mu.Lock()
		calls := len(db.epochs)
		db.mu.Unlock()
		if calls != 0 {
			t.Fatalf("a volume whose promises are durable got %d reports", calls)
		}
		a.Durable(1)
		if err := <-done; err != nil {
			t.Fatalf("the wait returned %v", err)
		}
		a.Durable(2)
	})
}

// TestQueueTellsTheVolumeThatAnOutputWaits makes sure that an output in a
// queue is an output that waits.
func TestQueueTellsTheVolumeThatAnOutputWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var d demands
		s.SetDemand(d.record)
		released := make(chan string, 1)
		q := NewQueue(&g, 1<<20, func(item string) { released <- item }, func(string) {})
		s.Promised(1)
		if got := q.Send("line", 4); got != Held {
			t.Fatalf("Send = %v, want Held", got)
		}
		synctest.Wait()
		if got := d.max(); got != 1 {
			t.Fatalf("the volume heard of an output for promise %d, want 1", got)
		}
		s.Durable(1)
		if got := <-released; got != "line" {
			t.Fatalf("the queue released %q", got)
		}
	})
}
