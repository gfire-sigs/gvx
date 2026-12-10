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
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestDepsOfAPartThatSawNoPromiseAreEmpty(t *testing.T) {
	var g Gate
	data := g.NewSource("data")
	d := g.NewDeps()
	data.Promised(3)
	if !d.Clean() || !d.Ticket().Empty() {
		t.Errorf("a part that saw no promise depends on one")
	}
	if !g.Ready(d.Ticket()) {
		t.Errorf("the ticket of a part that saw no promise is not ready")
	}
}

func TestDepsKeepTheNewestPromiseOfEachVolume(t *testing.T) {
	var g Gate
	data := g.NewSource("data")
	log := g.NewSource("log")
	d := g.NewDeps()

	data.Promised(2)
	if !d.Add(g.Ticket()) {
		t.Fatalf("Add of a new promise reports no growth")
	}
	if d.Add(g.Ticket()) {
		t.Errorf("Add of the same promise reports growth")
	}
	log.Promised(7)
	other := g.NewDeps()
	other.AddAll()
	data.Promised(5)

	// d saw data 2, and then everything that other saw: data 2 and log 7.
	d.Add(other.Ticket())
	ticket := d.Ticket()
	data.Durable(2)
	if g.Ready(ticket) {
		t.Errorf("the ticket is ready before the promise of the log volume is durable")
	}
	log.Durable(7)
	if !g.Ready(ticket) {
		t.Errorf("the ticket waits for the promise 5 of the data volume, which the part never saw")
	}
}

func TestDepsForgetDurablePromises(t *testing.T) {
	var g Gate
	data := g.NewSource("data")
	d := g.NewDeps()
	data.Promised(4)
	d.AddAll()
	if d.Clean() {
		t.Fatalf("the set is clean after it took a promise")
	}
	data.Durable(3)
	if d.Ticket().Empty() {
		t.Fatalf("the set forgot promise 4 when only promise 3 was durable")
	}
	data.Durable(4)
	if !d.Ticket().Empty() || !d.Clean() {
		t.Errorf("the set still holds a durable promise")
	}

	// A promise that arrives after the cleanup counts again.
	data.Promised(5)
	d.AddAll()
	if d.Ticket().Empty() {
		t.Errorf("the set lost a promise that it took after the cleanup")
	}
}

func TestJoinNamesThePromisesOfBothTickets(t *testing.T) {
	var g Gate
	data := g.NewSource("data")
	log := g.NewSource("log")
	a, b := g.NewDeps(), g.NewDeps()
	data.Promised(6)
	a.AddAll()
	data.Durable(6)
	data.Promised(8)
	log.Promised(2)
	b.AddAll()
	// a holds data 6, which is durable. b holds data 8 and log 2.
	joined := a.Ticket().Join(b.Ticket())
	if joined.Empty() {
		t.Fatalf("the joined ticket is empty")
	}
	log.Durable(2)
	if g.Ready(joined) {
		t.Errorf("the joined ticket is ready before promise 8 is durable")
	}
	data.Durable(8)
	if !g.Ready(joined) {
		t.Errorf("the joined ticket is not ready after every promise is durable")
	}
	if got := (Ticket{}).Join(Ticket{}); !got.Empty() {
		t.Errorf("two empty tickets join to a ticket with a promise")
	}
}

func TestReadyIsFalseAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		data.Promised(1)
		data.Failed(errors.New("flush"))
		synctest.Wait()
		if g.Ready(Ticket{}) {
			t.Errorf("a gate with a failure reports an empty ticket as ready")
		}
	})
}

// TestQueueReleasesAnOutputWithoutItsOwnPromiseAtOnce is the reason for
// SendTicket. The first output depends on a promise. The second output comes
// from a part of the guest that saw no promise, so it does not wait behind
// the first one.
func TestQueueReleasesAnOutputWithoutItsOwnPromiseAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 100, r.emit, r.drop)
		writer, reader := g.NewDeps(), g.NewDeps()

		data.Promised(1)
		writer.AddAll()
		if got := q.SendTicket("writer", 1, writer.Ticket()); got != Held {
			t.Fatalf("the output of the part with the promise: %v, want Held", got)
		}
		// The queue is not empty, so the output takes a place. The next
		// pass of the queue releases it without a durable event.
		if got := q.SendTicket("reader", 1, reader.Ticket()); got != Held {
			t.Fatalf("an output behind a held output: %v, want Held", got)
		}
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"reader"}) {
			t.Fatalf("before the durable event the queue released %q, want only the output without a promise", emitted)
		}
		data.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"reader", "writer"}) {
			t.Errorf("after the durable event the queue released %q", emitted)
		}
	})
}

// TestQueueSeesAnOutputThatArrivesDuringItsWait sends the outputs of two
// other parts while the queue already waits for the promise of the first
// output. The queue must release an output that needs no promise without a
// durable event, and it must wait for the promise of an output that no
// earlier output shares.
func TestQueueSeesAnOutputThatArrivesDuringItsWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		log := g.NewSource("log")
		var r recorder
		q := NewQueue(&g, 100, r.emit, r.drop)
		writer, logger, reader := g.NewDeps(), g.NewDeps(), g.NewDeps()

		data.Promised(1)
		writer.AddAll()
		q.SendTicket("writer", 1, writer.Ticket())
		// The queue now waits for the promise of the data volume.
		synctest.Wait()

		if got := q.SendTicket("reader", 1, reader.Ticket()); got != Held {
			t.Fatalf("an output behind a held output: %v, want Held", got)
		}
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"reader"}) {
			t.Fatalf("the queue released %q during its wait, want the output without a promise", emitted)
		}

		// The ticket of this output names only the promise of the log
		// volume.
		data.Durable(1)
		data.Promised(2)
		writer.AddAll()
		q.SendTicket("writer 2", 1, writer.Ticket())
		synctest.Wait()
		log.Promised(1)
		logger.Add(Ticket{need: []uint64{0, 1}})
		q.SendTicket("logger", 1, logger.Ticket())
		synctest.Wait()
		log.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"reader", "writer", "logger"}) {
			t.Fatalf("after the promise of the log volume the queue released %q", emitted)
		}
		data.Durable(2)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"reader", "writer", "logger", "writer 2"}) {
			t.Errorf("after every promise: %q", emitted)
		}
	})
}

func TestQueuePassesAnOutputWithADurableTicketWhileAPromiseWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 100, r.emit, r.drop)
		reader := g.NewDeps()
		data.Promised(1)
		if got := q.SendTicket("reader", 1, reader.Ticket()); got != Pass {
			t.Errorf("an output without a promise at an empty queue: %v, want Pass", got)
		}
		if got := q.Send("unknown", 1); got != Held {
			t.Errorf("an output of an unknown part while a promise waits: %v, want Held", got)
		}
		if emitted, _ := r.got(); len(emitted) != 0 {
			t.Fatalf("the queue released %q while the promise waits", emitted)
		}
		data.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"unknown"}) {
			t.Errorf("after the durable event the queue released %q", emitted)
		}
	})
}

// TestQueueKeepsTheOrderOfOnePartUnderLoad runs the queue with real
// goroutines. One part sends numbered outputs while its promises become
// durable, and a second part sends outputs without a promise, which wake the
// queue during its passes. A pass must use the durable promises of one
// moment: with one check for each output, a promise that becomes durable in
// the middle of a pass releases a later output of the part before an earlier
// one.
func TestQueueKeepsTheOrderOfOnePartUnderLoad(t *testing.T) {
	var g Gate
	data := g.NewSource("data")
	var mu sync.Mutex
	var order []int
	q := NewQueue(&g, 1<<30, func(n int) {
		if n >= 0 {
			mu.Lock()
			order = append(order, n)
			mu.Unlock()
		}
	}, nil)
	part, other := g.NewDeps(), g.NewDeps()

	const outputs = 20000
	var promised atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// The volume makes each promise durable a moment after the part
		// took it.
		var durable uint64
		for {
			select {
			case <-done:
				data.Durable(promised.Load())
				return
			default:
			}
			if p := promised.Load(); p > durable {
				durable = p
				data.Durable(p)
			}
			runtime.Gosched()
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			q.SendTicket(-1, 1, other.Ticket())
			runtime.Gosched()
		}
	}()
	passed := 0
	for n := 0; n < outputs; n++ {
		if n%3 == 0 {
			p := promised.Load() + 1
			data.Promised(p)
			part.AddAll()
			promised.Store(p)
		}
		switch q.SendTicket(n, 1, part.Ticket()) {
		case Pass:
			// The queue was empty and the ticket durable: the caller
			// releases the output itself, in its place.
			mu.Lock()
			order = append(order, n)
			mu.Unlock()
			passed++
		case Held:
		default:
			t.Fatalf("output %d: the queue refused it", n)
		}
	}
	close(done)
	wg.Wait()
	if err := q.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != outputs {
		t.Fatalf("the part got %d outputs back, want %d", len(order), outputs)
	}
	for i := 1; i < len(order); i++ {
		if order[i] < order[i-1] {
			t.Fatalf("output %d left before output %d (%d outputs passed an empty queue)", order[i-1], order[i], passed)
		}
	}
}

// TestQueueKeepsTheOrderOfOnePart checks the rule that makes the release by
// ticket safe for a stream. The tickets of one Deps only grow, so a later
// output of the part is never ready before an earlier one.
func TestQueueKeepsTheOrderOfOnePart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		log := g.NewSource("log")
		var r recorder
		q := NewQueue(&g, 100, r.emit, r.drop)
		part, other := g.NewDeps(), g.NewDeps()

		data.Promised(1)
		part.AddAll()
		q.SendTicket("part 1", 1, part.Ticket())
		log.Promised(1)
		other.AddAll()
		q.SendTicket("other", 1, other.Ticket())
		q.SendTicket("part 2", 1, part.Ticket())
		data.Promised(2)
		part.AddAll()
		q.SendTicket("part 3", 1, part.Ticket())

		data.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"part 1", "part 2"}) {
			t.Fatalf("after the first promise of the data volume: %q", emitted)
		}
		data.Durable(2)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"part 1", "part 2"}) {
			t.Fatalf("the third output of the part left before the promise of the log volume, which the part saw: %q", emitted)
		}
		log.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"part 1", "part 2", "other", "part 3"}) {
			t.Errorf("after every promise: %q", emitted)
		}
	})
}

func TestQueueDropsOutputsWithTicketsAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		data := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 100, r.emit, r.drop)
		writer, reader := g.NewDeps(), g.NewDeps()
		data.Promised(1)
		writer.AddAll()
		q.SendTicket("writer", 1, writer.Ticket())
		data.Failed(errors.New("flush"))
		synctest.Wait()
		if got := q.SendTicket("reader", 1, reader.Ticket()); got != Failed {
			t.Errorf("an output without a promise after a failure: %v, want Failed", got)
		}
		if emitted, dropped := r.got(); len(emitted) != 0 || !slices.Equal(dropped, []string{"writer"}) {
			t.Errorf("after the failure: released %q and dropped %q", emitted, dropped)
		}
	})
}
