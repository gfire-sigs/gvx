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
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
)

// recorder collects the outputs that a queue releases and drops.
type recorder struct {
	mu      sync.Mutex
	emitted []string
	dropped []string
}

func (r *recorder) emit(s string) {
	r.mu.Lock()
	r.emitted = append(r.emitted, s)
	r.mu.Unlock()
}

func (r *recorder) drop(s string) {
	r.mu.Lock()
	r.dropped = append(r.dropped, s)
	r.mu.Unlock()
}

func (r *recorder) got() (emitted, dropped []string) {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.emitted), slices.Clone(r.dropped)
}

func TestQueuePassesOutputOfAnIdleGate(t *testing.T) {
	var g Gate
	g.NewSource("data")
	var r recorder
	q := NewQueue(&g, 10, r.emit, r.drop)
	if !q.Idle() {
		t.Errorf("a queue of an idle gate is not idle")
	}
	if got := q.Send("a", 1); got != Pass {
		t.Errorf("Send on an idle gate = %v, want Pass", got)
	}
	if len(r.emitted) != 0 {
		t.Errorf("the queue released an output that it did not take")
	}
}

func TestQueueHoldsOutputUntilThePromiseIsDurable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 10, r.emit, r.drop)
		s.Promised(1)
		for _, item := range []string{"a", "b", "c"} {
			if got := q.Send(item, 1); got != Held {
				t.Fatalf("Send(%s) while a promise waits = %v, want Held", item, got)
			}
		}
		if emitted, _ := r.got(); len(emitted) != 0 {
			t.Fatalf("the queue released %v before the promise was durable", emitted)
		}
		s.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"a", "b", "c"}) {
			t.Errorf("released %v, want a b c in order", emitted)
		}
		if got := q.Send("d", 1); got != Pass {
			t.Errorf("Send after the queue is empty = %v, want Pass", got)
		}
	})
}

// TestQueueReleasesEachOutputAtItsOwnPromise checks that an early output does
// not wait for a later sync call.
func TestQueueReleasesEachOutputAtItsOwnPromise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 10, r.emit, r.drop)
		s.Promised(1)
		q.Send("early", 1)
		s.Promised(2)
		q.Send("late", 1)
		s.Durable(1)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"early"}) {
			t.Fatalf("after durable 1: released %v, want only the early output", emitted)
		}
		s.Durable(2)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"early", "late"}) {
			t.Errorf("after durable 2: released %v", emitted)
		}
	})
}

// TestQueueKeepsTheOrderWhileItReleases checks an output that arrives when
// no promise waits and the queue still releases an earlier output. The new
// output must not pass ahead.
func TestQueueKeepsTheOrderWhileItReleases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		inEmit, resume := make(chan struct{}), make(chan struct{})
		q := NewQueue(&g, 10, func(item string) {
			if item == "first" {
				close(inEmit)
				<-resume
			}
			r.emit(item)
		}, r.drop)
		s.Promised(1)
		q.Send("first", 1)
		s.Durable(1)
		<-inEmit
		if !g.Idle() {
			t.Fatalf("the gate is not idle after the promise is durable")
		}
		if q.Idle() {
			t.Errorf("the queue is idle while it releases an output")
		}
		if got := q.Send("second", 1); got != Held {
			t.Errorf("Send during the release of an earlier output = %v, want Held", got)
		}
		close(resume)
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"first", "second"}) {
			t.Errorf("released %v, want first then second", emitted)
		}
	})
}

func TestQueueLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 4, r.emit, r.drop)
		s.Promised(1)
		// An output above the limit enters an empty queue.
		if got := q.Send("big", 9); got != Held {
			t.Fatalf("Send of a large output to an empty queue = %v, want Held", got)
		}
		if got := q.Send("x", 1); got != Full {
			t.Fatalf("Send to a queue above its limit = %v, want Full", got)
		}
		spaceCh := make(chan error, 1)
		go func() { spaceCh <- q.WaitSpace(context.Background(), 1) }()
		synctest.Wait()
		select {
		case err := <-spaceCh:
			t.Fatalf("WaitSpace ended while the queue was full: %v", err)
		default:
		}
		s.Durable(1)
		if err := <-spaceCh; err != nil {
			t.Fatalf("WaitSpace: %v", err)
		}
		s.Promised(2)
		for i, want := range []SendResult{Held, Held, Held, Held, Full} {
			if got := q.Send(fmt.Sprint(i), 1); got != want {
				t.Errorf("Send %d with limit 4 = %v, want %v", i, got, want)
			}
		}
		s.Durable(2)
		if err := q.Flush(context.Background()); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"big", "0", "1", "2", "3"}) {
			t.Errorf("released %v", emitted)
		}
	})
}

func TestQueueDropsItsOutputAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 10, r.emit, r.drop)
		s.Promised(1)
		q.Send("a", 1)
		q.Send("b", 1)
		s.Failed(errors.New("flush failed"))
		if err := q.Flush(context.Background()); err != nil {
			t.Fatalf("Flush after the failure: %v", err)
		}
		emitted, dropped := r.got()
		if len(emitted) != 0 || !slices.Equal(dropped, []string{"a", "b"}) {
			t.Errorf("released %v and dropped %v, want no release and a b dropped", emitted, dropped)
		}
		if got := q.Send("c", 1); got != Failed {
			t.Errorf("Send after the failure = %v, want Failed", got)
		}
	})
}

func TestFlushWaitsForTheHeldOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Gate
		s := g.NewSource("data")
		var r recorder
		q := NewQueue(&g, 10, r.emit, r.drop)
		s.Promised(1)
		q.Send("a", 1)
		if got := q.Len(); got != 1 {
			t.Errorf("Len() = %d while the queue holds one output", got)
		}
		done := make(chan error, 1)
		go func() { done <- q.Flush(context.Background()) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Flush ended while the queue held an output: %v", err)
		default:
		}
		s.Durable(1)
		if err := <-done; err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if emitted, _ := r.got(); !slices.Equal(emitted, []string{"a"}) {
			t.Errorf("released %v", emitted)
		}
		if got := q.Len(); got != 0 {
			t.Errorf("Len() = %d after the flush", got)
		}
	})
}

// TestQueueUnderConcurrentPromises runs producers against a volume that makes
// and settles promises. Each output records the promise that waited when the
// producer sent it. No output may leave before that promise is durable, each
// producer must see its outputs in order, and no output may get lost.
func TestQueueUnderConcurrentPromises(t *testing.T) {
	const producers, perProducer = 8, 400
	type output struct {
		producer, seq int
		need          uint64
	}
	var g Gate
	s := g.NewSource("data")
	var (
		mu       sync.Mutex
		promised uint64
		durable  uint64
		next     = make([]int, producers)
		problems []string
	)
	check := func(o output) {
		mu.Lock()
		defer mu.Unlock()
		if o.need > durable {
			problems = append(problems, fmt.Sprintf("producer %d output %d left at durable %d, needs %d", o.producer, o.seq, durable, o.need))
		}
		if next[o.producer] != o.seq {
			problems = append(problems, fmt.Sprintf("producer %d got output %d, want %d", o.producer, o.seq, next[o.producer]))
		}
		next[o.producer] = o.seq + 1
	}
	q := NewQueue(&g, 64, check, nil)
	// send makes Send and the release of a passed output one step for each
	// producer, as the contract of NewQueue requires.
	var locks [producers]sync.Mutex

	stop := make(chan struct{})
	var volume sync.WaitGroup
	volume.Add(1)
	go func() {
		defer volume.Done()
		for {
			select {
			case <-stop:
				mu.Lock()
				durable = promised
				s.Durable(durable)
				mu.Unlock()
				return
			default:
			}
			mu.Lock()
			promised++
			s.Promised(promised)
			mu.Unlock()
			mu.Lock()
			durable = promised
			s.Durable(durable)
			mu.Unlock()
		}
	}()

	var wg sync.WaitGroup
	for p := range producers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perProducer; {
				locks[p].Lock()
				mu.Lock()
				need := promised
				mu.Unlock()
				o := output{producer: p, seq: i, need: need}
				switch q.Send(o, 1) {
				case Pass:
					check(o)
					i++
				case Held:
					i++
				case Full:
					locks[p].Unlock()
					if err := q.WaitSpace(context.Background(), 1); err != nil {
						t.Errorf("WaitSpace: %v", err)
						return
					}
					continue
				case Failed:
					t.Errorf("Send failed")
					locks[p].Unlock()
					return
				}
				locks[p].Unlock()
			}
		}()
	}
	wg.Wait()
	close(stop)
	volume.Wait()
	if err := q.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for p, n := range next {
		if n != perProducer {
			problems = append(problems, fmt.Sprintf("producer %d: %d of %d outputs left the queue", p, n, perProducer))
		}
	}
	if len(problems) > 0 {
		t.Errorf("%d problems, first: %s", len(problems), problems[0])
	}
}
