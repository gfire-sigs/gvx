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
	"slices"
	"sync"
	"sync/atomic"
)

// SendResult is the result of Queue.Send.
type SendResult int

const (
	// Pass means that no promise waits and the queue is empty. The queue did
	// not take the output, and the caller releases it now.
	Pass SendResult = iota
	// Held means that the queue took the output. The queue releases it in
	// order when its ticket is durable.
	Held
	// Full means that the queue is at its limit and did not take the output.
	// A packet channel drops the output. A stream channel calls WaitSpace
	// and sends again.
	Full
	// Failed means that the gate has a failure or is closed. The queue did
	// not take the output, and the output must not leave the sandbox.
	Failed
)

// Queue holds the output of one channel in order, for the hold form of a
// gate. The producer continues while the output waits. One goroutine releases
// the outputs, and it exists only while the queue holds an output.
type Queue[T any] struct {
	g     *Gate
	limit int
	emit  func(T)
	drop  func(T)

	// length mirrors len(items) for the lock-free check of Send.
	length atomic.Int32

	mu       sync.Mutex
	items    []queued[T]
	cost     int
	draining bool
	// wake ends the wait of drain. It is nil while drain does not wait.
	wake context.CancelFunc
	// changed is closed and replaced when the queue releases an output.
	changed chan struct{}
}

type queued[T any] struct {
	item   T
	cost   int
	ticket Ticket
}

// NewQueue returns a queue of g that holds outputs up to the total cost
// limit. emit releases one output. The queue calls emit from one goroutine at
// a time, in the order of Send. drop discards an output that can never leave,
// after a failure of the gate. drop can be nil.
//
// The order between an output that passed and an output that the queue holds
// is the order of the Send calls, when the caller makes Send and the release
// of a passed output one step against other Send calls.
func NewQueue[T any](g *Gate, limit int, emit, drop func(T)) *Queue[T] {
	return &Queue[T]{g: g, limit: limit, emit: emit, drop: drop}
}

// Idle reports whether Send returns Pass now: the queue holds no output, and
// no promise waits. A caller that copies its output for the queue tests Idle
// first, and it then needs no copy.
func (q *Queue[T]) Idle() bool {
	return q.length.Load() == 0 && q.g.Idle()
}

// Len returns the number of outputs that the queue holds.
func (q *Queue[T]) Len() int {
	return int(q.length.Load())
}

// Send offers an output with the given cost to the queue. The output depends
// on every promise that exists now. An output above the limit still enters an
// empty queue, so a large output cannot stall.
func (q *Queue[T]) Send(item T, cost int) SendResult {
	if q.Idle() {
		return Pass
	}
	return q.send(item, cost, nil)
}

// SendTicket is Send for an output that depends only on the promises of t.
// The output passes when t is durable and the queue is empty. The queue
// releases a held output as soon as its ticket is durable, also when an
// earlier output still waits. Two outputs keep the order of their Send calls
// when the ticket of the later one names every promise of the earlier one,
// as the tickets of one Deps do.
func (q *Queue[T]) SendTicket(item T, cost int, t Ticket) SendResult {
	if q.length.Load() == 0 && q.g.Ready(t) {
		return Pass
	}
	return q.send(item, cost, &t)
}

// send puts an output into the queue. A nil ticket takes the ticket of the
// gate under the lock of the queue.
func (q *Queue[T]) send(item T, cost int, t *Ticket) SendResult {
	if q.g.Err() != nil {
		return Failed
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		if t == nil && q.g.Idle() {
			return Pass
		}
		if t != nil && q.g.Ready(*t) {
			return Pass
		}
	}
	if len(q.items) > 0 && q.cost+cost > q.limit {
		return Full
	}
	// The ticket can be empty here: the promises became durable, and the
	// queue still holds earlier outputs. The output then only keeps its place
	// until the next pass of drain.
	var ticket Ticket
	if t != nil {
		ticket = *t
	} else {
		ticket = q.g.Ticket()
	}
	q.items = append(q.items, queued[T]{item: item, cost: cost, ticket: ticket})
	q.cost += cost
	q.length.Store(int32(len(q.items)))
	if !q.draining {
		q.draining = true
		go q.drain()
	} else if t != nil && q.wake != nil {
		// drain waits for the tickets that the queue held before. An output
		// with its own ticket can be durable now, or it can wait for a
		// promise that no earlier output waits for. The next pass of drain
		// sees it. An output with the ticket of the gate needs no wake: its
		// ticket covers the ticket of each earlier output.
		q.wake()
		q.wake = nil
	}
	return Held
}

// drain releases the outputs. One pass takes the durable promises of one
// moment, goes through the queue in the order of Send, and releases each
// output whose ticket was durable at that moment. Two outputs of one part of
// the guest therefore keep their order: the ticket of the later one covers
// the ticket of the earlier one, so the later one is never durable alone.
//
// An output stays in the queue until the end of its pass, so a Send during
// emit cannot pass ahead of it. After a failure of the gate a pass drops
// every output.
func (q *Queue[T]) drain() {
	var (
		tickets []Ticket
		waits   []Ticket
		ready   []bool
	)
	for {
		q.mu.Lock()
		if len(q.items) == 0 {
			q.draining = false
			q.mu.Unlock()
			return
		}
		waits = waits[:0]
		for i := range q.items {
			// A process that writes many lines gives each the same ticket.
			if t := q.items[i].ticket; i == 0 || !slices.Equal(t.need, waits[len(waits)-1].need) {
				waits = append(waits, t)
			}
		}
		ctx, wake := context.WithCancel(context.Background())
		q.wake = wake
		q.mu.Unlock()

		err := q.g.WaitAny(ctx, waits)
		// A wake of send is not a failure. The pass then releases the
		// outputs that are durable, and the next wait has the new ticket.
		failed := err != nil && ctx.Err() == nil
		q.mu.Lock()
		q.wake = nil
		// Only this goroutine removes an output, so the pass can read the
		// first n outputs without the lock. Send appends behind them.
		pass := q.items[:len(q.items):len(q.items)]
		q.mu.Unlock()
		wake()

		tickets = tickets[:0]
		for i := range pass {
			tickets = append(tickets, pass[i].ticket)
		}
		// A failure after WaitAny gives false for each ticket here. The
		// next pass then drops the outputs.
		ready = q.g.ReadyEach(tickets, ready)
		kept, cost := 0, 0
		for i := range pass {
			switch {
			case failed:
				if q.drop != nil {
					q.drop(pass[i].item)
				}
			case ready[i]:
				q.emit(pass[i].item)
			default:
				continue
			}
			cost += pass[i].cost
			ready[i] = true
		}

		q.mu.Lock()
		rest := q.items[len(pass):]
		items := make([]queued[T], 0, len(pass)+len(rest))
		for i := range pass {
			if !failed && !ready[i] {
				items = append(items, pass[i])
			}
		}
		kept = len(items)
		items = append(items, rest...)
		if len(items) == 0 {
			items = nil
		}
		q.items = items
		q.cost -= cost
		q.length.Store(int32(len(q.items)))
		if kept != len(pass) && q.changed != nil {
			close(q.changed)
			q.changed = nil
		}
		q.mu.Unlock()
	}
}

// wait blocks until ok holds for the number of held outputs and their cost.
func (q *Queue[T]) wait(ctx context.Context, ok func(items, cost int) bool) error {
	for {
		q.mu.Lock()
		if ok(len(q.items), q.cost) {
			q.mu.Unlock()
			return nil
		}
		if q.changed == nil {
			q.changed = make(chan struct{})
		}
		changed := q.changed
		q.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// WaitSpace blocks until the queue can take an output of the given cost. A
// stream channel calls it after Send returned Full.
func (q *Queue[T]) WaitSpace(ctx context.Context, cost int) error {
	return q.wait(ctx, func(items, held int) bool { return items == 0 || held+cost <= q.limit })
}

// Flush blocks until the queue released or dropped every output. A channel
// calls it before it reports its end to an observer, for example before a
// stream closes.
func (q *Queue[T]) Flush(ctx context.Context) error {
	return q.wait(ctx, func(items, _ int) bool { return items == 0 })
}
