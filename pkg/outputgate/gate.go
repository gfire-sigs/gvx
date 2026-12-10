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

// Package outputgate holds the output of a sandbox until the volume changes
// that the output can depend on are durable.
//
// A volume that defers its host flush lets a guest sync call return with a
// promise. A power failure can still remove the changes of that promise. An
// observer outside the sandbox must therefore see no output that the guest
// produced after the sync call, until a host flush covers the promise. The
// guest then has the speed of a sync call without a flush, and the observer
// has the durability of a sync call with one. The idea is external synchrony
// (Nightingale and others, "Rethink the Sync", OSDI 2006).
//
// A Gate is one dependency domain, which is one sandbox. Each volume of the
// sandbox is a Source. A Ticket records the promises of every source at one
// moment. An output takes a ticket when the guest produces it, and the output
// leaves the sandbox when every promise of the ticket is durable. A later
// ticket only waits longer, so a channel can take the ticket at any point
// after the guest produced the output.
//
// The ticket of Gate.Ticket names every promise of the sandbox, which is
// right for an output whose producer is not known. A Deps is the set of
// promises that one part of the guest depends on, for example one process.
// An output of that part takes the ticket of its Deps, and it does not wait
// for a promise that the part never saw.
//
// A channel uses one of two forms. Wait blocks the producer until the ticket
// is durable. A Queue holds the output and lets the producer continue.
package outputgate

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// ErrClosed is the error of a wait on a closed gate.
var ErrClosed = errors.New("outputgate: the gate is closed")

// failedBit marks a gate that released its last output. It keeps the busy
// counter above zero.
const failedBit = 1 << 30

// Gate is the dependency domain of one sandbox. The zero value has no source
// and holds no output. Every method is safe for concurrent use.
type Gate struct {
	// busy is the number of sources with a promise that is not durable, plus
	// failedBit after a failure or a close. An output passes without a lock
	// while busy is zero.
	busy atomic.Int32

	mu      sync.Mutex
	sources []*Source
	// changed is closed and replaced when a source gets more durable, when a
	// source fails, and when the gate closes.
	changed chan struct{}
	// failure is the reason why the gate releases no further output.
	failure error
	// lost is the error of the first volume that lost a promise. Unlike
	// failure, it is also set when the gate closed first.
	lost   error
	onFail func(error)
	// relays is the number of relays that can still give an output of the
	// guest to a peer. See BeginRelay.
	relays int
}

// Source is one volume of the sandbox. It receives the durability events of
// the volume. The method set matches ext4lite.DemandObserver.
type Source struct {
	g    *Gate
	name string
	idx  int

	// The gate mutex protects the fields below.
	promised uint64
	durable  uint64
	waiting  bool
	// demand tells the volume that an output waits for a promise. See
	// SetDemand.
	demand func(epoch uint64)
}

// SetDemand sets the function that the gate calls when an output waits for a
// promise of the volume that is not durable. epoch is that promise. A volume
// with this function can delay its host flush until an output needs it. On
// macOS a flush that runs makes each barrier of the device wait, so a volume
// that flushes without a pause gives its sync calls the cost of a flush again.
//
// The gate calls demand with its mutex held, so demand must not block and
// must not call the gate.
func (s *Source) SetDemand(demand func(epoch uint64)) {
	s.g.mu.Lock()
	defer s.g.mu.Unlock()
	s.demand = demand
}

// demandLocked tells each volume with a promise of t that is not durable
// that an output waits for it. The caller holds g.mu.
func (g *Gate) demandLocked(t Ticket) {
	for i, need := range t.need {
		if s := g.sources[i]; need > s.durable && s.demand != nil {
			s.demand(need)
		}
	}
}

// OnFailure sets the function that runs once when a source fails. The owner
// stops the sandbox there. fn runs in a new goroutine.
func (g *Gate) OnFailure(fn func(error)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onFail = fn
}

// NewSource adds a volume to the domain. name appears in errors.
func (g *Gate) NewSource(name string) *Source {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := &Source{g: g, name: name, idx: len(g.sources)}
	g.sources = append(g.sources, s)
	return s
}

// broadcastLocked wakes every waiter. The caller holds g.mu.
func (g *Gate) broadcastLocked() {
	if g.changed != nil {
		close(g.changed)
		g.changed = nil
	}
}

// updateLocked sets the waiting state of s from its two epochs. The caller
// holds g.mu.
func (s *Source) updateLocked() {
	waiting := s.promised > s.durable
	if waiting == s.waiting {
		return
	}
	s.waiting = waiting
	if waiting {
		s.g.busy.Add(1)
	} else {
		s.g.busy.Add(-1)
	}
}

// Promised records that a sync call of the volume returned before the host
// flush of its changes. The volume calls it before the sync call returns to
// the guest, so every output that depends on the call takes a ticket after
// this point.
func (s *Source) Promised(epoch uint64) {
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch > s.promised {
		s.promised = epoch
		s.updateLocked()
	}
}

// Durable records that a host flush covers every promise up to epoch. Calls
// can arrive out of order, and a call can arrive before the Promised call of
// the same epoch.
func (s *Source) Durable(epoch uint64) {
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if epoch > s.durable {
		s.durable = epoch
		s.updateLocked()
		g.broadcastLocked()
	}
}

// Epochs returns the last promise of the volume and the last promise that a
// host flush covers.
func (s *Source) Epochs() (promised, durable uint64) {
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	return s.promised, s.durable
}

// Failed records that the volume lost a promise. The gate releases no
// further output, and the function of OnFailure runs.
func (s *Source) Failed(err error) {
	s.g.fail(fmt.Errorf("outputgate: volume %s lost a change that a sync call reported: %w", s.name, err))
}

// fail closes the gate for every output with the reason err. Only the first
// call has an effect.
func (g *Gate) fail(err error) {
	g.mu.Lock()
	if g.lost == nil && !errors.Is(err, ErrClosed) {
		// WaitStored needs the lost change of a closed gate too.
		g.lost = err
		g.broadcastLocked()
	}
	if g.failure != nil {
		g.mu.Unlock()
		return
	}
	g.failure = err
	g.busy.Add(failedBit)
	g.broadcastLocked()
	onFail := g.onFail
	g.mu.Unlock()
	if onFail != nil && !errors.Is(err, ErrClosed) {
		go onFail(err)
	}
}

// Close ends every wait with ErrClosed and makes every queue drop what it
// holds. The owner calls it when the sandbox is gone and no observer waits
// for its output.
func (g *Gate) Close() {
	g.fail(ErrClosed)
}

// Err returns the reason why the gate releases no further output, or nil.
func (g *Gate) Err() error {
	if g.busy.Load() < failedBit {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failure
}

// Idle reports whether an output can leave now: no promise waits, and the
// gate has no failure. The check is one atomic load.
func (g *Gate) Idle() bool {
	return g.busy.Load() == 0
}

// BeginRelay records a relay that can still give an output of the guest to
// a peer outside the sandbox. A relay holds the output that it read while it
// waits at the gate, and the gate does not see that output. The owner of the
// sandbox therefore waits for the relays before it closes the gate, so the
// last output of a guest that ended is not lost. Each BeginRelay needs one
// EndRelay.
func (g *Gate) BeginRelay() {
	g.mu.Lock()
	g.relays++
	g.mu.Unlock()
}

// EndRelay records that a relay of BeginRelay gives no further output.
func (g *Gate) EndRelay() {
	g.mu.Lock()
	g.relays--
	if g.relays == 0 {
		g.broadcastLocked()
	}
	g.mu.Unlock()
}

// WaitRelays blocks until no relay of BeginRelay can give a further output.
// It returns the error of ctx when ctx ends first. A relay ends when its
// guest socket ends, so the caller waits after the guest ended, and it sets
// a time limit: a peer that does not read can keep a relay for any time.
func (g *Gate) WaitRelays(ctx context.Context) error {
	for {
		g.mu.Lock()
		if g.relays == 0 {
			g.mu.Unlock()
			return nil
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Ticket names the promises that exist at one moment. The zero value names
// no promise.
type Ticket struct {
	// need holds, for each source by index, the promise that must be durable.
	// A value of 0 needs nothing.
	need []uint64
}

// Ticket returns the promises that wait now. An output that the guest
// produced before this call depends on no later promise.
func (g *Gate) Ticket() Ticket {
	if g.busy.Load() == 0 {
		return Ticket{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var need []uint64
	for _, s := range g.sources {
		if s.waiting {
			if need == nil {
				need = make([]uint64, len(g.sources))
			}
			need[s.idx] = s.promised
		}
	}
	return Ticket{need: need}
}

// readyLocked reports whether every promise of t is durable. The caller holds
// g.mu.
func (g *Gate) readyLocked(t Ticket) bool {
	for i, need := range t.need {
		if need > g.sources[i].durable {
			return false
		}
	}
	return true
}

// Ready reports whether every promise of t is durable. It reports false for
// a gate with a failure, because such a gate releases no output.
func (g *Gate) Ready(t Ticket) bool {
	if t.need == nil && g.busy.Load() < failedBit {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failure == nil && g.readyLocked(t)
}

// ReadyEach reports for each ticket of ts whether every promise of it was
// durable at one moment. It reports false for each ticket of a gate with a
// failure. It appends to ready[:0] and returns the result.
func (g *Gate) ReadyEach(ts []Ticket, ready []bool) []bool {
	ready = ready[:0]
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, t := range ts {
		ready = append(ready, g.failure == nil && g.readyLocked(t))
	}
	return ready
}

// WaitAny blocks until every promise of one ticket of ts is durable. It
// tells each volume that an output waits for its promise. It returns the
// failure of the gate when a volume lost a promise or the gate closed, and
// the error of ctx when ctx ends first.
func (g *Gate) WaitAny(ctx context.Context, ts []Ticket) error {
	for {
		g.mu.Lock()
		if g.failure != nil {
			err := g.failure
			g.mu.Unlock()
			return err
		}
		for _, t := range ts {
			if g.readyLocked(t) {
				g.mu.Unlock()
				return nil
			}
		}
		for _, t := range ts {
			g.demandLocked(t)
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Wait blocks until every promise of t is durable. It returns the failure of
// the gate when a volume lost a promise or the gate closed, and the error of
// ctx when ctx ends first. After an error the caller must not release the
// output.
func (g *Gate) Wait(ctx context.Context, t Ticket) error {
	if t.need == nil && g.busy.Load() < failedBit {
		return nil
	}
	for {
		g.mu.Lock()
		if g.failure != nil {
			err := g.failure
			g.mu.Unlock()
			return err
		}
		if g.readyLocked(t) {
			g.mu.Unlock()
			return nil
		}
		g.demandLocked(t)
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// WaitNow blocks until every promise that exists now is durable. It is the
// wait form of a channel: the producer of an output calls it before the
// output leaves the sandbox.
func (g *Gate) WaitNow(ctx context.Context) error {
	if g.busy.Load() == 0 {
		return nil
	}
	return g.Wait(ctx, g.Ticket())
}

// WaitStored is WaitNow for an output that goes to a store of the host, and
// that the sandbox must not drop when it closes. The close of the gate does
// not end the wait. It ends when every promise that exists now is durable.
// It returns an error when a volume lost a promise, and the error of ctx
// when ctx ends first.
//
// The wait needs no observer: each volume ends each of its promises as
// durable or as lost, also after the gate closed.
func (g *Gate) WaitStored(ctx context.Context) error {
	if g.busy.Load() == 0 {
		return nil
	}
	t := g.Ticket()
	for {
		g.mu.Lock()
		if g.lost != nil {
			err := g.lost
			g.mu.Unlock()
			return err
		}
		if g.readyLocked(t) {
			g.mu.Unlock()
			return nil
		}
		g.demandLocked(t)
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
