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
	"slices"
	"sync"
	"sync/atomic"
)

// Deps is the set of promises that one part of the guest depends on: a
// process, a pipe, a file system. For each volume it holds the newest promise
// that reached this part. The owner adds the promises of everything that the
// part reads, and it takes a ticket for everything that the part gives away.
//
// The set only grows. A promise that is durable makes no output wait, so the
// owner never removes one. Ticket drops the durable promises of the set, so a
// part that depended on old promises costs one atomic load again.
//
// Every method is safe for concurrent use.
type Deps struct {
	g *Gate

	// live is false while need holds no promise. It makes Ticket and Clean
	// free of a lock for a part that depends on nothing.
	live atomic.Bool

	mu sync.Mutex
	// need holds, for each source by index, the newest promise of the set. A
	// value of 0 is no promise.
	need []uint64
}

// NewDeps returns an empty set of promises of g.
func (g *Gate) NewDeps() *Deps {
	return &Deps{g: g}
}

// Empty reports whether t names no promise.
func (t Ticket) Empty() bool {
	return t.need == nil
}

// Join returns a ticket with the promises of t and of o.
func (t Ticket) Join(o Ticket) Ticket {
	if o.need == nil {
		return t
	}
	if t.need == nil {
		return o
	}
	need := slices.Clone(t.need)
	if len(need) < len(o.need) {
		need = append(need, make([]uint64, len(o.need)-len(need))...)
	}
	for i, n := range o.need {
		need[i] = max(need[i], n)
	}
	return Ticket{need: need}
}

// Add puts the promises of t into the set. It reports whether the set grew.
func (d *Deps) Add(t Ticket) bool {
	if t.need == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.need) < len(t.need) {
		d.need = append(d.need, make([]uint64, len(t.need)-len(d.need))...)
	}
	grew := false
	for i, n := range t.need {
		if n > d.need[i] {
			d.need[i] = n
			grew = true
		}
	}
	if grew {
		d.live.Store(true)
	}
	return grew
}

// Clean reports whether the set holds no promise. A set that is not clean
// can still hold only durable promises. Ticket finds that out.
func (d *Deps) Clean() bool {
	return !d.live.Load()
}

// Ticket returns the promises of the set that are not durable. The ticket is
// empty when the set depends on nothing that a power failure can still
// remove.
func (d *Deps) Ticket() Ticket {
	if !d.live.Load() {
		return Ticket{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.g
	live := false
	g.mu.Lock()
	for i, n := range d.need {
		if n == 0 {
			continue
		}
		// A promise that is durable stays durable, so the set can forget it.
		// A promise that arrives during this call is newer, and Add keeps it.
		if i < len(g.sources) && n <= g.sources[i].durable {
			d.need[i] = 0
			continue
		}
		live = true
	}
	g.mu.Unlock()
	if !live {
		d.live.Store(false)
		return Ticket{}
	}
	return Ticket{need: slices.Clone(d.need)}
}

// AddAll puts every promise that exists now into the set. It is the rule for
// an input that the owner cannot name: the part can depend on any promise of
// the sandbox.
func (d *Deps) AddAll() bool {
	return d.Add(d.g.Ticket())
}
