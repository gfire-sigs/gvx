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

package procdeps

import (
	"runtime"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/outputgate"
)

// maxFeedWalk bounds the labels that one ticket call visits. A larger graph
// of feeds takes every promise of the sandbox, which is always enough.
const maxFeedWalk = 32

// label holds the promises that one object of the guest depends on: a pipe,
// a file system, a socket, the memory of a process. A process that changes
// the object adds its promises, and a process that reads the object takes
// them.
type label struct {
	deps *outputgate.Deps

	// nfeeds is the number of entries of feeds.
	nfeeds atomic.Int32

	mu sync.Mutex
	// feeds holds the labels whose promises reach the object without a
	// later call of the tracker: the memory of a process that writes to the
	// object in a call that runs now, the source of a sendfile call, a file
	// that the memory of a process maps. A reader takes their promises too.
	feeds map[*label]int
}

func newLabel(g *outputgate.Gate) *label {
	return &label{deps: g.NewDeps()}
}

// add puts the promises of t into the label.
func (l *label) add(t outputgate.Ticket) {
	l.deps.Add(t)
}

// feed records that the promises of src reach the object until the matching
// unfeed call.
func (l *label) feed(src *label) {
	if src == l {
		return
	}
	l.mu.Lock()
	if l.feeds == nil {
		l.feeds = make(map[*label]int)
	}
	if l.feeds[src] == 0 {
		l.nfeeds.Add(1)
	}
	l.feeds[src]++
	l.mu.Unlock()
}

// unfeed ends one feed call. The caller first adds what src holds to the
// label: a reader then finds the promises in the feed or in the label at
// each moment.
func (l *label) unfeed(src *label) {
	if src == l {
		return
	}
	l.mu.Lock()
	switch n := l.feeds[src]; {
	case n > 1:
		l.feeds[src] = n - 1
	case n == 1:
		delete(l.feeds, src)
		l.nfeeds.Add(-1)
	}
	l.mu.Unlock()
}

// ticket returns the promises that a reader of the object takes now: those
// of the label, of its feeds, and of their feeds. all is the ticket for a
// graph of feeds that is too large.
//
// The walk reads the feeds of a label before its promises. unfeed runs after
// the promises of the feed are in the label, so the walk finds them in one
// of the two places.
func (l *label) ticket(all func() outputgate.Ticket) outputgate.Ticket {
	if l.nfeeds.Load() == 0 {
		return l.deps.Ticket()
	}
	var (
		seen [maxFeedWalk]*label
		n    = 1
		t    outputgate.Ticket
	)
	seen[0] = l
	for i := 0; i < n; i++ {
		cur := seen[i]
		if cur.nfeeds.Load() != 0 {
			cur.mu.Lock()
			for f := range cur.feeds {
				known := false
				for _, s := range seen[:n] {
					known = known || s == f
				}
				if known {
					continue
				}
				if n == len(seen) {
					cur.mu.Unlock()
					return all()
				}
				seen[n] = f
				n++
			}
			cur.mu.Unlock()
		}
		t = t.Join(cur.deps.Ticket())
	}
	return t
}

// cell is the memory of one process, or of several processes that share
// memory: the threads of a process, a child of vfork before its execve call,
// and a child of a process with a shared anonymous mapping.
type cell struct {
	// mem holds the promises that the memory depends on. Its feeds are the
	// objects that the memory can read without a call that ended: the files
	// that it maps, and the objects of the calls that run now.
	mem label

	// locks is true after a process with the cell took a file lock. A
	// process releases its locks when it closes any descriptor of the file,
	// so each close call of the cell then changes the file.
	locks atomic.Bool
	// bareLocks is true after a process with the cell took a lock on an
	// object without a label for its locks: a device, a stream of the
	// sandbox, a pidfd.
	bareLocks atomic.Bool

	// sharing is true after the memory took a shared mapping of any kind.
	// The end of a thread can then wake a futex that another process waits
	// for, through the robust list of the thread.
	sharing atomic.Bool

	// users is the number of processes that use the cell.
	users atomic.Int32

	mu sync.Mutex
	// shared is true after a shared anonymous mapping. A child of fork then
	// shares the memory, so it shares the cell.
	shared bool
	// maps holds the labels of the files and segments that the memory maps.
	// Each one feeds mem for the life of the cell.
	maps []*label
	// pushes holds the labels of the files and segments that the memory maps
	// shared for writing. The process changes them without a system call, so
	// mem feeds each one until no process uses the cell.
	pushes []*label
}

func newCell(g *outputgate.Gate) *cell {
	c := &cell{}
	c.mem.deps = g.NewDeps()
	return c
}

// ticket returns the promises that the memory depends on now.
func (c *cell) ticket(all func() outputgate.Ticket) outputgate.Ticket {
	return c.mem.ticket(all)
}

// add puts the promises of t into the cell.
func (c *cell) add(t outputgate.Ticket) {
	c.mem.add(t)
}

// mapPrivate records a mapping of the object of l that the process only
// reads.
func (c *cell) mapPrivate(l *label) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.maps {
		if m == l {
			return
		}
	}
	c.maps = append(c.maps, l)
	c.mem.feed(l)
}

// mapShared records a mapping of the object of l that the process can store
// to.
func (c *cell) mapShared(l *label) {
	c.mapPrivate(l)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pushes {
		if p == l {
			return
		}
	}
	c.pushes = append(c.pushes, l)
	l.feed(&c.mem)
}

// sharesMemory reports whether a child of fork shares the memory of c.
func (c *cell) sharesMemory() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shared
}

// fork returns the cell of a child whose memory is a copy of the memory of
// c. The copy holds what the calls that run now already put into the memory,
// so the child takes the ticket with the feeds.
func (c *cell) fork(g *outputgate.Gate, all func() outputgate.Ticket) *cell {
	n := newCell(g)
	n.locks.Store(c.locks.Load())
	n.bareLocks.Store(c.bareLocks.Load())
	n.sharing.Store(c.sharing.Load())
	c.mu.Lock()
	maps, pushes := c.maps, c.pushes
	c.mu.Unlock()
	for _, l := range maps {
		n.mapPrivate(l)
	}
	for _, l := range pushes {
		n.mapShared(l)
	}
	n.add(c.ticket(all))
	return n
}

// leave ends the use of the cell by one process. After the last one, no
// memory stores to the shared mappings: they keep what the cell held, and
// the cell stops to feed them.
func (c *cell) leave(all func() outputgate.Ticket) {
	if c.users.Add(-1) != 0 {
		return
	}
	c.mu.Lock()
	pushes := c.pushes
	c.pushes = nil
	c.mu.Unlock()
	if len(pushes) == 0 {
		return
	}
	t := c.ticket(all)
	for _, l := range pushes {
		l.add(t)
		l.unfeed(&c.mem)
	}
}

// proc is one process of the guest. It stays the same over an execve call,
// and the cell of the process does not.
type proc struct {
	now *cellRef
}

// cellRef holds the cell of a process. It is apart from proc, because the
// cleanup of a proc needs the cell and cannot hold the proc.
type cellRef struct {
	cell atomic.Pointer[cell]
}

// newProc returns the record of a process that uses c. The cell loses the
// process when the garbage collector frees the record, which is after the
// kernel freed the process.
func newProc(c *cell, all func() outputgate.Ticket) *proc {
	p := &proc{now: &cellRef{}}
	c.users.Add(1)
	p.now.cell.Store(c)
	runtime.AddCleanup(p, func(ref *cellRef) { ref.cell.Load().leave(all) }, p.now)
	return p
}

// cell returns the cell that the process uses now.
func (p *proc) cell() *cell {
	return p.now.cell.Load()
}

// add puts the promises of t into the cell of p. An execve call of the
// process can replace the cell at the same time, so add makes sure that the
// cell that the process uses in the end has the promises.
func (p *proc) add(t outputgate.Ticket) {
	if t.Empty() {
		return
	}
	for {
		c := p.cell()
		c.add(t)
		if p.cell() == c {
			return
		}
	}
}

// swap makes p use c, which holds what the old cell of p held. It is the
// rule of an execve call.
func (p *proc) swap(c *cell, all func() outputgate.Ticket) {
	c.users.Add(1)
	old := p.now.cell.Swap(c)
	// A call of another process can add to the old cell until it sees the
	// new one. See add.
	c.add(old.ticket(all))
	old.leave(all)
}
