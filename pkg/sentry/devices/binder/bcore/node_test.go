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

package bcore

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// nodeEnv holds one domain with an owner process A, a client process B, and
// thread 1 of each process. The node n belongs to A. The thread e.oth is the
// owner thread, and the thread e.th is the client thread.
type nodeEnv struct {
	d      *Domain
	owner  *Proc
	oth    *Thread
	client *Proc
	th     *Thread
	n      *node
}

// newNodeEnv creates the processes and the node n.
func newNodeEnv() *nodeEnv {
	d := NewDomain()
	e := &nodeEnv{
		d:      d,
		owner:  d.OpenProc(ProcOptions{PID: 1}),
		client: d.OpenProc(ProcOptions{PID: 2}),
	}
	e.oth = e.owner.Thread(1)
	e.th = e.client.Thread(1)
	d.lock()
	e.n = newNodeLocked(e.owner, 0x100, 0x200, 0)
	d.unlock()
	return e
}

// addNode creates another node of the owner. It takes the lock.
func (e *nodeEnv) addNode(ptr, cookie uint64) *node {
	e.d.lock()
	defer e.d.unlock()
	return newNodeLocked(e.owner, ptr, cookie, 0)
}

// refTo gives the client a reference to n. The node work goes to the client
// thread e.th. It takes the lock.
func (e *nodeEnv) refTo(t *testing.T, n *node, strong bool) *ref {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	r, err := e.client.incRefForNodeLocked(n, strong, e.th.enqueue)
	if err != nil {
		t.Fatalf("incRefForNodeLocked(strong=%v) error = %v, want nil", strong, err)
	}
	return r
}

// nodeWork counts the queued node work of n in the queues of the environment.
// It expects the lock.
func (e *nodeEnv) nodeWork(n *node) int {
	return countNodeWork(n, &e.owner.todo, &e.oth.todo, &e.client.todo, &e.th.todo)
}

// nodeCounts holds the counts that TestDecBelowZero compares.
type nodeCounts struct {
	internalStrong int
	localStrong    int
	localWeak      int
	refs           int
	clientRefs     int
	ownerTodo      int
}

// counts returns the counts of the node. It expects the lock.
func (e *nodeEnv) counts() nodeCounts {
	return nodeCounts{
		internalStrong: e.n.internalStrong,
		localStrong:    e.n.localStrong,
		localWeak:      e.n.localWeak,
		refs:           len(e.n.refs),
		clientRefs:     len(e.client.refs),
		ownerTodo:      len(queueWork(&e.owner.todo)),
	}
}

// wantCommand is one return command with a pointer and a cookie.
type wantCommand struct {
	code   uint32
	ptr    uint64
	cookie uint64
}

// checkItem fails the test unless it holds the commands of want, in order.
func checkItem(t *testing.T, it *Item, want ...wantCommand) {
	t.Helper()
	if it == nil {
		t.Fatalf("item = nil, want %d commands", len(want))
	}
	if it.Delivery != nil {
		t.Fatal("item has a Delivery, want return commands only")
	}
	if got, w := len(it.Bytes), 20*len(want); got != w {
		t.Fatalf("item has %d bytes, want %d", got, w)
	}
	le := binary.LittleEndian
	for i, w := range want {
		b := it.Bytes[20*i : 20*(i+1)]
		if code := le.Uint32(b[0:4]); code != w.code {
			t.Errorf("command %d code = %#x, want %#x", i, code, w.code)
		}
		if ptr := le.Uint64(b[4:12]); ptr != w.ptr {
			t.Errorf("command %d ptr = %#x, want %#x", i, ptr, w.ptr)
		}
		if cookie := le.Uint64(b[12:20]); cookie != w.cookie {
			t.Errorf("command %d cookie = %#x, want %#x", i, cookie, w.cookie)
		}
	}
}

// serveNodeWork pops the node work of n from q and returns the item of th for
// it. It takes the lock.
func serveNodeWork(t *testing.T, th *Thread, q *queue, n *node) *Item {
	t.Helper()
	th.p.d.lock()
	defer th.p.d.unlock()
	w, ok := q.pop()
	if !ok || w.kind != workNode || w.node != n {
		t.Fatalf("queue head = %+v (ok %v), want the node work of the node", w, ok)
	}
	return th.nodeItemLocked(n)
}

// countNodeWork counts the node work of n in the queues qs.
func countNodeWork(n *node, qs ...*queue) int {
	total := 0
	for _, q := range qs {
		for _, w := range queueWork(q) {
			if w.kind == workNode && w.node == n {
				total++
			}
		}
	}
	return total
}

func TestHandleNumbers(t *testing.T) {
	e := newNodeEnv()
	nodes := []*node{e.n, e.addNode(0x300, 0x400), e.addNode(0x500, 0x600)}
	for i, n := range nodes {
		if r := e.refTo(t, n, true); r.handle != uint32(i+1) {
			t.Fatalf("reference %d has handle %d, want %d", i+1, r.handle, i+1)
		}
	}
	e.d.lock()
	e.client.decRefLocked(2, true)
	e.d.unlock()
	n4 := e.addNode(0x700, 0x800)
	if r := e.refTo(t, n4, true); r.handle != 2 {
		t.Fatalf("new reference has handle %d, want 2 (the freed number)", r.handle)
	}
}

func TestManagerHandleZero(t *testing.T) {
	e := newNodeEnv()
	e.d.lock()
	e.d.mgr = e.n
	e.d.unlock()
	if r := e.refTo(t, e.n, true); r.handle != 0 {
		t.Fatalf("reference to the manager has handle %d, want 0", r.handle)
	}
}

func TestHandleAfterManagerDies(t *testing.T) {
	e := newNodeEnv()
	first := e.n
	e.d.lock()
	e.d.mgr = first
	e.d.unlock()
	old := e.refTo(t, first, true)
	if old.handle != 0 {
		t.Fatalf("reference to the first manager has handle %d, want 0", old.handle)
	}

	// The first manager closes. The domain forgets it, and its node has no owner.
	e.d.lock()
	e.d.mgr = nil
	first.p = nil
	e.d.unlock()

	next := e.addNode(0x300, 0x400)
	e.d.lock()
	e.d.mgr = next
	e.d.unlock()
	r := e.refTo(t, next, true)
	if r.handle != 1 {
		t.Fatalf("reference to the new manager has handle %d, want 1 while handle 0 exists", r.handle)
	}
	e.d.lock()
	held := e.client.refs[0]
	e.d.unlock()
	if held != old || old.n != first {
		t.Fatal("handle 0 no longer names the first manager")
	}

	// The stale reference goes away. The next reference to the manager takes handle 0.
	e.d.lock()
	e.client.decRefLocked(0, true)
	e.client.decRefLocked(r.handle, true)
	e.d.unlock()
	if again := e.refTo(t, next, true); again.handle != 0 {
		t.Fatalf("new manager reference has handle %d, want 0 once handle 0 is free", again.handle)
	}
}

func TestStrongLifecycle(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	r := e.refTo(t, n, true)

	// The client gets BR_INCREFS and BR_ACQUIRE for the new strong reference.
	it := serveNodeWork(t, e.th, &e.th.todo, n)
	checkItem(
		t, it,
		wantCommand{code: 0x80107207, ptr: 0x100, cookie: 0x200}, // BR_INCREFS
		wantCommand{code: 0x80107208, ptr: 0x100, cookie: 0x200}, // BR_ACQUIRE
	)
	if !n.pendingWeak || !n.pendingStrong {
		t.Fatalf("pendingWeak = %v, pendingStrong = %v, want both true", n.pendingWeak, n.pendingStrong)
	}

	// The owner acknowledges both commands.
	e.d.lock()
	n.pendingWeak = false
	n.dec(false, false) // BC_INCREFS_DONE
	n.pendingStrong = false
	n.dec(true, false) // BC_ACQUIRE_DONE
	e.d.unlock()

	e.d.lock()
	e.client.decRefLocked(r.handle, true)
	e.d.unlock()

	// The owner gets BR_RELEASE and BR_DECREFS, and the node leaves its table.
	it = serveNodeWork(t, e.oth, &e.owner.todo, n)
	checkItem(
		t, it,
		wantCommand{code: 0x80107209, ptr: 0x100, cookie: 0x200}, // BR_RELEASE
		wantCommand{code: 0x8010720a, ptr: 0x100, cookie: 0x200}, // BR_DECREFS
	)
	e.d.lock()
	_, present := e.owner.nodes[0x100]
	e.d.unlock()
	if present {
		t.Fatal("the node is still in the owner nodes, want it removed")
	}
}

func TestPendingAckHoldsNode(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	r := e.refTo(t, n, true)
	it := serveNodeWork(t, e.th, &e.th.todo, n)
	checkItem(
		t, it,
		wantCommand{code: 0x80107207, ptr: 0x100, cookie: 0x200}, // BR_INCREFS
		wantCommand{code: 0x80107208, ptr: 0x100, cookie: 0x200}, // BR_ACQUIRE
	)
	e.d.lock()
	localStrong, localWeak := n.localStrong, n.localWeak
	e.d.unlock()
	if localStrong != 1 || localWeak != 1 {
		t.Fatalf("after the first item: localStrong = %d, localWeak = %d; want 1 and 1", localStrong, localWeak)
	}

	// The client drops its reference before the owner acknowledges anything.
	e.d.lock()
	e.client.decRefLocked(r.handle, true)
	queued := e.nodeWork(n)
	e.d.unlock()
	if queued != 0 {
		t.Fatalf("node work is queued %d times before the acknowledgments, want 0", queued)
	}

	// The owner acknowledges BC_ACQUIRE_DONE and BC_INCREFS_DONE.
	e.d.lock()
	n.pendingStrong = false
	n.dec(true, false)
	n.pendingWeak = false
	n.dec(false, false)
	e.d.unlock()

	it = serveNodeWork(t, e.oth, &e.owner.todo, n)
	checkItem(
		t, it,
		wantCommand{code: 0x80107209, ptr: 0x100, cookie: 0x200}, // BR_RELEASE
		wantCommand{code: 0x8010720a, ptr: 0x100, cookie: 0x200}, // BR_DECREFS
	)
}

func TestWeakOnly(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	r := e.refTo(t, n, false)

	it := serveNodeWork(t, e.th, &e.th.todo, n)
	checkItem(t, it, wantCommand{code: 0x80107207, ptr: 0x100, cookie: 0x200}) // BR_INCREFS only
	if n.pendingStrong || n.hasStrong {
		t.Fatal("a weak reference set the strong state of the node")
	}

	e.d.lock()
	n.pendingWeak = false
	n.dec(false, false) // BC_INCREFS_DONE
	e.client.decRefLocked(r.handle, false)
	e.d.unlock()

	// Dropping the last weak reference tells the owner, with BR_DECREFS only.
	it = serveNodeWork(t, e.oth, &e.owner.todo, n)
	checkItem(t, it, wantCommand{code: 0x8010720a, ptr: 0x100, cookie: 0x200}) // BR_DECREFS
}

func TestDecBelowZero(t *testing.T) {
	t.Run("strong reference dropped", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, true)
		e.d.lock()
		e.client.decRefLocked(r.handle, true)
		before := e.counts()
		e.client.decRefLocked(r.handle, true)
		e.client.decRefLocked(r.handle, false)
		after := e.counts()
		e.d.unlock()
		if before != after {
			t.Fatalf("counts changed by extra decrements: before %+v, after %+v", before, after)
		}
	})
	t.Run("weak reference has no strong count", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, false)
		e.d.lock()
		before := e.counts()
		e.client.decRefLocked(r.handle, true)
		e.client.decRefLocked(r.handle, true)
		after := e.counts()
		weak := r.weak
		e.d.unlock()
		if before != after {
			t.Fatalf("counts changed by strong decrements: before %+v, after %+v", before, after)
		}
		if weak != 1 {
			t.Fatalf("weak count = %d after strong decrements, want 1", weak)
		}
	})
}

func TestStrongNilTarget(t *testing.T) {
	e := newNodeEnv()
	e.d.lock()
	err := e.n.inc(true, true, nil)
	internal := e.n.internalStrong
	e.d.unlock()
	if !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("inc(true, true, nil) error = %v, want EINVAL", err)
	}
	if internal != 0 {
		t.Fatalf("internalStrong = %d after the failed inc, want 0", internal)
	}
}

func TestManagerStrongNilTarget(t *testing.T) {
	tests := []struct {
		name      string
		manager   bool
		hasStrong bool
		want      error
	}{
		{name: "manager with strong state", manager: true, hasStrong: true, want: nil},
		{name: "manager without strong state", manager: true, hasStrong: false, want: linuxerr.EINVAL},
		{name: "other node with strong state", manager: false, hasStrong: true, want: linuxerr.EINVAL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newNodeEnv()
			e.d.lock()
			if tc.manager {
				e.d.mgr = e.n
			}
			e.n.hasStrong = tc.hasStrong
			err := e.n.inc(true, true, nil)
			internal := e.n.internalStrong
			e.d.unlock()
			if !errors.Is(err, tc.want) {
				t.Fatalf("inc(true, true, nil) error = %v, want %v", err, tc.want)
			}
			wantInternal := 0
			if tc.want == nil {
				wantInternal = 1
			}
			if internal != wantInternal {
				t.Fatalf("internalStrong = %d, want %d", internal, wantInternal)
			}
		})
	}
}

func TestWeakNilTarget(t *testing.T) {
	e := newNodeEnv()
	e.d.lock()
	errInternal := e.n.inc(false, true, nil)
	errExternal := e.n.inc(false, false, nil)
	localWeak := e.n.localWeak
	e.d.unlock()
	if !errors.Is(errInternal, linuxerr.EINVAL) {
		t.Fatalf("inc(false, true, nil) error = %v, want EINVAL", errInternal)
	}
	if !errors.Is(errExternal, linuxerr.EINVAL) {
		t.Fatalf("inc(false, false, nil) error = %v, want EINVAL", errExternal)
	}
	if localWeak != 0 {
		t.Fatalf("localWeak = %d after the failed inc, want 0", localWeak)
	}

	// A new weak reference with no target is rolled back completely.
	e.d.lock()
	r, err := e.client.incRefForNodeLocked(e.n, false, nil)
	refs, byNode, nodeRefs := len(e.client.refs), len(e.client.refByNode), len(e.n.refs)
	e.d.unlock()
	if r != nil || !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("incRefForNodeLocked(weak, nil target) = %v, %v; want nil and EINVAL", r, err)
	}
	if refs != 0 || byNode != 0 || nodeRefs != 0 {
		t.Fatalf("after the rollback: p.refs %d, p.refByNode %d, n.refs %d; want 0, 0, 0", refs, byNode, nodeRefs)
	}
	if next := e.refTo(t, e.n, false); next.handle != 1 {
		t.Fatalf("the next weak reference has handle %d, want 1 (the handle is free again)", next.handle)
	}
}

func TestLocalCounts(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	e.d.lock()
	errStrong := n.inc(true, false, nil)
	localStrong1, internal1 := n.localStrong, n.internalStrong
	queued1 := e.nodeWork(n)
	// The owner thread receives the node work of its own node.
	errWeak := n.inc(false, false, e.oth.enqueueDeferred)
	localStrong2, localWeak2 := n.localStrong, n.localWeak
	queued2 := e.nodeWork(n)
	n.dec(true, false)
	n.dec(false, false)
	localStrong3, localWeak3 := n.localStrong, n.localWeak
	queued3 := e.nodeWork(n)
	_, present := e.owner.nodes[n.ptr]
	e.d.unlock()

	if errStrong != nil || errWeak != nil {
		t.Fatalf("inc errors = %v, %v; want nil and nil", errStrong, errWeak)
	}
	if localStrong1 != 1 || internal1 != 0 || queued1 != 0 {
		t.Fatalf("after inc(true, false, nil): localStrong %d, internalStrong %d, queued %d; want 1, 0, 0",
			localStrong1, internal1, queued1)
	}
	if localStrong2 != 1 || localWeak2 != 1 || queued2 != 1 {
		t.Fatalf("after inc(false, false, target): localStrong %d, localWeak %d, queued %d; want 1, 1, 1",
			localStrong2, localWeak2, queued2)
	}
	if localStrong3 != 0 || localWeak3 != 0 || queued3 != 0 || present {
		t.Fatalf("after the decrements: localStrong %d, localWeak %d, queued %d, in owner %v; want 0, 0, 0, false",
			localStrong3, localWeak3, queued3, present)
	}
}

func TestIncRef(t *testing.T) {
	t.Run("strong count above 0 needs no inc", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, true)
		e.d.lock()
		err := e.client.incRefLocked(r, true)
		strong, internal := r.strong, e.n.internalStrong
		e.d.unlock()
		if err != nil || strong != 2 || internal != 1 {
			t.Fatalf("incRefLocked: error %v, strong %d, internalStrong %d; want nil, 2, 1", err, strong, internal)
		}
	})
	t.Run("weak count above 0 needs no inc", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, false)
		e.d.lock()
		// Without the queued work, hasWeak is false and inc would fail with no target.
		e.th.todo.pop()
		err := e.client.incRefLocked(r, false)
		weak := r.weak
		e.d.unlock()
		if err != nil || weak != 2 {
			t.Fatalf("incRefLocked: error %v, weak %d; want nil, 2", err, weak)
		}
	})
	t.Run("strong count 0 with a strong holder succeeds", func(t *testing.T) {
		e := newNodeEnv()
		other := e.d.OpenProc(ProcOptions{PID: 3})
		otherThread := other.Thread(1)
		e.d.lock()
		_, err := other.incRefForNodeLocked(e.n, true, otherThread.enqueue)
		e.d.unlock()
		if err != nil {
			t.Fatalf("holder reference error = %v, want nil", err)
		}
		r := e.refTo(t, e.n, false)
		e.d.lock()
		err = e.client.incRefLocked(r, true)
		strong, internal := r.strong, e.n.internalStrong
		e.d.unlock()
		if err != nil || strong != 1 || internal != 2 {
			t.Fatalf("incRefLocked: error %v, strong %d, internalStrong %d; want nil, 1, 2", err, strong, internal)
		}
	})
	t.Run("strong count 0 without a strong holder fails", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, false)
		e.d.lock()
		err := e.client.incRefLocked(r, true)
		strong, internal := r.strong, e.n.internalStrong
		e.d.unlock()
		if !errors.Is(err, linuxerr.EINVAL) || strong != 0 || internal != 0 {
			t.Fatalf("incRefLocked: error %v, strong %d, internalStrong %d; want EINVAL, 0, 0", err, strong, internal)
		}
	})
	t.Run("weak count 0 with a served node succeeds", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, true)
		serveNodeWork(t, e.th, &e.th.todo, e.n) // sets hasWeak
		e.d.lock()
		err := e.client.incRefLocked(r, false)
		weak := r.weak
		e.d.unlock()
		if err != nil || weak != 1 {
			t.Fatalf("incRefLocked: error %v, weak %d; want nil, 1", err, weak)
		}
	})
	t.Run("weak count 0 with work not served fails", func(t *testing.T) {
		e := newNodeEnv()
		r := e.refTo(t, e.n, true)
		e.d.lock()
		e.th.todo.pop() // hasWeak stays false and the node has no queue
		err := e.client.incRefLocked(r, false)
		weak := r.weak
		e.d.unlock()
		if !errors.Is(err, linuxerr.EINVAL) || weak != 0 {
			t.Fatalf("incRefLocked: error %v, weak %d; want EINVAL, 0", err, weak)
		}
	})
}

func TestStrongNilTargetDropsNewRef(t *testing.T) {
	e := newNodeEnv()
	e.d.lock()
	before := e.counts()
	r, err := e.client.incRefForNodeLocked(e.n, true, nil)
	after := e.counts()
	clientByNode := len(e.client.refByNode)
	nodeQueued := e.n.q != nil
	e.d.unlock()
	if r != nil || !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("incRefForNodeLocked(nil target) = %v, %v; want nil and EINVAL", r, err)
	}
	if before != after {
		t.Fatalf("counts changed by the failed call: before %+v, after %+v", before, after)
	}
	if clientByNode != 0 || nodeQueued {
		t.Fatalf("refByNode has %d entries, node queued = %v; want 0 and false", clientByNode, nodeQueued)
	}
	if next := e.refTo(t, e.n, true); next.handle != 1 {
		t.Fatalf("the next reference has handle %d, want 1 (the failed call keeps no handle)", next.handle)
	}
}

func TestDropRefRemovesDeath(t *testing.T) {
	e := newNodeEnv()
	r := e.refTo(t, e.n, true)
	queued := &death{cookie: 0x55, kind: deathNotify}
	e.d.lock()
	e.client.todo.push(work{kind: workDeath, death: queued})
	r.death = queued
	e.d.unlock()

	e.d.lock()
	e.client.dropRefLocked(r)
	left := len(queueWork(&e.client.todo))
	queueCleared := queued.q == nil
	deathCleared := r.death == nil
	internal, nodeWork := e.n.internalStrong, e.nodeWork(e.n)
	e.d.unlock()
	if left != 0 || !queueCleared || !deathCleared {
		t.Fatalf("queued death: %d work items left, q nil = %v, r.death nil = %v; want 0, true, true",
			left, queueCleared, deathCleared)
	}
	if internal != 0 || nodeWork != 0 {
		t.Fatalf("after the drop: internalStrong = %d, queued node work = %d; want 0 and 0", internal, nodeWork)
	}

	other := e.addNode(0x300, 0x400)
	r2 := e.refTo(t, other, true)
	delivered := &death{cookie: 0x66, kind: deathNotify}
	e.d.lock()
	r2.death = delivered
	e.client.delivered = append(e.client.delivered, delivered)
	e.client.dropRefLocked(r2)
	deliveredLeft := len(e.client.delivered)
	deathCleared = r2.death == nil
	internal, nodeWork = other.internalStrong, e.nodeWork(other)
	e.d.unlock()
	if deliveredLeft != 0 || !deathCleared {
		t.Fatalf("delivered death: %d entries left in p.delivered, r.death nil = %v; want 0 and true",
			deliveredLeft, deathCleared)
	}
	if internal != 0 || nodeWork != 0 {
		t.Fatalf("after the second drop: internalStrong = %d, queued node work = %d; want 0 and 0", internal, nodeWork)
	}
}

func TestDropRefTwice(t *testing.T) {
	t.Run("second drop changes nothing", func(t *testing.T) {
		e := newNodeEnv()
		third := e.d.OpenProc(ProcOptions{PID: 3})
		tc := third.Thread(1)
		n := e.n
		rB := e.refTo(t, n, true)
		e.d.lock()
		_, err := third.incRefForNodeLocked(n, true, tc.enqueue)
		e.d.unlock()
		if err != nil {
			t.Fatalf("second holder reference error = %v, want nil", err)
		}
		queuedWork := func() int {
			return countNodeWork(n, &e.owner.todo, &e.oth.todo, &e.client.todo, &e.th.todo, &third.todo, &tc.todo)
		}
		e.d.lock()
		e.client.dropRefLocked(rB)
		before := queuedWork()
		e.client.dropRefLocked(rB)
		after := queuedWork()
		internal := n.internalStrong
		e.d.unlock()
		if internal != 1 {
			t.Fatalf("internalStrong = %d after the second drop, want 1 (rC still holds it)", internal)
		}
		if after != before {
			t.Fatalf("the second drop changed the queued node work from %d to %d", before, after)
		}
	})
	t.Run("second drop after the owner got its work", func(t *testing.T) {
		e := newNodeEnv()
		third := e.d.OpenProc(ProcOptions{PID: 3})
		tc := third.Thread(1)
		n := e.n
		rB := e.refTo(t, n, true)
		e.d.lock()
		rC, err := third.incRefForNodeLocked(n, true, tc.enqueue)
		e.d.unlock()
		if err != nil {
			t.Fatalf("second holder reference error = %v, want nil", err)
		}
		serveNodeWork(t, tc, &tc.todo, n)
		e.d.lock()
		n.pendingStrong = false
		n.dec(true, false) // BC_ACQUIRE_DONE
		n.pendingWeak = false
		n.dec(false, false) // BC_INCREFS_DONE
		third.dropRefLocked(rC)
		e.client.dropRefLocked(rB)
		owed := countNodeWork(n, &e.owner.todo)
		e.owner.todo.pop()
		e.client.dropRefLocked(rB)
		after := countNodeWork(n, &e.owner.todo)
		e.d.unlock()
		if owed != 1 {
			t.Fatalf("the last drop queued %d node items for the owner, want 1", owed)
		}
		if after != 0 {
			t.Fatalf("the second drop queued %d node items for the owner, want 0", after)
		}
	})
}

func TestNodeWorkOnlyOnce(t *testing.T) {
	e := newNodeEnv()
	third := e.d.OpenProc(ProcOptions{PID: 3})
	tc := third.Thread(1)
	n := e.n

	// Two strong references from two processes: the second one moves the work.
	e.refTo(t, n, true)
	e.d.lock()
	if _, err := third.incRefForNodeLocked(n, true, tc.enqueue); err != nil {
		t.Fatalf("second incRefForNodeLocked error = %v, want nil", err)
	}
	e.d.unlock()
	if got := countNodeWork(n, &e.th.todo, &tc.todo, &e.client.todo, &third.todo, &e.owner.todo); got != 1 {
		t.Fatalf("node work is queued %d times, want 1", got)
	}
	if n.q != &tc.todo {
		t.Fatal("node.q is not the queue of the thread that got the newer reference")
	}

	// A weak reference followed by a strong one on the same node.
	m := e.addNode(0x500, 0x600)
	e.refTo(t, m, false)
	e.refTo(t, m, true)
	if got := countNodeWork(m, &e.th.todo, &e.client.todo, &e.owner.todo); got != 1 {
		t.Fatalf("weak then strong queues the node work %d times, want 1", got)
	}
}

func TestNodeFreedWithoutDelivery(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	r := e.refTo(t, n, true)
	e.d.lock()
	queuedBefore := e.nodeWork(n)
	e.client.decRefLocked(r.handle, true)
	queuedAfter := e.nodeWork(n)
	_, present := e.owner.nodes[n.ptr]
	q := n.q
	e.d.unlock()
	if queuedBefore != 1 {
		t.Fatalf("before the drop: node work is queued %d times, want 1", queuedBefore)
	}
	if queuedAfter != 0 || q != nil {
		t.Fatalf("after the drop: node work is queued %d times, node.q nil = %v; want 0 and true", queuedAfter, q == nil)
	}
	if present {
		t.Fatal("the node is still in the owner nodes after its last reference went away")
	}
}

func TestDeadOwner(t *testing.T) {
	e := newNodeEnv()
	n := e.n
	r := e.refTo(t, n, true)
	it := serveNodeWork(t, e.th, &e.th.todo, n)
	checkItem(
		t, it,
		wantCommand{code: 0x80107207, ptr: 0x100, cookie: 0x200}, // BR_INCREFS
		wantCommand{code: 0x80107208, ptr: 0x100, cookie: 0x200}, // BR_ACQUIRE
	)

	// The owner dies. Close unqueues the node, clears the owner, and zeroes the local counts.
	e.d.lock()
	n.unqueue()
	n.forget()
	n.p = nil
	n.localStrong, n.localWeak = 0, 0
	e.d.unlock()

	// Dropping the last reference does not panic and queues nothing.
	e.d.lock()
	e.client.decRefLocked(r.handle, true)
	queued := e.nodeWork(n)
	e.d.unlock()
	if queued != 0 {
		t.Fatalf("node work is queued %d times after the owner died, want 0", queued)
	}

	// nodeItemLocked with no owner does not panic, and it still reports the release.
	e.d.lock()
	it = e.th.nodeItemLocked(n)
	e.d.unlock()
	checkItem(
		t, it,
		wantCommand{code: 0x80107209, ptr: 0x100, cookie: 0x200}, // BR_RELEASE
		wantCommand{code: 0x8010720a, ptr: 0x100, cookie: 0x200}, // BR_DECREFS
	)
}

func TestForgetOnlySameNode(t *testing.T) {
	e := newNodeEnv()
	first := e.n
	e.d.lock()
	second := newNodeLocked(e.owner, 0x100, 0x300, 0) // replaces first in owner.nodes
	first.settle()                                    // first is free, so it forgets itself
	kept := e.owner.nodes[0x100]
	e.d.unlock()
	if kept != second {
		t.Fatal("settling the first node removed the second node with the same pointer")
	}
}

func TestNodeItemTable(t *testing.T) {
	incref := wantCommand{code: 0x80107207, ptr: 0x100, cookie: 0x200}
	acquire := wantCommand{code: 0x80107208, ptr: 0x100, cookie: 0x200}
	release := wantCommand{code: 0x80107209, ptr: 0x100, cookie: 0x200}
	decrefs := wantCommand{code: 0x8010720a, ptr: 0x100, cookie: 0x200}
	tests := []struct {
		name  string
		state func(n *node)
		want  []wantCommand
	}{
		{
			name:  "INCREFS and ACQUIRE",
			state: func(n *node) { n.internalStrong = 1 },
			want:  []wantCommand{incref, acquire},
		},
		{
			name:  "INCREFS only",
			state: func(n *node) { n.localWeak = 1 },
			want:  []wantCommand{incref},
		},
		{
			name:  "ACQUIRE only, the weak node gets a strong count",
			state: func(n *node) { n.hasWeak = true; n.internalStrong = 1 },
			want:  []wantCommand{acquire},
		},
		{
			name:  "RELEASE only, the strong count is dropped and the weak count kept",
			state: func(n *node) { n.hasStrong = true; n.hasWeak = true; n.localWeak = 1 },
			want:  []wantCommand{release},
		},
		{
			name:  "RELEASE and DECREFS",
			state: func(n *node) { n.hasStrong = true; n.hasWeak = true },
			want:  []wantCommand{release, decrefs},
		},
		{
			name:  "DECREFS only",
			state: func(n *node) { n.hasWeak = true },
			want:  []wantCommand{decrefs},
		},
		{
			name:  "nil when nothing changes",
			state: func(n *node) { n.hasStrong = true; n.hasWeak = true; n.internalStrong = 1 },
			want:  nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newNodeEnv()
			e.d.lock()
			tc.state(e.n)
			it := e.th.nodeItemLocked(e.n)
			e.d.unlock()
			if tc.want == nil {
				if it != nil {
					t.Fatalf("item = %+v, want nil", it)
				}
				return
			}
			checkItem(t, it, tc.want...)
		})
	}
}

func TestNewNodeFlags(t *testing.T) {
	tests := []struct {
		name   string
		flags  uint32
		fds    bool
		secctx bool
	}{
		{name: "no flags", flags: 0, fds: false, secctx: false},
		{name: "accepts fds", flags: uint32(linux.FLAT_BINDER_FLAG_ACCEPTS_FDS), fds: true, secctx: false},
		{name: "security context", flags: uint32(linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX), fds: false, secctx: true},
		{
			name:   "both",
			flags:  uint32(linux.FLAT_BINDER_FLAG_ACCEPTS_FDS | linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX),
			fds:    true,
			secctx: true,
		},
		{name: "unrelated bits", flags: 0x0ff, fds: false, secctx: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDomain()
			p := d.OpenProc(ProcOptions{})
			d.lock()
			n := newNodeLocked(p, 0x10, 0x20, tc.flags)
			stored := p.nodes[0x10]
			d.unlock()
			if stored != n {
				t.Fatal("newNodeLocked did not store the node in p.nodes")
			}
			if n.d != d || n.p != p || n.ptr != 0x10 || n.cookie != 0x20 || n.refs == nil {
				t.Fatalf("node fields: d ok %v, p ok %v, ptr %#x, cookie %#x, refs nil %v",
					n.d == d, n.p == p, n.ptr, n.cookie, n.refs == nil)
			}
			if n.acceptFDs != tc.fds {
				t.Errorf("acceptFDs = %v, want %v", n.acceptFDs, tc.fds)
			}
			if n.txnSecCtx != tc.secctx {
				t.Errorf("txnSecCtx = %v, want %v", n.txnSecCtx, tc.secctx)
			}
		})
	}
}

// checkCounts fails the test when a count, a reference, or a queue link breaks
// an invariant. It takes the lock.
func checkCounts(t *testing.T, op int, d *Domain, procs []*Proc, nodes []*node) {
	t.Helper()
	d.lock()
	defer d.unlock()
	var queues []*queue
	for _, p := range procs {
		queues = append(queues, &p.todo)
		for _, th := range p.threads {
			queues = append(queues, &th.todo)
		}
	}
	for _, p := range procs {
		checkProcRefs(t, op, p)
	}
	for _, n := range nodes {
		checkNodeCounts(t, op, n)
		checkNodeQueue(t, op, n, queues)
	}
}

// checkProcRefs fails the test when a reference of p breaks an invariant. It
// expects the lock.
func checkProcRefs(t *testing.T, op int, p *Proc) {
	t.Helper()
	for h, r := range p.refs {
		if r.strong < 0 || r.weak < 0 {
			t.Fatalf("op %d: reference %d has counts %d and %d", op, h, r.strong, r.weak)
		}
		if r.handle != h || r.p != p || p.refByNode[r.n] != r {
			t.Fatalf("op %d: reference %d is not in refByNode", op, h)
		}
		if _, ok := r.n.refs[r]; !ok {
			t.Fatalf("op %d: reference %d is missing from its node", op, h)
		}
	}
	for n, r := range p.refByNode {
		if p.refs[r.handle] != r || r.n != n {
			t.Fatalf("op %d: refByNode holds a reference that p.refs does not hold", op)
		}
	}
}

// checkNodeCounts fails the test when a count or a reference of n breaks an
// invariant. It expects the lock.
func checkNodeCounts(t *testing.T, op int, n *node) {
	t.Helper()
	if n.internalStrong < 0 || n.localStrong < 0 || n.localWeak < 0 {
		t.Fatalf("op %d: node counts are %d, %d, %d", op, n.internalStrong, n.localStrong, n.localWeak)
	}
	if n.p != nil && (len(n.refs) > 0 || n.internalStrong > 0 || n.localStrong > 0 || n.localWeak > 0) {
		if n.p.nodes[n.ptr] != n {
			t.Fatalf("op %d: a live node with references or local counts is not in its owner", op)
		}
	}
	strongRefs := 0
	for r := range n.refs {
		if r.p.refs[r.handle] != r {
			t.Fatalf("op %d: node holds a reference that its process does not hold", op)
		}
		if r.strong > 0 {
			strongRefs++
		}
	}
	if n.internalStrong != strongRefs {
		t.Fatalf("op %d: internalStrong = %d, want %d references with strong > 0", op, n.internalStrong, strongRefs)
	}
}

// checkNodeQueue fails the test when n.q does not name the queue of queues that
// holds the node work of n. It expects the lock.
func checkNodeQueue(t *testing.T, op int, n *node, queues []*queue) {
	t.Helper()
	queued := countNodeWork(n, queues...)
	if n.q == nil {
		if queued != 0 {
			t.Fatalf("op %d: node work is queued %d times but node.q is nil", op, queued)
		}
	} else if queued != 1 || countNodeWork(n, n.q) != 1 {
		t.Fatalf("op %d: node.q does not name the one queue that holds the node work", op)
	}
}

// killOwner makes the owner of n dead, as Close does for each node. It removes
// the node from its process and its queue, sets n.p to nil, and zeroes the
// local counts. It expects the lock.
func killOwner(n *node) {
	n.unqueue()
	n.forget()
	n.p = nil
	n.localStrong, n.localWeak = 0, 0
}

// refreshNodes gives each slot of nodes a node that can be used. A node that
// its live owner forgot must be free, and the slot gets a new node. A node of
// a dead owner keeps its slot until it is free. It expects the lock.
func refreshNodes(t *testing.T, op int, nodes []*node, procs []*Proc) {
	t.Helper()
	for i, n := range nodes {
		if n.p != nil && n.p.nodes[n.ptr] == n {
			continue
		}
		inUse := len(n.refs) > 0 || n.internalStrong != 0 || n.localStrong != 0 || n.localWeak != 0
		if n.p != nil {
			if inUse || n.q != nil {
				t.Fatalf("op %d: the owner forgot a node that still has references, counts, or queued work", op)
			}
			nodes[i] = newNodeLocked(n.p, n.ptr, n.cookie, 0)
			continue
		}
		if inUse {
			continue
		}
		if n.q != nil {
			t.Fatalf("op %d: a dead node with no references has queued work", op)
		}
		nodes[i] = newNodeLocked(procs[i%len(procs)], n.ptr, n.cookie, 0)
	}
}

// takeNodeWork delivers the first work of q to th when it is node work. It expects
// the lock.
func takeNodeWork(th *Thread, q *queue) {
	if len(queueWork(q)) > 0 && queueWork(q)[0].kind == workNode {
		w, _ := q.pop()
		_ = th.nodeItemLocked(w.node)
	}
}

// confirmRef confirms the pending reference of the owner of n, as BC_ACQUIRE_DONE
// and BC_INCREFS_DONE do. It does nothing when no reference is pending or the
// owner is dead. It expects the lock.
func confirmRef(n *node, strong bool) {
	if n.p == nil {
		return
	}
	if strong {
		if n.pendingStrong {
			n.pendingStrong = false
			n.dec(true, false)
		}
	} else if n.pendingWeak {
		n.pendingWeak = false
		n.dec(false, false)
	}
}

// randomOp runs one random step of TestCountsNeverNegative. It expects the lock.
func randomOp(rnd *rand.Rand, procs []*Proc, ths []*Thread, nodes []*node) {
	if rnd.Intn(100) == 0 {
		if n := nodes[rnd.Intn(len(nodes))]; n.p != nil {
			killOwner(n)
		}
		return
	}
	i := rnd.Intn(len(procs))
	p, th := procs[i], ths[i]
	n := nodes[rnd.Intn(len(nodes))]
	// The glue makes a reference only to a live node of another process.
	canRef := n.p != nil && n.p != p
	strong := rnd.Intn(2) == 0
	handle := uint32(rnd.Intn(5))
	switch rnd.Intn(7) {
	case 0:
		if canRef {
			_, _ = p.incRefForNodeLocked(n, strong, th.enqueue)
		}
	case 1:
		p.decRefLocked(handle, strong)
	case 2:
		if r, ok := p.refs[handle]; ok {
			_ = p.incRefLocked(r, strong)
		}
	case 3:
		q := &p.todo
		if rnd.Intn(2) == 0 {
			q = &th.todo
		}
		takeNodeWork(th, q)
	case 4:
		confirmRef(n, strong)
	case 5:
		p.decRefLocked(handle, false)
	case 6:
		if canRef {
			_, _ = p.incRefForNodeLocked(n, false, th.enqueue)
		}
	}
}

func TestCountsNeverNegative(t *testing.T) {
	const (
		numProcs = 3
		numNodes = 4
		numOps   = 5000
	)
	d := NewDomain()
	procs := make([]*Proc, numProcs)
	ths := make([]*Thread, numProcs)
	for i := range procs {
		procs[i] = d.OpenProc(ProcOptions{PID: int32(i + 1)})
		ths[i] = procs[i].Thread(1)
	}
	nodes := make([]*node, numNodes)
	d.lock()
	for i := range nodes {
		nodes[i] = newNodeLocked(procs[i%numProcs], uint64(0x1000*(i+1)), uint64(0x10*(i+1)), 0)
	}
	d.unlock()

	rnd := rand.New(rand.NewSource(1))
	for op := range numOps {
		d.lock()
		refreshNodes(t, op, nodes, procs)
		randomOp(rnd, procs, ths, nodes)
		d.unlock()
		checkCounts(t, op, d, procs, nodes)
	}
}
