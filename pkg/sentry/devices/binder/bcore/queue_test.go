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
	"math/rand"
	"testing"
	"time"
)

// queueWork returns the work items of q, from the front to the back.
func queueWork(q *queue) []work {
	var ws []work
	for e := q.l.Front(); e != nil; e = e.Next() {
		ws = append(ws, e.Value.(work))
	}
	return ws
}

func TestQueueOrder(t *testing.T) {
	var q queue
	for _, code := range []uint32{10, 20, 30} {
		q.push(work{kind: workComplete, code: code})
	}
	for _, want := range []uint32{10, 20, 30} {
		w, ok := q.pop()
		if !ok {
			t.Fatalf("pop() ok = false before code %d, want true", want)
		}
		if w.kind != workComplete || w.code != want {
			t.Fatalf("pop() = {kind: %d, code: %d}, want {kind: %d, code: %d}", w.kind, w.code, workComplete, want)
		}
	}
	w, ok := q.pop()
	if ok || w != (work{}) {
		t.Fatalf("pop() on an empty queue = %+v, %t; want work{}, false", w, ok)
	}
	if !q.empty() {
		t.Fatalf("empty() = false after every item was popped, want true")
	}
}

func TestQueueFirst(t *testing.T) {
	var q queue
	if w, ok := q.first(); ok || w != (work{}) {
		t.Fatalf("first() on an empty queue = %+v, %t; want work{}, false", w, ok)
	}

	n := &node{}
	q.push(work{kind: workNode, node: n})
	w, ok := q.first()
	if !ok || w.node != n {
		t.Fatalf("first() = %+v, %t; want the node work of n, true", w, ok)
	}
	if n.q != &q || n.e == nil {
		t.Fatalf("after first, n.q = %p, n.e = %p; want %p and an element", n.q, n.e, &q)
	}
	if q.empty() {
		t.Fatalf("empty() = true after first, want false: first must leave the item")
	}
	if got := queueWork(&q); len(got) != 1 || got[0].node != n {
		t.Fatalf("queueWork after first = %+v, want the node work of n", got)
	}
}

func TestQueueNodeMembership(t *testing.T) {
	var q queue
	n := &node{}
	q.push(work{kind: workNode, node: n})
	if n.q != &q || n.e == nil {
		t.Fatalf("after push, n.q = %p, n.e = %p; want %p and an element", n.q, n.e, &q)
	}
	w, ok := q.pop()
	if !ok || w.node != n {
		t.Fatalf("pop() = %+v, %t; want the node work of n, true", w, ok)
	}
	if n.q != nil || n.e != nil {
		t.Fatalf("after pop, n.q = %p, n.e = %p; want nil and nil", n.q, n.e)
	}

	other := &node{}
	q.push(work{kind: workNode, node: n})
	q.push(work{kind: workComplete, code: 7})
	q.push(work{kind: workNode, node: other})
	q.removeNode(n)
	if n.q != nil || n.e != nil {
		t.Fatalf("after removeNode, n.q = %p, n.e = %p; want nil and nil", n.q, n.e)
	}
	if other.q != &q || other.e == nil {
		t.Fatalf("after removeNode, other.q = %p, other.e = %p; want %p and an element", other.q, other.e, &q)
	}
	ws := queueWork(&q)
	if len(ws) != 2 || ws[0].kind != workComplete || ws[1].node != other {
		t.Fatalf("items after removeNode = %+v, want the complete work then the work of other", ws)
	}
}

func TestQueueDeathMembership(t *testing.T) {
	var q queue
	d := &death{cookie: 1, kind: deathNotify}
	q.push(work{kind: workDeath, death: d})
	if d.q != &q || d.e == nil {
		t.Fatalf("after push, d.q = %p, d.e = %p; want %p and an element", d.q, d.e, &q)
	}
	w, ok := q.pop()
	if !ok || w.death != d {
		t.Fatalf("pop() = %+v, %t; want the death work of d, true", w, ok)
	}
	if d.q != nil || d.e != nil {
		t.Fatalf("after pop, d.q = %p, d.e = %p; want nil and nil", d.q, d.e)
	}

	other := &death{cookie: 2, kind: deathCleared}
	q.push(work{kind: workDeath, death: d})
	q.push(work{kind: workComplete, code: 7})
	q.push(work{kind: workDeath, death: other})
	q.removeDeath(d)
	if d.q != nil || d.e != nil {
		t.Fatalf("after removeDeath, d.q = %p, d.e = %p; want nil and nil", d.q, d.e)
	}
	if other.q != &q || other.e == nil {
		t.Fatalf("after removeDeath, other.q = %p, other.e = %p; want %p and an element", other.q, other.e, &q)
	}
	ws := queueWork(&q)
	if len(ws) != 2 || ws[0].kind != workComplete || ws[1].death != other {
		t.Fatalf("items after removeDeath = %+v, want the complete work then the work of other", ws)
	}
}

func TestQueueRemoveNodeKeepsOthers(t *testing.T) {
	var q queue
	n1, n2, n3 := &node{}, &node{}, &node{}
	q.push(work{kind: workNode, node: n1})
	q.push(work{kind: workNode, node: n2})
	q.push(work{kind: workNode, node: n3})
	q.removeNode(n2)
	if n2.q != nil {
		t.Fatalf("after removeNode, n2.q = %p, want nil", n2.q)
	}
	ws := queueWork(&q)
	if len(ws) != 2 || ws[0].node != n1 || ws[1].node != n3 {
		t.Fatalf("items after removeNode = %+v, want the work of n1 then the work of n3", ws)
	}
	for _, n := range []*node{n1, n3} {
		if n.q != &q {
			t.Fatalf("n.q = %p, want %p", n.q, &q)
		}
	}
	for _, want := range []*node{n1, n3} {
		w, ok := q.pop()
		if !ok || w.node != want {
			t.Fatalf("pop() = %+v, %t; want the node work of %p, true", w, ok, want)
		}
	}
	if !q.empty() {
		t.Fatalf("empty() = false after both node works were popped, want true")
	}
}

func TestQueueWrongQueue(t *testing.T) {
	var q1, q2 queue
	n := &node{}
	d := &death{cookie: 1, kind: deathNotify}
	q2.push(work{kind: workNode, node: n})
	q2.push(work{kind: workDeath, death: d})
	q1.push(work{kind: workComplete, code: 3})

	q1.removeNode(n)
	q1.removeDeath(d)
	if n.q != &q2 || n.e == nil {
		t.Fatalf("after removeNode from the wrong queue, n.q = %p, n.e = %p; want %p and an element", n.q, n.e, &q2)
	}
	if d.q != &q2 || d.e == nil {
		t.Fatalf("after removeDeath from the wrong queue, d.q = %p, d.e = %p; want %p and an element", d.q, d.e, &q2)
	}
	if got := queueWork(&q2); len(got) != 2 || got[0].node != n || got[1].death != d {
		t.Fatalf("items of the right queue = %+v, want the node work then the death work", got)
	}
	if got := queueWork(&q1); len(got) != 1 || got[0].kind != workComplete || got[0].code != 3 {
		t.Fatalf("items of the wrong queue = %+v, want only the complete work", got)
	}
}

func TestQueueCost(t *testing.T) {
	const count = 200000
	start := time.Now()
	var q queue
	nodes := make([]*node, count)
	for i := range nodes {
		nodes[i] = &node{}
		q.push(work{kind: workNode, node: nodes[i]})
	}
	for _, i := range rand.New(rand.NewSource(3)).Perm(count) {
		q.removeNode(nodes[i])
		if nodes[i].q != nil || nodes[i].e != nil {
			t.Fatalf("after removeNode, node %d still has a queue or an element", i)
		}
	}
	if !q.empty() {
		t.Fatalf("empty() = false after every node work was removed, want true")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("pushing and removing %d nodes took %v, want less than 5s", count, d)
	}
}
