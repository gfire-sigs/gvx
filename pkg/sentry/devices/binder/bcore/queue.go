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

import "container/list"

// workKind names the kind of one work item.
type workKind uint8

const (
	workTxn workKind = iota + 1
	workReturnError
	workReplyError
	workComplete
	workNode
	workDeath
)

// work is one item of a queue.
type work struct {
	kind  workKind
	txn   *txn
	node  *node
	death *death
	code  uint32 // workComplete only
}

// queue keeps work in order. Every operation costs O(1).
type queue struct{ l list.List } // the elements are work values

// push appends w to the back of the queue. When w has a node or a death, it
// sets the queue and the element of that node or death.
func (q *queue) push(w work) {
	e := q.l.PushBack(w)
	if w.node != nil {
		w.node.q = q
		w.node.e = e
	}
	if w.death != nil {
		w.death.q = q
		w.death.e = e
	}
}

// remove removes the element e and returns its work. It clears the queue and
// the element of the node or the death of that work.
func (q *queue) remove(e *list.Element) work {
	w := q.l.Remove(e).(work)
	if w.node != nil {
		w.node.q = nil
		w.node.e = nil
	}
	if w.death != nil {
		w.death.q = nil
		w.death.e = nil
	}
	return w
}

// pop removes and returns the first item. It returns work{} and false on an
// empty queue.
func (q *queue) pop() (work, bool) {
	e := q.l.Front()
	if e == nil {
		return work{}, false
	}
	return q.remove(e), true
}

// first returns the first item and leaves it in the queue. It returns work{}
// and false on an empty queue.
func (q *queue) first() (work, bool) {
	e := q.l.Front()
	if e == nil {
		return work{}, false
	}
	return e.Value.(work), true
}

// removeNode removes the node work of n. It does nothing when n is not in q.
func (q *queue) removeNode(n *node) {
	if n.q != q {
		return
	}
	q.remove(n.e)
}

// removeDeath removes the death work of d. It does nothing when d is not in q.
func (q *queue) removeDeath(d *death) {
	if d.q != q {
		return
	}
	q.remove(d.e)
}

// empty reports whether the queue has no items.
func (q *queue) empty() bool {
	return q.l.Len() == 0
}
