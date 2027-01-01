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
	"maps"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// ExitThread removes the thread with the tid from the process. An unknown tid
// does nothing, and no thread is created.
func (p *Proc) ExitThread(tid int32) {
	d := p.d
	d.lock()
	defer d.unlock()
	t, ok := p.threads[tid]
	if !ok {
		return
	}
	p.exitThreadLocked(t)
}

// Close releases the process. A second call does nothing. The files of the
// queued transactions are released after the lock is free.
func (p *Proc) Close() {
	d := p.d
	d.lock()
	defer d.unlock()
	if p.dead {
		return
	}

	// Mark the process dead, and remove it from the domain.
	p.dead = true
	delete(d.procs, p)

	// Remove the context manager when this process owns it.
	if d.mgr != nil && d.mgr.p == p {
		d.mgr = nil
	}

	// Exit each thread. The waiting list is cleared first, because a search of
	// the list for each thread would cost O(n) each.
	p.waiting = nil
	for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
		p.exitThreadLocked(p.threads[tid])
	}

	// Release the process queue. No queue of p holds work after it.
	p.releaseQueueLocked(&p.todo)

	// Close each node. No buffer is released in this loop, so no node leaves
	// p.nodes while the loop runs. The buffers are released last.
	for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
		n := p.nodes[ptr]
		for _, w := range n.asyncTodo {
			w.txn.freeLocked()
		}
		n.asyncTodo = nil
		n.p = nil
		n.localStrong = 0
		n.localWeak = 0
		n.sendDeathsLocked()
	}
	clear(p.nodes)

	// Drop each reference in handle order.
	p.delivered = nil
	for _, h := range slices.Sorted(maps.Keys(p.refs)) {
		p.dropRefLocked(p.refs[h])
	}

	// Release each buffer that remains. A buffer can still link a transaction,
	// so the link is removed first.
	for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
		b := p.buffers[off]
		if b.t != nil {
			b.t.buf = nil
			b.t = nil
		}
		p.releaseBufferLocked(b)
	}
}

// sendDeathsLocked queues a death work item for each reference of n that has a
// death. A death with a live node is in no queue, and only a dead node queues
// its death. Each reference belongs to another process, so the order of the
// references has no effect. It expects the lock.
func (n *node) sendDeathsLocked() {
	for r := range n.refs {
		if r.death != nil {
			r.p.enqueue(work{kind: workDeath, death: r.death})
		}
	}
}

// exitThreadLocked removes the thread t from p. It ends each call that t serves
// or makes. The caller of a served call gets a dead reply. It expects the lock.
func (p *Proc) exitThreadLocked(t *Thread) {
	delete(p.threads, t.tid)
	p.removeWaiting(t)
	// A thread selected for shared work can exit without finishing its read.
	// Pass the wake to the next waiter. Close has already cleared the list.
	if t.procWake && len(p.waiting) != 0 && !p.todo.empty() {
		p.wakeOne()
	}
	var sendReply *txn
	if x := t.stack; x != nil && x.toThread == t {
		sendReply = x
	}
	for x := t.stack; x != nil; {
		switch {
		case x.toThread == t:
			if x.toProc != nil {
				x.toProc.outstanding--
				x.toProc = nil
			}
			x.toThread = nil
			if x.buf != nil {
				x.buf.t = nil
				x.buf = nil
			}
			x = x.toParent
		case x.from == t:
			x.from = nil
			x = x.fromParent
		default:
			x = nil
		}
	}
	t.stack = nil
	if sendReply != nil {
		sendReply.sendFailedReplyLocked(linux.BR_DEAD_REPLY)
	}
	p.releaseQueueLocked(&t.todo)
	t.signal()
}

// releaseQueueLocked empties the queue q. It pops until the queue is empty,
// because a release can add work to the same queue. Each transaction gets a
// dead reply from sendFailedReplyLocked. A one-way call and a reply have no
// caller, so sendFailedReplyLocked only frees them. Then the buffer of the
// transaction is released. Node and death work goes back to the process while
// the process is alive. It expects the lock.
func (p *Proc) releaseQueueLocked(q *queue) {
	for {
		w, ok := q.pop()
		if !ok {
			return
		}
		switch w.kind {
		case workTxn:
			x := w.txn
			b := x.buf
			x.sendFailedReplyLocked(linux.BR_DEAD_REPLY)
			if b != nil {
				p.releaseBufferLocked(b)
			}
		case workNode, workDeath:
			if !p.dead {
				p.enqueue(w)
			}
		}
	}
}
