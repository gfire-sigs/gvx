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
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// stressMaxErrors is the number of invariant errors that checkInvariants prints.
const stressMaxErrors = 5

// stressMaxChain bounds the length of one stack chain. A longer chain has a cycle.
const stressMaxChain = 1000

// stressDrainRounds bounds the rounds of drainAll. A drain that runs longer has a loop.
const stressDrainRounds = 100000

// stressReadRounds bounds the reads that clear one pending return error.
const stressReadRounds = 1000

// stressDefaultLimit bounds one stress test when the test has no deadline.
const stressDefaultLimit = 120 * time.Second

// stressDeadlineSlack is the time that the watchdog keeps before the test deadline.
const stressDeadlineSlack = 10 * time.Second

// stressMaxEFaultPercent is the largest share, in percent, of the transactions that end with EFAULT.
const stressMaxEFaultPercent = 5

// stressSeeds is the number of seeds of TestStress.
const stressSeeds = 5

// stressLimits holds the share and depth limits of one run of the stress test.
type stressLimits struct {
	minTxnOKPercent int // least share, in percent, of the transactions that succeed
	minDepth        int // stack depth that the run must reach
}

// stressSoloLimits are the limits of TestStress. Each seed must meet them.
var stressSoloLimits = stressLimits{minTxnOKPercent: 40, minDepth: 3}

// stressChecker collects the state of one domain and the broken invariants.
type stressChecker struct {
	errs      []string
	live      map[*Proc]bool
	mgr       *node // the context manager of the domain, or nil
	threads   []*Thread
	queues    []*queue
	nodes     []*node
	seenNode  map[*node]bool
	deaths    []*death
	seenDeath map[*death]bool
	txns      []*txn // transactions of the queues and of the async lists
	seenTxn   map[*txn]bool
	txnHits   map[*txn]int // queue and async-list entries of each transaction
	nodeHits  map[*node]int
	nodeQ     map[*node]*queue
	deathHits map[*death]int
	deathQ    map[*death]*queue
}

// newStressChecker returns a checker for the open processes procs.
func newStressChecker(procs []*Proc) *stressChecker {
	c := &stressChecker{
		live:      make(map[*Proc]bool, len(procs)),
		seenNode:  make(map[*node]bool),
		seenDeath: make(map[*death]bool),
		seenTxn:   make(map[*txn]bool),
		txnHits:   make(map[*txn]int),
		nodeHits:  make(map[*node]int),
		nodeQ:     make(map[*node]*queue),
		deathHits: make(map[*death]int),
		deathQ:    make(map[*death]*queue),
	}
	for _, p := range procs {
		c.live[p] = true
	}
	return c
}

// fail records one broken invariant. The message starts with the name of the invariant.
func (c *stressChecker) fail(inv, format string, args ...any) {
	c.errs = append(c.errs, inv+": "+fmt.Sprintf(format, args...))
}

// addNode adds n to the nodes that the check visits, once.
func (c *stressChecker) addNode(n *node) {
	if n != nil && !c.seenNode[n] {
		c.seenNode[n] = true
		c.nodes = append(c.nodes, n)
	}
}

// addDeath adds dt to the deaths that the check visits, once.
func (c *stressChecker) addDeath(dt *death) {
	if dt != nil && !c.seenDeath[dt] {
		c.seenDeath[dt] = true
		c.deaths = append(c.deaths, dt)
	}
}

// addTxn adds x to the transactions of the queues, once.
func (c *stressChecker) addTxn(x *txn) {
	if x != nil && !c.seenTxn[x] {
		c.seenTxn[x] = true
		c.txns = append(c.txns, x)
	}
}

// collect gathers the nodes, the deaths, the queues, and the threads of the processes.
// It walks each queue to record which node and death work it holds.
func (c *stressChecker) collect(d *Domain, procs []*Proc) {
	c.addNode(d.mgr)
	for _, p := range procs {
		c.collectProc(p)
	}
	for _, q := range c.queues {
		c.walkQueue(q)
	}
}

// collectProc gathers the nodes, the references, the buffers, and the queues of p.
func (c *stressChecker) collectProc(p *Proc) {
	for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
		c.addNode(p.nodes[ptr])
	}
	for _, h := range slices.Sorted(maps.Keys(p.refs)) {
		r := p.refs[h]
		c.addNode(r.n)
		c.addDeath(r.death)
	}
	for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
		c.addNode(p.buffers[off].target)
	}
	for _, dt := range p.delivered {
		c.addDeath(dt)
	}
	c.queues = append(c.queues, &p.todo)
	for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
		th := p.threads[tid]
		c.threads = append(c.threads, th)
		c.queues = append(c.queues, &th.todo)
	}
}

// walkQueue visits each item of q. It records the membership of each node and
// death, and it checks that the link of each node and death names q and e.
func (c *stressChecker) walkQueue(q *queue) {
	for e := q.l.Front(); e != nil; e = e.Next() {
		w := e.Value.(work)
		switch w.kind {
		case workTxn:
			c.addTxn(w.txn)
			c.txnHits[w.txn]++
		case workNode:
			c.addNode(w.node)
			c.nodeHits[w.node]++
			c.nodeQ[w.node] = q
			if w.node.q != q || w.node.e != e {
				c.fail("I3", "node work in a queue is not linked to that queue")
			}
		case workDeath:
			c.addDeath(w.death)
			c.deathHits[w.death]++
			c.deathQ[w.death] = q
			if w.death.q != q || w.death.e != e {
				c.fail("I3", "death work in a queue is not linked to that queue")
			}
		}
	}
}

// checkProcs checks that the domain holds exactly the open processes.
func (c *stressChecker) checkProcs(d *Domain, procs []*Proc) {
	if len(d.procs) != len(procs) {
		c.fail("PROCS", "domain holds %d processes, want %d", len(d.procs), len(procs))
	}
	for p := range d.procs {
		if !c.live[p] {
			c.fail("PROCS", "domain holds a process that is not open")
		}
	}
	for _, p := range procs {
		if _, ok := d.procs[p]; !ok || p.dead {
			c.fail("PROCS", "open process is missing from the domain or marked dead")
		}
	}
	if d.mgr != nil && (d.mgr.p == nil || !c.live[d.mgr.p]) {
		c.fail("PROCS", "context manager has no open owner")
	}
}

// checkLinks checks invariant I3 for the nodes and the deaths. Each one is in at
// most one queue, and its q names that queue.
func (c *stressChecker) checkLinks() {
	for _, n := range c.nodes {
		hits := c.nodeHits[n]
		switch {
		case hits > 1:
			c.fail("I3", "node work is in %d queues", hits)
		case n.q == nil && hits > 0:
			c.fail("I3", "node work is queued, but node.q is nil")
		case n.q != nil && c.nodeQ[n] != n.q:
			c.fail("I3", "node.q names a queue that does not hold the node work")
		}
	}
	for _, dt := range c.deaths {
		hits := c.deathHits[dt]
		switch {
		case hits > 1:
			c.fail("I3", "death work is in %d queues", hits)
		case dt.q == nil && hits > 0:
			c.fail("I3", "death work is queued, but death.q is nil")
		case dt.q != nil && c.deathQ[dt] != dt.q:
			c.fail("I3", "death.q names a queue that does not hold the death work")
		}
	}
}

// checkRefs checks invariants I1 and I2 for the references of each process.
func (c *stressChecker) checkRefs(procs []*Proc) {
	for _, p := range procs {
		if len(p.refs) != len(p.refByNode) {
			c.fail("I2", "process has %d references but %d node entries", len(p.refs), len(p.refByNode))
		}
		for _, h := range slices.Sorted(maps.Keys(p.refs)) {
			c.checkRef(p, h, p.refs[h])
		}
		for n, r := range p.refByNode {
			if r.n != n || p.refs[r.handle] != r {
				c.fail("I2", "refByNode holds a reference that p.refs does not hold")
			}
		}
	}
	for _, n := range c.nodes {
		c.checkNodeRefs(n)
	}
}

// checkNodeRefs verifies invariant I2 for the references that the node n holds.
func (c *stressChecker) checkNodeRefs(n *node) {
	for r := range n.refs {
		switch {
		case !c.live[r.p]:
			c.fail("I2", "node holds a reference of a process that is not open")
		case r.p.refs[r.handle] != r || r.n != n:
			c.fail("I2", "node holds a reference that its process does not hold")
		}
	}
}

// checkRef checks one reference r of the process p at handle h.
func (c *stressChecker) checkRef(p *Proc, h uint32, r *ref) {
	if r.p != p || r.handle != h {
		c.fail("I2", "reference %d names another process or handle", h)
	}
	if p.refByNode[r.n] != r {
		c.fail("I2", "reference %d is not in refByNode", h)
	}
	if _, ok := r.n.refs[r]; !ok {
		c.fail("I2", "reference %d is not in the refs of its node", h)
	}
	if r.strong < 0 || r.weak < 0 {
		c.fail("I1", "reference %d has counts %d and %d", h, r.strong, r.weak)
	}
	if r.strong == 0 && r.weak == 0 {
		c.fail("I2", "reference %d has no count", h)
	}
}

// checkNodes verifies invariants I1, I8, I9, I11, I12, and I13 for each node. I13
// verifies the local counts of a live owner.
func (c *stressChecker) checkNodes() {
	for _, n := range c.nodes {
		c.checkNodeCounts(n)
		c.checkOwner(n)
		c.checkLocalCounts(n)
		c.checkSettled(n)
		c.checkAsync(n)
	}
}

// checkNodeCounts verifies invariant I1 for the counts of n, and invariant I8 for its
// internal strong count.
func (c *stressChecker) checkNodeCounts(n *node) {
	if n.internalStrong < 0 || n.localStrong < 0 || n.localWeak < 0 {
		c.fail("I1", "node counts are %d, %d, %d", n.internalStrong, n.localStrong, n.localWeak)
	}
	strong := 0
	for r := range n.refs {
		if r.strong > 0 {
			strong++
		}
	}
	if n.internalStrong != strong {
		c.fail("I8", "node internalStrong is %d, want %d (references with a strong count)", n.internalStrong, strong)
	}
}

// checkSettled verifies invariants I11 and I12 for n. I11 is the settle rule of the
// design: a node of a live owner with no count and no reference is in a queue, or it
// has no strong or weak state left. I12 is the rule of design section 8.2 for a
// reference.
func (c *stressChecker) checkSettled(n *node) {
	if c.liveOwner(n) && len(n.refs) > 0 && !n.hasWeak && n.q == nil {
		c.fail("I12", "node has a reference, but it has no weak state and no queue")
	}
	if n.p != nil && len(n.refs) == 0 && n.internalStrong == 0 && n.localStrong == 0 && n.localWeak == 0 &&
		(n.hasStrong || n.hasWeak) && n.q == nil {
		c.fail("I11", "node with no references or counts keeps its strong or weak state, and no queue holds it")
	}
}

// checkAsync verifies invariant I9 for the one-way calls of n. It adds the entries of
// the async list to txnHits.
func (c *stressChecker) checkAsync(n *node) {
	if len(n.asyncTodo) > 0 && !n.hasAsync {
		c.fail("I9", "one-way calls wait, but hasAsync is false")
	}
	if n.hasAsync && c.liveOwner(n) {
		if active := activeAsync(n); active != 1 {
			c.fail("I9", "hasAsync is set, but %d live one-way buffers are active, want 1", active)
		}
	}
	for _, w := range n.asyncTodo {
		x := w.txn
		if w.kind != workTxn || x == nil || x.flags&linux.TF_ONE_WAY == 0 || x.buf == nil || x.buf.target != n {
			c.fail("I9", "async list holds work that is not a one-way call of its node")
		}
		if x != nil {
			c.txnHits[x]++
		}
	}
}

// liveOwner reports whether n has an owner and the owner is open.
func (c *stressChecker) liveOwner(n *node) bool {
	return n.p != nil && c.live[n.p]
}

// activeAsync counts the one-way buffers of n that are submitted and that do not
// wait in the async list of n. The owner of n must be set.
func activeAsync(n *node) int {
	count := 0
	for _, b := range n.p.buffers {
		if b.target != n || !b.async || !b.submitted {
			continue
		}
		if b.t != nil && slices.ContainsFunc(n.asyncTodo, func(w work) bool { return w.txn == b.t }) {
			continue
		}
		count++
	}
	return count
}

// checkLocalCounts checks invariant I13 for the local counts of a node of a live owner.
// The strong count holds the manager (1), a pending acquire (1), each buffer that
// targets the node (1), and each held strong node entry of the buffers of the owner.
// The weak count holds the manager (1), a pending increase (1), and each held weak
// node entry.
func (c *stressChecker) checkLocalCounts(n *node) {
	if !c.liveOwner(n) {
		return
	}
	mgr := 0
	if n == c.mgr {
		mgr = 1
	}
	pendStrong, pendWeak := 0, 0
	if n.pendingStrong {
		pendStrong = 1
	}
	if n.pendingWeak {
		pendWeak = 1
	}
	targets, heldStrong, heldWeak := 0, 0, 0
	for _, b := range n.p.buffers {
		if b.target == n {
			targets++
		}
		for _, h := range b.held {
			if h.kind != heldNode || h.n != n {
				continue
			}
			if h.strong {
				heldStrong++
			} else {
				heldWeak++
			}
		}
	}
	if want := mgr + pendStrong + targets + heldStrong; n.localStrong != want {
		c.fail("I13", "node localStrong is %d, want %d (manager %d, pending %d, buffers %d, held %d)",
			n.localStrong, want, mgr, pendStrong, targets, heldStrong)
	}
	if want := mgr + pendWeak + heldWeak; n.localWeak != want {
		c.fail("I13", "node localWeak is %d, want %d (manager %d, pending %d, held %d)",
			n.localWeak, want, mgr, pendWeak, heldWeak)
	}
}

// checkProcLinks checks invariant I9 for the owners of the nodes and the deaths of each
// process. A node names that process as its owner. A delivered death is in no queue. A
// delivered death of kind deathNotify belongs to a reference of its process, because
// dropping the reference removes that death from the delivered list (design section 8.2).
// A death that a clear has changed can outlive its reference, so it is not checked.
func (c *stressChecker) checkProcLinks(procs []*Proc) {
	for _, p := range procs {
		for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
			if n := p.nodes[ptr]; n.p != p {
				c.fail("I9", "node %#x of a process names another owner", ptr)
			}
		}
		attached := make(map[*death]bool, len(p.refs))
		for _, r := range p.refs {
			if r.death != nil {
				attached[r.death] = true
			}
		}
		for _, dt := range p.delivered {
			if dt.q != nil {
				c.fail("I9", "delivered death is still queued")
			}
			if dt.kind == deathNotify && !attached[dt] {
				c.fail("I9", "delivered death is not attached to a reference of its process")
			}
		}
	}
}

// checkBuffers checks each live buffer. It has a transaction, or it can be freed
// (rule BUF). Its held entries match its objects in memory (invariant I15).
func (c *stressChecker) checkBuffers(procs []*Proc) {
	for _, p := range procs {
		for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
			b := p.buffers[off]
			if b.t == nil && !b.allowFree {
				c.fail("BUF", "buffer at %d has no transaction and is not free-able", off)
			}
			c.checkHeld(p, b)
		}
	}
}

// checkHeld checks invariant I15 for the buffer b of the open process p. It scans the
// translated objects of the buffer in memory, and it matches each object that needs an
// entry with the next held entry of b.
func (c *stressChecker) checkHeld(p *Proc, b *buffer) {
	data := make([]byte, b.dataSize)
	if err := rawRead(p.mem, b.off, data); err != nil {
		c.fail("I15", "buffer at %d: cannot read its data: %v", b.off, err)
		return
	}
	offs := make([]byte, b.offsSize)
	if err := rawRead(p.mem, b.off+align8(b.dataSize), offs); err != nil {
		c.fail("I15", "buffer at %d: cannot read its offsets: %v", b.off, err)
		return
	}
	offsets := make([]uint64, len(offs)/8)
	for i := range offsets {
		offsets[i] = binary.LittleEndian.Uint64(offs[8*i:])
	}
	objs, err := ScanObjects(data, offsets)
	if err != nil {
		c.fail("I15", "buffer at %d: its objects do not scan: %v", b.off, err)
		return
	}
	hi := 0
	for _, o := range objs {
		if !needsHeld(o) {
			continue
		}
		if hi == len(b.held) {
			c.fail("I15", "buffer at %d holds %d entries, its objects need more", b.off, len(b.held))
			return
		}
		if why := heldMismatch(o, b.held[hi]); why != "" {
			c.fail("I15", "buffer at %d, object at offset %d: %s", b.off, o.Off, why)
			return
		}
		hi++
	}
	if hi != len(b.held) {
		c.fail("I15", "buffer at %d holds %d entries, its objects need %d", b.off, len(b.held), hi)
	}
}

// needsHeld reports whether the translated object o has a held entry. A descriptor
// array with no descriptor has none, and neither has an FD object or a PTR object.
func needsHeld(o Object) bool {
	switch o.Type {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER,
		linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE:
		return true
	case linux.BINDER_TYPE_FDA:
		return o.NumFDs > 0
	}
	return false
}

// heldMismatch returns why the held entry h does not match the translated object o.
// It returns an empty string when they match.
func heldMismatch(o Object, h held) string {
	switch o.Type {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER:
		return heldNodeMismatch(o, h)
	case linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE:
		return heldRefMismatch(o, h)
	case linux.BINDER_TYPE_FDA:
		switch {
		case h.kind != heldFDArray:
			return "a descriptor array needs an array entry"
		case h.num != o.NumFDs:
			return "the array entry has another count"
		}
	}
	return ""
}

// heldNodeMismatch is heldMismatch for a binder object o.
func heldNodeMismatch(o Object, h held) string {
	switch {
	case h.kind != heldNode:
		return "a binder object needs a node entry"
	case h.n == nil || h.n.ptr != o.Binder:
		return "the node entry names another pointer"
	case h.strong != (o.Type == linux.BINDER_TYPE_BINDER):
		return "the node entry has the wrong strong flag"
	}
	return ""
}

// heldRefMismatch is heldMismatch for a handle object o.
func heldRefMismatch(o Object, h held) string {
	switch {
	case h.kind != heldRef:
		return "a handle object needs a reference entry"
	case h.handle != uint32(o.Binder):
		return "the reference entry names another handle"
	case h.strong != (o.Type == linux.BINDER_TYPE_HANDLE):
		return "the reference entry has the wrong strong flag"
	}
	return ""
}

// rawRead copies len(p) bytes at off of mem into p. It skips the fault injection of
// stressMem, so that the checker reads the bytes that the core wrote.
func rawRead(mem Memory, off uint64, p []byte) error {
	switch m := mem.(type) {
	case *stressMem:
		return m.byteMemory.ReadAt(off, p)
	case byteMemory:
		return m.ReadAt(off, p)
	}
	return fmt.Errorf("unknown memory type %T", mem)
}

// checkThreadReturns checks invariant I16 for the pending errors of each thread. A
// pending return error, or a pending reply error, has exactly one work item in the queue
// of its thread.
func (c *stressChecker) checkThreadReturns() {
	for _, th := range c.threads {
		if th.returnErr != 0 {
			if n := countWork(&th.todo, workReturnError); n != 1 {
				c.fail("I16", "thread %d has return error %#x and %d return error items, want 1", th.tid, th.returnErr, n)
			}
		}
		if th.replyErr != 0 {
			if n := countWork(&th.todo, workReplyError); n != 1 {
				c.fail("I16", "thread %d has reply error %#x and %d reply error items, want 1", th.tid, th.replyErr, n)
			}
		}
	}
}

// countWork returns the number of items of kind in q.
func countWork(q *queue, kind workKind) int {
	n := 0
	for e := q.l.Front(); e != nil; e = e.Next() {
		if e.Value.(work).kind == kind {
			n++
		}
	}
	return n
}

// checkOwner checks invariant I8 for the owner of n.
func (c *stressChecker) checkOwner(n *node) {
	if n.p == nil {
		return
	}
	if !c.live[n.p] {
		c.fail("I8", "node has an owner that is not open")
		return
	}
	held := len(n.refs) > 0 || n.internalStrong > 0 || n.localStrong > 0 || n.localWeak > 0
	if held && n.p.nodes[n.ptr] != n {
		c.fail("I8", "a live node with references or local counts is not in its owner")
	}
}

// checkSpaces checks invariant I4 for the buffer space of each process.
func (c *stressChecker) checkSpaces(procs []*Proc) {
	for _, p := range procs {
		c.checkSpace(p)
	}
}

// checkSpace checks invariant I4 for one process p.
func (c *stressChecker) checkSpace(p *Proc) {
	s := p.space
	if s == nil {
		if len(p.buffers) > 0 {
			c.fail("I4", "process has buffers but no space")
		}
		return
	}
	var end, sum uint64
	for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
		b := p.buffers[off]
		if b.off != off {
			c.fail("I4", "buffer at %d is stored under key %d", b.off, off)
		}
		sz, ok := roundUp(b.size)
		a, have := s.allocs[off]
		if !ok || !have || a.size != sz {
			c.fail("I4", "buffer at %d has no block of its size in the space", off)
			continue
		}
		if off < end {
			c.fail("I4", "buffer at %d overlaps the buffer before it", off)
		}
		end = off + sz
		sum += sz
		if b.t != nil && b.t.buf != b {
			c.fail("I4", "transaction of buffer at %d names another buffer", off)
		}
	}
	if len(s.allocs) != len(p.buffers) {
		c.fail("I4", "space holds %d blocks but the process has %d buffers", len(s.allocs), len(p.buffers))
	}
	if free := s.FreeBytes(); free+sum != s.Size() {
		c.fail("I4", "free %d plus buffers %d is not the space size %d", free, sum, s.Size())
	}
	c.checkFreeBlocks(s)
}

// checkFreeBlocks verifies invariant I4 for the free blocks of the space s.
func (c *stressChecker) checkFreeBlocks(s *Space) {
	for i, bl := range s.free {
		if bl.size == 0 || bl.off+bl.size > s.Size() {
			c.fail("I4", "free block %d is empty or outside the space", i)
		}
		if i > 0 && s.free[i-1].off+s.free[i-1].size >= bl.off {
			c.fail("I4", "free blocks %d and %d are not sorted or not merged", i-1, i)
		}
	}
}

// checkHandles checks invariant I10. The handles above 0 are either in use or
// in the free heap, and never in both. So the highest handle never passes the
// largest number of references that were alive at once.
func (c *stressChecker) checkHandles(procs []*Proc) {
	for _, p := range procs {
		free := make(map[uint32]bool, len(p.handles.free))
		for _, h := range p.handles.free {
			if h == 0 || h > p.handles.next || free[h] {
				c.fail("I10", "free handle %d is zero, above the highest handle, or repeated", h)
			}
			free[h] = true
		}
		for h := range p.refs {
			if h != 0 && h > p.handles.next {
				c.fail("I10", "reference handle %d is above the highest handle %d", h, p.handles.next)
			}
		}
		for h := uint32(1); h <= p.handles.next; h++ {
			_, used := p.refs[h]
			if used == free[h] {
				c.fail("I10", "handle %d is used=%v and free=%v, want exactly one", h, used, free[h])
			}
		}
	}
}

// checkTxns checks invariant I5 (the outstanding counts), invariant I6 (the stacks),
// invariant I9 (one queue for each transaction), and invariant I16 (the sender and the
// receiver of each transaction).
func (c *stressChecker) checkTxns(procs []*Proc, inflight map[*txn]struct{}) {
	reach := c.reachableTxns(inflight)
	c.checkOutstanding(procs, reach)
	for _, th := range c.threads {
		c.checkStack(th)
	}
	for x := range inflight {
		c.checkChain(x)
	}
	for x := range reach {
		c.checkTxnThreads(x)
	}
	for _, hits := range c.txnHits {
		if hits > 1 {
			c.fail("I9", "transaction is in %d queues, want at most 1", hits)
		}
	}
}

// reachableTxns returns each transaction that a queue, an async list, or a stack
// reaches. A delivery in flight is reachable. It is in no queue and in no stack, so
// the in-flight set adds it.
func (c *stressChecker) reachableTxns(inflight map[*txn]struct{}) map[*txn]bool {
	reach := make(map[*txn]bool)
	pending := append([]*txn(nil), c.txns...)
	for _, n := range c.nodes {
		for _, w := range n.asyncTodo {
			pending = append(pending, w.txn)
		}
	}
	for x := range inflight {
		pending = append(pending, x)
	}
	for _, th := range c.threads {
		pending = append(pending, th.stack)
	}
	for len(pending) > 0 {
		x := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if x == nil || reach[x] {
			continue
		}
		reach[x] = true
		pending = append(pending, x.fromParent, x.toParent)
	}
	return reach
}

// checkOutstanding verifies invariants I1 and I5 for the outstanding count of each
// process. The count is the number of the transactions in reach that wait for the
// process.
func (c *stressChecker) checkOutstanding(procs []*Proc, reach map[*txn]bool) {
	count := make(map[*Proc]int)
	for x := range reach {
		if x.toProc == nil {
			continue
		}
		count[x.toProc]++
		if !c.live[x.toProc] {
			c.fail("I5", "reachable transaction waits for a process that is not open")
		}
	}
	for _, p := range procs {
		if p.outstanding < 0 {
			c.fail("I1", "outstanding is %d", p.outstanding)
		}
		if p.outstanding != count[p] {
			c.fail("I5", "outstanding is %d, reachable transactions are %d", p.outstanding, count[p])
		}
	}
}

// checkChain checks invariant I6 for the caller chain of a delivery in flight. The
// chain must end, and it must not have a cycle.
func (c *stressChecker) checkChain(x *txn) {
	steps := 0
	for y := x; y != nil; y = y.fromParent {
		steps++
		if steps > stressMaxChain {
			c.fail("I6", "in-flight chain is longer than %d or has a cycle", stressMaxChain)
			return
		}
	}
}

// checkTxnThreads checks invariant I16 for the sender and the receiver of x. Each one
// is nil or a thread that is still in its process.
func (c *stressChecker) checkTxnThreads(x *txn) {
	if th := x.from; th != nil && th.p.threads[th.tid] != th {
		c.fail("I16", "transaction names a sender thread that is not in its process")
	}
	if th := x.toThread; th != nil && th.p.threads[th.tid] != th {
		c.fail("I16", "transaction names a receiver thread that is not in its process")
	}
}

// checkStack checks invariant I6 for the stack of th. Each entry of the chain
// is a call of th or a call that th serves, and the chain ends.
func (c *stressChecker) checkStack(th *Thread) {
	steps := 0
	for x := th.stack; x != nil; {
		steps++
		if steps > stressMaxChain {
			c.fail("I6", "stack of thread %d is longer than %d or has a cycle", th.tid, stressMaxChain)
			return
		}
		if x.from != th && x.toThread != th {
			c.fail("I6", "stack entry of thread %d is neither its call nor a call it serves", th.tid)
			return
		}
		if x.toThread == th {
			x = x.toParent
		} else {
			x = x.fromParent
		}
	}
}

// invariantErrors checks the state of d against the invariants of the stress test.
// It returns one message for each broken invariant, and each message starts with
// the name of the invariant. The processes in procs must be the open processes of d.
// The deliveries in inflight are the ones that Next returned and that are not
// finished. It takes the lock.
func invariantErrors(d *Domain, procs []*Proc, inflight map[*txn]struct{}) []string {
	return invariantErrorsWake(d, procs, inflight, true)
}

// invariantErrorsWake is invariantErrors. When wake is false, it skips the wait-list
// checks of invariant I14. TestStressServers waits outside the gate, so a thread can be
// between a wake and its EndWait, and the checker then sees a wait list that is not yet
// settled. The lost wake-ups of that test show up as timeouts instead.
func invariantErrorsWake(d *Domain, procs []*Proc, inflight map[*txn]struct{}, wake bool) []string {
	d.lock()
	defer d.unlock()
	c := newStressChecker(procs)
	c.mgr = d.mgr
	c.checkProcs(d, procs)
	c.collect(d, procs)
	c.checkLinks()
	c.checkRefs(procs)
	c.checkNodes()
	c.checkProcLinks(procs)
	c.checkSpaces(procs)
	c.checkHandles(procs)
	c.checkTxns(procs, inflight)
	if wake {
		c.checkWakeups(procs)
	}
	c.checkBuffers(procs)
	c.checkThreadReturns()
	return c.errs
}

// checkInvariants fails the test when an invariant of the stress simulation s is
// broken. It prints the first errors, the seed, and the number of the operation.
func checkInvariants(t *testing.T, s *stressSim, procs []*Proc, seed uint64, op int) {
	t.Helper()
	errs := invariantErrors(s.d, procs, s.inflight)
	if len(errs) == 0 {
		return
	}
	n := min(len(errs), stressMaxErrors)
	t.Fatalf("seed %d, operation %d: %d invariant errors, the first %d:\n%s",
		seed, op, len(errs), n, strings.Join(errs[:n], "\n"))
}

// stressWatchdog stops a stress test that runs too long. The limit is the deadline of
// the test minus stressDeadlineSlack. A test without a deadline gets stressDefaultLimit.
// The watchdog prints the stacks of all goroutines, and it fails the test binary. The
// returned function stops the watchdog when the test ends.
func stressWatchdog(t *testing.T) (stop func()) {
	limit := stressDefaultLimit
	if dl, ok := t.Deadline(); ok {
		limit = max(time.Until(dl)-stressDeadlineSlack, time.Second)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(limit):
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			panic(fmt.Sprintf("%s ran longer than %v; goroutines:\n%s", t.Name(), limit, buf[:n]))
		}
	}()
	return func() { close(done) }
}

// stressFile is a File that counts its releases. Release can run without the lock,
// so the count is atomic.
type stressFile struct{ releases atomic.Int32 }

// Release counts one release of the file.
func (f *stressFile) Release() { f.releases.Add(1) }

const (
	// stressSlots is the number of processes of the stress test.
	stressSlots = 4
	// stressBufSize is the size of the buffer of each process.
	stressBufSize = 64 << 10
	// stressReadBytes is the size of each full read.
	stressReadBytes = 4096
	// stressMgrPtr and stressMgrCookie name the context manager node.
	stressMgrPtr    = 0x5000
	stressMgrCookie = 0x6000
	// stressFlagAcceptFDs is the flat object flag that accepts descriptors.
	stressFlagAcceptFDs = 0x100
	// stressSpamBurst is the number of one-way calls of one spam burst.
	stressSpamBurst = 60
	// stressServedChance is the chance, in percent, that a step takes a thread
	// that serves a call.
	stressServedChance = 35
	// stressWriteFailEvery is the period of the failing writes of stressMem.
	stressWriteFailEvery = 37
	// stressReadFailEvery is the period of the failing reads of stressMem.
	stressReadFailEvery = 41
)

var (
	stressPIDs        = [stressSlots]int32{100, 200, 300, 400}
	stressKUIDs       = [stressSlots]uint32{1000, 2000, 3000, 4000}
	stressFlagChoices = []uint32{0, 0x100, 0x1000, 0x1100}
)

// stressMem is the Memory of one process. Every 37th write and every 41st read
// fails, so that the error paths of the core run. The counters are atomic.
type stressMem struct {
	byteMemory
	writes atomic.Int64
	reads  atomic.Int64
}

// WriteAt fails on every 37th call.
func (m *stressMem) WriteAt(off uint64, p []byte) error {
	if m.writes.Add(1)%stressWriteFailEvery == 0 {
		return linuxerr.EFAULT
	}
	return m.byteMemory.WriteAt(off, p)
}

// ReadAt fails on every 41st call.
func (m *stressMem) ReadAt(off uint64, p []byte) error {
	if m.reads.Add(1)%stressReadFailEvery == 0 {
		return linuxerr.EFAULT
	}
	return m.byteMemory.ReadAt(off, p)
}

// stressSlot is one process of the stress test. The process changes when the slot is reopened.
type stressSlot struct {
	pid  int32
	kuid uint32
	base uint64 // user address of offset 0 of the buffer
	mem  *stressMem
	p    *Proc
	old  *Proc // the process that the last close ended
}

// stressSim holds the domain and the processes. Every worker shares them.
//
// Each operation of a worker holds the read side of gate. The checker takes the
// write side, so it sees the state between operations. A delivery that Next returns
// is outside the queues and the stacks until its FinishDelivery or FailDelivery call.
// A worker releases gate between those two calls, so the checker can run while the
// delivery is in flight. The set inflight holds each such delivery, and the checker
// counts it.
type stressSim struct {
	t        *testing.T
	d        *Domain
	gate     sync.RWMutex
	slots    [stressSlots]stressSlot
	inflight map[*txn]struct{} // deliveries in flight; protected by d
}

// newStressSim opens the processes. Slot 0 is the context manager, with UID 1000.
func newStressSim(t *testing.T) *stressSim {
	t.Helper()
	s := &stressSim{t: t, d: NewDomain(), inflight: make(map[*txn]struct{})}
	for i := range s.slots {
		s.slots[i] = stressSlot{pid: stressPIDs[i], kuid: stressKUIDs[i], base: 0x100000 * uint64(i+1)}
		s.open(i)
	}
	if err := s.slots[0].p.SetContextManager(stressKUIDs[0], stressMgrPtr, stressMgrCookie, stressFlagAcceptFDs); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	return s
}

// open gives slot i a new process with a new buffer, a base, and the threads 1 and 2.
func (s *stressSim) open(i int) {
	sl := &s.slots[i]
	sl.mem = &stressMem{byteMemory: make(byteMemory, stressBufSize)}
	sl.p = s.d.OpenProc(ProcOptions{
		PID:    sl.pid,
		KUID:   sl.kuid,
		Notify: func() {},
	})
	if err := sl.p.SetBuffer(stressBufSize, sl.mem); err != nil {
		s.t.Fatalf("SetBuffer() error = %v, want nil", err)
	}
	sl.p.SetBase(sl.base)
	sl.p.Thread(1)
	sl.p.Thread(2)
}

// reopen closes the process of slot i and opens a new one. The new process
// becomes the context manager again when setMgr is set, no manager exists, and
// its UID is the UID of the earlier manager.
func (s *stressSim) reopen(i int, setMgr bool) {
	sl := &s.slots[i]
	sl.old = sl.p
	sl.p.Close()
	s.open(i)
	s.d.lock()
	none, uid, set := s.d.mgr == nil, s.d.mgrUID, s.d.mgrUIDSet
	s.d.unlock()
	if setMgr && none && set && s.slots[i].kuid == uid {
		if err := s.slots[i].p.SetContextManager(s.slots[i].kuid, stressMgrPtr, stressMgrCookie, stressFlagAcceptFDs); err != nil {
			s.t.Fatalf("SetContextManager() after reopen error = %v, want nil", err)
		}
	}
}

// procs returns the open processes in slot order.
func (s *stressSim) procs() []*Proc {
	out := make([]*Proc, 0, stressSlots)
	for i := range s.slots {
		out = append(out, s.slots[i].p)
	}
	return out
}

// thread returns thread tid of slot i. It creates the thread when it does not exist.
func (s *stressSim) thread(i int, tid int32) *Thread {
	return s.slots[i].p.Thread(tid)
}

// slotOf returns the slot of the open process p, or -1. It expects the lock.
func (s *stressSim) slotOf(p *Proc) int {
	for i := range s.slots {
		if p != nil && s.slots[i].p == p {
			return i
		}
	}
	return -1
}

// stressRef is one reference of a process, as the generator reads it under the lock.
type stressRef struct {
	handle      uint32
	owner       int    // slot of the owner, or -1 when no open process owns the node
	strong      bool   // the strong count is above 0
	cookie      uint64 // cookie of the node
	death       bool   // a death notice is attached to the reference
	deathCookie uint64
}

// refsOf returns the references of slot, in order of their handles. It takes the lock.
func (s *stressSim) refsOf(slot int) []stressRef {
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	var out []stressRef
	for _, h := range slices.Sorted(maps.Keys(p.refs)) {
		r := p.refs[h]
		sr := stressRef{handle: h, owner: s.slotOf(r.n.p), strong: r.strong > 0, cookie: r.n.cookie}
		if r.death != nil {
			sr.death = true
			sr.deathCookie = r.death.cookie
		}
		out = append(out, sr)
	}
	return out
}

// stressMode says what a thread does: it is idle, it serves a call, or it waits for a reply.
type stressMode int

const (
	modeIdle stressMode = iota
	modeServing
	modeWaiting
)

// modeOf returns the mode of thread tid of slot. For a serving thread it also
// returns the slot of the caller, or -1. It takes the lock.
func (s *stressSim) modeOf(slot int, tid int32) (stressMode, int) {
	s.d.lock()
	defer s.d.unlock()
	th, ok := s.slots[slot].p.threads[tid]
	if !ok || th.stack == nil {
		return modeIdle, -1
	}
	switch {
	case th.stack.toThread == th:
		caller := -1
		if from := th.stack.from; from != nil {
			caller = s.slotOf(from.p)
		}
		return modeServing, caller
	case th.stack.from == th:
		return modeWaiting, -1
	}
	return modeIdle, -1
}

// stressActor is one thread of the worker. For a serving thread, caller is the
// slot of the caller, or -1.
type stressActor struct {
	slot   int
	tid    int32
	caller int
}

// servedThreads returns the threads of the given tids that serve a call. It takes the lock.
func (s *stressSim) servedThreads(tids []int32) []stressActor {
	s.d.lock()
	defer s.d.unlock()
	var out []stressActor
	for i := range s.slots {
		for _, tid := range tids {
			th, ok := s.slots[i].p.threads[tid]
			if !ok || th.stack == nil || th.stack.toThread != th {
				continue
			}
			caller := -1
			if from := th.stack.from; from != nil {
				caller = s.slotOf(from.p)
			}
			out = append(out, stressActor{slot: i, tid: tid, caller: caller})
		}
	}
	return out
}

// stressBusy tells which states a process is in: calls in progress, queued work,
// or a one-way chain that waits for its node.
type stressBusy struct {
	nested, queued, chain bool
}

// stateOf returns the busy state of slot. It takes the lock.
func (s *stressSim) stateOf(slot int) stressBusy {
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	var st stressBusy
	st.queued = !p.todo.empty()
	for _, th := range p.threads {
		if th.stack != nil {
			st.nested = true
		}
		if !th.todo.empty() {
			st.queued = true
		}
	}
	for _, n := range p.nodes {
		if len(n.asyncTodo) > 0 {
			st.chain = true
		}
	}
	return st
}

// threadState tells whether thread tid of slot has a call in progress, or queued work. It takes the lock.
func (s *stressSim) threadState(slot int, tid int32) (nested, queued bool) {
	s.d.lock()
	defer s.d.unlock()
	th, ok := s.slots[slot].p.threads[tid]
	if !ok {
		return false, false
	}
	return th.stack != nil, !th.todo.empty()
}

// stressBuild holds the state of one transaction while its objects are built.
type stressBuild struct {
	in     *TxnInput
	slot   int         // slot of the sender
	target int         // slot of the owner of the target node, or -1
	refs   []stressRef // references of the sender
	extra  uint64      // size of the scatter-gather area that the PTR objects need
	ptrIdx int         // index in Offsets of the last PTR object, or -1
}

// objMode says which node a HANDLE object names.
type objMode int

const (
	objAny     objMode = iota
	objBack            // a node of the target: the object comes back as a binder
	objForward         // a node of a third process
)

// stressAck is one acknowledgement that a worker sends later.
type stressAck struct {
	slot int
	tid  int32
	c    Command
}

// stressKey names one thread of one slot.
type stressKey struct {
	slot int
	tid  int32
}

// stressBuf is a buffer that a worker received and did not free yet.
type stressBuf struct {
	slot int
	addr uint64
}

// stressStats counts the events of one worker. Each counter of a run must reach its floor.
type stressStats struct {
	calls, oneWay, replies, nested, forwards, binders, files, fdaNums int
	deathNotices, cleared, deadReplies, failedDeliveries, parkedWork  int
	wakeProcess, wakeThread, wakeFlush                                int // wakes of a parked thread, by its work
	closes, closeNested, closeQueued, closeChain, closeParked         int
	exits, exitNested, exitQueued                                     int
	txnOK, txnFail, efault, enospc, eproto                            int // transactions, and failures by errno
	deadCallerReplies, frozenReplies, pendingFrozen, spamSuspect      int
	maxDepth                                                          int // the deepest stack of a thread
	failByParam                                                       map[string]int
}

// add adds the counts of o to st. The maximum depth keeps the larger value.
func (st *stressStats) add(o stressStats) {
	st.calls += o.calls
	st.oneWay += o.oneWay
	st.replies += o.replies
	st.nested += o.nested
	st.forwards += o.forwards
	st.binders += o.binders
	st.files += o.files
	st.fdaNums += o.fdaNums
	st.deathNotices += o.deathNotices
	st.cleared += o.cleared
	st.deadReplies += o.deadReplies
	st.failedDeliveries += o.failedDeliveries
	st.parkedWork += o.parkedWork
	st.wakeProcess += o.wakeProcess
	st.wakeThread += o.wakeThread
	st.wakeFlush += o.wakeFlush
	st.closes += o.closes
	st.closeNested += o.closeNested
	st.closeQueued += o.closeQueued
	st.closeChain += o.closeChain
	st.closeParked += o.closeParked
	st.exits += o.exits
	st.exitNested += o.exitNested
	st.exitQueued += o.exitQueued
	st.txnOK += o.txnOK
	st.txnFail += o.txnFail
	st.efault += o.efault
	st.enospc += o.enospc
	st.eproto += o.eproto
	st.deadCallerReplies += o.deadCallerReplies
	st.frozenReplies += o.frozenReplies
	st.pendingFrozen += o.pendingFrozen
	st.spamSuspect += o.spamSuspect
	st.maxDepth = max(st.maxDepth, o.maxDepth)
	if st.failByParam == nil && len(o.failByParam) > 0 {
		st.failByParam = make(map[string]int)
	}
	for k, v := range o.failByParam {
		st.failByParam[k] += v
	}
}

// stressWorker runs random operations. It owns the threads in tids, and the
// deliveries that these threads read. The solo flag is set only in the
// deterministic run, where the worker may close processes and change the slots.
type stressWorker struct {
	sim       *stressSim
	t         *testing.T
	id        int // number of the worker in TestStressConcurrent
	seed      uint64
	rnd       *rand.Rand
	tids      []int32
	solo      bool
	blocking  bool         // a read may wait for work with a timer
	check     bool         // the worker checks the invariants after each 100 operations
	inOp      bool         // the worker holds the read side of the gate in an operation
	bad       bool         // an error stopped the worker
	op        atomic.Int64 // number of the current operation; read by the checker
	files     []*stressFile
	delivered []stressBuf
	later     []stressAck
	parked    map[stressKey]bool
	expect    map[int]map[uint64]int // death clears that must still be delivered, by slot and cookie
	stats     stressStats
}

// newStressWorker returns a worker with the random stream of the given seed and stream.
func newStressWorker(t *testing.T, s *stressSim, seed, stream uint64, tids []int32) *stressWorker {
	return &stressWorker{
		sim:    s,
		t:      t,
		seed:   seed,
		rnd:    rand.New(rand.NewPCG(seed, stream)),
		tids:   tids,
		parked: make(map[stressKey]bool),
		expect: make(map[int]map[uint64]int),
	}
}

// fail reports one error of the worker, with the seed and the operation. The worker
// stops after it.
func (w *stressWorker) fail(format string, args ...any) {
	w.t.Errorf("seed %d, operation %d: %s", w.seed, w.op.Load(), fmt.Sprintf(format, args...))
	w.bad = true
}

// stressNodePtr returns pointer k of the process in slot. Each process uses eight pointers.
func stressNodePtr(slot, k int) uint64 {
	return 0x10000*uint64(slot+1) + 0x100*uint64(k+1)
}

// stressCookie returns the fixed cookie of pointer ptr.
func stressCookie(ptr uint64) uint64 {
	if ptr == stressMgrPtr {
		return stressMgrCookie
	}
	return ptr*3 + 7
}

// stressReturnSize returns the size of the return command code. The second
// result is false for a code that the core does not write.
func stressReturnSize(code uint32) (int, bool) {
	switch code {
	case uint32(linux.BR_TRANSACTION), uint32(linux.BR_REPLY):
		return 68, true
	case uint32(linux.BR_TRANSACTION_SEC_CTX):
		return 76, true
	case uint32(linux.BR_INCREFS), uint32(linux.BR_ACQUIRE), uint32(linux.BR_RELEASE), uint32(linux.BR_DECREFS):
		return 20, true
	case uint32(linux.BR_DEAD_BINDER), uint32(linux.BR_CLEAR_DEATH_NOTIFICATION_DONE):
		return 12, true
	case uint32(linux.BR_NOOP), uint32(linux.BR_TRANSACTION_COMPLETE), uint32(linux.BR_DEAD_REPLY),
		uint32(linux.BR_FAILED_REPLY), uint32(linux.BR_FROZEN_REPLY), uint32(linux.BR_ONEWAY_SPAM_SUSPECT),
		uint32(linux.BR_TRANSACTION_PENDING_FROZEN):
		return 4, true
	}
	return 0, false
}

// stressDecode decodes the return commands of b. It returns an error for a
// code that the core does not write, or for a command that ends inside b.
func stressDecode(b []byte) ([]ret, error) {
	le := binary.LittleEndian
	var rs []ret
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("%d leftover bytes, want a whole command", len(b))
		}
		code := le.Uint32(b)
		n, ok := stressReturnSize(code)
		if !ok {
			return nil, fmt.Errorf("unknown return code %#x", code)
		}
		if len(b) < n {
			return nil, fmt.Errorf("return code %#x has %d bytes, want %d", code, len(b), n)
		}
		r := ret{code: code}
		switch n {
		case 68, 76:
			r.td = decodeTransactionData(b[4:68])
			if n == 76 {
				r.secctx = le.Uint64(b[68:76])
			}
		case 20:
			r.ptr = le.Uint64(b[4:12])
			r.cookie = le.Uint64(b[12:20])
		case 12:
			r.cookie = le.Uint64(b[4:12])
		}
		rs = append(rs, r)
		b = b[n:]
	}
	return rs, nil
}

// input returns a random transaction from the sender in slot. The owner of the
// target node is target, or -1 when the target is random.
func (w *stressWorker) input(slot int, flags uint32, target int) *TxnInput {
	rnd := w.rnd
	in := &TxnInput{
		Code:  uint32(rnd.IntN(8) + 1),
		Flags: flags,
		SG:    make(map[uint64][]byte),
		Files: make(map[uint64][]File),
	}
	if rnd.IntN(2) == 0 {
		in.Flags |= linux.TF_ACCEPT_FDS
	}
	b := &stressBuild{in: in, slot: slot, target: target, refs: w.sim.refsOf(slot), ptrIdx: -1}
	size := rnd.IntN(201)
	data := make([]byte, 0, size)
	for range size {
		data = append(data, byte(rnd.Uint32()))
	}
	var kinds []int
	if rnd.IntN(10) == 0 {
		kinds = []int{12, 16} // a PTR, then an FDA that names it
	}
	for range rnd.IntN(4) {
		kinds = append(kinds, rnd.IntN(20))
	}
	for _, k := range kinds {
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		off := uint64(len(data))
		in.Offsets = append(in.Offsets, off)
		data = append(data, w.object(b, off, k)...)
	}
	in.Data = data
	in.Extra = b.extra + 8*uint64(rnd.IntN(3))
	switch {
	case rnd.IntN(100) == 0:
		in.Extra += 3 // not a multiple of 8
	case rnd.IntN(200) == 0:
		in.Extra = 1<<30 + 8 // too large
	case rnd.IntN(60) == 0:
		in.Extra += stressBufSize // larger than the space
	}
	return in
}

// object returns the bytes of one object at offset off of the data. It records
// the scatter-gather data, the files, and the parent of the object in b. About
// one object in twenty is bad.
func (w *stressWorker) object(b *stressBuild, off uint64, k int) []byte {
	switch {
	case k < 4:
		return w.binderObject(b)
	case k < 9:
		return w.handleObject(b)
	case k < 11:
		return w.fdObject(b, off)
	case k < 15:
		return w.ptrObject(b, off)
	case k < 17:
		if b.ptrIdx < 0 {
			return w.handleObject(b)
		}
		return w.fdaObject(b, off)
	case k < 18:
		return flatObj(0xdeadbeef, 0, 0, 0) // an unknown object type
	default:
		return w.handleObject(b)
	}
}

// fdObject returns an FD object, and it adds the file of the object to b.
func (w *stressWorker) fdObject(b *stressBuild, off uint64) []byte {
	f := &stressFile{}
	files := []File{f}
	if w.rnd.IntN(20) == 0 {
		files = []File{nil} // a bad descriptor
	} else {
		w.files = append(w.files, f)
	}
	b.in.Files[off] = files
	return flatObj(linux.BINDER_TYPE_FD, 0, uint64(w.rnd.IntN(20)), 0)
}

// ptrObject returns a PTR object of 32 bytes without a parent. It adds the data of
// the object to b, and the object becomes the parent of the next FDA object.
func (w *stressWorker) ptrObject(b *stressBuild, off uint64) []byte {
	sg := make([]byte, 32)
	for i := range sg {
		sg[i] = byte(w.rnd.Uint32())
	}
	length := uint64(32)
	if w.rnd.IntN(20) == 0 {
		length = 40 // a length that differs from the data
	}
	b.in.SG[off] = sg
	b.extra += 32
	b.ptrIdx = len(b.in.Offsets) - 1
	return ptrObj(0, 0x40000+8*uint64(w.rnd.IntN(16)), length, 0, 0)
}

// fdaObject returns an FDA object with one or two descriptors in the last PTR object
// of b. It adds the files of the object to b.
func (w *stressWorker) fdaObject(b *stressBuild, off uint64) []byte {
	num := 1 + w.rnd.IntN(2)
	fs := make([]File, num)
	for i := range fs {
		if w.rnd.IntN(20) == 0 {
			continue // a bad descriptor: the entry stays nil
		}
		f := &stressFile{}
		fs[i] = f
		w.files = append(w.files, f)
	}
	b.in.Files[off] = fs
	return fdaObj(uint64(num), uint64(b.ptrIdx), uint64(8*w.rnd.IntN(3)))
}

// binderObject returns a BINDER or WEAK_BINDER object of the sender. The node is
// one of the eight pointers of the sender. About one object in twenty has a bad cookie.
func (w *stressWorker) binderObject(b *stressBuild) []byte {
	rnd := w.rnd
	typ := uint32(linux.BINDER_TYPE_BINDER)
	if rnd.IntN(2) == 0 {
		typ = linux.BINDER_TYPE_WEAK_BINDER
	}
	ptr := stressNodePtr(b.slot, rnd.IntN(8))
	if b.slot == 0 && rnd.IntN(6) == 0 {
		ptr = stressMgrPtr
	}
	cookie := stressCookie(ptr)
	if rnd.IntN(20) == 0 {
		cookie++ // a bad cookie
	}
	flags := uint32(stressFlagAcceptFDs)
	if rnd.IntN(100) < 15 {
		flags = stressFlagChoices[rnd.IntN(len(stressFlagChoices))]
	}
	return flatObj(typ, flags, ptr, cookie)
}

// handleObject returns a HANDLE or WEAK_HANDLE object. It names a reference of the
// sender: a node of the target, a node of a third process, or any node. When the
// sender has no such reference, the object is a binder of the sender instead.
func (w *stressWorker) handleObject(b *stressBuild) []byte {
	typ := uint32(linux.BINDER_TYPE_HANDLE)
	if w.rnd.IntN(2) == 0 {
		typ = linux.BINDER_TYPE_WEAK_HANDLE
	}
	var want objMode
	switch m := w.rnd.IntN(100); {
	case m < 40:
		want = objBack
	case m < 75:
		want = objForward
	default:
		want = objAny
	}
	h, ok := w.refFor(b, typ == uint32(linux.BINDER_TYPE_HANDLE), want)
	if !ok {
		return w.binderObject(b)
	}
	return flatObj(typ, 0, uint64(h), 0)
}

// liveHandles returns the handles of the sender that name a live node of the wanted
// kind. With strong, it returns only the handles that have a strong count.
func (b *stressBuild) liveHandles(strong bool, want objMode) []uint32 {
	var cand []uint32
	for _, r := range b.refs {
		if r.owner >= 0 && (!strong || r.strong) && b.wants(r, want) {
			cand = append(cand, r.handle)
		}
	}
	return cand
}

// wants reports whether the node of the live reference r is of the kind want.
func (b *stressBuild) wants(r stressRef, want objMode) bool {
	switch want {
	case objBack:
		return r.owner == b.target
	case objForward:
		return r.owner != b.slot && r.owner != b.target
	}
	return true
}

// refFor returns a handle of the sender for a HANDLE or WEAK_HANDLE object. The
// handle names a live node of the wanted kind, and it has a strong count when
// strong is set. About one time in fifty the handle is a random number, which
// usually is bad. The second result is false when no reference qualifies.
func (w *stressWorker) refFor(b *stressBuild, strong bool, want objMode) (uint32, bool) {
	if w.rnd.IntN(100) < 2 {
		return uint32(w.rnd.IntN(13)), true
	}
	if w.rnd.IntN(100) < 3 && len(b.refs) > 0 {
		// Any reference, even to a dead node: a weak handle to such a node fails in the core.
		return b.refs[w.rnd.IntN(len(b.refs))].handle, true
	}
	cand := b.liveHandles(strong, want)
	if len(cand) == 0 {
		// No reference of the wanted kind: take any live reference of the sender.
		cand = b.liveHandles(strong, objAny)
	}
	if len(cand) == 0 {
		return 0, false
	}
	return cand[w.rnd.IntN(len(cand))], true
}

// pickHandle returns a handle of slot for a call, and the owner slot of its node.
// The handle is a reference with a strong count, 85 % of the time.
func (w *stressWorker) pickHandle(slot int) (uint32, int, bool) {
	if slot != 0 && w.rnd.IntN(100) < 10 {
		return 0, -1, true // the context manager gives the others a reference
	}
	var live, strong []stressRef
	for _, r := range w.sim.refsOf(slot) {
		if r.strong {
			strong = append(strong, r)
			if r.owner >= 0 {
				live = append(live, r)
			}
		}
	}
	if len(live) > 0 && w.rnd.IntN(100) < 97 {
		r := live[w.rnd.IntN(len(live))]
		return r.handle, r.owner, true
	}
	if len(strong) > 0 && w.rnd.IntN(100) < 50 {
		// The node may be dead: the call then fails with DEAD_REPLY.
		r := strong[w.rnd.IntN(len(strong))]
		return r.handle, r.owner, true
	}
	if slot != 0 && w.rnd.IntN(100) < 5 {
		return uint32(w.rnd.IntN(13)), -1, true // a random handle, usually bad
	}
	if slot != 0 && w.rnd.IntN(100) < 60 {
		return 0, -1, true // no reference yet: the context manager is the way to start
	}
	return 0, -1, false
}

// clearQueue reads thread (slot, tid) when a transaction waits in its queue. A
// call from such a thread fails with EPROTO.
func (w *stressWorker) clearQueue(slot int, tid int32) {
	s := w.sim
	s.d.lock()
	th, ok := s.slots[slot].p.threads[tid]
	queued := ok && !th.todo.empty()
	if queued {
		if first, _ := th.todo.first(); first.kind != workTxn {
			queued = false
		}
	}
	s.d.unlock()
	if queued {
		w.read(slot, tid)
	}
}

// writeReady reads thread (slot, tid) until it has no pending return error. The glue
// stops its write half while a return error is pending (design section 15.4), so
// the driver reads before it writes a transaction.
func (w *stressWorker) writeReady(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	for range stressReadRounds {
		if !th.WriteStopped() {
			return
		}
		w.read(slot, tid)
	}
	w.fail("thread %d of slot %d keeps its return error after %d reads", tid, slot, stressReadRounds)
}

// call sends a call, or a one-way call when flags has TF_ONE_WAY, from thread
// (slot, tid) to a reference of slot. A call from a serving thread is nested. The
// nested count holds only the calls that the core accepts.
func (w *stressWorker) call(slot int, tid int32, flags uint32) {
	w.writeReady(slot, tid)
	w.clearQueue(slot, tid)
	h, target, ok := w.pickHandle(slot)
	if !ok {
		w.read(slot, tid)
		return
	}
	m, _ := w.sim.modeOf(slot, tid)
	nested := m == modeServing && flags&linux.TF_ONE_WAY == 0
	in := w.input(slot, flags, target)
	in.Handle = h
	w.sim.thread(slot, tid).Transact(in)
	if ext := w.outcome(slot, tid); nested && ext.Command == uint32(linux.BR_OK) {
		w.stats.nested++
	}
}

// reply answers the call that thread (slot, tid) serves. The caller is the
// slot of the caller of that call, or -1. A reply to a caller that died gets
// BR_DEAD_REPLY with no errno, and the worker counts it.
func (w *stressWorker) reply(slot int, tid int32, caller int) {
	w.writeReady(slot, tid)
	in := w.input(slot, 0, caller)
	in.Reply = true
	w.sim.thread(slot, tid).Transact(in)
	if ext := w.outcome(slot, tid); ext.Command == uint32(linux.BR_DEAD_REPLY) && ext.Param == 0 {
		w.stats.deadCallerReplies++
	}
}

// read runs one read of thread (slot, tid), as the glue does.
func (w *stressWorker) read(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	th.BeginRead()
	if w.blocking && w.rnd.IntN(5) == 0 && !w.waitTimed(th) {
		th.AbortRead() // the wait timed out, so this read ends with EAGAIN
		return
	}
	w.drain(slot, tid, th)
	th.FinishRead(w.rnd.IntN(2) == 0)
}

// waitTimed waits up to 1 ms for work of th. It reports false on a timeout.
// It does not end the read.
func (w *stressWorker) waitTimed(th *Thread) bool {
	ch := th.PrepareWait()
	if ch == nil {
		return true
	}
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	woke := false
	select {
	case <-ch:
		woke = true
	case <-timer.C:
	}
	th.EndWait()
	return woke
}

// park leaves thread (slot, tid) in the wait list until its next operation. A
// thread that already has work reads it instead.
func (w *stressWorker) park(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	th.BeginRead()
	if ch := th.PrepareWait(); ch == nil {
		w.drain(slot, tid, th)
		th.FinishRead(false)
		return
	}
	w.parked[stressKey{slot, tid}] = true
}

// resume ends the wait of a parked thread. The thread then reads, or it only aborts its read.
func (w *stressWorker) resume(key stressKey) {
	delete(w.parked, key)
	th := w.sim.thread(key.slot, key.tid)
	w.sim.d.lock()
	got := len(th.wake) > 0 || th.hasWorkLocked()
	// The class is the first work that the thread finds: a Flush, then its own work,
	// then the work of its process.
	flush := th.needReturn
	own := th.processTodo && !th.todo.empty()
	process := th.procWork && !th.p.todo.empty()
	w.sim.d.unlock()
	if got {
		w.stats.parkedWork++
	}
	switch {
	case flush:
		w.stats.wakeFlush++
	case own:
		w.stats.wakeThread++
	case process:
		w.stats.wakeProcess++
	}
	if w.rnd.IntN(4) == 0 {
		abortStressWait(th)
		return
	}
	th.EndWait()
	w.drain(key.slot, key.tid, th)
	th.FinishRead(w.rnd.IntN(2) == 0)
}

// resumeAll ends the wait of every parked thread of the worker.
func (w *stressWorker) resumeAll() {
	for slot := range w.sim.slots {
		for _, t := range w.tids {
			if key := (stressKey{slot, t}); w.parked[key] {
				w.resume(key)
			}
		}
	}
}

// drain takes items until one stops the read. A delivery is in flight from its take
// to its finish, and the checker can run in that time.
func (w *stressWorker) drain(slot int, tid int32, th *Thread) {
	for {
		it := w.take(th)
		if it == nil {
			return
		}
		if dl := it.Delivery; dl != nil {
			w.gap()
			b := w.endDelivery(th, dl)
			w.untrack(dl)
			w.consume(slot, tid, b)
		} else {
			w.consume(slot, tid, it.Bytes)
		}
		if it.Stop {
			return
		}
	}
}

// take takes the next item of thread th. A delivery joins the in-flight set in the
// same critical section, so that the checker counts it from the start.
func (w *stressWorker) take(th *Thread) *Item {
	s := w.sim
	s.d.lock()
	defer s.d.unlock()
	it := th.nextLocked(stressReadBytes)
	if it != nil && it.Delivery != nil {
		s.inflight[it.Delivery.x] = struct{}{}
	}
	return it
}

// untrack removes the delivery dl from the in-flight set.
func (w *stressWorker) untrack(dl *Delivery) {
	s := w.sim
	s.d.lock()
	delete(s.inflight, dl.x)
	s.d.unlock()
}

// gap ends the gate section of the operation for a moment, so that the checker can run
// while a delivery is in flight. It does nothing outside an operation.
// +checklocksignore: run holds gate for the whole operation, which checklocks cannot follow.
func (w *stressWorker) gap() {
	if !w.inOp {
		return
	}
	w.sim.gate.RUnlock()
	runtime.Gosched()
	w.sim.gate.RLock()
}

// endDelivery ends the delivery dl of thread th. It fails about one delivery in ten.
// It returns the bytes that the read writes.
func (w *stressWorker) endDelivery(th *Thread, dl *Delivery) []byte {
	if w.rnd.IntN(10) == 0 {
		w.stats.failedDeliveries++
		if next := th.FailDelivery(dl); next != nil {
			return next.Bytes
		}
		return nil
	}
	w.stats.files += len(dl.Files)
	return finishBytes(th, dl)
}

// consume reads the return commands of b, which the read of thread (slot, tid)
// returns. It counts the events, it remembers each delivered buffer, and it
// acknowledges each node and death command.
func (w *stressWorker) consume(slot int, tid int32, b []byte) {
	rs, err := stressDecode(b)
	if err != nil {
		w.fail("%v", err)
		return
	}
	for _, r := range rs {
		w.consumeOne(slot, tid, r)
	}
}

// consumeOne runs the step of consume for the return command r.
func (w *stressWorker) consumeOne(slot int, tid int32, r ret) {
	switch r.code {
	case uint32(linux.BR_TRANSACTION), uint32(linux.BR_TRANSACTION_SEC_CTX):
		if r.td.Flags&linux.TF_ONE_WAY != 0 {
			w.stats.oneWay++
		} else {
			w.stats.calls++
		}
		w.delivery(slot, tid, r.td.Buffer)
	case uint32(linux.BR_REPLY):
		w.stats.replies++
		w.delivery(slot, tid, r.td.Buffer)
	case uint32(linux.BR_FROZEN_REPLY):
		w.stats.frozenReplies++
	case uint32(linux.BR_TRANSACTION_PENDING_FROZEN):
		w.stats.pendingFrozen++
	case uint32(linux.BR_ONEWAY_SPAM_SUSPECT):
		w.stats.spamSuspect++
	case uint32(linux.BR_DEAD_REPLY):
		w.stats.deadReplies++
	case uint32(linux.BR_DEAD_BINDER):
		w.deathNotice(slot, tid, r.cookie)
	case uint32(linux.BR_CLEAR_DEATH_NOTIFICATION_DONE):
		w.stats.cleared++
		if m := w.expect[slot]; m != nil && m[r.cookie] > 0 {
			m[r.cookie]--
		}
	case uint32(linux.BR_INCREFS):
		w.ack(slot, tid, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: r.ptr, Cookie: r.cookie})
	case uint32(linux.BR_ACQUIRE):
		w.ack(slot, tid, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: r.ptr, Cookie: r.cookie})
	}
}

// deathNotice counts the death notice with the cookie, and it acknowledges the
// notice now or later. It sometimes clears the death first.
func (w *stressWorker) deathNotice(slot int, tid int32, cookie uint64) {
	w.stats.deathNotices++
	if w.rnd.IntN(100) < 40 {
		w.clearAfterNotice(slot, tid, cookie)
	}
	ack := Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: cookie}
	if w.rnd.IntN(100) < 15 {
		// The holder drops the counts of the reference first, and it sends the
		// acknowledgement later. The core then drops the delivered death with
		// the reference, so the late acknowledgement finds nothing.
		w.releaseNoticeRef(slot, tid, cookie)
		w.later = append(w.later, stressAck{slot: slot, tid: tid, c: ack})
		return
	}
	w.ack(slot, tid, ack)
}

// delivery remembers the buffer at addr that thread (slot, tid) received. Then
// the receiver keeps some of the handles of the buffer alive with BC_ACQUIRE.
func (w *stressWorker) delivery(slot int, tid int32, addr uint64) {
	for _, h := range w.inspect(slot, addr) {
		if w.rnd.IntN(10) < 4 {
			_ = w.exec(slot, tid, Command{Code: uint32(linux.BC_ACQUIRE), Handle: h})
		}
	}
	if w.rnd.IntN(10) < 6 {
		// The receiver frees the buffer at once, as the glue does. A call that the
		// receiver serves can still get its reply after this.
		w.stats.fdaNums += len(w.sim.slots[slot].p.FreeBuffer(addr))
		return
	}
	w.delivered = append(w.delivered, stressBuf{slot: slot, addr: addr})
}

// inspect counts the binders, the forwarded references, and the references of
// the buffer at addr of slot. It returns the handles of its references. It takes the lock.
func (w *stressWorker) inspect(slot int, addr uint64) []uint32 {
	s := w.sim
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	buf, ok := p.buffers[addr-p.base]
	if !ok {
		return nil
	}
	sender := -1
	for i := range s.slots {
		if s.slots[i].pid == buf.pid {
			sender = i
		}
	}
	var handles []uint32
	for _, h := range buf.held {
		switch h.kind {
		case heldNode:
			w.stats.binders++
		case heldRef:
			r, ok := p.refs[h.handle]
			if !ok {
				continue
			}
			if owner := s.slotOf(r.n.p); owner >= 0 && owner != slot && owner != sender {
				w.stats.forwards++
			}
			handles = append(handles, h.handle)
		}
	}
	return handles
}

// exec runs command c on thread (slot, tid). The caller decides what an error means.
func (w *stressWorker) exec(slot int, tid int32, c Command) error {
	return w.sim.thread(slot, tid).Exec(c)
}

// ack sends the acknowledgement c of thread (slot, tid). Sometimes it first
// sends a wrong cookie or an unknown node, or it sends c twice. It sends c now,
// or later with a chance of 25 %.
func (w *stressWorker) ack(slot int, tid int32, c Command) {
	switch r := w.rnd.IntN(100); {
	case r < 5:
		w.execAck(slot, tid, wrongCookie(c))
	case r < 10:
		w.execAck(slot, tid, unknownNode(c))
	}
	switch r := w.rnd.IntN(100); {
	case r < 5:
		w.execAck(slot, tid, c)
		w.execAck(slot, tid, c)
	case r < 25:
		w.later = append(w.later, stressAck{slot: slot, tid: tid, c: c})
	default:
		w.execAck(slot, tid, c)
	}
}

// wrongCookie returns the acknowledgement c with a cookie that the node does not have.
func wrongCookie(c Command) Command {
	if c.Code == uint32(linux.BC_DEAD_BINDER_DONE) {
		c.Ptr++
	} else {
		c.Cookie++
	}
	return c
}

// unknownNode returns the acknowledgement c for a pointer that no node has.
func unknownNode(c Command) Command {
	c.Ptr += 0x40000
	return c
}

// execAck runs the acknowledgement c of thread (slot, tid). A death acknowledgement
// first records whether a clear must follow, because the core queues the clear
// for a notice that is also cleared.
func (w *stressWorker) execAck(slot int, tid int32, c Command) {
	if c.Code == uint32(linux.BC_DEAD_BINDER_DONE) && w.solo {
		w.markClear(slot, c.Ptr)
	}
	_ = w.exec(slot, tid, c)
}

// markClear records one clear that must be delivered when the first delivered
// death with the cookie is a notice that is also cleared. It takes the lock.
func (w *stressWorker) markClear(slot int, cookie uint64) {
	s := w.sim
	s.d.lock()
	p := s.slots[slot].p
	var kind deathKind
	for _, dt := range p.delivered {
		if dt.cookie == cookie {
			kind = dt.kind
			break
		}
	}
	s.d.unlock()
	if kind != deathNotifyAndClear {
		return
	}
	if w.expect[slot] == nil {
		w.expect[slot] = make(map[uint64]int)
	}
	w.expect[slot][cookie]++
}

// clearAfterNotice clears the death notice with the cookie before the thread
// acknowledges it. The core then queues a second clear for the acknowledgement.
func (w *stressWorker) clearAfterNotice(slot int, tid int32, cookie uint64) {
	s := w.sim
	s.d.lock()
	var h uint32
	found := false
	p := s.slots[slot].p
	for _, hh := range slices.Sorted(maps.Keys(p.refs)) {
		if r := p.refs[hh]; r.death != nil && r.death.cookie == cookie {
			h, found = hh, true
			break
		}
	}
	s.d.unlock()
	if found {
		_ = w.exec(slot, tid, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: h, Cookie: cookie})
	}
}

// releaseNoticeRef drops all counts of the first reference of slot that has a death
// notice with the cookie. A holder does this after it reads a notice. It takes the
// lock to find the counts, and it sends the releases without the lock.
func (w *stressWorker) releaseNoticeRef(slot int, tid int32, cookie uint64) {
	s := w.sim
	s.d.lock()
	p := s.slots[slot].p
	var c refCount
	found := false
	for _, h := range slices.Sorted(maps.Keys(p.refs)) {
		if r := p.refs[h]; r.death != nil && r.death.cookie == cookie {
			c, found = refCount{handle: h, strong: r.strong, weak: r.weak}, true
			break
		}
	}
	s.d.unlock()
	if !found {
		return
	}
	for range c.strong {
		_ = w.exec(slot, tid, Command{Code: uint32(linux.BC_RELEASE), Handle: c.handle})
	}
	for range c.weak {
		_ = w.exec(slot, tid, Command{Code: uint32(linux.BC_DECREFS), Handle: c.handle})
	}
}

// lateAck sends one acknowledgement that was held back. It skips a parked thread.
func (w *stressWorker) lateAck() {
	if len(w.later) == 0 {
		return
	}
	i := w.rnd.IntN(len(w.later))
	a := w.later[i]
	if w.parked[stressKey{a.slot, a.tid}] {
		return
	}
	w.later = slices.Delete(w.later, i, i+1)
	w.execAck(a.slot, a.tid, a.c)
}

// freeBuffer frees a buffer that the worker received, or a random address.
// A random address is chosen one time in four.
func (w *stressWorker) freeBuffer() {
	slot := w.rnd.IntN(stressSlots)
	var addr uint64
	if len(w.delivered) > 0 && w.rnd.IntN(4) != 0 {
		i := w.rnd.IntN(len(w.delivered))
		b := w.delivered[i]
		w.delivered = slices.Delete(w.delivered, i, i+1)
		slot, addr = b.slot, b.addr
	} else {
		addr = w.sim.slots[slot].base + uint64(w.rnd.IntN(stressBufSize))
	}
	w.stats.fdaNums += len(w.sim.slots[slot].p.FreeBuffer(addr))
}

// refOp sends one reference command. The handle is a reference of slot, and it
// has a death notice 30 % of the time. The result is not checked: the manager
// can get EINVAL for its own handle.
func (w *stressWorker) refOp(slot int, tid int32) {
	h := uint32(w.rnd.IntN(13))
	if refs := w.sim.refsOf(slot); len(refs) > 0 {
		pick := refs[w.rnd.IntN(len(refs))]
		if w.rnd.IntN(100) < 30 {
			for _, r := range refs {
				if r.death {
					pick = r
					break
				}
			}
		}
		if w.rnd.IntN(100) < 85 {
			h = pick.handle
		}
	}
	for _, r := range w.sim.refsOf(slot) {
		if r.owner < 0 && w.rnd.IntN(100) < 40 {
			h = r.handle // drop a reference to a dead node
			break
		}
	}
	codes := [...]uint32{uint32(linux.BC_ACQUIRE), uint32(linux.BC_RELEASE), uint32(linux.BC_INCREFS), uint32(linux.BC_DECREFS)}
	var code uint32
	switch r := w.rnd.IntN(100); {
	case r < 20:
		code = codes[0]
	case r < 60:
		code = codes[1]
	case r < 75:
		code = codes[2]
	default:
		code = codes[3]
	}
	_ = w.exec(slot, tid, Command{Code: code, Handle: h})
}

// deathRequest requests a death notice on a reference of slot, with the cookie of
// its node. A random request is sent 15 % of the time.
func (w *stressWorker) deathRequest(slot int, tid int32) {
	c := Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: uint32(w.rnd.IntN(13)), Cookie: uint64(w.rnd.IntN(3) + 1)}
	if refs := w.sim.refsOf(slot); len(refs) > 0 && w.rnd.IntN(100) < 85 {
		r := refs[w.rnd.IntN(len(refs))]
		c.Handle, c.Cookie = r.handle, r.cookie
	}
	_ = w.exec(slot, tid, c)
}

// deathClear clears the death notice of a reference that has one. It uses the
// right cookie 90 % of the time. The notice can be queued, delivered, or read.
func (w *stressWorker) deathClear(slot int, tid int32) {
	c := Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: uint32(w.rnd.IntN(13)), Cookie: uint64(w.rnd.IntN(3) + 1)}
	var with []stressRef
	for _, r := range w.sim.refsOf(slot) {
		if r.death {
			with = append(with, r)
		}
	}
	if len(with) > 0 && w.rnd.IntN(100) < 85 {
		r := with[w.rnd.IntN(len(with))]
		c.Handle, c.Cookie = r.handle, r.deathCookie
		if w.rnd.IntN(10) == 0 {
			c.Cookie++ // a wrong cookie
		}
	}
	_ = w.exec(slot, tid, c)
}

// looper sends one looper command.
func (w *stressWorker) looper(slot int, tid int32) {
	codes := [...]uint32{uint32(linux.BC_REGISTER_LOOPER), uint32(linux.BC_ENTER_LOOPER), uint32(linux.BC_EXIT_LOOPER)}
	_ = w.exec(slot, tid, Command{Code: codes[w.rnd.IntN(len(codes))]})
}

// spawn sets the looper limit of slot, and it runs the spawn of a looper: a
// read with FinishRead(true), then a registration of another thread.
func (w *stressWorker) spawn(slot int) {
	if w.parked[stressKey{slot, 1}] || w.parked[stressKey{slot, 2}] {
		return // a parked thread is in a read, so this spawn must not begin another
	}
	w.sim.slots[slot].p.SetMaxThreads(uint32(w.rnd.IntN(3)))
	first := w.sim.thread(slot, 1)
	_ = first.Exec(Command{Code: uint32(linux.BC_REGISTER_LOOPER)})
	first.BeginRead()
	if first.FinishRead(true) {
		_ = w.sim.thread(slot, 2).Exec(Command{Code: uint32(linux.BC_REGISTER_LOOPER)})
	}
	_ = first.Exec(Command{Code: uint32(linux.BC_ENTER_LOOPER)})
}

// wait prepares a wait and aborts the read without taking any work.
func (w *stressWorker) wait(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	th.PrepareWait()
	abortStressWait(th)
}

// abortStressWait ends a wait and passes on any shared work offered to the thread.
func abortStressWait(th *Thread) {
	th.EndWait()
	th.AbortRead()
}

// finishOrAbort ends a read of thread (slot, tid), with FinishRead or AbortRead.
func (w *stressWorker) finishOrAbort(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	if w.rnd.IntN(2) == 0 {
		th.FinishRead(w.rnd.IntN(2) == 0)
		return
	}
	th.AbortRead()
}

// freeze freezes or thaws the process of slot. One time in ten it names a PID that no process has.
func (w *stressWorker) freeze(slot int) {
	pid := w.sim.slots[slot].pid
	unknown := w.rnd.IntN(10) == 0
	if unknown {
		pid = 999
	}
	if _, err := w.sim.d.Freeze(pid, w.rnd.IntN(4) == 0); err != nil && !unknown {
		w.fail("Freeze(%d) error = %v, want nil", pid, err)
	}
}

// spam turns spam detection on or off, and then it sends a burst of one-way calls
// to one node. The calls fill the async quota of the target.
func (w *stressWorker) spam(slot int, tid int32) {
	p := w.sim.slots[slot].p
	p.SetSpamDetection(w.rnd.IntN(4) != 0)
	h, _, ok := w.pickHandle(slot)
	if !ok {
		return
	}
	th := w.sim.thread(slot, tid)
	for range stressSpamBurst {
		w.writeReady(slot, tid)
		th.Transact(&TxnInput{Handle: h, Code: 9, Flags: linux.TF_ONE_WAY, Data: make([]byte, 480)})
	}
}

// outcome counts the result of the last transaction of thread (slot, tid), and it
// returns the extended error. A failed transaction leaves its error in the extended
// error of the thread. The counts cover the transactions of the steps, not the spam
// bursts.
func (w *stressWorker) outcome(slot int, tid int32) ExtendedError {
	ext := w.sim.thread(slot, tid).TakeExtendedError()
	if ext.Command == uint32(linux.BR_OK) {
		w.stats.txnOK++
		return ext
	}
	w.stats.txnFail++
	switch ext.Param {
	case -errFAULT:
		w.stats.efault++
	case -errNOSPC:
		w.stats.enospc++
	case -errPROTO:
		w.stats.eproto++
	}
	if w.stats.failByParam == nil {
		w.stats.failByParam = make(map[string]int)
	}
	w.stats.failByParam[fmt.Sprintf("%#x/%d", ext.Command, ext.Param)]++
	return ext
}

// exit ends thread (slot, tid). It counts the exits in the states of the thread.
func (w *stressWorker) exit(slot int, tid int32) {
	nested, queued := w.sim.threadState(slot, tid)
	if nested {
		w.stats.exitNested++
	}
	if queued {
		w.stats.exitQueued++
	}
	w.stats.exits++
	w.sim.slots[slot].p.ExitThread(tid)
}

// forget drops the state of the worker that refers to slot: its remembered
// buffers, its acknowledgements, its parked threads, and its death clears.
func (w *stressWorker) forget(slot int) {
	w.delivered = slices.DeleteFunc(w.delivered, func(b stressBuf) bool { return b.slot == slot })
	w.later = slices.DeleteFunc(w.later, func(a stressAck) bool { return a.slot == slot })
	for key := range w.parked {
		if key.slot == slot {
			delete(w.parked, key)
		}
	}
	delete(w.expect, slot)
}

// closeOne closes a process and opens it again. It prefers a busy process, so
// that the closes happen with calls, queued work, parked threads, and one-way
// chains. Only the solo worker closes processes.
func (w *stressWorker) closeOne() {
	slot := w.rnd.IntN(stressSlots)
	if w.rnd.IntN(100) < 60 {
		var busy []int
		for i := range w.sim.slots {
			st := w.sim.stateOf(i)
			if st.nested || st.queued || st.chain || w.parkedOn(i) {
				busy = append(busy, i)
			}
		}
		if len(busy) > 0 {
			slot = busy[w.rnd.IntN(len(busy))]
		}
	}
	st := w.sim.stateOf(slot)
	if st.nested {
		w.stats.closeNested++
	}
	if st.queued {
		w.stats.closeQueued++
	}
	if st.chain {
		w.stats.closeChain++
	}
	if w.parkedOn(slot) {
		w.stats.closeParked++
	}
	w.forget(slot)
	w.sim.reopen(slot, w.rnd.IntN(10) != 0)
	w.stats.closes++
}

// parkedOn reports whether a thread of slot is parked.
func (w *stressWorker) parkedOn(slot int) bool {
	for key := range w.parked {
		if key.slot == slot {
			return true
		}
	}
	return false
}

// special runs one rarely used call of the core on thread (slot, tid). The solo
// worker also changes the manager, the base, and the buffer of the slot.
func (w *stressWorker) special(slot int, tid int32) {
	sl := &w.sim.slots[slot]
	p := sl.p
	th := w.sim.thread(slot, tid)
	switch op := w.rnd.IntN(14); op {
	case 0:
		w.writeReady(slot, tid)
		th.FailTransact(w.rnd.IntN(2) == 0, uint32(linux.BR_FAILED_REPLY), 22)
	case 1:
		th.TakeExtendedError()
	case 2:
		pid := sl.pid
		if w.rnd.IntN(4) == 0 {
			pid = 999
		}
		_, _, _ = w.sim.d.FrozenInfo(pid)
	case 3:
		w.nodeDebug(slot)
	case 4:
		_, _, _ = p.NodeInfoForRef(uint32(w.rnd.IntN(13)))
	case 5:
		p.PollReady()
	case 6, 7, 8, 9:
		w.specialSetup(slot, op)
	case 10:
		_ = th.Exec(Command{Code: uint32(linux.BC_FREE_BUFFER), Ptr: sl.base}) // EINVAL
	case 11:
		_ = th.Next(40) // too small for one command: nothing is taken
	case 12:
		th.WriteStopped()
		th.NeedReturn()
	default:
		p.ExitThread(99) // an unknown thread
		if w.solo && sl.old != nil {
			sl.old.Close() // a second close does nothing
		}
	}
}

// specialSetup runs the operation op of special that changes the loopers, the
// manager, the base, or the buffer of slot. Only the solo worker may do that. Any
// other worker runs a call that changes nothing.
func (w *stressWorker) specialSetup(slot, op int) {
	sl := &w.sim.slots[slot]
	if !w.solo {
		if op == 7 {
			_, _, _ = sl.p.NodeInfoForRef(0)
		} else {
			sl.p.PollReady()
		}
		return
	}
	switch op {
	case 6:
		w.spawn(slot)
	case 7:
		kuid := w.sim.slots[w.rnd.IntN(stressSlots)].kuid
		_ = sl.p.SetContextManager(kuid, stressMgrPtr, stressMgrCookie, uint32(w.rnd.IntN(2))*stressFlagAcceptFDs)
	case 8:
		if w.rnd.IntN(10) == 0 {
			sl.p.ClearBase()
		} else {
			sl.p.SetBase(sl.base)
		}
	case 9:
		_ = sl.p.SetBuffer(stressBufSize, sl.mem) // EBUSY: the buffer is set
	}
}

// nodeDebug walks the nodes of the process in slot with NodeDebugInfo.
func (w *stressWorker) nodeDebug(slot int) {
	p := w.sim.slots[slot].p
	var after uint64
	for range 64 {
		nd := p.NodeDebugInfo(after)
		if nd.Ptr == 0 {
			return
		}
		after = nd.Ptr
	}
}

// stressOps holds the operations of dispatch. An operation runs when a random number
// from 0 to 99 is less than its limit, and not less than the limit before it.
var stressOps = []struct {
	below int
	run   func(w *stressWorker, slot int, tid int32)
}{
	{14, func(w *stressWorker, slot int, tid int32) { w.call(slot, tid, 0) }},
	{19, func(w *stressWorker, slot int, tid int32) { w.call(slot, tid, linux.TF_ONE_WAY) }},
	{29, (*stressWorker).read},
	{33, (*stressWorker).park},
	{36, func(w *stressWorker, slot int, tid int32) {
		// A reply from an idle thread fails with EPROTO. Keep these rare.
		if w.rnd.IntN(10) == 0 {
			w.reply(slot, tid, -1)
		} else {
			w.call(slot, tid, 0)
		}
	}},
	{41, func(w *stressWorker, _ int, _ int32) { w.freeBuffer() }},
	{47, (*stressWorker).refOp},
	{51, (*stressWorker).deathRequest},
	{55, (*stressWorker).deathClear},
	{57, (*stressWorker).looper},
	{58, func(w *stressWorker, slot int, tid int32) {
		if w.solo {
			w.spawn(slot)
		} else {
			w.looper(slot, tid)
		}
	}},
	{60, (*stressWorker).wait},
	{61, func(w *stressWorker, slot int, _ int32) { w.sim.slots[slot].p.Flush() }},
	{63, (*stressWorker).finishOrAbort},
	{66, func(w *stressWorker, slot int, _ int32) { w.freeze(slot) }},
	{67, (*stressWorker).spam},
	{78, (*stressWorker).exit},
	{80, func(w *stressWorker, _ int, _ int32) { w.lateAck() }},
	{100, (*stressWorker).special},
}

// dispatch runs one random operation of a thread that is idle or serving.
// A serving thread replies most of the time, and it makes nested calls.
func (w *stressWorker) dispatch(slot int, tid int32, mode stressMode, caller int) {
	if mode == modeServing {
		switch r := w.rnd.IntN(100); {
		case r < 55:
			w.reply(slot, tid, caller)
			return
		case r < 80:
			w.call(slot, tid, 0) // a nested call: this thread serves one call and makes another
			return
		}
	}
	r := w.rnd.IntN(100)
	for _, op := range stressOps {
		if r < op.below {
			op.run(w, slot, tid)
			return
		}
	}
}

// rawCall sends a call from a waiting thread without draining its queue first.
// A queued transaction makes the call fail with EPROTO.
func (w *stressWorker) rawCall(slot int, tid int32) {
	w.writeReady(slot, tid)
	h, target, ok := w.pickHandle(slot)
	if !ok {
		h, target = 0, -1
	}
	in := w.input(slot, 0, target)
	in.Handle = h
	w.sim.thread(slot, tid).Transact(in)
	w.outcome(slot, tid)
}

// stressTriple names the processes X and T of the scenario. X holds a strong
// reference to a node of T, and T holds one to a node of a third process Y.
type stressTriple struct {
	x, t     int    // slots of X and T
	hxt, hty uint32 // the handle of X to T, and the handle of T to Y
}

// strongRefTo returns the handle of the first strong reference of slot to a node of
// the process in owner. The second result is false when no reference qualifies.
func (s *stressSim) strongRefTo(slot, owner int) (uint32, bool) {
	for _, r := range s.refsOf(slot) {
		if r.owner == owner && r.strong {
			return r.handle, true
		}
	}
	return 0, false
}

// pickTriple returns the first suitable triple of 20 random tries. When no try is
// suitable, the last try decides the second result. It is false for three different
// processes. It is true for a try that repeats a process, and that triple keeps the
// last handles that the tries found.
func (w *stressWorker) pickTriple() (tr stressTriple, ok bool) {
	for range 20 {
		x, t, y := w.rnd.IntN(stressSlots), w.rnd.IntN(stressSlots), w.rnd.IntN(stressSlots)
		tr.x, tr.t = x, t
		if x == t || t == y || x == y {
			ok = true
			continue
		}
		hxt, okXT := w.sim.strongRefTo(x, t)
		if okXT {
			tr.hxt = hxt
		}
		hty, okTY := w.sim.strongRefTo(t, y)
		if okTY {
			tr.hty = hty
		}
		if okXT && okTY {
			return tr, true
		}
		ok = false
	}
	return tr, ok
}

// scenario makes a node die before its owner reads the node work that the
// binder transfer queued for it. A third process then gets a weak handle to the
// dead node, and the core refuses it. The solo worker runs it now and then. It
// does nothing when pickTriple finds no triple.
func (w *stressWorker) scenario() {
	s := w.sim
	tr, ok := w.pickTriple()
	x, t := tr.x, tr.t
	if !ok || w.parked[stressKey{x, 1}] || w.parked[stressKey{t, 1}] {
		return
	}
	// X sends its own binder to T. T holds a reference to the node, and the
	// node work waits in the queue of X.
	ptr := stressNodePtr(x, 0)
	w.writeReady(x, 1)
	s.thread(x, 1).Transact(&TxnInput{
		Handle:  tr.hxt,
		Code:    9,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, stressFlagAcceptFDs, ptr, stressCookie(ptr)),
		Offsets: []uint64{0},
	})
	w.outcome(x, 1)
	// X closes before it reads the node work. The node is dead and never told its state.
	w.forget(x)
	s.reopen(x, true)
	w.stats.closes++
	var dead uint32
	found := false
	for _, r := range s.refsOf(t) {
		if r.owner == -1 {
			dead, found = r.handle, true
			break
		}
	}
	if !found {
		return
	}
	// T sends a weak handle to the dead node to Y. The core refuses it with EINVAL.
	w.writeReady(t, 1)
	s.thread(t, 1).Transact(&TxnInput{
		Handle:  tr.hty,
		Code:    9,
		Data:    flatObj(linux.BINDER_TYPE_WEAK_HANDLE, 0, uint64(dead), 0),
		Offsets: []uint64{0},
	})
	w.outcome(t, 1)
}

// waitingStep runs one operation of a thread that waits for a reply. Such a
// thread reads or parks. A few of its calls and replies fail with EPROTO.
func (w *stressWorker) waitingStep(slot int, tid int32) {
	switch r := w.rnd.IntN(100); {
	case r < 2:
		w.rawCall(slot, tid)
	case r < 3:
		w.reply(slot, tid, -1)
	case r < 12:
		w.park(slot, tid)
	default:
		w.read(slot, tid)
	}
}

// pickActor chooses the thread of the next operation. A thread that serves a
// call is chosen with a chance of stressServedChance.
func (w *stressWorker) pickActor() (int, int32, stressMode, int) {
	if served := w.sim.servedThreads(w.tids); len(served) > 0 && w.rnd.IntN(100) < stressServedChance {
		a := served[w.rnd.IntN(len(served))]
		return a.slot, a.tid, modeServing, a.caller
	}
	slot := w.rnd.IntN(stressSlots)
	tid := w.tids[w.rnd.IntN(len(w.tids))]
	mode, caller := w.sim.modeOf(slot, tid)
	return slot, tid, mode, caller
}

// step runs one random operation. A parked thread only resumes. The solo worker
// closes a process one time in sixty.
func (w *stressWorker) step() {
	if w.solo && w.rnd.IntN(300) == 0 {
		w.scenario()
		return
	}
	if w.solo && w.rnd.IntN(60) == 0 {
		w.closeOne()
		return
	}
	slot, tid, mode, caller := w.pickActor()
	key := stressKey{slot, tid}
	if w.parked[key] {
		w.resume(key)
		return
	}
	if mode == modeWaiting {
		w.waitingStep(slot, tid)
		return
	}
	w.dispatch(slot, tid, mode, caller)
}

// run runs ops operations. It stops after the first error. Each operation runs
// under the read side of the gate. When check is set, the invariants are checked
// after each 100 operations.
func (w *stressWorker) run(ops int) {
	for op := 1; op <= ops && !w.bad; op++ {
		w.op.Store(int64(op))
		w.sim.gate.RLock()
		w.inOp = true
		w.step()
		w.inOp = false
		w.sim.gate.RUnlock()
		if d := w.sim.deepestStack(); d > w.stats.maxDepth {
			w.stats.maxDepth = d
		}
		if w.check && !w.bad {
			if errs := wakeupErrors(w.sim.d, w.sim.procs()); len(errs) > 0 {
				w.t.Errorf("seed %d, operation %d: %s", w.seed, op, errs[0])
				w.bad = true
			}
		}
		if w.check && op%100 == 0 && !w.bad {
			checkInvariants(w.t, w.sim, w.sim.procs(), w.seed, op)
			w.checkExpect()
		}
	}
}

// deepestStack returns the largest number of entries of a stack of any thread of the
// open processes. It takes the lock.
func (s *stressSim) deepestStack() int {
	s.d.lock()
	defer s.d.unlock()
	deepest := 0
	for i := range s.slots {
		for _, th := range s.slots[i].p.threads {
			depth := 0
			for x := th.stack; x != nil && depth <= stressMaxChain; {
				depth++
				if x.toThread == th {
					x = x.toParent
				} else {
					x = x.fromParent
				}
			}
			deepest = max(deepest, depth)
		}
	}
	return deepest
}

// drainThread takes everything that thread (slot, tid) has, in one read.
func (w *stressWorker) drainThread(slot int, tid int32) {
	th := w.sim.thread(slot, tid)
	th.BeginRead()
	w.drain(slot, tid, th)
	th.FinishRead(false)
}

// checkExpect checks that each death clear which must still come is queued.
// A queued clear can wait behind the calls of its threads, so the check does not
// require the delivery. A clear that no queue holds is lost.
func (w *stressWorker) checkExpect() {
	for slot, m := range w.expect {
		for cookie, n := range m {
			if q := w.sim.queuedClears(slot, cookie); q < n {
				w.t.Errorf("seed %d: slot %d: %d death clear(s) with cookie %#x expected, %d queued", w.seed, slot, n, cookie, q)
			}
		}
	}
}

// queuedClears counts the death clears with the cookie that the queues of slot
// hold. It takes the lock.
func (s *stressSim) queuedClears(slot int, cookie uint64) int {
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	count := 0
	countIn := func(q *queue) {
		for e := q.l.Front(); e != nil; e = e.Next() {
			if wk := e.Value.(work); wk.kind == workDeath && wk.death.kind == deathCleared && wk.death.cookie == cookie {
				count++
			}
		}
	}
	countIn(&p.todo)
	for _, th := range p.threads {
		countIn(&th.todo)
	}
	return count
}

// finish drains the work of the worker, checks that every process is empty, closes
// every process, and checks that the domain and every file are clean. It runs on the
// test goroutine.
func (w *stressWorker) finish() {
	drainAll(w.t, w.sim, []*stressWorker{w})
	checkInvariants(w.t, w.sim, w.sim.procs(), w.seed, -2)
	w.checkExpect()
	for i := range w.sim.slots {
		w.sim.slots[i].p.Close()
	}
	checkInvariants(w.t, w.sim, nil, w.seed, -1)
	stressCheckClosed(w.t, w.sim.d, w.files)
}

// drainAll ends the work of the workers. Each round unparks the threads, unfreezes the
// processes, reads everything, sends the acknowledgements, replies to each served call,
// frees each delivered buffer, and releases each count. The rounds run until the state
// stops changing. Then drainErrors checks that every process is empty. No worker starts
// a call here, because each worker has finished its operations.
func drainAll(t *testing.T, s *stressSim, ws []*stressWorker) {
	t.Helper()
	for round := 1; ; round++ {
		if round > stressDrainRounds {
			t.Fatalf("drain: the state still changes after %d rounds", stressDrainRounds)
		}
		before := s.snapshot()
		for i := range s.slots {
			if _, err := s.d.Freeze(s.slots[i].pid, false); err != nil {
				t.Fatalf("Freeze(%d) error = %v, want nil", s.slots[i].pid, err)
			}
		}
		for _, w := range ws {
			w.drainRound()
		}
		if s.snapshot() == before && !s.exitWaiting() {
			break
		}
	}
	if errs := drainErrors(s.d, s.procs()); len(errs) > 0 {
		t.Fatalf("drain left work:\n%s", strings.Join(errs, "\n"))
	}
}

// drainRound runs one round of the drain for the worker. It uses only the threads of
// the worker, so that each thread has one owner.
func (w *stressWorker) drainRound() {
	w.resumeAll()
	for slot := range w.sim.slots {
		for _, tid := range w.tids {
			w.drainThread(slot, tid)
		}
	}
	w.flushAcks()
	w.ackDeaths()
	for slot := range w.sim.slots {
		for _, tid := range w.tids {
			if mode, caller := w.sim.modeOf(slot, tid); mode == modeServing {
				w.reply(slot, tid, caller)
			}
		}
	}
	w.freeDelivered()
	w.releaseCounts()
	w.flushAcks()
}

// flushAcks sends each acknowledgement that the worker holds back.
func (w *stressWorker) flushAcks() {
	for len(w.later) > 0 {
		a := w.later[0]
		w.later = w.later[1:]
		w.execAck(a.slot, a.tid, a.c)
	}
}

// ackDeaths sends BC_DEAD_BINDER_DONE for each delivered death of each process.
func (w *stressWorker) ackDeaths() {
	for slot := range w.sim.slots {
		for _, cookie := range w.sim.deliveredCookies(slot) {
			w.execAck(slot, w.tids[0], Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: cookie})
		}
	}
}

// freeDelivered frees each delivered buffer of each process, and it forgets the
// buffers that the worker remembers.
func (w *stressWorker) freeDelivered() {
	w.delivered = nil
	for slot := range w.sim.slots {
		for _, addr := range w.sim.allowedBuffers(slot) {
			w.stats.fdaNums += len(w.sim.slots[slot].p.FreeBuffer(addr))
		}
	}
}

// releaseCounts releases each count that a process holds on each of its references.
func (w *stressWorker) releaseCounts() {
	for slot := range w.sim.slots {
		for _, c := range w.sim.counts(slot) {
			for range c.strong {
				_ = w.exec(slot, w.tids[0], Command{Code: uint32(linux.BC_RELEASE), Handle: c.handle})
			}
			for range c.weak {
				_ = w.exec(slot, w.tids[0], Command{Code: uint32(linux.BC_DECREFS), Handle: c.handle})
			}
		}
	}
}

// deliveredCookies returns the cookies of the delivered deaths of slot. It takes the lock.
func (s *stressSim) deliveredCookies(slot int) []uint64 {
	s.d.lock()
	defer s.d.unlock()
	var out []uint64
	for _, dt := range s.slots[slot].p.delivered {
		out = append(out, dt.cookie)
	}
	return out
}

// allowedBuffers returns the user addresses of the delivered buffers of slot. A
// delivered buffer is one that FreeBuffer may free. It takes the lock.
func (s *stressSim) allowedBuffers(slot int) []uint64 {
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	var out []uint64
	for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
		if p.buffers[off].allowFree {
			out = append(out, p.base+off)
		}
	}
	return out
}

// refCount holds the strong and the weak counts that a process has on one reference.
type refCount struct {
	handle       uint32
	strong, weak int
}

// counts returns the counts of each reference of slot, in order of the handles. It takes the lock.
func (s *stressSim) counts(slot int) []refCount {
	s.d.lock()
	defer s.d.unlock()
	p := s.slots[slot].p
	var out []refCount
	for _, h := range slices.Sorted(maps.Keys(p.refs)) {
		r := p.refs[h]
		out = append(out, refCount{handle: h, strong: r.strong, weak: r.weak})
	}
	return out
}

// snapshot returns the state of the open processes as text. Two equal snapshots mean
// that no round changed the state. It takes the lock.
func (s *stressSim) snapshot() string {
	s.d.lock()
	defer s.d.unlock()
	var sb strings.Builder
	for i := range s.slots {
		p := s.slots[i].p
		fmt.Fprintf(&sb, "P%d dead=%v frozen=%v out=%d waiting=%d todo=%d delivered=%d buffers=%d\n",
			i, p.dead, p.frozen, p.outstanding, len(p.waiting), p.todo.l.Len(), len(p.delivered), len(p.buffers))
		for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
			n := p.nodes[ptr]
			fmt.Fprintf(&sb, " N%#x c%#x %d/%d/%d hs%v hw%v ps%v pw%v ha%v async%d refs%d\n",
				ptr, n.cookie, n.internalStrong, n.localStrong, n.localWeak, n.hasStrong, n.hasWeak,
				n.pendingStrong, n.pendingWeak, n.hasAsync, len(n.asyncTodo), len(n.refs))
		}
		for _, h := range slices.Sorted(maps.Keys(p.refs)) {
			r := p.refs[h]
			fmt.Fprintf(&sb, " R%d %d/%d death%v\n", h, r.strong, r.weak, r.death != nil)
		}
		for _, off := range slices.Sorted(maps.Keys(p.buffers)) {
			b := p.buffers[off]
			fmt.Fprintf(&sb, " B%d t%v free%v held%d\n", off, b.t != nil, b.allowFree, len(b.held))
		}
		for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
			th := p.threads[tid]
			fmt.Fprintf(&sb, " T%d stack%v todo%d proc%v rd%v ret%d rep%d blocked%v\n",
				tid, th.stack != nil, th.todo.l.Len(), th.processTodo, th.needReturn, th.returnErr, th.replyErr, th.blocked)
		}
	}
	return sb.String()
}

// exitWaiting exits each thread of the open processes that waits for a reply. The
// rounds of drainAll stop when the state is fixed, and a wait cycle can keep threads
// waiting for ever: every thread of two processes can wait for a call that the other
// process has queued, and no looper thread is spawned to read it. The exit ends such
// a wait. The callers get a dead reply, and a later round reads the queued work by a
// new thread. It reports whether it exited a thread. It takes the lock to find the
// threads, and it exits them outside the lock.
func (s *stressSim) exitWaiting() bool {
	type waiter struct {
		slot int
		tid  int32
	}
	s.d.lock()
	var waiters []waiter
	for i := range s.slots {
		p := s.slots[i].p
		for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
			if th := p.threads[tid]; th.stack != nil && th.stack.from == th {
				waiters = append(waiters, waiter{i, tid})
			}
		}
	}
	s.d.unlock()
	for _, w := range waiters {
		s.slots[w.slot].p.ExitThread(w.tid)
	}
	return len(waiters) > 0
}

// drainErrors checks that each process is empty after the drain. It returns one
// message for each process that keeps work. It takes the lock.
func drainErrors(d *Domain, procs []*Proc) []string {
	d.lock()
	defer d.unlock()
	var errs []string
	for i, p := range procs {
		for _, left := range leftWork(d, p) {
			errs = append(errs, fmt.Sprintf("process %d: ", i)+left)
		}
	}
	return errs
}

// leftWork describes each buffer, queue, stack, and node that p still has after the
// drain. It returns nothing for an empty process. It expects the lock.
func leftWork(d *Domain, p *Proc) []string {
	var left []string
	add := func(format string, args ...any) {
		left = append(left, fmt.Sprintf(format, args...))
	}
	if len(p.buffers) != 0 {
		add("%d buffers are left", len(p.buffers))
	}
	if p.space.FreeBytes() != p.space.Size() {
		add("space has %d free bytes of %d", p.space.FreeBytes(), p.space.Size())
	}
	if p.space.FreeAsync() != p.space.Size()/2 {
		add("async quota is %d, want %d", p.space.FreeAsync(), p.space.Size()/2)
	}
	if p.outstanding != 0 {
		add("outstanding is %d, want 0", p.outstanding)
	}
	if !p.todo.empty() {
		add("process queue is not empty")
	}
	for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
		th := p.threads[tid]
		if th.stack != nil {
			add("thread %d keeps a stack", tid)
		}
		if !th.todo.empty() {
			add("thread %d queue is not empty", tid)
		}
	}
	for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
		n := p.nodes[ptr]
		if n.hasAsync || len(n.asyncTodo) > 0 {
			add("node %#x keeps one-way state", ptr)
		}
		if len(n.refs) == 0 && n != d.mgr {
			add("node %#x is left without references", ptr)
		}
	}
	return left
}

// stressFloors holds the lowest count that each seed of TestStress must reach. Each
// count is 25 % of the count that the seed showed when the test was written, rounded
// up, so that a count of 1 or more has a floor of 1 or more. The seed minus 1 is the
// index. The solo worker is deterministic, so these counts do not change between runs.
var stressFloors = [stressSeeds]stressStats{
	{ // seed 1
		calls: 70, oneWay: 25, replies: 22, nested: 10, forwards: 7, binders: 19,
		files: 32, fdaNums: 15, deathNotices: 5, cleared: 4, deadReplies: 267, failedDeliveries: 12,
		parkedWork: 11, wakeProcess: 1, wakeThread: 9, wakeFlush: 2, deadCallerReplies: 20, frozenReplies: 15,
		pendingFrozen: 18, spamSuspect: 5, enospc: 7, eproto: 58, closeNested: 37, closeQueued: 61,
		closeChain: 13, closeParked: 6, exitNested: 3, exitQueued: 89,
	},
	{ // seed 2
		calls: 64, oneWay: 30, replies: 16, nested: 8, forwards: 5, binders: 16,
		files: 23, fdaNums: 8, deathNotices: 5, cleared: 4, deadReplies: 230, failedDeliveries: 13,
		parkedWork: 13, wakeProcess: 1, wakeThread: 11, wakeFlush: 1, deadCallerReplies: 25, frozenReplies: 27,
		pendingFrozen: 80, spamSuspect: 6, enospc: 10, eproto: 60, closeNested: 48, closeQueued: 62,
		closeChain: 16, closeParked: 7, exitNested: 2, exitQueued: 95,
	},
	{ // seed 3
		calls: 72, oneWay: 63, replies: 18, nested: 9, forwards: 5, binders: 22,
		files: 31, fdaNums: 17, deathNotices: 5, cleared: 4, deadReplies: 238, failedDeliveries: 19,
		parkedWork: 14, wakeProcess: 1, wakeThread: 12, wakeFlush: 1, deadCallerReplies: 26, frozenReplies: 35,
		pendingFrozen: 136, spamSuspect: 6, enospc: 6, eproto: 52, closeNested: 40, closeQueued: 62,
		closeChain: 15, closeParked: 8, exitNested: 2, exitQueued: 109,
	},
	{ // seed 4
		calls: 77, oneWay: 40, replies: 21, nested: 12, forwards: 5, binders: 21,
		files: 34, fdaNums: 13, deathNotices: 5, cleared: 2, deadReplies: 325, failedDeliveries: 19,
		parkedWork: 12, wakeProcess: 1, wakeThread: 10, wakeFlush: 1, deadCallerReplies: 24, frozenReplies: 24,
		pendingFrozen: 57, spamSuspect: 6, enospc: 10, eproto: 58, closeNested: 45, closeQueued: 62,
		closeChain: 14, closeParked: 6, exitNested: 2, exitQueued: 103,
	},
	{ // seed 5
		calls: 63, oneWay: 39, replies: 17, nested: 11, forwards: 6, binders: 21,
		files: 24, fdaNums: 10, deathNotices: 4, cleared: 3, deadReplies: 268, failedDeliveries: 12,
		parkedWork: 9, wakeProcess: 1, wakeThread: 8, wakeFlush: 1, deadCallerReplies: 22, frozenReplies: 23,
		pendingFrozen: 90, spamSuspect: 4, enospc: 12, eproto: 52, closeNested: 41, closeQueued: 57,
		closeChain: 12, closeParked: 7, exitNested: 4, exitQueued: 94,
	},
}

// checkStressCounts checks the counts of one run of TestStress. Each counter must
// reach its floor. The transactions must meet the share limits, and the deepest stack
// must reach the depth of lim. The run also needs a minimum of closes and thread exits.
func checkStressCounts(t *testing.T, label string, st, floor stressStats, lim stressLimits) {
	t.Helper()
	t.Logf("%s: calls %d, one-way %d, replies %d, nested %d, forwards %d, binders %d, files %d, fda %d, notices %d, clears %d, dead %d, failed %d, parked %d, wake process %d, thread %d, flush %d, dead caller %d, frozen %d, pending frozen %d, spam %d, closes %d, exits %d, depth %d",
		label, st.calls, st.oneWay, st.replies, st.nested, st.forwards, st.binders, st.files, st.fdaNums,
		st.deathNotices, st.cleared, st.deadReplies, st.failedDeliveries, st.parkedWork, st.wakeProcess,
		st.wakeThread, st.wakeFlush, st.deadCallerReplies, st.frozenReplies, st.pendingFrozen, st.spamSuspect,
		st.closes, st.exits, st.maxDepth)
	t.Logf("%s: transactions ok %d, failed %d, EFAULT %d, ENOSPC %d, EPROTO %d, failures by errno %v",
		label, st.txnOK, st.txnFail, st.efault, st.enospc, st.eproto, st.failByParam)
	t.Logf("%s: closes with nested %d, queued %d, chain %d, parked %d; exits with nested %d, queued %d",
		label, st.closeNested, st.closeQueued, st.closeChain, st.closeParked, st.exitNested, st.exitQueued)
	counts := []struct {
		name     string
		got, min int
	}{
		{"delivered calls", st.calls, floor.calls},
		{"one-way calls", st.oneWay, floor.oneWay},
		{"replies", st.replies, floor.replies},
		{"nested calls", st.nested, floor.nested},
		{"forwarded handles", st.forwards, floor.forwards},
		{"returned binders", st.binders, floor.binders},
		{"files delivered", st.files, floor.files},
		{"FDA numbers returned", st.fdaNums, floor.fdaNums},
		{"death notices", st.deathNotices, floor.deathNotices},
		{"cleared deaths", st.cleared, floor.cleared},
		{"dead replies", st.deadReplies, floor.deadReplies},
		{"failed deliveries", st.failedDeliveries, floor.failedDeliveries},
		{"parked threads that got work", st.parkedWork, floor.parkedWork},
		{"wakes by process work", st.wakeProcess, floor.wakeProcess},
		{"wakes by thread work", st.wakeThread, floor.wakeThread},
		{"wakes by Flush", st.wakeFlush, floor.wakeFlush},
		{"replies to a dead caller", st.deadCallerReplies, floor.deadCallerReplies},
		{"FROZEN_REPLY", st.frozenReplies, floor.frozenReplies},
		{"PENDING_FROZEN", st.pendingFrozen, floor.pendingFrozen},
		{"SPAM_SUSPECT", st.spamSuspect, floor.spamSuspect},
		{"ENOSPC failures", st.enospc, floor.enospc},
		{"EPROTO failures", st.eproto, floor.eproto},
		{"closes with nested calls", st.closeNested, floor.closeNested},
		{"closes with queued work", st.closeQueued, floor.closeQueued},
		{"closes with one-way chains", st.closeChain, floor.closeChain},
		{"closes with parked threads", st.closeParked, floor.closeParked},
		{"thread exits with nested calls", st.exitNested, floor.exitNested},
		{"thread exits with queued work", st.exitQueued, floor.exitQueued},
	}
	for _, c := range counts {
		if c.got < c.min {
			t.Errorf("%s: %s is %d, want at least %d", label, c.name, c.got, c.min)
		}
	}
	total := st.txnOK + st.txnFail
	if st.txnOK*100 < lim.minTxnOKPercent*total {
		t.Errorf("%s: %d of %d transactions succeed, want at least %d%%", label, st.txnOK, total, lim.minTxnOKPercent)
	}
	if st.efault*100 > stressMaxEFaultPercent*total {
		t.Errorf("%s: %d of %d transactions end with EFAULT, want at most %d%%", label, st.efault, total, stressMaxEFaultPercent)
	}
	if st.maxDepth < lim.minDepth {
		t.Errorf("%s: deepest stack is %d, want at least %d", label, st.maxDepth, lim.minDepth)
	}
	if st.closes < 200 {
		t.Errorf("%s: %d closes, want at least 200", label, st.closes)
	}
	if st.exits < 1000 {
		t.Errorf("%s: %d thread exits, want at least 1000", label, st.exits)
	}
}

// stressCheckClosed checks invariant I7. After every process closed, the domain has no
// process and no manager, and each file was released exactly once.
func stressCheckClosed(t *testing.T, d *Domain, files []*stressFile) {
	t.Helper()
	d.lock()
	procs, mgrSet := len(d.procs), d.mgr != nil
	d.unlock()
	if procs != 0 || mgrSet {
		t.Fatalf("I7: after all closes: %d processes and manager set = %v, want 0 and false", procs, mgrSet)
	}
	for i, f := range files {
		if got := f.releases.Load(); got != 1 {
			t.Fatalf("I7: file %d released %d times, want 1", i, got)
		}
	}
}

// checkWakeups checks the wait lists of the processes (invariant I14). A thread that
// left the list has its wake token when it has work. If shared work is queued and
// some threads are still waiting, at least one eligible waiter was woken to read it.
// Each listed thread is blocked and takes process work. It expects the lock.
func (c *stressChecker) checkWakeups(procs []*Proc) {
	for _, p := range procs {
		for _, th := range p.waiting {
			if !th.blocked {
				c.fail("I14", "waiting thread %d is not blocked", th.tid)
			}
			if !th.procWork {
				c.fail("I14", "waiting thread %d does not take process work", th.tid)
			}
		}
		wokeReader := false
		for _, tid := range slices.Sorted(maps.Keys(p.threads)) {
			th := p.threads[tid]
			if !th.blocked || slices.Contains(p.waiting, th) {
				continue
			}
			if len(th.wake) != 0 {
				wokeReader = wokeReader || (th.procWork && th.procWake)
			} else if th.hasWorkLocked() {
				c.fail("I14", "thread %d left the wait list without a wake token, and it has work", tid)
			}
		}
		if len(p.waiting) != 0 && !p.todo.empty() && !wokeReader {
			c.fail("I14", "process has waiting threads and queued process work but no eligible woken reader")
		}
	}
}

// TestStress runs 20000 random operations for each of five seeds. The worker is
// deterministic, so a failure repeats with the same seed.
func TestStress(t *testing.T) {
	for seed := uint64(1); seed <= stressSeeds; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			stop := stressWatchdog(t)
			defer stop()
			s := newStressSim(t)
			w := newStressWorker(t, s, seed, 1, []int32{1, 2})
			w.solo = true
			w.check = true
			w.run(20000)
			if w.bad {
				t.FailNow()
			}
			w.finish()
			checkStressCounts(t, fmt.Sprintf("seed %d", seed), w.stats, stressFloors[seed-1], stressSoloLimits)
		})
	}
}

// operationCounts describes the operation of each worker, for a message.
func operationCounts(ws []*stressWorker) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = fmt.Sprintf("worker %d at operation %d", w.id, w.op.Load())
	}
	return strings.Join(parts, ", ")
}

// stressCheckLoop runs check, and it runs check again after each pause of 1 ms. It
// returns when stop is closed or when check reports false.
func stressCheckLoop(stop <-chan struct{}, check func() bool) {
	const pause = time.Millisecond
	timer := time.NewTimer(pause)
	defer timer.Stop()
	for check() {
		timer.Reset(pause)
		select {
		case <-stop:
			return
		case <-timer.C:
		}
	}
}

// TestStressConcurrent runs eight goroutines on the same four processes. Each
// goroutine owns one thread of each process and its own random stream. A checker
// goroutine checks the invariants while the goroutines run. A goroutine that panics
// prints its seed, its worker, and its operation first. The scheduler changes the
// counts of the run, so the run only checks that it delivered a call and a one-way call.
func TestStressConcurrent(t *testing.T) {
	stop := stressWatchdog(t)
	defer stop()
	const (
		workers = 8
		ops     = 4000
		seed    = 1
	)
	s := newStressSim(t)
	ws := make([]*stressWorker, workers)
	for g := range ws {
		ws[g] = newStressWorker(t, s, seed, uint64(g+1), []int32{int32(g + 1)})
		ws[g].id = g + 1
		ws[g].blocking = true
	}
	procs := s.procs()

	var wg sync.WaitGroup
	for _, w := range ws {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "seed %d, worker %d, operation %d: panic: %v\n", seed, w.id, w.op.Load(), r)
					panic(r)
				}
			}()
			w.run(ops)
		})
	}
	stopCheck := make(chan struct{})
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		stressCheckLoop(stopCheck, func() bool {
			s.gate.Lock()
			errs := invariantErrors(s.d, procs, s.inflight)
			s.gate.Unlock()
			if len(errs) > 0 {
				t.Errorf("seed %d, %s: invariants broken during the run:\n%s", seed, operationCounts(ws),
					strings.Join(errs[:min(len(errs), stressMaxErrors)], "\n"))
			}
			return len(errs) == 0
		})
	}()
	wg.Wait()
	close(stopCheck)
	<-checked
	for _, w := range ws {
		if w.bad {
			t.FailNow()
		}
	}

	drainAll(t, s, ws)
	checkInvariants(t, s, procs, seed, -1)
	var files []*stressFile
	var total stressStats
	for _, w := range ws {
		files = append(files, w.files...)
		total.add(w.stats)
	}
	for i := range s.slots {
		s.slots[i].p.Close()
	}
	checkInvariants(t, s, nil, seed, -1)
	stressCheckClosed(t, s.d, files)
	if total.calls == 0 {
		t.Errorf("seed %d, concurrent: no call was delivered", seed)
	}
	if total.oneWay == 0 {
		t.Errorf("seed %d, concurrent: no one-way call was delivered", seed)
	}
}

// Constants of TestStressServers.
const (
	// srvClients is the number of client processes.
	srvClients = 4
	// srvClientThreads is the number of threads of each client process.
	srvClientThreads = 2
	// srvServerThreads is the number of looper threads of the server.
	srvServerThreads = 4
	// srvCalls is the number of synchronous calls of each client thread.
	srvCalls = 500
	// srvBufSize is the size of the buffer of each process.
	srvBufSize = 256 << 10
	// srvBase is the user address of offset 0 of each buffer.
	srvBase = 0x40000
	// srvHeaderLen is the size of the header that starts each message.
	srvHeaderLen = 16
	// srvPtrLen is the length of a PTR object and of its child.
	srvPtrLen = 16
	// srvWait is the longest wait for work. A longer wait fails the test.
	srvWait = 30 * time.Second
)

// srvKUIDs are the effective UIDs of the server, at index 0, and of the clients.
var srvKUIDs = [srvClients + 1]uint32{1000, 2000, 3000, 4000, 5000}

// srvHeader starts each message of TestStressServers. client is the index of the
// client process, tid is the thread, seq is the number of the message in the thread,
// and n is the number of synchronous calls that the thread made before the message.
type srvHeader struct{ client, tid, seq, n uint32 }

// bytes returns the encoded header.
func (h srvHeader) bytes() []byte {
	le := binary.LittleEndian
	b := make([]byte, srvHeaderLen)
	le.PutUint32(b[0:], h.client)
	le.PutUint32(b[4:], h.tid)
	le.PutUint32(b[8:], h.seq)
	le.PutUint32(b[12:], h.n)
	return b
}

// srvParseHeader decodes the first srvHeaderLen bytes of b.
func srvParseHeader(b []byte) srvHeader {
	le := binary.LittleEndian
	return srvHeader{le.Uint32(b[0:]), le.Uint32(b[4:]), le.Uint32(b[8:]), le.Uint32(b[12:])}
}

// srvWantTypes returns the object types that a synchronous call with the index n
// has after the translation. A BINDER object becomes a HANDLE, and the child of a
// PTR object follows its parent.
func srvWantTypes(n uint32) []uint32 {
	var want []uint32
	if n%5 == 0 {
		want = append(want, linux.BINDER_TYPE_HANDLE)
	}
	if n%7 == 0 {
		want = append(want, linux.BINDER_TYPE_FD)
	}
	if n%11 == 0 {
		want = append(want, linux.BINDER_TYPE_PTR, linux.BINDER_TYPE_PTR)
	}
	return want
}

// srvProc is one process of TestStressServers and its buffer memory.
type srvProc struct {
	p    *Proc
	mem  byteMemory
	kuid uint32
}

// read copies n bytes at the user address addr of the buffer. A bad range gives an error.
func (sp *srvProc) read(addr uint64, n int) ([]byte, error) {
	if addr < srvBase {
		return nil, linuxerr.EFAULT
	}
	b := make([]byte, n)
	if err := sp.mem.ReadAt(addr-srvBase, b); err != nil {
		return nil, err
	}
	return b, nil
}

// srvEnv holds the processes and the counts of TestStressServers. procs[0] is the
// server, and procs[1:] are the clients. A core call holds the read side of gate.
// The checker takes the write side, so it sees the state between two core calls.
type srvEnv struct {
	t     *testing.T
	d     *Domain
	gate  sync.RWMutex
	procs []*srvProc

	mu      sync.Mutex
	lastSeq [srvClients + 1][srvClientThreads + 1]uint32 // last one-way number, by process and thread

	syncServed     atomic.Int64 // synchronous calls that the server replied to
	oneWaySent     atomic.Int64
	oneWayRecv     atomic.Int64
	replies        atomic.Int64 // replies that the clients read
	serverComplete atomic.Int64 // BR_TRANSACTION_COMPLETE that the server read
	clientComplete atomic.Int64 // BR_TRANSACTION_COMPLETE that the clients read
}

// srvThread is one thread of TestStressServers. A server thread serves calls. A
// client thread makes calls, and it keeps the header of its call in want until the
// reply arrives.
type srvThread struct {
	env      *srvEnv
	sp       *srvProc
	th       *Thread
	idx      uint32 // index of the process
	tid      uint32
	seq      uint32 // last message number of a client thread
	want     srvHeader
	answered bool
	files    []*stressFile // the files that the calls of a client thread hold
}

// newSrvEnv opens the server, which is the context manager, and the client processes.
func newSrvEnv(t *testing.T) *srvEnv {
	t.Helper()
	e := &srvEnv{t: t, d: NewDomain()}
	for i := range srvClients + 1 {
		sp := &srvProc{mem: make(byteMemory, srvBufSize), kuid: srvKUIDs[i]}
		sp.p = e.d.OpenProc(ProcOptions{PID: int32(100 * (i + 1)), KUID: sp.kuid})
		if err := sp.p.SetBuffer(srvBufSize, sp.mem); err != nil {
			t.Fatalf("SetBuffer() error = %v, want nil", err)
		}
		sp.p.SetBase(srvBase)
		e.procs = append(e.procs, sp)
	}
	if err := e.procs[0].p.SetContextManager(srvKUIDs[0], stressMgrPtr, stressMgrCookie, stressFlagAcceptFDs); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	return e
}

// allProcs returns the processes of e, in order.
func (e *srvEnv) allProcs() []*Proc {
	ps := make([]*Proc, len(e.procs))
	for i, sp := range e.procs {
		ps[i] = sp.p
	}
	return ps
}

// takeItems takes the return commands of th until one of them stops the read. It
// passes each command to handle, and it finishes each delivery. It reports whether
// it took an item, and whether an item stopped the read. It expects the gate.
func (e *srvEnv) takeItems(th *Thread, handle func(r ret)) (took, stopped bool) {
	for {
		it := th.Next(stressReadBytes)
		if it == nil {
			return took, false
		}
		took = true
		var b []byte
		if dl := it.Delivery; dl != nil {
			b = finishBytes(th, dl)
		} else {
			b = it.Bytes
		}
		rs, err := stressDecode(b)
		if err != nil {
			e.t.Errorf("%v", err)
			return took, true
		}
		for _, r := range rs {
			handle(r)
		}
		if it.Stop {
			return took, true
		}
	}
}

// waitWork waits until th has work. It reports false when no work comes within
// srvWait. The wait holds no gate, so the other threads and the checker run while
// this thread sleeps. A lost wake-up leaves the thread asleep until the limit, and
// then the test fails.
func (e *srvEnv) waitWork(th *Thread) bool {
	e.gate.RLock()
	ch := th.PrepareWait()
	e.gate.RUnlock()
	if ch == nil {
		return true
	}
	timer := time.NewTimer(srvWait)
	defer timer.Stop()
	woke := false
	select {
	case <-ch:
		woke = true
	case <-timer.C:
	}
	e.gate.RLock()
	th.EndWait()
	e.gate.RUnlock()
	return woke
}

// read runs one read of th as the glue does. It waits for work, takes the return
// commands, and ends the read with FinishRead. It reports false when no work comes
// within srvWait.
func (e *srvEnv) read(th *Thread, handle func(r ret)) bool {
	e.gate.RLock()
	th.BeginRead()
	e.gate.RUnlock()
	for {
		if !e.waitWork(th) {
			e.gate.RLock()
			th.AbortRead()
			e.gate.RUnlock()
			return false
		}
		e.gate.RLock()
		took, stopped := e.takeItems(th, handle)
		if took || stopped || th.NeedReturn() {
			th.FinishRead(false)
			e.gate.RUnlock()
			return true
		}
		e.gate.RUnlock()
	}
}

// drain takes every return command of th that is ready, without a wait.
func (e *srvEnv) drain(th *Thread, handle func(r ret)) {
	e.gate.RLock()
	defer e.gate.RUnlock()
	th.BeginRead()
	for {
		if took, _ := e.takeItems(th, handle); !took {
			break
		}
	}
	th.FinishRead(false)
}

// awaitOneWays waits until the server has received every one-way call that the
// clients sent. It fails the test when this takes longer than srvWait.
func (e *srvEnv) awaitOneWays() {
	timeout := time.NewTimer(srvWait)
	defer timeout.Stop()
	const pause = time.Millisecond
	poll := time.NewTimer(pause)
	defer poll.Stop()
	for e.oneWayRecv.Load() < e.oneWaySent.Load() {
		poll.Reset(pause)
		select {
		case <-timeout.C:
			e.t.Errorf("the server received %d of %d one-way calls within %v", e.oneWayRecv.Load(), e.oneWaySent.Load(), srvWait)
			return
		case <-poll.C:
		}
	}
}

// recordOneWay counts one one-way call of the server. It checks that the calls of
// one client thread arrive in the order of their sending. The call is recorded
// before its buffer is freed, so the records follow the order of the delivery.
func (e *srvEnv) recordOneWay(h srvHeader) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if last := e.lastSeq[h.client][h.tid]; h.seq <= last {
		e.t.Errorf("one-way call %d of client %d thread %d arrives after call %d", h.seq, h.client, h.tid, last)
	}
	e.lastSeq[h.client][h.tid] = h.seq
	e.oneWayRecv.Add(1)
}

// ack sends the acknowledgement cmd of a node command. It runs under the gate.
func (s *srvThread) ack(cmd Command) {
	if err := s.th.Exec(cmd); err != nil {
		s.env.t.Errorf("acknowledgement %#x: %v", cmd.Code, err)
	}
}

// callInput builds the synchronous call with the header h. The objects follow h.n:
// a BINDER object every 5th call, an FD object with a counted file every 7th call,
// and a PTR object with a child every 11th call. The child holds the header.
func (c *srvThread) callInput(h srvHeader) *TxnInput {
	in := &TxnInput{Handle: 0, Code: 7, Data: h.bytes(), SG: map[uint64][]byte{}, Files: map[uint64][]File{}}
	add := func(raw []byte) uint64 {
		off := uint64(len(in.Data))
		in.Offsets = append(in.Offsets, off)
		in.Data = append(in.Data, raw...)
		return off
	}
	if h.n%5 == 0 {
		ptr := 0x9000 + uint64((h.n/5)%4)*0x100
		add(flatObj(linux.BINDER_TYPE_BINDER, 0, ptr, stressCookie(ptr)))
	}
	if h.n%7 == 0 {
		f := &stressFile{}
		c.files = append(c.files, f)
		in.Files[add(fdObj(3, 0))] = []File{f}
	}
	if h.n%11 == 0 {
		root := add(ptrObj(0, 0x7000, srvPtrLen, 0, 0))
		in.SG[root] = make([]byte, srvPtrLen)
		parent := uint64(len(in.Offsets) - 1)
		child := add(ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, 0x7800, srvPtrLen, parent, 0))
		in.SG[child] = h.bytes()
	}
	for _, sg := range in.SG {
		in.Extra += align8(uint64(len(sg)))
	}
	return in
}

// run makes the calls of a client thread. Before every third call, the thread
// sends a one-way call.
func (c *srvThread) run() {
	e := c.env
	for n := range uint32(srvCalls) {
		if n%3 == 0 {
			c.seq++
			h := srvHeader{client: c.idx, tid: c.tid, seq: c.seq, n: n}
			e.gate.RLock()
			c.th.Transact(&TxnInput{Handle: 0, Code: 9, Flags: linux.TF_ONE_WAY, Data: h.bytes()})
			e.gate.RUnlock()
			e.oneWaySent.Add(1)
		}
		c.seq++
		h := srvHeader{client: c.idx, tid: c.tid, seq: c.seq, n: n}
		if !c.callSync(c.callInput(h), h) {
			return
		}
	}
}

// callSync sends the call in, and it reads until the reply arrives. It reports
// false when no reply arrives within srvWait.
func (c *srvThread) callSync(in *TxnInput, want srvHeader) bool {
	c.want = want
	c.answered = false
	c.env.gate.RLock()
	c.th.Transact(in)
	c.env.gate.RUnlock()
	for !c.answered {
		if !c.env.read(c.th, c.onClient) {
			c.env.t.Errorf("client %d thread %d: no reply to message %+v within %v", c.idx, c.tid, want, srvWait)
			return false
		}
	}
	return true
}

// onClient handles one return command of a client thread. It runs under the gate.
func (c *srvThread) onClient(r ret) {
	e := c.env
	switch r.code {
	case uint32(linux.BR_REPLY):
		c.answered = true
		if hb, err := c.sp.read(r.td.Buffer, srvHeaderLen); err != nil {
			e.t.Errorf("client %d thread %d: reply buffer: %v", c.idx, c.tid, err)
		} else if got := srvParseHeader(hb); got != c.want {
			e.t.Errorf("client %d thread %d: reply %+v to call %+v", c.idx, c.tid, got, c.want)
		}
		if r.td.SenderEUID != srvKUIDs[0] {
			e.t.Errorf("client %d thread %d: reply EUID %d, want %d", c.idx, c.tid, r.td.SenderEUID, srvKUIDs[0])
		}
		e.replies.Add(1)
		c.sp.p.FreeBuffer(r.td.Buffer)
	case uint32(linux.BR_TRANSACTION_COMPLETE):
		e.clientComplete.Add(1)
	case uint32(linux.BR_INCREFS):
		c.ack(Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: r.ptr, Cookie: r.cookie})
	case uint32(linux.BR_ACQUIRE):
		c.ack(Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: r.ptr, Cookie: r.cookie})
	case uint32(linux.BR_RELEASE), uint32(linux.BR_DECREFS):
		// These need no acknowledgement.
	case uint32(linux.BR_FAILED_REPLY), uint32(linux.BR_DEAD_REPLY), uint32(linux.BR_FROZEN_REPLY):
		c.answered = true
		e.t.Errorf("client %d thread %d: call %+v failed with %#x", c.idx, c.tid, c.want, r.code)
	default:
		e.t.Errorf("client %d thread %d: unexpected return %#x", c.idx, c.tid, r.code)
	}
}

// serveLoop serves the calls of a server thread until stop is closed. Closing stop
// and then calling Flush on the server ends each loop.
func (s *srvThread) serveLoop(stop <-chan struct{}) {
	for {
		if !s.env.read(s.th, s.onServer) {
			select {
			case <-stop:
			default:
				s.env.t.Errorf("server thread %d: no work within %v", s.tid, srvWait)
			}
			return
		}
		select {
		case <-stop:
			return
		default:
		}
	}
}

// onServer handles one return command of a server thread. It runs under the gate.
func (s *srvThread) onServer(r ret) {
	e := s.env
	switch r.code {
	case uint32(linux.BR_TRANSACTION):
		s.serve(r)
	case uint32(linux.BR_TRANSACTION_COMPLETE):
		e.serverComplete.Add(1)
	case uint32(linux.BR_INCREFS):
		s.ack(Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: r.ptr, Cookie: r.cookie})
	case uint32(linux.BR_ACQUIRE):
		s.ack(Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: r.ptr, Cookie: r.cookie})
	case uint32(linux.BR_RELEASE), uint32(linux.BR_DECREFS):
		// These need no acknowledgement.
	default:
		e.t.Errorf("server thread %d: unexpected return %#x", s.tid, r.code)
	}
}

// serve checks one call that the thread received. A synchronous call gets a reply
// with the same header, and a one-way call only counts. The buffer is freed last.
func (s *srvThread) serve(r ret) {
	e := s.env
	defer s.sp.p.FreeBuffer(r.td.Buffer)
	hb, err := s.sp.read(r.td.Buffer, srvHeaderLen)
	if err != nil {
		e.t.Errorf("server thread %d: call buffer: %v", s.tid, err)
		return
	}
	h := srvParseHeader(hb)
	if h.client < 1 || h.client > srvClients || h.tid < 1 || h.tid > srvClientThreads {
		e.t.Errorf("server thread %d: call from client %d thread %d", s.tid, h.client, h.tid)
		return
	}
	if r.td.SenderEUID != srvKUIDs[h.client] {
		e.t.Errorf("server thread %d: sender EUID %d for client %d, want %d", s.tid, r.td.SenderEUID, h.client, srvKUIDs[h.client])
	}
	if r.td.Flags&linux.TF_ONE_WAY != 0 {
		if r.td.OffsetsSize != 0 {
			e.t.Errorf("server thread %d: one-way call %+v has %d offset bytes", s.tid, h, r.td.OffsetsSize)
		}
		e.recordOneWay(h)
		return
	}
	if r.td.Code != 7 {
		e.t.Errorf("server thread %d: call %+v has code %d, want 7", s.tid, h, r.td.Code)
	}
	s.checkObjects(r, h, hb)
	e.syncServed.Add(1)
	s.th.Transact(&TxnInput{Reply: true, Code: 8, Data: hb})
}

// checkObjects checks the objects of a synchronous call. Their types follow
// srvWantTypes. The parent of a PTR child holds the address of the child, and the
// child holds the header of the call.
func (s *srvThread) checkObjects(r ret, h srvHeader, hb []byte) {
	e := s.env
	le := binary.LittleEndian
	want := srvWantTypes(h.n)
	if int(r.td.OffsetsSize) != 8*len(want) {
		e.t.Errorf("server thread %d: message %+v has %d offset bytes, want %d", s.tid, h, r.td.OffsetsSize, 8*len(want))
		return
	}
	raw, err := s.sp.read(r.td.Offsets, 8*len(want))
	if err != nil {
		e.t.Errorf("server thread %d: offsets of message %+v: %v", s.tid, h, err)
		return
	}
	objs := make([]uint64, len(want))
	for i := range objs {
		objs[i] = r.td.Buffer + le.Uint64(raw[8*i:])
		b, err := s.sp.read(objs[i], 4)
		if err != nil || le.Uint32(b) != want[i] {
			e.t.Errorf("server thread %d: object %d of message %+v has the wrong type", s.tid, i, h)
			return
		}
	}
	if h.n%11 != 0 {
		return
	}
	root, child := objs[len(objs)-2], objs[len(objs)-1]
	rootBuf, err1 := s.sp.read(root+8, 8)
	childBuf, err2 := s.sp.read(child+8, 8)
	if err1 != nil || err2 != nil {
		e.t.Errorf("server thread %d: PTR objects of message %+v: %v, %v", s.tid, h, err1, err2)
		return
	}
	rootData, err3 := s.sp.read(le.Uint64(rootBuf), srvPtrLen)
	childData, err4 := s.sp.read(le.Uint64(childBuf), srvPtrLen)
	if err3 != nil || err4 != nil {
		e.t.Errorf("server thread %d: PTR data of message %+v: %v, %v", s.tid, h, err3, err4)
		return
	}
	if le.Uint64(rootData) != le.Uint64(childBuf) {
		e.t.Errorf("server thread %d: message %+v: the parent does not hold the address of the child", s.tid, h)
	}
	if !slices.Equal(childData, hb) {
		e.t.Errorf("server thread %d: message %+v: the child holds %x", s.tid, h, childData)
	}
}

// startServers starts the looper threads of the server in wg. They serve calls until
// stop is closed and the server is flushed.
func (e *srvEnv) startServers(wg *sync.WaitGroup, stop <-chan struct{}) []*srvThread {
	var servers []*srvThread
	server := e.procs[0]
	for tid := uint32(1); tid <= srvServerThreads; tid++ {
		st := &srvThread{env: e, sp: server, th: server.p.Thread(int32(tid)), tid: tid}
		servers = append(servers, st)
		wg.Go(func() {
			st.serveLoop(stop)
		})
	}
	return servers
}

// startClients starts the threads of each client process in wg. Each thread makes its
// calls and ends.
func (e *srvEnv) startClients(wg *sync.WaitGroup) []*srvThread {
	var clients []*srvThread
	for idx := 1; idx <= srvClients; idx++ {
		for tid := uint32(1); tid <= srvClientThreads; tid++ {
			ct := &srvThread{env: e, sp: e.procs[idx], th: e.procs[idx].p.Thread(int32(tid)), idx: uint32(idx), tid: tid}
			clients = append(clients, ct)
			wg.Go(func() {
				ct.run()
			})
		}
	}
	return clients
}

// wantCounts verifies that every call is answered once, that every message is counted,
// and that the clients hold the expected number of files.
func (e *srvEnv) wantCounts(files int) {
	t := e.t
	t.Helper()
	want := int64(srvClients * srvClientThreads * srvCalls)
	if got := e.syncServed.Load(); got != want {
		t.Errorf("the server replied to %d calls, want %d", got, want)
	}
	if got := e.replies.Load(); got != want {
		t.Errorf("the clients read %d replies, want %d", got, want)
	}
	if got, sent := e.oneWayRecv.Load(), e.oneWaySent.Load(); got != sent {
		t.Errorf("the server received %d one-way calls, the clients sent %d", got, sent)
	}
	if got := e.serverComplete.Load(); got != want {
		t.Errorf("the server read %d complete commands, want %d", got, want)
	}
	if got, wantComplete := e.clientComplete.Load(), want+e.oneWaySent.Load(); got != wantComplete {
		t.Errorf("the clients read %d complete commands, want %d", got, wantComplete)
	}
	fdCalls := 0
	for n := range srvCalls {
		if n%7 == 0 {
			fdCalls++
		}
	}
	if files != srvClients*srvClientThreads*fdCalls {
		t.Errorf("the clients hold %d files, want %d", files, srvClients*srvClientThreads*fdCalls)
	}
}

// wantIdle verifies that every buffer is freed, and that no transaction is left. It
// takes the lock.
func (e *srvEnv) wantIdle() {
	t := e.t
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	for i, sp := range e.procs {
		if len(sp.p.buffers) != 0 {
			t.Errorf("process %d has %d buffers after the run, want 0", i, len(sp.p.buffers))
		}
		if sp.p.outstanding != 0 {
			t.Errorf("process %d has outstanding = %d after the run, want 0", i, sp.p.outstanding)
		}
		for tid, th := range sp.p.threads {
			if th.stack != nil {
				t.Errorf("process %d thread %d has a stack after the run", i, tid)
			}
		}
	}
}

// TestStressServers runs real round trips. A server process with four looper threads
// serves four client processes with two threads each. Each client thread makes
// synchronous calls, and it sends a one-way call before every third one. Each reply
// must echo its call, and the counts must balance at the end. The checker runs the
// invariants every millisecond, without the wait-list checks of invariantErrorsWake.
func TestStressServers(t *testing.T) {
	stop := stressWatchdog(t)
	defer stop()
	e := newSrvEnv(t)

	serveStop := make(chan struct{})
	var serving, calling sync.WaitGroup
	servers := e.startServers(&serving, serveStop)
	clients := e.startClients(&calling)

	stopCheck := make(chan struct{})
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		stressCheckLoop(stopCheck, func() bool {
			e.gate.Lock()
			errs := invariantErrorsWake(e.d, e.allProcs(), nil, false)
			e.gate.Unlock()
			if len(errs) > 0 {
				t.Errorf("invariants broken during the run:\n%s", strings.Join(errs[:min(len(errs), stressMaxErrors)], "\n"))
			}
			return len(errs) == 0
		})
	}()

	calling.Wait()
	e.awaitOneWays()
	close(serveStop)
	e.procs[0].p.Flush()
	serving.Wait()

	var files []*stressFile
	for _, ct := range clients {
		e.drain(ct.th, ct.onClient)
		files = append(files, ct.files...)
	}
	for _, st := range servers {
		e.drain(st.th, st.onServer)
	}
	close(stopCheck)
	<-checked

	// Every call is answered once, every message is counted, and every file is released once.
	e.wantCounts(len(files))
	e.wantIdle()
	for i, f := range files {
		if got := f.releases.Load(); got != 1 {
			t.Errorf("file %d released %d times, want 1", i, got)
		}
	}
	if errs := invariantErrors(e.d, e.allProcs(), nil); len(errs) > 0 {
		t.Errorf("invariants broken after the run:\n%s", strings.Join(errs[:min(len(errs), stressMaxErrors)], "\n"))
	}

	for _, sp := range e.procs {
		sp.p.Close()
	}
	if errs := invariantErrors(e.d, nil, nil); len(errs) > 0 {
		t.Errorf("invariants broken after the close:\n%s", strings.Join(errs[:min(len(errs), stressMaxErrors)], "\n"))
	}
	stressCheckClosed(t, e.d, files)
}

// TestStressInvariantsCatch breaks one rule by hand in a fresh pair, and checks that
// invariantErrors reports that rule. A clean state reports nothing. Each message must
// start with the label of the rule and contain the part that only that rule gives.
func TestStressInvariantsCatch(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		e := newPair(t)
		if errs := invariantErrors(e.d, []*Proc{e.s, e.c}, nil); len(errs) != 0 {
			t.Fatalf("clean state errors = %q, want none", errs)
		}
	})
	// sendBinder sends a call from C with a binder of C. The manager gets a buffer
	// with one held reference to the node of C.
	sendBinder := func(e *pair) {
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: flatObj(linux.BINDER_TYPE_BINDER, 0, 0x7200, 5), Offsets: []uint64{0}})
	}
	t.Run("clean with a buffer", func(t *testing.T) {
		e := newPair(t)
		sendBinder(e)
		if errs := invariantErrors(e.d, []*Proc{e.s, e.c}, nil); len(errs) != 0 {
			t.Fatalf("clean state with a buffer errors = %q, want none", errs)
		}
	})
	cases := []struct {
		name    string
		inv     string // the label of the broken rule
		want    string // a part of the message that only this rule gives
		corrupt func(t *testing.T, e *pair)
	}{
		{"negative count", "I1", "node counts are", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.d.mgr.localStrong = -1 })
		}},
		{"reference missing from its process", "I2", "does not hold", func(t *testing.T, e *pair) {
			g := &ref{p: e.c, n: e.d.mgr, handle: 77, strong: 1}
			relLocked(e, func() { e.d.mgr.refs[g] = struct{}{} })
		}},
		{"reference missing from its node", "I2", "not in the refs of its node", func(t *testing.T, e *pair) {
			r := e.refTo(t, e.c, e.d.mgr, true)
			relLocked(e, func() { delete(e.d.mgr.refs, r) })
		}},
		{"node.q names a queue that does not hold it", "I3", "does not hold the node work", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.d.mgr.q = &e.c.todo })
		}},
		{"leaked block in the space", "I4", "space holds", func(t *testing.T, e *pair) {
			relLocked(e, func() { _, _ = e.s.space.Alloc(64, false) })
		}},
		{"outstanding plus one", "I5", "reachable transactions are", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.c.outstanding++ })
		}},
		{"stack cycle", "I6", "has a cycle", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				x := &txn{d: e.d, from: e.ct}
				x.fromParent = x
				e.ct.stack = x
			})
		}},
		{"one-way call without hasAsync", "I9", "hasAsync is false", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.d.mgr.asyncTodo = []work{{kind: workTxn, txn: &txn{flags: linux.TF_ONE_WAY}}}
				e.d.mgr.hasAsync = false
			})
		}},
		{"hasAsync without an active one-way buffer", "I9", "want 1", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.d.mgr.hasAsync = true })
		}},
		{"transaction in two queues", "I9", "queues", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				x := &txn{d: e.d}
				e.s.todo.push(work{kind: workTxn, txn: x})
				e.c.todo.push(work{kind: workTxn, txn: x})
			})
		}},
		{"node of a process with another owner", "I9", "names another owner", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.s.nodes[0x7300] = newNodeLocked(e.c, 0x7300, 3, 0) })
		}},
		{"delivered death that is still queued", "I9", "still queued", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				dt := &death{cookie: 1, kind: deathNotify}
				e.c.todo.push(work{kind: workDeath, death: dt})
				e.c.delivered = append(e.c.delivered, dt)
			})
		}},
		{"delivered death without its reference", "I9", "not attached to a reference", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.c.delivered = append(e.c.delivered, &death{cookie: 2, kind: deathNotify})
			})
		}},
		{"state kept without references or counts", "I11", "keeps its strong or weak state", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.d.mgr.localStrong = 0
				e.d.mgr.localWeak = 0
			})
		}},
		{"thread taken off the wait list without a token", "I14", "without a wake token", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.st.blocked = true
				e.st.procWork = true
				e.s.todo.push(work{kind: workComplete, code: 1})
			})
		}},
		{"waiting thread that is not blocked", "I14", "is not blocked", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.st.procWork = true
				e.s.waiting = append(e.s.waiting, e.st)
			})
		}},
		{"waiting thread that takes no process work", "I14", "does not take process work", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.st.blocked = true
				e.s.waiting = append(e.s.waiting, e.st)
			})
		}},
		{"waiting threads with queued process work", "I14", "queued process work", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				e.st.blocked = true
				e.st.procWork = true
				e.s.waiting = append(e.s.waiting, e.st)
				e.s.todo.push(work{kind: workComplete, code: 1})
			})
		}},
		{"direct transaction wake masks stranded shared work", "I14", "no eligible woken reader", func(t *testing.T, e *pair) {
			second := e.s.Thread(4)
			if e.st.PrepareWait() == nil || second.PrepareWait() == nil {
				t.Fatal("both server readers should be waiting before the call")
			}
			e.call(0, []byte("direct"))
			if len(e.st.wake) != 1 || len(second.wake) != 0 {
				t.Fatal("the direct call should wake only the first server reader")
			}
			relLocked(e, func() {
				// The call wakes e.st for its own transaction, not for this work.
				e.s.todo.push(work{kind: workComplete, code: 1})
			})
		}},
		{"handle missing from both sets", "I10", "want exactly one", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.s.handles.next = 5 })
		}},
		{"strong count of a node without its holder", "I13", "localStrong", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.d.mgr.localStrong++ })
		}},
		{"weak count of a node without its holder", "I13", "localWeak", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.d.mgr.localWeak++ })
		}},
		{"reference without weak state or queue", "I12", "has a reference", func(t *testing.T, e *pair) {
			n := e.ownerNode(e.s, 0x7100, 9)
			e.refTo(t, e.c, n, false)
		}},
		{"held entry missing from a buffer", "I15", "entries", func(t *testing.T, e *pair) {
			sendBinder(e)
			relLocked(e, func() {
				for _, b := range e.s.buffers {
					b.held = nil
				}
			})
		}},
		{"held entry with another handle", "I15", "another handle", func(t *testing.T, e *pair) {
			sendBinder(e)
			relLocked(e, func() {
				for _, b := range e.s.buffers {
					for i := range b.held {
						b.held[i].handle++
					}
				}
			})
		}},
		{"return error without its item", "I16", "return error", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.ct.returnErr = uint32(linux.BR_FAILED_REPLY) })
		}},
		{"reply error without its item", "I16", "reply error", func(t *testing.T, e *pair) {
			relLocked(e, func() { e.ct.replyErr = uint32(linux.BR_FAILED_REPLY) })
		}},
		{"sender thread outside its process", "I16", "sender thread", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				x := &txn{d: e.d, from: &Thread{p: e.c, tid: 77}}
				e.s.todo.push(work{kind: workTxn, txn: x})
			})
		}},
		{"receiver thread outside its process", "I16", "receiver thread", func(t *testing.T, e *pair) {
			relLocked(e, func() {
				x := &txn{d: e.d, toThread: &Thread{p: e.s, tid: 88}}
				e.s.todo.push(work{kind: workTxn, txn: x})
			})
		}},
		{"buffer without transaction", "BUF", "no transaction", func(t *testing.T, e *pair) {
			e.call(0, make([]byte, 8))
			relLocked(e, func() {
				for _, b := range e.s.buffers {
					b.t = nil
				}
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newPair(t)
			tc.corrupt(t, e)
			errs := invariantErrors(e.d, []*Proc{e.s, e.c}, nil)
			for _, msg := range errs {
				if strings.HasPrefix(msg, tc.inv+": ") && strings.Contains(msg, tc.want) {
					return
				}
			}
			t.Fatalf("errors = %q, want one that starts with %q and contains %q", errs, tc.inv+": ", tc.want)
		})
	}
}

// wakeupErrors checks the wake-up of each thread that left a wait list. It takes the lock.
func wakeupErrors(d *Domain, procs []*Proc) []string {
	d.lock()
	defer d.unlock()
	c := newStressChecker(procs)
	c.checkWakeups(procs)
	return c.errs
}
