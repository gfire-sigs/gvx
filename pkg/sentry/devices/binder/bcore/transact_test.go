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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// byteMemory is a Memory backed by a byte slice. A range outside the slice
// gives linuxerr.EFAULT.
type byteMemory []byte

// WriteAt copies p to the offset off.
func (m byteMemory) WriteAt(off uint64, p []byte) error {
	if !m.inRange(off, uint64(len(p))) {
		return linuxerr.EFAULT
	}
	copy(m[off:], p)
	return nil
}

// ReadAt copies the bytes at the offset off into p.
func (m byteMemory) ReadAt(off uint64, p []byte) error {
	if !m.inRange(off, uint64(len(p))) {
		return linuxerr.EFAULT
	}
	copy(p, m[off:])
	return nil
}

// inRange reports whether n bytes at off lie inside the slice. It cannot overflow.
func (m byteMemory) inRange(off, n uint64) bool {
	size := uint64(len(m))
	return off <= size && n <= size-off
}

// faultMemory is a Memory whose writes always fail.
type faultMemory struct{}

func (faultMemory) WriteAt(uint64, []byte) error { return linuxerr.EFAULT }

func (faultMemory) ReadAt(uint64, []byte) error { return linuxerr.EFAULT }

// pair holds one domain with the manager process S and the client process C.
// S has PID 100, KUID 1000, and thread 1. C has PID 200, KUID 2000, and thread 2.
type pair struct {
	d          *Domain
	s, c       *Proc
	st, ct     *Thread
	smem, cmem byteMemory
}

// newPairNoManager builds the pair without a context manager. S has the owner
// "s-owner", and C has the owner "c-owner".
func newPairNoManager(t *testing.T, size uint64) *pair {
	t.Helper()
	return newPairOpts(t, size,
		ProcOptions{PID: 100, KUID: 1000, Owner: "s-owner"},
		ProcOptions{PID: 200, KUID: 2000, Owner: "c-owner"})
}

// newPairOpts builds the pair without a context manager. The options sOpt open
// S, and cOpt opens C. Both buffers have size bytes.
func newPairOpts(t *testing.T, size uint64, sOpt, cOpt ProcOptions) *pair {
	t.Helper()
	e := &pair{d: NewDomain(), smem: make(byteMemory, size), cmem: make(byteMemory, size)}
	e.s = e.d.OpenProc(sOpt)
	e.c = e.d.OpenProc(cOpt)
	e.st = e.s.Thread(1)
	e.ct = e.c.Thread(2)
	if err := e.s.SetBuffer(size, e.smem); err != nil {
		t.Fatalf("S SetBuffer() error = %v, want nil", err)
	}
	e.s.SetBase(0x10000)
	if err := e.c.SetBuffer(size, e.cmem); err != nil {
		t.Fatalf("C SetBuffer() error = %v, want nil", err)
	}
	e.c.SetBase(0x20000)
	return e
}

// newPairSize builds the pair with S as the context manager. Both buffers have size bytes.
func newPairSize(t *testing.T, size uint64) *pair {
	t.Helper()
	e := newPairNoManager(t, size)
	if err := e.s.SetContextManager(1000, 0x5000, 0x6000, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	return e
}

// newPair builds the pair with two buffers of 64 KiB.
func newPair(t *testing.T) *pair {
	t.Helper()
	return newPairSize(t, 64<<10)
}

// call sends a call with code 7 from the thread ct to the manager (handle 0).
func (e *pair) call(flags uint32, data []byte) {
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: flags, Data: data})
}

// ownerNode creates a node of p at ptr. It takes the lock.
func (e *pair) ownerNode(p *Proc, ptr, cookie uint64) *node {
	e.d.lock()
	defer e.d.unlock()
	return newNodeLocked(p, ptr, cookie, 0)
}

// refTo gives holder a reference to n with one count of the kind. The owner gets
// no node work, so each test sets the state of the node itself. It takes the lock.
func (e *pair) refTo(t *testing.T, holder *Proc, n *node, strong bool) *ref {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	r, err := holder.incRefForNodeLocked(n, strong, func(work) {})
	if err != nil {
		t.Fatalf("incRefForNodeLocked(strong=%v) error = %v, want nil", strong, err)
	}
	return r
}

// pairCounts holds the counts that a failed transaction must leave unchanged.
type pairCounts struct {
	mgrStrong, mgrWeak, mgrInternal, mgrRefs int
	sBuffers, cBuffers                       int
	sFree, cFree                             uint64
	sNodes, cNodes, sRefs, cRefs             int
	sOut, cOut                               int
}

// counts returns the counts of the pair. It takes the lock.
func (e *pair) counts() pairCounts {
	e.d.lock()
	defer e.d.unlock()
	return e.countsLocked()
}

// countsLocked returns the counts of the pair. It expects the lock.
func (e *pair) countsLocked() pairCounts {
	var c pairCounts
	if n := e.d.mgr; n != nil {
		c.mgrStrong = n.localStrong
		c.mgrWeak = n.localWeak
		c.mgrInternal = n.internalStrong
		c.mgrRefs = len(n.refs)
	}
	c.sBuffers, c.cBuffers = len(e.s.buffers), len(e.c.buffers)
	c.sFree, c.cFree = e.s.space.FreeBytes(), e.c.space.FreeBytes()
	c.sNodes, c.cNodes = len(e.s.nodes), len(e.c.nodes)
	c.sRefs, c.cRefs = len(e.s.refs), len(e.c.refs)
	c.sOut, c.cOut = e.s.outstanding, e.c.outstanding
	return c
}

// checkFailed checks a failed transaction of th. The thread gets one return
// error br, and its extended error holds br and the negative errno. It has one
// workReturnError in its queue, and it is ready. The counts and the free space
// equal before. It takes the lock.
func (e *pair) checkFailed(t *testing.T, th *Thread, before pairCounts, br uint32, param int32) {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	if th.returnErr != br {
		t.Errorf("returnErr = %#x, want %#x", th.returnErr, br)
	}
	ext := th.extErr
	if ext.Command != br || ext.Param != param || ext.ID == 0 || ext.ID != uint32(e.d.nextID) {
		t.Errorf("extErr = %+v, want Command %#x, Param %d, ID %d", ext, br, param, e.d.nextID)
	}
	if n := countKind(&th.todo, workReturnError); n != 1 {
		t.Errorf("workReturnError items = %d, want 1", n)
	}
	checkReadyLocked(t, th)
	if got := e.countsLocked(); got != before {
		t.Errorf("counts after the failure = %+v, want %+v", got, before)
	}
}

// checkReadyLocked checks that th is ready: processTodo is set, and one token
// waits in its wake channel. It does not take the token. It expects the lock.
func checkReadyLocked(t *testing.T, th *Thread) {
	t.Helper()
	if !th.processTodo {
		t.Errorf("processTodo = false, want true: the thread must become ready")
	}
	if len(th.wake) != 1 {
		t.Errorf("wake channel holds %d tokens, want 1", len(th.wake))
	}
}

// checkFreedLocked checks that the old call x is gone: it has no process count,
// no buffer, and no files, and S has no outstanding transaction. It expects the lock.
func checkFreedLocked(t *testing.T, x *txn, s *Proc) {
	t.Helper()
	if x.toProc != nil {
		t.Errorf("old call toProc = %p, want nil", x.toProc)
	}
	if x.buf != nil {
		t.Errorf("old call buf = %p, want nil", x.buf)
	}
	if x.files != nil {
		t.Errorf("old call files = %+v, want nil", x.files)
	}
	if s.outstanding != 0 {
		t.Errorf("S outstanding = %d, want 0", s.outstanding)
	}
}

// countKind counts the work items of kind k in q.
func countKind(q *queue, k workKind) int {
	n := 0
	for _, w := range queueWork(q) {
		if w.kind == k {
			n++
		}
	}
	return n
}

// findKind returns the first work item of kind k in q.
func findKind(q *queue, k workKind) (work, bool) {
	for _, w := range queueWork(q) {
		if w.kind == k {
			return w, true
		}
	}
	return work{}, false
}

// txnCodes returns the codes of the workTxn items of q, in order.
func txnCodes(q *queue) []uint32 {
	var codes []uint32
	for _, w := range queueWork(q) {
		if w.kind == workTxn {
			codes = append(codes, w.txn.code)
		}
	}
	return codes
}

// asyncCodes returns the codes of the one-way calls that wait in the async list of n.
func asyncCodes(n *node) []uint32 {
	var codes []uint32
	for _, w := range n.asyncTodo {
		codes = append(codes, w.txn.code)
	}
	return codes
}

// takeTxnLocked removes the first workTxn item of q and returns its transaction.
// It returns nil when q has none. It expects the lock.
func takeTxnLocked(q *queue) *txn {
	for e := q.l.Front(); e != nil; e = e.Next() {
		if w := e.Value.(work); w.kind == workTxn {
			q.l.Remove(e)
			return w.txn
		}
	}
	return nil
}

// deliverCall makes the thread st take the call that S has queued, as the read
// of the glue does. It returns that call. It takes the lock.
func (e *pair) deliverCall(t *testing.T) *txn {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	x := takeTxnLocked(&e.s.todo)
	if x == nil {
		t.Fatalf("S has no workTxn in its todo")
	}
	x.toThread = e.st
	x.toParent = e.st.stack
	e.st.stack = x
	x.buf.allowFree = true
	return x
}

// releaseHead takes the first workTxn of S and releases its buffer, as the glue
// does after a read. It takes the lock.
func (e *pair) releaseHead(t *testing.T) {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	x := takeTxnLocked(&e.s.todo)
	if x == nil {
		t.Fatalf("S todo has no workTxn to release")
	}
	e.s.releaseBufferLocked(x.buf)
}

// checkChain checks the one-way calls of the manager node: the codes of the
// workTxn items in the queue of S, the codes of the async list, and hasAsync.
// It takes the lock.
func (e *pair) checkChain(t *testing.T, todo, async []uint32, hasAsync bool) {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	if got := txnCodes(&e.s.todo); !slices.Equal(got, todo) {
		t.Errorf("S todo codes = %v, want %v", got, todo)
	}
	if got := asyncCodes(e.d.mgr); !slices.Equal(got, async) {
		t.Errorf("asyncTodo codes = %v, want %v", got, async)
	}
	if e.d.mgr.hasAsync != hasAsync {
		t.Errorf("hasAsync = %v, want %v", e.d.mgr.hasAsync, hasAsync)
	}
}

func TestCallNoManager(t *testing.T) {
	e := newPairNoManager(t, 64<<10)
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_DEAD_REPLY, -errINVAL)
}

func TestCallDeadManager(t *testing.T) {
	// The manager node stays set, but its owner is gone. Handle 0 must not panic.
	e := newPair(t)
	e.d.lock()
	e.d.mgr.p = nil
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_DEAD_REPLY, -errINVAL)
}

func TestCallBadHandle(t *testing.T) {
	e := newPair(t)
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: 99, Code: 7})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
}

func TestCallWeakHandle(t *testing.T) {
	e := newPair(t)
	n := e.ownerNode(e.s, 0x7000, 0x7100)
	r := e.refTo(t, e.c, n, false)
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: r.handle, Code: 7})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
}

func TestCallSelfManager(t *testing.T) {
	e := newPair(t)
	// A second process with the PID of the manager.
	p3 := e.d.OpenProc(ProcOptions{PID: 100, KUID: 3000})
	th := p3.Thread(1)
	before := e.counts()
	th.Transact(&TxnInput{Handle: 0, Code: 7})
	e.checkFailed(t, th, before, linux.BR_FAILED_REPLY, -errINVAL)
}

func TestCallDeadNode(t *testing.T) {
	e := newPair(t)
	n := e.ownerNode(e.s, 0x7000, 0x7100)
	r := e.refTo(t, e.c, n, true)
	e.d.lock()
	n.p = nil
	e.d.unlock()
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: r.handle, Code: 7})
	e.checkFailed(t, e.ct, before, linux.BR_DEAD_REPLY, -errINVAL)
}

func TestCallOwnNode(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	n := newNodeLocked(e.c, 0x9000, 0x9100, 0)
	r := e.c.refForLocked(n)
	r.strong = 1
	e.d.unlock()
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: r.handle, Code: 7})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
}

func TestCallPendingWork(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.ct.todo.push(work{kind: workTxn, txn: &txn{d: e.d}})
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errPROTO)

	// A one-way call does not look at the first item of the queue.
	f := newPair(t)
	f.d.lock()
	f.ct.todo.push(work{kind: workTxn, txn: &txn{d: f.d}})
	f.d.unlock()
	f.call(linux.TF_ONE_WAY, []byte("data"))
	f.d.lock()
	if f.ct.returnErr != 0 {
		t.Errorf("one-way returnErr = %#x, want 0", f.ct.returnErr)
	}
	if countKind(&f.s.todo, workTxn) != 1 {
		t.Errorf("S todo workTxn items = %d, want 1", countKind(&f.s.todo, workTxn))
	}
	f.d.unlock()

	// Only the first item decides. A workTxn in the second place does not refuse the call.
	g := newPair(t)
	g.d.lock()
	g.ct.todo.push(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	g.ct.todo.push(work{kind: workTxn, txn: &txn{d: g.d}})
	g.d.unlock()
	g.call(0, []byte("data"))
	g.d.lock()
	defer g.d.unlock()
	if g.ct.returnErr != 0 {
		t.Errorf("returnErr = %#x, want 0: the call must be accepted", g.ct.returnErr)
	}
	if g.ct.stack == nil {
		t.Errorf("C stack is nil, want the accepted call")
	}
	if countKind(&g.s.todo, workTxn) != 1 {
		t.Errorf("S todo workTxn items = %d, want 1", countKind(&g.s.todo, workTxn))
	}
}

func TestCallWrongStack(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.ct.stack = &txn{d: e.d, toThread: e.st}
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errPROTO)

	// A one-way call does not check the stack.
	f := newPair(t)
	f.d.lock()
	f.ct.stack = &txn{d: f.d, toThread: f.st}
	f.d.unlock()
	f.call(linux.TF_ONE_WAY, []byte("data"))
	f.d.lock()
	defer f.d.unlock()
	if f.ct.returnErr != 0 {
		t.Errorf("one-way returnErr = %#x, want 0", f.ct.returnErr)
	}
	if countKind(&f.s.todo, workTxn) != 1 {
		t.Errorf("S todo workTxn items = %d, want 1", countKind(&f.s.todo, workTxn))
	}
}

func TestCallBadObjects(t *testing.T) {
	binder := scanTyped(linux.BINDER_TYPE_BINDER, 24)
	cases := []struct {
		name    string
		data    []byte
		offsets []uint64
		errno   int32
	}{
		// The offset 28 lies past the 24 bytes of data, so the errno is EFAULT.
		{"offset past the data", binder, []uint64{28}, errFAULT},
		// The offset 2 is misaligned and the object is inside the data, so the errno is EINVAL.
		{"misaligned offset", append(make([]byte, 2), binder...), []uint64{2}, errINVAL},
		// The second object at offset 8 lies below the end of the first, so the errno is EFAULT.
		{"offset below the previous end", scanTyped(linux.BINDER_TYPE_BINDER, 48), []uint64{0, 8}, errFAULT},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newPair(t)
			before := e.counts()
			e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: c.data, Offsets: c.offsets})
			e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -c.errno)
		})
	}
}

func TestCallTranslateFails(t *testing.T) {
	e := newPair(t)
	// A valid BINDER_TYPE_HANDLE object for handle 99, which does not exist.
	data := make([]byte, 24)
	binary.LittleEndian.PutUint32(data[0:], linux.BINDER_TYPE_HANDLE)
	binary.LittleEndian.PutUint64(data[8:], 99)
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0}})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
}

func TestCallExtra(t *testing.T) {
	for _, extra := range []uint64{4, 0xfffffffffffffff8} {
		e := newPair(t)
		before := e.counts()
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: make([]byte, 8), Extra: extra})
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
	}

	// 16 bytes of scatter-gather area: 8 bytes of data and 16 bytes of extra.
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: make([]byte, 8), Extra: 16})
	e.d.lock()
	defer e.d.unlock()
	if e.ct.returnErr != 0 {
		t.Errorf("returnErr = %#x, want 0", e.ct.returnErr)
	}
	if len(e.s.buffers) != 1 {
		t.Fatalf("S buffers = %d, want 1", len(e.s.buffers))
	}
	for _, b := range e.s.buffers {
		if b.size != 24 {
			t.Errorf("buffer size = %d, want 24", b.size)
		}
	}
	if got, want := e.s.space.FreeBytes(), uint64(64<<10)-24; got != want {
		t.Errorf("free bytes = %d, want %d", got, want)
	}
}

func TestCallEmpty(t *testing.T) {
	// No data and no offsets: the buffer is the minimum of 8 bytes.
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7})
	e.d.lock()
	defer e.d.unlock()
	if e.ct.returnErr != 0 {
		t.Errorf("returnErr = %#x, want 0", e.ct.returnErr)
	}
	if len(e.s.buffers) != 1 {
		t.Fatalf("S buffers = %d, want 1", len(e.s.buffers))
	}
	var size uint64
	for _, b := range e.s.buffers {
		size = b.size
	}
	if size != 8 {
		t.Errorf("buffer size = %d, want 8", size)
	}
	if got := size + e.s.space.FreeBytes(); got != 64<<10 {
		t.Errorf("buffer size + free bytes = %d, want %d", got, 64<<10)
	}
}

func TestCallWriteFault(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.s.mem = faultMemory{}
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errFAULT)
}

func TestCallNoSpace(t *testing.T) {
	e := newPair(t)
	before := e.counts()
	e.call(0, make([]byte, (64<<10)+8))
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errNOSPC)
}

func TestCallFrozen(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.s.frozen = true
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.d.lock()
	syncRecv := e.s.syncRecv
	e.d.unlock()
	if !syncRecv {
		t.Errorf("syncRecv = false, want true after a sync call to a frozen process")
	}
	e.checkFailed(t, e.ct, before, linux.BR_FROZEN_REPLY, 0)

	// A one-way call is queued, and the sender gets the pending state.
	g := newPair(t)
	g.d.lock()
	g.s.frozen = true
	g.d.unlock()
	g.call(linux.TF_ONE_WAY, []byte("data"))
	g.d.lock()
	defer g.d.unlock()
	if !g.s.asyncRecv {
		t.Errorf("asyncRecv = false, want true after a one-way call to a frozen process")
	}
	if countKind(&g.s.todo, workTxn) != 1 {
		t.Errorf("S todo workTxn items = %d, want 1", countKind(&g.s.todo, workTxn))
	}
	w, ok := findKind(&g.ct.todo, workComplete)
	if !ok || w.code != linux.BR_TRANSACTION_PENDING_FROZEN {
		t.Errorf("complete = %+v, %v; want code %#x", w, ok, linux.BR_TRANSACTION_PENDING_FROZEN)
	}
}

func TestCallDeadProc(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.s.dead = true
	e.d.unlock()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_DEAD_REPLY, 0)
}

func TestCallWakesWaiter(t *testing.T) {
	e := newPair(t)
	e.st.BeginRead()
	ch := e.st.PrepareWait()
	if ch == nil {
		t.Fatalf("PrepareWait() = nil, want the wake channel of the idle thread")
	}
	e.call(0, []byte("data"))
	e.d.lock()
	inThread := countKind(&e.st.todo, workTxn)
	inProc := len(queueWork(&e.s.todo))
	e.d.unlock()
	if inThread != 1 || inProc != 0 {
		t.Errorf("waiting thread workTxn = %d, S todo = %d, want 1 and 0", inThread, inProc)
	}
	if !tokenWaiting(ch) {
		t.Errorf("wake channel has no token, want one")
	}

	// Without a waiting thread, the work goes to the process queue, and Notify runs.
	f := newPair(t)
	notified := 0
	f.d.lock()
	f.s.opt.Notify = func() { notified++ }
	f.d.unlock()
	f.call(0, []byte("data"))
	f.d.lock()
	inProc = len(queueWork(&f.s.todo))
	f.d.unlock()
	if inProc != 1 || notified != 1 {
		t.Errorf("S todo = %d, Notify runs = %d, want 1 and 1", inProc, notified)
	}
}

func TestCallQueuesWork(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("data"))
	e.d.lock()
	defer e.d.unlock()
	if e.ct.returnErr != 0 {
		t.Errorf("returnErr = %#x, want 0", e.ct.returnErr)
	}
	if e.ct.stack == nil {
		t.Errorf("C stack is nil, want the call")
	}
	if len(queueWork(&e.s.todo)) != 1 || countKind(&e.s.todo, workTxn) != 1 {
		t.Errorf("S todo = %+v, want one workTxn", queueWork(&e.s.todo))
	}
	if len(queueWork(&e.ct.todo)) != 1 || countKind(&e.ct.todo, workComplete) != 1 {
		t.Errorf("C todo = %+v, want one deferred workComplete", queueWork(&e.ct.todo))
	}
	if e.ct.processTodo {
		t.Errorf("C processTodo = true, want false for a deferred complete")
	}
}

func TestOneWayComplete(t *testing.T) {
	// The sender of a one-way call gets its complete at once.
	e := newPair(t)
	e.call(linux.TF_ONE_WAY, []byte("data"))
	e.d.lock()
	defer e.d.unlock()
	checkReadyLocked(t, e.ct)
	w, ok := findKind(&e.ct.todo, workComplete)
	if !ok || w.code != linux.BR_TRANSACTION_COMPLETE {
		t.Errorf("complete = %+v, %v; want BR_TRANSACTION_COMPLETE", w, ok)
	}
}

func TestOneWayChain(t *testing.T) {
	e := newPair(t)
	// Four one-way calls to one node. Code 1 is queued, and codes 2 to 4 wait.
	for code := uint32(1); code <= 4; code++ {
		e.ct.Transact(&TxnInput{Code: code, Flags: linux.TF_ONE_WAY, Data: []byte("x")})
	}
	e.checkChain(t, []uint32{1}, []uint32{2, 3, 4}, true)

	// The glue reads code 1 and releases its buffer. Code 2 moves to the process queue.
	e.releaseHead(t)
	e.checkChain(t, []uint32{2}, []uint32{3, 4}, true)

	// A fifth call waits behind the others.
	e.ct.Transact(&TxnInput{Code: 5, Flags: linux.TF_ONE_WAY, Data: []byte("x")})
	e.checkChain(t, []uint32{2}, []uint32{3, 4, 5}, true)

	e.releaseHead(t) // releases code 2
	e.checkChain(t, []uint32{3}, []uint32{4, 5}, true)
	e.releaseHead(t) // releases code 3
	e.checkChain(t, []uint32{4}, []uint32{5}, true)
	// Code 5 moves now and is the active call, so hasAsync stays true.
	e.releaseHead(t) // releases code 4
	e.checkChain(t, []uint32{5}, nil, true)
	e.releaseHead(t) // releases code 5, and no call is left
	e.checkChain(t, nil, nil, false)
}

func TestOneWayOrder(t *testing.T) {
	e := newPair(t)
	e.call(linux.TF_ONE_WAY, make([]byte, 3))
	e.call(linux.TF_ONE_WAY, make([]byte, 6))
	e.d.lock()
	defer e.d.unlock()
	if len(queueWork(&e.s.todo)) != 1 {
		t.Fatalf("S todo = %d items, want 1", len(queueWork(&e.s.todo)))
	}
	first, ok := findKind(&e.s.todo, workTxn)
	if !ok || first.txn.buf.dataSize != 3 {
		t.Errorf("first queued call = %+v, want the 3 byte call", first)
	}
	n := e.d.mgr
	if !n.hasAsync {
		t.Errorf("hasAsync = false, want true after a one-way call")
	}
	if len(n.asyncTodo) != 1 || n.asyncTodo[0].txn.buf.dataSize != 6 {
		t.Errorf("asyncTodo = %+v, want the 6 byte call", n.asyncTodo)
	}
	if e.s.outstanding != 2 {
		t.Errorf("S outstanding = %d, want 2", e.s.outstanding)
	}
}

func TestOneWayFull(t *testing.T) {
	e := newPair(t)
	// The async quota is 32 KiB. The first 20000 byte call fits. The second does not.
	e.call(linux.TF_ONE_WAY, make([]byte, 20000))
	e.d.lock()
	if e.ct.returnErr != 0 {
		t.Errorf("first one-way returnErr = %#x, want 0", e.ct.returnErr)
	}
	e.d.unlock()
	before := e.counts()
	e.call(linux.TF_ONE_WAY, make([]byte, 20000))
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errNOSPC)
}

// TestPendingTxnCap verifies that a target refuses the call past maxPendingTxns
// buffers. The 4 MiB space and its async quota alone would take 262144 one-way calls
// of 8 bytes, so the cap refuses first. The calls alternate between one-way calls
// from one thread and sync calls from a new thread, so both kinds count.
func TestPendingTxnCap(t *testing.T) {
	const size = 4 << 20
	e := newPairSize(t, size)
	accepted := 0
	var refused *Thread
	for i := 0; ; i++ {
		th, flags := e.ct, uint32(linux.TF_ONE_WAY)
		if i%2 == 1 {
			th, flags = e.c.Thread(int32(1000+i)), 0
		}
		th.Transact(&TxnInput{Code: 7, Flags: flags})
		if th.WriteStopped() {
			refused = th
			break
		}
		accepted++
		if accepted > maxPendingTxns {
			t.Fatalf("accepted %d calls, want at most %d", accepted, maxPendingTxns)
		}
	}
	if accepted != maxPendingTxns {
		t.Errorf("accepted %d calls, want %d", accepted, maxPendingTxns)
	}
	if ext := refused.TakeExtendedError(); ext.Command != linux.BR_FAILED_REPLY || ext.Param != -errNOSPC {
		t.Errorf("extended error = %+v, want BR_FAILED_REPLY with Param %d", ext, -errNOSPC)
	}

	e.d.lock()
	defer e.d.unlock()
	if n := len(e.s.buffers); n != maxPendingTxns {
		t.Errorf("S buffers = %d, want %d", n, maxPendingTxns)
	}
	// The space still has room, so the byte accounting did not refuse first.
	if free := e.s.space.FreeAsync(); free < size/4 {
		t.Errorf("free async quota = %d after the cap, want at least %d", free, size/4)
	}
	if free := e.s.space.FreeBytes(); free < size/4 {
		t.Errorf("free bytes = %d after the cap, want at least %d", free, size/4)
	}
}

func TestOneWayLabel(t *testing.T) {
	// A one-way call to a node with txnSecCtx also gets the label.
	e := newPair(t)
	e.d.lock()
	e.d.mgr.txnSecCtx = true
	e.d.unlock()
	e.call(linux.TF_ONE_WAY, []byte("hi"))

	e.d.lock()
	defer e.d.unlock()
	if len(e.s.buffers) != 1 {
		t.Fatalf("S buffers = %d, want 1", len(e.s.buffers))
	}
	var off uint64
	var b *buffer
	for o, bb := range e.s.buffers {
		off, b = o, bb
	}
	if !b.hasSec || b.secOff != off+8 {
		t.Errorf("label at %d (hasSec %v), want %d", b.secOff, b.hasSec, off+8)
	}
	if b.size != 24 {
		t.Errorf("buffer size = %d, want 24", b.size)
	}
	label := make([]byte, len(SecLabel)+1)
	if err := e.smem.ReadAt(b.secOff, label); err != nil || string(label) != SecLabel+"\x00" {
		t.Errorf("label = %q, %v; want %q", label, err, SecLabel+"\x00")
	}
}

func TestNestedCallback(t *testing.T) {
	e := newPair(t)
	cn := e.ownerNode(e.c, 0x9000, 0x9100)
	h := e.refTo(t, e.s, cn, true).handle
	e.call(0, []byte("outer"))
	x1 := e.deliverCall(t)

	// S calls back into C. The call must target thread 2 of C, which waits for x1.
	e.st.Transact(&TxnInput{Handle: h, Code: 9, Data: []byte("inner")})

	e.d.lock()
	defer e.d.unlock()
	w, ok := findKind(&e.ct.todo, workTxn)
	if !ok {
		t.Fatalf("thread 2 of C has no workTxn, want the nested call")
	}
	if w.txn.from != e.st || w.txn.fromParent != x1 {
		t.Errorf("nested call from = %p, fromParent = %p; want S thread and x1", w.txn.from, w.txn.fromParent)
	}
	if len(queueWork(&e.c.todo)) != 0 {
		t.Errorf("C process todo = %d items, want 0", len(queueWork(&e.c.todo)))
	}
	if e.st.stack == nil || e.st.stack.fromParent != x1 {
		t.Errorf("S stack does not hold the nested call above x1")
	}
}

func TestBufferContents(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.d.mgr.txnSecCtx = true
	e.d.unlock()
	e.call(0, []byte("hello"))

	e.d.lock()
	defer e.d.unlock()
	if len(e.s.buffers) != 1 {
		t.Fatalf("S buffers = %d, want 1", len(e.s.buffers))
	}
	var off uint64
	var b *buffer
	for o, bb := range e.s.buffers {
		off, b = o, bb
	}
	if !b.hasSec || b.secOff != off+8 {
		t.Errorf("label at %d (hasSec %v), want %d", b.secOff, b.hasSec, off+8)
	}
	if b.size != 24 {
		t.Errorf("buffer size = %d, want 24", b.size)
	}
	data := make([]byte, 5)
	if err := e.smem.ReadAt(off, data); err != nil || string(data) != "hello" {
		t.Errorf("data = %q, %v; want \"hello\"", data, err)
	}
	label := make([]byte, len(SecLabel)+1)
	if err := e.smem.ReadAt(b.secOff, label); err != nil || string(label) != SecLabel+"\x00" {
		t.Errorf("label = %q, %v; want %q", label, err, SecLabel+"\x00")
	}
}

func TestUnmapped(t *testing.T) {
	e := newPair(t)
	e.s.ClearBase()
	before := e.counts()
	e.call(0, []byte("data"))
	e.checkFailed(t, e.ct, before, linux.BR_DEAD_REPLY, -errSRCH)
}

func TestReplyQueuesWork(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	x := e.deliverCall(t)
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})

	e.d.lock()
	defer e.d.unlock()
	w, ok := findKind(&e.ct.todo, workTxn)
	if !ok || !w.txn.isReply {
		t.Fatalf("C todo has no reply workTxn: %+v", queueWork(&e.ct.todo))
	}
	if w.txn.toProc != e.c {
		t.Errorf("reply toProc = %p, want C %p", w.txn.toProc, e.c)
	}
	if !e.ct.processTodo {
		t.Errorf("C processTodo = false, want true")
	}
	if e.ct.stack != nil {
		t.Errorf("C stack is not nil after the reply")
	}
	if e.st.stack != nil {
		t.Errorf("S stack is not nil after the reply")
	}
	c, ok := findKind(&e.st.todo, workComplete)
	if !ok || c.code != linux.BR_TRANSACTION_COMPLETE || !e.st.processTodo {
		t.Errorf("S todo has no ready workComplete: %+v, processTodo %v", c, e.st.processTodo)
	}
	if x.from != nil {
		t.Errorf("old call from = %p, want nil after the reply", x.from)
	}
	if x.toProc != nil || x.buf != nil {
		t.Errorf("old call still holds toProc %p or buf %p", x.toProc, x.buf)
	}
	if e.s.outstanding != 0 {
		t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
	}
	// The queued reply counts for C, because C is the process that receives it.
	if e.c.outstanding != 1 {
		t.Errorf("C outstanding = %d, want 1", e.c.outstanding)
	}
}

func TestReplyWrongThread(t *testing.T) {
	e := newPair(t)
	other := e.s.Thread(3)
	e.d.lock()
	x := &txn{d: e.d, toThread: other}
	e.st.stack = x
	e.d.unlock()
	before := e.counts()
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})
	e.checkFailed(t, e.st, before, linux.BR_FAILED_REPLY, -errPROTO)
	e.d.lock()
	defer e.d.unlock()
	if e.st.stack != x {
		t.Errorf("S stack changed; want it to stay at the call that another thread owns")
	}
}

func TestReplyDeadCaller(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	x := e.deliverCall(t)
	e.d.lock()
	x.from = nil
	e.d.unlock()
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})

	e.d.lock()
	defer e.d.unlock()
	if e.st.returnErr != linux.BR_TRANSACTION_COMPLETE {
		t.Errorf("S returnErr = %#x, want BR_TRANSACTION_COMPLETE", e.st.returnErr)
	}
	if len(queueWork(&e.st.todo)) != 1 || queueWork(&e.st.todo)[0].kind != workReturnError {
		t.Errorf("S todo = %+v, want only the return error", queueWork(&e.st.todo))
	}
	checkReadyLocked(t, e.st)
	if e.st.replyErr != 0 || e.ct.replyErr != 0 {
		t.Errorf("replyErr S = %#x, C = %#x, want 0 and 0", e.st.replyErr, e.ct.replyErr)
	}
	if e.st.stack != nil {
		t.Errorf("S stack is not nil")
	}
	if e.st.extErr.Command != linux.BR_DEAD_REPLY || e.st.extErr.Param != 0 {
		t.Errorf("extErr = %+v, want BR_DEAD_REPLY with Param 0", e.st.extErr)
	}
	checkFreedLocked(t, x, e.s)
}

func TestReplyFailsCaller(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	x := e.deliverCall(t)
	// The old call owns one file. The failed reply must release it once.
	f := &fakeFile{}
	e.d.lock()
	x.files = []FileFix{{Off: 0, File: f}}
	e.d.unlock()
	// The caller buffer holds 64 KiB, so this reply does not fit.
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: make([]byte, (64<<10)+8)})

	if f.releases != 1 {
		t.Errorf("file released %d times, want 1", f.releases)
	}
	e.d.lock()
	defer e.d.unlock()
	if e.st.returnErr != linux.BR_TRANSACTION_COMPLETE {
		t.Errorf("S returnErr = %#x, want BR_TRANSACTION_COMPLETE", e.st.returnErr)
	}
	checkReadyLocked(t, e.st)
	if e.ct.replyErr != linux.BR_FAILED_REPLY {
		t.Errorf("C replyErr = %#x, want BR_FAILED_REPLY", e.ct.replyErr)
	}
	if n := countKind(&e.ct.todo, workReplyError); n != 1 {
		t.Errorf("C workReplyError items = %d, want 1", n)
	}
	checkReadyLocked(t, e.ct)
	if e.ct.stack != nil {
		t.Errorf("C stack is not nil after the failed reply")
	}
	checkFreedLocked(t, x, e.s)
}

func TestReplyOneWayFlag(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	e.deliverCall(t)
	e.d.lock()
	before := e.c.space.FreeAsync()
	e.d.unlock()
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Flags: linux.TF_ONE_WAY, Data: []byte("answer")})

	e.d.lock()
	defer e.d.unlock()
	if after := e.c.space.FreeAsync(); after != before {
		t.Errorf("C async quota = %d, want %d unchanged", after, before)
	}
	if e.st.returnErr != 0 {
		t.Errorf("S returnErr = %#x, want 0", e.st.returnErr)
	}
	if countKind(&e.ct.todo, workTxn) != 1 {
		t.Errorf("C workTxn items = %d, want 1 for the reply", countKind(&e.ct.todo, workTxn))
	}
}

func TestReplyFrozenCaller(t *testing.T) {
	// A reply to a frozen caller is delivered. Only a call gets BR_FROZEN_REPLY.
	e := newPair(t)
	e.call(0, []byte("ask"))
	e.deliverCall(t)
	e.d.lock()
	e.c.frozen = true
	e.d.unlock()
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})

	e.d.lock()
	defer e.d.unlock()
	if e.st.returnErr != 0 {
		t.Errorf("S returnErr = %#x, want 0", e.st.returnErr)
	}
	if countKind(&e.ct.todo, workTxn) != 1 {
		t.Errorf("C workTxn items = %d, want 1: the reply must reach the frozen caller", countKind(&e.ct.todo, workTxn))
	}
}

func TestReplyCallerStackMismatch(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	e.deliverCall(t)
	// The caller no longer has the call on its stack.
	e.d.lock()
	e.ct.stack = nil
	e.d.unlock()
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})

	e.d.lock()
	defer e.d.unlock()
	if e.st.returnErr != linux.BR_FAILED_REPLY {
		t.Errorf("S returnErr = %#x, want BR_FAILED_REPLY", e.st.returnErr)
	}
	if e.st.extErr.Command != linux.BR_FAILED_REPLY || e.st.extErr.Param != -errPROTO {
		t.Errorf("extErr = %+v, want BR_FAILED_REPLY with Param %d", e.st.extErr, -errPROTO)
	}
	if n := countKind(&e.ct.todo, workTxn); n != 0 {
		t.Errorf("C workTxn items = %d, want 0: the reply must not reach the caller", n)
	}
}

// TestReplyCallerStackMismatchKeepsCall verifies that a reply that fails the caller
// condition leaves the served call on the stack of the replying thread.
func TestReplyCallerStackMismatchKeepsCall(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	e.deliverCall(t)
	e.d.lock()
	served := e.st.stack
	e.ct.stack = nil
	e.d.unlock()
	if served == nil {
		t.Fatal("S has no served call after the delivery")
	}
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("answer")})
	e.d.lock()
	defer e.d.unlock()
	if e.st.stack != served {
		t.Errorf("S stack = %p, want the served call %p: a failed reply must not pop it", e.st.stack, served)
	}
}

func TestNestedReplyStack(t *testing.T) {
	e := newPair(t)
	cn := e.ownerNode(e.c, 0x9000, 0x9100)
	h := e.refTo(t, e.s, cn, true).handle
	e.call(0, []byte("outer"))
	x1 := e.deliverCall(t) // S thread takes x1

	// S calls C. The call goes to thread 2 of C, which waits for x1.
	e.st.Transact(&TxnInput{Handle: h, Code: 9, Data: []byte("inner")})

	// Thread 2 of C takes the nested call, as the read of the glue does.
	e.d.lock()
	x2 := takeTxnLocked(&e.ct.todo)
	if x2 == nil {
		e.d.unlock()
		t.Fatalf("C thread 2 has no nested call")
	}
	x2.toThread = e.ct
	x2.toParent = e.ct.stack
	e.ct.stack = x2
	x2.buf.allowFree = true
	e.d.unlock()

	// Thread 2 of C replies to the nested call. S must keep its own call x1.
	e.ct.Transact(&TxnInput{Reply: true, Code: 9, Data: []byte("back")})

	e.d.lock()
	defer e.d.unlock()
	if e.st.stack != x1 {
		t.Errorf("S stack = %p, want x1 = %p after the reply", e.st.stack, x1)
	}
	if e.ct.stack != x1 {
		t.Errorf("C stack = %p, want x1 = %p after the reply", e.ct.stack, x1)
	}
}

func TestFailTransact(t *testing.T) {
	// The call form: the glue fails before any reply.
	e := newPair(t)
	before := e.counts()
	e.ct.FailTransact(false, linux.BR_FAILED_REPLY, errBADF)
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errBADF)

	// The reply form: the caller of the call gets the replyErr.
	f := newPair(t)
	f.call(0, []byte("ask"))
	x := f.deliverCall(t)
	f.st.FailTransact(true, linux.BR_FAILED_REPLY, errFAULT)
	f.d.lock()
	if f.st.returnErr != linux.BR_TRANSACTION_COMPLETE {
		t.Errorf("S returnErr = %#x, want BR_TRANSACTION_COMPLETE", f.st.returnErr)
	}
	checkReadyLocked(t, f.st)
	if f.ct.replyErr != linux.BR_FAILED_REPLY {
		t.Errorf("C replyErr = %#x, want BR_FAILED_REPLY", f.ct.replyErr)
	}
	checkReadyLocked(t, f.ct)
	if f.st.extErr.Command != linux.BR_FAILED_REPLY || f.st.extErr.Param != -errFAULT {
		t.Errorf("extErr = %+v, want BR_FAILED_REPLY with Param %d", f.st.extErr, -errFAULT)
	}
	if f.ct.stack != nil {
		t.Errorf("C stack is not nil after the failed reply")
	}
	checkFreedLocked(t, x, f.s)
	f.d.unlock()

	// The caller of the call is gone. The server gets BR_TRANSACTION_COMPLETE,
	// and the extended error holds BR_DEAD_REPLY, whatever the glue passed.
	g := newPair(t)
	g.call(0, []byte("ask"))
	y := g.deliverCall(t)
	g.d.lock()
	y.from = nil
	g.d.unlock()
	g.st.FailTransact(true, linux.BR_FAILED_REPLY, errFAULT)
	g.d.lock()
	if g.st.returnErr != linux.BR_TRANSACTION_COMPLETE {
		t.Errorf("R4: S returnErr = %#x, want BR_TRANSACTION_COMPLETE", g.st.returnErr)
	}
	if g.st.extErr.Command != linux.BR_DEAD_REPLY || g.st.extErr.Param != 0 {
		t.Errorf("R4: extErr = %+v, want BR_DEAD_REPLY with Param 0", g.st.extErr)
	}
	checkReadyLocked(t, g.st)
	checkFreedLocked(t, y, g.s)
	g.d.unlock()

	// The caller's stack holds another transaction. The server gets
	// BR_FAILED_REPLY with -71, and the caller gets no error.
	h := newPair(t)
	h.call(0, []byte("ask"))
	h.deliverCall(t)
	h.d.lock()
	h.ct.stack = nil
	h.d.unlock()
	h.st.FailTransact(true, linux.BR_DEAD_REPLY, errBADF)
	h.d.lock()
	if h.st.returnErr != linux.BR_FAILED_REPLY {
		t.Errorf("R5: S returnErr = %#x, want BR_FAILED_REPLY", h.st.returnErr)
	}
	if h.st.extErr.Command != linux.BR_FAILED_REPLY || h.st.extErr.Param != -errPROTO {
		t.Errorf("R5: extErr = %+v, want BR_FAILED_REPLY with Param %d", h.st.extErr, -errPROTO)
	}
	checkReadyLocked(t, h.st)
	if n := countKind(&h.ct.todo, workReplyError); n != 0 {
		t.Errorf("R5: C workReplyError items = %d, want 0", n)
	}
	h.d.unlock()
}

func TestCallExtErrReset(t *testing.T) {
	// A good call after a failed one leaves a clean extended error.
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 99, Code: 7})
	e.d.lock()
	failedID := e.ct.extErr.ID
	e.d.unlock()
	e.call(0, []byte("data"))

	e.d.lock()
	defer e.d.unlock()
	ext := e.ct.extErr
	if ext.Command != linux.BR_OK || ext.Param != 0 {
		t.Errorf("extErr = %+v, want BR_OK with Param 0", ext)
	}
	if ext.ID != uint32(e.d.nextID) || ext.ID == failedID {
		t.Errorf("extErr ID = %d, want the new ID %d, not %d", ext.ID, e.d.nextID, failedID)
	}
}

func TestFilesReleased(t *testing.T) {
	// A failed call releases each file once and clears the map.
	e := newPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	in := &TxnInput{Handle: 99, Code: 7, Files: map[uint64][]File{0: {nil}, 8: {f1, f2}}}
	e.ct.Transact(in)
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("failed call released files %d and %d times, want 1 and 1", f1.releases, f2.releases)
	}
	if in.Files != nil {
		t.Errorf("in.Files = %v after a failed call, want nil", in.Files)
	}

	// A call without objects that succeeds releases each file once too.
	g := newPair(t)
	g1, g2 := &fakeFile{}, &fakeFile{}
	in2 := &TxnInput{Handle: 0, Code: 7, Files: map[uint64][]File{0: {nil}, 8: {g1, g2}}}
	g.ct.Transact(in2)
	if g1.releases != 1 || g2.releases != 1 {
		t.Errorf("successful call released files %d and %d times, want 1 and 1", g1.releases, g2.releases)
	}
	if in2.Files != nil {
		t.Errorf("in.Files = %v after a successful call, want nil", in2.Files)
	}
}

func TestFilesReleasedUnlocked(t *testing.T) {
	// Release runs after the lock is free (rule L4), so a Release that takes the
	// lock must not deadlock. Each call must finish.
	e := newPair(t)
	bad := &fakeFile{onRelease: func() { e.d.lock(); e.d.unlock() }}
	callWithin(t, "failed call", func() {
		e.ct.Transact(&TxnInput{Handle: 99, Code: 7, Files: map[uint64][]File{0: {bad}}})
	})
	good := &fakeFile{onRelease: func() { e.d.lock(); e.d.unlock() }}
	callWithin(t, "good call", func() {
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Files: map[uint64][]File{0: {good}}})
	})
	if bad.releases != 1 || good.releases != 1 {
		t.Errorf("files released %d and %d times, want 1 and 1", bad.releases, good.releases)
	}
}

func TestBufferReleaseHeld(t *testing.T) {
	// The buffer holds every kind of held entry. Each count drops once. FreeBuffer
	// returns the numbers of a delivered buffer. A failed buffer returns none.
	for _, delivered := range []bool{true, false} {
		releaseHeldBuffer(t, delivered)
	}
}

// releaseHeldBuffer releases one buffer of TestBufferReleaseHeld, and it verifies the
// counts after the release. FreeBuffer releases a delivered buffer. The other buffer
// ends as after a failed delivery.
func releaseHeldBuffer(t *testing.T, delivered bool) {
	t.Helper()
	e := newPair(t)
	// hn is a node of C with two counts of each kind. S holds two strong and two
	// weak references to rn, another node of C.
	hn := e.ownerNode(e.c, 0x9000, 0x9100)
	rn := e.ownerNode(e.c, 0xa000, 0xa100)
	r := e.refTo(t, e.s, rn, true)
	e.refTo(t, e.s, rn, true)
	e.refTo(t, e.s, rn, false)
	e.refTo(t, e.s, rn, false)

	e.d.lock()
	hn.localStrong, hn.localWeak = 2, 2
	off, err := e.s.space.Alloc(64, false)
	if err != nil {
		e.d.unlock()
		t.Fatalf("Alloc() error = %v, want nil", err)
	}
	// Two descriptor numbers at fixed offsets of the buffer.
	copy(e.smem[off+8:], []byte{5, 0, 0, 0})
	copy(e.smem[off+12:], []byte{7, 0, 0, 0})
	b := &buffer{off: off, size: 64, allowFree: delivered, held: []held{
		{kind: heldNode, n: hn, strong: true},
		{kind: heldNode, n: hn, strong: false},
		{kind: heldRef, handle: r.handle, strong: true},
		{kind: heldRef, handle: r.handle, strong: false},
		{kind: heldFDArray, off: off + 8, num: 2},
		// The offset lies outside the memory, so its read fails and FreeBuffer skips it.
		{kind: heldFDArray, off: 1 << 40, num: 1},
	}}
	e.s.buffers[off] = b
	e.d.unlock()

	var nums []int32
	if delivered {
		nums = e.s.FreeBuffer(0x10000 + off)
	} else {
		// A failed delivery releases the buffer without reading the numbers.
		e.d.lock()
		e.s.releaseBufferLocked(b)
		e.d.unlock()
	}

	e.d.lock()
	if hn.localStrong != 1 || hn.localWeak != 1 {
		t.Errorf("delivered %v: node counts = strong %d, weak %d; want 1 and 1", delivered, hn.localStrong, hn.localWeak)
	}
	if r.strong != 1 || r.weak != 1 {
		t.Errorf("delivered %v: reference counts = strong %d, weak %d; want 1 and 1", delivered, r.strong, r.weak)
	}
	if delivered {
		if !slices.Equal(nums, []int32{5, 7}) {
			t.Errorf("numbers = %v, want [5 7]", nums)
		}
	} else if len(nums) != 0 {
		t.Errorf("numbers = %v, want none for an undelivered buffer", nums)
	}
	if _, ok := e.s.buffers[off]; ok {
		t.Errorf("delivered %v: buffer is still in the map", delivered)
	}
	if got := e.s.space.FreeBytes(); got != 64<<10 {
		t.Errorf("delivered %v: free bytes = %d, want %d", delivered, got, 64<<10)
	}
	e.d.unlock()
}

func TestSendFailedReplyChain(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	defer e.d.unlock()
	outer := &txn{d: e.d, from: e.ct}
	e.ct.stack = outer
	// The caller of inner is gone, so the error goes to the next caller.
	inner := &txn{d: e.d, fromParent: outer}
	inner.sendFailedReplyLocked(linux.BR_FAILED_REPLY)
	if e.ct.replyErr != linux.BR_FAILED_REPLY {
		t.Errorf("C replyErr = %#x, want BR_FAILED_REPLY", e.ct.replyErr)
	}
	if n := countKind(&e.ct.todo, workReplyError); n != 1 {
		t.Errorf("C workReplyError items = %d, want 1", n)
	}
	checkReadyLocked(t, e.ct)
	if e.ct.stack != nil {
		t.Errorf("C stack is not nil")
	}
	if outer.from != nil {
		t.Errorf("outer.from is not cleared")
	}
}

func TestSendFailedReplyKeepsFirstError(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	defer e.d.unlock()
	outer := &txn{d: e.d, from: e.ct}
	e.ct.stack = outer
	e.ct.replyErr = linux.BR_DEAD_REPLY
	inner := &txn{d: e.d, fromParent: outer}
	inner.sendFailedReplyLocked(linux.BR_FAILED_REPLY)
	if e.ct.replyErr != linux.BR_DEAD_REPLY {
		t.Errorf("C replyErr = %#x, want the first error BR_DEAD_REPLY", e.ct.replyErr)
	}
	if n := countKind(&e.ct.todo, workReplyError); n != 0 {
		t.Errorf("C workReplyError items = %d, want 0", n)
	}
	if e.ct.stack != nil {
		t.Errorf("C stack is not nil")
	}
}

func TestOutstanding(t *testing.T) {
	e := newPair(t)
	e.call(linux.TF_ONE_WAY, []byte("data"))
	e.d.lock()
	defer e.d.unlock()
	if e.s.outstanding != 1 {
		t.Fatalf("S outstanding after submit = %d, want 1", e.s.outstanding)
	}
	x := takeTxnLocked(&e.s.todo)
	if x == nil {
		t.Fatalf("S todo has no transaction")
	}
	x.freeLocked()
	if e.s.outstanding != 0 {
		t.Errorf("S outstanding after freeLocked = %d, want 0", e.s.outstanding)
	}
	x.freeLocked()
	if e.s.outstanding != 0 {
		t.Errorf("S outstanding after a second freeLocked = %d, want 0", e.s.outstanding)
	}
}

func TestBufferOffsetsAligned(t *testing.T) {
	d := NewDomain()
	d.lock()
	defer d.unlock()
	mem := make(byteMemory, 64)
	in := &TxnInput{Data: []byte("hello"), Offsets: []uint64{0x11, 0x22}}
	if err := writeAreasLocked(mem, &buffer{off: 0}, in); err != nil {
		t.Fatalf("writeAreasLocked() error = %v, want nil", err)
	}
	// The data takes 5 bytes, and the offsets start at the next multiple of 8.
	if string(mem[:5]) != "hello" {
		t.Errorf("data = %q, want \"hello\"", mem[:5])
	}
	if mem[5] != 0 || mem[6] != 0 || mem[7] != 0 {
		t.Errorf("padding after the data = %v, want zeros", mem[5:8])
	}
	if got := binary.LittleEndian.Uint64(mem[8:]); got != 0x11 {
		t.Errorf("first offset = %#x, want 0x11", got)
	}
	if got := binary.LittleEndian.Uint64(mem[16:]); got != 0x22 {
		t.Errorf("second offset = %#x, want 0x22", got)
	}
}
