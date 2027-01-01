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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// relLocked runs f with the lock of the domain of e held. f must not call an
// exported function.
func relLocked(e *pair, f func()) {
	e.d.lock()
	defer e.d.unlock()
	f()
}

// relExtErr returns the extended error of th. It takes the lock.
func relExtErr(e *pair, th *Thread) ExtendedError {
	e.d.lock()
	defer e.d.unlock()
	return th.extErr
}

// relAck sends the two acknowledgements of the node at ptr to the thread th.
func relAck(t *testing.T, th *Thread, ptr, cookie uint64) {
	t.Helper()
	doCommand(t, th, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: ptr, Cookie: cookie})
	doCommand(t, th, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: ptr, Cookie: cookie})
}

// relCheckNode checks the pointer and the cookie of each node command in rs.
func relCheckNode(t *testing.T, rs []ret, ptr, cookie uint64) {
	t.Helper()
	for _, r := range rs {
		if r.ptr != ptr || r.cookie != cookie {
			t.Errorf("command %#x has ptr %#x and cookie %#x, want %#x and %#x",
				r.code, r.ptr, r.cookie, ptr, cookie)
		}
	}
}

// relCheckCookie checks the cookie of each death command in rs.
func relCheckCookie(t *testing.T, rs []ret, cookie uint64) {
	t.Helper()
	for _, r := range rs {
		if r.cookie != cookie {
			t.Errorf("command %#x has cookie %#x, want %#x", r.code, r.cookie, cookie)
		}
	}
}

// relShareServerNode makes S reply with a BINDER object of its node (ptr 0x9100,
// cookie 0x9200). C gets a handle to that node, and the reply buffer of C holds
// one strong count of it. S acknowledges the node work. It returns the handle
// of C and the user address of the reply buffer in C.
func relShareServerNode(t *testing.T, e *pair) (uint32, uint64) {
	t.Helper()
	_ = e.ownerNode(e.s, 0x9100, 0x9200)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("ask")})
	asked := readRets(t, e.st)
	wantCodes(t, asked, linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{
		Reply:   true,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x9100, 0x9200),
		Offsets: []uint64{0},
	})
	e.s.FreeBuffer(asked[0].td.Buffer)
	wantCodes(t, readRets(t, e.st), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)
	relAck(t, e.st, 0x9100, 0x9200)
	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	var sNode *node
	relLocked(e, func() { sNode = e.s.nodes[0x9100] })
	return e.handleOf(t, e.c, sNode), rs[1].td.Buffer
}

// relOneWayNode makes C send a one-way call with a BINDER object of its node
// (ptr 0x7000, cookie 0x8000) to the context manager S. S gets a handle to that
// node, and the buffer of the call holds one strong count of it.
func relOneWayNode(e *pair, code uint32) {
	e.ct.Transact(&TxnInput{
		Handle:  0,
		Code:    code,
		Flags:   linux.TF_ONE_WAY,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000),
		Offsets: []uint64{0},
	})
}

// relBufferCounts returns the number of buffers of p and the free bytes of its
// space. It expects the lock.
func relBufferCounts(p *Proc) (int, uint64) {
	return len(p.buffers), p.space.FreeBytes()
}

// TestCallerGetsDeadReply checks that a caller waiting for a queued call gets a
// dead reply when the server closes.
func TestCallerGetsDeadReply(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("wait"))
	e.s.Close()
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
}

// TestThreadExitDeadReply checks that a caller gets a dead reply when the
// thread of the server that serves its call exits.
func TestThreadExitDeadReply(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("serve"))
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.s.ExitThread(1)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
}

// TestDeathNotice checks one death notice for each client, each with its own cookie.
func TestDeathNotice(t *testing.T) {
	e := newPair(t)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xD1})
	_, dt, _ := e.openThird(t)
	doCommand(t, dt, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	doCommand(t, dt, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xD2})

	e.s.Close()

	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_DEAD_BINDER)
	relCheckCookie(t, rs, 0xD1)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xD1})
	wantCodes(t, readRets(t, e.ct))

	rs = readRets(t, dt)
	wantCodes(t, rs, linux.BR_DEAD_BINDER)
	relCheckCookie(t, rs, 0xD2)
	doCommand(t, dt, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xD2})
	wantCodes(t, readRets(t, dt))
}

// TestDeathOnDeadNode checks that a death request on a dead node gives the notice at once.
func TestDeathOnDeadNode(t *testing.T) {
	e := newPair(t)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	e.s.Close()
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xD5})
	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_DEAD_BINDER)
	relCheckCookie(t, rs, 0xD5)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xD5})
	wantCodes(t, readRets(t, e.ct))
}

// TestDeathClear checks the four orders of a clear request and a death.
func TestDeathClear(t *testing.T) {
	t.Run("clear before death", func(t *testing.T) {
		e := newPair(t)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC1})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC1})
		rs := readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
		relCheckCookie(t, rs, 0xC1)
		e.s.Close()
		wantCodes(t, readRets(t, e.ct))
	})

	t.Run("clear while the notice is queued", func(t *testing.T) {
		e := newPair(t)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC2})
		e.s.Close()
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC2})
		rs := readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_DEAD_BINDER)
		relCheckCookie(t, rs, 0xC2)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xC2})
		rs = readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
		relCheckCookie(t, rs, 0xC2)
	})

	t.Run("clear after the notice was read", func(t *testing.T) {
		e := newPair(t)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC3})
		e.s.Close()
		wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_BINDER)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC3})
		wantCodes(t, readRets(t, e.ct))
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xC3})
		rs := readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
		relCheckCookie(t, rs, 0xC3)
	})

	t.Run("clear after BC_DEAD_BINDER_DONE", func(t *testing.T) {
		e := newPair(t)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC4})
		e.s.Close()
		wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_BINDER)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xC4})
		wantCodes(t, readRets(t, e.ct))
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xC4})
		rs := readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
		relCheckCookie(t, rs, 0xC4)
	})
}

// TestCloseReleasesFiles checks that the files of queued calls are released once.
func TestCloseReleasesFiles(t *testing.T) {
	e := newFDPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	e.fdCall(0, map[uint64][]File{0: {f1}})
	e.ct.Transact(&TxnInput{
		Handle:  0,
		Code:    8,
		Flags:   linux.TF_ONE_WAY,
		Data:    fdObj(3, 0x44),
		Offsets: []uint64{0},
		Files:   map[uint64][]File{0: {f2}},
	})
	e.s.Close()
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("releases = %d and %d, want 1 and 1", f1.releases, f2.releases)
	}
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
}

// TestManagerReopen checks that a call to handle 0 fails after the manager
// closes, and that a new manager with the same UID works.
func TestManagerReopen(t *testing.T) {
	e := newPair(t)
	e.s.Close()
	e.call(0, []byte("lost"))
	wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_REPLY)

	s2 := e.d.OpenProc(ProcOptions{PID: 500, KUID: 1000})
	if err := s2.SetBuffer(64<<10, make(byteMemory, 64<<10)); err != nil {
		t.Fatalf("SetBuffer() error = %v, want nil", err)
	}
	s2.SetBase(0x40000)
	s2t := s2.Thread(5)
	if err := s2.SetContextManager(1000, 0x5100, 0x6100, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	e.call(0, []byte("again"))
	rs := readRets(t, s2t)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	s2t.Transact(&TxnInput{Reply: true, Data: []byte("ok")})
	wantCodes(t, readRets(t, s2t), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	s2.FreeBuffer(rs[0].td.Buffer)
}

// TestCloseTwice checks that a second Close changes nothing.
func TestCloseTwice(t *testing.T) {
	e := newFDPair(t)
	f := &fakeFile{}
	e.fdCall(0, map[uint64][]File{0: {f}})
	e.s.Close()
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)

	before := snapObjects(e.d, e.c, e.s)
	var procs int
	relLocked(e, func() { procs = len(e.d.procs) })
	e.s.Close()
	if f.releases != 1 {
		t.Errorf("file released %d times, want 1", f.releases)
	}
	wantSnap(t, e.d, before, e.c, e.s)
	relLocked(e, func() {
		if len(e.d.procs) != procs {
			t.Errorf("procs = %d after the second Close, want %d", len(e.d.procs), procs)
		}
	})
	wantCodes(t, readRets(t, e.ct))
}

// TestNestedExit checks a call back into a waiting caller while the server
// thread that made the nested call exits.
func TestNestedExit(t *testing.T) {
	e := newPair(t)
	// C sends a BINDER object of its node. S gets handle 1 for that node.
	e.ct.Transact(&TxnInput{
		Handle:  0,
		Code:    7,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000),
		Offsets: []uint64{0},
	})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)

	// S calls handle 1. The waiting thread of C gets the call.
	e.st.Transact(&TxnInput{Handle: 1, Code: 8, Data: []byte("nest")})
	wantCodes(t, readRets(t, e.ct),
		linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION)

	// The thread of S exits while its nested call waits.
	e.s.ExitThread(1)

	// C replies to the nested call. Its own call gets a dead reply.
	e.ct.Transact(&TxnInput{Reply: true, Data: []byte("back")})
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
	relLocked(e, func() {
		if e.ct.stack != nil {
			t.Errorf("C stack = %p, want nil", e.ct.stack)
		}
	})
}

// TestThreadExitQueued checks a call and a one-way call that wait in the todo
// of a thread that exits.
func TestThreadExitQueued(t *testing.T) {
	t.Run("call", func(t *testing.T) {
		e := newPair(t)
		e.st.PrepareWait()
		e.call(0, []byte("queued"))
		relLocked(e, func() {
			if n := countKind(&e.st.todo, workTxn); n != 1 {
				t.Fatalf("thread todo has %d calls, want 1", n)
			}
		})
		e.s.ExitThread(1)
		wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
		relLocked(e, func() {
			if e.s.outstanding != 0 {
				t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
			}
			if n, free := relBufferCounts(e.s); n != 0 || free != 64<<10 {
				t.Errorf("S buffers = %d and free = %d, want 0 and %d", n, free, 64<<10)
			}
		})
	})

	t.Run("one-way call", func(t *testing.T) {
		e := newPair(t)
		e.st.PrepareWait()
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: []byte("one")})
		e.ct.Transact(&TxnInput{Handle: 0, Code: 8, Flags: linux.TF_ONE_WAY, Data: []byte("two")})
		relLocked(e, func() {
			if got := txnCodes(&e.st.todo); len(got) != 1 || got[0] != 7 {
				t.Fatalf("thread todo codes = %v, want [7]", got)
			}
			if got := asyncCodes(e.d.mgr); len(got) != 1 || got[0] != 8 {
				t.Fatalf("asyncTodo codes = %v, want [8]", got)
			}
		})
		e.s.ExitThread(1)
		relLocked(e, func() {
			if got := txnCodes(&e.s.todo); len(got) != 1 || got[0] != 8 {
				t.Errorf("S todo codes = %v, want [8]", got)
			}
			if got := asyncCodes(e.d.mgr); len(got) != 0 {
				t.Errorf("asyncTodo codes = %v, want none", got)
			}
			if n, _ := relBufferCounts(e.s); n != 1 {
				t.Errorf("S buffers = %d, want 1 (the second call)", n)
			}
		})
		// The sender gets two completes and no error.
		wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE)
	})
}

// TestThreadExitNodeWork checks that node work in the todo of an exiting thread
// goes to the owner process, and that another thread of the owner reads it.
func TestThreadExitNodeWork(t *testing.T) {
	e := newPair(t)
	cNode := e.ownerNode(e.c, 0x7000, 0x8000)
	h := e.refTo(t, e.s, cNode, true).handle
	_ = e.ownerNode(e.s, 0x9100, 0x9200)
	s2 := e.s.Thread(4)

	// The thread 1 of S sends a one-way call with a BINDER object of sNode.
	// Its node work for sNode waits in the todo of thread 1.
	e.st.Transact(&TxnInput{
		Handle:  h,
		Code:    9,
		Flags:   linux.TF_ONE_WAY,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x9100, 0x9200),
		Offsets: []uint64{0},
	})
	relLocked(e, func() {
		if _, ok := findKind(&e.st.todo, workNode); !ok {
			t.Fatalf("thread 1 todo has no node work")
		}
	})

	s2.PrepareWait()
	e.s.ExitThread(1)

	rs := readRets(t, s2)
	wantCodes(t, rs, linux.BR_INCREFS, linux.BR_ACQUIRE)
	relCheckNode(t, rs, 0x9100, 0x9200)
}

// TestThreadExitWaiting checks that a waiting thread that exits is not used again.
func TestThreadExitWaiting(t *testing.T) {
	e := newPair(t)
	w := e.s.Thread(4)
	ch := w.PrepareWait()
	relLocked(e, func() {
		if len(e.s.waiting) != 1 {
			t.Fatalf("waiting threads = %d, want 1", len(e.s.waiting))
		}
	})

	e.s.ExitThread(4)
	relLocked(e, func() {
		if len(e.s.waiting) != 0 {
			t.Errorf("waiting threads = %d after the exit, want 0", len(e.s.waiting))
		}
	})
	if !tokenWaiting(ch) {
		t.Errorf("the wake channel of the exited thread has no token, want one")
	}

	// A later call goes to the process queue, not to the dead thread.
	e.call(0, []byte("later"))
	relLocked(e, func() {
		if got := txnCodes(&e.s.todo); len(got) != 1 {
			t.Errorf("S todo codes = %v, want one call", got)
		}
		if !w.todo.empty() || w.processTodo {
			t.Errorf("the exited thread got work")
		}
	})
}

func TestThreadExitPassesSharedWorkWake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		endWait bool
	}{
		{name: "while_waiting"},
		{name: "after_end_wait", endWait: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDomain()
			p := d.OpenProc(ProcOptions{})
			first, second, third := p.Thread(1), p.Thread(2), p.Thread(3)
			firstWake, secondWake, thirdWake := first.PrepareWait(), second.PrepareWait(), third.PrepareWait()
			if firstWake == nil || secondWake == nil || thirdWake == nil {
				t.Fatal("all readers should be waiting before enqueue")
			}

			d.lock()
			p.enqueue(work{kind: workComplete, code: 42})
			d.unlock()
			if !tokenWaiting(firstWake) || len(secondWake) != 0 || len(thirdWake) != 0 {
				t.Fatal("shared work must wake only the oldest waiter")
			}
			if tc.endWait {
				first.EndWait()
			}
			p.ExitThread(1)

			if !tokenWaiting(secondWake) || len(thirdWake) != 0 {
				t.Fatal("exiting the selected reader must wake only the next waiter")
			}
			second.EndWait()
			if it := second.Next(MaxItem); it == nil || len(it.Bytes) != 4 || binary.LittleEndian.Uint32(it.Bytes) != 42 {
				t.Fatalf("next reader got %v, want the original work", it)
			}
		})
	}
}

// TestThreadExitUnknown checks that an unknown tid creates nothing, and that a
// thread after its exit has no state.
func TestThreadExitUnknown(t *testing.T) {
	e := newPair(t)
	e.s.ExitThread(99)
	relLocked(e, func() {
		if len(e.s.threads) != 1 {
			t.Errorf("threads = %d after an unknown exit, want 1", len(e.s.threads))
		}
	})

	e.s.ExitThread(1)
	relLocked(e, func() {
		if len(e.s.threads) != 0 {
			t.Errorf("threads = %d after the exit, want 0", len(e.s.threads))
		}
	})
	th := e.s.Thread(1)
	if th == e.st {
		t.Fatalf("Thread(1) returned the exited thread")
	}
	relLocked(e, func() {
		if th.stack != nil || !th.todo.empty() || th.looper != 0 || th.processTodo ||
			th.returnErr != 0 || th.replyErr != 0 {
			t.Errorf("the new thread has state from the old one")
		}
	})
}

// TestThreadExitDeadCaller checks a call whose caller thread exits while the
// server works on it. The server gets only its complete.
func TestThreadExitDeadCaller(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("work"))
	asked := readRets(t, e.st)
	wantCodes(t, asked, linux.BR_TRANSACTION)

	e.c.ExitThread(2)
	e.replyS([]byte("done"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	e.s.FreeBuffer(asked[0].td.Buffer)

	relLocked(e, func() {
		if !e.ct.todo.empty() || e.ct.processTodo || !e.c.todo.empty() {
			t.Errorf("the caller got work after its exit")
		}
		if e.c.outstanding != 0 {
			t.Errorf("C outstanding = %d, want 0", e.c.outstanding)
		}
		if n, free := relBufferCounts(e.c); n != 0 || free != 64<<10 {
			t.Errorf("C buffers = %d and free = %d, want 0 and %d", n, free, 64<<10)
		}
	})
}

// TestThreadExitReplyQueued checks a reply that waits in the todo of the caller
// thread when the caller exits.
func TestThreadExitReplyQueued(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("ask"))
	asked := readRets(t, e.st)
	wantCodes(t, asked, linux.BR_TRANSACTION)
	e.replyS([]byte("answer"), nil)
	relLocked(e, func() {
		if n, _ := relBufferCounts(e.c); n != 1 || e.c.outstanding != 1 {
			t.Fatalf("before the exit: C buffers = %d and outstanding = %d, want 1 and 1", n, e.c.outstanding)
		}
	})

	e.c.ExitThread(2)
	relLocked(e, func() {
		if n, free := relBufferCounts(e.c); n != 0 || free != 64<<10 {
			t.Errorf("C buffers = %d and free = %d after the exit, want 0 and %d", n, free, 64<<10)
		}
		if e.c.outstanding != 0 {
			t.Errorf("C outstanding = %d, want 0", e.c.outstanding)
		}
	})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	e.s.FreeBuffer(asked[0].td.Buffer)
}

// TestCloseOneWay checks that the one-way calls of a closed manager are released.
// One call waits in the todo and three wait in the async list.
func TestCloseOneWay(t *testing.T) {
	e := newFDPair(t)
	var files [4]*fakeFile
	for i := range files {
		files[i] = &fakeFile{}
		e.ct.Transact(&TxnInput{
			Handle:  0,
			Code:    uint32(7 + i),
			Flags:   linux.TF_ONE_WAY,
			Data:    fdObj(3, 0x44),
			Offsets: []uint64{0},
			Files:   map[uint64][]File{0: {files[i]}},
		})
	}
	e.checkChain(t, []uint32{7}, []uint32{8, 9, 10}, true)

	e.s.Close()

	for i, f := range files {
		if f.releases != 1 {
			t.Errorf("file %d released %d times, want 1", i, f.releases)
		}
	}
	relLocked(e, func() {
		if !e.s.todo.empty() {
			t.Errorf("S todo is not empty after the Close")
		}
		if e.s.outstanding != 0 {
			t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
		}
		if n, free := relBufferCounts(e.s); n != 0 || free != 64<<10 {
			t.Errorf("S buffers = %d and free = %d, want 0 and %d", n, free, 64<<10)
		}
	})
	wantCodes(t, readRets(t, e.ct),
		linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE,
		linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE)
}

// TestCloseNodesRefs checks the nodes and the references of a closing server
// that the client shares.
func TestCloseNodesRefs(t *testing.T) {
	e := newPair(t)
	hC, replyBuf := relShareServerNode(t, e)

	// C gives S a handle to C's node, held by the buffer of a one-way call.
	relOneWayNode(e, 7)
	wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)
	relAck(t, e.ct, 0x7000, 0x8000)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)

	e.s.Close()

	// C gets the release of its node after its acks.
	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_RELEASE, linux.BR_DECREFS)
	relCheckNode(t, rs, 0x7000, 0x8000)
	relLocked(e, func() {
		if len(e.s.nodes) != 0 || len(e.s.refs) != 0 || len(e.s.buffers) != 0 {
			t.Errorf("S has %d nodes, %d refs, and %d buffers after the Close, want 0, 0, and 0",
				len(e.s.nodes), len(e.s.refs), len(e.s.buffers))
		}
		if len(e.c.nodes) != 0 {
			t.Errorf("C has %d nodes, want 0: its node is gone", len(e.c.nodes))
		}
		if r := e.c.refs[hC]; r == nil || r.strong != 1 {
			t.Errorf("C reference %d to the node of S is missing or has the wrong count", hC)
		}
	})

	// A call through the reference to the node of S gives a dead reply.
	e.ct.Transact(&TxnInput{Handle: hC, Code: 9, Data: []byte("late")})
	wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_REPLY)
	if ext := relExtErr(e, e.ct); ext.Command != linux.BR_DEAD_REPLY || ext.Param != -22 {
		t.Errorf("extended error = %+v, want command BR_DEAD_REPLY and param -22", ext)
	}

	// Dropping the reference works. Freeing the reply releases its count.
	e.c.FreeBuffer(replyBuf)
	relLocked(e, func() {
		if len(e.c.refs) != 0 || len(e.c.refByNode) != 0 {
			t.Errorf("C has %d refs after the drop, want 0", len(e.c.refs))
		}
	})
}

// TestCloseBuffers checks that the counts of a closed server's buffers are
// released. The buffers hold a strong count of a node of C, and a count of
// a node of S.
func TestCloseBuffers(t *testing.T) {
	e := newPair(t)
	hC, _ := relShareServerNode(t, e)
	sNode := e.nodeAt(e.s, 0x9100)
	before := snapObjects(e.d, e.c)

	// Buffer A holds a strong count of C's node. Buffer B holds a count of
	// the node of S, because B sends the handle of S's node back to S.
	relOneWayNode(e, 7)
	e.ct.Transact(&TxnInput{
		Handle:  hC,
		Code:    8,
		Flags:   linux.TF_ONE_WAY,
		Data:    flatObj(linux.BINDER_TYPE_HANDLE, 0, uint64(hC), 0),
		Offsets: []uint64{0},
	})
	wantCodes(t, readRets(t, e.ct),
		linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE)
	relAck(t, e.ct, 0x7000, 0x8000)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	relLocked(e, func() {
		if n := len(e.s.buffers); n != 2 {
			t.Fatalf("S buffers = %d before the Close, want 2", n)
		}
	})

	e.s.Close()

	wantCodes(t, readRets(t, e.ct), linux.BR_RELEASE, linux.BR_DECREFS)
	relLocked(e, func() {
		if n, free := relBufferCounts(e.s); n != 0 || free != 64<<10 {
			t.Errorf("S buffers = %d and free = %d, want 0 and %d", n, free, 64<<10)
		}
		// The reference of C keeps the node of S alive. The counts of the
		// buffers of S are gone.
		if sNode.internalStrong != 1 || sNode.localStrong != 0 || sNode.localWeak != 0 {
			t.Errorf("node of S counts = %d, %d, %d; want 1, 0, 0",
				sNode.internalStrong, sNode.localStrong, sNode.localWeak)
		}
	})
	wantSnap(t, e.d, before, e.c)
}

// TestCloseClient checks a client that closes while its call waits in the
// server queue, and while the server works on it.
func TestCloseClient(t *testing.T) {
	t.Run("queued", func(t *testing.T) {
		e := newPair(t)
		e.call(0, []byte("queued"))
		e.c.Close()
		wantCodes(t, readRets(t, e.ct))
		asked := readRets(t, e.st)
		wantCodes(t, asked, linux.BR_TRANSACTION)
		e.replyS([]byte("late"), nil)
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
		e.s.FreeBuffer(asked[0].td.Buffer)
		relLocked(e, func() {
			if e.s.outstanding != 0 {
				t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
			}
		})
	})

	t.Run("while the server works", func(t *testing.T) {
		e := newPair(t)
		e.call(0, []byte("work"))
		asked := readRets(t, e.st)
		wantCodes(t, asked, linux.BR_TRANSACTION)
		e.c.Close()
		e.replyS([]byte("late"), nil)
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
		e.s.FreeBuffer(asked[0].td.Buffer)
		relLocked(e, func() {
			if e.s.outstanding != 0 {
				t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
			}
		})
	})
}

// TestCloseDomain checks that a closed process leaves the domain, and that a
// new manager gives handle 0 to a process.
func TestCloseDomain(t *testing.T) {
	e := newPair(t)
	e.s.Close()
	relLocked(e, func() {
		if _, ok := e.d.procs[e.s]; ok {
			t.Errorf("the closed process is still in the domain")
		}
		if e.d.mgr != nil {
			t.Errorf("the manager of the domain is still set after its process closed")
		}
	})

	s2 := e.d.OpenProc(ProcOptions{PID: 500, KUID: 1000})
	if err := s2.SetBuffer(64<<10, make(byteMemory, 64<<10)); err != nil {
		t.Fatalf("SetBuffer() error = %v, want nil", err)
	}
	s2.SetBase(0x40000)
	if err := s2.SetContextManager(1000, 0x5100, 0x6100, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}

	dp, dt, _ := e.openThird(t)
	doCommand(t, dt, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	relLocked(e, func() {
		ref, ok := dp.refs[0]
		if !ok || ref.n != s2.nodes[0x5100] {
			t.Errorf("the new process has no handle 0 for the new manager")
		}
	})
}

// TestCloseUnlocked checks a close whose file releases call the domain lock.
// The close must still finish.
func TestCloseUnlocked(t *testing.T) {
	e := newFDPair(t)
	f := &fakeFile{}
	f.onRelease = func() {
		e.d.lock()
		e.d.unlock()
	}
	e.fdCall(0, map[uint64][]File{0: {f}})
	callWithin(t, "Close", func() { e.s.Close() })
	if f.releases != 1 {
		t.Errorf("file released %d times, want 1", f.releases)
	}
}

// TestCloseManyRefs checks that a close with 20000 delivered deaths finishes in
// less than 5 seconds.
func TestCloseManyRefs(t *testing.T) {
	const n = 20000
	e := newPairSize(t, 1<<20)
	for i := range n {
		_ = e.ownerNode(e.s, uint64(0x100000+16*i), uint64(i)+1)
	}
	data := make([]byte, 24*n)
	offs := make([]uint64, n)
	for i := range n {
		copy(data[24*i:], flatObj(linux.BINDER_TYPE_BINDER, 0x113, uint64(0x100000+16*i), uint64(i)+1))
		offs[i] = uint64(24 * i)
	}

	// S sends all its nodes to C in one reply, so C holds 20000 references.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("ask")})
	asked := readRets(t, e.st)
	wantCodes(t, asked, linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{Reply: true, Data: data, Offsets: offs})
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	// C asks for a death notice on each reference.
	for h := uint32(1); h <= n; h++ {
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: h, Cookie: uint64(h)})
	}
	callWithin(t, "Close of the server", func() { e.s.Close() })

	// C reads every death notice and does not acknowledge them.
	e.ct.BeginRead()
	for got := range n {
		if it := e.ct.Next(4096); it == nil {
			t.Fatalf("death %d is missing", got)
		}
	}
	e.ct.FinishRead(false)
	relLocked(e, func() {
		if len(e.c.delivered) != n {
			t.Fatalf("delivered = %d, want %d", len(e.c.delivered), n)
		}
	})

	callWithin(t, "Close of the client", func() { e.c.Close() })
	relLocked(e, func() {
		if len(e.c.refs) != 0 {
			t.Errorf("C has %d refs after the Close, want 0", len(e.c.refs))
		}
	})
}

// TestCloseNotify checks that the Notify of a client runs after the owner
// closes, without the lock. The death must be queued when Notify runs.
func TestCloseNotify(t *testing.T) {
	e := newPair(t)
	notified := make(chan bool, 1)
	var c2 *Proc
	c2 = e.d.OpenProc(ProcOptions{
		PID:  400,
		KUID: 4000,
		Notify: func() {
			select {
			case notified <- c2.PollReady():
			default:
			}
		},
	})
	c2t := c2.Thread(5)
	doCommand(t, c2t, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	doCommand(t, c2t, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xE1})

	callWithin(t, "Close", func() { e.s.Close() })
	select {
	case ready := <-notified:
		if !ready {
			t.Error("PollReady() = false in Notify, want true: the death is queued")
		}
	case <-time.After(waitTimeout):
		t.Fatal("Notify did not run after the Close")
	}
}

// TestCloseOneWayHeld checks a close while a delivered one-way buffer still holds
// the active slot of its node. Two more one-way calls wait in the async list.
func TestCloseOneWayHeld(t *testing.T) {
	e := newFDPair(t)
	var files [3]*fakeFile
	for i := range files {
		files[i] = &fakeFile{}
	}
	send := func(i int) {
		e.ct.Transact(&TxnInput{
			Handle:  0,
			Code:    uint32(7 + i),
			Flags:   linux.TF_ONE_WAY,
			Data:    fdObj(3, 0x44),
			Offsets: []uint64{0},
			Files:   map[uint64][]File{0: {files[i]}},
		})
	}
	send(0)
	// S reads the first call and keeps its buffer. The glue finishes the
	// delivery, and that moves the file of the call to the release list.
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	if files[0].releases != 1 {
		t.Errorf("file 0 released %d times after the delivery, want 1", files[0].releases)
	}
	send(1)
	send(2)
	e.checkChain(t, nil, []uint32{8, 9}, true)

	e.s.Close()

	for i, f := range files {
		if f.releases != 1 {
			t.Errorf("file %d released %d times, want 1", i, f.releases)
		}
	}
	relLocked(e, func() {
		if !e.s.todo.empty() {
			t.Errorf("S todo is not empty after the Close")
		}
		if e.s.outstanding != 0 {
			t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
		}
		if n, free := relBufferCounts(e.s); n != 0 || free != 64<<10 {
			t.Errorf("S buffers = %d and free = %d, want 0 and %d", n, free, 64<<10)
		}
	})
	wantCodes(t, readRets(t, e.ct),
		linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE)
}

// TestCloseDelivered checks that a closing process forgets its delivered death
// notices. This includes a notice that a clear request kept after the read.
func TestCloseDelivered(t *testing.T) {
	e := newPair(t)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xF1})
	e.s.Close()
	wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_BINDER)

	// The notice stays in the delivered list until the process acknowledges it.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xF1})
	relLocked(e, func() {
		if len(e.c.delivered) != 1 {
			t.Fatalf("delivered = %d before the Close, want 1", len(e.c.delivered))
		}
	})

	e.c.Close()
	relLocked(e, func() {
		if len(e.c.delivered) != 0 {
			t.Errorf("delivered = %d after the Close, want 0", len(e.c.delivered))
		}
		if len(e.c.refs) != 0 || !e.c.todo.empty() {
			t.Errorf("the closed process keeps refs or queued work")
		}
	})
}

// relWithin runs f and fails the test when f does not return within d.
func relWithin(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
	}
}

// TestCloseForgetsNode checks a close with a heldNode in the async list of the
// manager. The old close loop released a buffer inside its loop. That removed a
// later node from p.nodes, and the loop then dereferenced nil.
func TestCloseForgetsNode(t *testing.T) {
	e := newPair(t)
	// S replies with a BINDER object of its node 0x9100. C gets a handle to it.
	// S does not read the node work of that node.
	_ = e.ownerNode(e.s, 0x9100, 0x9200)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("ask")})
	asked := readRets(t, e.st)
	wantCodes(t, asked, linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{
		Reply:   true,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x9100, 0x9200),
		Offsets: []uint64{0},
	})
	e.s.FreeBuffer(asked[0].td.Buffer)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	hC := e.handleOf(t, e.c, e.nodeAt(e.s, 0x9100))

	// Thread 4 of S reads one-way call A and keeps its buffer. The manager is
	// busy from now on, so the next one-way call waits in its async list.
	s2 := e.s.Thread(4)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 8, Flags: linux.TF_ONE_WAY, Data: []byte("A")})
	wantCodes(t, readRets(t, s2), linux.BR_TRANSACTION)

	// C sends one-way call B with the handle of node 0x9100. B waits in the
	// async list and holds a heldNode of that node.
	e.ct.Transact(&TxnInput{
		Handle:  0,
		Code:    9,
		Flags:   linux.TF_ONE_WAY,
		Data:    flatObj(linux.BINDER_TYPE_HANDLE, 0, uint64(hC), 0),
		Offsets: []uint64{0},
	})
	relLocked(e, func() {
		if got := asyncCodes(e.d.mgr); len(got) != 1 || got[0] != 9 {
			t.Fatalf("async codes = %v, want [9]", got)
		}
	})

	// C releases its handle of node 0x9100.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_RELEASE), Handle: hC})

	var mgr, sNode *node
	relLocked(e, func() {
		mgr = e.d.mgr
		sNode = e.s.nodes[0x9100]
	})
	if sNode == nil {
		t.Fatalf("node 0x9100 is gone before the Close, want it kept by the heldNode of B")
	}

	callWithin(t, "Close of the server", func() { e.s.Close() })

	relLocked(e, func() {
		for _, n := range []*node{mgr, sNode} {
			if n.p != nil || n.localStrong != 0 || n.localWeak != 0 || n.internalStrong != 0 ||
				len(n.refs) != 0 || n.q != nil || n.asyncTodo != nil {
				t.Errorf("node counts after the Close: p %p, strong %d, weak %d, internal %d, refs %d, q %v, async %d; want all 0",
					n.p, n.localStrong, n.localWeak, n.internalStrong, len(n.refs), n.q != nil, len(n.asyncTodo))
			}
		}
		if n, free := relBufferCounts(e.s); n != 0 || free != 64<<10 {
			t.Errorf("S buffers = %d and free = %d after the Close, want 0 and %d", n, free, 64<<10)
		}
		if e.s.outstanding != 0 {
			t.Errorf("S outstanding = %d, want 0", e.s.outstanding)
		}
		if len(e.c.refs) != 0 {
			t.Errorf("C has %d refs, want 0", len(e.c.refs))
		}
	})
}

// TestCloseNodeWork checks a close with node work in the process queue and in a
// thread queue. The node work must not return to a dead process.
func TestCloseNodeWork(t *testing.T) {
	e := newPair(t)
	// C sends its node N (0x7000) in a one-way call. C reads and acknowledges
	// the node work of N.
	relOneWayNode(e, 7)
	wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)
	relAck(t, e.ct, 0x7000, 0x8000)

	// S releases its handle of N. The node work of N goes to the process queue of C.
	doCommand(t, e.st, Command{Code: uint32(linux.BC_RELEASE), Handle: e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))})

	// C sends a one-way call with a BINDER object of node M (0x7100). The node
	// work of M waits in the todo of thread 2 of C.
	e.ct.Transact(&TxnInput{
		Handle:  0,
		Code:    8,
		Flags:   linux.TF_ONE_WAY,
		Data:    flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7100, 0x8100),
		Offsets: []uint64{0},
	})
	relLocked(e, func() {
		if _, ok := findKind(&e.c.todo, workNode); !ok {
			t.Fatalf("the process queue of C has no node work")
		}
		if _, ok := findKind(&e.ct.todo, workNode); !ok {
			t.Fatalf("the todo of thread 2 has no node work")
		}
	})

	callWithin(t, "Close of the client", func() { e.c.Close() })
	relLocked(e, func() {
		if !e.c.todo.empty() || !e.ct.todo.empty() {
			t.Errorf("the closed process keeps queued work")
		}
	})
}

// TestCloseManyThreads checks a close with 20000 threads that wait for work.
func TestCloseManyThreads(t *testing.T) {
	const n = 20000
	e := newPair(t)
	for i := range n {
		th := e.c.Thread(int32(100 + n - 1 - i))
		th.BeginRead()
		if th.PrepareWait() == nil {
			t.Fatalf("thread %d has work, want it to wait", i)
		}
	}
	relLocked(e, func() {
		if len(e.c.waiting) != n {
			t.Fatalf("waiting threads = %d, want %d", len(e.c.waiting), n)
		}
	})

	relWithin(t, 5*time.Second, "Close of the client", func() { e.c.Close() })
	relLocked(e, func() {
		if len(e.c.threads) != 0 || len(e.c.waiting) != 0 {
			t.Errorf("threads = %d and waiting = %d after the Close, want 0 and 0",
				len(e.c.threads), len(e.c.waiting))
		}
	})
}

// TestThreadExitNested checks a thread of S that exits while it serves a call x
// and waits for a nested call y to a third process D.
func TestThreadExitNested(t *testing.T) {
	e := newPair(t)
	dp, dt, _ := e.openThird(t)
	dNode := e.ownerNode(dp, 0x9900, 0x9a00)
	hD := e.refTo(t, e.s, dNode, true).handle

	// C calls S. Thread 1 of S reads the call x, so x is on its stack.
	e.call(0, []byte("x"))
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	var x, y *txn
	relLocked(e, func() { x = e.st.stack })

	// Thread 1 of S makes the nested call y to D. D reads y.
	e.st.Transact(&TxnInput{Handle: hD, Code: 9, Data: []byte("y")})
	wantCodes(t, readRets(t, dt), linux.BR_TRANSACTION)
	relLocked(e, func() { y = e.st.stack })

	// Thread 1 of S exits.
	e.s.ExitThread(1)
	relLocked(e, func() {
		if e.s.outstanding != 0 {
			t.Errorf("S outstanding = %d after the exit, want 0", e.s.outstanding)
		}
		if x.toProc != nil || x.toThread != nil || x.buf != nil {
			t.Errorf("call x keeps toProc %p, toThread %p, buf %p after the exit; want nil",
				x.toProc, x.toThread, x.buf)
		}
		if y.from != nil {
			t.Errorf("nested call y keeps its caller after the exit")
		}
		if e.st.stack != nil {
			t.Errorf("thread 1 of S keeps a stack after the exit")
		}
		if e.ct.replyErr != 0 || countKind(&e.ct.todo, workReplyError) != 0 {
			t.Errorf("C got a reply error before D replied")
		}
	})

	// D replies to y. D gets only the complete. C gets the dead reply.
	dt.Transact(&TxnInput{Reply: true, Data: []byte("d")})
	wantCodes(t, readRets(t, dt), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
	relLocked(e, func() {
		if e.ct.stack != nil {
			t.Errorf("C stack = %p, want nil", e.ct.stack)
		}
	})
}

// TestThreadExitServedOnTop checks a thread of C that exits while it serves a
// call x on top of its own call y. The call y has no caller after that.
func TestThreadExitServedOnTop(t *testing.T) {
	e := newPair(t)
	// Thread 2 of C calls S with y. Thread 1 of S reads it.
	e.call(0, []byte("y"))
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	var y, x *txn
	relLocked(e, func() { y = e.st.stack })

	// S calls back into C. Thread 2 of C reads the call x, so x is on top of y.
	cNode := e.ownerNode(e.c, 0x7000, 0x8000)
	hC := e.refTo(t, e.s, cNode, true).handle
	e.st.Transact(&TxnInput{Handle: hC, Code: 9, Data: []byte("x")})
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION)
	relLocked(e, func() {
		x = e.ct.stack
		if x == nil || x.toParent != y {
			t.Fatalf("the stack of thread 2 of C is not x on top of y")
		}
	})

	// Thread 2 of C exits. S gets a dead reply for x. Call y has no caller.
	e.c.ExitThread(2)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
	relLocked(e, func() {
		if y.from != nil {
			t.Errorf("call y keeps its caller after the exit")
		}
		if e.st.stack != y {
			t.Errorf("the stack of thread 1 of S is not y after the exit")
		}
	})

	// S replies to y. The dead caller gets the complete, and no failed reply.
	e.st.Transact(&TxnInput{Reply: true, Data: []byte("ok")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
}

// TestThreadExitDeath checks two death works in the todo of a looper thread. The
// thread exits, and another thread of the process reads each notice once.
func TestThreadExitDeath(t *testing.T) {
	e := newPair(t)
	t3 := e.c.Thread(3)
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ENTER_LOOPER)})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	sNode := e.ownerNode(e.s, 0x9100, 0x9200)
	h1 := e.refTo(t, e.c, sNode, true).handle

	// C requests a death of the live node 0x9100, then clears it. The cleared
	// notice waits in the todo of the looper thread 2.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: h1, Cookie: 0xB1})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_CLEAR_DEATH_NOTIFICATION), Handle: h1, Cookie: 0xB1})
	relLocked(e, func() {
		if n := countKind(&e.ct.todo, workDeath); n != 1 {
			t.Fatalf("the todo of the looper has %d death works, want 1", n)
		}
	})

	// S closes. A death request on the dead manager waits in the todo of the looper.
	e.s.Close()
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), Handle: 0, Cookie: 0xA1})
	relLocked(e, func() {
		if n := countKind(&e.ct.todo, workDeath); n != 2 {
			t.Fatalf("the todo of the looper has %d death works, want 2", n)
		}
	})

	// The looper exits. Thread 3 reads each notice once.
	e.c.ExitThread(2)
	rs := readRets(t, t3)
	wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE, linux.BR_DEAD_BINDER)
	if rs[0].cookie != 0xB1 || rs[1].cookie != 0xA1 {
		t.Errorf("cookies = %#x and %#x, want 0xb1 and 0xa1", rs[0].cookie, rs[1].cookie)
	}
	wantCodes(t, readRets(t, t3))
	doCommand(t, t3, Command{Code: uint32(linux.BC_DEAD_BINDER_DONE), Ptr: 0xA1})
	wantCodes(t, readRets(t, t3))

	callWithin(t, "Close of the client", func() { e.c.Close() })
}

// TestCloseClearsNodes checks a node that another process still references after
// its owner closes. Its local counts are 0, and its queues are empty.
func TestCloseClearsNodes(t *testing.T) {
	e := newPair(t)
	// C holds a strong and a weak count of the manager node.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 0})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS), Handle: 0})

	// S reads the first one-way call and keeps its buffer. The second one-way
	// call waits in the async list of the manager.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: []byte("one")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 8, Flags: linux.TF_ONE_WAY, Data: []byte("two")})

	var mgr *node
	relLocked(e, func() {
		mgr = e.d.mgr
		if len(mgr.asyncTodo) != 1 || mgr.localStrong == 0 || mgr.localWeak == 0 {
			t.Fatalf("before the Close: async %d, strong %d, weak %d",
				len(mgr.asyncTodo), mgr.localStrong, mgr.localWeak)
		}
	})

	callWithin(t, "Close of the server", func() { e.s.Close() })

	relLocked(e, func() {
		if mgr.p != nil || mgr.localStrong != 0 || mgr.localWeak != 0 || mgr.q != nil || mgr.asyncTodo != nil {
			t.Errorf("node after the Close: p %p, strong %d, weak %d, q %v, async %v; want nil, 0, 0, nil, nil",
				mgr.p, mgr.localStrong, mgr.localWeak, mgr.q != nil, mgr.asyncTodo != nil)
		}
		if r := e.c.refs[0]; r == nil || r.n != mgr {
			t.Errorf("C lost its reference to the manager node")
		}
	})
}
