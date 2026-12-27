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
	"errors"
	"math/rand"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// spaceSize is the size of the buffer of the manager in the spam tests.
const spaceSize = 4096

// infoCheckFrozen checks the result of FrozenInfo for the manager of newPair,
// which has the PID 100.
func infoCheckFrozen(t *testing.T, d *Domain, wantSync, wantAsync uint32) {
	t.Helper()
	const pid = 100
	sync, async, err := d.FrozenInfo(pid)
	if err != nil || sync != wantSync || async != wantAsync {
		t.Fatalf("FrozenInfo(%d) = %d, %d, %v, want %d, %d, nil", pid, sync, async, err, wantSync, wantAsync)
	}
}

// infoCheckRef checks the counts that NodeInfoForRef reports for handle of p.
func infoCheckRef(t *testing.T, p *Proc, handle uint32, wantStrong, wantWeak uint32) {
	t.Helper()
	strong, weak, err := p.NodeInfoForRef(handle)
	if err != nil || strong != wantStrong || weak != wantWeak {
		t.Fatalf("NodeInfoForRef(%d) = %d, %d, %v, want %d, %d, nil", handle, strong, weak, err, wantStrong, wantWeak)
	}
}

// infoSend makes the thread th send n one-way calls of size bytes to the
// manager. Nobody reads the calls, and th reads nothing.
func infoSend(th *Thread, n, size int) {
	for range n {
		th.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: make([]byte, size)})
	}
}

// infoWantSpamAt returns the codes of n one-way calls. Each call gets
// BR_TRANSACTION_COMPLETE, except the call at (counted from 1), which gets
// BR_ONEWAY_SPAM_SUSPECT. Pass 0 when no call gets the spam code.
func infoWantSpamAt(n, at int) []uint32 {
	want := make([]uint32, n)
	for i := range want {
		want[i] = linux.BR_TRANSACTION_COMPLETE
	}
	if at > 0 {
		want[at-1] = linux.BR_ONEWAY_SPAM_SUSPECT
	}
	return want
}

// infoSpamSeen returns the spamSeen flag of p. It takes the lock.
func infoSpamSeen(e *pair, p *Proc) bool {
	e.d.lock()
	defer e.d.unlock()
	return p.spamSeen
}

// infoQuota returns the free async quota of the buffer of p. It takes the lock.
func infoQuota(e *pair, p *Proc) uint64 {
	e.d.lock()
	defer e.d.unlock()
	return p.space.FreeAsync()
}

// TestFrozenCall checks the frozen replies and the refusal flags of a frozen process.
func TestFrozenCall(t *testing.T) {
	e := newPair(t)
	if n, err := e.d.Freeze(100, true); err != nil || n != 0 {
		t.Fatalf("Freeze(100, true) = %d, %v, want 0, nil", n, err)
	}

	// A sync call gets BR_FROZEN_REPLY, and the target records the refusal.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("sync")})
	wantCodes(t, readRets(t, e.ct), linux.BR_FROZEN_REPLY)
	infoCheckFrozen(t, e.d, 1, 0)

	// A one-way call is queued and gets BR_TRANSACTION_PENDING_FROZEN.
	// The queued call is pending, so bit 1 of the sync value is set too.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: []byte("one-way")})
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_PENDING_FROZEN)
	infoCheckFrozen(t, e.d, 3, 1)

	// Freeze again clears both refusal flags. The queued call is still pending.
	if n, err := e.d.Freeze(100, true); err != nil || n != 1 {
		t.Fatalf("Freeze(100, true) again = %d, %v, want 1, nil", n, err)
	}
	infoCheckFrozen(t, e.d, 2, 0)

	// Unfreeze. S reads the queued one-way call, then the next call works.
	if n, err := e.d.Freeze(100, false); err != nil || n != 0 {
		t.Fatalf("Freeze(100, false) = %d, %v, want 0, nil", n, err)
	}
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	e.s.FreeBuffer(rs[0].td.Buffer)
	wantCodes(t, e.viaS(t, e.ct, []byte("ok"), nil), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
}

// TestFrozenPending checks the pending count while one call moves from the
// queue of S to the reply that C reads.
func TestFrozenPending(t *testing.T) {
	e := newPair(t)
	// One call waits in the queue of S. Nobody has read it yet.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
	if n, err := e.d.Freeze(100, true); err != nil || n != 1 {
		t.Fatalf("Freeze(100, true) with one queued call = %d, %v, want 1, nil", n, err)
	}
	infoCheckFrozen(t, e.d, 2, 0)

	// S reads the call. The call is on the stack of S and still outstanding, so the count is 2.
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	if n, err := e.d.Freeze(100, true); err != nil || n != 2 {
		t.Fatalf("Freeze(100, true) after the read = %d, %v, want 2, nil", n, err)
	}

	// S replies. The reply is queued for C, and the stack of C is empty again.
	e.replyS([]byte("ok"), nil)
	e.d.lock()
	cStack := e.ct.stack
	e.d.unlock()
	if cStack != nil {
		t.Fatalf("stack of C after the reply = %p, want nil", cStack)
	}
	if n, err := e.d.Freeze(200, true); err != nil || n != 1 {
		t.Fatalf("Freeze(200, true) with the queued reply = %d, %v, want 1, nil", n, err)
	}
	if n, err := e.d.Freeze(200, false); err != nil || n != 0 {
		t.Fatalf("Freeze(200, false) = %d, %v, want 0, nil", n, err)
	}

	// After every item is read, nothing is pending.
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	for _, pid := range []int32{100, 200} {
		if n, err := e.d.Freeze(pid, true); err != nil || n != 0 {
			t.Fatalf("Freeze(%d, true) at the end = %d, %v, want 0, nil", pid, n, err)
		}
	}
}

// TestFreezeUnknown checks that a PID without a process gives EINVAL.
func TestFreezeUnknown(t *testing.T) {
	e := newPair(t)
	if n, err := e.d.Freeze(999, true); !errors.Is(err, linuxerr.EINVAL) || n != 0 {
		t.Errorf("Freeze(999, true) = %d, %v, want 0, EINVAL", n, err)
	}
	if n, err := e.d.Freeze(999, false); !errors.Is(err, linuxerr.EINVAL) || n != 0 {
		t.Errorf("Freeze(999, false) = %d, %v, want 0, EINVAL", n, err)
	}
	if sync, async, err := e.d.FrozenInfo(999); !errors.Is(err, linuxerr.EINVAL) || sync != 0 || async != 0 {
		t.Errorf("FrozenInfo(999) = %d, %d, %v, want 0, 0, EINVAL", sync, async, err)
	}
	// The unknown PID changes no process.
	infoCheckFrozen(t, e.d, 0, 0)
}

// TestFreezeTwoOpens checks two processes with PID 100. Both are frozen, the
// pending count is the sum of both, and FrozenInfo combines both processes.
func TestFreezeTwoOpens(t *testing.T) {
	e := newPair(t)
	// S2 is a second open of the device with the same PID. It has a buffer and
	// a node that C can call.
	s2 := e.d.OpenProc(ProcOptions{PID: 100, KUID: 1000})
	if err := s2.SetBuffer(64<<10, make(byteMemory, 64<<10)); err != nil {
		t.Fatalf("S2 SetBuffer() error = %v, want nil", err)
	}
	s2.SetBase(0x30000)
	n2 := e.ownerNode(s2, 0x9000, 0x9100)
	r2 := e.refTo(t, e.c, n2, true)

	// C queues one call to each process. A thread can wait for one reply only,
	// so the call to S2 uses a second thread of C.
	ct2 := e.c.Thread(4)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("to-s")})
	ct2.Transact(&TxnInput{Handle: r2.handle, Code: 7, Data: []byte("to-s2")})
	if n, err := e.d.Freeze(100, true); err != nil || n != 2 {
		t.Fatalf("Freeze(100, true) = %d, %v, want 2, nil", n, err)
	}

	// Both processes are frozen. A sync call to S2 gets BR_FROZEN_REPLY. A one-way
	// call to S gets BR_TRANSACTION_PENDING_FROZEN.
	ct4 := e.c.Thread(6)
	ct4.Transact(&TxnInput{Handle: r2.handle, Code: 7, Data: []byte("sync")})
	wantCodes(t, readRets(t, ct4), linux.BR_FROZEN_REPLY)
	ct3 := e.c.Thread(5)
	ct3.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: []byte("one-way")})
	wantCodes(t, readRets(t, ct3), linux.BR_TRANSACTION_PENDING_FROZEN)

	// The sync bit comes from S2 and the pending bit from both. The async bit comes from S.
	infoCheckFrozen(t, e.d, 3, 1)
}

// TestNodeDebugInfo walks the nodes of C in pointer order. C sends binder
// objects to S, so C owns the nodes. The node 0x10 has only a weak reference.
func TestNodeDebugInfo(t *testing.T) {
	e := newPair(t)
	data := flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x30, 0x3030)
	data = append(data, flatObj(linux.BINDER_TYPE_WEAK_BINDER, 0x113, 0x10, 0x1010)...)
	data = append(data, flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x20, 0x2020)...)
	// A node with pointer 0 must never be returned by a walk that starts at 0.
	data = append(data, flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0, 0)...)
	e.callS(t, data, []uint64{0, 24, 48, 72})
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	// C reads the count commands of the four nodes, then its complete and the reply.
	wantCodes(t, readRets(t, e.ct),
		linux.BR_INCREFS, linux.BR_ACQUIRE,
		linux.BR_INCREFS,
		linux.BR_INCREFS, linux.BR_ACQUIRE,
		linux.BR_INCREFS, linux.BR_ACQUIRE,
		linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	cases := []struct {
		after uint64
		want  NodeDebug
	}{
		{0, NodeDebug{Ptr: 0x10, Cookie: 0x1010, HasStrong: false, HasWeak: true}},
		{0x10, NodeDebug{Ptr: 0x20, Cookie: 0x2020, HasStrong: true, HasWeak: true}},
		{0x20, NodeDebug{Ptr: 0x30, Cookie: 0x3030, HasStrong: true, HasWeak: true}},
		{0x30, NodeDebug{}},
	}
	for _, tc := range cases {
		if got := e.c.NodeDebugInfo(tc.after); got != tc.want {
			t.Errorf("NodeDebugInfo(%#x) = %+v, want %+v", tc.after, got, tc.want)
		}
	}
}

// TestNodeInfoForRef checks the counts of a node that the context manager reads.
func TestNodeInfoForRef(t *testing.T) {
	t.Run("no manager", func(t *testing.T) {
		e := newPairNoManager(t, 64<<10)
		if s, w, err := e.s.NodeInfoForRef(1); !errors.Is(err, linuxerr.EPERM) || s != 0 || w != 0 {
			t.Errorf("NodeInfoForRef without a manager = %d, %d, %v, want 0, 0, EPERM", s, w, err)
		}
	})

	e := newPair(t)
	// C owns a node. S translates the BINDER object before C reads its node work.
	// The strong count is only the internal count of S, and the weak count is 0.
	e.callS(t, flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000), []uint64{0})
	n := e.nodeAt(e.c, 0x7000)
	h := e.handleOf(t, e.s, n)
	infoCheckRef(t, e.s, h, 1, 0)

	// C reads its node work. It holds one local count of each kind, so the
	// strong count is 2 and the weak count is 1.
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	readRets(t, e.ct)
	infoCheckRef(t, e.s, h, 2, 1)

	// C acknowledges both counts. Only the internal strong count remains.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: 0x7000, Cookie: 0x8000})
	infoCheckRef(t, e.s, h, 1, 0)

	// A third process holds a weak reference to the node. The weak count reports
	// only the local counts of C, so it stays 0.
	dp, _, _ := e.openThird(t)
	r := e.refTo(t, dp, n, false)
	infoCheckRef(t, e.s, h, 1, 0)

	// Only the context manager reads the counts. The other processes get EPERM.
	if _, _, err := e.c.NodeInfoForRef(0); !errors.Is(err, linuxerr.EPERM) {
		t.Errorf("NodeInfoForRef from C = %v, want EPERM", err)
	}
	if _, _, err := dp.NodeInfoForRef(r.handle); !errors.Is(err, linuxerr.EPERM) {
		t.Errorf("NodeInfoForRef from D = %v, want EPERM", err)
	}
	// The manager gets EINVAL for a handle that it does not hold.
	if _, _, err := e.s.NodeInfoForRef(99); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("NodeInfoForRef(99) = %v, want EINVAL", err)
	}

	// A weak-only reference has a strong count of 0, so the manager gets EINVAL.
	e2 := newPair(t)
	e2.giveBinder(t, linux.BINDER_TYPE_WEAK_BINDER)
	h2 := e2.handleOf(t, e2.s, e2.nodeAt(e2.c, 0x7000))
	if _, _, err := e2.s.NodeInfoForRef(h2); !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("NodeInfoForRef of a weak-only reference = %v, want EINVAL", err)
	}
}

// TestSpamOnce checks that the spam code comes once, at call 52, when the client
// turns on the detection.
func TestSpamOnce(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	infoSend(e.ct, 60, 32)
	wantCodes(t, readRets(t, e.ct), infoWantSpamAt(60, 52)...)
}

// TestSpamOff checks that no spam code comes without the flag of the client.
// The target still records the spam, with or without its own flag.
func TestSpamOff(t *testing.T) {
	for _, tc := range []struct {
		name    string
		manager bool
	}{
		{"no flag", false},
		{"manager flag only", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPairSize(t, spaceSize)
			e.s.SetSpamDetection(tc.manager)
			infoSend(e.ct, 51, 32)
			if infoSpamSeen(e, e.s) {
				t.Fatalf("spamSeen after 51 calls = true, want false")
			}
			infoSend(e.ct, 1, 32)
			if !infoSpamSeen(e, e.s) {
				t.Fatalf("spamSeen after 52 calls = false, want true")
			}
			wantCodes(t, readRets(t, e.ct), infoWantSpamAt(52, 0)...)
		})
	}
}

// TestSpamAgain checks that the spam code comes again after the quota recovers.
func TestSpamAgain(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	infoSend(e.ct, 60, 32)
	wantCodes(t, readRets(t, e.ct), infoWantSpamAt(60, 52)...)

	// The rule resets spamSeen after its own allocation. So the free quota must
	// reach size/10 plus one buffer before the next call can see the reset.
	for infoQuota(e, e.s) < spaceSize/10+32 {
		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		e.s.FreeBuffer(rs[0].td.Buffer)
	}
	infoSend(e.ct, 2, 32)
	wantCodes(t, readRets(t, e.ct), infoWantSpamAt(2, 2)...)
}

// TestSpamBytes checks the byte rule: more than size/4 bytes of one sender.
func TestSpamBytes(t *testing.T) {
	t.Run("own bytes", func(t *testing.T) {
		e := newPairSize(t, spaceSize)
		e.c.SetSpamDetection(true)
		// Two calls of 1000 bytes make 2000 bytes, more than size/4 (1024).
		infoSend(e.ct, 2, 1000)
		wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_ONEWAY_SPAM_SUSPECT)
	})
	t.Run("other sender", func(t *testing.T) {
		e := newPairSize(t, spaceSize)
		e.c.SetSpamDetection(true)
		_, dt, _ := e.openThird(t)
		// The bytes of D do not count for C. C alone holds 1000 bytes.
		infoSend(dt, 1, 1000)
		infoSend(e.ct, 1, 1000)
		wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE)
	})
}

// TestSpamSender checks that the buffers count for each sender PID. Two senders
// with 30 calls each stay below the limit of 50 buffers for each PID.
func TestSpamSender(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	dp, dt, _ := e.openThird(t)
	dp.SetSpamDetection(true)
	infoSend(e.ct, 30, 32)
	infoSend(dt, 30, 32)
	wantCodes(t, readRets(t, e.ct), infoWantSpamAt(30, 0)...)
	wantCodes(t, readRets(t, dt), infoWantSpamAt(30, 0)...)
}

// TestSpamFrozen checks that a frozen target gets the frozen code, even when
// the spam rule fires.
func TestSpamFrozen(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	if _, err := e.d.Freeze(100, true); err != nil {
		t.Fatalf("Freeze(100, true) error = %v, want nil", err)
	}
	infoSend(e.ct, 52, 32)
	// Call 52 meets the spam rule, but the frozen code has priority.
	want := make([]uint32, 52)
	for i := range want {
		want[i] = linux.BR_TRANSACTION_PENDING_FROZEN
	}
	wantCodes(t, readRets(t, e.ct), want...)
	if !infoSpamSeen(e, e.s) {
		t.Errorf("spamSeen = false, want true: the rule must run for a frozen target")
	}
}

// TestSpamCountLimit checks that the count rule needs more than 50 buffers.
// The first 50 buffers of C get no spam code, and the 51st buffer does.
func TestSpamCountLimit(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	// Another sender takes 1240 bytes of the quota, so the free quota of C is 808.
	_, dt, _ := e.openThird(t)
	infoSend(dt, 1, 1240)
	infoSend(e.ct, 51, 8)
	wantCodes(t, readRets(t, e.ct), infoWantSpamAt(51, 51)...)
}

// TestSpamSyncIgnored checks that the spam rule counts async buffers only. A sync
// call of 1100 bytes from C holds space, but it does not count for the rule.
func TestSpamSyncIgnored(t *testing.T) {
	e := newPairSize(t, spaceSize)
	e.c.SetSpamDetection(true)
	_, dt, _ := e.openThird(t)
	infoSend(dt, 1, 1240)
	// The sync call waits for a reply that never comes. Its complete is deferred.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: make([]byte, 1100)})
	infoSend(e.ct, 51, 8)
	want := append([]uint32{linux.BR_TRANSACTION_COMPLETE}, infoWantSpamAt(51, 51)...)
	wantCodes(t, readRets(t, e.ct), want...)
}

// spamScanSize is the buffer size of TestSpamLockedScanCost. Its async quota is
// 900000 bytes. 100000 buffers of 8 bytes leave 100000 bytes, below size/10.
const spamScanSize = 1800000

// spamScanProc returns a process whose buffer holds n async buffers of 8 bytes
// from pid. Each buffer is in the Space and in p.buffers.
func spamScanProc(t *testing.T, n int, pid int32) (*Domain, *Proc) {
	t.Helper()
	d := NewDomain()
	p := d.OpenProc(ProcOptions{PID: 1})
	if err := p.SetBuffer(spamScanSize, nil); err != nil {
		t.Fatalf("SetBuffer() error = %v, want nil", err)
	}
	for i := range n {
		off, err := p.space.Alloc(8, true)
		if err != nil {
			t.Fatalf("Alloc(8, true) for buffer %d error = %v, want nil", i, err)
		}
		d.lock()
		p.addBufferLocked(off, &buffer{off: off, size: 8, async: true, pid: pid})
		d.unlock()
	}
	return d, p
}

// TestSpamLockedOtherSenders verifies the cost of the spam rule when 100000 async
// buffers belong to other senders. The rule runs 2000 times for a sender with one
// buffer. A scan of all buffers takes more than a second in total.
func TestSpamLockedOtherSenders(t *testing.T) {
	const calls = 2000
	const bound = time.Second
	d, p := spamScanProc(t, 100000, 8)
	d.lock()
	off, err := p.space.Alloc(8, true)
	if err != nil {
		d.unlock()
		t.Fatalf("Alloc(8, true) error = %v, want nil", err)
	}
	p.addBufferLocked(off, &buffer{off: off, size: 8, async: true, pid: 7})
	d.unlock()
	start := time.Now()
	for i := range calls {
		d.lock()
		p.spamSeen = false
		got := p.spamLocked(7)
		d.unlock()
		if got {
			t.Fatalf("call %d = true, want false: one buffer of PID 7 is below the limit", i)
		}
	}
	elapsed := time.Since(start)
	t.Logf("%d calls took %v", calls, elapsed)
	if elapsed > bound {
		t.Errorf("%d calls took %v, want less than %v", calls, elapsed, bound)
	}
}

// TestSpamLockedScanCost checks the cost of the spam rule with 100000 buffers.
// The rule runs 2000 times, and each run must take less than 2 seconds in total.
// A scan that visits every buffer takes more than 20 seconds.
func TestSpamLockedScanCost(t *testing.T) {
	const calls = 2000
	const bound = 2 * time.Second

	t.Run("flag already set", func(t *testing.T) {
		d, p := spamScanProc(t, 100000, 7)
		d.lock()
		first := p.spamLocked(7)
		d.unlock()
		if !first {
			t.Fatalf("first call = false, want true")
		}
		start := time.Now()
		for i := range calls {
			d.lock()
			got := p.spamLocked(7)
			d.unlock()
			if got {
				t.Fatalf("call %d = true, want false: the flag is already set", i)
			}
		}
		elapsed := time.Since(start)
		t.Logf("%d calls took %v", calls, elapsed)
		if elapsed > bound {
			t.Errorf("%d calls took %v, want less than %v", calls, elapsed, bound)
		}
	})

	t.Run("flag cleared before each call", func(t *testing.T) {
		d, p := spamScanProc(t, 100000, 7)
		start := time.Now()
		for i := range calls {
			d.lock()
			p.spamSeen = false
			got := p.spamLocked(7)
			d.unlock()
			if !got {
				t.Fatalf("call %d = false, want true: 100000 buffers of one PID", i)
			}
		}
		elapsed := time.Since(start)
		t.Logf("%d calls took %v", calls, elapsed)
		if elapsed > bound {
			t.Errorf("%d calls took %v, want less than %v", calls, elapsed, bound)
		}
	})
}

// oldSpamRule is the spam rule without the early returns. It is the reference
// of TestSpamLockedMatchesOldRule.
func oldSpamRule(p *Proc, pid int32) bool {
	size := p.space.Size()
	if p.space.FreeAsync() >= size/10 {
		p.spamSeen = false
		return false
	}
	var count int
	var bytes uint64
	for _, b := range p.buffers {
		if b.async && b.pid == pid {
			count++
			bytes += b.size
		}
	}
	if (count > 50 || bytes > size/4) && !p.spamSeen {
		p.spamSeen = true
		return true
	}
	return false
}

// spamRandomProc returns a process of size bytes with random buffers from the
// PIDs 1 to 3. Half of the states give PID 1 more than 50 small buffers. The
// other states give PID 1 a few large buffers.
func spamRandomProc(t *testing.T, rng *rand.Rand, size uint64) (*Domain, *Proc) {
	t.Helper()
	d := NewDomain()
	p := d.OpenProc(ProcOptions{PID: 1})
	if err := p.SetBuffer(size, nil); err != nil {
		t.Fatalf("SetBuffer() error = %v, want nil", err)
	}
	add := func(pid int32, n int, maxSize uint64) {
		for range n {
			sz := uint64(1 + rng.Intn(int(maxSize)))
			async := rng.Intn(4) != 0
			off, err := p.space.Alloc(sz, async)
			if err != nil {
				continue
			}
			d.lock()
			p.addBufferLocked(off, &buffer{off: off, size: modelRound(sz), async: async, pid: pid})
			d.unlock()
		}
	}
	if rng.Intn(2) == 0 {
		add(1, 40+rng.Intn(120), 16)
	} else {
		add(1, rng.Intn(6), size/8)
	}
	add(2, rng.Intn(20), 16)
	add(3, rng.Intn(6), size/8)
	return d, p
}

// asyncCount counts the async buffers of p from the sender with pid. It expects
// the lock.
func asyncCount(p *Proc, pid int32) int {
	count := 0
	for _, b := range p.buffers {
		if b.async && b.pid == pid {
			count++
		}
	}
	return count
}

// TestSpamLockedMatchesOldRule compares the spam rule with oldSpamRule on 2000
// random states. The result and the spamSeen flag after the call must match.
func TestSpamLockedMatchesOldRule(t *testing.T) {
	const states = 2000
	rng := rand.New(rand.NewSource(2))
	var trues, falses, resets, blockedBySeen, over50 int
	sizes := []uint64{256, 1024, 4096, 16384}
	for i := range states {
		size := sizes[rng.Intn(len(sizes))]
		d, p := spamRandomProc(t, rng, size)
		pid := int32(1 + rng.Intn(3))
		initial := rng.Intn(2) == 0

		d.lock()
		short := p.space.FreeAsync() < size/10
		if asyncCount(p, pid) > 50 && short {
			over50++
		}
		if p.space.FreeAsync() >= size/10 {
			resets++
		}

		p.spamSeen = initial
		wantRet := oldSpamRule(p, pid)
		wantSeen := p.spamSeen
		p.spamSeen = initial
		gotRet := p.spamLocked(pid)
		gotSeen := p.spamSeen
		d.unlock()

		if gotRet != wantRet || gotSeen != wantSeen {
			t.Fatalf("state %d (size %d, pid %d, spamSeen before %v): spamLocked = %v, spamSeen %v; old rule = %v, spamSeen %v",
				i, size, pid, initial, gotRet, gotSeen, wantRet, wantSeen)
		}
		if gotRet {
			trues++
		} else {
			falses++
		}
		if initial && short && !wantRet {
			blockedBySeen++
		}
	}
	t.Logf("states %d: true %d, false %d, quota reset %d, flag set before %d, more than 50 buffers %d",
		states, trues, falses, resets, blockedBySeen, over50)
	if slices.Contains([]int{trues, falses, resets, blockedBySeen, over50}, 0) {
		t.Fatalf("random states miss a case: true %d, false %d, reset %d, flag set %d, over 50 %d",
			trues, falses, resets, blockedBySeen, over50)
	}
}

// TestExtendedTake checks that TakeExtendedError returns the error once.
func TestExtendedTake(t *testing.T) {
	e := newPair(t)
	if got := e.ct.TakeExtendedError(); got.Command != linux.BR_OK || got.Param != 0 {
		t.Fatalf("unset TakeExtendedError() = %+v, want Command BR_OK and Param 0", got)
	}

	// A call to a handle that does not exist fails with EINVAL.
	e.ct.Transact(&TxnInput{Handle: 99, Code: 7})
	wantCodes(t, readRets(t, e.ct), linux.BR_FAILED_REPLY)
	e.d.lock()
	id := e.d.nextID
	e.d.unlock()
	got := e.ct.TakeExtendedError()
	if got.ID != uint32(id) || got.Command != linux.BR_FAILED_REPLY || got.Param != -errINVAL {
		t.Errorf("TakeExtendedError() = %+v, want ID %d, Command BR_FAILED_REPLY, Param %d", got, id, -errINVAL)
	}

	// The value is cleared, so the second call returns BR_OK and 0.
	if got := e.ct.TakeExtendedError(); got.Command != linux.BR_OK || got.Param != 0 {
		t.Errorf("second TakeExtendedError() = %+v, want Command BR_OK and Param 0", got)
	}
}
