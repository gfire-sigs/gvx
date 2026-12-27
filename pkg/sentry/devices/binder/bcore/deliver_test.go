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
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// ret is one decoded return command. Fields that a code does not use stay zero.
type ret struct {
	code   uint32
	td     linux.BinderTransactionData
	secctx uint64
	ptr    uint64
	cookie uint64
	owner  any
}

// finishBytes returns the bytes of the delivery dl and commits it. It calls
// EncodeDelivery first, because the commit frees the buffer of a one-way call and
// of a reply, and then the bytes are gone.
func finishBytes(th *Thread, dl *Delivery) []byte {
	b := th.EncodeDelivery(dl)
	th.FinishDelivery(dl)
	return b
}

// retSize returns the size of the return command code. Unlike stressReturnSize, it
// also knows BR_OK. The second result is false for an unknown code.
func retSize(code uint32) (int, bool) {
	if code == linux.BR_OK {
		return 4, true
	}
	return stressReturnSize(code)
}

// decodeRetTxn decodes the binder_transaction_data in b, which starts with the
// code of the command.
func decodeRetTxn(b []byte) linux.BinderTransactionData {
	le := binary.LittleEndian
	return linux.BinderTransactionData{
		Target:      le.Uint64(b[4:12]),
		Cookie:      le.Uint64(b[12:20]),
		Code:        le.Uint32(b[20:24]),
		Flags:       le.Uint32(b[24:28]),
		SenderPID:   le.Uint32(b[28:32]),
		SenderEUID:  le.Uint32(b[32:36]),
		DataSize:    le.Uint64(b[36:44]),
		OffsetsSize: le.Uint64(b[44:52]),
		Buffer:      le.Uint64(b[52:60]),
		Offsets:     le.Uint64(b[60:68]),
	}
}

// decodeRetBytes decodes every command in b. A transaction gets owner.
func decodeRetBytes(t *testing.T, b []byte, owner any) []ret {
	t.Helper()
	le := binary.LittleEndian
	var rs []ret
	for len(b) > 0 {
		if len(b) < 4 {
			t.Fatalf("%d leftover bytes, want a whole command", len(b))
		}
		code := le.Uint32(b[0:4])
		n, ok := retSize(code)
		if !ok {
			t.Fatalf("unknown return code %#x", code)
		}
		if len(b) < n {
			t.Fatalf("return code %#x has %d bytes, want %d", code, len(b), n)
		}
		r := ret{code: code}
		switch n {
		case 68, 76:
			r.td = decodeRetTxn(b)
			if n == 76 {
				r.secctx = le.Uint64(b[68:76])
			}
			r.owner = owner
		case 20:
			r.ptr = le.Uint64(b[4:12])
			r.cookie = le.Uint64(b[12:20])
		case 12:
			r.cookie = le.Uint64(b[4:12])
		}
		rs = append(rs, r)
		b = b[n:]
	}
	return rs
}

// drainRets takes items until one of them stops the read. It finishes each
// delivery. It does not call BeginRead or FinishRead.
func drainRets(t *testing.T, th *Thread) []ret {
	t.Helper()
	var rs []ret
	for {
		it := th.Next(4096)
		if it == nil {
			return rs
		}
		if dl := it.Delivery; dl != nil {
			rs = append(rs, decodeRetBytes(t, finishBytes(th, dl), dl.Owner)...)
		} else {
			rs = append(rs, decodeRetBytes(t, it.Bytes, nil)...)
		}
		if it.Stop {
			return rs
		}
	}
}

// readRets runs one read of th as the glue does, and returns the decoded commands.
func readRets(t *testing.T, th *Thread) []ret {
	t.Helper()
	th.BeginRead()
	rs := drainRets(t, th)
	th.FinishRead(false)
	return rs
}

// retCodes returns the codes of rs, in order.
func retCodes(rs []ret) []uint32 {
	var codes []uint32
	for _, r := range rs {
		codes = append(codes, r.code)
	}
	return codes
}

// wantCodes checks that rs holds exactly the given codes, in order.
func wantCodes(t *testing.T, rs []ret, codes ...uint32) {
	t.Helper()
	if got := retCodes(rs); !slices.Equal(got, codes) {
		t.Fatalf("return codes = %#x, want %#x", got, codes)
	}
}

// roundTripCall fails the test unless S got the call of TestCallReplyRoundTrip.
func roundTripCall(t *testing.T, e *pair, call ret) {
	t.Helper()
	if call.td.Target != 0x5000 || call.td.Cookie != 0x6000 {
		t.Errorf("target, cookie = %#x, %#x, want 0x5000, 0x6000", call.td.Target, call.td.Cookie)
	}
	if call.td.Code != 7 || call.td.Flags != linux.TF_ACCEPT_FDS {
		t.Errorf("code, flags = %d, %#x, want 7, %#x", call.td.Code, call.td.Flags, linux.TF_ACCEPT_FDS)
	}
	if call.td.SenderPID != 0 || call.td.SenderEUID != 2000 {
		t.Errorf("sender PID, EUID = %d, %d, want 0, 2000", call.td.SenderPID, call.td.SenderEUID)
	}
	if call.td.DataSize != 13 || call.td.OffsetsSize != 0 {
		t.Errorf("data size, offsets size = %d, %d, want 13, 0", call.td.DataSize, call.td.OffsetsSize)
	}
	// S has an empty buffer, so the call starts at offset 0.
	if call.td.Buffer != 0x10000 {
		t.Errorf("buffer = %#x, want 0x10000", call.td.Buffer)
	}
	if call.td.Offsets != 0x10000+16 {
		t.Errorf("offsets = %#x, want %#x", call.td.Offsets, 0x10000+16)
	}
	if call.owner != "c-owner" {
		t.Errorf("owner = %v, want c-owner", call.owner)
	}
	if got := string(e.smem[:13]); got != "call-data-13b" {
		t.Errorf("S buffer = %q, want %q", got, "call-data-13b")
	}
}

// roundTripReply fails the test unless C got the reply of TestCallReplyRoundTrip.
func roundTripReply(t *testing.T, e *pair, rep ret) {
	t.Helper()
	if rep.td.Target != 0 || rep.td.Cookie != 0 {
		t.Errorf("reply target, cookie = %#x, %#x, want 0, 0", rep.td.Target, rep.td.Cookie)
	}
	if rep.td.Code != 8 || rep.td.SenderEUID != 1000 {
		t.Errorf("reply code, EUID = %d, %d, want 8, 1000", rep.td.Code, rep.td.SenderEUID)
	}
	if rep.td.DataSize != 11 || rep.td.OffsetsSize != 0 {
		t.Errorf("reply data size, offsets size = %d, %d, want 11, 0", rep.td.DataSize, rep.td.OffsetsSize)
	}
	if rep.td.Buffer != 0x20000 || rep.td.Offsets != 0x20000+16 {
		t.Errorf("reply buffer, offsets = %#x, %#x, want 0x20000, %#x", rep.td.Buffer, rep.td.Offsets, 0x20000+16)
	}
	if rep.owner != nil {
		t.Errorf("reply owner = %v, want nil", rep.owner)
	}
	if got := string(e.cmem[:11]); got != "reply-data!" {
		t.Errorf("C buffer = %q, want %q", got, "reply-data!")
	}
}

// TestCallReplyRoundTrip checks a call and its reply through the read path.
func TestCallReplyRoundTrip(t *testing.T) {
	e := newPair(t)
	// 13 bytes: the offsets address must round the data size up to 16.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ACCEPT_FDS, Data: []byte("call-data-13b")})

	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	call := rs[0]
	roundTripCall(t, e, call)

	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("reply-data!")})
	rs = readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	rep := rs[1]
	roundTripReply(t, e, rep)

	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	e.d.lock()
	if e.st.stack != nil || e.ct.stack != nil {
		t.Errorf("stacks = %p, %p, want nil, nil", e.st.stack, e.ct.stack)
	}
	if e.s.outstanding != 0 || e.c.outstanding != 0 {
		t.Errorf("outstanding = %d, %d, want 0, 0", e.s.outstanding, e.c.outstanding)
	}
	e.d.unlock()

	if got := e.s.FreeBuffer(call.td.Buffer); got != nil {
		t.Errorf("S FreeBuffer() = %v, want nil", got)
	}
	if got := e.c.FreeBuffer(rep.td.Buffer); got != nil {
		t.Errorf("C FreeBuffer() = %v, want nil", got)
	}
	if got := e.counts(); got.sFree != 64<<10 || got.cFree != 64<<10 || got.sBuffers != 0 || got.cBuffers != 0 {
		t.Errorf("after both frees: %+v, want both spaces free and no buffers", got)
	}
}

// TestFreeBeforeReply checks that S can free the call buffer before it replies.
func TestFreeBeforeReply(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("free-first")})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	e.d.lock()
	x := e.st.stack
	b := e.s.buffers[rs[0].td.Buffer-0x10000]
	e.d.unlock()
	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("FreeBuffer() = %v, want nil", got)
	}
	e.d.lock()
	if x.buf != nil || b.t != nil {
		t.Errorf("after the free: x.buf = %p, b.t = %p, want nil, nil", x.buf, b.t)
	}
	e.d.unlock()
	e.st.Transact(&TxnInput{Reply: true, Data: []byte("ok")})
	rs = readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	if got := string(e.cmem[:2]); got != "ok" {
		t.Errorf("C buffer = %q, want %q", got, "ok")
	}
	if got := e.counts(); got.sFree != 64<<10 || got.sBuffers != 0 {
		t.Errorf("S space: free = %d, buffers = %d, want %d, 0", got.sFree, got.sBuffers, 64<<10)
	}
}

// TestWrongFree checks that a free of an unknown address, an address inside a
// buffer, an early address, or an address below the base changes nothing.
func TestWrongFree(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("0123456789abcdef")})
	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	dl := it.Delivery
	before := e.counts()
	// Before FinishDelivery the buffer is not free-able.
	if got := e.s.FreeBuffer(0x10000); got != nil {
		t.Errorf("FreeBuffer(before delivery) = %v, want nil", got)
	}
	if got := e.counts(); got != before {
		t.Errorf("counts after the early free = %+v, want %+v", got, before)
	}
	rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	addr := rs[0].td.Buffer
	before = e.counts()
	cases := []struct {
		name string
		addr uint64
	}{
		{"unknown address", 0x10000 + 0x7777},
		{"inside a buffer", addr + 8},
		{"below the base", addr - 8},
	}
	for _, c := range cases {
		if got := e.s.FreeBuffer(c.addr); got != nil {
			t.Errorf("FreeBuffer(%s) = %v, want nil", c.name, got)
		}
		if got := e.counts(); got != before {
			t.Errorf("counts after the %s free = %+v, want %+v", c.name, got, before)
		}
	}
	if got := e.s.FreeBuffer(addr); got != nil {
		t.Errorf("FreeBuffer(valid) = %v, want nil", got)
	}
	after := e.counts()
	if after.sBuffers != 0 || after.sFree != 64<<10 {
		t.Errorf("after the valid free: buffers = %d, free = %d, want 0, %d", after.sBuffers, after.sFree, 64<<10)
	}
	if got := e.s.FreeBuffer(addr); got != nil {
		t.Errorf("second FreeBuffer() = %v, want nil", got)
	}
	if got := e.counts(); got != after {
		t.Errorf("counts after the second free = %+v, want %+v", got, after)
	}
}

// TestAsyncAdvance checks that freeing a one-way buffer makes the next one-way call ready.
func TestAsyncAdvance(t *testing.T) {
	e := newPair(t)
	for code := uint32(1); code <= 3; code++ {
		e.ct.Transact(&TxnInput{Handle: 0, Code: code, Flags: linux.TF_ONE_WAY, Data: []byte("async")})
	}
	e.checkChain(t, []uint32{1}, []uint32{2, 3}, true)

	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	e.checkChain(t, nil, []uint32{2, 3}, true)

	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("FreeBuffer() = %v, want nil", got)
	}
	e.checkChain(t, []uint32{2}, []uint32{3}, true)
	rs = readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if rs[0].td.Code != 2 {
		t.Errorf("next one-way code = %d, want 2", rs[0].td.Code)
	}
}

// TestSmallRead checks that a read with too little space removes nothing.
func TestSmallRead(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	e.d.unlock()
	if it := e.st.Next(MaxItem - 1); it != nil {
		t.Fatalf("Next(MaxItem-1) = %+v, want nil", it)
	}
	e.d.lock()
	if n := len(queueWork(&e.st.todo)); n != 1 || !e.st.processTodo {
		t.Errorf("todo items = %d, processTodo = %v, want 1, true", n, e.st.processTodo)
	}
	e.d.unlock()
	it := e.st.Next(MaxItem)
	if it == nil {
		t.Fatalf("Next(MaxItem) = nil, want the complete item")
	}
	wantCodes(t, decodeRetBytes(t, it.Bytes, nil), linux.BR_TRANSACTION_COMPLETE)
}

// TestFailDeliveryCall checks that a failed call gives the caller BR_FAILED_REPLY
// and frees the space of the call.
func TestFailDeliveryCall(t *testing.T) {
	e := newPair(t)
	before := e.counts()
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("fail-call")})
	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	if got := e.st.FailDelivery(it.Delivery); got != nil {
		t.Errorf("FailDelivery() = %+v, want nil for a call", got)
	}
	e.st.FinishRead(false)
	if got := e.counts(); got.sFree != before.sFree || got.sBuffers != 0 {
		t.Errorf("S space: free = %d, buffers = %d, want %d, 0", got.sFree, got.sBuffers, before.sFree)
	}
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
	if got := e.counts(); got != before {
		t.Errorf("counts after the failure = %+v, want %+v", got, before)
	}
}

// TestFailDeliveryReply checks that a reply that fails gives the reader BR_FAILED_REPLY.
func TestFailDeliveryReply(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("reply")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{Reply: true, Data: []byte("fail-reply")})

	e.ct.BeginRead()
	first := e.ct.Next(4096)
	if first == nil || first.Delivery != nil {
		t.Fatalf("first item = %+v, want the complete item", first)
	}
	wantCodes(t, decodeRetBytes(t, first.Bytes, nil), linux.BR_TRANSACTION_COMPLETE)
	it := e.ct.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("second item = %+v, want the reply delivery", it)
	}
	got := e.ct.FailDelivery(it.Delivery)
	if got == nil || !got.Stop {
		t.Fatalf("FailDelivery() = %+v, want an item with Stop", got)
	}
	wantCodes(t, decodeRetBytes(t, got.Bytes, nil), linux.BR_FAILED_REPLY)
	e.ct.FinishRead(false)
	if c := e.counts(); c.cFree != 64<<10 || c.cBuffers != 0 || c.cOut != 0 {
		t.Errorf("C space: free = %d, buffers = %d, outstanding = %d, want %d, 0, 0", c.cFree, c.cBuffers, c.cOut, 64<<10)
	}
}

// TestSecurityLabel checks the label area of a call to a node with a security context.
func TestSecurityLabel(t *testing.T) {
	e := newPairNoManager(t, 64<<10)
	if err := e.s.SetContextManager(1000, 0x5000, 0x6000, linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("label")})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION_SEC_CTX)
	// The data is 5 bytes, so the label starts 8 bytes into the buffer.
	if wantAddr := rs[0].td.Buffer + 8; rs[0].secctx != wantAddr {
		t.Fatalf("secctx = %#x, want %#x", rs[0].secctx, wantAddr)
	}
	off := rs[0].secctx - 0x10000
	wantLabel := SecLabel + "\x00"
	if got := string(e.smem[off : off+uint64(len(wantLabel))]); got != wantLabel {
		t.Errorf("label = %q, want %q", got, wantLabel)
	}
}

// TestFailDeliveryOneWay checks that a failed one-way call sends nothing to the
// sender and makes the next one-way call of the node ready.
func TestFailDeliveryOneWay(t *testing.T) {
	e := newPair(t)
	before := e.counts()
	for _, code := range []uint32{1, 2} {
		e.ct.Transact(&TxnInput{Handle: 0, Code: code, Flags: linux.TF_ONE_WAY, Data: []byte("oneway")})
	}
	e.checkChain(t, []uint32{1}, []uint32{2}, true)

	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	if got := e.st.FailDelivery(it.Delivery); got != nil {
		t.Errorf("FailDelivery() = %+v, want nil for a one-way call", got)
	}
	e.st.FinishRead(false)

	// The failed call frees its space. The second call is ready now.
	if got := e.counts(); got.sBuffers != 1 {
		t.Errorf("S buffers = %d, want 1", got.sBuffers)
	}
	e.checkChain(t, []uint32{2}, nil, true)

	// The sender gets only the two completes, and no error.
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION_COMPLETE)

	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if rs[0].td.Code != 2 {
		t.Errorf("code = %d, want 2", rs[0].td.Code)
	}
	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("FreeBuffer() = %v, want nil", got)
	}
	if got := e.counts(); got != before {
		t.Errorf("counts after both one-way calls = %+v, want %+v", got, before)
	}
}

// TestFailDeliveryFiles checks that the files of a call are released once.
func TestFailDeliveryFiles(t *testing.T) {
	t.Run("fail", func(t *testing.T) {
		e := newPair(t)
		f := &fakeFile{}
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("files")})
		e.d.lock()
		queueWork(&e.s.todo)[0].txn.files = []FileFix{{Off: 0, File: f}}
		e.d.unlock()

		e.st.BeginRead()
		it := e.st.Next(4096)
		if it == nil || it.Delivery == nil {
			t.Fatalf("Next() = %+v, want a delivery", it)
		}
		e.st.FailDelivery(it.Delivery)
		e.st.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("releases after FailDelivery = %d, want 1", f.releases)
		}
	})

	t.Run("finish", func(t *testing.T) {
		e := newPair(t)
		f := &fakeFile{}
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("files")})
		e.d.lock()
		queueWork(&e.s.todo)[0].txn.files = []FileFix{{Off: 0, File: f}}
		e.d.unlock()

		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if f.releases != 1 {
			t.Errorf("releases after FinishDelivery = %d, want 1", f.releases)
		}
		// The reply of the call must not release the file again.
		e.st.Transact(&TxnInput{Reply: true, Data: []byte("r")})
		if f.releases != 1 {
			t.Errorf("releases after the reply = %d, want 1", f.releases)
		}
		if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
			t.Errorf("FreeBuffer() = %v, want nil", got)
		}
		if f.releases != 1 {
			t.Errorf("releases after FreeBuffer = %d, want 1", f.releases)
		}
	})
}

// TestCallNextOrder checks that the thread queue comes before the process queue,
// and that a thread with a stack takes no process work.
func TestCallNextOrder(t *testing.T) {
	e := newPair(t)
	pushProcess := func() {
		e.d.lock()
		e.s.todo.push(work{kind: workComplete, code: linux.BR_NOOP})
		e.s.todo.push(work{kind: workComplete, code: linux.BR_DEAD_REPLY})
		e.d.unlock()
	}

	// The thread has no work when the read begins, so it may take process work.
	pushProcess()
	e.st.BeginRead()
	e.d.lock()
	e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	e.st.enqueue(work{kind: workComplete, code: linux.BR_OK})
	e.d.unlock()
	rs := drainRets(t, e.st)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_OK, linux.BR_NOOP, linux.BR_DEAD_REPLY)

	// A thread with a stack takes no process work. The thread st belongs to S,
	// so the process items must stay on the queue of S.
	pushProcess()
	e.d.lock()
	e.st.stack = &txn{d: e.d}
	e.d.unlock()
	wantCodes(t, readRets(t, e.st))
	e.d.lock()
	e.st.stack = nil
	if n := len(queueWork(&e.s.todo)); n != 2 {
		t.Errorf("process items = %d, want 2", n)
	}
	e.d.unlock()

	// A thread without a stack takes the process items in order.
	wantCodes(t, readRets(t, e.st), linux.BR_NOOP, linux.BR_DEAD_REPLY)
}

// TestCallNextFlag checks that processTodo follows the thread queue.
func TestCallNextFlag(t *testing.T) {
	e := newPair(t)
	e.d.lock()
	e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	e.st.enqueue(work{kind: workComplete, code: linux.BR_OK})
	e.d.unlock()
	if it := e.st.Next(4096); it == nil {
		t.Fatalf("first Next() = nil, want an item")
	}
	e.d.lock()
	if !e.st.processTodo {
		t.Errorf("processTodo = false with one item left, want true")
	}
	e.d.unlock()
	if it := e.st.Next(4096); it == nil {
		t.Fatalf("second Next() = nil, want an item")
	}
	e.d.lock()
	if e.st.processTodo {
		t.Errorf("processTodo = true after the last item, want false")
	}
	e.d.unlock()

	// A removed node leaves the flag set. Next must clear it.
	n := e.ownerNode(e.s, 0x7000, 0x7100)
	e.d.lock()
	e.st.enqueue(work{kind: workNode, node: n})
	e.st.todo.removeNode(n)
	if !e.st.processTodo {
		t.Errorf("processTodo = false after the removal, want true: the premise of this check")
	}
	e.d.unlock()
	if it := e.st.Next(4096); it != nil {
		t.Errorf("Next() = %+v after the removal, want nil", it)
	}
	e.d.lock()
	if e.st.processTodo {
		t.Errorf("processTodo = true after Next with no work, want false")
	}
	e.d.unlock()
}

// TestCallNextErrors checks the return error and the reply error rows.
func TestCallNextErrors(t *testing.T) {
	e := newPair(t)
	complete := work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE}

	e.d.lock()
	e.st.setReturnErrorLocked(linux.BR_FAILED_REPLY)
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_FAILED_REPLY)
	e.d.lock()
	if e.st.returnErr != 0 {
		t.Errorf("returnErr = %#x after the read, want 0", e.st.returnErr)
	}
	// A return error with code 0 is skipped.
	e.st.enqueue(work{kind: workReturnError})
	e.st.enqueue(complete)
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

	e.d.lock()
	e.st.replyErr = linux.BR_DEAD_REPLY
	e.st.enqueue(work{kind: workReplyError})
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_DEAD_REPLY)
	e.d.lock()
	if e.st.replyErr != 0 {
		t.Errorf("replyErr = %#x after the read, want 0", e.st.replyErr)
	}
	// A reply error with code 0 is skipped.
	e.st.enqueue(work{kind: workReplyError})
	e.st.enqueue(complete)
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
}

// TestCallNextDeath checks the three death kinds: their bytes, their stop, and p.delivered.
func TestCallNextDeath(t *testing.T) {
	e := newPair(t)
	dn := &death{cookie: 0x9100, kind: deathNotify}
	dc := &death{cookie: 0x9200, kind: deathNotifyAndClear}
	dr := &death{cookie: 0x9300, kind: deathCleared}
	complete := work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE}

	// BR_DEAD_BINDER stops the read, so the complete waits.
	e.d.lock()
	e.st.enqueue(work{kind: workDeath, death: dn})
	e.st.enqueue(complete)
	e.d.unlock()
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_DEAD_BINDER)
	if rs[0].cookie != 0x9100 {
		t.Errorf("cookie = %#x, want 0x9100", rs[0].cookie)
	}
	e.d.lock()
	if !slices.Equal(e.s.delivered, []*death{dn}) {
		t.Errorf("delivered = %d deaths, want the one death", len(e.s.delivered))
	}
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

	// deathNotifyAndClear has the same bytes and stop, and it is delivered too.
	e.d.lock()
	e.st.enqueue(work{kind: workDeath, death: dc})
	e.st.enqueue(complete)
	e.d.unlock()
	rs = readRets(t, e.st)
	wantCodes(t, rs, linux.BR_DEAD_BINDER)
	if rs[0].cookie != 0x9200 {
		t.Errorf("cookie = %#x, want 0x9200", rs[0].cookie)
	}
	e.d.lock()
	if !slices.Equal(e.s.delivered, []*death{dn, dc}) {
		t.Errorf("delivered after the second death = %d deaths, want 2", len(e.s.delivered))
	}
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

	// deathCleared does not stop the read, and it is not delivered.
	e.d.lock()
	e.st.enqueue(work{kind: workDeath, death: dr})
	e.st.enqueue(complete)
	e.d.unlock()
	rs = readRets(t, e.st)
	wantCodes(t, rs, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE, linux.BR_TRANSACTION_COMPLETE)
	if rs[0].cookie != 0x9300 {
		t.Errorf("cookie = %#x, want 0x9300", rs[0].cookie)
	}
	e.d.lock()
	if !slices.Equal(e.s.delivered, []*death{dn, dc}) {
		t.Errorf("delivered after deathCleared = %d deaths, want 2", len(e.s.delivered))
	}
	e.d.unlock()
}

// TestCallNextFreedTxn checks that a call without a buffer is skipped and freed.
func TestCallNextFreedTxn(t *testing.T) {
	e := newPair(t)
	x := &txn{d: e.d, toProc: e.s}
	e.d.lock()
	e.s.outstanding = 1
	e.st.enqueue(work{kind: workTxn, txn: x})
	e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	e.d.unlock()
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	e.d.lock()
	if e.s.outstanding != 0 || x.toProc != nil {
		t.Errorf("outstanding = %d, toProc = %p, want 0, nil", e.s.outstanding, x.toProc)
	}
	e.d.unlock()
}

// TestCallNextNode checks a node item with two commands, and a node item without a change.
func TestCallNextNode(t *testing.T) {
	e := newPair(t)
	n := e.ownerNode(e.s, 0x7000, 0x7100)
	m := e.ownerNode(e.s, 0x7200, 0x7300)
	e.d.lock()
	// n gets a strong count, so its first item holds both BR_INCREFS and BR_ACQUIRE.
	n.localStrong = 1
	// m already has its flags and counts, so its item changes nothing.
	m.hasWeak, m.hasStrong = true, true
	m.localStrong, m.localWeak = 1, 1
	e.st.enqueue(work{kind: workNode, node: m})
	e.st.enqueue(work{kind: workNode, node: n})
	e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
	e.d.unlock()

	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)
	for _, r := range rs[:2] {
		if r.ptr != 0x7000 || r.cookie != 0x7100 {
			t.Errorf("node command %#x: ptr, cookie = %#x, %#x, want 0x7000, 0x7100", r.code, r.ptr, r.cookie)
		}
	}
}

// TestCallNestedRoundTrip checks a call that S answers with a call back to C.
func TestCallNestedRoundTrip(t *testing.T) {
	e := newPair(t)
	// S holds a strong reference to a node of C, so S can call back into C.
	nC := e.ownerNode(e.c, 0x7400, 0x7500)
	r := e.refTo(t, e.s, nC, true)

	// C calls S. The read of st stops at the call, and st waits for the reply.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 1, Data: []byte("outer")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)

	// S calls C back. The nested call goes to ct, which still waits for its own call.
	e.st.Transact(&TxnInput{Handle: r.handle, Code: 2, Data: []byte("inner")})
	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION)
	if rs[1].td.Code != 2 {
		t.Errorf("nested call code = %d, want 2", rs[1].td.Code)
	}

	// ct replies to the nested call. st gets its complete and the reply.
	e.ct.Transact(&TxnInput{Reply: true, Code: 3, Data: []byte("inner-reply")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	// st replies to the first call. ct gets its complete and the reply.
	e.st.Transact(&TxnInput{Reply: true, Code: 4, Data: []byte("outer-reply")})
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

	e.d.lock()
	if e.st.stack != nil || e.ct.stack != nil {
		t.Errorf("stacks = %p, %p, want nil, nil", e.st.stack, e.ct.stack)
	}
	if e.s.outstanding != 0 || e.c.outstanding != 0 {
		t.Errorf("outstanding = %d, %d, want 0, 0", e.s.outstanding, e.c.outstanding)
	}
	e.d.unlock()
}

// TestCallOneWayDelivery checks that a one-way delivery has no owner and no stack.
func TestCallOneWayDelivery(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 5, Flags: linux.TF_ONE_WAY, Data: []byte("one-way")})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if rs[0].owner != nil {
		t.Errorf("owner = %v, want nil for a one-way call", rs[0].owner)
	}
	if rs[0].td.Flags != linux.TF_ONE_WAY {
		t.Errorf("flags = %#x, want %#x", rs[0].td.Flags, linux.TF_ONE_WAY)
	}
	off := rs[0].td.Buffer - 0x10000
	e.d.lock()
	b, ok := e.s.buffers[off]
	if !ok {
		t.Fatalf("no buffer at offset %d", off)
	}
	if e.st.stack != nil {
		t.Errorf("stack = %p, want nil", e.st.stack)
	}
	if !b.allowFree {
		t.Errorf("allowFree = false, want true")
	}
	if e.s.outstanding != 0 {
		t.Errorf("outstanding = %d, want 0", e.s.outstanding)
	}
	if !e.d.mgr.hasAsync {
		t.Errorf("hasAsync = false before FreeBuffer, want true")
	}
	e.d.unlock()

	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("FreeBuffer() = %v, want nil", got)
	}
	e.d.lock()
	if e.d.mgr.hasAsync {
		t.Errorf("hasAsync = true after FreeBuffer, want false")
	}
	e.d.unlock()
}

// TestCallReplyOneWayFlag checks that a reply with TF_ONE_WAY is still a reply.
func TestCallReplyOneWayFlag(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("reply-flag")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{Reply: true, Flags: linux.TF_ONE_WAY, Data: []byte("r")})
	rs := readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	if rs[1].td.Flags != linux.TF_ONE_WAY {
		t.Errorf("reply flags = %#x, want %#x", rs[1].td.Flags, linux.TF_ONE_WAY)
	}
	if e.c.outstanding != 0 {
		t.Errorf("C outstanding = %d, want 0", e.c.outstanding)
	}
}

// TestFreeReturnsFDs checks that a free returns the descriptor numbers of a
// held array, and that a second free returns nothing.
func TestFreeReturnsFDs(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("0123456789abcdef")})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	addr := rs[0].td.Buffer
	off := addr - 0x10000
	// Two descriptor numbers, written where the held array points.
	binary.LittleEndian.PutUint32(e.smem[off:], 7)
	binary.LittleEndian.PutUint32(e.smem[off+4:], 9)
	e.d.lock()
	b, ok := e.s.buffers[off]
	if !ok {
		t.Fatalf("no buffer at offset %d", off)
	}
	b.held = append(b.held, held{kind: heldFDArray, off: off, num: 2})
	e.d.unlock()

	if got := e.s.FreeBuffer(addr); !slices.Equal(got, []int32{7, 9}) {
		t.Errorf("FreeBuffer() = %v, want [7 9]", got)
	}
	if got := e.s.FreeBuffer(addr); got != nil {
		t.Errorf("second FreeBuffer() = %v, want nil", got)
	}
}

// TestCallFreedInFlight checks the defensive guard for a call whose buffer is
// freed while its delivery is in flight. The design does not reach this state,
// so the test only checks that nothing panics and nothing is sent.
func TestCallFreedInFlight(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("in-flight")})
	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	e.d.lock()
	it.Delivery.x.freeLocked()
	e.d.unlock()
	if got := e.st.EncodeDelivery(it.Delivery); got != nil {
		t.Errorf("EncodeDelivery() = %x, want nil", got)
	}
	e.st.FinishDelivery(it.Delivery)
	e.st.FinishRead(false)
	e.d.lock()
	if e.st.stack != nil || e.s.outstanding != 0 {
		t.Errorf("stack = %p, outstanding = %d, want nil, 0", e.st.stack, e.s.outstanding)
	}
	e.d.unlock()

	// The same for FailDelivery. The caller is another thread with no stack.
	ct2 := e.c.Thread(3)
	ct2.Transact(&TxnInput{Handle: 0, Code: 8, Data: []byte("in-flight-2")})
	e.st.BeginRead()
	it = e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	e.d.lock()
	it.Delivery.x.freeLocked()
	e.d.unlock()
	if got := e.st.FailDelivery(it.Delivery); got != nil {
		t.Errorf("FailDelivery() = %+v, want nil for a call", got)
	}
	e.st.FinishRead(false)
	wantCodes(t, readRets(t, ct2), linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
}

// TestCallNextThenWait checks PrepareWait after Next has emptied the thread queue.
func TestCallNextThenWait(t *testing.T) {
	e := newPair(t)
	// One node item without a change is in the thread queue.
	m := e.ownerNode(e.s, 0x7200, 0x7300)
	e.d.lock()
	m.hasWeak, m.hasStrong = true, true
	m.localStrong, m.localWeak = 1, 1
	e.st.enqueue(work{kind: workNode, node: m})
	e.d.unlock()
	// One one-way call is in the process queue.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("first")})

	e.st.BeginRead()
	if it := e.st.Next(4096); it != nil {
		t.Fatalf("Next() = %+v, want nil: the node item has no change", it)
	}
	// The thread has no work left, so it must wait for process work, not block.
	if ch := e.st.PrepareWait(); ch != nil {
		t.Fatalf("PrepareWait() returned a channel, want nil: process work waits")
	}
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want the delivery of the call", it)
	}
	wantCodes(t, decodeRetBytes(t, finishBytes(e.st, it.Delivery), it.Delivery.Owner), linux.BR_TRANSACTION)
	e.st.FinishRead(false)

	// Second case: the same thread, with an empty process queue, waits.
	e.st.BeginRead()
	if it := e.st.Next(4096); it != nil {
		t.Fatalf("Next() = %+v, want nil: no work waits", it)
	}
	ch := e.st.PrepareWait()
	if ch == nil {
		t.Fatalf("PrepareWait() = nil, want a channel: no work waits")
	}
	e.d.lock()
	if !slices.Contains(e.s.waiting, e.st) {
		t.Errorf("the thread is not in the waiting list")
	}
	e.d.unlock()

	// A call that arrives now goes to the waiting thread.
	e.c.Thread(4).Transact(&TxnInput{Handle: 0, Code: 2, Data: []byte("second")})
	if n := len(ch); n != 1 {
		t.Errorf("wake channel holds %d tokens, want 1", n)
	}
	e.d.lock()
	if n := countKind(&e.st.todo, workTxn); n != 1 {
		t.Errorf("thread work items = %d, want 1", n)
	}
	if len(e.s.waiting) != 0 {
		t.Errorf("waiting threads = %d, want 0", len(e.s.waiting))
	}
	e.d.unlock()
	e.st.EndWait()
	it = e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want the delivery of the second call", it)
	}
	wantCodes(t, decodeRetBytes(t, finishBytes(e.st, it.Delivery), it.Delivery.Owner), linux.BR_TRANSACTION)
	e.st.FinishRead(false)
}

// TestCallDeliveryFiles checks that a delivery lists each file with its offset.
func TestCallDeliveryFiles(t *testing.T) {
	e := newPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("two-files")})
	e.d.lock()
	queueWork(&e.s.todo)[0].txn.files = []FileFix{{Off: 8, File: f1}, {Off: 16, File: f2}}
	e.d.unlock()

	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	dl := it.Delivery
	if len(dl.Files) != 2 {
		t.Fatalf("Files has %d entries, want 2", len(dl.Files))
	}
	if dl.Files[0].Off != 8 || dl.Files[0].File != File(f1) || dl.Files[1].Off != 16 || dl.Files[1].File != File(f2) {
		t.Errorf("Files = %+v, want offsets 8 and 16 with the two files", dl.Files)
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("releases = %d, %d, want 1, 1", f1.releases, f2.releases)
	}
}

// TestCallReplyOwner checks that the delivery of a reply has no owner, even
// when the reply sets one.
func TestCallReplyOwner(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("owner")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("r")})

	e.ct.BeginRead()
	if it := e.ct.Next(4096); it == nil || it.Delivery != nil {
		t.Fatalf("first Next() = %+v, want the complete item", it)
	}
	it := e.ct.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("second Next() = %+v, want the reply delivery", it)
	}
	if it.Delivery.Owner != nil {
		t.Errorf("reply Delivery.Owner = %v, want nil", it.Delivery.Owner)
	}
	wantCodes(t, decodeRetBytes(t, finishBytes(e.ct, it.Delivery), it.Delivery.Owner), linux.BR_REPLY)
	e.ct.FinishRead(false)
}

// TestCallSenderEUID checks that each delivery has the KUID of the opener of its
// sender process. S has KUID 4001, and C has KUID 4002.
func TestCallSenderEUID(t *testing.T) {
	e := newPairOpts(t, 64<<10,
		ProcOptions{PID: 100, KUID: 4001},
		ProcOptions{PID: 200, KUID: 4002})
	if err := e.s.SetContextManager(4001, 0x5000, 0x6000, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}

	// A call from C has the KUID of C.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if got := rs[0].td.SenderEUID; got != 4002 {
		t.Errorf("call sender EUID = %d, want 4002", got)
	}

	// A reply from S has the KUID of S.
	e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("reply")})
	rs = readRets(t, e.ct)
	wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	if got := rs[1].td.SenderEUID; got != 4001 {
		t.Errorf("reply sender EUID = %d, want 4001", got)
	}
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

	// A one-way call from C has the KUID of C.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 9, Flags: linux.TF_ONE_WAY, Data: []byte("one-way")})
	rs = readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if got := rs[0].td.SenderEUID; got != 4002 {
		t.Errorf("one-way sender EUID = %d, want 4002", got)
	}
}

// TestSetKUID checks that a call carries the KUID of its sender at the time of
// Transact. A later change of the KUID does not reach the queued call.
func TestSetKUID(t *testing.T) {
	e := newPairOpts(t, 64<<10,
		ProcOptions{PID: 100, KUID: 4001},
		ProcOptions{PID: 200, KUID: 4002})
	if err := e.s.SetContextManager(4001, 0x5000, 0x6000, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	// Each call needs its own sender thread and its own server thread, so the
	// first call keeps its stack while the second one is sent.
	ct2 := e.c.Thread(4)
	st2 := e.s.Thread(3)

	// The first call is queued with KUID 4002.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("first")})
	e.c.SetKUID(5002)
	// The second call is sent after the change, so it carries KUID 5002.
	ct2.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("second")})

	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if got := rs[0].td.SenderEUID; got != 4002 {
		t.Errorf("queued call sender EUID = %d, want 4002", got)
	}
	rs = readRets(t, st2)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if got := rs[0].td.SenderEUID; got != 5002 {
		t.Errorf("later call sender EUID = %d, want 5002", got)
	}
}

// newOwnerPair builds the pair with S as the context manager. S has the owner
// "server", and C has the owner "client".
func newOwnerPair(t *testing.T) *pair {
	t.Helper()
	e := newPairOpts(t, 64<<10,
		ProcOptions{PID: 100, KUID: 1000, Owner: "server"},
		ProcOptions{PID: 200, KUID: 2000, Owner: "client"})
	if err := e.s.SetContextManager(1000, 0x5000, 0x6000, 0); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	return e
}

// TestCallSenderOwner checks that a delivery has the Owner of the opener of its
// sender process. A call has no owner when its sender is gone or when it is a
// reply or a one-way call.
func TestCallSenderOwner(t *testing.T) {
	t.Run("sync call", func(t *testing.T) {
		e := newOwnerPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if rs[0].owner != "client" {
			t.Errorf("call owner = %v, want client", rs[0].owner)
		}
	})

	t.Run("reply and one-way call", func(t *testing.T) {
		e := newOwnerPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)

		e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: []byte("reply")})
		rs := readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
		if rs[1].owner != nil {
			t.Errorf("reply owner = %v, want nil", rs[1].owner)
		}
		// S reads its own complete of the reply before it reads the next call.
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)

		e.ct.Transact(&TxnInput{Handle: 0, Code: 9, Flags: linux.TF_ONE_WAY, Data: []byte("one-way")})
		rs = readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if rs[0].owner != nil {
			t.Errorf("one-way owner = %v, want nil", rs[0].owner)
		}
	})

	t.Run("exited sender thread", func(t *testing.T) {
		e := newOwnerPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
		// The sender thread exits before S reads the call.
		e.c.ExitThread(2)
		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if rs[0].owner != nil {
			t.Errorf("owner = %v, want nil after the sender thread exited", rs[0].owner)
		}
	})

	t.Run("nested call", func(t *testing.T) {
		e := newOwnerPair(t)
		// S holds a strong reference to a node of C, so S can call back into C.
		nC := e.ownerNode(e.c, 0x7400, 0x7500)
		r := e.refTo(t, e.s, nC, true)

		e.ct.Transact(&TxnInput{Handle: 0, Code: 1, Data: []byte("outer")})
		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if rs[0].owner != "client" {
			t.Errorf("outer call owner = %v, want client", rs[0].owner)
		}

		// The nested call comes from S, so it has the owner of S.
		e.st.Transact(&TxnInput{Handle: r.handle, Code: 2, Data: []byte("inner")})
		rs = readRets(t, e.ct)
		wantCodes(t, rs, linux.BR_TRANSACTION_COMPLETE, linux.BR_TRANSACTION)
		if rs[1].owner != "server" {
			t.Errorf("nested call owner = %v, want server", rs[1].owner)
		}
	})
}

// TestCallOffsetsSize checks the offsets size and the offsets address of a delivery.
func TestCallOffsetsSize(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("0123456789abcdef")})
	e.st.BeginRead()
	it := e.st.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	dl := it.Delivery
	// The sizes are set by hand: 20 bytes of data and 16 bytes of offsets.
	e.d.lock()
	b := dl.x.buf
	b.dataSize, b.offsSize = 20, 16
	off := b.off
	e.d.unlock()
	rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	td := rs[0].td
	if td.DataSize != 20 || td.OffsetsSize != 16 {
		t.Errorf("data size, offsets size = %d, %d, want 20, 16", td.DataSize, td.OffsetsSize)
	}
	if want := uint64(0x10000) + off + 24; td.Offsets != want {
		t.Errorf("offsets = %#x, want %#x: the data area is aligned to 8", td.Offsets, want)
	}
}

// TestFailDeliveryReplyOneWay checks that a reply with TF_ONE_WAY that fails
// still gives BR_FAILED_REPLY.
func TestFailDeliveryReplyOneWay(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("reply-one-way")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.st.Transact(&TxnInput{Reply: true, Flags: linux.TF_ONE_WAY, Data: []byte("r")})

	e.ct.BeginRead()
	if first := e.ct.Next(4096); first == nil || first.Delivery != nil {
		t.Fatalf("first item = %+v, want the complete item", first)
	}
	it := e.ct.Next(4096)
	if it == nil || it.Delivery == nil {
		t.Fatalf("second item = %+v, want the reply delivery", it)
	}
	got := e.ct.FailDelivery(it.Delivery)
	if got == nil || !got.Stop {
		t.Fatalf("FailDelivery() = %+v, want an item with Stop", got)
	}
	wantCodes(t, decodeRetBytes(t, got.Bytes, nil), linux.BR_FAILED_REPLY)
	e.ct.FinishRead(false)
	if c := e.counts(); c.cFree != 64<<10 || c.cBuffers != 0 || c.cOut != 0 {
		t.Errorf("C space: free = %d, buffers = %d, outstanding = %d, want %d, 0, 0", c.cFree, c.cBuffers, c.cOut, 64<<10)
	}
}

// checkLockWait runs f while the test holds the lock of d. f must wait for the
// lock. After the unlock, f must return within waitTimeout.
func checkLockWait(t *testing.T, d *Domain, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	d.lock()
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
		d.unlock()
		t.Fatalf("%s returned while the test held the lock", what)
	case <-time.After(50 * time.Millisecond):
	}
	d.unlock()
	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatalf("%s did not return after the unlock", what)
	}
}

// TestCallNextLocked checks that each exported call waits for the lock.
func TestCallNextLocked(t *testing.T) {
	t.Run("Next", func(t *testing.T) {
		e := newPair(t)
		e.d.lock()
		e.st.enqueue(work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE})
		e.d.unlock()
		checkLockWait(t, e.d, "Next", func() { e.st.Next(4096) })
	})

	t.Run("FinishDelivery", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("finish")})
		e.st.BeginRead()
		it := e.st.Next(4096)
		if it == nil || it.Delivery == nil {
			t.Fatalf("Next() = %+v, want a delivery", it)
		}
		checkLockWait(t, e.d, "FinishDelivery", func() { e.st.FinishDelivery(it.Delivery) })
		e.st.FinishRead(false)
	})

	t.Run("FailDelivery", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("fail")})
		e.st.BeginRead()
		it := e.st.Next(4096)
		if it == nil || it.Delivery == nil {
			t.Fatalf("Next() = %+v, want a delivery", it)
		}
		checkLockWait(t, e.d, "FailDelivery", func() { e.st.FailDelivery(it.Delivery) })
		e.st.FinishRead(false)
	})

	t.Run("FreeBuffer", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("free")})
		rs := readRets(t, e.st)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		addr := rs[0].td.Buffer
		checkLockWait(t, e.d, "FreeBuffer", func() { e.s.FreeBuffer(addr) })
		if got := e.counts(); got.sBuffers != 0 {
			t.Errorf("S buffers = %d, want 0", got.sBuffers)
		}
	})
}

// TestCallFreeNotify checks that FreeBuffer runs the Notify of the process
// after the unlock, and that Notify can take the lock.
func TestCallFreeNotify(t *testing.T) {
	e := newPair(t)
	notified := 0
	e.d.lock()
	e.s.opt.Notify = func() {
		notified++
		e.d.lock()
		e.d.unlock()
	}
	e.d.unlock()

	// Two one-way calls. The first is delivered, and the second waits in the node list.
	for _, code := range []uint32{1, 2} {
		e.ct.Transact(&TxnInput{Handle: 0, Code: code, Flags: linux.TF_ONE_WAY, Data: []byte("notify")})
	}
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)

	// Only the signals of the free count.
	notified = 0
	callWithin(t, "FreeBuffer", func() { e.s.FreeBuffer(rs[0].td.Buffer) })
	if notified != 1 {
		t.Errorf("Notify ran %d times, want 1", notified)
	}
	e.checkChain(t, []uint32{2}, nil, true)
}

// TestCallEncodeDelivery checks that EncodeDelivery changes no state, and that
// FinishDelivery then commits the call.
func TestCallEncodeDelivery(t *testing.T) {
	e := newPair(t)
	e.call(0, []byte("encode"))
	e.st.BeginRead()
	it := e.st.Next(MaxItem)
	if it == nil || it.Delivery == nil {
		t.Fatalf("Next() = %+v, want a delivery", it)
	}
	dl := it.Delivery
	x := dl.x
	if x.buf == nil {
		t.Fatal("the delivery has no buffer")
	}
	outstanding := e.s.outstanding
	stack := e.st.stack
	files := len(x.files)
	allowFree := x.buf.allowFree

	b1 := e.st.EncodeDelivery(dl)
	b2 := e.st.EncodeDelivery(dl)
	if len(b1) != 68 || !bytes.Equal(b1, b2) {
		t.Fatalf("EncodeDelivery gave %d and %d bytes, want the same 68 bytes", len(b1), len(b2))
	}
	if e.st.stack != stack || x.toThread != nil {
		t.Errorf("EncodeDelivery changed the stack: stack %p, toThread %p", e.st.stack, x.toThread)
	}
	if x.buf.allowFree != allowFree {
		t.Errorf("EncodeDelivery changed allowFree to %v", x.buf.allowFree)
	}
	if len(x.files) != files {
		t.Errorf("EncodeDelivery changed the files: %d, want %d", len(x.files), files)
	}
	if e.s.outstanding != outstanding {
		t.Errorf("EncodeDelivery changed outstanding to %d, want %d", e.s.outstanding, outstanding)
	}

	e.st.FinishDelivery(dl)
	if !x.buf.allowFree || e.st.stack != x {
		t.Errorf("FinishDelivery: allowFree %v, stack is the call %v; want both set", x.buf.allowFree, e.st.stack == x)
	}
}
