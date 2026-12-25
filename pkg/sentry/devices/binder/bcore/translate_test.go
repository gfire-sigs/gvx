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
	"reflect"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// flatObj returns a flat binder object of 24 bytes. Its fields are the type,
// the flags, the binder or handle, and the cookie.
func flatObj(typ, flags uint32, binder, cookie uint64) []byte {
	raw := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint32(raw[0:], typ)
	le.PutUint32(raw[4:], flags)
	le.PutUint64(raw[8:], binder)
	le.PutUint64(raw[16:], cookie)
	return raw
}

// flat holds the fields of one flat object.
type flat struct {
	typ, flags     uint32
	binder, cookie uint64
}

// flatAt returns the fields of the flat object at off of data.
func flatAt(data []byte, off uint64) flat {
	le := binary.LittleEndian
	raw := data[off : off+24]
	return flat{le.Uint32(raw[0:]), le.Uint32(raw[4:]), le.Uint64(raw[8:]), le.Uint64(raw[16:])}
}

// wantFlat checks the flat object at off of data. It fails the test on a mismatch.
func wantFlat(t *testing.T, data []byte, off uint64, want flat) {
	t.Helper()
	if got := flatAt(data, off); got != want {
		t.Errorf("object at %d = (%#x, %#x, %#x, %#x), want (%#x, %#x, %#x, %#x)",
			off, got.typ, got.flags, got.binder, got.cookie, want.typ, want.flags, want.binder, want.cookie)
	}
}

// refSnap is one reference in objCounts.
type refSnap struct {
	handle       uint32
	strong, weak int
}

// nodeSnap is one node in objCounts.
type nodeSnap struct {
	ptr                                    uint64
	internalStrong, localStrong, localWeak int
	refs                                   int
	hasStrong, hasWeak                     bool
}

// procSnap is one process in objCounts.
type procSnap struct {
	refs        []refSnap
	nodes       []nodeSnap
	free        uint64
	buffers     int
	outstanding int
}

// objCounts holds every count of some processes. Two values are equal when no
// count differs.
type objCounts struct {
	procs []procSnap
}

// snapObjects returns the counts of the processes ps. It takes the lock.
func snapObjects(d *Domain, ps ...*Proc) objCounts {
	d.lock()
	defer d.unlock()
	var out objCounts
	for _, p := range ps {
		var s procSnap
		for _, h := range slices.Sorted(maps.Keys(p.refs)) {
			r := p.refs[h]
			s.refs = append(s.refs, refSnap{handle: h, strong: r.strong, weak: r.weak})
		}
		for _, ptr := range slices.Sorted(maps.Keys(p.nodes)) {
			n := p.nodes[ptr]
			s.nodes = append(s.nodes, nodeSnap{
				ptr:            ptr,
				internalStrong: n.internalStrong,
				localStrong:    n.localStrong,
				localWeak:      n.localWeak,
				refs:           len(n.refs),
				hasStrong:      n.hasStrong,
				hasWeak:        n.hasWeak,
			})
		}
		if p.space != nil {
			s.free = p.space.FreeBytes()
		}
		s.buffers = len(p.buffers)
		s.outstanding = p.outstanding
		out.procs = append(out.procs, s)
	}
	return out
}

// wantSnap checks that the counts of the processes ps equal before.
func wantSnap(t *testing.T, d *Domain, before objCounts, ps ...*Proc) {
	t.Helper()
	if got := snapObjects(d, ps...); !reflect.DeepEqual(got, before) {
		t.Errorf("counts = %+v, want %+v", got, before)
	}
}

// wantStrongCount checks the strong count of reference handle of S. The reference must exist.
func wantStrongCount(t *testing.T, e *pair, handle uint32, want int) {
	t.Helper()
	r := e.refAt(e.s, handle)
	if r == nil {
		t.Fatalf("S has no reference %d", handle)
	}
	if r.strong != want {
		t.Errorf("reference %d strong count = %d, want %d", handle, r.strong, want)
	}
}

// doCommand runs one command of the thread th. It fails the test on an error.
func doCommand(t *testing.T, th *Thread, c Command) {
	t.Helper()
	if err := th.Exec(c); err != nil {
		t.Fatalf("Exec(%+v) error = %v, want nil", c, err)
	}
}

// callS makes C call S with data and offsets. It returns the commands that S reads.
func (e *pair) callS(t *testing.T, data []byte, offs []uint64) []ret {
	t.Helper()
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: offs})
	rs := readRets(t, e.st)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	return rs
}

// replyS makes S reply to the call that it serves.
func (e *pair) replyS(data []byte, offs []uint64) {
	e.st.Transact(&TxnInput{Reply: true, Data: data, Offsets: offs})
}

// viaS makes caller call S, and S replies to that call with data. S frees the
// buffer of the call after the reply. It returns the commands that caller reads.
func (e *pair) viaS(t *testing.T, caller *Thread, data []byte, offs []uint64) []ret {
	t.Helper()
	caller.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("call")})
	sRets := readRets(t, e.st)
	wantCodes(t, sRets, linux.BR_TRANSACTION)
	e.replyS(data, offs)
	e.s.FreeBuffer(sRets[0].td.Buffer)
	return readRets(t, caller)
}

// giveBinder makes C send its new node at 0x7000, with cookie 0x8000, to S in a
// call. The object has the type typ. S replies with "ok" and reads its own
// complete code. Then C reads the node work, its complete code, and the reply.
func (e *pair) giveBinder(t *testing.T, typ uint32) {
	t.Helper()
	e.callS(t, flatObj(typ, 0x113, 0x7000, 0x8000), []uint64{0})
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	want := []uint32{linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY}
	if typ == linux.BINDER_TYPE_WEAK_BINDER {
		// A weak reference gives no BR_ACQUIRE.
		want = slices.Delete(want, 1, 2)
	}
	wantCodes(t, readRets(t, e.ct), want...)
}

// nodeAt returns the node of p at ptr, or nil. It takes the lock.
func (e *pair) nodeAt(p *Proc, ptr uint64) *node {
	e.d.lock()
	defer e.d.unlock()
	return p.nodes[ptr]
}

// refAt returns the reference of p at handle, or nil. It takes the lock.
func (e *pair) refAt(p *Proc, handle uint32) *ref {
	e.d.lock()
	defer e.d.unlock()
	return p.refs[handle]
}

// handleOf returns the handle that p has for the node n. It takes the lock.
func (e *pair) handleOf(t *testing.T, p *Proc, n *node) uint32 {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	r, ok := p.refByNode[n]
	if !ok {
		t.Fatalf("the process has no reference to the node")
	}
	return r.handle
}

// openThird opens a third process D with PID 300 and KUID 3000. D has thread 3
// and a 64 KiB buffer at the user address 0x30000.
func (e *pair) openThird(t *testing.T) (*Proc, *Thread, byteMemory) {
	t.Helper()
	mem := make(byteMemory, 64<<10)
	dp := e.d.OpenProc(ProcOptions{PID: 300})
	if err := dp.SetBuffer(64<<10, mem); err != nil {
		t.Fatalf("D SetBuffer() error = %v, want nil", err)
	}
	dp.SetBase(0x30000)
	return dp, dp.Thread(3), mem
}

// TestSendBinder sends a BINDER object from C to S. S gets a HANDLE to the node of C.
func TestSendBinder(t *testing.T) {
	for _, flags := range []uint32{0x113, 0x1000} {
		t.Run(fmt.Sprintf("flags=%#x", flags), func(t *testing.T) {
			e := newPair(t)
			// Eight bytes of data come before the object.
			data := append([]byte("prefix08"), flatObj(linux.BINDER_TYPE_BINDER, flags, 0x7000, 0x8000)...)
			e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{8}})

			// The node work waits in the deferred list, so C is not ready yet.
			e.d.lock()
			ready := e.ct.processTodo || len(e.ct.wake) != 0
			e.d.unlock()
			if ready {
				t.Errorf("C is ready after the call, want the node work to be deferred")
			}

			sRets := readRets(t, e.st)
			wantCodes(t, sRets, linux.BR_TRANSACTION)
			wantFlat(t, e.smem, sRets[0].td.Buffer-0x10000+8, flat{linux.BINDER_TYPE_HANDLE, flags, 1, 0})

			e.replyS([]byte("ok"), nil)
			cRets := readRets(t, e.ct)
			wantCodes(t, cRets, linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
			for _, r := range cRets[:2] {
				if r.ptr != 0x7000 || r.cookie != 0x8000 {
					t.Errorf("node command ptr, cookie = %#x, %#x, want 0x7000, 0x8000", r.ptr, r.cookie)
				}
			}

			n := e.nodeAt(e.c, 0x7000)
			if n == nil {
				t.Fatalf("C has no node at 0x7000")
			}
			if got, want := n.acceptFDs, flags&linux.FLAT_BINDER_FLAG_ACCEPTS_FDS != 0; got != want {
				t.Errorf("acceptFDs = %v, want %v", got, want)
			}
			if got, want := n.txnSecCtx, flags&linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0; got != want {
				t.Errorf("txnSecCtx = %v, want %v", got, want)
			}
		})
	}
}

// TestSendWeakBinder sends a WEAK_BINDER object. S gets a weak-only WEAK_HANDLE.
// After S frees the buffer, the reference is gone. The owner reads BR_DECREFS
// once it has acked BR_INCREFS, and then the node is gone.
func TestSendWeakBinder(t *testing.T) {
	e := newPair(t)
	sRets := e.callS(t, flatObj(linux.BINDER_TYPE_WEAK_BINDER, 0x113, 0x7000, 0x8000), []uint64{0})
	wantFlat(t, e.smem, sRets[0].td.Buffer-0x10000, flat{linux.BINDER_TYPE_WEAK_HANDLE, 0x113, 1, 0})
	r := e.refAt(e.s, 1)
	if r == nil {
		t.Fatalf("S has no reference 1")
	}
	if r.strong != 0 || r.weak != 1 {
		t.Errorf("reference counts = strong %d, weak %d, want 0, 1", r.strong, r.weak)
	}

	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	cRets := readRets(t, e.ct)
	// The owner gets only the weak command.
	wantCodes(t, cRets, linux.BR_INCREFS, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	if cRets[0].ptr != 0x7000 || cRets[0].cookie != 0x8000 {
		t.Errorf("INCREFS ptr, cookie = %#x, %#x, want 0x7000, 0x8000", cRets[0].ptr, cRets[0].cookie)
	}

	// The owner acks the weak count. S frees the buffer, so its reference goes away.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
	e.s.FreeBuffer(sRets[0].td.Buffer)
	if e.refAt(e.s, 1) != nil {
		t.Errorf("S still has reference 1 after the free")
	}
	wantCodes(t, readRets(t, e.ct), linux.BR_DECREFS)
	if e.nodeAt(e.c, 0x7000) != nil {
		t.Errorf("C still has the node at 0x7000")
	}
}

// TestSendBinderAgain sends the same binder in two calls. The second call
// gets the same handle, and C gets no new node command.
func TestSendBinderAgain(t *testing.T) {
	e := newPair(t)
	obj := func() []byte { return flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000) }

	sRets := e.callS(t, obj(), []uint64{0})
	wantFlat(t, e.smem, sRets[0].td.Buffer-0x10000, flat{linux.BINDER_TYPE_HANDLE, 0x113, 1, 0})
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	// S keeps the first buffer, so its reference keeps the count of the first call.
	sRets = e.callS(t, obj(), []uint64{0})
	wantFlat(t, e.smem, sRets[0].td.Buffer-0x10000, flat{linux.BINDER_TYPE_HANDLE, 0x113, 1, 0})
	wantStrongCount(t, e, 1, 2)
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
}

// TestSendBinderTwice sends the same binder twice in one call. Both objects get
// the same handle. Freeing the buffer removes both counts.
func TestSendBinderTwice(t *testing.T) {
	e := newPair(t)
	obj := flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000)
	data := append(append([]byte{}, obj...), obj...)
	sRets := e.callS(t, data, []uint64{0, 24})
	base := sRets[0].td.Buffer - 0x10000
	wantFlat(t, e.smem, base, flat{linux.BINDER_TYPE_HANDLE, 0x113, 1, 0})
	wantFlat(t, e.smem, base+24, flat{linux.BINDER_TYPE_HANDLE, 0x113, 1, 0})
	wantStrongCount(t, e, 1, 2)

	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	// C acknowledges both counts. Then S frees the buffer.
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
	doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: 0x7000, Cookie: 0x8000})
	e.s.FreeBuffer(sRets[0].td.Buffer)
	if e.refAt(e.s, 1) != nil {
		t.Errorf("S still has reference 1 after the free")
	}
	wantCodes(t, readRets(t, e.ct), linux.BR_RELEASE, linux.BR_DECREFS)
	if e.nodeAt(e.c, 0x7000) != nil {
		t.Errorf("C still has the node at 0x7000")
	}
}

// TestSendMixed sends a strong and a weak object of the same binder in one
// one-way call, in both orders. S gets one reference with both counts. The
// owner reads BR_INCREFS and BR_ACQUIRE once. After S frees the buffer, the
// reference is gone.
func TestSendMixed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second uint32
	}{
		{"strong first", linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER},
		{"weak first", linux.BINDER_TYPE_WEAK_BINDER, linux.BINDER_TYPE_BINDER},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPair(t)
			data := append(flatObj(tc.first, 0x113, 0x7000, 0x8000), flatObj(tc.second, 0x113, 0x7000, 0x8000)...)
			e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY, Data: data, Offsets: []uint64{0, 24}})
			wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)

			r := e.refAt(e.s, 1)
			if r == nil {
				t.Fatalf("S has no reference 1")
			}
			if r.strong != 1 || r.weak != 1 {
				t.Errorf("reference counts = strong %d, weak %d, want 1, 1", r.strong, r.weak)
			}

			// The owner acks both counts. S reads the call and frees its buffer.
			doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
			doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: 0x7000, Cookie: 0x8000})
			sRets := readRets(t, e.st)
			wantCodes(t, sRets, linux.BR_TRANSACTION)
			e.s.FreeBuffer(sRets[0].td.Buffer)
			if e.refAt(e.s, 1) != nil {
				t.Errorf("S still has reference 1 after the free")
			}
			wantCodes(t, readRets(t, e.ct), linux.BR_RELEASE, linux.BR_DECREFS)
			if e.nodeAt(e.c, 0x7000) != nil {
				t.Errorf("C still has the node at 0x7000")
			}
		})
	}
}

// TestSendBack sends the handle of S back to C in a reply. C gets its own
// binder again, and the count of the node that the reply took goes back down
// when C frees the buffer.
func TestSendBack(t *testing.T) {
	for _, tc := range []struct {
		name       string
		send, back uint32
		count      func(n *node) *int
	}{
		{"strong", linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_HANDLE, func(n *node) *int { return &n.localStrong }},
		{"weak", linux.BINDER_TYPE_WEAK_BINDER, linux.BINDER_TYPE_WEAK_HANDLE, func(n *node) *int { return &n.localWeak }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPair(t)
			e.giveBinder(t, tc.send)

			// C calls S again, and S sends its handle 1 back in the reply.
			e.callS(t, []byte("again"), nil)
			n := e.nodeAt(e.c, 0x7000)
			if n == nil {
				t.Fatalf("C has no node at 0x7000")
			}
			before := *tc.count(n)
			e.replyS(flatObj(tc.back, 0, 1, 0), []uint64{0})

			cRets := readRets(t, e.ct)
			wantCodes(t, cRets, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
			wantFlat(t, e.cmem, cRets[1].td.Buffer-0x20000, flat{tc.send, 0, 0x7000, 0x8000})
			if got := *tc.count(n); got != before+1 {
				t.Errorf("count after the reply = %d, want %d", got, before+1)
			}

			e.c.FreeBuffer(cRets[1].td.Buffer)
			if got := *tc.count(n); got != before {
				t.Errorf("count after the free = %d, want %d", got, before)
			}
		})
	}
}

// thirdSetup gives S a handle to a node of D and a handle to the node of C. The
// handle to D's node is 1. C sends its binder with the type give, so the handle to
// C's node is not 1. It returns D, its thread, its memory, and both handles of S.
func thirdSetup(t *testing.T, e *pair, give uint32) (dp *Proc, dt *Thread, dmem byteMemory, hD, hC uint32) {
	t.Helper()
	dp, dt, dmem = e.openThird(t)
	dNode := e.ownerNode(dp, 0x9000, 0xA000)
	hD = e.refTo(t, e.s, dNode, true).handle
	e.giveBinder(t, give)
	hC = e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))
	if hC == 1 {
		t.Fatalf("S has handle 1 for the node of C, want another number")
	}
	return dp, dt, dmem, hD, hC
}

// TestSendThird sends a handle of S to a third process D, in a one-way call that
// S makes to D. D gets its own handle to the node of C, with the number and the
// cookie that D's object has. Freeing the buffer of D drops that handle again.
func TestSendThird(t *testing.T) {
	for _, tc := range []struct {
		name      string
		give, typ uint32 // type of the binder of C, and type of the object that S sends
		strong    int    // counts that D gets
		weak      int
	}{
		{"strong", linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_HANDLE, 1, 0},
		{"weak", linux.BINDER_TYPE_WEAK_BINDER, linux.BINDER_TYPE_WEAK_HANDLE, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPair(t)
			dp, dt, dmem, hD, hC := thirdSetup(t, e, tc.give)
			cNode := e.nodeAt(e.c, 0x7000)
			before := snapObjects(e.d, e.c, e.s, dp)

			// The object of S has cookie 0x55. D must get cookie 0.
			e.st.Transact(&TxnInput{
				Handle: hD, Code: 9, Flags: linux.TF_ONE_WAY,
				Data: flatObj(tc.typ, 0x113, uint64(hC), 0x55), Offsets: []uint64{0},
			})
			wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
			dRets := readRets(t, dt)
			wantCodes(t, dRets, linux.BR_TRANSACTION)
			wantFlat(t, dmem, dRets[0].td.Buffer-0x30000, flat{tc.typ, 0x113, 1, 0})

			dh := e.refAt(dp, 1)
			if dh == nil {
				t.Fatalf("D has no reference 1")
			}
			if dh.n != cNode || dh.strong != tc.strong || dh.weak != tc.weak {
				t.Errorf("D reference 1: strong %d, weak %d, want strong %d, weak %d, and the node of C",
					dh.strong, dh.weak, tc.strong, tc.weak)
			}

			// D frees its buffer. Its reference goes away, and every count is back.
			dp.FreeBuffer(dRets[0].td.Buffer)
			wantSnap(t, e.d, before, e.c, e.s, dp)
		})
	}

	// S drops its handle. The handle of D still works for a call to C.
	t.Run("handle survives drop", func(t *testing.T) {
		e := newPair(t)
		_, dt, _, hD, hC := thirdSetup(t, e, linux.BINDER_TYPE_BINDER)
		e.st.Transact(&TxnInput{
			Handle: hD, Code: 9, Flags: linux.TF_ONE_WAY,
			Data: flatObj(linux.BINDER_TYPE_HANDLE, 0x113, uint64(hC), 0x55), Offsets: []uint64{0},
		})
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
		wantCodes(t, readRets(t, dt), linux.BR_TRANSACTION)

		doCommand(t, e.st, Command{Code: uint32(linux.BC_RELEASE), Handle: hC})
		if e.refAt(e.s, hC) != nil {
			t.Errorf("S still has handle %d", hC)
		}
		dt.Transact(&TxnInput{Handle: 1, Code: 9, Flags: linux.TF_ONE_WAY, Data: []byte("to-c")})
		cRets := readRets(t, e.ct)
		wantCodes(t, cRets, linux.BR_TRANSACTION)
		if cRets[0].td.Code != 9 || cRets[0].td.DataSize != 4 {
			t.Errorf("call to C: code, data size = %d, %d, want 9, 4", cRets[0].td.Code, cRets[0].td.DataSize)
		}
	})
}

// TestSendHandleLowBits sends a HANDLE whose high 32 bits are not zero. Only
// the low 32 bits name the handle.
func TestSendHandleLowBits(t *testing.T) {
	e := newPair(t)
	e.giveBinder(t, linux.BINDER_TYPE_BINDER)
	e.callS(t, []byte("call"), nil)
	binder := uint64(1) | 0xdeadbeef<<32
	e.replyS(flatObj(linux.BINDER_TYPE_HANDLE, 0, binder, 0), []uint64{0})

	cRets := readRets(t, e.ct)
	wantCodes(t, cRets, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	wantFlat(t, e.cmem, cRets[1].td.Buffer-0x20000, flat{linux.BINDER_TYPE_BINDER, 0, 0x7000, 0x8000})
}

// TestSendDeadOwner sends a handle to a node whose owner is gone. The third
// process gets a handle, and it holds one strong count of the dead node.
func TestSendDeadOwner(t *testing.T) {
	e := newPair(t)
	e.giveBinder(t, linux.BINDER_TYPE_BINDER)
	hC := e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))

	// The owner is gone. Its node has no process, and its counts are zero.
	// The test sets the state that Close leaves.
	e.d.lock()
	n := e.c.nodes[0x7000]
	n.p, n.localStrong, n.localWeak = nil, 0, 0
	e.d.unlock()

	dp, dt, dmem := e.openThird(t)
	dNode := e.ownerNode(dp, 0x9000, 0xA000)
	hD := e.refTo(t, e.s, dNode, true).handle

	e.st.Transact(&TxnInput{
		Handle: hD, Code: 9, Flags: linux.TF_ONE_WAY,
		Data: flatObj(linux.BINDER_TYPE_HANDLE, 0, uint64(hC), 0), Offsets: []uint64{0},
	})
	dRets := readRets(t, dt)
	wantCodes(t, dRets, linux.BR_TRANSACTION)
	wantFlat(t, dmem, dRets[0].td.Buffer-0x30000, flat{linux.BINDER_TYPE_HANDLE, 0, 1, 0})
	if dh := e.refAt(dp, 1); dh == nil || dh.n != n || dh.strong != 1 {
		t.Errorf("D reference 1 does not hold one strong count of the dead node")
	}
}

// TestCookieMismatch sends a binder with the same pointer and another cookie.
// The call fails, and nothing changes.
func TestCookieMismatch(t *testing.T) {
	e := newPair(t)
	e.giveBinder(t, linux.BINDER_TYPE_BINDER)
	before := e.counts()
	e.ct.Transact(&TxnInput{
		Handle: 0, Code: 7, Data: flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x9999),
		Offsets: []uint64{0},
	})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
}

// TestSendBadHandle checks the handles that a reply can send. A missing handle
// fails. A strong handle with only a weak count fails. A weak handle with only
// a weak count works.
func TestSendBadHandle(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		e := newPair(t)
		before := e.counts()
		e.ct.Transact(&TxnInput{
			Handle: 0, Code: 7, Data: flatObj(linux.BINDER_TYPE_HANDLE, 0, 7, 0),
			Offsets: []uint64{0},
		})
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
	})

	t.Run("strong handle with weak reference", func(t *testing.T) {
		e := newPair(t)
		e.giveBinder(t, linux.BINDER_TYPE_WEAK_BINDER)
		e.callS(t, []byte("call"), nil)
		e.replyS(flatObj(linux.BINDER_TYPE_HANDLE, 0, 1, 0), []uint64{0})

		// The reply fails. S gets the complete code, and C gets the failed reply.
		e.d.lock()
		ext := e.st.extErr
		e.d.unlock()
		if ext.Command != linux.BR_FAILED_REPLY || ext.Param != -errINVAL {
			t.Errorf("S extended error = %+v, want Command BR_FAILED_REPLY, Param %d", ext, -errINVAL)
		}
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
		wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
	})

	t.Run("weak handle with weak reference", func(t *testing.T) {
		e := newPair(t)
		e.giveBinder(t, linux.BINDER_TYPE_WEAK_BINDER)
		e.callS(t, []byte("call"), nil)
		e.replyS(flatObj(linux.BINDER_TYPE_WEAK_HANDLE, 0, 1, 0), []uint64{0})

		cRets := readRets(t, e.ct)
		wantCodes(t, cRets, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
		wantFlat(t, e.cmem, cRets[1].td.Buffer-0x20000, flat{linux.BINDER_TYPE_WEAK_BINDER, 0, 0x7000, 0x8000})
		n := e.nodeAt(e.c, 0x7000)
		if n == nil {
			t.Fatalf("C has no node at 0x7000")
		}
		if n.localWeak != 2 {
			t.Errorf("C node localWeak = %d, want 2", n.localWeak)
		}
	})
}

// TestBufferFreeDropsRef sends a one-way binder to S. S frees the buffer without
// an acquire, and the reference goes away. With an acquire the reference stays
// until S releases it.
func TestBufferFreeDropsRef(t *testing.T) {
	for _, acquire := range []bool{false, true} {
		t.Run(fmt.Sprintf("acquire=%v", acquire), func(t *testing.T) {
			e := newPair(t)
			e.ct.Transact(&TxnInput{
				Handle: 0, Code: 7, Flags: linux.TF_ONE_WAY,
				Data: flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000), Offsets: []uint64{0},
			})
			wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)

			// C acknowledges both counts after it has read them.
			doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
			doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: 0x7000, Cookie: 0x8000})

			sRets := readRets(t, e.st)
			wantCodes(t, sRets, linux.BR_TRANSACTION)
			if acquire {
				doCommand(t, e.st, Command{Code: uint32(linux.BC_ACQUIRE), Handle: 1})
			}
			e.s.FreeBuffer(sRets[0].td.Buffer)
			if acquire {
				if e.refAt(e.s, 1) == nil {
					t.Fatalf("S lost reference 1 after the free")
				}
				if e.nodeAt(e.c, 0x7000) == nil {
					t.Fatalf("C lost the node while S holds reference 1")
				}
				doCommand(t, e.st, Command{Code: uint32(linux.BC_RELEASE), Handle: 1})
			}

			if e.refAt(e.s, 1) != nil {
				t.Errorf("S still has reference 1")
			}
			wantCodes(t, readRets(t, e.ct), linux.BR_RELEASE, linux.BR_DECREFS)
			if e.nodeAt(e.c, 0x7000) != nil {
				t.Errorf("C still has the node at 0x7000")
			}
		})
	}
}

// errRow is one first object of TestErrorReleasesAll. setup prepares the state.
// It returns the valid first object and a function that runs a transaction with
// data. The function returns the commands that the caller reads.
type errRow struct {
	name      string
	own       uint64   // ptr of a node of the sender, for the wrong cookie object
	ownCookie uint64   // cookie of that node
	want      []uint32 // commands that the caller reads after the failure
	setup     func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func(data []byte) []ret)
}

// TestErrorReleasesAll sends two objects in one call. The first object is valid,
// and the second one is bad. The call fails, and every count, reference, node,
// and buffer returns to its value before the call.
func TestErrorReleasesAll(t *testing.T) {
	rows := []errRow{
		{
			name: "binder", own: 0x7000, ownCookie: 0x8000,
			want: []uint32{linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				return flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000), func(data []byte) []ret {
					e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0, 24}})
					return readRets(t, e.ct)
				}
			},
		},
		{
			name: "weak binder", own: 0x7000, ownCookie: 0x8000,
			want: []uint32{linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				return flatObj(linux.BINDER_TYPE_WEAK_BINDER, 0x113, 0x7000, 0x8000), func(data []byte) []ret {
					e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0, 24}})
					return readRets(t, e.ct)
				}
			},
		},
		{
			name: "handle forwarded", own: 0x5000, ownCookie: 0x6000,
			want: []uint32{linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				e.giveBinder(t, linux.BINDER_TYPE_BINDER)
				hC := e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))
				return flatObj(linux.BINDER_TYPE_HANDLE, 0x113, uint64(hC), 0), func(data []byte) []ret {
					return e.viaS(t, dt, data, []uint64{0, 24})
				}
			},
		},
		{
			name: "weak handle forwarded", own: 0x5000, ownCookie: 0x6000,
			want: []uint32{linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				e.giveBinder(t, linux.BINDER_TYPE_WEAK_BINDER)
				hC := e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))
				return flatObj(linux.BINDER_TYPE_WEAK_HANDLE, 0x113, uint64(hC), 0), func(data []byte) []ret {
					return e.viaS(t, dt, data, []uint64{0, 24})
				}
			},
		},
		{
			name: "handle back to owner", own: 0x5000, ownCookie: 0x6000,
			want: []uint32{linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				e.giveBinder(t, linux.BINDER_TYPE_BINDER)
				hC := e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))
				return flatObj(linux.BINDER_TYPE_HANDLE, 0x113, uint64(hC), 0), func(data []byte) []ret {
					return e.viaS(t, e.ct, data, []uint64{0, 24})
				}
			},
		},
		{
			name: "weak handle back to owner", own: 0x5000, ownCookie: 0x6000,
			want: []uint32{linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY},
			setup: func(t *testing.T, e *pair, dp *Proc, dt *Thread) ([]byte, func([]byte) []ret) {
				e.giveBinder(t, linux.BINDER_TYPE_WEAK_BINDER)
				hC := e.handleOf(t, e.s, e.nodeAt(e.c, 0x7000))
				return flatObj(linux.BINDER_TYPE_WEAK_HANDLE, 0x113, uint64(hC), 0), func(data []byte) []ret {
					return e.viaS(t, e.ct, data, []uint64{0, 24})
				}
			},
		},
	}
	for _, row := range rows {
		for _, bad := range []struct {
			name string
			obj  []byte
		}{
			{"missing handle", flatObj(linux.BINDER_TYPE_HANDLE, 0, 9, 0)},
			{"wrong cookie", flatObj(linux.BINDER_TYPE_BINDER, 0x113, row.own, row.ownCookie+1)},
			{"fd type", flatObj(linux.BINDER_TYPE_FD, 0, 3, 0)},
		} {
			t.Run(row.name+"/"+bad.name, func(t *testing.T) {
				e := newPair(t)
				dp, dt, _ := e.openThird(t)
				first, send := row.setup(t, e, dp, dt)
				before := snapObjects(e.d, e.c, e.s, dp)

				data := append(append([]byte{}, first...), bad.obj...)
				wantCodes(t, send(data), row.want...)
				wantSnap(t, e.d, before, e.c, e.s, dp)
			})
		}
	}
}

// errorPathSetup opens a target D with the buffer mem. D owns a node, and C holds
// that node as handle hD. It returns the pair, D, its thread, and hD.
func errorPathSetup(t *testing.T, mem Memory) (*pair, *Proc, *Thread, uint32) {
	t.Helper()
	e := newPair(t)
	dp := e.d.OpenProc(ProcOptions{PID: 300})
	if err := dp.SetBuffer(64<<10, mem); err != nil {
		t.Fatalf("D SetBuffer() error = %v, want nil", err)
	}
	dp.SetBase(0x30000)
	dNode := e.ownerNode(dp, 0x9000, 0xA000)
	hD := e.refTo(t, e.c, dNode, true).handle
	return e, dp, dp.Thread(3), hD
}

// errorPathData returns the data of the call of TestErrorPaths. It holds a new
// binder of C, and then the handle hD of C to the node of D. That object goes
// back to D.
func errorPathData(hD uint32) []byte {
	return append(flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000),
		flatObj(linux.BINDER_TYPE_HANDLE, 0x113, uint64(hD), 0)...)
}

// TestErrorPaths runs a call with a new binder and a handle to the target D. The
// call ends with an error in four places. Each case leaves the counts as they were.
func TestErrorPaths(t *testing.T) {
	t.Run("write fails", func(t *testing.T) {
		e, dp, _, hD := errorPathSetup(t, faultMemory{})
		before := snapObjects(e.d, e.c, e.s, dp)
		e.ct.Transact(&TxnInput{Handle: hD, Code: 7, Data: errorPathData(hD), Offsets: []uint64{0, 24}})
		wantCodes(t, readRets(t, e.ct), linux.BR_FAILED_REPLY)
		wantSnap(t, e.d, before, e.c, e.s, dp)
	})

	t.Run("frozen", func(t *testing.T) {
		e, dp, _, hD := errorPathSetup(t, make(byteMemory, 64<<10))
		// The test sets the field that Freeze sets.
		e.d.lock()
		dp.frozen = true
		e.d.unlock()
		before := snapObjects(e.d, e.c, e.s, dp)
		e.ct.Transact(&TxnInput{Handle: hD, Code: 7, Data: errorPathData(hD), Offsets: []uint64{0, 24}})
		wantCodes(t, readRets(t, e.ct), linux.BR_FROZEN_REPLY)
		wantSnap(t, e.d, before, e.c, e.s, dp)
	})

	t.Run("dead", func(t *testing.T) {
		e, dp, _, hD := errorPathSetup(t, make(byteMemory, 64<<10))
		// The test sets only the field that Close sets.
		e.d.lock()
		dp.dead = true
		e.d.unlock()
		before := snapObjects(e.d, e.c, e.s, dp)
		e.ct.Transact(&TxnInput{Handle: hD, Code: 7, Data: errorPathData(hD), Offsets: []uint64{0, 24}})
		wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_REPLY)
		wantSnap(t, e.d, before, e.c, e.s, dp)
	})

	t.Run("fail delivery", func(t *testing.T) {
		e, dp, dt, hD := errorPathSetup(t, make(byteMemory, 64<<10))
		before := snapObjects(e.d, e.c, e.s, dp)
		e.ct.Transact(&TxnInput{Handle: hD, Code: 7, Data: errorPathData(hD), Offsets: []uint64{0, 24}})

		// C reads the node work of its new binder, and it acks both counts.
		wantCodes(t, readRets(t, e.ct), linux.BR_INCREFS, linux.BR_ACQUIRE, linux.BR_TRANSACTION_COMPLETE)
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_INCREFS_DONE), Ptr: 0x7000, Cookie: 0x8000})
		doCommand(t, e.ct, Command{Code: uint32(linux.BC_ACQUIRE_DONE), Ptr: 0x7000, Cookie: 0x8000})

		// D reads the call, and it fails to deliver it.
		dt.BeginRead()
		it := dt.Next(4096)
		if it == nil || it.Delivery == nil {
			t.Fatalf("D reads no transaction")
		}
		if item := dt.FailDelivery(it.Delivery); item != nil {
			t.Errorf("FailDelivery of a call = %+v, want nil", item)
		}
		dt.FinishRead(false)

		// C gets the failed reply first. Then it gets the release of its binder.
		wantCodes(t, readRets(t, e.ct), linux.BR_FAILED_REPLY)
		wantCodes(t, readRets(t, e.ct), linux.BR_RELEASE, linux.BR_DECREFS)
		wantSnap(t, e.d, before, e.c, e.s, dp)
	})
}

// TestSendManyObjects sends 50 binders in one call. Each object gets its own
// handle, and the handles are 1 to 50 in order.
func TestSendManyObjects(t *testing.T) {
	const count = 50
	e := newPair(t)
	var data []byte
	var offs []uint64
	for i := range count {
		offs = append(offs, uint64(len(data)))
		data = append(data, flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000+uint64(i)*0x100, 0x8000+uint64(i))...)
	}
	sRets := e.callS(t, data, offs)
	base := sRets[0].td.Buffer - 0x10000
	for i := range count {
		wantFlat(t, e.smem, base+uint64(24*i), flat{linux.BINDER_TYPE_HANDLE, 0x113, uint64(i + 1), 0})
	}

	e.replyS([]byte("ok"), nil)
	cRets := readRets(t, e.ct)
	if len(cRets) != 2*count+2 {
		t.Fatalf("C reads %d commands, want %d", len(cRets), 2*count+2)
	}
	for i := range count {
		ptr, cookie := 0x7000+uint64(i)*0x100, 0x8000+uint64(i)
		inc, acq := cRets[2*i], cRets[2*i+1]
		if inc.code != linux.BR_INCREFS || inc.ptr != ptr || inc.cookie != cookie {
			t.Errorf("command %d = %#x (%#x, %#x), want BR_INCREFS (%#x, %#x)", 2*i, inc.code, inc.ptr, inc.cookie, ptr, cookie)
		}
		if acq.code != linux.BR_ACQUIRE || acq.ptr != ptr || acq.cookie != cookie {
			t.Errorf("command %d = %#x (%#x, %#x), want BR_ACQUIRE (%#x, %#x)", 2*i+1, acq.code, acq.ptr, acq.cookie, ptr, cookie)
		}
	}
	wantCodes(t, cRets[2*count:], linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
}
