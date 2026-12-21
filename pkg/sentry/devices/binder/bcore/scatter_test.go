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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// ptrObj returns a PTR object of 40 bytes. Its fields are the type, the flags,
// the buffer address, the length, the parent index, and the parent offset.
func ptrObj(flags uint32, buf, length, parent, parentOffset uint64) []byte {
	raw := make([]byte, 40)
	le := binary.LittleEndian
	le.PutUint32(raw[0:], linux.BINDER_TYPE_PTR)
	le.PutUint32(raw[4:], flags)
	le.PutUint64(raw[8:], buf)
	le.PutUint64(raw[16:], length)
	le.PutUint64(raw[24:], parent)
	le.PutUint64(raw[32:], parentOffset)
	return raw
}

// fdaObj returns an FDA object of 32 bytes. Its fields are the type, the number
// of descriptors, the parent index, and the parent offset.
func fdaObj(num, parent, parentOffset uint64) []byte {
	raw := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint32(raw[0:], linux.BINDER_TYPE_FDA)
	le.PutUint64(raw[8:], num)
	le.PutUint64(raw[16:], parent)
	le.PutUint64(raw[24:], parentOffset)
	return raw
}

// sobj is one object of a scatter test. sg is the SG data of a PTR object; nil
// means that the key is missing. files are the files of an FD or FDA object.
type sobj struct {
	raw   []byte
	sg    []byte
	files []File
}

// scatterRoot returns a PTR object of length n without a parent. Its SG data is
// n zero bytes.
func scatterRoot(n uint64) sobj {
	return sobj{raw: ptrObj(0, 0x7000, n, 0, 0), sg: make([]byte, n)}
}

// scatterChild returns a PTR object of length n. Its parent is the object at
// index parent, at offset parentOffset.
func scatterChild(n, parent, parentOffset uint64) sobj {
	return sobj{raw: ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, 0x7000, n, parent, parentOffset), sg: make([]byte, n)}
}

// scatterTxn joins objs into one call from C to the manager. The objects follow
// 8 bytes of data that no offset names, so the first object is at offset 8. A
// PTR at offset 0 cannot take a child (section 9.1), so the tests keep their
// roots away from offset 0 unless they test that rule. The offsets follow the
// objects. Extra is the total size of the SG data, with each part rounded up to
// 8 bytes.
func scatterTxn(objs ...sobj) *TxnInput {
	return scatterJoin(8, objs...)
}

// scatterTxnAt0 is scatterTxn with the first object at offset 0. Only the tests
// of the offset 0 rule use it.
func scatterTxnAt0(objs ...sobj) *TxnInput {
	return scatterJoin(0, objs...)
}

// scatterJoin joins objs after pad bytes of data. See scatterTxn.
func scatterJoin(pad int, objs ...sobj) *TxnInput {
	in := &TxnInput{Handle: 0, Code: 7, Data: make([]byte, pad), SG: map[uint64][]byte{}, Files: map[uint64][]File{}}
	for _, o := range objs {
		off := uint64(len(in.Data))
		in.Offsets = append(in.Offsets, off)
		in.Data = append(in.Data, o.raw...)
		if o.sg != nil {
			in.SG[off] = o.sg
			in.Extra += align8(uint64(len(o.sg)))
		}
		if o.files != nil {
			in.Files[off] = o.files
		}
	}
	return in
}

// fakeFiles returns n new fake files.
func fakeFiles(n int) []File {
	fs := make([]File, n)
	for i := range fs {
		fs[i] = &fakeFile{}
	}
	return fs
}

// scatterRow is one failing call of the scatter tests. errno is the errno that
// the failure reports. files holds every fake file of the call.
type scatterRow struct {
	name   string
	accept bool // the manager accepts descriptors
	in     *TxnInput
	files  []*fakeFile
	errno  int32
}

// scatterRowOf returns the row of a call made from objs.
func scatterRowOf(name string, accept bool, errno int32, objs ...sobj) scatterRow {
	row := scatterRow{name: name, accept: accept, in: scatterTxn(objs...), errno: errno}
	for _, o := range objs {
		for _, f := range o.files {
			if ff, ok := f.(*fakeFile); ok {
				row.files = append(row.files, ff)
			}
		}
	}
	return row
}

// scatterRowAt0 is scatterRowOf with the first object at offset 0.
func scatterRowAt0(name string, accept bool, errno int32, objs ...sobj) scatterRow {
	row := scatterRowOf(name, accept, errno, objs...)
	row.in = scatterTxnAt0(objs...)
	return row
}

// runScatterRow sends the failing call of row to the manager. The call fails with
// BR_FAILED_REPLY and row.errno. The counts do not change, and each file is
// released once.
func runScatterRow(t *testing.T, row scatterRow) {
	t.Helper()
	var e *pair
	if row.accept {
		e = newFDPair(t)
	} else {
		e = newPair(t)
	}
	// Fill the memory of S with a canary, so that a write outside the buffer shows.
	for i := range e.smem {
		e.smem[i] = canary
	}
	before := e.counts()
	objs := snapObjects(e.d, e.c, e.s)
	e.ct.Transact(row.in)
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -row.errno)
	wantSnap(t, e.d, objs, e.c, e.s)
	wantReleasedOnce(t, row.files)
	// A refused call frees its buffer and writes no copy. So no byte may leave the
	// canary: the range of the buffer that is kept is empty.
	checkCanary(t, e.smem, 0, 0)
}

// canary is the byte that fills the memory of S before a refused call.
const canary = 0xEE

// checkCanary checks that every byte of mem outside [lo, hi) still holds the canary.
func checkCanary(t *testing.T, mem byteMemory, lo, hi uint64) {
	t.Helper()
	for i, c := range mem {
		if uint64(i) >= lo && uint64(i) < hi {
			continue
		}
		if c != canary {
			t.Errorf("byte %d = %#x outside the buffer, want %#x", i, c, canary)
			return
		}
	}
}

// wantReleasedOnce checks that each file was released exactly once.
func wantReleasedOnce(t *testing.T, files []*fakeFile) {
	t.Helper()
	for i, f := range files {
		if f.releases != 1 {
			t.Errorf("file %d released %d times, want 1", i, f.releases)
		}
	}
}

// wantCallQueued checks that the call of C was accepted. C waits for the reply,
// and it has no return error. It takes the lock.
func wantCallQueued(t *testing.T, e *pair) {
	t.Helper()
	e.d.lock()
	defer e.d.unlock()
	if e.ct.returnErr != 0 || e.ct.stack == nil {
		t.Fatalf("call was refused: returnErr = %#x, stack = %v, want an accepted call", e.ct.returnErr, e.ct.stack)
	}
}

// deliveryOff returns the offset of the buffer of dl in the memory of its receiver. It takes the lock.
func deliveryOff(e *pair, dl *Delivery) uint64 {
	e.d.lock()
	defer e.d.unlock()
	return dl.x.buf.off
}

// scatterFaultMemory is a Memory that fails each write that ends above limit.
type scatterFaultMemory struct {
	byteMemory
	limit uint64
}

// WriteAt fails when the write ends above the limit. Otherwise it writes the slice.
func (m scatterFaultMemory) WriteAt(off uint64, p []byte) error {
	if off+uint64(len(p)) > m.limit {
		return linuxerr.EFAULT
	}
	return m.byteMemory.WriteAt(off, p)
}

// scatterParentRows returns the calls whose parent check fails.
func scatterParentRows() []scatterRow {
	return []scatterRow{
		scatterRowOf("own index", false, errINVAL, scatterChild(8, 0, 0)),
		scatterRowOf("later object", false, errINVAL, scatterChild(8, 1, 0), scatterRoot(8)),
		scatterRowOf("index max", false, errINVAL, scatterChild(8, ^uint64(0), 0)),
		scatterRowOf("FD parent", true, errINVAL, sobj{raw: fdObj(3, 0x44), files: []File{&fakeFile{}}}, scatterChild(8, 0, 0)),
		scatterRowOf("binder parent", false, errINVAL, sobj{raw: flatObj(linux.BINDER_TYPE_BINDER, 0, 0x7000, 0x8000)}, scatterChild(8, 0, 0)),
		scatterRowOf("offset Len-7", false, errINVAL, scatterRoot(32), scatterChild(8, 0, 25)),
		scatterRowOf("offset max", false, errINVAL, scatterRoot(32), scatterChild(8, 0, ^uint64(0))),
		scatterRowOf("parent Len 7", false, errINVAL, scatterRoot(7), scatterChild(8, 0, 0)),
	}
}

// scatterFDARows returns the calls whose FDA object fails.
func scatterFDARows() []scatterRow {
	return []scatterRow{
		scatterRowOf("no permission", false, errPERM, scatterRoot(16), sobj{raw: fdaObj(1, 0, 0), files: fakeFiles(1)}),
		scatterRowOf("NumFDs max", true, errINVAL, scatterRoot(16), sobj{raw: fdaObj(^uint64(0), 0, 0), files: fakeFiles(1)}),
		scatterRowOf("NumFDs over Len/4", true, errINVAL, scatterRoot(16), sobj{raw: fdaObj(5, 0, 0), files: fakeFiles(5)}),
		scatterRowOf("offset too far", true, errINVAL, scatterRoot(16), sobj{raw: fdaObj(2, 0, 12), files: fakeFiles(2)}),
		scatterRowOf("offset unaligned", true, errINVAL, scatterRoot(16), sobj{raw: fdaObj(1, 0, 2), files: fakeFiles(1)}),
		scatterRowOf("address unaligned", true, errINVAL, sobj{raw: ptrObj(0, 0x7001, 16, 0, 0), sg: make([]byte, 16)}, sobj{raw: fdaObj(1, 0, 4), files: fakeFiles(1)}),
		scatterRowOf("parent not PTR", true, errINVAL, sobj{raw: flatObj(linux.BINDER_TYPE_BINDER, 0, 0x7000, 0x8000)}, sobj{raw: fdaObj(1, 0, 0), files: fakeFiles(1)}),
		scatterRowOf("fixup order", true, errINVAL, scatterRoot(32), scatterChild(8, 0, 0), sobj{raw: fdaObj(1, 0, 4), files: fakeFiles(1)}),
		scatterRowOf("one file too few", true, errBADF, scatterRoot(16), sobj{raw: fdaObj(2, 0, 0), files: fakeFiles(1)}),
		scatterRowOf("one file too many", true, errBADF, scatterRoot(16), sobj{raw: fdaObj(1, 0, 0), files: fakeFiles(2)}),
		scatterRowOf("nil entry", true, errBADF, scatterRoot(16), sobj{raw: fdaObj(2, 0, 0), files: []File{&fakeFile{}, nil}}),
	}
}

// scatterLengthRows returns the calls whose SG data has another length than Len.
func scatterLengthRows() []scatterRow {
	short := scatterRoot(8)
	short.sg = make([]byte, 7)
	long := scatterRoot(8)
	long.sg = make([]byte, 9)
	missing := scatterRoot(8)
	missing.sg = nil
	return []scatterRow{
		scatterRowOf("short", false, errINVAL, short),
		scatterRowOf("long", false, errINVAL, long),
		scatterRowOf("missing", false, errINVAL, missing),
	}
}

// scatterAreaRow returns the call whose area is 8 bytes too small.
func scatterAreaRow() scatterRow {
	row := scatterRowOf("area too small by 8", false, errINVAL, scatterRoot(24))
	row.in.Extra = 16
	return row
}

// TestScatterOne checks one PTR object. The copy is at the start of the area, and
// the object holds the user address of the copy. The data, the offsets, and the
// security label keep their places.
func TestScatterOne(t *testing.T) {
	e := newPairNoManager(t, 64<<10)
	if err := e.s.SetContextManager(1000, 0x5000, 0x6000, linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	// The first call stays in the buffer of S, so the next buffer does not start at 0.
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("keep")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_SEC_CTX)
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)

	payload := []byte("0123456789abcdefghijklmn") // 24 bytes
	tail := []byte("tailtail")
	data := append(ptrObj(0, 0x7000, 24, 0, 0), tail...)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0}, Extra: 24, SG: map[uint64][]byte{0: payload}})
	dl := nextDelivery(t, e.st)
	off := deliveryOff(e, dl)
	if off == 0 {
		t.Fatalf("buffer offset = 0, want a buffer after the kept one")
	}

	// Layout: data 48 bytes, offsets 8 bytes, area 24 bytes, label at off+80.
	const sBase = 0x10000 // user address of offset 0 of S
	wantObj := ptrObj(0, sBase+off+56, 24, 0, 0)
	if got := e.smem[off : off+40]; !bytes.Equal(got, wantObj) {
		t.Errorf("PTR object = %x, want %x", got, wantObj)
	}
	if got := e.smem[off+40 : off+48]; !bytes.Equal(got, tail) {
		t.Errorf("tail data = %q, want %q", got, tail)
	}
	if got := e.smem[off+48 : off+56]; !bytes.Equal(got, make([]byte, 8)) {
		t.Errorf("offset = %x, want 0", got)
	}
	if got := e.smem[off+56 : off+80]; !bytes.Equal(got, payload) {
		t.Errorf("copy = %q, want %q", got, payload)
	}
	if got := e.smem[off+80 : off+91]; string(got) != SecLabel+"\x00" {
		t.Errorf("label = %q, want %q", got, SecLabel+"\x00")
	}

	rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION_SEC_CTX)
	if rs[0].secctx != sBase+off+80 {
		t.Errorf("secctx = %#x, want %#x", rs[0].secctx, sBase+off+80)
	}
}

// TestScatterTwo checks two PTR objects. The second copy starts 16 bytes after the
// first one, because the first copy takes 16 bytes with its padding.
func TestScatterTwo(t *testing.T) {
	e := newPair(t)
	a := []byte("abcdefghijklm") // 13 bytes
	b := []byte("12345678")      // 8 bytes
	e.ct.Transact(scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 13, 0, 0), sg: a},
		sobj{raw: ptrObj(0, 0x7000, 8, 0, 0), sg: b},
	))
	dl := nextDelivery(t, e.st)
	off := deliveryOff(e, dl)

	const sBase = 0x10000
	first := off + 104 // data 88 bytes (8 of them pad), offsets 16 bytes
	second := first + 16
	if got, want := e.smem[off+8:off+48], ptrObj(0, sBase+first, 13, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("first object = %x, want %x", got, want)
	}
	if got, want := e.smem[off+48:off+88], ptrObj(0, sBase+second, 8, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("second object = %x, want %x", got, want)
	}
	if got := e.smem[first : first+13]; !bytes.Equal(got, a) {
		t.Errorf("first copy = %q, want %q", got, a)
	}
	if got := e.smem[second : second+8]; !bytes.Equal(got, b) {
		t.Errorf("second copy = %q, want %q", got, b)
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
}

// TestScatterChild checks a child whose parent is the object before it. The
// parent copy holds the user address of the child. The caller's SG data is not
// changed.
func TestScatterChild(t *testing.T) {
	e := newPair(t)
	parentSG := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUV") // 32 bytes
	parentCopy := slices.Clone(parentSG)
	childSG := []byte("childchildchild!") // 16 bytes
	e.ct.Transact(scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 32, 0, 0), sg: parentSG},
		sobj{raw: ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, 0x7000, 16, 0, 8), sg: childSG},
	))
	dl := nextDelivery(t, e.st)
	off := deliveryOff(e, dl)

	const sBase = 0x10000
	parent := off + 104 // data 88 bytes (8 of them pad), offsets 16 bytes
	child := parent + 32
	wantParent := slices.Clone(parentCopy)
	binary.LittleEndian.PutUint64(wantParent[8:], sBase+child)
	if got := e.smem[parent : parent+32]; !bytes.Equal(got, wantParent) {
		t.Errorf("parent copy = %x, want %x", got, wantParent)
	}
	if got := e.smem[child : child+16]; !bytes.Equal(got, childSG) {
		t.Errorf("child copy = %q, want %q", got, childSG)
	}
	if got, want := e.smem[off+48:off+88], ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, sBase+child, 16, 0, 8); !bytes.Equal(got, want) {
		t.Errorf("child object = %x, want %x", got, want)
	}
	if !bytes.Equal(parentSG, parentCopy) {
		t.Errorf("caller SG data = %q, want %q", parentSG, parentCopy)
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
}

// scatterOffsetZeroRows returns the calls that name a parent at data offset 0.
// Each call is valid except for that parent, so the rule alone refuses it.
func scatterOffsetZeroRows() []scatterRow {
	return []scatterRow{
		scatterRowAt0("child of a PTR at offset 0", false, errINVAL, scatterRoot(8), scatterChild(8, 0, 0)),
		scatterRowAt0("FDA with a parent at offset 0", true, errINVAL, scatterRoot(16), sobj{raw: fdaObj(1, 0, 0), files: fakeFiles(1)}),
	}
}

// TestScatterOffsetZero checks the rule that no fixup goes into a PTR at data
// offset 0. The same calls work when the parent is at offset 8.
func TestScatterOffsetZero(t *testing.T) {
	for _, row := range scatterOffsetZeroRows() {
		t.Run(row.name, func(t *testing.T) {
			runScatterRow(t, row)
		})
	}
	t.Run("child of a PTR at offset 8", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(scatterTxn(scatterRoot(8), scatterChild(8, 0, 0)))
		wantCallQueued(t, e)
	})
	t.Run("FDA with a parent at offset 8", func(t *testing.T) {
		e := newFDPair(t)
		e.ct.Transact(scatterTxn(scatterRoot(16), sobj{raw: fdaObj(1, 0, 0), files: fakeFiles(1)}))
		wantCallQueued(t, e)
	})
}

// TestScatterParentIndex checks the parent rule on its own. A parent index must
// come before the object, and the parent must be a PTR object.
func TestScatterParentIndex(t *testing.T) {
	s := &scatter{objs: []Object{
		{Index: 0, Type: linux.BINDER_TYPE_PTR},
		{Index: 1, Type: linux.BINDER_TYPE_FD},
		{Index: 2, Type: linux.BINDER_TYPE_PTR},
	}}
	for _, tc := range []struct {
		name   string
		index  int
		parent uint64
		ok     bool
	}{
		{"valid", 2, 0, true},
		{"own index", 0, 0, false},
		{"own index in the middle", 2, 2, false},
		{"later object", 0, 1, false},
		{"huge index", 0, ^uint64(0), false},
		{"FD object", 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := Object{Index: tc.index, Parent: tc.parent}
			got, ok := s.parent(o)
			if ok != tc.ok || (ok && got != int(tc.parent)) {
				t.Errorf("parent() = %d, %v, want ok %v", got, ok, tc.ok)
			}
		})
	}
}

// TestScatterParentErrors runs each call whose parent is wrong. Each call fails
// with EINVAL.
func TestScatterParentErrors(t *testing.T) {
	for _, row := range scatterParentRows() {
		t.Run(row.name, func(t *testing.T) { runScatterRow(t, row) })
	}
}

// TestScatterOrder checks the order of the fixups in one parent. A fixup may go
// forward only. It may touch the last PTR object or one of its parents.
func TestScatterOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
		objs []sobj
	}{
		{"fixups at 0, 8, 16", true, []sobj{scatterRoot(24), scatterChild(8, 0, 0), scatterChild(8, 0, 8), scatterChild(8, 0, 16)}},
		{"8 then 0", false, []sobj{scatterRoot(24), scatterChild(8, 0, 8), scatterChild(8, 0, 0)}},
		{"0 then 4 overlaps", false, []sobj{scatterRoot(24), scatterChild(8, 0, 0), scatterChild(8, 0, 4)}},
		{"parent behind a child of a child", true, []sobj{scatterRoot(32), scatterChild(16, 0, 8), scatterChild(8, 1, 0), scatterChild(8, 0, 16)}},
		{"parent at a child offset", false, []sobj{scatterRoot(32), scatterChild(16, 0, 8), scatterChild(8, 1, 0), scatterChild(8, 0, 8)}},
		{"child after walk up to the parent", false, []sobj{scatterRoot(32), scatterChild(16, 0, 8), scatterChild(8, 1, 0), scatterChild(8, 0, 16), scatterChild(8, 1, 0)}},
		{"fixup in an older parent", false, []sobj{scatterRoot(16), scatterChild(8, 0, 0), scatterRoot(16), scatterChild(8, 0, 0)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPair(t)
			before := e.counts()
			e.ct.Transact(scatterTxn(tc.objs...))
			if tc.ok {
				wantCallQueued(t, e)
				return
			}
			e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
		})
	}
}

// TestScatterArea checks the size of the scatter-gather area.
func TestScatterArea(t *testing.T) {
	t.Run("too small by 8", func(t *testing.T) {
		runScatterRow(t, scatterAreaRow())
	})
	t.Run("exact", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(scatterTxn(scatterRoot(24)))
		wantCallQueued(t, e)
	})
	t.Run("larger", func(t *testing.T) {
		e := newPair(t)
		in := scatterTxn(scatterRoot(24))
		in.Extra = 32
		e.ct.Transact(in)
		wantCallQueued(t, e)
	})
	t.Run("zero length with zero area", func(t *testing.T) {
		e := newPair(t)
		in := scatterTxn(scatterRoot(0))
		in.Extra = 0
		e.ct.Transact(in)
		wantCallQueued(t, e)
	})
}

// TestScatterLength checks that the SG data has the length Len of the object.
func TestScatterLength(t *testing.T) {
	for _, row := range scatterLengthRows() {
		t.Run(row.name, func(t *testing.T) { runScatterRow(t, row) })
	}
}

// TestScatterFDA checks an FDA object with two descriptors in a parent at offset 4.
// The delivery has two fixes. The glue writes the numbers, and FreeBuffer
// returns them once.
func TestScatterFDA(t *testing.T) {
	e := newFDPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	parentSG := []byte("0123456789abcdef") // 16 bytes
	e.ct.Transact(scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 16, 0, 0), sg: parentSG},
		sobj{raw: fdaObj(2, 0, 4), files: []File{f1, f2}},
	))
	dl := nextDelivery(t, e.st)
	off := deliveryOff(e, dl)

	place := off + 96 // data 80 bytes (8 of them pad), offsets 16 bytes
	want := []FileFix{{Off: place + 4, File: f1}, {Off: place + 8, File: f2}}
	if len(dl.Files) != len(want) {
		t.Fatalf("Files has %d entries, want %d", len(dl.Files), len(want))
	}
	for i := range want {
		if dl.Files[i].Off != want[i].Off || dl.Files[i].File != want[i].File {
			t.Errorf("Files[%d] = {%d, %v}, want {%d, %v}", i, dl.Files[i].Off, dl.Files[i].File, want[i].Off, want[i].File)
		}
	}
	if got := e.smem[place : place+16]; !bytes.Equal(got, parentSG) {
		t.Errorf("parent copy = %q, want %q", got, parentSG)
	}

	// The glue writes the new descriptor numbers at the fixes.
	binary.LittleEndian.PutUint32(e.smem[place+4:], 7)
	binary.LittleEndian.PutUint32(e.smem[place+8:], 9)
	rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("releases = %d, %d after FinishDelivery, want 1, 1", f1.releases, f2.releases)
	}
	if got := e.s.FreeBuffer(rs[0].td.Buffer); !slices.Equal(got, []int32{7, 9}) {
		t.Errorf("FreeBuffer() = %v, want [7 9]", got)
	}
	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("second FreeBuffer() = %v, want nil", got)
	}
}

// TestScatterFDAFailedDelivery checks that a failed delivery of an FDA returns no
// numbers, and that each file is released once.
func TestScatterFDAFailedDelivery(t *testing.T) {
	e := newFDPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	e.ct.Transact(scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 16, 0, 0), sg: make([]byte, 16)},
		sobj{raw: fdaObj(2, 0, 4), files: []File{f1, f2}},
	))
	dl := nextDelivery(t, e.st)
	if it := e.st.FailDelivery(dl); it != nil {
		t.Errorf("FailDelivery() = %+v, want nil for a call", it)
	}
	e.st.FinishRead(false)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
	e.d.lock()
	buffers := len(e.s.buffers)
	e.d.unlock()
	if buffers != 0 {
		t.Errorf("S has %d buffers after a failed delivery, want 0", buffers)
	}
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("releases = %d, %d, want 1, 1", f1.releases, f2.releases)
	}
}

// TestScatterFDAErrors runs each call whose FDA object fails.
func TestScatterFDAErrors(t *testing.T) {
	for _, row := range scatterFDARows() {
		t.Run(row.name, func(t *testing.T) { runScatterRow(t, row) })
	}
}

// TestScatterFDAZero checks an FDA object without descriptors. It has no fix and
// no held entry.
func TestScatterFDAZero(t *testing.T) {
	e := newFDPair(t)
	e.ct.Transact(scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 16, 0, 0), sg: make([]byte, 16)},
		sobj{raw: fdaObj(0, 0, 4)},
	))
	wantCallQueued(t, e)
	dl := nextDelivery(t, e.st)
	if len(dl.Files) != 0 {
		t.Errorf("Files has %d entries, want 0", len(dl.Files))
	}
	e.d.lock()
	held := len(dl.x.buf.held)
	e.d.unlock()
	if held != 0 {
		t.Errorf("buffer holds %d references, want 0", held)
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
}

// TestScatterFDAThenPTR checks the fixup order after an FDA. The FDA covers the
// offsets 4 to 12 of the parent, so a child at offset 8 is refused.
func TestScatterFDAThenPTR(t *testing.T) {
	t.Run("offset 8 is refused", func(t *testing.T) {
		runScatterRow(t, scatterRowOf(
			"offset 8 is refused", true, errINVAL,
			scatterRoot(32),
			sobj{raw: fdaObj(2, 0, 4), files: fakeFiles(2)},
			scatterChild(8, 0, 8),
		))
	})
	t.Run("offset 12 works", func(t *testing.T) {
		e := newFDPair(t)
		e.ct.Transact(scatterTxn(
			scatterRoot(32),
			sobj{raw: fdaObj(2, 0, 4), files: fakeFiles(2)},
			scatterChild(8, 0, 12),
		))
		wantCallQueued(t, e)
	})
	t.Run("offset 16 works", func(t *testing.T) {
		e := newFDPair(t)
		e.ct.Transact(scatterTxn(
			scatterRoot(32),
			sobj{raw: fdaObj(2, 0, 4), files: fakeFiles(2)},
			scatterChild(8, 0, 16),
		))
		wantCallQueued(t, e)
	})
}

// TestScatterFDAAlignment checks the alignment of an FDA. The parent offset must
// be a multiple of 4, and so must the address of the descriptors.
func TestScatterFDAAlignment(t *testing.T) {
	t.Run("offset unaligned, address sum aligned", func(t *testing.T) {
		// Buf%4 is 3 and ParentOffset%4 is 1. The sum is aligned, the offset is not.
		runScatterRow(t, scatterRowOf(
			"offset unaligned", true, errINVAL,
			sobj{raw: ptrObj(0, 0x7003, 16, 0, 0), sg: make([]byte, 16)},
			sobj{raw: fdaObj(1, 0, 1), files: fakeFiles(1)},
		))
	})
	t.Run("exact fit", func(t *testing.T) {
		// Four descriptors fill a parent of 16 bytes at offset 0.
		e := newFDPair(t)
		e.ct.Transact(scatterTxn(scatterRoot(16), sobj{raw: fdaObj(4, 0, 0), files: fakeFiles(4)}))
		wantCallQueued(t, e)
	})
	t.Run("child at offset 0 of an 8-byte parent", func(t *testing.T) {
		e := newPair(t)
		e.ct.Transact(scatterTxn(scatterRoot(8), scatterChild(8, 0, 0)))
		wantCallQueued(t, e)
	})
}

// TestScatterFDAAncestor checks a fixup after an FDA whose parent is an ancestor
// of the last PTR object. The old last PTR takes no more fixups. The ancestor
// takes fixups only behind the descriptors.
func TestScatterFDAAncestor(t *testing.T) {
	// A is a root, B is its child, and the FDA is in A. B is the old last PTR when
	// the FDA is read. The FDA limit of 20 is below offset 24 of B, so a fixup at 24
	// in B passes that limit. Only the refusal by the last PTR stops it.
	t.Run("old last PTR refused", func(t *testing.T) {
		runScatterRow(t, scatterRowOf(
			"old last PTR refused", true, errINVAL,
			scatterRoot(32),
			scatterChild(32, 0, 0),
			sobj{raw: fdaObj(1, 0, 16), files: fakeFiles(1)},
			scatterChild(8, 1, 24),
		))
	})
	t.Run("ancestor behind the FDA accepted", func(t *testing.T) {
		// The FDA covers offsets 16 to 20 of A, so the next fixup starts at 20.
		e := newFDPair(t)
		e.ct.Transact(scatterTxn(
			scatterRoot(32),
			scatterChild(16, 0, 0),
			sobj{raw: fdaObj(1, 0, 16), files: fakeFiles(1)},
			scatterChild(8, 0, 20),
		))
		wantCallQueued(t, e)
	})
	t.Run("ancestor inside the FDA refused", func(t *testing.T) {
		runScatterRow(t, scatterRowOf(
			"ancestor inside the FDA refused", true, errINVAL,
			scatterRoot(32),
			scatterChild(16, 0, 0),
			sobj{raw: fdaObj(1, 0, 16), files: fakeFiles(1)},
			scatterChild(8, 0, 16),
		))
	})
}

// TestScatterRootResetsMinOff checks that a new root PTR drops the fixup limit
// that an FDA in the root before it has set.
func TestScatterRootResetsMinOff(t *testing.T) {
	e := newFDPair(t)
	e.ct.Transact(scatterTxn(
		scatterRoot(32),
		sobj{raw: fdaObj(1, 0, 8), files: fakeFiles(1)},
		scatterRoot(16),
		scatterChild(8, 2, 0),
	))
	wantCallQueued(t, e)
}

// TestScatterOlderRootJunk checks that a fixup into an older root is refused. The
// last root has no parent. Its junk fields must not allow the fixup.
func TestScatterOlderRootJunk(t *testing.T) {
	junk := func() sobj {
		return sobj{raw: ptrObj(0, 0x7000, 16, 0, 0), sg: make([]byte, 16)}
	}
	t.Run("offset 8", func(t *testing.T) {
		runScatterRow(t, scatterRowOf("offset 8", false, errINVAL, scatterRoot(32), junk(), scatterChild(8, 0, 8)))
	})
	t.Run("offset 16", func(t *testing.T) {
		runScatterRow(t, scatterRowOf("offset 16", false, errINVAL, scatterRoot(32), junk(), scatterChild(8, 0, 16)))
	})
}

// TestScatterEmptyFDANoPermission checks that an FDA without descriptors needs no
// permission.
func TestScatterEmptyFDANoPermission(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(scatterTxn(scatterRoot(16), sobj{raw: fdaObj(0, 0, 0)}))
	wantCallQueued(t, e)
}

// TestScatterReplyFDA checks a reply whose objects are a PTR, its child, and an
// FDA. The copies and the fix belong to the buffer of the caller C. The reply has
// the permission of the TF_ACCEPT_FDS flag of the call.
func TestScatterReplyFDA(t *testing.T) {
	e := newPair(t)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ACCEPT_FDS, Data: []byte("call")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)

	f := &fakeFile{}
	rootSG := make([]byte, 32)
	for i := range rootSG {
		rootSG[i] = 0x55
	}
	childSG := []byte("childsg!") // 8 bytes
	in := scatterTxn(
		sobj{raw: ptrObj(0, 0x7000, 32, 0, 0), sg: rootSG},
		sobj{raw: ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, 0x7000, 8, 0, 0), sg: childSG},
		sobj{raw: fdaObj(1, 0, 8), files: []File{f}},
	)
	in.Reply = true
	e.st.Transact(in)

	dl := nextDelivery(t, e.ct)
	off := deliveryOff(e, dl)
	// Layout: data 120 bytes (8 of them pad), offsets 24 bytes. The area starts at
	// off+144, and the child copy follows the root copy of 32 bytes.
	const cBase = 0x20000 // user address of offset 0 of C
	root := off + 144
	child := root + 32
	if len(dl.Files) != 1 {
		t.Fatalf("Files has %d entries, want 1", len(dl.Files))
	}
	if dl.Files[0].Off != root+8 || dl.Files[0].File != File(f) {
		t.Errorf("Files[0] = {%d, %v}, want {%d, the file}", dl.Files[0].Off, dl.Files[0].File, root+8)
	}
	wantRoot := slices.Clone(rootSG)
	binary.LittleEndian.PutUint64(wantRoot[0:], cBase+child)
	if got := e.cmem[root : root+32]; !bytes.Equal(got, wantRoot) {
		t.Errorf("root copy = %x, want %x", got, wantRoot)
	}
	if got := e.cmem[child : child+8]; !bytes.Equal(got, childSG) {
		t.Errorf("child copy = %q, want %q", got, childSG)
	}
	if got, want := e.cmem[off+8:off+48], ptrObj(0, cBase+root, 32, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("root object = %x, want %x", got, want)
	}
	if got, want := e.cmem[off+48:off+88], ptrObj(linux.BINDER_BUFFER_FLAG_HAS_PARENT, cBase+child, 8, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("child object = %x, want %x", got, want)
	}

	// The glue writes the new descriptor number at the fix.
	binary.LittleEndian.PutUint32(e.cmem[root+8:], 12)
	rs := decodeRetBytes(t, finishBytes(e.ct, dl), dl.Owner)
	e.ct.FinishRead(false)
	wantCodes(t, rs, linux.BR_REPLY)
	if f.releases != 1 {
		t.Errorf("file released %d times after FinishDelivery, want 1", f.releases)
	}
	if got := e.c.FreeBuffer(rs[0].td.Buffer); !slices.Equal(got, []int32{12}) {
		t.Errorf("FreeBuffer() = %v, want [12]", got)
	}
}

// TestScatterSameFileTwice checks one File value in two entries of one FDA. Each
// entry holds its own reference, so the file is released once per entry on each path.
func TestScatterSameFileTwice(t *testing.T) {
	t.Run("delivered", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{}
		e.ct.Transact(scatterTxn(scatterRoot(16), sobj{raw: fdaObj(2, 0, 0), files: []File{f, f}}))
		dl := nextDelivery(t, e.st)
		e.st.FinishDelivery(dl)
		e.st.FinishRead(false)
		if f.releases != 2 {
			t.Errorf("releases after FinishDelivery = %d, want 2", f.releases)
		}
	})
	t.Run("failed", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{}
		e.ct.Transact(scatterTxn(scatterRoot(16), sobj{raw: fdaObj(2, 0, 0), files: []File{f, f}}))
		dl := nextDelivery(t, e.st)
		e.st.FailDelivery(dl)
		e.st.FinishRead(false)
		if f.releases != 2 {
			t.Errorf("releases after FailDelivery = %d, want 2", f.releases)
		}
	})
}

// TestScatterFreeBufferNumbers checks that FreeBuffer returns the numbers of each
// held array in the order of the held entries. An entry whose read fails is skipped.
func TestScatterFreeBufferNumbers(t *testing.T) {
	// Two FDA objects in one parent: the first has two descriptors, the second one.
	open := func(t *testing.T) (*pair, *Delivery) {
		e := newFDPair(t)
		files := fakeFiles(3)
		e.ct.Transact(scatterTxn(
			scatterRoot(32),
			sobj{raw: fdaObj(2, 0, 0), files: files[:2]},
			sobj{raw: fdaObj(1, 0, 8), files: files[2:]},
		))
		dl := nextDelivery(t, e.st)
		off := deliveryOff(e, dl)
		// Layout: data 112 bytes (8 of them pad), offsets 24 bytes. The parent copy
		// starts at off+136.
		place := off + 136
		binary.LittleEndian.PutUint32(e.smem[place:], 7)
		binary.LittleEndian.PutUint32(e.smem[place+4:], 8)
		binary.LittleEndian.PutUint32(e.smem[place+8:], 9)
		return e, dl
	}

	t.Run("in order", func(t *testing.T) {
		e, dl := open(t)
		rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
		e.st.FinishRead(false)
		if got := e.s.FreeBuffer(rs[0].td.Buffer); !slices.Equal(got, []int32{7, 8, 9}) {
			t.Errorf("FreeBuffer() = %v, want [7 8 9]", got)
		}
	})

	t.Run("bad entry skipped", func(t *testing.T) {
		e, dl := open(t)
		// Put an entry that points past the memory between the two arrays.
		e.d.lock()
		b := dl.x.buf
		n := len(b.held)
		if n == 2 {
			b.held = []held{b.held[0], {kind: heldFDArray, off: 1 << 40, num: 1}, b.held[1]}
		}
		e.d.unlock()
		if n != 2 {
			t.Fatalf("buffer holds %d entries, want 2", n)
		}
		rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
		e.st.FinishRead(false)
		if got := e.s.FreeBuffer(rs[0].td.Buffer); !slices.Equal(got, []int32{7, 8, 9}) {
			t.Errorf("FreeBuffer() = %v, want [7 8 9]", got)
		}
	})
}

// TestScatterErrorsRelease runs every failing call of this file. Each call leaves
// the counts unchanged and releases each file once. A write that fails in the
// scatter area gives EFAULT.
func TestScatterErrorsRelease(t *testing.T) {
	var rows []scatterRow
	rows = append(rows, scatterParentRows()...)
	rows = append(rows, scatterFDARows()...)
	rows = append(rows, scatterLengthRows()...)
	rows = append(rows, scatterAreaRow())
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) { runScatterRow(t, row) })
	}

	t.Run("write fails in the scatter area", func(t *testing.T) {
		// The data and the offsets end at 48. The copy starts there, so its write fails.
		mem := scatterFaultMemory{byteMemory: make(byteMemory, 64<<10), limit: 48}
		e, dp, _, hD := errorPathSetup(t, mem)
		before := e.counts()
		objs := snapObjects(e.d, e.c, e.s, dp)
		in := scatterTxn(scatterRoot(16))
		in.Handle = hD
		e.ct.Transact(in)
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errFAULT)
		wantSnap(t, e.d, objs, e.c, e.s, dp)
	})
}

// fuzzStream hands out the bytes of a fuzz input, one at a time. It returns 0
// after the end.
type fuzzStream []byte

// next returns the next byte and moves on.
func (s *fuzzStream) next() byte {
	if len(*s) == 0 {
		return 0
	}
	b := (*s)[0]
	*s = (*s)[1:]
	return b
}

// parentOffset returns a parent offset. Most offsets are a multiple of 4 below
// 4*words. The others are a random byte.
func (s *fuzzStream) parentOffset(words byte) uint64 {
	b := s.next()
	if b&0x80 != 0 {
		return uint64(s.next())
	}
	return 4 * uint64(b%words)
}

// fuzzCall is one call that scatterFuzzCall builds.
type fuzzCall struct {
	in    *TxnInput
	files []*fakeFile // every file of the call
	fdas  uint64      // descriptors of all FDA objects
}

// scatterFuzzCall builds a call of up to six objects from raw. Each object is an
// FD, a PTR without a parent, a PTR with a parent, or an FDA. Many fields are
// hostile on purpose.
func scatterFuzzCall(raw []byte) fuzzCall {
	s := fuzzStream(raw)
	c := fuzzCall{in: &TxnInput{Handle: 0, Code: 7, SG: map[uint64][]byte{}, Files: map[uint64][]File{}}}
	n := int(s.next()) % 7
	for i := range n {
		off := uint64(len(c.in.Data))
		c.in.Offsets = append(c.in.Offsets, off)
		switch s.next() % 4 {
		case 0:
			c.addFD(&s, off)
		case 1:
			c.addPTR(&s, i, off, 0)
		case 2:
			c.addPTR(&s, i, off, linux.BINDER_BUFFER_FLAG_HAS_PARENT)
		case 3:
			c.addFDA(&s, i, off)
		}
	}
	if s.next()%8 == 0 && c.in.Extra >= 8 {
		c.in.Extra -= 8
	}
	return c
}

// newFile returns a file that c tracks.
func (c *fuzzCall) newFile() *fakeFile {
	f := &fakeFile{}
	c.files = append(c.files, f)
	return f
}

// addFD appends an FD object at the offset off. Some objects have no file.
func (c *fuzzCall) addFD(s *fuzzStream, off uint64) {
	c.in.Data = append(c.in.Data, fdObj(uint32(s.next()), uint64(s.next()))...)
	if s.next()%4 == 0 {
		c.in.Files[off] = []File{nil}
	} else {
		c.in.Files[off] = []File{c.newFile()}
	}
}

// addPTR appends a PTR object with flags as the object i at the offset off. The
// length of its data can differ from the length in the object, and the data can be
// absent.
func (c *fuzzCall) addPTR(s *fuzzStream, i int, off uint64, flags uint32) {
	parent := uint64(s.next()) % uint64(i+2)
	length := uint64(s.next()) % 41
	sgLen := length
	sgByte := s.next()
	if sgByte%8 == 0 {
		sgLen = uint64(s.next()) % 48
	}
	po := s.parentOffset(12)
	buf := uint64(0x7000)
	if s.next()&1 != 0 {
		buf = 0x7001
	}
	c.in.Data = append(c.in.Data, ptrObj(flags, buf, length, parent, po)...)
	if sgByte&0x10 == 0 {
		sg := make([]byte, sgLen)
		for j := range sg {
			sg[j] = byte(j)
		}
		c.in.SG[off] = sg
		c.in.Extra += align8(sgLen)
	}
}

// addFDA appends an FDA object as the object i at the offset off. The count of its
// files can differ from the count in the object, and the first file can be nil.
func (c *fuzzCall) addFDA(s *fuzzStream, i int, off uint64) {
	num := uint64(s.next() % 4)
	parent := uint64(s.next()) % uint64(i+2)
	po := s.parentOffset(10)
	cnt := int(num) + int(s.next()%3) - 1
	cnt = max(cnt, 0)
	nilEntry := s.next()%8 == 0
	c.in.Data = append(c.in.Data, fdaObj(num, parent, po)...)
	fs := make([]File, cnt)
	for j := range fs {
		if nilEntry && j == 0 {
			continue
		}
		fs[j] = c.newFile()
	}
	c.in.Files[off] = fs
	c.fdas += num
}

// FuzzScatter sends random calls of FD, PTR, and FDA objects. Transact must not
// panic. A refused call keeps the counts and releases each file once. An accepted
// call returns its space and releases each file once after the delivery.
func FuzzScatter(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 1, 0, 8, 1, 0, 0, 1})
	f.Add([]byte{2, 1, 0, 8, 1, 0, 0, 2, 0, 8, 1, 0, 0, 1})
	f.Add([]byte{2, 1, 0, 16, 1, 0, 0, 3, 2, 0, 1, 1, 1, 1})
	f.Add([]byte{1, 0, 3, 7, 1, 1})
	f.Add([]byte{6, 2, 0xff, 0x80, 0xff, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		e := newFDPair(t)
		c := scatterFuzzCall(raw)
		before := snapObjects(e.d, e.c, e.s)
		e.ct.Transact(c.in)

		e.d.lock()
		failed := e.ct.returnErr != 0
		e.d.unlock()
		if failed {
			wantSnap(t, e.d, before, e.c, e.s)
			wantReleasedOnce(t, c.files)
			return
		}

		dl := nextDelivery(t, e.st)
		for i, fx := range dl.Files {
			if err := e.smem.WriteAt(fx.Off, []byte{byte(i + 1), 0, 0, 0}); err != nil {
				t.Fatalf("write of a fix at %d: %v", fx.Off, err)
			}
		}
		rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
		e.st.FinishRead(false)
		wantCodes(t, rs, linux.BR_TRANSACTION)
		if closed := e.s.FreeBuffer(rs[0].td.Buffer); uint64(len(closed)) != c.fdas {
			t.Errorf("FreeBuffer closed %d descriptors, want %d", len(closed), c.fdas)
		}
		wantReleasedOnce(t, c.files)
		e.d.lock()
		free := e.s.space.FreeBytes()
		e.d.unlock()
		if free != 64<<10 {
			t.Errorf("free space = %d, want %d", free, 64<<10)
		}
	})
}
