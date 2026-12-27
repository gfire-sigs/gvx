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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// fdObj returns an FD object of 24 bytes. It holds the type, 4 bytes of
// padding, the descriptor number fd, 4 bytes of zero, and the cookie.
func fdObj(fd uint32, cookie uint64) []byte {
	raw := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint32(raw[0:], linux.BINDER_TYPE_FD)
	le.PutUint32(raw[8:], fd)
	le.PutUint64(raw[16:], cookie)
	return raw
}

// newFDPair builds the pair with S as the context manager. S accepts descriptors.
func newFDPair(t *testing.T) *pair {
	t.Helper()
	e := newPairNoManager(t, 64<<10)
	if err := e.s.SetContextManager(1000, 0x5000, 0x6000, linux.FLAT_BINDER_FLAG_ACCEPTS_FDS); err != nil {
		t.Fatalf("SetContextManager() error = %v, want nil", err)
	}
	return e
}

// fdCall makes C call the manager with one FD object at offset 0. The object
// names descriptor 3. The call has the flags flags and the files files.
func (e *pair) fdCall(flags uint32, files map[uint64][]File) {
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: flags, Data: fdObj(3, 0x44), Offsets: []uint64{0}, Files: files})
}

// nextDelivery reads items of th until a delivery comes. It leaves the read
// open, so the caller finishes the delivery and calls FinishRead. It fails the
// test when no delivery comes.
func nextDelivery(t *testing.T, th *Thread) *Delivery {
	t.Helper()
	th.BeginRead()
	for {
		it := th.Next(4096)
		if it == nil {
			t.Fatalf("Next() = nil, want a delivery")
		}
		if it.Delivery != nil {
			return it.Delivery
		}
	}
}

// keepBuffer makes C call the manager with "keep". The manager reads the call
// and replies. It does not free the buffer of the call, so the buffer stays.
func keepBuffer(t *testing.T, e *pair) {
	t.Helper()
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: []byte("keep")})
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
	e.replyS([]byte("ok"), nil)
	wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION_COMPLETE)
	wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
}

// fdTarget opens the process D with the memory mem. D has a node with the
// flags, and C holds a reference to that node. It returns the pair, D, and the
// handle of C for the node.
func fdTarget(t *testing.T, mem Memory, flags uint32) (*pair, *Proc, uint32) {
	t.Helper()
	e := newPairNoManager(t, 64<<10)
	dp := e.d.OpenProc(ProcOptions{PID: 300, KUID: 3000})
	if err := dp.SetBuffer(64<<10, mem); err != nil {
		t.Fatalf("D SetBuffer() error = %v, want nil", err)
	}
	dp.SetBase(0x30000)
	e.d.lock()
	dNode := newNodeLocked(dp, 0x9000, 0xA000, flags)
	e.d.unlock()
	h := e.refTo(t, e.c, dNode, true).handle
	return e, dp, h
}

// TestFDNoPermission checks that a manager without the accept flag refuses an
// FD object. The file is released once, and the counts do not change.
func TestFDNoPermission(t *testing.T) {
	e := newPair(t)
	f := &fakeFile{}
	before := e.counts()
	objs := snapObjects(e.d, e.c, e.s)
	e.fdCall(0, map[uint64][]File{0: {f}})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errPERM)
	wantSnap(t, e.d, objs, e.c, e.s)
	if f.releases != 1 {
		t.Errorf("file released %d times, want 1", f.releases)
	}
}

// TestFDBad checks the FD objects that have no usable file. Each call fails
// with EBADF, and each non-nil file is released once.
func TestFDBad(t *testing.T) {
	t.Run("nil entry", func(t *testing.T) {
		e := newFDPair(t)
		before := e.counts()
		e.fdCall(0, map[uint64][]File{0: {nil}})
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errBADF)
	})

	t.Run("missing key", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{}
		before := e.counts()
		e.fdCall(0, map[uint64][]File{8: {f}})
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errBADF)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("two files", func(t *testing.T) {
		e := newFDPair(t)
		f1, f2 := &fakeFile{}, &fakeFile{}
		before := e.counts()
		e.fdCall(0, map[uint64][]File{0: {f1, f2}})
		e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errBADF)
		if f1.releases != 1 || f2.releases != 1 {
			t.Errorf("releases = %d, %d, want 1, 1", f1.releases, f2.releases)
		}
	})
}

// TestFDDelivered checks an FD object in a buffer that is not at offset 0. The
// delivery has one fix. The file is released once, by FinishDelivery.
func TestFDDelivered(t *testing.T) {
	e := newFDPair(t)
	keepBuffer(t, e)
	f := &fakeFile{}
	// The object names descriptor 5 and has the cookie 0xAA.
	obj := fdObj(5, 0xAA)
	// The object starts at offset 8 of the data.
	data := append([]byte("prefix08"), obj...)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{8}, Files: map[uint64][]File{8: {f}}})

	dl := nextDelivery(t, e.st)
	e.d.lock()
	off := dl.x.buf.off
	e.d.unlock()
	if off == 0 {
		t.Fatalf("buffer offset = 0, want a buffer after the kept one")
	}
	if len(dl.Files) != 1 {
		t.Fatalf("Files has %d entries, want 1", len(dl.Files))
	}
	if got, want := dl.Files[0].Off, off+8+8; got != want || dl.Files[0].File != File(f) {
		t.Errorf("Files[0] = {%d, %v}, want {%d, the file}", got, dl.Files[0].File, want)
	}
	// The sender number and its padding, at Off+8, are zeroed. The cookie stays.
	want := append([]byte(nil), obj...)
	clear(want[8:16])
	if got := e.smem[off+8 : off+32]; !bytes.Equal(got, want) {
		t.Errorf("object in the memory of S = %x, want %x", got, want)
	}
	if got := e.smem[off+16 : off+24]; !bytes.Equal(got, make([]byte, 8)) {
		t.Errorf("bytes at Off+8 = %x, want zeros before the glue writes a number", got)
	}
	if f.releases != 0 {
		t.Errorf("file released %d times before FinishDelivery, want 0", f.releases)
	}

	rs := decodeRetBytes(t, finishBytes(e.st, dl), dl.Owner)
	e.st.FinishRead(false)
	wantCodes(t, rs, linux.BR_TRANSACTION)
	if f.releases != 1 {
		t.Errorf("file released %d times after FinishDelivery, want 1", f.releases)
	}
	if got := e.s.FreeBuffer(rs[0].td.Buffer); got != nil {
		t.Errorf("FreeBuffer() = %v, want nil", got)
	}
	if f.releases != 1 {
		t.Errorf("file released %d times after FreeBuffer, want 1", f.releases)
	}
}

// TestFDSeveral checks three FD objects with a flat binder between them. The
// fixes keep the order of the objects.
func TestFDSeveral(t *testing.T) {
	e := newFDPair(t)
	f1, f2, f3 := &fakeFile{}, &fakeFile{}, &fakeFile{}
	var data []byte
	data = append(data, fdObj(3, 1)...)
	data = append(data, flatObj(linux.BINDER_TYPE_BINDER, 0x113, 0x7000, 0x8000)...)
	data = append(data, fdObj(4, 2)...)
	data = append(data, fdObj(5, 3)...)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0, 24, 48, 72}, Files: map[uint64][]File{0: {f1}, 48: {f2}, 72: {f3}}})

	dl := nextDelivery(t, e.st)
	e.d.lock()
	off := dl.x.buf.off
	e.d.unlock()
	want := []FileFix{{Off: off + 8, File: f1}, {Off: off + 56, File: f2}, {Off: off + 80, File: f3}}
	if len(dl.Files) != len(want) {
		t.Fatalf("Files has %d entries, want %d", len(dl.Files), len(want))
	}
	for i := range want {
		if dl.Files[i].Off != want[i].Off || dl.Files[i].File != want[i].File {
			t.Errorf("Files[%d] = {%d, %v}, want {%d, %v}", i, dl.Files[i].Off, dl.Files[i].File, want[i].Off, want[i].File)
		}
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
	if f1.releases != 1 || f2.releases != 1 || f3.releases != 1 {
		t.Errorf("releases = %d, %d, %d, want 1, 1, 1", f1.releases, f2.releases, f3.releases)
	}
}

// TestFDFailDelivery checks that FailDelivery releases each file once. It runs
// for a call, a one-way call, and a reply.
func TestFDFailDelivery(t *testing.T) {
	t.Run("call", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{}
		e.fdCall(0, map[uint64][]File{0: {f}})
		dl := nextDelivery(t, e.st)
		if it := e.st.FailDelivery(dl); it != nil {
			t.Errorf("FailDelivery() = %+v, want nil for a call", it)
		}
		e.st.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("one-way", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{}
		e.fdCall(linux.TF_ONE_WAY, map[uint64][]File{0: {f}})
		dl := nextDelivery(t, e.st)
		if it := e.st.FailDelivery(dl); it != nil {
			t.Errorf("FailDelivery() = %+v, want nil for a one-way call", it)
		}
		e.st.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("reply", func(t *testing.T) {
		e := newPair(t)
		f := &fakeFile{}
		e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: linux.TF_ACCEPT_FDS, Data: []byte("call")})
		wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
		e.st.Transact(&TxnInput{Reply: true, Code: 8, Data: fdObj(4, 0x55), Offsets: []uint64{0}, Files: map[uint64][]File{0: {f}}})

		dl := nextDelivery(t, e.ct)
		it := e.ct.FailDelivery(dl)
		if it == nil || it.Delivery != nil {
			t.Fatalf("FailDelivery() = %+v, want a return item for a reply", it)
		}
		wantCodes(t, decodeRetBytes(t, it.Bytes, nil), linux.BR_FAILED_REPLY)
		e.ct.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})
}

// TestFDReply checks the permission of an FD object in a reply. The permission
// comes from TF_ACCEPT_FDS of the call. The flags of the reply do not count.
func TestFDReply(t *testing.T) {
	rows := []struct {
		name       string
		callFlags  uint32
		replyFlags uint32
		wantFail   bool
	}{
		{name: "call accepts, reply has no flags", callFlags: linux.TF_ACCEPT_FDS},
		{name: "call accepts, reply accepts", callFlags: linux.TF_ACCEPT_FDS, replyFlags: linux.TF_ACCEPT_FDS},
		{name: "call has no flags, reply accepts", replyFlags: linux.TF_ACCEPT_FDS, wantFail: true},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			e := newPair(t)
			f := &fakeFile{}
			e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Flags: row.callFlags, Data: []byte("call")})
			wantCodes(t, readRets(t, e.st), linux.BR_TRANSACTION)
			e.st.Transact(&TxnInput{Reply: true, Code: 8, Flags: row.replyFlags, Data: fdObj(4, 0x55), Offsets: []uint64{0}, Files: map[uint64][]File{0: {f}}})

			if row.wantFail {
				if f.releases != 1 {
					t.Errorf("file released %d times, want 1", f.releases)
				}
				e.d.lock()
				ext := e.st.extErr
				e.d.unlock()
				if ext.Command != linux.BR_FAILED_REPLY || ext.Param != -errPERM {
					t.Errorf("server extErr = %+v, want BR_FAILED_REPLY with Param %d", ext, -errPERM)
				}
				wantCodes(t, readRets(t, e.ct), linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
				return
			}

			dl := nextDelivery(t, e.ct)
			e.d.lock()
			off := dl.x.buf.off
			e.d.unlock()
			if len(dl.Files) != 1 || dl.Files[0].Off != off+8 || dl.Files[0].File != File(f) {
				t.Errorf("Files = %v, want one file at %d", dl.Files, off+8)
			}
			if f.releases != 0 {
				t.Errorf("file released %d times before FinishDelivery, want 0", f.releases)
			}
			e.ct.FinishDelivery(dl)
			e.ct.FinishRead(false)
			if f.releases != 1 {
				t.Errorf("file released %d times after FinishDelivery, want 1", f.releases)
			}
		})
	}
}

// TestFDLaterError sends two FD objects and then a flat handle that is missing.
// All files are released once, and the counts do not change.
func TestFDLaterError(t *testing.T) {
	e := newFDPair(t)
	f1, f2 := &fakeFile{}, &fakeFile{}
	var data []byte
	data = append(data, fdObj(3, 1)...)
	data = append(data, fdObj(4, 2)...)
	data = append(data, flatObj(linux.BINDER_TYPE_HANDLE, 0, 9, 0)...)
	before := e.counts()
	objs := snapObjects(e.d, e.c, e.s)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0, 24, 48}, Files: map[uint64][]File{0: {f1}, 24: {f2}}})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errINVAL)
	wantSnap(t, e.d, objs, e.c, e.s)
	if f1.releases != 1 || f2.releases != 1 {
		t.Errorf("releases = %d, %d, want 1, 1", f1.releases, f2.releases)
	}
}

// TestFDWriteError makes the memory of the target fail. The file is released once.
func TestFDWriteError(t *testing.T) {
	e, dp, h := fdTarget(t, faultMemory{}, linux.FLAT_BINDER_FLAG_ACCEPTS_FDS)
	before := e.counts()
	dBefore := snapObjects(e.d, e.c, e.s, dp)
	f := &fakeFile{}
	e.ct.Transact(&TxnInput{Handle: h, Code: 7, Data: fdObj(3, 0), Offsets: []uint64{0}, Files: map[uint64][]File{0: {f}}})
	e.checkFailed(t, e.ct, before, linux.BR_FAILED_REPLY, -errFAULT)
	wantSnap(t, e.d, dBefore, e.c, e.s, dp)
	if f.releases != 1 {
		t.Errorf("file released %d times, want 1", f.releases)
	}
}

// TestFDFrozenAndDead sends an FD object to a frozen target and to a dead target.
// Each call fails, and the file is released once.
func TestFDFrozenAndDead(t *testing.T) {
	t.Run("frozen", func(t *testing.T) {
		e, dp, h := fdTarget(t, make(byteMemory, 64<<10), linux.FLAT_BINDER_FLAG_ACCEPTS_FDS)
		e.d.lock()
		dp.frozen = true
		e.d.unlock()
		f := &fakeFile{}
		e.ct.Transact(&TxnInput{Handle: h, Code: 7, Data: fdObj(3, 0), Offsets: []uint64{0}, Files: map[uint64][]File{0: {f}}})
		wantCodes(t, readRets(t, e.ct), linux.BR_FROZEN_REPLY)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("dead", func(t *testing.T) {
		e, dp, h := fdTarget(t, make(byteMemory, 64<<10), linux.FLAT_BINDER_FLAG_ACCEPTS_FDS)
		e.d.lock()
		dp.dead = true
		e.d.unlock()
		f := &fakeFile{}
		e.ct.Transact(&TxnInput{Handle: h, Code: 7, Data: fdObj(3, 0), Offsets: []uint64{0}, Files: map[uint64][]File{0: {f}}})
		wantCodes(t, readRets(t, e.ct), linux.BR_DEAD_REPLY)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})
}

// TestFDUnused sends a file under a key that no object uses. The call succeeds,
// the unused file is released at once, and the used file waits for the delivery.
func TestFDUnused(t *testing.T) {
	e := newFDPair(t)
	used, unused := &fakeFile{}, &fakeFile{}
	// The data holds the FD object and 24 more bytes. Only the object is scanned.
	data := append(fdObj(3, 0), make([]byte, 24)...)
	e.ct.Transact(&TxnInput{Handle: 0, Code: 7, Data: data, Offsets: []uint64{0}, Files: map[uint64][]File{0: {used}, 24: {unused}}})
	if unused.releases != 1 {
		t.Errorf("unused file released %d times, want 1", unused.releases)
	}
	if used.releases != 0 {
		t.Errorf("used file released %d times before the delivery, want 0", used.releases)
	}

	dl := nextDelivery(t, e.st)
	if len(dl.Files) != 1 || dl.Files[0].File != File(used) {
		t.Errorf("Files = %v, want the used file only", dl.Files)
	}
	e.st.FinishDelivery(dl)
	e.st.FinishRead(false)
	if used.releases != 1 {
		t.Errorf("used file released %d times after FinishDelivery, want 1", used.releases)
	}
	if unused.releases != 1 {
		t.Errorf("unused file released %d times in total, want 1", unused.releases)
	}
}

// TestFDReleasedUnlocked checks that each Release runs without the lock. The
// Release calls the lock, so a Release under the lock would deadlock.
func TestFDReleasedUnlocked(t *testing.T) {
	t.Run("finish", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{onRelease: func() { e.d.lock(); e.d.unlock() }}
		e.fdCall(0, map[uint64][]File{0: {f}})
		dl := nextDelivery(t, e.st)
		callWithin(t, "FinishDelivery", func() { e.st.FinishDelivery(dl) })
		e.st.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("fail", func(t *testing.T) {
		e := newFDPair(t)
		f := &fakeFile{onRelease: func() { e.d.lock(); e.d.unlock() }}
		e.fdCall(0, map[uint64][]File{0: {f}})
		dl := nextDelivery(t, e.st)
		callWithin(t, "FailDelivery", func() { e.st.FailDelivery(dl) })
		e.st.FinishRead(false)
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})

	t.Run("failed call", func(t *testing.T) {
		e := newPair(t)
		f := &fakeFile{onRelease: func() { e.d.lock(); e.d.unlock() }}
		callWithin(t, "failed call", func() { e.fdCall(0, map[uint64][]File{0: {f}}) })
		if f.releases != 1 {
			t.Errorf("file released %d times, want 1", f.releases)
		}
	})
}
