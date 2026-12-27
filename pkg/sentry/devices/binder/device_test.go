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

package binder

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// bdClientTID is a thread ID of a client thread in the core tests of this file.
	bdClientTID = 5001
	// bdPollTID is the first client thread ID that a poll uses.
	bdPollTID = 6000
)

// bdU32s returns the little endian encoding of vals, one u32 each.
func bdU32s(vals ...uint32) []byte {
	b := make([]byte, 4*len(vals))
	for i, v := range vals {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	return b
}

// bdFlat returns the little endian encoding of a flat binder object.
func bdFlat(obj linux.FlatBinderObject) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:], obj.Type)
	binary.LittleEndian.PutUint32(b[4:], obj.Flags)
	binary.LittleEndian.PutUint64(b[8:], obj.Binder)
	binary.LittleEndian.PutUint64(b[16:], obj.Cookie)
	return b
}

// bdArr12 copies the first 12 bytes of b into an array.
func bdArr12(b []byte) [12]byte {
	var a [12]byte
	copy(a[:], b)
	return a
}

// bdArr24 copies the first 24 bytes of b into an array.
func bdArr24(b []byte) [24]byte {
	var a [24]byte
	copy(a[:], b)
	return a
}

// bdCredsWithKUIDs returns credentials whose real, effective, and saved UIDs
// are set separately.
func bdCredsWithKUIDs(f *bdFixture, real, eff, saved uint32) *auth.Credentials {
	creds := auth.NewUserCredentials(auth.KUID(eff), auth.KGID(eff), nil, nil, f.creds.UserNamespace)
	creds.RealKUID = auth.KUID(real)
	creds.SavedKUID = auth.KUID(saved)
	return creds
}

// checkErr fails the test when got is not the error want.
func checkErr(t *testing.T, what string, got error, want *errors.Error) {
	t.Helper()
	if !linuxerr.Equals(want, got) {
		t.Fatalf("%s: got error %v, want %v", what, got, want)
	}
}

// bdSetupServer opens the device for w, maps its buffer, and makes it the
// context manager. A call can then be queued to w.
func bdSetupServer(t *testing.T, dev *Device, w *bdWorker) *vfs.FileDescription {
	t.Helper()
	fd := w.open(t, dev, linux.O_RDWR)
	if _, err := w.mmap(t, fd, bdMapLen, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer of the manager: %v", err)
	}
	if err := w.ioctl(fd, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
	}
	return fd
}

// bdQueue queues one sync call from the client thread tid to the manager of
// the device of client. The call waits until a test reads it.
func bdQueue(client *vfs.FileDescription, tid int32) {
	procOf(client).Thread(tid).Transact(&bcore.TxnInput{Code: 1})
}

// bdQueueOneWay queues one one-way call from the client thread tid.
func bdQueueOneWay(client *vfs.FileDescription, tid int32) {
	procOf(client).Thread(tid).Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
}

// bdReturnsOf reads the return commands that thread tid of the caller of fd has now.
func bdReturnsOf(t *testing.T, fd *vfs.FileDescription, tid int32) []uint32 {
	t.Helper()
	cl := procOf(fd).Thread(tid)
	cl.BeginRead()
	var codes []uint32
	for {
		it := cl.Next(bcore.MaxItem)
		if it == nil {
			return codes
		}
		if it.Delivery != nil || len(it.Bytes) < 4 {
			t.Fatal("the caller got a delivery, want return commands")
		}
		codes = append(codes, binary.LittleEndian.Uint32(it.Bytes))
	}
}

// bdReturns reads the return commands of the caller thread bdClientTID.
// The first one of a sent call is BR_TRANSACTION_COMPLETE.
func bdReturns(t *testing.T, fd *vfs.FileDescription) []uint32 {
	t.Helper()
	return bdReturnsOf(t, fd, bdClientTID)
}

// bdHas reports whether codes has code.
func bdHas(codes []uint32, code uint32) bool {
	return slices.Contains(codes, code)
}

// bdCount returns how often code is in codes.
func bdCount(codes []uint32, code uint32) int {
	n := 0
	for _, c := range codes {
		if c == code {
			n++
		}
	}
	return n
}

// bdFrozenInfo returns the frozen state of pid, which w reads through fd.
func bdFrozenInfo(t *testing.T, w *bdWorker, fd *vfs.FileDescription, pid int32) linux.BinderFrozenStatusInfo {
	t.Helper()
	w.put(t, w.scratch, bdU32s(uint32(pid), 0, 0))
	if err := w.ioctl(fd, linux.BINDER_GET_FROZEN_INFO, w.scratch); err != nil {
		t.Fatalf("BINDER_GET_FROZEN_INFO: %v", err)
	}
	return decodeFrozenInfo(bdArr12(w.get(t, w.scratch, 12)))
}

// bdCheckNotFrozen queues one sync call from thread tid and checks that it is
// queued. A frozen server refuses the call with BR_FROZEN_REPLY and sets bit 0
// of the sync state, so a queued call and a clear bit show that the process is
// not frozen.
func bdCheckNotFrozen(t *testing.T, w *bdWorker, client *vfs.FileDescription, pid, tid int32) {
	t.Helper()
	bdQueue(client, tid)
	codes := bdReturnsOf(t, client, tid)
	if bdHas(codes, linux.BR_FROZEN_REPLY) {
		t.Fatalf("a sync call was refused, so the process is frozen (returns %#x)", codes)
	}
	if !bdHas(codes, linux.BR_TRANSACTION_COMPLETE) {
		t.Fatalf("a sync call was not queued (returns %#x)", codes)
	}
	if info := bdFrozenInfo(t, w, client, pid); info.SyncRecv&1 != 0 {
		t.Fatalf("GET_FROZEN_INFO has SyncRecv %d, want bit 0 clear", info.SyncRecv)
	}
}

// bdNodeDebug walks the nodes of fd. It returns the first node above after.
func bdNodeDebug(t *testing.T, w *bdWorker, fd *vfs.FileDescription, after uint64) linux.BinderNodeDebugInfo {
	t.Helper()
	in := encodeNodeDebugInfo(linux.BinderNodeDebugInfo{Ptr: after})
	w.put(t, w.scratch, in[:])
	if err := w.ioctl(fd, linux.BINDER_GET_NODE_DEBUG_INFO, w.scratch); err != nil {
		t.Fatalf("BINDER_GET_NODE_DEBUG_INFO: %v", err)
	}
	return decodeNodeDebugInfo(bdArr24(w.get(t, w.scratch, 24)))
}

// bdHeld is a server with one pending call. The call was delivered to the
// main thread of the server, so it stays pending until the test replies to it.
// The helper thread of the server takes the calls that the server accepts
// while the test polls.
type bdHeld struct {
	srv    *vfs.FileDescription
	cli    *vfs.FileDescription
	main   *bcore.Thread
	helper *bdWorker
}

// bdSetupHeld makes worker f.b a server with a second thread, and it queues one
// call from f.a. The main thread of the server takes that call.
func bdSetupHeld(t *testing.T, f *bdFixture, dev *Device) *bdHeld {
	t.Helper()
	srv := bdSetupServer(t, dev, f.b)
	cli := f.a.open(t, dev, linux.O_RDWR)
	helper := f.b.addThread(t)
	bdQueue(cli, bdClientTID)
	main := procOf(srv).Thread(f.b.tid())
	main.BeginRead()
	it := main.Next(bcore.MaxItem)
	if it == nil || it.Delivery == nil {
		t.Fatal("the main thread of the server got no call")
	}
	main.FinishDelivery(it.Delivery)
	return &bdHeld{srv: srv, cli: cli, main: main, helper: helper}
}

// pollRefused queues sync calls from new client threads until the server
// refuses one. A refused call proves that the process is frozen. A call that
// the server accepts is taken and answered by the helper thread, so the
// pending count does not change. It fails when no call is refused within 10 s.
func (h *bdHeld) pollRefused(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	helper := procOf(h.srv).Thread(h.helper.tid())
	for tid := int32(bdPollTID); ; tid++ {
		bdQueue(h.cli, tid)
		if bdHas(bdReturnsOf(t, h.cli, tid), linux.BR_FROZEN_REPLY) {
			return
		}
		// Each read starts again, because a return command can sit in front of the call.
		for {
			helper.BeginRead()
			it := helper.Next(bcore.MaxItem)
			if it == nil {
				t.Fatal("the helper thread got no accepted call")
			}
			if it.Delivery != nil {
				helper.FinishDelivery(it.Delivery)
				break
			}
		}
		helper.Transact(&bcore.TxnInput{Reply: true})
		if time.Now().After(deadline) {
			t.Fatal("no sync call was refused within 10 s")
		}
	}
}

func TestDeviceOpenNoTask(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	_, err := dev.OpenFile(context.Background(), f.root.Mount(), f.root.Dentry(), linux.O_RDWR)
	checkErr(t, "OpenFile without a task", err, linuxerr.ESRCH)
}

func TestDeviceVersion(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)
	f.a.put(t, f.a.scratch, []byte{0xff, 0xff, 0xff, 0xff})
	if err := f.a.ioctl(fd, linux.BINDER_VERSION, f.a.scratch); err != nil {
		t.Fatalf("BINDER_VERSION: %v", err)
	}
	if got := binary.LittleEndian.Uint32(f.a.get(t, f.a.scratch, 4)); got != 8 {
		t.Fatalf("BINDER_VERSION wrote %d, want 8", got)
	}
	checkErr(t, "BINDER_VERSION to a bad address", f.a.ioctl(fd, linux.BINDER_VERSION, 0), linuxerr.EINVAL)
}

func TestDeviceBadAddress(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)
	// Linux gives EINVAL for these ioctls at a bad address.
	for _, cmd := range []uint32{linux.BINDER_VERSION, linux.BINDER_SET_MAX_THREADS, linux.BINDER_SET_CONTEXT_MGR_EXT} {
		checkErr(t, fmt.Sprintf("ioctl %#x at a bad address", cmd), f.a.ioctl(fd, cmd, 0), linuxerr.EINVAL)
	}
	// The other ioctls give the copy error.
	for _, cmd := range []uint32{
		linux.BINDER_GET_FROZEN_INFO,
		linux.BINDER_GET_NODE_DEBUG_INFO,
		linux.BINDER_GET_NODE_INFO_FOR_REF,
		linux.BINDER_GET_EXTENDED_ERROR,
		linux.BINDER_FREEZE,
		linux.BINDER_ENABLE_ONEWAY_SPAM_DETECTION,
	} {
		checkErr(t, fmt.Sprintf("ioctl %#x at a bad address", cmd), f.a.ioctl(fd, cmd, 0), linuxerr.EFAULT)
	}
}

func TestDeviceMmap(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	read := hostarch.Read
	rw := hostarch.ReadWrite
	rx := hostarch.AccessType{Read: true, Execute: true}

	// ConfigureMMap needs a task.
	checkErr(t, "ConfigureMMap without a task", f.a.open(t, dev, linux.O_RDWR).ConfigureMMap(context.Background(), &memmap.MMapOpts{
		Length:   bdMapLen,
		Perms:    read,
		MaxPerms: hostarch.AnyAccess,
	}), linuxerr.ESRCH)

	// A writable mapping is refused before any mapping exists.
	fdW := f.a.open(t, dev, linux.O_RDWR)
	_, err := f.a.mmap(t, fdW, bdMapLen, rw)
	checkErr(t, "PROT_WRITE mmap", err, linuxerr.EPERM)

	// A private read-only mapping works, as libbinder asks.
	fd := f.a.open(t, dev, linux.O_RDWR)
	addr, err := f.a.mmap(t, fd, bdMapLen, read)
	if err != nil {
		t.Fatalf("PROT_READ mmap: %v", err)
	}

	// The buffer maps once.
	_, err = f.a.mmap(t, fd, bdMapLen, read)
	checkErr(t, "second mmap", err, linuxerr.EBUSY)

	// A process that did not open the file description cannot map it.
	fdO := f.a.open(t, dev, linux.O_RDWR)
	_, err = f.b.mmap(t, fdO, bdMapLen, read)
	checkErr(t, "mmap by another process", err, linuxerr.EINVAL)

	// The mapping is read-only, so mprotect cannot add write access.
	checkErr(t, "mprotect to PROT_WRITE", f.a.mprotect(addr, bdMapLen, rw), linuxerr.EACCES)

	// A failed PROT_EXEC mmap does not commit the buffer, so a later mmap works.
	fdX := f.a.open(t, dev, linux.O_RDWR)
	if _, err := f.a.mmap(t, fdX, bdMapLen, rx); err == nil {
		t.Fatal("PROT_EXEC mmap succeeded, want an error")
	}
	if _, err := f.a.mmap(t, fdX, bdMapLen, read); err != nil {
		t.Fatalf("PROT_READ mmap after a failed PROT_EXEC mmap: %v", err)
	}
}

func TestDeviceMmapSees(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)
	addr, err := f.a.mmap(t, fd, bdMapLen, hostarch.Read)
	if err != nil {
		t.Fatalf("PROT_READ mmap: %v", err)
	}
	want := []byte("binder buffer")
	impl := fd.Impl().(*fileDescription)
	if err := impl.buf.WriteAt(100, want); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if got := f.a.get(t, addr+100, len(want)); !bytes.Equal(got, want) {
		t.Fatalf("the mapping shows %q, want %q", got, want)
	}
}

func TestDeviceContextMgr(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := f.a.open(t, dev, linux.O_RDWR)
	fdA2 := f.a.open(t, dev, linux.O_RDWR)
	fdB := f.b.open(t, dev, linux.O_RDWR)
	wu := f.newUserWorker(t, 1000)
	fdU := wu.open(t, dev, linux.O_RDWR)

	// The first call takes the node. A second call from the same or the other process gets EBUSY.
	if err := f.a.ioctl(fdA, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("first BINDER_SET_CONTEXT_MGR: %v", err)
	}
	checkErr(t, "second BINDER_SET_CONTEXT_MGR from the same process", f.a.ioctl(fdA2, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)
	checkErr(t, "second BINDER_SET_CONTEXT_MGR from the other process", f.b.ioctl(fdB, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)

	// After the manager closes, the device still belongs to its UID.
	f.release(fdA)
	checkErr(t, "BINDER_SET_CONTEXT_MGR from another UID", wu.ioctl(fdU, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EPERM)
	if err := f.a.ioctl(fdA2, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR from the same UID: %v", err)
	}

	// The EXT call sets the pointer, the cookie, and the flags of the node.
	dev2 := NewDevice()
	fdE := f.a.open(t, dev2, linux.O_RDWR)
	if _, err := f.a.mmap(t, fdE, bdMapLen, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer of the EXT manager: %v", err)
	}
	f.a.put(t, f.a.scratch, bdFlat(linux.FlatBinderObject{
		Type:   linux.BINDER_TYPE_BINDER,
		Flags:  0x1100,
		Binder: 0x1000,
		Cookie: 0x2000,
	}))
	if err := f.a.ioctl(fdE, linux.BINDER_SET_CONTEXT_MGR_EXT, f.a.scratch); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR_EXT: %v", err)
	}
	if n := bdNodeDebug(t, f.a, fdE, 0); n.Ptr != 0x1000 || n.Cookie != 0x2000 || n.HasStrong != 1 {
		t.Fatalf("node after EXT = %+v, want ptr 0x1000 and cookie 0x2000", n)
	}
	// The flag 0x1000 asks for the security context. A call to the node then
	// arrives with BR_TRANSACTION_SEC_CTX.
	fdF := f.b.open(t, dev2, linux.O_RDWR)
	bdQueue(fdF, f.b.tid())
	mgr := procOf(fdE).Thread(f.a.tid())
	mgr.BeginRead()
	it := mgr.Next(bcore.MaxItem)
	if it == nil || it.Delivery == nil {
		t.Fatal("the EXT manager got no call")
	}
	out := mgr.EncodeDelivery(it.Delivery)
	mgr.FinishDelivery(it.Delivery)
	if len(out) < 4 || binary.LittleEndian.Uint32(out) != linux.BR_TRANSACTION_SEC_CTX {
		t.Fatalf("the call to the EXT node was delivered as %x, want BR_TRANSACTION_SEC_CTX", out)
	}
}

func TestDeviceContextMgrKUID(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	// The device belongs to the effective UID of the first manager, 1002.
	wx := f.startWorker(t, bdCredsWithKUIDs(f, 1001, 1002, 1003))
	fdX := wx.open(t, dev, linux.O_RDWR)
	if err := wx.ioctl(fdX, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR by the first manager: %v", err)
	}
	f.release(fdX)

	// A worker whose effective UID is 1001 is refused, although its real UID is 1001 too.
	wz := f.startWorker(t, bdCredsWithKUIDs(f, 1001, 1001, 1001))
	fdZ := wz.open(t, dev, linux.O_RDWR)
	checkErr(t, "BINDER_SET_CONTEXT_MGR with effective UID 1001", wz.ioctl(fdZ, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EPERM)

	// A worker with effective UID 1002 and another real UID becomes the manager.
	wy := f.startWorker(t, bdCredsWithKUIDs(f, 2000, 1002, 1002))
	fdY := wy.open(t, dev, linux.O_RDWR)
	if err := wy.ioctl(fdY, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR with effective UID 1002: %v", err)
	}
}

func TestDeviceUnknown(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)
	for _, cmd := range []uint32{0x12345678, linux.BINDER_SET_IDLE_TIMEOUT, linux.BINDER_SET_IDLE_PRIORITY} {
		checkErr(t, fmt.Sprintf("ioctl %#x", cmd), f.a.ioctl(fd, cmd, f.a.scratch), linuxerr.EINVAL)
	}

	// Without a task, an ioctl gives ESRCH.
	args := arch.SyscallArguments{{}, {Value: uintptr(linux.BINDER_VERSION)}, {Value: uintptr(f.a.scratch)}}
	_, err := fd.Ioctl(context.Background(), nil, 0, args)
	checkErr(t, "ioctl without a task", err, linuxerr.ESRCH)
}

func TestDeviceFrozen(t *testing.T) {
	t.Run("UnknownPID", func(t *testing.T) {
		f := newBDFixture(t)
		fd := f.a.open(t, NewDevice(), linux.O_RDWR)
		f.a.put(t, f.a.scratch, bdU32s(0x7ffffff0, 0, 0))
		checkErr(t, "BINDER_GET_FROZEN_INFO of an unknown PID", f.a.ioctl(fd, linux.BINDER_GET_FROZEN_INFO, f.a.scratch), linuxerr.EINVAL)
		f.a.put(t, f.a.scratch, bdU32s(0x7ffffff0, 1, 0))
		checkErr(t, "BINDER_FREEZE of an unknown PID", f.a.ioctl(fd, linux.BINDER_FREEZE, f.a.scratch), linuxerr.EINVAL)
		f.a.put(t, f.a.scratch, bdU32s(0x7ffffff0, 0, 0))
		checkErr(t, "BINDER_FREEZE with enable 0 of an unknown PID", f.a.ioctl(fd, linux.BINDER_FREEZE, f.a.scratch), linuxerr.EINVAL)
	})

	t.Run("NothingPending", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		bdSetupServer(t, dev, f.b)
		fdA := f.a.open(t, dev, linux.O_RDWR)
		pid := f.b.pid()
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with nothing pending: %v", err)
		}
		if info := bdFrozenInfo(t, f.a, fdA, pid); info.SyncRecv != 0 || info.AsyncRecv != 0 {
			t.Fatalf("frozen state = %+v, want 0 and 0", info)
		}
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 0, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with enable 0: %v", err)
		}
	})

	t.Run("RefusedAfterFreeze", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		bdSetupServer(t, dev, f.b)
		fdA := f.a.open(t, dev, linux.O_RDWR)
		pid := f.b.pid()
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with nothing pending: %v", err)
		}

		// A sync call is refused with BR_FROZEN_REPLY, and the sync bit is set.
		bdQueue(fdA, bdClientTID)
		if codes := bdReturns(t, fdA); !bdHas(codes, linux.BR_FROZEN_REPLY) {
			t.Fatalf("sync call returns %#x, want BR_FROZEN_REPLY", codes)
		}
		info := bdFrozenInfo(t, f.a, fdA, pid)
		if info.PID != uint32(pid) || info.SyncRecv != 1 || info.AsyncRecv != 0 {
			t.Fatalf("frozen state = %+v, want PID %d, SyncRecv 1, AsyncRecv 0", info, pid)
		}

		// A one-way call sets the async bit.
		bdQueueOneWay(fdA, bdClientTID+1)
		if codes := bdReturnsOf(t, fdA, bdClientTID+1); !bdHas(codes, linux.BR_TRANSACTION_PENDING_FROZEN) {
			t.Fatalf("one-way call returns %#x, want BR_TRANSACTION_PENDING_FROZEN", codes)
		}
		if info := bdFrozenInfo(t, f.a, fdA, pid); info.AsyncRecv != 1 {
			t.Fatalf("frozen state = %+v, want AsyncRecv 1", info)
		}

		// Enable 0 clears both flags. The one-way call is still pending, so bit 1 of
		// the sync state stays set.
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 0, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with enable 0: %v", err)
		}
		if info := bdFrozenInfo(t, f.a, fdA, pid); info.SyncRecv&1 != 0 || info.AsyncRecv != 0 {
			t.Fatalf("frozen state after enable 0 = %+v, want both flags clear", info)
		}

		// Calls work again.
		bdCheckNotFrozen(t, f.a, fdA, pid, bdClientTID+2)
	})

	t.Run("EAGAINAtOnce", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		bdSetupServer(t, dev, f.b)
		fdA := f.a.open(t, dev, linux.O_RDWR)
		pid := f.b.pid()
		bdQueue(fdA, bdClientTID)
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 0))
		checkErr(t, "BINDER_FREEZE with a pending call and timeout 0", f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch), linuxerr.EAGAIN)
		bdCheckNotFrozen(t, f.a, fdA, pid, bdClientTID+1)
	})

	t.Run("EAGAINAfterTimeout", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		bdSetupServer(t, dev, f.b)
		fdA := f.a.open(t, dev, linux.O_RDWR)
		pid := f.b.pid()
		bdQueue(fdA, bdClientTID)
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 50))
		start := time.Now()
		checkErr(t, "BINDER_FREEZE with a pending call and timeout 50 ms", f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch), linuxerr.EAGAIN)
		if elapsed := time.Since(start); elapsed < 40*time.Millisecond || elapsed > 10*time.Second {
			t.Fatalf("BINDER_FREEZE returned after %v, want 40 ms to 10 s", elapsed)
		}
		bdCheckNotFrozen(t, f.a, fdA, pid, bdClientTID+1)
	})

	t.Run("CallConsumedWhileWaiting", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		h := bdSetupHeld(t, f, dev)
		pid := f.b.pid()
		fdA := f.a.open(t, dev, linux.O_RDWR)
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 5000))
		errc := make(chan error, 1)
		go func() {
			errc <- f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch)
		}()
		// The poll returns only after the ioctl has frozen the process and refused a call.
		h.pollRefused(t)
		// Replying to the pending call ends the wait, so the ioctl succeeds.
		h.main.Transact(&bcore.TxnInput{Reply: true})
		if err := <-errc; err != nil {
			t.Fatalf("BINDER_FREEZE after the call was consumed: %v", err)
		}
		// The refusal stays after the freeze ends, so bit 0 is still set.
		if info := bdFrozenInfo(t, f.a, fdA, pid); info.SyncRecv&1 != 1 {
			t.Fatalf("frozen state = %+v, want SyncRecv bit 0 set", info)
		}
	})

	t.Run("SignalInterrupts", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		h := bdSetupHeld(t, f, dev)
		pid := f.b.pid()
		fdA := f.a.open(t, dev, linux.O_RDWR)
		// A caught signal interrupts the wait.
		var sigErr error
		f.a.run(func(task *kernel.Task) {
			_, sigErr = task.ThreadGroup().SetSigAction(linux.SIGUSR1, &linux.SigAction{
				Handler:  0x400000,
				Flags:    linux.SA_RESTORER,
				Restorer: 0x400000,
			})
		})
		if sigErr != nil {
			t.Fatalf("SetSigAction(SIGUSR1): %v", sigErr)
		}
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 5000))
		errc := make(chan error, 1)
		go func() {
			errc <- f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch)
		}()
		// The poll returns only after the ioctl has frozen the process and is waiting.
		h.pollRefused(t)
		if err := f.a.task.SendSignal(kernel.SignalInfoPriv(linux.SIGUSR1)); err != nil {
			t.Fatalf("SendSignal: %v", err)
		}
		checkErr(t, "BINDER_FREEZE interrupted by a signal", <-errc, linuxerr.ERESTARTSYS)
		bdCheckNotFrozen(t, f.a, fdA, pid, bdClientTID+2)
	})

	t.Run("NonLeaderOpener", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		// The second thread of worker b opens the device. The process is still
		// found by its thread-group ID.
		thr := f.b.addThread(t)
		_ = thr.open(t, dev, linux.O_RDWR)
		pid := f.b.pid()
		tid := thr.tid()
		if tid == pid {
			t.Fatalf("the opener thread ID %d equals the thread-group ID", tid)
		}
		fdA := f.a.open(t, dev, linux.O_RDWR)
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 1, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with the thread-group ID: %v", err)
		}
		if info := bdFrozenInfo(t, f.a, fdA, pid); info.PID != uint32(pid) {
			t.Fatalf("GET_FROZEN_INFO with the thread-group ID = %+v", info)
		}
		// The thread ID of the opener is not a process ID.
		f.a.put(t, f.a.scratch, bdU32s(uint32(tid), 0, 0))
		checkErr(t, "BINDER_GET_FROZEN_INFO with the thread ID", f.a.ioctl(fdA, linux.BINDER_GET_FROZEN_INFO, f.a.scratch), linuxerr.EINVAL)
		f.a.put(t, f.a.scratch, bdU32s(uint32(tid), 1, 0))
		checkErr(t, "BINDER_FREEZE with the thread ID", f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch), linuxerr.EINVAL)
		f.a.put(t, f.a.scratch, bdU32s(uint32(pid), 0, 0))
		if err := f.a.ioctl(fdA, linux.BINDER_FREEZE, f.a.scratch); err != nil {
			t.Fatalf("BINDER_FREEZE with enable 0: %v", err)
		}
	})
}

func TestDeviceMaxThreads(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := f.a.open(t, dev, linux.O_RDWR)
	fdB := f.b.open(t, dev, linux.O_RDWR)
	checkErr(t, "BINDER_SET_MAX_THREADS at a bad address", f.a.ioctl(fdA, linux.BINDER_SET_MAX_THREADS, 0), linuxerr.EINVAL)

	f.a.put(t, f.a.scratch, bdU32s(1))
	if err := f.a.ioctl(fdA, linux.BINDER_SET_MAX_THREADS, f.a.scratch); err != nil {
		t.Fatalf("BINDER_SET_MAX_THREADS 1: %v", err)
	}
	f.b.put(t, f.b.scratch, bdU32s(0))
	if err := f.b.ioctl(fdB, linux.BINDER_SET_MAX_THREADS, f.b.scratch); err != nil {
		t.Fatalf("BINDER_SET_MAX_THREADS 0: %v", err)
	}

	// After BC_ENTER_LOOPER, a read may spawn one looper only for the process with one allowed.
	enter := bcore.Command{Code: uint32(linux.BC_ENTER_LOOPER)}
	ta := procOf(fdA).Thread(f.a.tid())
	if err := ta.Exec(enter); err != nil {
		t.Fatalf("BC_ENTER_LOOPER: %v", err)
	}
	if !ta.FinishRead(true) {
		t.Fatal("a process with max threads 1 may not spawn a looper")
	}
	tb := procOf(fdB).Thread(f.b.tid())
	if err := tb.Exec(enter); err != nil {
		t.Fatalf("BC_ENTER_LOOPER: %v", err)
	}
	if tb.FinishRead(true) {
		t.Fatal("a process with max threads 0 may spawn a looper")
	}
}

func TestDeviceNodeInfo(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := f.a.open(t, dev, linux.O_RDWR)
	fdB := f.b.open(t, dev, linux.O_RDWR)
	if _, err := f.a.mmap(t, fdA, bdMapLen, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer of the manager: %v", err)
	}
	f.a.put(t, f.a.scratch, bdFlat(linux.FlatBinderObject{
		Type:   linux.BINDER_TYPE_BINDER,
		Flags:  0x1100,
		Binder: 0x1000,
		Cookie: 0x2000,
	}))
	if err := f.a.ioctl(fdA, linux.BINDER_SET_CONTEXT_MGR_EXT, f.a.scratch); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR_EXT: %v", err)
	}

	// The walk returns the node, then nothing above its pointer.
	if n := bdNodeDebug(t, f.a, fdA, 0); n.Ptr != 0x1000 || n.Cookie != 0x2000 || n.HasStrong != 1 || n.HasWeak != 1 {
		t.Fatalf("first node = %+v, want ptr 0x1000, cookie 0x2000, strong and weak", n)
	}
	if n := bdNodeDebug(t, f.a, fdA, 0x1000); n != (linux.BinderNodeDebugInfo{}) {
		t.Fatalf("node after 0x1000 = %+v, want none", n)
	}

	// Process b sends a binder object to the manager. The manager then holds
	// handle 1, a reference to a node of b. Process b has not read its node work,
	// so the node has only the internal strong count. Strong is 1 and weak is 0,
	// as in the Linux 7.0 trace.
	procOf(fdB).Thread(f.b.tid()).Transact(&bcore.TxnInput{
		Data: bdFlat(linux.FlatBinderObject{
			Type:   linux.BINDER_TYPE_BINDER,
			Binder: 0x5000,
			Cookie: 0x6000,
		}),
		Offsets: []uint64{0},
	})
	in := encodeNodeInfoForRef(linux.BinderNodeInfoForRef{Handle: 1})
	f.a.put(t, f.a.scratch, in[:])
	if err := f.a.ioctl(fdA, linux.BINDER_GET_NODE_INFO_FOR_REF, f.a.scratch); err != nil {
		t.Fatalf("BINDER_GET_NODE_INFO_FOR_REF of handle 1: %v", err)
	}
	want := encodeNodeInfoForRef(linux.BinderNodeInfoForRef{Handle: 1, Strong: 1, Weak: 0})
	if got := bdArr24(f.a.get(t, f.a.scratch, 24)); got != want {
		t.Fatalf("BINDER_GET_NODE_INFO_FOR_REF wrote %x, want %x", got, want)
	}

	// Each reserved field and each count must be 0 on input.
	for _, v := range []linux.BinderNodeInfoForRef{
		{Handle: 1, Strong: 1},
		{Handle: 1, Weak: 1},
		{Handle: 1, R1: 1},
		{Handle: 1, R2: 1},
		{Handle: 1, R3: 1},
	} {
		in := encodeNodeInfoForRef(v)
		f.a.put(t, f.a.scratch, in[:])
		checkErr(t, fmt.Sprintf("BINDER_GET_NODE_INFO_FOR_REF with %+v", v), f.a.ioctl(fdA, linux.BINDER_GET_NODE_INFO_FOR_REF, f.a.scratch), linuxerr.EINVAL)
	}

	// Only the manager can read the counts.
	in = encodeNodeInfoForRef(linux.BinderNodeInfoForRef{Handle: 1})
	f.b.put(t, f.b.scratch, in[:])
	checkErr(t, "BINDER_GET_NODE_INFO_FOR_REF from another process", f.b.ioctl(fdB, linux.BINDER_GET_NODE_INFO_FOR_REF, f.b.scratch), linuxerr.EPERM)

	// The manager has no reference for handle 2.
	in = encodeNodeInfoForRef(linux.BinderNodeInfoForRef{Handle: 2})
	f.a.put(t, f.a.scratch, in[:])
	checkErr(t, "BINDER_GET_NODE_INFO_FOR_REF of a missing reference", f.a.ioctl(fdA, linux.BINDER_GET_NODE_INFO_FOR_REF, f.a.scratch), linuxerr.EINVAL)
}

func TestDeviceExtendedError(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)

	// A reply without a call fails with EPROTO (71). The first call of the
	// device has ID 1.
	procOf(fd).Thread(f.a.tid()).Transact(&bcore.TxnInput{Reply: true})

	// A second thread of the same process has no error.
	thr := f.a.addThread(t)
	if err := thr.ioctl(fd, linux.BINDER_GET_EXTENDED_ERROR, f.a.scratch); err != nil {
		t.Fatalf("BINDER_GET_EXTENDED_ERROR on the second thread: %v", err)
	}
	if got := bdArr12(f.a.get(t, f.a.scratch, 12)); got != [12]byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} {
		t.Fatalf("the second thread got error %x, want BR_OK", got)
	}

	// The calling thread has the error.
	if err := f.a.ioctl(fd, linux.BINDER_GET_EXTENDED_ERROR, f.a.scratch); err != nil {
		t.Fatalf("BINDER_GET_EXTENDED_ERROR: %v", err)
	}
	want := [12]byte{0x01, 0x00, 0x00, 0x00, 0x11, 0x72, 0x00, 0x00, 0xb9, 0xff, 0xff, 0xff}
	if got := bdArr12(f.a.get(t, f.a.scratch, 12)); got != want {
		t.Fatalf("first extended error = %x, want %x", got, want)
	}

	// The error is cleared. The next call reports BR_OK with no ID and no parameter.
	if err := f.a.ioctl(fd, linux.BINDER_GET_EXTENDED_ERROR, f.a.scratch); err != nil {
		t.Fatalf("second BINDER_GET_EXTENDED_ERROR: %v", err)
	}
	want = [12]byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if got := bdArr12(f.a.get(t, f.a.scratch, 12)); got != want {
		t.Fatalf("second extended error = %x, want %x", got, want)
	}
}

func TestDeviceSpam(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fd := f.a.open(t, dev, linux.O_RDWR)
	for _, v := range []uint32{0, 1} {
		f.a.put(t, f.a.scratch, bdU32s(v))
		if err := f.a.ioctl(fd, linux.BINDER_ENABLE_ONEWAY_SPAM_DETECTION, f.a.scratch); err != nil {
			t.Fatalf("BINDER_ENABLE_ONEWAY_SPAM_DETECTION(%d): %v", v, err)
		}
	}

	// The sender gets BR_ONEWAY_SPAM_SUSPECT once when detection is on, and never when it is off.
	for _, tc := range []struct {
		name string
		on   uint32
		want int
	}{
		{name: "Enabled", on: 1, want: 1},
		{name: "Disabled", on: 0, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBDFixture(t)
			dev := NewDevice()
			// The target has a 4096 byte buffer, so its async quota is 2048 bytes.
			fdS := f.b.open(t, dev, linux.O_RDWR)
			if _, err := f.b.mmap(t, fdS, 4096, hostarch.Read); err != nil {
				t.Fatalf("mmap of the buffer of the target: %v", err)
			}
			if err := f.b.ioctl(fdS, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
				t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
			}
			fdC := f.a.open(t, dev, linux.O_RDWR)
			f.a.put(t, f.a.scratch, bdU32s(tc.on))
			if err := f.a.ioctl(fdC, linux.BINDER_ENABLE_ONEWAY_SPAM_DETECTION, f.a.scratch); err != nil {
				t.Fatalf("BINDER_ENABLE_ONEWAY_SPAM_DETECTION(%d) of the sender: %v", tc.on, err)
			}
			// Sixty calls of 32 bytes use 1920 bytes of the quota. The quota falls
			// below a tenth of the buffer at call 52, when more than 50 calls are queued.
			thr := procOf(fdC).Thread(f.a.tid())
			for range 60 {
				thr.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: make([]byte, 32)})
			}
			codes := bdReturnsOf(t, fdC, f.a.tid())
			if len(codes) != 60 {
				t.Fatalf("the sender got %d return commands, want 60", len(codes))
			}
			if n := bdCount(codes, linux.BR_ONEWAY_SPAM_SUSPECT); n != tc.want {
				t.Fatalf("BR_ONEWAY_SPAM_SUSPECT came %d times, want %d", n, tc.want)
			}
		})
	}
}

func TestDevicePoll(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := bdSetupServer(t, dev, f.a)
	fdB := f.b.open(t, dev, linux.O_RDWR)

	if got := fdA.Readiness(waiter.EventIn); got != 0 {
		t.Fatalf("Readiness without work = %v, want 0", got)
	}
	e, ch := waiter.NewChannelEntry(waiter.EventIn)
	if err := fdA.EventRegister(&e); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}

	bdQueue(fdB, bdClientTID)
	select {
	case <-ch:
	default:
		t.Fatal("the registered entry was not notified of the call")
	}
	if got := fdA.Readiness(waiter.EventIn); got != waiter.EventIn {
		t.Fatalf("Readiness with a queued call = %v, want EventIn", got)
	}
	if got := fdA.Readiness(waiter.EventOut); got != 0 {
		t.Fatalf("Readiness for EventOut = %v, want 0", got)
	}
	if !fdA.Epollable() {
		t.Fatal("Epollable = false, want true")
	}

	// After EventUnregister, a later call does not notify the entry.
	fdA.EventUnregister(&e)
	bdQueue(fdB, bdClientTID+1)
	select {
	case <-ch:
		t.Fatal("the unregistered entry was notified")
	default:
	}
}

func TestDeviceThreadExit(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := bdSetupServer(t, dev, f.a)
	fdB := f.b.open(t, dev, linux.O_RDWR)
	// The serving thread has a thread ID that differs from the thread-group ID.
	srv := f.a.addThread(t)
	if srv.tid() == f.a.pid() {
		t.Fatalf("serving thread ID %d equals the thread-group ID", srv.tid())
	}

	bdQueue(fdB, bdClientTID)
	th := procOf(fdA).Thread(srv.tid())
	th.BeginRead()
	it := th.Next(bcore.MaxItem)
	if it == nil || it.Delivery == nil {
		t.Fatal("the serving thread got no call")
	}
	th.FinishDelivery(it.Delivery)

	// The thread exits through the ioctl. The caller gets BR_DEAD_REPLY.
	if err := srv.ioctl(fdA, linux.BINDER_THREAD_EXIT, 0); err != nil {
		t.Fatalf("BINDER_THREAD_EXIT: %v", err)
	}
	bdWantDeadReply(t, fdB)
}

// bdReleaseCase sets up a manager with a mapped buffer and one queued call. It
// returns the file of the manager, the file of the caller, and the buffer range.
func bdReleaseCase(t *testing.T, f *bdFixture, dev *Device) (fdA, fdB *vfs.FileDescription, addr hostarch.Addr, fr memmap.FileRange) {
	t.Helper()
	fdA = f.a.open(t, dev, linux.O_RDWR)
	var err error
	addr, err = f.a.mmap(t, fdA, bdMapLen, hostarch.Read)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	if err := f.a.ioctl(fdA, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
	}
	fr = fdA.Impl().(*fileDescription).buf.fr
	fdB = f.b.open(t, dev, linux.O_RDWR)
	bdQueue(fdB, bdClientTID)
	return fdA, fdB, addr, fr
}

// bdWantDeadReply fails the test unless the caller thread has BR_DEAD_REPLY.
func bdWantDeadReply(t *testing.T, fdB *vfs.FileDescription) {
	t.Helper()
	if codes := bdReturns(t, fdB); !bdHas(codes, linux.BR_DEAD_REPLY) {
		t.Fatalf("the caller got returns %#x, want BR_DEAD_REPLY", codes)
	}
}

// bdWantNoDeadReply fails the test when the caller thread has BR_DEAD_REPLY.
func bdWantNoDeadReply(t *testing.T, fdB *vfs.FileDescription) {
	t.Helper()
	if codes := bdReturns(t, fdB); bdHas(codes, linux.BR_DEAD_REPLY) {
		t.Fatalf("the caller got BR_DEAD_REPLY too early: %#x", codes)
	}
}

func TestDeviceRelease(t *testing.T) {
	t.Run("UnmappedLastRef", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		fdA, fdB, addr, fr := bdReleaseCase(t, f, dev)
		// The mapping goes first. The last reference of the file description then goes.
		f.a.munmap(t, addr, bdMapLen)
		f.release(fdA)
		bdWantDeadReply(t, fdB)
		bdRequireFreed(t, f.mf, fr)
	})

	t.Run("MappingKeepsItAlive", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		fdA, fdB, addr, fr := bdReleaseCase(t, f, dev)
		// The mapping still holds the file description, so it stays alive.
		f.release(fdA)
		bdWantNoDeadReply(t, fdB)
		f.a.munmap(t, addr, bdMapLen)
		bdWantDeadReply(t, fdB)
		bdRequireFreed(t, f.mf, fr)
	})
}

func TestDeviceFlush(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	fdA := f.a.open(t, dev, linux.O_RDWR)
	th := procOf(fdA).Thread(f.a.tid())
	th.BeginRead()
	ch := th.PrepareWait()
	if ch == nil {
		t.Fatal("PrepareWait of an idle thread returned no channel")
	}
	defer th.EndWait()
	if err := fdA.OnClose(f.sctx); err != nil {
		t.Fatalf("OnClose: %v", err)
	}
	select {
	case <-ch:
	default:
		t.Fatal("OnClose did not wake the parked thread")
	}
	if !th.NeedReturn() {
		t.Fatal("NeedReturn = false after OnClose, want true")
	}
}

func TestDeviceEncode(t *testing.T) {
	t.Run("FlatBinderObject", func(t *testing.T) {
		in := [24]byte{
			0x85, 0x2a, 0x62, 0x73, // type
			0x00, 0x01, 0x00, 0x00, // flags
			0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // binder
			0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // cookie
		}
		want := linux.FlatBinderObject{
			Type:   0x73622a85,
			Flags:  0x100,
			Binder: 0x1122334455667788,
			Cookie: 0x0102030405060708,
		}
		if got := decodeFlat(in); got != want {
			t.Fatalf("decodeFlat = %+v, want %+v", got, want)
		}
	})

	t.Run("NodeDebugInfo", func(t *testing.T) {
		want := [24]byte{
			0x00, 0x10, 0, 0, 0, 0, 0, 0, // ptr
			0x00, 0x20, 0, 0, 0, 0, 0, 0, // cookie
			0x01, 0, 0, 0, // has strong
			0, 0, 0, 0, // has weak
		}
		v := linux.BinderNodeDebugInfo{Ptr: 0x1000, Cookie: 0x2000, HasStrong: 1}
		if got := encodeNodeDebugInfo(v); got != want {
			t.Fatalf("encodeNodeDebugInfo = %x, want %x", got, want)
		}
		if got := decodeNodeDebugInfo(want); got != v {
			t.Fatalf("decodeNodeDebugInfo = %+v, want %+v", got, v)
		}
	})

	t.Run("NodeInfoForRef", func(t *testing.T) {
		want := [24]byte{
			0x01, 0, 0, 0, // handle
			0x02, 0, 0, 0, // strong
			0x03, 0, 0, 0, // weak
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // R1, R2, R3
		}
		v := linux.BinderNodeInfoForRef{Handle: 1, Strong: 2, Weak: 3}
		if got := encodeNodeInfoForRef(v); got != want {
			t.Fatalf("encodeNodeInfoForRef = %x, want %x", got, want)
		}
		if got := decodeNodeInfoForRef(want); got != v {
			t.Fatalf("decodeNodeInfoForRef = %+v, want %+v", got, v)
		}
	})

	t.Run("FreezeInfo", func(t *testing.T) {
		in := [12]byte{0x07, 0, 0, 0, 0x01, 0, 0, 0, 0x32, 0, 0, 0}
		want := linux.BinderFreezeInfo{PID: 7, Enable: 1, TimeoutMS: 50}
		if got := decodeFreezeInfo(in); got != want {
			t.Fatalf("decodeFreezeInfo = %+v, want %+v", got, want)
		}
	})

	t.Run("FrozenInfo", func(t *testing.T) {
		want := [12]byte{0x07, 0, 0, 0, 0x03, 0, 0, 0, 0x01, 0, 0, 0}
		v := linux.BinderFrozenStatusInfo{PID: 7, SyncRecv: 3, AsyncRecv: 1}
		if got := encodeFrozenInfo(v); got != want {
			t.Fatalf("encodeFrozenInfo = %x, want %x", got, want)
		}
		if got := decodeFrozenInfo(want); got != v {
			t.Fatalf("decodeFrozenInfo = %+v, want %+v", got, v)
		}
	})

	t.Run("ExtendedError", func(t *testing.T) {
		want := [12]byte{0x05, 0, 0, 0, 0x11, 0x72, 0, 0, 0xea, 0xff, 0xff, 0xff}
		v := linux.BinderExtendedError{ID: 5, Command: linux.BR_FAILED_REPLY, Param: -22}
		if got := encodeExtendedError(v); got != want {
			t.Fatalf("encodeExtendedError = %x, want %x", got, want)
		}
	})
}

func TestDeviceTwo(t *testing.T) {
	f := newBDFixture(t)
	dev1 := NewDevice()
	dev2 := NewDevice()
	if dev1.domain == dev2.domain {
		t.Fatal("two devices share one domain")
	}
	fdA := f.a.open(t, dev1, linux.O_RDWR)
	fdB := f.b.open(t, dev2, linux.O_RDWR)
	if err := f.a.ioctl(fdA, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on the first device: %v", err)
	}
	// The second device has no manager, so the other process can take it.
	if err := f.b.ioctl(fdB, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR on the second device: %v", err)
	}
	// The first device keeps its manager.
	fdB1 := f.b.open(t, dev1, linux.O_RDWR)
	checkErr(t, "BINDER_SET_CONTEXT_MGR on the first device again", f.b.ioctl(fdB1, linux.BINDER_SET_CONTEXT_MGR, 0), linuxerr.EBUSY)
}
