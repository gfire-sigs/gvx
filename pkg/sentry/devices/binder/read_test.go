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
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// rdOwner is the owner of the client of the rule tests. The sender PID of a
// sync call from the client is rdSenderPID.
var rdOwner = new(int)

// rdSenderPID is the PID that rdSender gives for rdOwner.
const rdSenderPID = 4242

// rdSender returns rdSenderPID for any owner. The glue calls it only for a
// delivery that has an owner, so a one-way call or a reply must still print 0.
func rdSender(owner any) uint32 {
	return rdSenderPID
}

// rdEUID maps a kernel UID to the UID plus 5. The test can then see that the
// mapping ran.
func rdEUID(kuid uint32) uint32 { return kuid + 5 }

// rdEnv returns a domain with a manager S and a client C. The manager has the
// flags mgrFlags. The client has rdOwner as its owner and KUID 1000. Each
// buffer has the size space.
func rdEnv(t *testing.T, mgrFlags uint32, space uint64) *wrEnv {
	t.Helper()
	e := &wrEnv{
		t:   t,
		d:   bcore.NewDomain(),
		sm:  &wrMem{b: make([]byte, space)},
		cm:  &wrMem{b: make([]byte, space)},
		g:   newWrGuest(4 << 20),
		fds: &wrFiles{bad: map[int32]bool{}},
	}
	e.s = e.d.OpenProc(bcore.ProcOptions{PID: 1, KUID: 0})
	e.c = e.d.OpenProc(bcore.ProcOptions{PID: 2, KUID: 1000, Owner: rdOwner})
	if err := e.s.SetBuffer(space, e.sm); err != nil {
		t.Fatalf("SetBuffer(S): %v", err)
	}
	if err := e.c.SetBuffer(space, e.cm); err != nil {
		t.Fatalf("SetBuffer(C): %v", err)
	}
	e.s.SetBase(wrSBase)
	e.c.SetBase(wrCBase)
	if err := e.s.SetContextManager(0, wrMgrPtr, 0, mgrFlags); err != nil {
		t.Fatalf("SetContextManager: %v", err)
	}
	e.st = e.s.Thread(1)
	e.ct = e.c.Thread(2)
	return e
}

// rdReader is the reader of the rule tests. It has the guest memory of a test.
// Block sends on entered when it is not nil, and then it runs onBlock. Without
// onBlock, Block waits for the wake channel, or for five seconds. Each copy to
// the guest first runs copyHook, which may fail the copy.
type rdReader struct {
	*wrGuest
	entered  chan struct{}
	onBlock  func(C <-chan struct{}) error
	copyHook func(addr hostarch.Addr, src []byte) error
}

// CopyOutBytes implements the guest memory of the reader. It runs copyHook first.
func (r *rdReader) CopyOutBytes(addr hostarch.Addr, src []byte) (int, error) {
	if r.copyHook != nil {
		if err := r.copyHook(addr, src); err != nil {
			return 0, err
		}
	}
	return r.wrGuest.CopyOutBytes(addr, src)
}

// rdRecv receives one value from ch. It fails the test after ten seconds.
func rdRecv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("a goroutine of the test did not finish")
		var zero T
		return zero
	}
}

// Block implements the reader interface.
func (r *rdReader) Block(C <-chan struct{}) error {
	if r.entered != nil {
		select {
		case r.entered <- struct{}{}:
		default:
		}
	}
	if r.onBlock != nil {
		return r.onBlock(C)
	}
	select {
	case <-C:
		return nil
	case <-time.After(5 * time.Second):
		return linuxerr.ETIMEDOUT
	}
}

// rdInstall is the installer of the rule tests. It records each call. Its
// numbers start at 100. When fail is set, each call fails.
type rdInstall struct {
	calls [][]bcore.File
	fail  bool
	next  int32
}

// install is the installFunc of the rule tests.
func (in *rdInstall) install(files []bcore.File) ([]int32, error) {
	in.calls = append(in.calls, files)
	if in.fail {
		return nil, linuxerr.EMFILE
	}
	nums := make([]int32, len(files))
	for i := range nums {
		nums[i] = 100 + in.next
		in.next++
	}
	return nums, nil
}

// rdFailMem is a buffer memory whose writes fail.
type rdFailMem struct{}

// WriteAt implements bcore.Memory and always fails.
func (rdFailMem) WriteAt(uint64, []byte) error { return linuxerr.EFAULT }

// ReadAt implements bcore.Memory and always fails.
func (rdFailMem) ReadAt(uint64, []byte) error { return linuxerr.EFAULT }

// rdBuf allocates a zeroed read buffer of size bytes in the guest memory of e.
// It returns the address of the buffer.
func rdBuf(e *wrEnv, size uint64) hostarch.Addr {
	return e.g.put(make([]byte, size))
}

// rdBytes returns n bytes of the guest memory of e at addr.
func rdBytes(e *wrEnv, addr hostarch.Addr, n uint64) []byte {
	return e.g.mem[addr-e.g.base:][:n]
}

// rdReadEnv returns the read environment of the rule tests. The reader is r, the
// installer is in, and a removed descriptor goes to e.closed.
func rdReadEnv(e *wrEnv, r *rdReader, in *rdInstall) readEnv {
	return readEnv{task: r, install: in.install, removeFD: e.closeFD, sender: rdSender, euid: rdEUID}
}

// rdReadWith runs readReturns for the thread th with the structure bwr.
func rdReadWith(e *wrEnv, th *bcore.Thread, r *rdReader, in *rdInstall, bwr *linux.BinderWriteRead, nonblock bool) error {
	return readReturns(rdReadEnv(e, r, in), e.sm, th, bwr, nonblock)
}

// rdRange is a read buffer of size bytes at addr.
type rdRange struct {
	addr hostarch.Addr
	size uint64
}

// rdReadAt runs readReturns for the thread th with the read buffer to. It returns
// the bytes of the read buffer that the read wrote, the structure, and the error.
func rdReadAt(e *wrEnv, th *bcore.Thread, r *rdReader, in *rdInstall, to rdRange, nonblock bool) ([]byte, *linux.BinderWriteRead, error) {
	bwr := &linux.BinderWriteRead{ReadSize: to.size, ReadBuffer: uint64(to.addr)}
	err := rdReadWith(e, th, r, in, bwr, nonblock)
	return rdBytes(e, to.addr, bwr.ReadConsumed), bwr, err
}

// rdRead is rdReadAt with a new read buffer.
func rdRead(e *wrEnv, th *bcore.Thread, r *rdReader, in *rdInstall, size uint64, nonblock bool) ([]byte, *linux.BinderWriteRead, error) {
	return rdReadAt(e, th, r, in, rdRange{rdBuf(e, size), size}, nonblock)
}

// rdCodes returns the codes of the return commands in b.
func rdCodes(b []byte) []uint32 {
	return wrCodes(wrSplit(b))
}

// rdWantCodes fails the test unless b has exactly the codes want.
func rdWantCodes(t *testing.T, what string, b []byte, want ...uint32) {
	t.Helper()
	if got := rdCodes(b); !slices.Equal(got, want) {
		t.Fatalf("%s: return codes = %#x, want %#x", what, got, want)
	}
}

// rdCall queues one sync call from the client thread to the manager. The
// client waits for a reply, and nothing reads the call.
func rdCall(e *wrEnv, data string) {
	e.ct.Transact(&bcore.TxnInput{Code: 1, Data: []byte(data)})
}

// rdCallOn queues one sync call from the client thread th. A thread with a sync
// call outstanding cannot send another sync call, so a second call uses a
// second thread.
func rdCallOn(th *bcore.Thread, data string) {
	th.Transact(&bcore.TxnInput{Code: 1, Data: []byte(data)})
}

// rdWrite runs the write half of the thread th of the process p on cmds. It
// fails the test on an error.
func rdWrite(t *testing.T, e *wrEnv, p *bcore.Proc, th *bcore.Thread, cmds []byte) {
	t.Helper()
	if _, err := e.write(p, th, cmds); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
}

// rdSendFDs runs the write half of the thread th of the process p on cmds. It
// returns the files that the write resolved, in order.
func rdSendFDs(t *testing.T, e *wrEnv, p *bcore.Proc, th *bcore.Thread, cmds []byte) []bcore.File {
	t.Helper()
	var made []bcore.File
	src := func(fd int32) bcore.File {
		f := e.fds.source(fd)
		made = append(made, f)
		return f
	}
	bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.put(cmds))}
	if err := writeCommands(e.g, src, e.closeFD, p, th, bwr); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	return made
}

// TestReadNonblock checks that a nonblocking read with no work gives EAGAIN,
// and that the thread then leaves the waiting list.
func TestReadNonblock(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	r := &rdReader{wrGuest: e.g}
	var in rdInstall
	b, bwr, err := rdRead(e, e.st, r, &in, 64<<10, true)
	checkErr(t, "nonblocking read without work", err, linuxerr.EAGAIN)
	if bwr.ReadConsumed != 0 || len(b) != 0 {
		t.Fatalf("ReadConsumed = %d after EAGAIN, want 0", bwr.ReadConsumed)
	}
	// The second thread waits now. A call must wake it, not the first thread.
	t2 := e.s.Thread(3)
	ch2 := t2.PrepareWait()
	if ch2 == nil {
		t.Fatal("PrepareWait of the second thread returned nil, want a wait")
	}
	rdCall(e, "call")
	select {
	case <-ch2:
	default:
		t.Fatal("the call did not wake the second thread, so the first thread still waits")
	}
	rdNonblockRace(t)
}

// rdWaitEntered fails the test unless a read reaches its wait within ten
// seconds. The channel comes from the entered field of a reader.
func rdWaitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the read did not wait")
	}
}

// TestReadTogether checks that a sender with a deferred complete waits for its
// reply, and that one read returns the complete and the reply together.
func TestReadTogether(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	rdCall(e, "call")
	addr := rdBuf(e, 64<<10)
	entered := make(chan struct{}, 1)
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, _, err := rdReadAt(e, e.ct, &rdReader{wrGuest: e.g, entered: entered}, &rdInstall{}, rdRange{addr, 64 << 10}, false)
		done <- result{b, err}
	}()
	// The client reads the deferred complete alone, so it must wait for the reply.
	rdWaitEntered(t, entered)
	// The server takes the call, and then it replies.
	b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	rdWantCodes(t, "server read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	rdWrite(t, e, e.s, e.st, e.txn(uint32(linux.BC_REPLY), []byte("ok"), nil, 0))
	res := rdRecv(t, done)
	if res.err != nil {
		t.Fatalf("client read: %v", res.err)
	}
	rdWantCodes(t, "client read", res.b, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
}

// TestReadBlocks checks that a blocked read ends when another goroutine sends a
// call. The return holds the call and the address of its data.
func TestReadBlocks(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	entered := make(chan struct{}, 1)
	addr := rdBuf(e, 64<<10)
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, _, err := rdReadAt(e, e.st, &rdReader{wrGuest: e.g, entered: entered}, &rdInstall{}, rdRange{addr, 64 << 10}, false)
		done <- result{b, err}
	}()
	rdWaitEntered(t, entered)
	rdCall(e, "call")
	res := rdRecv(t, done)
	if res.err != nil {
		t.Fatalf("blocked read: %v", res.err)
	}
	rdWantCodes(t, "blocked read", res.b, linux.BR_NOOP, linux.BR_TRANSACTION)
	td := wrTDOf(wrSplit(res.b)[1])
	if got := string(wrAt(e.sm, wrSBase, td.Buffer, 4)); got != "call" {
		t.Fatalf("the data at the buffer address is %q, want %q", got, "call")
	}
}

// TestReadInterrupted checks the AbortRead of an interrupted read. The owner of
// a reference dies while the read waits, so the death wakes the first thread
// of the client. The read then fails with EINTR, and AbortRead wakes the second
// thread, which takes the death.
func TestReadInterrupted(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	// The client takes a reference to the manager and asks for its death.
	rdWrite(t, e, e.c, e.ct, append(
		wrCmd(linux.BC_ACQUIRE, wrLE32(0)),
		wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...))...,
	))
	t2 := e.c.Thread(4)
	var ch2 <-chan struct{}
	r := &rdReader{wrGuest: e.g, onBlock: func(C <-chan struct{}) error {
		// The second thread waits behind the first one.
		ch2 = t2.PrepareWait()
		// The owner dies. Its death wakes the first waiting thread.
		e.s.Close()
		return linuxerr.EINTR
	}}
	var in rdInstall
	_, bwr, err := rdRead(e, e.ct, r, &in, 64<<10, false)
	checkErr(t, "interrupted read", err, linuxerr.EINTR)
	if bwr.ReadConsumed != 0 {
		t.Fatalf("ReadConsumed = %d after EINTR, want 0", bwr.ReadConsumed)
	}
	if ch2 == nil {
		t.Fatal("the wait hook did not run")
	}
	select {
	case <-ch2:
	default:
		t.Fatal("AbortRead did not wake the second waiting thread")
	}
	b, _, err := rdRead(e, t2, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("second thread read: %v", err)
	}
	rdWantCodes(t, "second thread read", b, linux.BR_NOOP, linux.BR_DEAD_BINDER)
	if cookie := binary.LittleEndian.Uint64(b[8:]); cookie != 77 {
		t.Fatalf("death cookie = %d, want 77", cookie)
	}
}

// TestReadSpawn checks BR_SPAWN_LOOPER at the start of a read, and that a read
// from a later offset writes no spawn request.
func TestReadSpawn(t *testing.T) {
	t.Run("First", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.s.SetMaxThreads(1)
		rdWrite(t, e, e.s, e.st, wrCmd(linux.BC_ENTER_LOOPER, nil))
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		rdWantCodes(t, "read", b, linux.BR_SPAWN_LOOPER, linux.BR_TRANSACTION)
	})
	t.Run("LaterOffset", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.s.SetMaxThreads(1)
		rdWrite(t, e, e.s, e.st, wrCmd(linux.BC_ENTER_LOOPER, nil))
		rdCall(e, "call")
		addr := rdBuf(e, 64<<10)
		bwr := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadConsumed: 4, ReadBuffer: uint64(addr)}
		var in rdInstall
		if err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &in, bwr, true); err != nil {
			t.Fatalf("read from offset 4: %v", err)
		}
		// The read wrote from offset 4, so it has no BR_NOOP and no BR_SPAWN_LOOPER.
		rdWantCodes(t, "read from offset 4", rdBytes(e, addr+4, bwr.ReadConsumed-4), linux.BR_TRANSACTION)
	})
	// A failed copy of a spawn request must not block later spawn requests.
	t.Run("FaultedCopyKeepsNoRequest", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.s.SetMaxThreads(5)
		lt := e.s.EnterThread(7)
		if err := lt.Exec(bcore.Command{Code: uint32(linux.BC_REGISTER_LOOPER)}); err != nil {
			t.Fatalf("BC_REGISTER_LOOPER: %v", err)
		}
		// EnterThread gives the thread a return request. The read has no work, so
		// its only copy is the spawn code, and the bad buffer fails that copy.
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10}
		checkErr(t, "read with a bad buffer", rdReadWith(e, lt, &rdReader{wrGuest: e.g}, &rdInstall{}, bad, true), linuxerr.EFAULT)
		rdCall(e, "call")
		b, _, err := rdRead(e, lt, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read after the fault: %v", err)
		}
		rdWantCodes(t, "read after the fault", b, linux.BR_SPAWN_LOOPER, linux.BR_TRANSACTION)
	})
	// A failed copy of the spawn code after a delivery keeps the delivery and
	// must not block later spawn requests.
	t.Run("FailedSpawnCodeKeepsNoRequest", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.s.SetMaxThreads(5)
		lt := e.s.EnterThread(7)
		if err := lt.Exec(bcore.Command{Code: uint32(linux.BC_REGISTER_LOOPER)}); err != nil {
			t.Fatalf("BC_REGISTER_LOOPER: %v", err)
		}
		rdCall(e, "call")
		// Only the 4-byte spawn code fails. The delivery is already in the guest.
		r := &rdReader{wrGuest: e.g, copyHook: func(_ hostarch.Addr, src []byte) error {
			if len(src) == 4 {
				return linuxerr.EFAULT
			}
			return nil
		}}
		b, _, err := rdRead(e, lt, r, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read with a failed spawn code: %v", err)
		}
		rdWantCodes(t, "read with a failed spawn code", b, linux.BR_NOOP, linux.BR_TRANSACTION)
		// The thread lt waits for the reply to its call, so a second looper reads. It
		// enters the looper instead of registering one, because a registration would
		// take a leaked request and hide the fault.
		lt2 := e.s.EnterThread(8)
		if err := lt2.Exec(bcore.Command{Code: uint32(linux.BC_ENTER_LOOPER)}); err != nil {
			t.Fatalf("BC_ENTER_LOOPER of the second thread: %v", err)
		}
		rdCallOn(e.c.Thread(21), "again")
		b, _, err = rdRead(e, lt2, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read after the failed spawn code: %v", err)
		}
		rdWantCodes(t, "read after the failed spawn code", b, linux.BR_SPAWN_LOOPER, linux.BR_TRANSACTION)
	})
}

// TestReadSmall checks the read sizes that cannot hold an item. The work stays
// queued after each small read.
func TestReadSmall(t *testing.T) {
	t.Run("Below4", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		bwr := &linux.BinderWriteRead{ReadSize: 3, ReadBuffer: uint64(rdBuf(e, 64))}
		if err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &in, bwr, true); err != nil {
			t.Fatalf("read of 3 bytes: %v", err)
		}
		if bwr.ReadConsumed != 0 {
			t.Fatalf("ReadConsumed = %d, want 0", bwr.ReadConsumed)
		}
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 80, true)
		if err != nil {
			t.Fatalf("read after the small read: %v", err)
		}
		rdWantCodes(t, "read after the small read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	})
	t.Run("Size8", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 8, true)
		if err != nil {
			t.Fatalf("read of 8 bytes: %v", err)
		}
		rdWantCodes(t, "read of 8 bytes", b, linux.BR_NOOP)
		b, _, err = rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 80, true)
		if err != nil {
			t.Fatalf("read after the small read: %v", err)
		}
		rdWantCodes(t, "read after the small read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	})
	t.Run("Size79", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 4+75, true)
		if err != nil {
			t.Fatalf("read of 79 bytes: %v", err)
		}
		rdWantCodes(t, "read of 79 bytes", b, linux.BR_NOOP)
	})
	t.Run("Size80", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 4+76, true)
		if err != nil {
			t.Fatalf("read of 80 bytes: %v", err)
		}
		rdWantCodes(t, "read of 80 bytes", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	})
	t.Run("LaterOffsetOneCommand", func(t *testing.T) {
		// A read from offset 4 with a complete of 4 bytes ends after that one command.
		e := rdEnv(t, 0, wrSpace)
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		addr := rdBuf(e, 84)
		bwr := &linux.BinderWriteRead{ReadSize: 84, ReadConsumed: 4, ReadBuffer: uint64(addr)}
		var in rdInstall
		if err := rdReadWith(e, e.ct, &rdReader{wrGuest: e.g}, &in, bwr, true); err != nil {
			t.Fatalf("read from offset 4: %v", err)
		}
		if bwr.ReadConsumed != 8 {
			t.Fatalf("ReadConsumed = %d, want 8: the read did not end after one command", bwr.ReadConsumed)
		}
		rdWantCodes(t, "read from offset 4", rdBytes(e, addr+4, 4), linux.BR_TRANSACTION_COMPLETE)
	})
	t.Run("TailOfSize84", func(t *testing.T) {
		// Four bytes are left after ReadConsumed 80, and no item fits in them. So
		// nothing is written, and nothing is written behind ReadSize.
		e := rdEnv(t, 0, wrSpace)
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		addr := rdBuf(e, 84)
		written := 0
		r := &rdReader{wrGuest: e.g, copyHook: func(a hostarch.Addr, src []byte) error {
			if uint64(a)+uint64(len(src)) > uint64(addr)+84 {
				t.Errorf("a copy ends at %#x, after ReadSize", uint64(a)+uint64(len(src)))
			}
			written += len(src)
			return nil
		}}
		bwr := &linux.BinderWriteRead{ReadSize: 84, ReadConsumed: 80, ReadBuffer: uint64(addr)}
		if err := rdReadWith(e, e.ct, r, &rdInstall{}, bwr, true); err != nil {
			t.Fatalf("read with 4 bytes left: %v", err)
		}
		if bwr.ReadConsumed != 80 || written != 0 {
			t.Fatalf("ReadConsumed = %d and %d bytes written, want 80 and 0", bwr.ReadConsumed, written)
		}
	})
	t.Run("ConsumedAboveSize", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		bwr := &linux.BinderWriteRead{ReadSize: 8, ReadConsumed: 9, ReadBuffer: uint64(rdBuf(e, 64))}
		if err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &in, bwr, true); err != nil {
			t.Fatalf("read with ReadConsumed above ReadSize: %v", err)
		}
		if bwr.ReadConsumed != 9 {
			t.Fatalf("ReadConsumed = %d, want 9", bwr.ReadConsumed)
		}
	})
}

// TestReadLimit checks that one read returns at most 64 KiB. The rest comes
// with the next read.
func TestReadLimit(t *testing.T) {
	// Each one-way call gives the client one BR_TRANSACTION_COMPLETE. 5000 of
	// them would fill only 20 KB, so this test sends 20000 to pass 64 KiB.
	const sends = 20000
	e := rdEnv(t, 0, 1<<20)
	for range sends {
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
	}
	addr := rdBuf(e, 1<<20)
	var in rdInstall
	b1, bwr1, err := rdReadAt(e, e.ct, &rdReader{wrGuest: e.g}, &in, rdRange{addr, 1 << 20}, true)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	if n := bwr1.ReadConsumed; n > 64<<10 || n < 64<<10-bcore.MaxItem {
		t.Fatalf("the first read wrote %d bytes, want at most 64 KiB and near it", n)
	}
	bwr2 := &linux.BinderWriteRead{ReadSize: 1 << 20, ReadConsumed: bwr1.ReadConsumed, ReadBuffer: uint64(addr)}
	if err := rdReadWith(e, e.ct, &rdReader{wrGuest: e.g}, &in, bwr2, true); err != nil {
		t.Fatalf("second read: %v", err)
	}
	b2 := rdBytes(e, addr+hostarch.Addr(bwr1.ReadConsumed), bwr2.ReadConsumed-bwr1.ReadConsumed)
	if got := binary.LittleEndian.Uint32(b1); got != linux.BR_NOOP {
		t.Fatalf("first word = %#x, want BR_NOOP", got)
	}
	got := rdCodes(append(append([]byte{}, b1[4:]...), b2...))
	if len(got) != sends {
		t.Fatalf("the reads returned %d completes, want %d", len(got), sends)
	}
	for i, c := range got {
		if c != linux.BR_TRANSACTION_COMPLETE {
			t.Fatalf("command %d = %#x, want BR_TRANSACTION_COMPLETE", i, c)
		}
	}
}

// TestReadStop checks that a read ends after a delivery, so the second call
// stays queued for the next read.
func TestReadStop(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	rdCall(e, "first")
	rdCallOn(e.c.Thread(4), "second")
	var in rdInstall
	r := &rdReader{wrGuest: e.g}
	b, _, err := rdRead(e, e.st, r, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	rdWantCodes(t, "first read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	td := wrTDOf(wrSplit(b)[1])
	if got := string(wrAt(e.sm, wrSBase, td.Buffer, 5)); got != "first" {
		t.Fatalf("first read data = %q, want %q", got, "first")
	}
	// The first thread has a call on its stack, so the second thread takes the next call.
	b, _, err = rdRead(e, e.s.Thread(3), r, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	rdWantCodes(t, "second read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	td = wrTDOf(wrSplit(b)[1])
	if got := string(wrAt(e.sm, wrSBase, td.Buffer, 6)); got != "second" {
		t.Fatalf("second read data = %q, want %q", got, "second")
	}
}

// TestReadStopDeath checks that a death notice ends a read. The client is a
// looper and holds a reference to a manager that has died. A death request
// for that dead node queues the death in the thread of the client. A later call
// to the dead node queues BR_DEAD_REPLY behind it, so the read must stop first.
func TestReadStopDeath(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	rdWrite(t, e, e.c, e.ct, append(
		wrCmd(linux.BC_ENTER_LOOPER, nil),
		wrCmd(linux.BC_ACQUIRE, wrLE32(0))...,
	))
	e.s.Close()
	rdWrite(t, e, e.c, e.ct, wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...)))
	e.ct.Transact(&bcore.TxnInput{Code: 1})
	r := &rdReader{wrGuest: e.g}
	var in rdInstall
	b, _, err := rdRead(e, e.ct, r, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	rdWantCodes(t, "first read", b, linux.BR_NOOP, linux.BR_DEAD_BINDER)
	if cookie := binary.LittleEndian.Uint64(b[8:]); cookie != 77 {
		t.Fatalf("death cookie = %d, want 77", cookie)
	}
	b, _, err = rdRead(e, e.ct, r, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	rdWantCodes(t, "second read", b, linux.BR_NOOP, linux.BR_DEAD_REPLY)
}

// TestReadFiles checks the descriptors of a delivery. A failed install, a
// failed write, and a failed reply each end in one BR_FAILED_REPLY.
func TestReadFiles(t *testing.T) {
	t.Run("Install", func(t *testing.T) {
		e := rdEnv(t, wrAcceptFDs, wrSpace)
		cmd := wrTxn(uint32(linux.BC_TRANSACTION), e.tdFor(append(wrFD(3), wrFD(4)...), []uint64{0, 24}), 0)
		made := rdSendFDs(t, e, e.c, e.ct, cmd)
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		rdWantCodes(t, "read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
		if len(in.calls) != 1 || len(in.calls[0]) != 2 {
			t.Fatalf("install was called %d times, want once with 2 files", len(in.calls))
		}
		for i := range made {
			if in.calls[0][i] != made[i] {
				t.Fatalf("install file %d is not the file %d of the sender", i, i)
			}
		}
		// The numbers are at the offsets of the two descriptor objects.
		td := wrTDOf(wrSplit(b)[1])
		for i, off := range []uint64{8, 24 + 8} {
			got := binary.LittleEndian.Uint32(wrAt(e.sm, wrSBase, td.Buffer+off, 4))
			if want := uint32(100 + i); got != want {
				t.Fatalf("number %d at offset %d = %d, want %d", i, off, got, want)
			}
		}
		if e.fds.released != 2 {
			t.Fatalf("released %d files, want 2", e.fds.released)
		}
	})
	t.Run("InstallFails", func(t *testing.T) {
		e := rdEnv(t, wrAcceptFDs, wrSpace)
		rdSendFDs(t, e, e.c, e.ct, wrTxn(uint32(linux.BC_TRANSACTION), e.tdFor(append(wrFD(3), wrFD(4)...), []uint64{0, 24}), 0))
		rdCallOn(e.c.Thread(4), "second")
		in := rdInstall{fail: true}
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		// The failed call does not stop the read, so the second call comes too.
		rdWantCodes(t, "server read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		if e.fds.released != 2 {
			t.Fatalf("released %d files, want 2", e.fds.released)
		}
	})
	t.Run("WriteFails", func(t *testing.T) {
		e := rdEnv(t, wrAcceptFDs, wrSpace)
		rdSendFDs(t, e, e.c, e.ct, wrTxn(uint32(linux.BC_TRANSACTION), e.tdFor(append(wrFD(3), wrFD(4)...), []uint64{0, 24}), 0))
		rdCallOn(e.c.Thread(4), "second")
		var in rdInstall
		bwr := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: uint64(rdBuf(e, 64<<10))}
		if err := readReturns(rdReadEnv(e, &rdReader{wrGuest: e.g}, &in), rdFailMem{}, e.st, bwr, true); err != nil {
			t.Fatalf("read: %v", err)
		}
		if !slices.Equal(e.closed, []int32{100, 101}) {
			t.Fatalf("closed descriptors = %v, want [100 101]", e.closed)
		}
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		if e.fds.released != 2 {
			t.Fatalf("released %d files, want 2", e.fds.released)
		}
	})
	t.Run("ReplyInstallFails", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		td := e.tdFor([]byte("call"), nil)
		td.flags = linux.TF_ACCEPT_FDS
		rdWrite(t, e, e.c, e.ct, wrTxn(uint32(linux.BC_TRANSACTION), td, 0))
		var in rdInstall
		if _, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true); err != nil {
			t.Fatalf("server read: %v", err)
		}
		// The server replies with one descriptor. The client cannot install it.
		rdWrite(t, e, e.s, e.st, e.txn(uint32(linux.BC_REPLY), wrFD(5), []uint64{0}, 0))
		// A one-way call queues one more complete behind the reply.
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		fail := rdInstall{fail: true}
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &fail, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		if e.fds.released != 1 {
			t.Fatalf("released %d files, want 1", e.fds.released)
		}
		// The failed reply ends the read, so the one-way complete waits for the next read.
		cb, _, err = rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read of the one-way complete: %v", err)
		}
		rdWantCodes(t, "client read of the one-way complete", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE)
	})
}

// TestReadFault checks a read buffer that cannot take the return. The sender
// of a call gets BR_FAILED_REPLY, and the receiver keeps no buffer.
func TestReadFault(t *testing.T) {
	t.Run("CallBuffer", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10}
		err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, bad, true)
		checkErr(t, "bad read buffer", err, linuxerr.EFAULT)
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		// The buffer of the failed call is free, so the next call gets the same first offset.
		rdCall(e, "again")
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read after the fault: %v", err)
		}
		if td := wrTDOf(wrSplit(b)[1]); td.Buffer != wrSBase {
			t.Fatalf("the next call has buffer %#x, want %#x: the failed buffer was not freed", td.Buffer, wrSBase)
		}
		// The thread has no stack, so its reply is accepted.
		rdWrite(t, e, e.s, e.st, e.txn(uint32(linux.BC_REPLY), []byte("ok"), nil, 0))
		cb, _, err = rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read of the reply: %v", err)
		}
		rdWantCodes(t, "client read of the reply", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	})
	t.Run("CompleteOnly", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10}
		err := rdReadWith(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, bad, true)
		checkErr(t, "bad read buffer with a complete", err, linuxerr.EFAULT)
		if bad.ReadConsumed != 0 {
			t.Fatalf("ReadConsumed = %d after EFAULT, want 0", bad.ReadConsumed)
		}
	})
	t.Run("ProbeEnds", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		// The buffer ends 10 bytes after the start of the probe.
		end := e.g.base + hostarch.Addr(len(e.g.mem)-10)
		bad := &linux.BinderWriteRead{ReadSize: 200, ReadBuffer: uint64(end)}
		err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, bad, true)
		checkErr(t, "read buffer that ends inside the probe", err, linuxerr.EFAULT)
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
	})
	t.Run("Overflow", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: ^uint64(0) - 3}
		err := rdReadWith(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, bad, true)
		checkErr(t, "overflowing read buffer", err, linuxerr.EFAULT)
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
	})
}

// TestReadSender checks the sender PID and the sender EUID of each kind of return.
func TestReadSender(t *testing.T) {
	t.Run("Call", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		td := wrTDOf(wrSplit(b)[1])
		if td.SenderPID != rdSenderPID || td.SenderEUID != rdEUID(1000) {
			t.Fatalf("sender = PID %d EUID %d, want PID %d EUID %d", td.SenderPID, td.SenderEUID, rdSenderPID, rdEUID(1000))
		}
	})
	t.Run("OneWay", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		td := wrTDOf(wrSplit(b)[1])
		if td.SenderPID != 0 || td.SenderEUID != rdEUID(1000) {
			t.Fatalf("one-way sender = PID %d EUID %d, want PID 0 EUID %d", td.SenderPID, td.SenderEUID, rdEUID(1000))
		}
	})
	t.Run("Reply", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		if _, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true); err != nil {
			t.Fatalf("server read: %v", err)
		}
		rdWrite(t, e, e.s, e.st, e.txn(uint32(linux.BC_REPLY), []byte("ok"), nil, 0))
		b, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", b, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
		td := wrTDOf(wrSplit(b)[2])
		// The reply has no owner, so its PID is 0. Its EUID is the EUID of the server.
		if td.SenderPID != 0 || td.SenderEUID != rdEUID(0) {
			t.Fatalf("reply sender = PID %d EUID %d, want PID 0 EUID %d", td.SenderPID, td.SenderEUID, rdEUID(0))
		}
	})
}

// TestReadNeedReturn checks that Flush ends a blocked read with BR_NOOP only.
func TestReadNeedReturn(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	addr := rdBuf(e, 64<<10)
	entered := make(chan struct{}, 1)
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, _, err := rdReadAt(e, e.st, &rdReader{wrGuest: e.g, entered: entered}, &rdInstall{}, rdRange{addr, 64 << 10}, false)
		done <- result{b, err}
	}()
	rdWaitEntered(t, entered)
	e.s.Flush()
	res := rdRecv(t, done)
	if res.err != nil {
		t.Fatalf("read after Flush: %v", res.err)
	}
	rdWantCodes(t, "read after Flush", res.b, linux.BR_NOOP)
}

// rdNonblockClient is rdClient with O_NONBLOCK on the file, so that a read with
// no work returns at once.
func rdNonblockClient(t *testing.T, f *bdFixture, dev *Device) (*bdWorker, *vfs.FileDescription) {
	t.Helper()
	w := f.newUserWorker(t, 1000)
	fd := w.open(t, dev, linux.O_RDWR|linux.O_NONBLOCK)
	if _, err := w.mmap(t, fd, 128<<10, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer: %v", err)
	}
	return w, fd
}

// TestReadFirst checks the first ioctl of a new thread. The first read of such a
// thread does not wait for work, because the thread starts with a return request.
func TestReadFirst(t *testing.T) {
	t.Run("nonblocking read gives BR_NOOP, then EAGAIN", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		cli, cfd := rdNonblockClient(t, f, dev)
		th := cli.addThread(t)
		_, out, err := rdIoctl(t, th, cfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("first read: %v", err)
		}
		rdWantCodes(t, "first read", out, linux.BR_NOOP)
		if _, _, err := rdIoctl(t, th, cfd, nil, 64<<10); !linuxerr.Equals(linuxerr.EAGAIN, err) {
			t.Fatalf("second read = %v, want EAGAIN", err)
		}
	})

	t.Run("synchronous call as the first ioctl", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
		cli, cfd := rdClient(t, f, dev)
		th := cli.addThread(t)
		// The first ioctl sends the call. Its read returns the complete code only.
		_, out, err := rdIoctl(t, th, cfd, rdTxn(t, th, uint32(linux.BC_TRANSACTION), []byte("ping"), nil, 0), 64<<10)
		if err != nil {
			t.Fatalf("first ioctl: %v", err)
		}
		rdWantCodes(t, "first ioctl", out, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE)

		// The manager reads the call and replies.
		_, sout, err := rdIoctl(t, f.a, sfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("manager read: %v", err)
		}
		rdWantCodes(t, "manager read", sout, linux.BR_NOOP, linux.BR_TRANSACTION)
		if _, _, err := rdIoctl(t, f.a, sfd, rdTxn(t, f.a, uint32(linux.BC_REPLY), []byte("pong"), nil, 0), 0); err != nil {
			t.Fatalf("manager reply: %v", err)
		}

		// The next read of the thread returns the reply.
		_, cout, err := rdIoctl(t, th, cfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("second read: %v", err)
		}
		rdWantCodes(t, "second read", cout, linux.BR_NOOP, linux.BR_REPLY)
	})

	t.Run("blocking read without work gives BR_NOOP at once", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		cli, cfd := rdClient(t, f, dev)
		th := cli.addThread(t)
		_, out, err := rdIoctl(t, th, cfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("first read: %v", err)
		}
		rdWantCodes(t, "first read", out, linux.BR_NOOP)
	})
}

// TestReadFirstMarkEnds checks that every other ioctl ends the first-ioctl mark
// of its thread. A nonblocking read after such an ioctl gives EAGAIN, because the
// thread has no work.
func TestReadFirstMarkEnds(t *testing.T) {
	cases := []struct {
		name       string
		cmd        uint32
		wantEINVAL bool // the ioctl gives EINVAL; otherwise it gives nil
	}{
		{"BINDER_VERSION", linux.BINDER_VERSION, false},
		{"BINDER_SET_MAX_THREADS", linux.BINDER_SET_MAX_THREADS, false},
		{"BINDER_SET_IDLE_TIMEOUT, not supported", linux.BINDER_SET_IDLE_TIMEOUT, true},
		{"unknown number", 0x12345678, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newBDFixture(t)
			dev := NewDevice()
			cli, cfd := rdNonblockClient(t, f, dev)
			th := cli.addThread(t)
			err := th.ioctl(cfd, c.cmd, cli.scratch)
			if c.wantEINVAL && !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("ioctl %#x = %v, want EINVAL", c.cmd, err)
			}
			if !c.wantEINVAL && err != nil {
				t.Fatalf("ioctl %#x = %v, want nil", c.cmd, err)
			}
			if _, _, err := rdIoctl(t, th, cfd, nil, 64<<10); !linuxerr.Equals(linuxerr.EAGAIN, err) {
				t.Fatalf("read after %s = %v, want EAGAIN", c.name, err)
			}
		})
	}

	t.Run("BINDER_THREAD_EXIT, then a new ioctl starts the thread with the mark", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		cli, cfd := rdNonblockClient(t, f, dev)
		th := cli.addThread(t)
		if err := th.ioctl(cfd, linux.BINDER_THREAD_EXIT, 0); err != nil {
			t.Fatalf("BINDER_THREAD_EXIT: %v", err)
		}
		// The thread is new again, so its first read has the mark.
		_, out, err := rdIoctl(t, th, cfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("read after BINDER_THREAD_EXIT: %v", err)
		}
		rdWantCodes(t, "read after BINDER_THREAD_EXIT", out, linux.BR_NOOP)
	})
}

// Offsets in the scratch memory of a worker that the fixture tests use.
const (
	rdOffCmd  = 0x0000
	rdOffData = 0x1000
	rdOffOffs = 0x2000
	rdOffBWR  = 0x3000
	rdOffRead = 0x4000
)

// rdServer opens the device for the worker w and maps 128 KiB of buffer. It
// makes w the manager. A flags value other than 0 uses BINDER_SET_CONTEXT_MGR_EXT
// with that flag. It returns the file and the address of the mapping.
func rdServer(t *testing.T, w *bdWorker, dev *Device, oflags, flags uint32) (*vfs.FileDescription, hostarch.Addr) {
	t.Helper()
	fd := w.open(t, dev, oflags)
	addr, err := w.mmap(t, fd, 128<<10, hostarch.Read)
	if err != nil {
		t.Fatalf("mmap of the buffer: %v", err)
	}
	if flags == 0 {
		if err := w.ioctl(fd, linux.BINDER_SET_CONTEXT_MGR, 0); err != nil {
			t.Fatalf("BINDER_SET_CONTEXT_MGR: %v", err)
		}
		return fd, addr
	}
	w.put(t, w.scratch+rdOffData, bdFlat(linux.FlatBinderObject{Flags: flags}))
	if err := w.ioctl(fd, linux.BINDER_SET_CONTEXT_MGR_EXT, w.scratch+rdOffData); err != nil {
		t.Fatalf("BINDER_SET_CONTEXT_MGR_EXT: %v", err)
	}
	return fd, addr
}

// rdClient starts a process with the effective UID 1000 and opens the device
// for it. It maps 128 KiB of buffer.
func rdClient(t *testing.T, f *bdFixture, dev *Device) (*bdWorker, *vfs.FileDescription) {
	t.Helper()
	w := f.newUserWorker(t, 1000)
	fd := w.open(t, dev, linux.O_RDWR)
	if _, err := w.mmap(t, fd, 128<<10, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer: %v", err)
	}
	return w, fd
}

// rdPrepare stores the write half cmds, a read half of readSize bytes, and the
// structure in the scratch memory of w. It returns the address of the structure.
func rdPrepare(t *testing.T, w *bdWorker, cmds []byte, readSize uint64) hostarch.Addr {
	t.Helper()
	bwr := linux.BinderWriteRead{ReadSize: readSize, ReadBuffer: uint64(w.scratch + rdOffRead)}
	if len(cmds) > 0 {
		w.put(t, w.scratch+rdOffCmd, cmds)
		bwr.WriteSize = uint64(len(cmds))
		bwr.WriteBuffer = uint64(w.scratch + rdOffCmd)
	}
	out := encodeWriteRead(bwr)
	w.put(t, w.scratch+rdOffBWR, out[:])
	return w.scratch + rdOffBWR
}

// rdResult reads the structure at addr and the bytes that the read wrote.
func rdResult(t *testing.T, w *bdWorker, addr hostarch.Addr) (linux.BinderWriteRead, []byte) {
	t.Helper()
	var b [48]byte
	copy(b[:], w.get(t, addr, 48))
	bwr := decodeWriteRead(b)
	return bwr, w.get(t, w.scratch+rdOffRead, int(bwr.ReadConsumed))
}

// rdIoctl runs BINDER_WRITE_READ of fd on the worker w. It returns the
// structure, the bytes that the read wrote, and the error.
func rdIoctl(t *testing.T, w *bdWorker, fd *vfs.FileDescription, cmds []byte, readSize uint64) (linux.BinderWriteRead, []byte, error) {
	t.Helper()
	addr := rdPrepare(t, w, cmds, readSize)
	// The call runs in a goroutine, so a read that waits for work fails the test
	// instead of hanging it.
	errc := make(chan error, 1)
	go func() { errc <- w.ioctl(fd, linux.BINDER_WRITE_READ, addr) }()
	err := rdWaitIoctl(t, errc)
	bwr, out := rdResult(t, w, addr)
	return bwr, out, err
}

// rdTxn returns a command of code bc that sends data and offs. The data and
// the offsets are copied to the scratch memory of w. The target is handle 0.
func rdTxn(t *testing.T, w *bdWorker, bc uint32, data []byte, offs []uint64, flags uint32) []byte {
	t.Helper()
	td := wrTD{code: 7, flags: flags, dataSize: uint64(len(data)), offsSize: uint64(8 * len(offs))}
	if len(data) > 0 {
		w.put(t, w.scratch+rdOffData, data)
		td.buf = uint64(w.scratch + rdOffData)
	}
	if len(offs) > 0 {
		w.put(t, w.scratch+rdOffOffs, wrLE64(offs...))
		td.offs = uint64(w.scratch + rdOffOffs)
	}
	return wrTxn(bc, td, 0)
}

// rdMakeFD creates a regular file, and it installs the file in the descriptor
// table of the worker cli. It returns the descriptor number and the file.
func rdMakeFD(t *testing.T, f *bdFixture, cli *bdWorker) (int32, *vfs.FileDescription) {
	t.Helper()
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/file")}
	fd, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(/file): %v", err)
	}
	var nums []int32
	var ierr error
	cli.run(func(task *kernel.Task) {
		nums, ierr = task.NewFDs(0, []*vfs.FileDescription{fd}, kernel.FDFlags{})
	})
	fd.DecRef(f.sctx)
	if ierr != nil {
		t.Fatalf("NewFDs: %v", ierr)
	}
	return nums[0], fd
}

// TestReadWriteStruct checks the structure that BINDER_WRITE_READ writes back.
func TestReadWriteStruct(t *testing.T) {
	t.Run("Success", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
		cli, cfd := rdClient(t, f, dev)
		if _, _, err := rdIoctl(t, cli, cfd, rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("abcd"), nil, 0), 0); err != nil {
			t.Fatalf("client send: %v", err)
		}
		bwr, out, err := rdIoctl(t, f.a, sfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("server read: %v", err)
		}
		rdWantCodes(t, "server read", out, linux.BR_NOOP, linux.BR_TRANSACTION)
		if bwr.ReadConsumed != uint64(len(out)) {
			t.Fatalf("written back ReadConsumed = %d, want %d", bwr.ReadConsumed, len(out))
		}
		if bwr.ReadSize != 64<<10 || bwr.ReadBuffer != uint64(f.a.scratch+rdOffRead) {
			t.Fatalf("written back fields changed: %+v", bwr)
		}
	})
	t.Run("EAGAIN", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR|linux.O_NONBLOCK, 0)
		addr := rdPrepare(t, f.a, nil, 64<<10)
		// Sentinel bytes just after the structure show that only 48 bytes are written.
		const sentinel = "0123456789abcdef0123456789abcdef"
		f.a.put(t, addr+48, []byte(sentinel))
		checkErr(t, "nonblocking read without work", f.a.ioctl(sfd, linux.BINDER_WRITE_READ, addr), linuxerr.EAGAIN)
		bwr, _ := rdResult(t, f.a, addr)
		if bwr.ReadConsumed != 0 || bwr.ReadSize != 64<<10 {
			t.Fatalf("written back structure = %+v, want ReadConsumed 0", bwr)
		}
		if got := string(f.a.get(t, addr+48, len(sentinel))); got != sentinel {
			t.Fatalf("bytes after the structure = %q, want the sentinel", got)
		}
	})
	t.Run("WriteError", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
		cli, cfd := rdClient(t, f, dev)
		if _, _, err := rdIoctl(t, cli, cfd, rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("abcd"), nil, 0), 0); err != nil {
			t.Fatalf("client send: %v", err)
		}
		// One complete command, then two bytes of a command that is cut short.
		cmds := append(wrCmd(linux.BC_ENTER_LOOPER, nil), 0x01, 0x02)
		bwr, out, err := rdIoctl(t, f.a, sfd, cmds, 64<<10)
		checkErr(t, "short command", err, linuxerr.EINVAL)
		if bwr.WriteConsumed != 4 {
			t.Fatalf("WriteConsumed = %d, want 4", bwr.WriteConsumed)
		}
		if bwr.ReadConsumed != 0 || len(out) != 0 {
			t.Fatalf("the read half ran after a write error: ReadConsumed %d", bwr.ReadConsumed)
		}
	})
	t.Run("WriteErrorResetsRead", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
		f.a.put(t, f.a.scratch+rdOffCmd, []byte{0x01, 0x02})
		// The structure starts with ReadConsumed 8. The write error must reset it to 0.
		bwr := linux.BinderWriteRead{
			WriteSize:    2,
			WriteBuffer:  uint64(f.a.scratch + rdOffCmd),
			ReadSize:     64 << 10,
			ReadConsumed: 8,
			ReadBuffer:   uint64(f.a.scratch + rdOffRead),
		}
		out := encodeWriteRead(bwr)
		addr := f.a.scratch + rdOffBWR
		f.a.put(t, addr, out[:])
		checkErr(t, "short command", f.a.ioctl(sfd, linux.BINDER_WRITE_READ, addr), linuxerr.EINVAL)
		if got, _ := rdResult(t, f.a, addr); got.ReadConsumed != 0 {
			t.Fatalf("ReadConsumed = %d after a write error, want 0", got.ReadConsumed)
		}
	})
	t.Run("BadAddress", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
		checkErr(t, "structure at a bad address", f.a.ioctl(sfd, linux.BINDER_WRITE_READ, 0x10), linuxerr.EFAULT)
	})
}

// rdSignal makes the task t catch SIGUSR1, so that a signal interrupts a wait.
func rdSignal(t *testing.T, w *bdWorker) {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.ThreadGroup().SetSigAction(linux.SIGUSR1, &linux.SigAction{
			Handler:  0x400000,
			Flags:    linux.SA_RESTORER,
			Restorer: 0x400000,
		})
	})
	if err != nil {
		t.Fatalf("SetSigAction(SIGUSR1): %v", err)
	}
}

// rdWaitIoctl returns the result of a blocked BINDER_WRITE_READ. It fails the
// test when the call does not return in ten seconds.
func rdWaitIoctl(t *testing.T, errc <-chan error) error {
	t.Helper()
	select {
	case err := <-errc:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the blocked BINDER_WRITE_READ did not return")
		return nil
	}
}

// rdSignalledIoctl sends SIGUSR1 to the task of w, and then it runs
// BINDER_WRITE_READ of fd at addr on the same task. The signal is sent from the
// task, so it stays pending until the read waits. The wait then ends at once
// with EINTR.
func rdSignalledIoctl(t *testing.T, w *bdWorker, fd *vfs.FileDescription, addr hostarch.Addr) error {
	t.Helper()
	var err, serr error
	w.run(func(task *kernel.Task) {
		serr = task.SendSignal(kernel.SignalInfoPriv(linux.SIGUSR1))
		_, err = fd.Ioctl(task, task.MemoryManager(), 0, arch.SyscallArguments{
			{}, {Value: uintptr(linux.BINDER_WRITE_READ)}, {Value: uintptr(addr)},
		})
	})
	if serr != nil {
		t.Fatalf("SendSignal: %v", serr)
	}
	return err
}

// TestReadIoctlCall runs a call and a reply through BINDER_WRITE_READ. The
// server blocks in the read until the client sends.
func TestReadIoctlCall(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	srv := f.a
	sfd, _ := rdServer(t, srv, dev, linux.O_RDWR, 0)
	cli, cfd := rdClient(t, f, dev)

	// The server enters the looper and blocks in the read.
	sAddr := rdPrepare(t, srv, wrCmd(linux.BC_ENTER_LOOPER, nil), 64<<10)
	errc := make(chan error, 1)
	go func() { errc <- srv.ioctl(sfd, linux.BINDER_WRITE_READ, sAddr) }()

	// The client sends 16 bytes to handle 0 and reads nothing yet.
	cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("0123456789abcdef"), nil, 0)
	if _, _, err := rdIoctl(t, cli, cfd, cmd, 0); err != nil {
		t.Fatalf("client BINDER_WRITE_READ: %v", err)
	}
	if err := rdWaitIoctl(t, errc); err != nil {
		t.Fatalf("server BINDER_WRITE_READ: %v", err)
	}
	_, sout := rdResult(t, srv, sAddr)
	rdWantCodes(t, "server read", sout, linux.BR_NOOP, linux.BR_TRANSACTION)
	td := wrTDOf(wrSplit(sout)[1])
	if td.Code != 7 || td.DataSize != 16 || td.SenderPID != uint32(cli.pid()) || td.SenderEUID != 1000 {
		t.Fatalf("server got %+v, want code 7, 16 bytes, sender PID %d, sender EUID 1000", td, cli.pid())
	}
	if got := string(srv.get(t, hostarch.Addr(td.Buffer), 16)); got != "0123456789abcdef" {
		t.Fatalf("server data = %q, want the 16 bytes that the client sent", got)
	}

	// The server replies with 8 bytes, and the client reads the reply.
	if _, _, err := rdIoctl(t, srv, sfd, rdTxn(t, srv, uint32(linux.BC_REPLY), []byte("reply-8!"), nil, 0), 0); err != nil {
		t.Fatalf("server reply: %v", err)
	}
	_, cout, err := rdIoctl(t, cli, cfd, nil, 64<<10)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	rdWantCodes(t, "client read", cout, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_REPLY)
	rtd := wrTDOf(wrSplit(cout)[2])
	if got := string(cli.get(t, hostarch.Addr(rtd.Buffer), 8)); got != "reply-8!" {
		t.Fatalf("client reply data = %q, want %q", got, "reply-8!")
	}
	if rtd.SenderPID != 0 || rtd.SenderEUID != 0 {
		t.Fatalf("reply sender = PID %d EUID %d, want PID 0 EUID 0", rtd.SenderPID, rtd.SenderEUID)
	}

	// Both sides free their buffers.
	if _, _, err := rdIoctl(t, srv, sfd, wrCmd(linux.BC_FREE_BUFFER, wrLE64(td.Buffer)), 0); err != nil {
		t.Fatalf("server BC_FREE_BUFFER: %v", err)
	}
	if _, _, err := rdIoctl(t, cli, cfd, wrCmd(linux.BC_FREE_BUFFER, wrLE64(rtd.Buffer)), 0); err != nil {
		t.Fatalf("client BC_FREE_BUFFER: %v", err)
	}
}

// rdSendCall sends one call from the worker from through fd. The server srv reads
// the call, replies, and reads the complete of its reply. It returns the call.
func rdSendCall(t *testing.T, srv *bdWorker, sfd *vfs.FileDescription, from *bdWorker, fd *vfs.FileDescription) linux.BinderTransactionData {
	t.Helper()
	cmd := rdTxn(t, from, uint32(linux.BC_TRANSACTION), []byte("sender"), nil, 0)
	if _, _, err := rdIoctl(t, from, fd, cmd, 0); err != nil {
		t.Fatalf("call BINDER_WRITE_READ: %v", err)
	}
	_, sout, err := rdIoctl(t, srv, sfd, nil, 64<<10)
	if err != nil {
		t.Fatalf("server BINDER_WRITE_READ: %v", err)
	}
	rdWantCodes(t, "server read", sout, linux.BR_NOOP, linux.BR_TRANSACTION)
	td := wrTDOf(wrSplit(sout)[1])
	if _, _, err := rdIoctl(t, srv, sfd, rdTxn(t, srv, uint32(linux.BC_REPLY), []byte("ok"), nil, 0), 0); err != nil {
		t.Fatalf("server reply: %v", err)
	}
	// The reply queues BR_TRANSACTION_COMPLETE on the server thread. Read it here,
	// so that the next call is the first item of the next read.
	_, cout, err := rdIoctl(t, srv, sfd, nil, 64<<10)
	if err != nil {
		t.Fatalf("server read after the reply: %v", err)
	}
	rdWantCodes(t, "server read after the reply", cout, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE)
	return td
}

// TestReadSenderUID checks the sender EUID of a call through BINDER_WRITE_READ.
// The EUID is the EUID of the leader of the opener's thread group, at the time
// of the ioctl.
func TestReadSenderUID(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	srv := f.a
	sfd, _ := rdServer(t, srv, dev, linux.O_RDWR, 0)

	// The client opens the device as root. Then it changes its EUID to 1000.
	cli := f.newWorker(t)
	cfd := cli.open(t, dev, linux.O_RDWR)
	if _, err := cli.mmap(t, cfd, 128<<10, hostarch.Read); err != nil {
		t.Fatalf("mmap of the buffer: %v", err)
	}
	var setErr error
	cli.run(func(task *kernel.Task) { setErr = task.SetUID(1000) })
	if setErr != nil {
		t.Fatalf("SetUID(1000): %v", setErr)
	}
	if td := rdSendCall(t, srv, sfd, cli, cfd); td.SenderEUID != 1000 {
		t.Errorf("client call sender EUID = %d, want 1000", td.SenderEUID)
	}

	// A second process with EUID 2000 calls through the same file description.
	// The server sees the EUID of the opener's leader, not the EUID of the caller.
	other := f.newUserWorker(t, 2000)
	if td := rdSendCall(t, srv, sfd, other, cfd); td.SenderEUID != 1000 {
		t.Errorf("shared call sender EUID = %d, want 1000 (the EUID of the opener)", td.SenderEUID)
	}
}

// TestReadIoctlInterrupt checks that a signal ends a blocked read with EINTR.
// The structure is written back with ReadConsumed 0.
func TestReadIoctlInterrupt(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
	rdSignal(t, f.a)
	addr := rdPrepare(t, f.a, wrCmd(linux.BC_ENTER_LOOPER, nil), 64<<10)
	checkErr(t, "read that waits after a signal", rdSignalledIoctl(t, f.a, sfd, addr), linuxerr.EINTR)
	bwr, out := rdResult(t, f.a, addr)
	if bwr.ReadConsumed != 0 || len(out) != 0 {
		t.Fatalf("after EINTR ReadConsumed = %d, want 0", bwr.ReadConsumed)
	}
	if bwr.WriteConsumed != 4 {
		t.Fatalf("after EINTR WriteConsumed = %d, want 4: the write half ran", bwr.WriteConsumed)
	}
}

// TestReadIoctlFD checks that a descriptor sent to a manager with the flag
// 0x100 arrives as a new close-on-exec descriptor of the same file.
func TestReadIoctlFD(t *testing.T) {
	t.Run("Accepted", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, wrAcceptFDs)
		cli, cfd := rdClient(t, f, dev)
		num, file := rdMakeFD(t, f, cli)
		cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), wrFD(uint32(num)), []uint64{0}, 0)
		if _, _, err := rdIoctl(t, cli, cfd, cmd, 0); err != nil {
			t.Fatalf("client send: %v", err)
		}
		_, sout, err := rdIoctl(t, f.a, sfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("server read: %v", err)
		}
		rdWantCodes(t, "server read", sout, linux.BR_NOOP, linux.BR_TRANSACTION)
		td := wrTDOf(wrSplit(sout)[1])
		// The new number is at offset 8 of the first descriptor object.
		got := int32(binary.LittleEndian.Uint32(f.a.get(t, hostarch.Addr(td.Buffer)+8, 4)))
		var same, cloexec bool
		f.a.run(func(task *kernel.Task) {
			sf, flags := task.GetFileAndFlags(got)
			if sf == nil {
				return
			}
			same = sf == file
			cloexec = flags.CloseOnExec
			sf.DecRef(task)
		})
		if !same {
			t.Fatalf("the server descriptor %d does not refer to the sent file", got)
		}
		if !cloexec {
			t.Fatalf("the server descriptor %d is not close-on-exec", got)
		}
	})
	t.Run("Refused", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		rdServer(t, f.a, dev, linux.O_RDWR, 0)
		cli, cfd := rdClient(t, f, dev)
		num, _ := rdMakeFD(t, f, cli)
		cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), wrFD(uint32(num)), []uint64{0}, 0)
		_, cout, err := rdIoctl(t, cli, cfd, cmd, 64<<10)
		if err != nil {
			t.Fatalf("client BINDER_WRITE_READ: %v", err)
		}
		rdWantCodes(t, "client read", cout, linux.BR_NOOP, linux.BR_FAILED_REPLY)
	})
	t.Run("FullTable", func(t *testing.T) {
		f := newBDFixture(t)
		dev := NewDevice()
		sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR|linux.O_NONBLOCK, wrAcceptFDs)
		f.a.run(func(task *kernel.Task) {
			task.ThreadGroup().Limits().SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 0, Max: 0})
		})
		cli, cfd := rdClient(t, f, dev)
		num, _ := rdMakeFD(t, f, cli)
		cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), wrFD(uint32(num)), []uint64{0}, 0)
		if _, _, err := rdIoctl(t, cli, cfd, cmd, 0); err != nil {
			t.Fatalf("client send: %v", err)
		}
		// The install fails, so the failed call leaves nothing for the server.
		_, _, err := rdIoctl(t, f.a, sfd, nil, 64<<10)
		checkErr(t, "server read with a full table", err, linuxerr.EAGAIN)
		_, cout, err := rdIoctl(t, cli, cfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("client read: %v", err)
		}
		rdWantCodes(t, "client read", cout, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		var found bool
		f.a.run(func(task *kernel.Task) {
			for n := range int32(8) {
				if file := task.GetFile(n); file != nil {
					found = true
					file.DecRef(task)
				}
			}
		})
		if found {
			t.Fatal("the server table has a descriptor after the failed install")
		}
	})
}

// TestReadIoctlEpoll checks the readiness of the server file. The waiter entry
// is the same call that epoll makes.
func TestReadIoctlEpoll(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, 0)
	cli, cfd := rdClient(t, f, dev)
	if sfd.Readiness(waiter.EventIn)&waiter.EventIn != 0 {
		t.Fatal("the server file is ready with no work")
	}
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	if err := sfd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer sfd.EventUnregister(&entry)
	if _, _, err := rdIoctl(t, cli, cfd, rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("ping"), nil, 0), 0); err != nil {
		t.Fatalf("client send: %v", err)
	}
	if sfd.Readiness(waiter.EventIn)&waiter.EventIn == 0 {
		t.Fatal("the server file is not ready after a call")
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no readiness notice after a call")
	}
	if _, _, err := rdIoctl(t, f.a, sfd, nil, 64<<10); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if sfd.Readiness(waiter.EventIn)&waiter.EventIn != 0 {
		t.Fatal("the server file is ready after the read took the call")
	}
}

// TestReadIoctlExit checks that a client blocked in a read gets BR_DEAD_REPLY
// when the server closes with the call still queued.
func TestReadIoctlExit(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	sfd, saddr := rdServer(t, f.a, dev, linux.O_RDWR, 0)
	cli, cfd := rdClient(t, f, dev)
	if _, _, err := rdIoctl(t, cli, cfd, rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("hang"), nil, 0), 0); err != nil {
		t.Fatalf("client send: %v", err)
	}
	// The client waits for the reply in a read.
	cAddr := rdPrepare(t, cli, nil, 64<<10)
	errc := make(chan error, 1)
	go func() { errc <- cli.ioctl(cfd, linux.BINDER_WRITE_READ, cAddr) }()
	// The server closes only after the client sleeps in its read.
	rdWaitBlocked(t, cli.task)
	// The mapping holds the file, so it goes first. The server then closes, and
	// its queued call fails with a dead reply.
	f.a.munmap(t, saddr, 128<<10)
	f.release(sfd)
	if err := rdWaitIoctl(t, errc); err != nil {
		t.Fatalf("client BINDER_WRITE_READ: %v", err)
	}
	_, cout := rdResult(t, cli, cAddr)
	rdWantCodes(t, "client read", cout, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_DEAD_REPLY)
}

// TestReadIoctlOneWay checks that one-way calls arrive in order, and that the
// next one waits until the buffer of the previous one is freed.
func TestReadIoctlOneWay(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR|linux.O_NONBLOCK, 0)
	cli, cfd := rdClient(t, f, dev)
	const n = 10
	for i := range n {
		cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte{byte('a' + i)}, nil, linux.TF_ONE_WAY)
		if _, _, err := rdIoctl(t, cli, cfd, cmd, 0); err != nil {
			t.Fatalf("one-way call %d: %v", i, err)
		}
	}
	for i := range n {
		_, out, err := rdIoctl(t, f.a, sfd, nil, 64<<10)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		rdWantCodes(t, "read", out, linux.BR_NOOP, linux.BR_TRANSACTION)
		td := wrTDOf(wrSplit(out)[1])
		if got := f.a.get(t, hostarch.Addr(td.Buffer), 1)[0]; got != byte('a'+i) {
			t.Fatalf("one-way call %d carries %q, want %q", i, got, byte('a'+i))
		}
		// The next call waits until this buffer is freed.
		_, _, err = rdIoctl(t, f.a, sfd, nil, 64<<10)
		checkErr(t, "read before the buffer is freed", err, linuxerr.EAGAIN)
		if _, _, err := rdIoctl(t, f.a, sfd, wrCmd(linux.BC_FREE_BUFFER, wrLE64(td.Buffer)), 0); err != nil {
			t.Fatalf("BC_FREE_BUFFER %d: %v", i, err)
		}
	}
}

// rdFirstTxn returns the transaction of the return commands in b, if b has one.
func rdFirstTxn(b []byte) (linux.BinderTransactionData, bool) {
	for _, c := range wrSplit(b) {
		if binary.LittleEndian.Uint32(c) == uint32(linux.BR_TRANSACTION) {
			return wrTDOf(c), true
		}
	}
	return linux.BinderTransactionData{}, false
}

// rdFailDelivery fails each copy to the guest that is longer than the 4 bytes
// of a spawn request. So it fails the copy of a delivery.
func rdFailDelivery(_ hostarch.Addr, src []byte) error {
	if len(src) > 4 {
		return linuxerr.EFAULT
	}
	return nil
}

// rdNonblockRace runs 2000 rounds. In each round a nonblocking read and a
// blocking read start, and then a one-way call arrives. The call must reach one
// of the two readers. A nonblocking read must never hold the call, because it
// never enters the waiting list.
func rdNonblockRace(t *testing.T) {
	t.Helper()
	const rounds = 2000
	e := rdEnv(t, 0, 1<<20)
	nt := e.s.Thread(3)
	nbuf := rdBuf(e, 64<<10)
	bbuf := rdBuf(e, 64<<10)
	type result struct {
		b   []byte
		err error
	}
	for round := range rounds {
		nDone := make(chan result, 1)
		bDone := make(chan result, 1)
		go func() {
			b, _, err := rdReadAt(e, nt, &rdReader{wrGuest: e.g}, &rdInstall{}, rdRange{nbuf, 64 << 10}, true)
			nDone <- result{b, err}
		}()
		go func() {
			b, _, err := rdReadAt(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, rdRange{bbuf, 64 << 10}, false)
			bDone <- result{b, err}
		}()
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("x")})
		n := rdRecv(t, nDone)
		if n.err != nil && !linuxerr.Equals(linuxerr.EAGAIN, n.err) {
			t.Fatalf("round %d: nonblocking read: %v", round, n.err)
		}
		if td, ok := rdFirstTxn(n.b); ok {
			// The nonblocking read took the call. The blocking read still waits, so
			// a second call ends its wait.
			e.s.FreeBuffer(td.Buffer)
			e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("y")})
		}
		bres := rdRecv(t, bDone)
		if bres.err != nil {
			t.Fatalf("round %d: the call stayed unread, blocking read: %v", round, bres.err)
		}
		td, ok := rdFirstTxn(bres.b)
		if !ok {
			t.Fatalf("round %d: blocking read returned %#x, want a call", round, rdCodes(bres.b))
		}
		e.s.FreeBuffer(td.Buffer)
	}
}

// TestReadCommit checks a delivery whose copy to the guest fails. The commit
// comes after the copy, so a failed copy leaves no stack, keeps the buffer free,
// and removes the installed descriptors.
func TestReadCommit(t *testing.T) {
	t.Run("CallWithFiles", func(t *testing.T) {
		e := rdEnv(t, wrAcceptFDs, wrSpace)
		rdSendFDs(t, e, e.c, e.ct, wrTxn(uint32(linux.BC_TRANSACTION), e.tdFor(append(wrFD(3), wrFD(4)...), []uint64{0, 24}), 0))
		var in rdInstall
		r := &rdReader{wrGuest: e.g, copyHook: rdFailDelivery}
		_, bwr, err := rdRead(e, e.st, r, &in, 64<<10, true)
		checkErr(t, "read with a failed copy", err, linuxerr.EFAULT)
		if bwr.ReadConsumed != 0 {
			t.Fatalf("ReadConsumed = %d after EFAULT, want 0", bwr.ReadConsumed)
		}
		if !slices.Equal(e.closed, []int32{100, 101}) {
			t.Fatalf("removed descriptors = %v, want [100 101]", e.closed)
		}
		if e.fds.released != 2 {
			t.Fatalf("released %d files, want 2", e.fds.released)
		}
		cb, _, err := rdRead(e, e.ct, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("sender read: %v", err)
		}
		rdWantCodes(t, "sender read", cb, linux.BR_NOOP, linux.BR_TRANSACTION_COMPLETE, linux.BR_FAILED_REPLY)
		// The server thread has no stack, so it can take process work.
		rdCall(e, "next")
		if !e.st.HasWork() {
			t.Fatal("the server thread has a stack after the failed copy, so it cannot take process work")
		}
		// The buffer of the failed call is free, so the next call gets the first offset.
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
		if err != nil {
			t.Fatalf("read of the next call: %v", err)
		}
		if td, ok := rdFirstTxn(b); !ok || td.Buffer != wrSBase {
			t.Fatalf("the next call has buffer %#x, want %#x: the failed buffer was not freed", td.Buffer, wrSBase)
		}
	})
	t.Run("OneWayChain", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("one")})
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("two")})
		var in rdInstall
		r := &rdReader{wrGuest: e.g, copyHook: rdFailDelivery}
		_, _, err := rdRead(e, e.st, r, &in, 64<<10, true)
		checkErr(t, "read of the first one-way call", err, linuxerr.EFAULT)
		// The chain goes on: the second one-way call is the next work.
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read of the second one-way call: %v", err)
		}
		td, ok := rdFirstTxn(b)
		if !ok || string(wrAt(e.sm, wrSBase, td.Buffer, 3)) != "two" {
			t.Fatalf("the chain did not go on: %x", rdCodes(b))
		}
	})
	t.Run("SpawnCopyFails", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		e.s.SetMaxThreads(1)
		rdWrite(t, e, e.s, e.st, wrCmd(linux.BC_ENTER_LOOPER, nil))
		rdCall(e, "call")
		spawnCopies := 0
		r := &rdReader{wrGuest: e.g, copyHook: func(_ hostarch.Addr, src []byte) error {
			if len(src) == 4 {
				spawnCopies++
				return linuxerr.EFAULT
			}
			return nil
		}}
		addr := rdBuf(e, 64<<10)
		var in rdInstall
		b, bwr, err := rdReadAt(e, e.st, r, &in, rdRange{addr, 64 << 10}, true)
		if err != nil {
			t.Fatalf("read with a failed spawn copy: %v, want nil: the delivery is already in the guest", err)
		}
		if spawnCopies != 1 {
			t.Fatalf("the spawn copy ran %d times, want once", spawnCopies)
		}
		if bwr.ReadConsumed != 72 {
			t.Fatalf("ReadConsumed = %d, want 72", bwr.ReadConsumed)
		}
		rdWantCodes(t, "read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	})
}

// TestReadCommitOrder checks that the buffer of a delivery is free-able only
// after the commit. During its copy, FreeBuffer frees nothing.
func TestReadCommitOrder(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("one")})
	var firstBuf uint64
	var freed []int32
	hooked := false
	r := &rdReader{wrGuest: e.g, copyHook: func(_ hostarch.Addr, src []byte) error {
		if len(src) <= 4 || hooked {
			return nil
		}
		hooked = true
		// The delivery is the last command of the copy.
		firstBuf = wrTDOf(src[len(src)-68:]).Buffer
		freed = e.s.FreeBuffer(firstBuf)
		// The first buffer is still held, so this call gets the next offset.
		e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte("two")})
		return nil
	}}
	var in rdInstall
	b, _, err := rdRead(e, e.st, r, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	rdWantCodes(t, "read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	if !hooked {
		t.Fatal("the copy hook did not see the delivery")
	}
	if len(freed) != 0 {
		t.Fatalf("FreeBuffer during the copy freed %v, want nothing", freed)
	}
	if td, _ := rdFirstTxn(b); td.Buffer != wrSBase {
		t.Fatalf("the delivery buffer = %#x, want %#x", td.Buffer, wrSBase)
	}
	// After the read, the free works, and the chain goes on with the second call.
	e.s.FreeBuffer(firstBuf)
	b2, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("read of the second call: %v", err)
	}
	td2, ok := rdFirstTxn(b2)
	if !ok || string(wrAt(e.sm, wrSBase, td2.Buffer, 3)) != "two" {
		t.Fatalf("the second call did not arrive after the free: %x", rdCodes(b2))
	}
	if td2.Buffer != wrSBase+8 {
		t.Fatalf("the second call has buffer %#x, want %#x: the first buffer was freed during the copy", td2.Buffer, wrSBase+8)
	}
}

// TestReadBoundary checks the sizes that take a transaction. A transaction is
// taken with exactly 76 bytes left, and it stays queued with 75.
func TestReadBoundary(t *testing.T) {
	t.Run("Remaining75", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 4+75, true)
		if err != nil {
			t.Fatalf("read with 75 bytes left: %v", err)
		}
		rdWantCodes(t, "read with 75 bytes left", b, linux.BR_NOOP)
		b, _, err = rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 4+76, true)
		if err != nil {
			t.Fatalf("read after the short read: %v", err)
		}
		rdWantCodes(t, "read after the short read", b, linux.BR_NOOP, linux.BR_TRANSACTION)
	})
	t.Run("Remaining76SecLabel", func(t *testing.T) {
		e := rdEnv(t, linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX, wrSpace)
		rdCall(e, "call")
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 4+76, true)
		if err != nil {
			t.Fatalf("read with 76 bytes left: %v", err)
		}
		rdWantCodes(t, "read with 76 bytes left", b, linux.BR_NOOP, linux.BR_TRANSACTION_SEC_CTX)
		if len(b) != 4+76 {
			t.Fatalf("the read wrote %d bytes, want 80", len(b))
		}
	})
}

// TestReadAbortAfterFault checks that a read which fails passes the remaining
// process work to a waiting thread. The delivery case uses AbortRead.
func TestReadAbortAfterFault(t *testing.T) {
	t.Run("ProcessItems", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		ct := e.ct
		// The client holds a reference to the manager and asks for its death.
		rdWrite(t, e, e.c, ct, append(
			wrCmd(linux.BC_ACQUIRE, wrLE32(0)),
			wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...))...,
		))
		e.s.Close()
		var in rdInstall
		b, _, err := rdRead(e, ct, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read of death 77: %v", err)
		}
		rdWantCodes(t, "read of death 77", b, linux.BR_NOOP, linux.BR_DEAD_BINDER)
		// Three client threads wait. Each process item below wakes one of them.
		t1, t2, t3 := e.c.Thread(3), e.c.Thread(4), e.c.Thread(5)
		ch1, ch2, ch3 := t1.PrepareWait(), t2.PrepareWait(), t3.PrepareWait()
		if ch1 == nil || ch2 == nil || ch3 == nil {
			t.Fatal("a thread did not wait for process work")
		}
		// Requesting death 78 queues it first, and it wakes t1. Then the clear of
		// death 77 is done, which queues its complete, and it wakes t2.
		rdWrite(t, e, e.c, ct, wrCmd(linux.BC_CLEAR_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...)))
		rdWrite(t, e, e.c, ct, wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(78)...)))
		rdWrite(t, e, e.c, ct, wrCmd(linux.BC_DEAD_BINDER_DONE, wrLE64(77)))
		// t1 reads with a bad buffer. It takes death 78 and fails with EFAULT.
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10}
		checkErr(t, "read with a bad buffer", rdReadWith(e, t1, &rdReader{wrGuest: e.g}, &in, bad, true), linuxerr.EFAULT)
		// The third thread still waits. Its wake shows that the failure passed the work on.
		select {
		case <-ch3:
		default:
			t.Fatal("the failed read did not wake the third waiting thread")
		}
		b3, _, err := rdRead(e, t3, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read of the remaining work: %v", err)
		}
		rdWantCodes(t, "read of the remaining work", b3, linux.BR_NOOP, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
	})
	t.Run("DeliveryChain", func(t *testing.T) {
		e := rdEnv(t, 0, wrSpace)
		for _, d := range []string{"one", "two", "three"} {
			e.ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY, Data: []byte(d)})
		}
		// The reader takes "one" and keeps its buffer. "two" and "three" wait in the chain.
		var in rdInstall
		b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read of one: %v", err)
		}
		td, ok := rdFirstTxn(b)
		if !ok {
			t.Fatalf("read of one returned %#x", rdCodes(b))
		}
		w1, w2, w3 := e.s.Thread(3), e.s.Thread(4), e.s.Thread(5)
		if w1.PrepareWait() == nil || w2.PrepareWait() == nil {
			t.Fatal("a thread did not wait for process work")
		}
		ch3 := w3.PrepareWait()
		if ch3 == nil {
			t.Fatal("the third thread did not wait for process work")
		}
		// Freeing "one" queues "two" as process work, which wakes w1.
		e.s.FreeBuffer(td.Buffer)
		// w1 reads "two" with a bad buffer. The failure frees "two", which queues
		// "three" and wakes w2. AbortRead must then wake w3.
		bad := &linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10}
		checkErr(t, "read of two with a bad buffer", rdReadWith(e, w1, &rdReader{wrGuest: e.g}, &in, bad, true), linuxerr.EFAULT)
		select {
		case <-ch3:
		default:
			t.Fatal("AbortRead did not wake the third waiting thread")
		}
		b3, _, err := rdRead(e, w3, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
		if err != nil {
			t.Fatalf("read of three: %v", err)
		}
		td3, ok := rdFirstTxn(b3)
		if !ok || string(wrAt(e.sm, wrSBase, td3.Buffer, 5)) != "three" {
			t.Fatalf("the third thread did not get three: %x", rdCodes(b3))
		}
	})
}

// TestReadEndWait checks that a thread which Flush woke is not in the waiting
// list after its read. The next call then goes to the other waiting thread.
func TestReadEndWait(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	var ch2 <-chan struct{}
	r := &rdReader{wrGuest: e.g, onBlock: func(C <-chan struct{}) error {
		// Flush wakes the reading thread. The second thread waits after the flush,
		// so the flush does not wake it.
		e.s.Flush()
		t2 := e.s.Thread(3)
		ch2 = t2.PrepareWait()
		return nil
	}}
	var in rdInstall
	b, _, err := rdRead(e, e.st, r, &in, 64<<10, false)
	if err != nil {
		t.Fatalf("read after Flush: %v", err)
	}
	rdWantCodes(t, "read after Flush", b, linux.BR_NOOP)
	if ch2 == nil {
		t.Fatal("the wait hook did not run")
	}
	rdCall(e, "call")
	select {
	case <-ch2:
	default:
		t.Fatal("the call did not go to the second waiting thread: the woken thread is still in the waiting list")
	}
}

// TestReadInstallInterrupt checks a failed install in a long queue of one-way
// calls, each with a file. An interrupted task ends the read after the first
// failure, and the read returns nil.
func TestReadInstallInterrupt(t *testing.T) {
	e := rdEnv(t, wrAcceptFDs, 1<<20)
	for range 1000 {
		td := e.tdFor(wrFD(3), []uint64{0})
		td.flags = linux.TF_ONE_WAY
		rdSendFDs(t, e, e.c, e.ct, wrTxn(uint32(linux.BC_TRANSACTION), td, 0))
	}
	e.g.intr = true
	in := rdInstall{fail: true}
	b, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true)
	if err != nil {
		t.Fatalf("read of a failed install with an interrupt: %v, want nil", err)
	}
	rdWantCodes(t, "read", b, linux.BR_NOOP)
	if len(in.calls) != 1 {
		t.Fatalf("install was called %d times, want once: the read went on after the failure", len(in.calls))
	}
	// Without the interrupt, the read goes on with the next call. The installs
	// succeed now, so the read takes the call and ends.
	e.g.intr = false
	in.fail = false
	if _, _, err := rdRead(e, e.st, &rdReader{wrGuest: e.g}, &in, 64<<10, true); err != nil {
		t.Fatalf("read without the interrupt: %v", err)
	}
	if len(in.calls) != 2 {
		t.Fatalf("install was called %d times, want 2", len(in.calls))
	}
}

// TestReadSenderChildPIDNS checks the sender PID in a child PID namespace. The
// server and the client are both in the child, so the PID is the ID in the child.
func TestReadSenderChildPIDNS(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	child := f.k.RootPIDNamespace().NewChild(f.sctx, f.k, f.creds.UserNamespace)
	srv := rdStartWorkerIn(t, f, f.creds, child)
	cli := rdStartWorkerIn(t, f, auth.NewUserCredentials(auth.KUID(1000), auth.KGID(1000), nil, nil, f.creds.UserNamespace), child)
	sfd, _ := rdServer(t, srv, dev, linux.O_RDWR, 0)
	cfd := cli.open(t, dev, linux.O_RDWR)
	if _, _, err := rdIoctl(t, cli, cfd, rdTxn(t, cli, uint32(linux.BC_TRANSACTION), []byte("pid"), nil, 0), 0); err != nil {
		t.Fatalf("client send: %v", err)
	}
	_, sout, err := rdIoctl(t, srv, sfd, nil, 64<<10)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	td, ok := rdFirstTxn(sout)
	if !ok {
		t.Fatalf("server read returned %#x, want a call", rdCodes(sout))
	}
	want := uint32(child.IDOfThreadGroup(cli.tg))
	if td.SenderPID != want {
		t.Fatalf("sender PID = %d, want %d: the ID of the client in the child namespace", td.SenderPID, want)
	}
	if td.SenderPID == uint32(cli.pid()) {
		t.Fatalf("sender PID %d is the root ID: the child namespace was not used", td.SenderPID)
	}
}

// rdStartWorkerIn starts a process with the credentials creds in the PID
// namespace pidns. It maps the scratch memory of the process.
func rdStartWorkerIn(t *testing.T, f *bdFixture, creds *auth.Credentials, pidns *kernel.PIDNamespace) *bdWorker {
	t.Helper()
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdTable := f.k.NewFDTable()
	f.mntns.IncRef()
	tg, _, err := f.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       f.mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         f.k.RootUTSNamespace(),
		IPCNamespace:         f.k.RootIPCNamespace(),
		PIDNamespace:         pidns,
		Origin:               kernel.OriginExec,
	})
	fdTable.DecRef(f.sctx)
	if err != nil {
		t.Fatalf("CreateProcess: %v", err)
	}
	f.plat.mu.Lock()
	pctx := f.plat.contexts[len(f.plat.contexts)-1]
	f.plat.mu.Unlock()
	w := &bdWorker{f: f, tg: tg, task: tg.Leader(), pctx: pctx}
	f.k.StartProcess(tg)
	w.initMemory(t)
	return w
}

// TestReadRemoveAnyThread checks that the undo of an install removes the
// descriptors in any thread group. The reader is not the opener of the device.
func TestReadRemoveAnyThread(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	sfd, _ := rdServer(t, f.a, dev, linux.O_RDWR, wrAcceptFDs)
	cli, cfd := rdClient(t, f, dev)
	num, _ := rdMakeFD(t, f, cli)
	cmd := rdTxn(t, cli, uint32(linux.BC_TRANSACTION), wrFD(uint32(num)), []uint64{0}, 0)
	if _, _, err := rdIoctl(t, cli, cfd, cmd, 0); err != nil {
		t.Fatalf("client send: %v", err)
	}
	// Worker b reads with a bad buffer. The copy fails after the install.
	bwr := encodeWriteRead(linux.BinderWriteRead{ReadSize: 64 << 10, ReadBuffer: 0x10})
	f.b.put(t, f.b.scratch+rdOffBWR, bwr[:])
	checkErr(t, "read of another thread group with a bad buffer", f.b.ioctl(sfd, linux.BINDER_WRITE_READ, f.b.scratch+rdOffBWR), linuxerr.EFAULT)
	var found bool
	f.b.run(func(task *kernel.Task) {
		for n := range int32(4) {
			if file := task.GetFile(n); file != nil {
				found = true
				file.DecRef(task)
			}
		}
	})
	if found {
		t.Fatal("the reader kept a descriptor that the failed copy should have removed")
	}
}

// rdWaitBlocked waits until the task sleeps in a blocking wait. It fails the
// test after ten seconds.
func rdWaitBlocked(t *testing.T, task *kernel.Task) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for task.TaskGoroutineState() != kernel.TaskGoroutineBlockedInterruptible {
		if time.Now().After(deadline) {
			t.Fatal("the task did not block in the read")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestReadWakeWithoutItem checks a wake that brings no item. A death wakes the
// reading thread, and a second thread takes the death first. The reading thread
// then waits again, so it does not end its read at 76 bytes left.
func TestReadWakeWithoutItem(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	// The client holds a reference to the manager and asks for its death.
	rdWrite(t, e, e.c, e.ct, append(
		wrCmd(linux.BC_ACQUIRE, wrLE32(0)),
		wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...))...,
	))
	a := e.c.Thread(3)
	b := e.c.Thread(4)
	var stolen []byte
	var stolenErr error
	blocks := 0
	r := &rdReader{wrGuest: e.g, onBlock: func(C <-chan struct{}) error {
		blocks++
		if blocks == 1 {
			// The manager dies, and its death wakes a. Then b takes the death.
			e.s.Close()
			stolen, _, stolenErr = rdRead(e, b, &rdReader{wrGuest: e.g}, &rdInstall{}, 64<<10, true)
			return nil
		}
		// Clearing death 77 and then finishing it queues its complete, which wakes a.
		rdWrite(t, e, e.c, e.ct, wrCmd(linux.BC_CLEAR_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...)))
		rdWrite(t, e, e.c, e.ct, wrCmd(linux.BC_DEAD_BINDER_DONE, wrLE64(77)))
		return nil
	}}
	var in rdInstall
	got, _, err := rdRead(e, a, r, &in, 4+76, false)
	if err != nil {
		t.Fatalf("read of a: %v", err)
	}
	if stolenErr != nil {
		t.Fatalf("read of b: %v", stolenErr)
	}
	rdWantCodes(t, "read of b", stolen, linux.BR_NOOP, linux.BR_DEAD_BINDER)
	rdWantCodes(t, "read of a after the wake without an item", got, linux.BR_NOOP, linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
	if blocks != 2 {
		t.Fatalf("the read waited %d times, want 2", blocks)
	}
}

// TestReadStaleWork checks a thread whose work flag is stale. A looper gets a
// death in its own queue, and a release removes that death from the queue. The
// flag stays set, so the first pass finds nothing. At 76 bytes left the read
// must wait again, and not end.
func TestReadStaleWork(t *testing.T) {
	e := rdEnv(t, 0, wrSpace)
	ct := e.ct
	rdWrite(t, e, e.c, ct, append(wrCmd(linux.BC_ENTER_LOOPER, nil), wrCmd(linux.BC_ACQUIRE, wrLE32(0))...))
	e.s.Close()
	// The manager is dead, so the death of the reference is queued in the thread.
	rdWrite(t, e, e.c, ct, wrCmd(linux.BC_REQUEST_DEATH_NOTIFICATION, append(wrLE32(0), wrLE64(77)...)))
	// The release removes the death from the queue, and the flag stays set.
	rdWrite(t, e, e.c, ct, wrCmd(linux.BC_RELEASE, wrLE32(0)))
	blocks := 0
	r := &rdReader{wrGuest: e.g, onBlock: func(C <-chan struct{}) error {
		blocks++
		// A call to the dead manager queues a return error in the thread, which wakes it.
		ct.Transact(&bcore.TxnInput{Code: 1, Flags: linux.TF_ONE_WAY})
		return nil
	}}
	var in rdInstall
	got, _, err := rdRead(e, ct, r, &in, 4+76, false)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	rdWantCodes(t, "read", got, linux.BR_NOOP, linux.BR_DEAD_REPLY)
	if blocks != 1 {
		t.Fatalf("the read waited %d times, want 1", blocks)
	}
}
