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

//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// setUIDs changes the real, effective, and saved UID of every thread.
func setUIDs(uid int) syscall.Errno {
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return errOf(err)
	}
	return 0
}

// setEUID changes the effective UID of every thread. The saved UID stays, so
// the process can return to UID 0.
func setEUID(uid int) syscall.Errno {
	if err := syscall.Setresuid(-1, uid, -1); err != nil {
		return errOf(err)
	}
	return 0
}

// cloexec reports whether the close-on-exec flag of fd is set.
func cloexec(fd int) bool {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	return errno == 0 && flags&syscall.FD_CLOEXEC != 0
}

// handleCmd returns a command with one handle, such as BC_ACQUIRE.
func handleCmd(code, handle uint32) []byte {
	return putU32(putU32(nil, code), handle)
}

// clientNodePtr and clientNodeCookie name the binder object that the client of
// a refcount case sends.
const (
	clientNodePtr    = 0x7000
	clientNodeCookie = 0x8000
)

// doneCmd returns a *_DONE command for the binder object of the client.
func doneCmd(code uint32) []byte {
	return putU64(putU64(putU32(nil, code), clientNodePtr), clientNodeCookie)
}

// openAt opens the device at path and runs BINDER_VERSION on the same thread.
func (e *env) openAt(path string) *dev {
	d, err := openDev(path, false)
	if err != 0 {
		e.report(err)
		os.Exit(1)
	}
	if _, verr := d.version(); verr != 0 {
		e.report(verr)
		os.Exit(1)
	}
	return d
}

// writeReadNow runs one write and one read on a device in nonblocking mode.
// It prints the codes of the read, or the errno.
func (e *env) writeReadNow(d *dev, cmd, buf []byte) {
	wc, rc, err := d.writeRead(cmd, buf, 0)
	if err != 0 {
		e.report(err)
		return
	}
	e.checkShort(wc, len(cmd))
	e.out("%s", d.describeAll(decodeRead(buf, rc)))
}

// codeList returns the names of the return codes of a read, without payloads.
func codeList(rets []ret) string {
	if len(rets) == 0 {
		return "none"
	}
	names := make([]string, 0, len(rets))
	for _, r := range rets {
		names = append(names, r.name)
	}
	return strings.Join(names, " ")
}

// replyTD returns the transaction data of the first BR_REPLY of a read.
func replyTD(rets []ret) (BinderTransactionData, bool) {
	for _, r := range rets {
		if r.code == BR_REPLY {
			return r.td, true
		}
	}
	return BinderTransactionData{}, false
}

// serveWith answers the next call with the object obj, if a call came.
func serveWith(e *env, d *dev, obj []byte) {
	if serveCall(e, d) == nil {
		return
	}
	replyObj(e, d, obj, u64s(0))
}

// caseSenderIDS reads one call and prints the sender EUID and whether the
// sender PID is the PID that the client sent.
func caseSenderIDS(e *env) {
	d := e.serverUp()
	pid, ok := e.recvU32()
	if !ok {
		e.out("pid missing")
		return
	}
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	td, ok := transaction(rets)
	if !ok {
		e.out("%s", d.describeAll(rets))
		return
	}
	e.out("euid=%d pid-match=%t", td.SenderEUID, td.SenderPID == pid)
	reply(e, d, nil)
	e.await()
}

// caseSenderIDC opens the device as root, sends its PID, changes to UID 1000,
// and then calls.
func caseSenderIDC(e *env) {
	d := e.clientUp()
	e.sendU32(uint32(os.Getpid()))
	e.check(setUIDs(1000))
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
}

// caseSenderIDLateC changes to UID 1000 before it opens the device.
func caseSenderIDLateC(e *env) {
	e.check(setUIDs(1000))
	d := e.clientUp()
	e.sendU32(uint32(os.Getpid()))
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
}

// refcountCall returns the call that carries one binder object of the client.
func refcountCall() []byte {
	return txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, clientNodePtr, clientNodeCookie), offs: u64s(0)})
}

// caseRefcountS reads the call and acquires the handle of the client node. It
// frees the buffer and replies. It releases the handle after the client's
// second signal.
func caseRefcountS(e *env) {
	d := e.serverUp()
	rets := serveCall(e, d)
	if rets == nil {
		return
	}
	e.out("%s", d.describeAll(rets))
	td, ok := transaction(rets)
	if !ok {
		return
	}
	h := firstFlat(d, td)
	e.sendChk(d, handleCmd(BC_ACQUIRE, uint32(h)))
	freeBuf(e, d, td.Buffer)
	reply(e, d, nil)
	e.await() // the client's second signal
	e.sendChk(d, handleCmd(BC_RELEASE, uint32(h)))
	e.signal() // released
	e.await()  // the client ended
}

// caseRefcountC sends a binder object and waits for the reply. It acks the node
// commands, and then reads the release of the handle. The commands of the node
// are delivered only after the reply, because the call is open until then.
func caseRefcountC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	rets, err := e.callAsync(d, refcountCall(), buf)
	e.codes(d, rets, err)
	if err != 0 {
		return
	}
	e.sendChk(d, doneCmd(BC_INCREFS_DONE))
	e.sendChk(d, doneCmd(BC_ACQUIRE_DONE))
	e.signal() // acks sent
	e.await()  // the server released the handle
	e.readNB(d, buf)
}

// caseRefcountNoackC waits for the reply. It reads before and after its acks,
// and the server releases the handle before the acks.
func caseRefcountNoackC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	rets, err := e.callAsync(d, refcountCall(), buf)
	e.codes(d, rets, err)
	if err != 0 {
		return
	}
	e.signal() // the call is answered, no acks yet
	e.await()  // the server released the handle
	e.readNB(d, buf)
	e.sendChk(d, doneCmd(BC_INCREFS_DONE))
	e.sendChk(d, doneCmd(BC_ACQUIRE_DONE))
	e.readNB(d, buf)
}

// caseWeakHandleS calls through a handle that has only a weak count.
func caseWeakHandleS(e *env) {
	d := e.serverUp()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	td, ok := transaction(rets)
	if !ok {
		return
	}
	h := firstFlat(d, td)
	crets, cerr := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, target: uint32(h), code: 9, data: []byte("weak")}), newBuf(256))
	e.codesExt(d, crets, cerr)
	reply(e, d, nil)
	e.await()
}

// caseWeakHandleC sends a weak binder object to the manager.
func caseWeakHandleC(e *env) {
	d := e.clientUp()
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_WEAK_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
}

// caseRegisterS sends a looper command with and without a spawn request.
func caseRegisterS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.setNonblockChk(d, true)
	buf := newBuf(256)
	e.writeReadNow(d, putU32(nil, BC_REGISTER_LOOPER), buf) // no request
	e.check(d.setMaxThreads(1))
	e.signal() // the spawn request is set
	e.await()  // the client sent a one-way call
	e.readNow(d, buf)
	e.signal() // the read is done
	e.writeReadNow(d, putU32(nil, BC_REGISTER_LOOPER), buf)
	e.writeReadNow(d, putU32(nil, BC_EXIT_LOOPER), buf)
	e.setNonblockChk(d, false)
	e.await()
}

// caseRegisterC sends one one-way call after the spawn request.
func caseRegisterC(e *env) {
	d := e.clientUp()
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("reg")}))
	e.signal() // the call is sent
	e.await()  // the server read the call
}

// caseTwoReadersS lets two threads serve one call each. Each thread ends after
// its call, so the two calls go to two different threads.
func caseTwoReadersS(e *env) {
	d := e.serverUp()
	var served [2]uint32
	var threads []chan struct{}
	for i := range served {
		threads = append(threads, e.thread(func() {
			if _, err := d.version(); err != 0 { // the thread's first ioctl
				e.report(err)
				return
			}
			for {
				rets, err := d.read(newBuf(256))
				if err != 0 {
					e.report(err)
					return
				}
				td, ok := transaction(rets)
				if !ok {
					continue
				}
				served[i] = td.Code
				reply(e, d, nil)
				return
			}
		}))
	}
	for _, t := range threads {
		e.join(t)
	}
	lo, hi := served[0], served[1]
	if lo > hi {
		lo, hi = hi, lo
	}
	e.out("served codes=%d,%d", lo, hi)
	e.out("distinct-threads=%t", served[0] != 0 && served[1] != 0)
	e.await()
}

// caseTwoReadersC sends two calls, one after the other.
func caseTwoReadersC(e *env) {
	d := e.clientUp()
	for i := 1; i <= 2; i++ {
		rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i), data: []byte("two")}), newBuf(256))
		e.codes(d, rets, err)
	}
}

// caseClientDiesS reads a call that carries a binder object of the client. It
// asks for a death notice of that object, and it replies after the client
// exited. The notice is the visible effect of the exit.
func caseClientDiesS(e *env) {
	d := e.serverUp()
	rets := serveCall(e, d) // waits until the client sent its call
	if rets == nil {
		return
	}
	e.out("%s", d.describeAll(rets))
	td, _ := transaction(rets)
	h := firstFlat(d, td)
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, uint32(h), 0x9100))
	e.signal() // the notice is requested
	e.await()  // the client exited
	reply(e, d, nil)
	if r, ok := waitDeathNotice(e, d); ok {
		e.out("%s", d.describe(r))
	}
	e.sendChk(d, putU64(putU32(nil, BC_DEAD_BINDER_DONE), 0x9100))
}

// caseClientDiesC sends a call with a binder object, waits until the server
// asked for a death notice, and exits.
func caseClientDiesC(e *env) {
	d := e.clientUp()
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)}))
	e.signal() // the call is sent
	e.await()  // the server requested a death notice
	os.Exit(0)
}

// caseDeathCancelC reads a death notice, clears it, and then acknowledges it.
func caseDeathCancelC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	h, ok := getRef(e, d)
	if !ok {
		e.readNB(d, buf)
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	e.signal()
	r, ok := waitDeathNotice(e, d)
	if !ok {
		e.out("no death notice")
		return
	}
	e.out("%s", d.describe(r))
	e.sendChk(d, refCmd(BC_CLEAR_DEATH_NOTIFICATION, h, 0x9000))
	e.readNB(d, buf)
	e.sendChk(d, putU64(putU32(nil, BC_DEAD_BINDER_DONE), 0x9000))
	e.readNB(d, buf)
}

// caseCallDeadC waits for the death notice of a node, and then calls the node
// with a synchronous call and a one-way call.
func caseCallDeadC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	h, ok := getRef(e, d)
	if !ok {
		e.readNB(d, buf)
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	e.signal() // the server exits
	r, ok := waitDeathNotice(e, d)
	if !ok {
		e.out("no death notice")
		return
	}
	e.out("%s", d.describe(r))
	e.sendChk(d, putU64(putU32(nil, BC_DEAD_BINDER_DONE), 0x9000))
	rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, target: h, code: 9, data: []byte("sync")}), buf)
	e.codesExt(d, rets, err)
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, target: h, code: 9, flags: TF_ONE_WAY, data: []byte("oneway")}))
	e.readNB(d, buf)
	e.extLine(d)
}

// caseNospaceS maps 16 KiB and never reads the calls.
func caseNospaceS(e *env) {
	d := e.open(false)
	e.check(d.mmap(16<<10, syscall.PROT_READ))
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.signal()
	e.await()
}

// caseNospaceC sends one call larger than the map, then one-way calls of 1 KiB
// until one of them fails.
func caseNospaceC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: make([]byte, 32<<10)}), buf)
	e.codesExt(d, rets, err)
	first := 0
	for i := 1; i <= 16 && first == 0; i++ {
		cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i), flags: TF_ONE_WAY, data: make([]byte, 1024)})
		rets, err := e.exchange(d, cmd, buf)
		if err != 0 || hasCode(rets, BR_FAILED_REPLY) {
			e.codesExt(d, rets, err)
			first = i
		}
	}
	if first == 0 {
		e.out("oneway first-failing=none")
		return
	}
	e.out("oneway first-failing=%d", first)
}

// caseFreeMergeS holds eight calls of 1 KiB, one on each of eight threads,
// frees them in the order 2 4 6 8 1 3 5 7, and then reads one call of 120 KiB.
// A thread that holds a call gets no other call, so each call needs a thread.
// A one-way call cannot fill the map, because the driver delivers one-way calls
// to a node one at a time.
func caseFreeMergeS(e *env) {
	d := e.serverUp()
	var bufs [8]uint64
	var ready sync.WaitGroup
	release := make(chan struct{})
	var threads []chan struct{}
	for i := range bufs {
		ready.Add(1)
		threads = append(threads, e.thread(func() {
			if _, err := d.version(); err != 0 { // the thread's first ioctl
				e.report(err)
				ready.Done()
				return
			}
			for {
				rets, err := d.read(newBuf(256))
				if err != 0 {
					e.report(err)
					ready.Done()
					return
				}
				if td, ok := transaction(rets); ok {
					bufs[i] = td.Buffer
					break
				}
			}
			ready.Done()
			<-release
			reply(e, d, nil)
		}))
	}
	ready.Wait()
	e.out("queued=%d", len(bufs))
	for _, i := range []int{1, 3, 5, 7, 0, 2, 4, 6} {
		freeBuf(e, d, bufs[i])
	}
	e.signal() // the buffers are freed
	close(release)
	for _, t := range threads {
		e.join(t)
	}
	rets, err := d.read(newBuf(4096))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", codeList(rets))
	reply(e, d, nil)
	e.await()
}

// caseFreeMergeC makes eight sync calls from eight threads, waits for the frees,
// and then makes one call of 120 KiB.
func caseFreeMergeC(e *env) {
	d := e.clientUp()
	var small []chan struct{}
	for i := 1; i <= 8; i++ {
		small = append(small, e.thread(func() {
			if _, err := d.version(); err != 0 { // the thread's first ioctl
				e.report(err)
				return
			}
			if _, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i), data: make([]byte, 1024)}), newBuf(256)); err != 0 {
				e.report(err)
			}
		}))
	}
	e.await() // the server freed the buffers
	rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 9, data: make([]byte, 120<<10)}), newBuf(256))
	e.codes(d, rets, err)
	for _, t := range small {
		e.join(t)
	}
}

// caseReplyFDS replies with a descriptor to each of two calls. Each read prints
// its codes, and the loop reads again until a read has a call.
func caseReplyFDS(e *env) {
	d := e.serverUp()
	for range 2 {
		for {
			rets, err := d.read(newBuf(256))
			if err != 0 {
				e.report(err)
				return
			}
			if pureNoop(rets) {
				continue
			}
			e.out("%s", d.describeAll(rets))
			if _, ok := transaction(rets); ok {
				break
			}
		}
		var p [2]int
		if err := syscall.Pipe(p[:]); err != nil {
			fatal("pipe: %v", err)
		}
		e.pipeWrite(p[1], []byte("reply"))
		replyObj(e, d, fdObj(uint32(p[0])), u64s(0))
		_ = syscall.Close(p[0])
		_ = syscall.Close(p[1])
	}
	e.await()
}

// caseReplyFDC calls twice, without and then with TF_ACCEPT_FDS. It reads the
// descriptor of each reply that carries one.
func caseReplyFDC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	for i, flags := range []uint32{0, TF_ACCEPT_FDS} {
		rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i + 1), flags: flags, data: []byte("fd?")}), buf)
		e.codes(d, rets, err)
		if err != 0 {
			continue
		}
		td, ok := replyTD(rets)
		if !ok {
			continue
		}
		data, ok := d.bytesAt(td.Buffer, 12)
		if !ok {
			continue
		}
		fd := int(binary.LittleEndian.Uint32(data[8:12]))
		p := make([]byte, 5)
		n, rerr := syscall.Read(fd, p)
		if rerr != nil {
			e.report(errOf(rerr))
		} else {
			e.out("reply-fd data=%x", p[:n])
		}
		_ = syscall.Close(fd)
	}
}

// caseFDNodeS gives the client a node that accepts descriptors and a node
// that does not. It reads the call to each node.
func caseFDNodeS(e *env) {
	d := e.serverUp()
	serveWith(e, d, flatObj(BINDER_TYPE_BINDER, FLAT_BINDER_FLAG_ACCEPTS_FDS, 0x5100, 0x6100))
	serveWith(e, d, flatObj(BINDER_TYPE_BINDER, 0, 0x5200, 0x6200))
	if rets := serveCall(e, d); rets != nil {
		e.out("%s", d.describeAll(rets))
		reply(e, d, nil)
	}
	serveCall(e, d)
	e.await()
}

// caseFDNodeC sends a descriptor to each node that the server gave.
func caseFDNodeC(e *env) {
	d := e.clientUp()
	hA, _ := getRef(e, d)
	hB, _ := getRef(e, d)
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		fatal("pipe: %v", err)
	}
	rets, err := e.callAsync(d, txnCmd(txn{cmd: BC_TRANSACTION, target: hA, code: 7, data: fdObj(uint32(p[0])), offs: u64s(0)}), newBuf(256))
	e.codes(d, rets, err)
	rets, err = e.callAsync(d, txnCmd(txn{cmd: BC_TRANSACTION, target: hB, code: 7, data: fdObj(uint32(p[0])), offs: u64s(0)}), newBuf(256))
	e.codesExt(d, rets, err)
	_ = syscall.Close(p[0])
	_ = syscall.Close(p[1])
}

// caseForkShareS reads the call of the forked child. It prints the sender EUID
// and whether the sender PID is the PID of the opener.
func caseForkShareS(e *env) {
	d := e.serverUp()
	pid, ok := e.recvU32()
	if !ok {
		e.out("pid missing")
		return
	}
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	td, ok := transaction(rets)
	if !ok {
		e.out("%s", d.describeAll(rets))
		return
	}
	e.out("euid=%d pid-match=%t", td.SenderEUID, td.SenderPID == pid)
	reply(e, d, nil)
	e.await()
}

// caseForkShareC starts a child with a copy of the device descriptor. The
// child prints plain lines, and this role prints each line again.
func caseForkShareC(e *env) {
	d := e.clientUp()
	e.sendU32(uint32(os.Getpid()))
	fd, err := syscall.Dup(d.fd)
	if err != nil {
		fatal("dup: %v", err)
	}
	f := os.NewFile(uintptr(fd), "binder-device")
	var out bytes.Buffer
	cmd := exec.Command("/proc/self/exe", "-role", "forkchild")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fatal("start child: %v", err)
	}
	_ = f.Close()
	if err := cmd.Wait(); err != nil {
		e.out("child status=%d", exitCode(cmd))
	}
	for line := range strings.SplitSeq(strings.TrimRight(out.String(), "\n"), "\n") {
		if line != "" {
			e.out("%s", line)
		}
	}
}

// caseDupFlushS blocks a read on one thread, closes a duplicate of the
// descriptor on the main thread, and prints the result of the read.
func caseDupFlushS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	dup, err := syscall.Dup(d.fd)
	if err != nil {
		fatal("dup: %v", err)
	}
	var rets []ret
	var rerr syscall.Errno
	t := e.thread(func() {
		if _, err := d.version(); err != 0 { // the thread's first ioctl
			rerr = err
			return
		}
		rets, rerr = d.read(newBuf(256))
	})
	time.Sleep(200 * time.Millisecond)
	_ = syscall.Close(dup)
	if !e.join(t) {
		return
	}
	if rerr != 0 {
		e.report(rerr)
		return
	}
	e.out("%s", d.describeAll(rets))
}

// caseSignalS sends SIGUSR1 to a thread that is blocked in a read. The read
// uses the raw variant, so a signal shows as an error. The server prints
// whether the read returned or was restarted. Then the client's one-way call
// ends a restarted read, and the server prints its codes.
func caseSignalS(e *env) {
	d := e.serverUp()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	defer signal.Stop(ch)
	var tid int
	var rets []ret
	var rerr syscall.Errno
	ready := make(chan struct{})
	done := e.thread(func() {
		tid = syscall.Gettid()
		if _, err := d.version(); err != 0 { // the thread's first ioctl
			rerr = err
			close(ready)
			return
		}
		close(ready)
		rets, rerr = d.readRaw(newBuf(256))
	})
	waitOrExit(e, ready)
	time.Sleep(200 * time.Millisecond) // the thread enters its read
	if _, _, errno := syscall.Syscall(syscall.SYS_TGKILL, uintptr(os.Getpid()), uintptr(tid), uintptr(syscall.SIGUSR1)); errno != 0 {
		e.report(errno)
	}
	waitOrExit(e, ch)
	returned := false
	select {
	case <-done:
		returned = true
		e.out("signal errno=%s", errnoName(rerr))
	case <-time.After(time.Second):
		e.out("signal restarted")
	}
	e.signal() // the client sends its one-way call after this
	if returned {
		now, err := d.read(newBuf(256))
		e.codes(d, now, err)
		return
	}
	if e.join(done) {
		e.codes(d, rets, rerr)
	}
}

// caseSignalC sends a one-way call after the server prints its signal line.
func caseSignalC(e *env) {
	d := e.clientUp()
	e.await() // the server printed its signal line
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("signal")}))
}

// caseFreezePendingS reads the call that was pending when the server froze.
func caseFreezePendingS(e *env) {
	d := e.serverUp()
	e.await() // the client sent its first call
	e.await() // the client froze the server and verified it
	e.setNonblockChk(d, true)
	e.readNow(d, newBuf(256))
	e.setNonblockChk(d, false)
	reply(e, d, nil)
	e.signal()
	e.await()
}

// caseFreezePendingC freezes the server while a call is pending, and then
// makes a second call.
func caseFreezePendingC(e *env) {
	d := e.clientUp()
	pid := uint32(e.peer)
	e.sendChk(d, call16())
	e.signal() // the first call is sent
	e.report(d.freeze(pid, 1))
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: []byte("second")}))
	e.readNB(d, newBuf(256))
	info, ierr := d.frozenInfo(pid)
	if ierr != 0 {
		e.report(ierr)
	} else {
		e.out("frozen sync-recv=%d async-recv=%d", info.SyncRecv, info.AsyncRecv)
	}
	e.signal() // the checks are done
	e.check(d.freeze(pid, 0))
	e.await() // the server read the first call
}

// caseFreezeOnewayS reads the one-way call after the client unfroze the server.
func caseFreezeOnewayS(e *env) {
	d := e.serverUp()
	e.await() // the client unfroze the server
	e.setNonblockChk(d, true)
	e.readNow(d, newBuf(256))
	e.setNonblockChk(d, false)
	e.signal()
	e.await()
}

// caseFreezeOnewayC sends a one-way call to the frozen server and unfreezes it.
func caseFreezeOnewayC(e *env) {
	d := e.clientUp()
	pid := uint32(e.peer)
	e.report(d.freeze(pid, 1))
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("oneway")}))
	e.readNB(d, newBuf(256))
	info, ierr := d.frozenInfo(pid)
	if ierr != 0 {
		e.report(ierr)
	} else {
		e.out("frozen sync-recv=%d async-recv=%d", info.SyncRecv, info.AsyncRecv)
	}
	e.check(d.freeze(pid, 0))
	e.signal() // unfrozen
	e.await()  // the server read the call
}

// caseMgrUIDS sets the manager, answers one call that gives the client a
// reference to the manager node, and exits. The exit releases the manager.
func caseMgrUIDS(e *env) {
	d := e.serverUp()
	serveRef(e, d)
	os.Exit(0)
}

// caseMgrUIDC holds a reference to the manager node and waits for its death
// notice. The notice comes after the driver has cleared the manager, so the
// result of the next attempts does not depend on timing. It prints only that
// the manager is gone. Then it sets the manager as UID 1000, and then as UID 0.
func caseMgrUIDC(e *env) {
	d := e.clientUp()
	h, ok := getRef(e, d)
	if !ok {
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	if _, ok := waitDeathNotice(e, d); !ok {
		e.out("no death notice")
		return
	}
	e.sendChk(d, putU64(putU32(nil, BC_DEAD_BINDER_DONE), 0x9000))
	e.out("manager gone")
	e.check(setEUID(1000))
	e.report(d.setMgrExt(0, 0x5000, 0x6000))
	e.check(setEUID(0))
	e.report(d.setMgrExt(0, 0x5000, 0x6000))
}

// waitDeathNotice reads, and blocks, until a read has the return code
// BR_DEAD_BINDER. It prints nothing except the errno of a failed read. It gives
// up after eight reads.
func waitDeathNotice(e *env, d *dev) (ret, bool) {
	buf := newBuf(256)
	for range 8 {
		rets, err := d.read(buf)
		if err != 0 {
			e.report(err)
			return ret{}, false
		}
		for _, r := range rets {
			if r.code == BR_DEAD_BINDER {
				return r, true
			}
		}
	}
	return ret{}, false
}

// caseTwoDevicesS uses two devices in one process. It reads the call that
// the client sent to the first device, and verifies that the second one sees
// nothing.
func caseTwoDevicesS(e *env) {
	dA := e.open(false)
	e.mapBuffer(dA)
	e.check(dA.setMgrExt(0, 0x5000, 0x6000))
	dB := e.openAt(e.path + "-b")
	e.mapBuffer(dB)
	e.check(dB.setMgrExt(0, 0x5100, 0x6100))
	e.signal() // both managers are set
	e.await()  // the client sent its call to the first device
	buf := newBuf(256)
	e.setNonblockChk(dA, true)
	rets, err := dA.read(buf)
	e.setNonblockChk(dA, false)
	if err != 0 {
		e.report(err)
	} else {
		e.out("%s", dA.describeAll(rets))
		reply(e, dA, nil)
	}
	e.setNonblockChk(dB, true)
	e.readNow(dB, buf)
	e.setNonblockChk(dB, false)
	e.await()
}

// caseTwoDevicesC sends one call to the first device and reads the reply.
func caseTwoDevicesC(e *env) {
	dA := e.clientUp()
	e.sendChk(dA, call16())
	e.signal() // the call is sent
	buf := newBuf(256)
	rets, err := dA.read(buf)
	if err == 0 {
		rets, err = readReply(dA, rets, buf)
	}
	e.codes(dA, rets, err)
}
