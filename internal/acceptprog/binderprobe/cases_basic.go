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
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// caseVersionC runs BINDER_VERSION as the first ioctl of the thread.
func caseVersionC(e *env) {
	d := e.openRaw(false)
	v, err := d.version()
	if err != 0 {
		e.report(err)
		return
	}
	e.out("version=%d", v)
}

// caseMmapWriteC maps the device with PROT_WRITE. It expects EPERM.
func caseMmapWriteC(e *env) {
	d := e.open(false)
	e.report(d.mmap(128<<10, syscall.PROT_READ|syscall.PROT_WRITE))
}

// caseMmapTwiceC maps the device twice. It expects EBUSY on the second map.
func caseMmapTwiceC(e *env) {
	d := e.open(false)
	e.check(d.mmap(128<<10, syscall.PROT_READ))
	e.report(d.mmap(128<<10, syscall.PROT_READ))
}

// caseManagerTwiceS sets the manager first. The client tries the second time.
func caseManagerTwiceS(e *env) {
	e.serverUp()
	e.await()
}

// caseManagerTwiceC sets the manager again. It expects EBUSY.
func caseManagerTwiceC(e *env) {
	d := e.clientUp()
	e.report(d.setMgrExt(0, 0x5000, 0x6000))
}

// caseManagerS sets the manager and prints the result.
func caseManagerS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	if err := d.setMgrExt(0, 0x5000, 0x6000); err != 0 {
		e.report(err)
	} else {
		e.out("manager ok")
	}
	e.await()
}

// caseCallS reads one call, prints it, and replies with 8 bytes.
func caseCallS(e *env) {
	d := e.serverUp()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	reply(e, d, []byte("reply-08"))
	e.await()
}

// caseCallC sends one call and prints the codes of its one read.
func caseCallC(e *env) {
	d := e.clientUp()
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
}

// caseCallSplitC sends the call in one write and reads the reply with a
// 4 KiB buffer, in a second ioctl. It reads again until the reply is there,
// because the server can reply after the first read.
func caseCallSplitC(e *env) {
	d := e.clientUp()
	e.sendChk(d, call16())
	rets, err := readReply(d, nil, newBuf(4096))
	e.codes(d, rets, err)
}

// caseOnewayS reads the three one-way calls in order and frees each buffer.
// It counts the calls, not the reads, and skips a read that has only BR_NOOP.
func caseOnewayS(e *env) {
	d := e.serverUp()
	buf := newBuf(256)
	for calls := 0; calls < 3; {
		rets, err := d.read(buf)
		if err != 0 {
			e.report(err)
			return
		}
		if pureNoop(rets) {
			continue
		}
		e.out("%s", d.describeAll(rets))
		if td, ok := transaction(rets); ok {
			freeBuf(e, d, td.Buffer)
			calls++
		}
	}
}

// caseOnewayC sends three one-way calls with codes 1, 2, and 3.
func caseOnewayC(e *env) {
	d := e.clientUp()
	for i := 1; i <= 3; i++ {
		data := []byte(fmt.Sprintf("ow-%d", i))
		e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i), flags: TF_ONE_WAY, data: data}))
	}
}

// caseBadHandleS keeps the manager alive.
func caseBadHandleS(e *env) {
	e.serverUp()
	e.await()
}

// caseBadHandleC calls handle 99 and prints the codes and the extended error.
func caseBadHandleC(e *env) {
	d := e.clientUp()
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, target: 99, code: 7, data: []byte("data")})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codesExt(d, rets, err)
}

// caseNoManagerS runs without a context manager.
func caseNoManagerS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.signal()
	e.await()
}

// caseNoManagerC calls handle 0 when no manager exists.
func caseNoManagerC(e *env) {
	d := e.clientUp()
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codesExt(d, rets, err)
}

// caseSendBinderS reads the object of the client and replies with no data.
func caseSendBinderS(e *env) {
	d := e.serverUp()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	reply(e, d, nil)
	e.await()
}

// caseSendBinderC sends a binder object. The node commands of the owner
// (BR_INCREFS and BR_ACQUIRE) come in the same read as the reply.
func caseSendBinderC(e *env) {
	d := e.clientUp()
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
}

// caseSendBackS reads the handle, then replies with the same handle.
func caseSendBackS(e *env) {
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
	replyObj(e, d, flatObj(BINDER_TYPE_HANDLE, 0, h, 0), u64s(0))
	e.await()
}

// caseSendBackC sends a binder object and prints the object of the reply.
func caseSendBackC(e *env) {
	d := e.clientUp()
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
}

// caseSendFdS receives a descriptor, reads 5 bytes from it, and closes it.
func caseSendFdS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(FLAT_BINDER_FLAG_ACCEPTS_FDS, 0x5000, 0x6000))
	e.signal()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	if td, ok := transaction(rets); ok {
		if data, ok := d.bytesAt(td.Buffer, 12); ok {
			fd := int(binary.LittleEndian.Uint32(data[8:12]))
			e.out("fd-cloexec=%s", yesNo(cloexec(fd)))
			p := make([]byte, 5)
			n, rerr := syscall.Read(fd, p)
			if rerr != nil {
				e.report(errOf(rerr))
			} else {
				e.out("fd-data=%x", p[:n])
			}
			_ = syscall.Close(fd)
		}
	}
	reply(e, d, nil)
	e.await()
}

// caseSendFdC sends the read end of a pipe that already holds "hello".
func caseSendFdC(e *env) {
	d := e.clientUp()
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		fatal("pipe: %v", err)
	}
	e.pipeWrite(p[1], []byte("hello"))
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: fdObj(uint32(p[0])), offs: u64s(0)})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
	_ = syscall.Close(p[0])
	_ = syscall.Close(p[1])
}

// caseSendFdRefusedS sets the manager without the descriptor flag. It answers
// a call only if one came.
func caseSendFdRefusedS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgr())
	e.signal()
	if rets := serveCall(e, d); rets != nil {
		reply(e, d, nil)
	}
	e.await()
}

// caseSendFdRefusedC sends a descriptor to the manager that refuses them.
func caseSendFdRefusedC(e *env) {
	d := e.clientUp()
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		fatal("pipe: %v", err)
	}
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: fdObj(uint32(p[0])), offs: u64s(0)})
	rets, err := e.callAsync(d, cmd, newBuf(256))
	e.codesExt(d, rets, err)
	_ = syscall.Close(p[0])
	_ = syscall.Close(p[1])
}

// caseSGS verifies the parent and the child of a scatter-gather transaction.
func caseSGS(e *env) {
	d := e.serverUp()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	td, ok := transaction(rets)
	if ok {
		if data, ok := d.bytesAt(td.Buffer, 88); ok {
			le := binary.LittleEndian
			// The parent buffer address is at object offset 8, and the child
			// buffer address is at object offset 48 plus 8.
			pb, pIn := d.bytesAt(le.Uint64(data[16:24]), 24)
			pOK := pIn && string(pb[0:16]) == string(patternBytes(0xa0, 16))
			var cb []byte
			cIn, ptrIn := false, false
			if pIn {
				// The pointer at parent offset 16 is the child address.
				cAddr := le.Uint64(pb[16:24])
				_, ptrIn = d.bytesAt(cAddr, 8)
				cb, cIn = d.bytesAt(cAddr, 8)
			}
			cOK := cIn && string(cb) == string(patternBytes(0xc0, 8))
			e.out("sg parent-in-map=%v parent-bytes=%v child-ptr-in-map=%v child-in-map=%v child-bytes=%v",
				pIn, pOK, ptrIn, cIn, cOK)
			// The child object field, the pointer that the driver wrote into the
			// parent, and the layout offsets of the scatter-gather copies.
			parentBuf := le.Uint64(data[16:24])
			childBuf := le.Uint64(data[56:64])
			var fixup uint64
			if pIn {
				fixup = le.Uint64(pb[16:24])
			}
			e.out("sg child-field-eq-parent-ptr=%t child-minus-parent=%d parent-minus-offsets-end=%d",
				childBuf == fixup, int64(fixup-parentBuf), int64(parentBuf-(td.Offsets+td.OffsetsSize)))
		}
	}
	reply(e, d, nil)
	e.await()
}

// caseSGC sends 8 bytes of data, a parent buffer of 24 bytes, and a child
// buffer of 8 bytes whose pointer is written into the parent at offset 16.
func caseSGC(e *env) {
	d := e.clientUp()
	pb := newBuf(24)
	copy(pb, patternBytes(0xa0, 24))
	cb := newBuf(8)
	copy(cb, patternBytes(0xc0, 8))
	data := make([]byte, 88)
	copy(data[0:8], []byte("DATA0123"))
	copy(data[8:48], ptrObj(addrOf(pb), 24, 0, false))
	copy(data[48:88], ptrObj(addrOf(cb), 8, 16, true))
	cmd := txnCmd(txn{cmd: BC_TRANSACTION_SG, code: 7, data: data, offs: u64s(8, 48), sg: 32})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
}

// caseDeathS gives the client a handle, then exits after the client requests
// the notice.
func caseDeathS(e *env) {
	d := e.serverUp()
	serveRef(e, d)
	e.await()
	os.Exit(0)
}

// caseDeathC requests a notice for the server node, waits for the server to
// exit, and acknowledges the notice. Without a handle, it prints the first
// read of the notice and ends.
func caseDeathC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	h, ok := getRef(e, d)
	if !ok {
		e.readNB(d, buf)
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	e.signal()
	rets, err := d.read(buf)
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	e.sendChk(d, putU64(putU32(nil, BC_DEAD_BINDER_DONE), 0x9000))
	e.setNonblockChk(d, true)
	rets, err = d.read(buf)
	if err != 0 {
		e.report(err)
	} else {
		e.out("%s", d.describeAll(rets))
	}
}

// caseDeadReplyS exits after the client has queued a call.
func caseDeadReplyS(e *env) {
	e.serverUp()
	e.await()
	os.Exit(0)
}

// caseDeadReplyC sends a call, and the server exits after the call is sent.
// The read waits until the reply is BR_DEAD_REPLY, which is the visible effect.
func caseDeadReplyC(e *env) {
	d := e.clientUp()
	rets, err := e.callAsync(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: []byte("ping")}), newBuf(256))
	e.codes(d, rets, err)
}

// caseFreeWrongC frees an address that is not a buffer, then makes a call.
func caseFreeWrongC(e *env) {
	d := e.clientUp()
	e.sendChk(d, putU64(putU32(nil, BC_FREE_BUFFER), uint64(d.base)+0x40))
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
}

// readinessNames returns the names of the epoll bits that are set.
func readinessNames(v uint32) string {
	var names []string
	if v&syscall.EPOLLIN != 0 {
		names = append(names, "IN")
	}
	if v&syscall.EPOLLOUT != 0 {
		names = append(names, "OUT")
	}
	if v&syscall.EPOLLERR != 0 {
		names = append(names, "ERR")
	}
	if v&syscall.EPOLLHUP != 0 {
		names = append(names, "HUP")
	}
	if len(names) == 0 {
		return fmt.Sprintf("0x%x", v)
	}
	return strings.Join(names, "|")
}

// epollSetup creates an epoll set with the binder device and returns it.
func epollSetup(e *env, d *dev) int {
	ep, _, errno := syscall.Syscall(syscall.SYS_EPOLL_CREATE1, syscall.O_CLOEXEC, 0, 0)
	if errno != 0 {
		e.report(errno)
		os.Exit(1)
	}
	ev := syscall.EpollEvent{Events: syscall.EPOLLIN | syscall.EPOLLOUT, Fd: int32(d.fd)}
	_, _, errno = syscall.Syscall6(syscall.SYS_EPOLL_CTL, ep, syscall.EPOLL_CTL_ADD,
		uintptr(d.fd), uintptr(unsafe.Pointer(&ev)), 0, 0)
	if errno != 0 {
		e.report(errno)
		os.Exit(1)
	}
	return int(ep)
}

// epollReady returns the readiness of the first event with a zero timeout.
func epollReady(ep int) string {
	evs := make([]syscall.EpollEvent, 4)
	n, _, errno := syscall.Syscall6(syscall.SYS_EPOLL_PWAIT, uintptr(ep),
		uintptr(unsafe.Pointer(&evs[0])), uintptr(len(evs)), 0, 0, 0)
	if errno != 0 {
		return "errno=" + errnoName(errno)
	}
	if n == 0 {
		return "none"
	}
	return readinessNames(evs[0].Events)
}

// casePollS prints the readiness before and after the one-way call.
func casePollS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	ep := epollSetup(e, d)
	e.out("readiness=%s", epollReady(ep))
	e.signal()
	e.await() // the client sent its call
	e.out("readiness=%s", epollReady(ep))
	e.await()
}

// casePollC sends one one-way call and then tells the server.
func casePollC(e *env) {
	d := e.clientUp()
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("poll")}))
	e.signal()
}

// caseLooperS registers a looper and prints the first code of the next read.
func caseLooperS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.check(d.setMaxThreads(1))
	e.sendChk(d, putU32(nil, BC_ENTER_LOOPER))
	e.signal()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
}

// caseLooperC sends one one-way call to the looper.
func caseLooperC(e *env) {
	d := e.clientUp()
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("loop")}))
}

// caseFreezeS keeps the server alive while the client freezes it.
func caseFreezeS(e *env) {
	e.serverUp()
	e.await()
}

// caseFreezeC freezes the server, makes a call, reads the frozen info, and
// unfreezes the server.
func caseFreezeC(e *env) {
	d := e.clientUp()
	pid := uint32(e.peer)
	e.check(d.freeze(pid, 1))
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
	info, ierr := d.frozenInfo(pid)
	if ierr != 0 {
		e.report(ierr)
	} else {
		e.out("frozen sync-recv=%d async-recv=%d", info.SyncRecv, info.AsyncRecv)
	}
	e.check(d.freeze(pid, 0))
}

// caseNonblockC reads a device with no work and O_NONBLOCK. It expects EAGAIN.
func caseNonblockC(e *env) {
	d := e.open(true)
	_, _, err := d.writeRead(nil, newBuf(256), 0)
	e.report(err)
}

// caseFaultC passes a bad address to five ioctls and prints each errno.
func caseFaultC(e *env) {
	d := e.open(false)
	e.report(d.ioctlRaw(BINDER_VERSION, 1))
	e.report(d.ioctlRaw(BINDER_SET_MAX_THREADS, 1))
	e.report(d.ioctlRaw(BINDER_SET_CONTEXT_MGR_EXT, 1))
	e.report(d.ioctlRaw(BINDER_GET_FROZEN_INFO, 1))
	e.report(d.ioctlRaw(BINDER_GET_EXTENDED_ERROR, 1))
}
