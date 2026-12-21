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
	"sort"
	"strings"
	"syscall"
)

// caseOwnHandle0S makes the manager acquire its own handle 0.
func caseOwnHandle0S(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	cmd := putU32(putU32(nil, BC_ACQUIRE), 0)
	wc, _, err := d.writeRead(cmd, nil, 0)
	e.out("errno=%s write_consumed=%d", errnoName(err), wc)
}

// caseSmallReadS reads a queued call with three buffer sizes. It prints the
// read_consumed of each read as the kernel leaves it.
func caseSmallReadS(e *env) {
	d := e.serverUp()
	e.await() // the client sent its call
	for _, size := range []int{8, 79, 4096} {
		buf := newBuf(size)
		_, rc, err := d.writeRead(nil, buf, 0)
		if err != 0 {
			e.report(err)
			continue
		}
		e.out("read_consumed=%d %s", rc, d.describeAll(decodeRead(buf, rc)))
	}
}

// caseSmallReadC queues one one-way call and tells the server.
func caseSmallReadC(e *env) {
	d := e.clientUp()
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, flags: TF_ONE_WAY, data: []byte("small")}))
	e.signal()
}

// caseWriteErrorC sends a good command and an unknown code in one write.
func caseWriteErrorC(e *env) {
	d := e.open(false)
	buf := newBuf(256)
	cmd := putU32(putU32(nil, BC_ENTER_LOOPER), 0x0000ffff)
	wc, rc, err := d.writeRead(cmd, buf, 4)
	e.out("errno=%s write_consumed=%d read_consumed=%d", errnoName(err), wc, rc)
}

// caseBadOffsetsS answers any of the ten calls that the client gets accepted.
// No call is expected to be accepted.
func caseBadOffsetsS(e *env) {
	d := e.serverUp()
	for range 10 {
		if rets := serveCall(e, d); rets != nil {
			reply(e, d, nil)
		}
	}
}

// caseBadOffsetsC sends ten bad calls. After each one it prints the codes and
// the extended error.
func caseBadOffsetsC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	hd := flatObj(BINDER_TYPE_HANDLE, 0, 0, 0)
	misaligned := make([]byte, 32)
	copy(misaligned[2:], hd)
	past := make([]byte, 32)
	copy(past, hd)
	inside := make([]byte, 32)
	copy(inside[16:], hd)
	// The object at offset 0 is a valid binder. Offset 8 lies below its end.
	below := make([]byte, 48)
	copy(below, flatObj(BINDER_TYPE_BINDER, 0, 0x73682a85, 0))
	unknown := flatObj(0x12345678, 0, 0, 0)
	cmds := [][]byte{
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: misaligned, offs: u64s(2)}),
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: past, offs: u64s(64)}),
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: inside, offs: u64s(16)}),
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: below, offs: u64s(0, 8)}),
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: hd, offs: append(u64s(0), 0, 0, 0, 0)}),
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: unknown, offs: u64s(0)}),
		// A misaligned offset that is also past the data.
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: make([]byte, 32), offs: u64s(35)}),
		// An offset equal to the data size.
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: make([]byte, 32), offs: u64s(32)}),
		// Two offsets of 0, so the second object overlaps the first. The first
		// object is a valid binder, so the overlap is the only fault.
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7100, 0), offs: u64s(0, 0)}),
		// An offset of 16 in 8 bytes of data.
		txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: make([]byte, 8), offs: u64s(16)}),
	}
	for _, cmd := range cmds {
		rets, err := e.callAsync(d, cmd, buf)
		e.codesExt(d, rets, err)
	}
}

// caseDeathClearS gives the client a handle, then keeps the server alive until
// the client ends.
func caseDeathClearS(e *env) {
	d := e.serverUp()
	serveRef(e, d)
	e.await()
}

// caseDeathClearC requests a notice, clears it with a wrong cookie and then
// with the right cookie, and clears again. Without a handle, it prints the
// first read of the notice and ends.
func caseDeathClearC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	h, ok := getRef(e, d)
	if !ok {
		e.readNB(d, buf)
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	e.sendChk(d, refCmd(BC_CLEAR_DEATH_NOTIFICATION, h, 0x9001))
	e.readNB(d, buf)
	e.sendChk(d, refCmd(BC_CLEAR_DEATH_NOTIFICATION, h, 0x9000))
	e.readNow(d, buf)
	e.sendChk(d, refCmd(BC_CLEAR_DEATH_NOTIFICATION, h, 0x9000))
	e.readNB(d, buf)
}

// caseDeathLateS gives the client a handle, then exits once the client holds
// it.
func caseDeathLateS(e *env) {
	d := e.serverUp()
	serveRef(e, d)
	e.await() // the client holds a reference to the server node
	os.Exit(0)
}

// caseDeathLateC requests a death notice after the server exited, and prints
// the notice, which is the visible effect of the exit. Without a handle, it
// prints the first read of the notice and ends.
func caseDeathLateC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	h, ok := getRef(e, d)
	e.signal()
	e.await() // the server exited
	if !ok {
		e.readNB(d, buf)
		return
	}
	e.sendChk(d, refCmd(BC_REQUEST_DEATH_NOTIFICATION, h, 0x9000))
	r, ok := waitDeathNotice(e, d)
	if !ok {
		e.out("no death notice")
		return
	}
	e.out("%s", d.describe(r))
}

// caseNestedS reads the outer call, calls the client back, and replies.
func caseNestedS(e *env) {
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
	cb := txnCmd(txn{cmd: BC_TRANSACTION, target: uint32(h), code: 9, data: []byte("cb")})
	rets2, err := e.exchange(d, cb, newBuf(256))
	e.codes(d, rets2, err)
	reply(e, d, []byte("outer!"))
	e.signal()
	e.await()
}

// caseNestedC sends a binder object, answers the callback, and reads the reply.
func caseNestedC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)})
	wc, rc, err := d.writeRead(cmd, buf, 0)
	if err != 0 {
		e.report(err)
		return
	}
	e.checkShort(wc, len(cmd))
	// The server can send the callback after this read. So the client reads
	// again until the callback is in the codes.
	all := decodeRead(buf, rc)
	for !hasCode(all, BR_TRANSACTION) {
		more, err := d.read(buf)
		if err != 0 {
			e.report(err)
			return
		}
		all = append(all, more...)
	}
	e.out("%s", d.describeAll(all))
	e.sendChk(d, txnCmd(txn{cmd: BC_REPLY, data: []byte("back")}))
	e.await() // the server sent the outer reply
	e.readNow(d, buf)
}

// caseThreadExitS reads a call and then exits its thread.
func caseThreadExitS(e *env) {
	d := e.serverUp()
	if _, err := d.read(newBuf(256)); err != 0 {
		e.report(err)
		return
	}
	e.check(d.threadExit())
	e.await()
}

// caseThreadExitC makes a call that the exiting thread never answers.
func caseThreadExitC(e *env) {
	d := e.clientUp()
	rets, err := e.exchange(d, call16(), newBuf(256))
	e.codes(d, rets, err)
}

// caseFDArrayS reads one byte from each descriptor of the buffer, frees the
// buffer, and verifies the descriptors. The call is answered only if it came.
func caseFDArrayS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(FLAT_BINDER_FLAG_ACCEPTS_FDS, 0x5000, 0x6000))
	e.signal()
	rets := serveCall(e, d)
	if rets == nil {
		e.await()
		return
	}
	e.out("%s", d.describeAll(rets))
	td, _ := transaction(rets)
	le := binary.LittleEndian
	hdr, ok := d.bytesAt(td.Buffer, 24)
	if !ok {
		reply(e, d, nil)
		e.await()
		return
	}
	// The PTR object is at data offset 8. Its buffer address is at offset 16.
	fdBytes, ok := d.bytesAt(le.Uint64(hdr[16:24]), 8)
	if !ok {
		reply(e, d, nil)
		e.await()
		return
	}
	fd1 := int(le.Uint32(fdBytes[0:4]))
	fd2 := int(le.Uint32(fdBytes[4:8]))
	b1 := make([]byte, 1)
	b2 := make([]byte, 1)
	e.pipeRead(fd1, b1)
	e.pipeRead(fd2, b2)
	e.out("fd-data=%x %x", b1, b2)
	e.out("fd-cloexec=%s %s", yesNo(cloexec(fd1)), yesNo(cloexec(fd2)))
	freeBuf(e, d, td.Buffer)
	e.out("descriptors-closed=%s", yesNo(fdClosed(fd1) && fdClosed(fd2)))
	reply(e, d, nil)
	e.await()
}

// caseFDArrayC sends 8 bytes of data, a PTR with two descriptor numbers, and
// one FDA. It prints the codes of the call.
func caseFDArrayC(e *env) {
	d := e.clientUp()
	var p1, p2 [2]int
	if err := syscall.Pipe(p1[:]); err != nil {
		fatal("pipe: %v", err)
	}
	if err := syscall.Pipe(p2[:]); err != nil {
		fatal("pipe: %v", err)
	}
	e.pipeWrite(p1[1], []byte("a"))
	e.pipeWrite(p2[1], []byte("b"))
	fds := newBuf(8)
	binary.LittleEndian.PutUint32(fds[0:], uint32(p1[0]))
	binary.LittleEndian.PutUint32(fds[4:], uint32(p2[0]))
	data := make([]byte, 80)
	copy(data[8:48], ptrObj(addrOf(fds), 8, 0, false))
	copy(data[48:80], fdaObj(2, 0, 0))
	cmd := txnCmd(txn{cmd: BC_TRANSACTION_SG, code: 7, data: data, offs: u64s(8, 48), sg: 8})
	rets, err := e.callAsync(d, cmd, newBuf(256))
	e.codes(d, rets, err)
	for _, fd := range []int{p1[0], p1[1], p2[0], p2[1]} {
		_ = syscall.Close(fd)
	}
}

// caseSpamS maps 4096 bytes and never reads the one-way calls.
func caseSpamS(e *env) {
	d := e.open(false)
	e.check(d.mmap(4096, syscall.PROT_READ))
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.signal()
	e.await()
}

// caseSpamC turns on spam detection and sends 60 one-way calls of 32 bytes.
// It prints the first call that gets BR_ONEWAY_SPAM_SUSPECT, and the count of
// each return code in name order.
func caseSpamC(e *env) {
	d := e.clientUp()
	e.check(d.enableSpam(true))
	buf := newBuf(256)
	first := 0
	counts := map[string]int{}
	for i := 1; i <= 60; i++ {
		rets, err := e.exchange(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 1, flags: TF_ONE_WAY, data: make([]byte, 32)}), buf)
		if err != 0 {
			e.report(err)
			return
		}
		for _, r := range rets {
			counts[r.name]++
			if r.code == BR_ONEWAY_SPAM_SUSPECT && first == 0 {
				first = i
			}
		}
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s=%d", n, counts[n]))
	}
	e.out("spam first-suspect=%d counts %s", first, strings.Join(parts, " "))
}

// nodeInfoLine prints the strong and weak counts of a handle of the server.
func (e *env) nodeInfoLine(d *dev, h uint32) {
	info, err := d.nodeInfoForRef(h)
	if err != 0 {
		e.report(err)
		return
	}
	e.out("node-info strong=%d weak=%d", info.Strong, info.Weak)
}

// caseNodeInfoS prints the node info before its reply, and once more after the
// client read its node commands.
func caseNodeInfoS(e *env) {
	d := e.serverUp()
	rets, err := d.read(newBuf(256))
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	td, ok := transaction(rets)
	var h uint32
	if ok {
		hv := firstFlat(d, td)
		h = uint32(hv)
		e.nodeInfoLine(d, h)
	}
	reply(e, d, nil)
	e.await() // the client has read its node commands
	if ok {
		// The driver drops the buffer references later, so free the buffer first.
		freeBuf(e, d, td.Buffer)
		e.nodeInfoLine(d, h)
	}
	e.await()
}

// caseNodeInfoC sends a binder object. Then it signals the server, reads the
// node debug info, and reads the node info of its handle 0.
func caseNodeInfoC(e *env) {
	d := e.clientUp()
	cmd := txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: flatObj(BINDER_TYPE_BINDER, 0, 0x7000, 0x8000), offs: u64s(0)})
	rets, err := e.exchange(d, cmd, newBuf(256))
	e.codes(d, rets, err)
	e.signal() // the first read is done
	x, derr := d.nodeDebug(0)
	if derr != 0 {
		e.report(derr)
	} else {
		e.out("node-debug ptr=0x%x cookie=0x%x strong=%d weak=%d", x.Ptr, x.Cookie, x.HasStrong, x.HasWeak)
	}
	_, ierr := d.nodeInfoForRef(0)
	e.report(ierr)
}

// caseOnewayFreeS reads the one-way calls one at a time with O_NONBLOCK, and
// frees each one before it reads the next.
func caseOnewayFreeS(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.signal()
	e.await() // the client sent three one-way calls
	buf := newBuf(256)
	e.setNonblockChk(d, true)
	first := e.readNow(d, buf)
	e.readNow(d, buf)
	if td, ok := transaction(first); ok {
		freeBuf(e, d, td.Buffer)
	}
	second := e.readNow(d, buf)
	e.readNow(d, buf)
	if td, ok := transaction(second); ok {
		freeBuf(e, d, td.Buffer)
	}
	third := e.readNow(d, buf)
	if td, ok := transaction(third); ok {
		freeBuf(e, d, td.Buffer)
	}
}

// caseOnewayFreeC sends three one-way calls and tells the server.
func caseOnewayFreeC(e *env) {
	d := e.clientUp()
	for i := 1; i <= 3; i++ {
		e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: uint32(i), flags: TF_ONE_WAY, data: []byte("ow")}))
	}
	e.signal()
}

// caseReplyNoCallC sends BC_REPLY when no call is pending.
func caseReplyNoCallC(e *env) {
	d := e.open(false)
	e.mapBuffer(d)
	e.setNonblockChk(d, true)
	buf := newBuf(256)
	cmd := txnCmd(txn{cmd: BC_REPLY, data: []byte("rp")})
	wc, rc, err := d.writeRead(cmd, buf, 0)
	if err != 0 {
		e.report(err)
	} else {
		e.checkShort(wc, len(cmd))
		e.out("%s", d.describeAll(decodeRead(buf, rc)))
	}
	e.extLine(d)
}

// caseFirstReadS answers the call of the client's second thread. The answer
// comes from the same thread that reads the call.
func caseFirstReadS(e *env) {
	d := e.serverUp()
	t := e.thread(func() {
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
			if _, ok := transaction(rets); ok {
				break
			}
		}
		e.await() // the client ended its first read
		reply(e, d, nil)
	})
	e.join(t)
	e.await()
}

// caseFirstReadC runs three new threads. The first thread reads without
// blocking, twice. The second thread makes a call and reads again. The third
// thread reads without work. A thread that does not end prints timeout.
func caseFirstReadC(e *env) {
	d := e.openRaw(false) // no ioctl before the first thread
	e.mapBuffer(d)
	e.await() // the server set the manager
	t1 := e.thread(func() {
		buf := newBuf(256)
		if err := d.setNonblock(true); err != 0 {
			e.report(err)
			return
		}
		if _, err := e.readPrint(d, buf); err != 0 {
			return
		}
		e.readPrint(d, buf)
	})
	e.join(t1)
	e.setNonblockChk(d, false)
	t2 := e.thread(func() {
		buf := newBuf(256)
		cmd := call16()
		wc, rc, err := d.writeRead(cmd, buf, 0)
		if err != 0 {
			e.report(err)
			return
		}
		e.checkShort(wc, len(cmd))
		e.out("%s", d.describeAll(decodeRead(buf, rc)))
		// The server replies only after this signal, so the first read above
		// holds no reply.
		e.signal()
		e.readPrint(d, newBuf(256))
	})
	e.join(t2)
	t3 := e.thread(func() {
		e.readPrint(d, newBuf(256))
	})
	e.join(t3)
}

// caseSGFirstS answers the call of the client, if the call came.
func caseSGFirstS(e *env) {
	d := e.serverUp()
	for range 2 {
		if rets := serveCall(e, d); rets != nil {
			e.out("%s", d.describeAll(rets))
			reply(e, d, nil)
		}
	}
	e.await()
}

// caseSGFirstC sends a PTR at data offset 0 with one child, and prints the
// codes and the extended error.
func caseSGFirstC(e *env) {
	d := e.clientUp()
	pb := newBuf(24)
	copy(pb, patternBytes(0xa0, 24))
	cb := newBuf(8)
	copy(cb, patternBytes(0xc0, 8))
	data := make([]byte, 80)
	copy(data[0:40], ptrObj(addrOf(pb), 24, 0, false))
	copy(data[40:80], ptrObj(addrOf(cb), 8, 16, true))
	cmd := txnCmd(txn{cmd: BC_TRANSACTION_SG, code: 7, data: data, offs: u64s(0, 40), sg: 32})
	rets, err := e.callAsync(d, cmd, newBuf(256))
	e.codesExt(d, rets, err)

	// The second call: a PTR at data offset 0 is the parent of an FDA.
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		fatal("pipe: %v", err)
	}
	fds := newBuf(8)
	binary.LittleEndian.PutUint32(fds[0:], uint32(p[0]))
	data2 := make([]byte, 72)
	copy(data2[0:40], ptrObj(addrOf(fds), 8, 0, false))
	copy(data2[40:72], fdaObj(1, 0, 0))
	cmd2 := txnCmd(txn{cmd: BC_TRANSACTION_SG, code: 7, data: data2, offs: u64s(0, 40), sg: 8})
	rets2, err2 := e.callAsync(d, cmd2, newBuf(256))
	e.codesExt(d, rets2, err2)
	_ = syscall.Close(p[0])
	_ = syscall.Close(p[1])
}

// caseSecondCallS reads the first call, replies after the client read once,
// and then answers any later call without blocking.
func caseSecondCallS(e *env) {
	d := e.serverUp()
	buf := newBuf(256)
	e.await() // the client sent both calls
	rets, err := d.read(buf)
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
	e.await() // the client read once without blocking
	reply(e, d, []byte("replyA"))
	e.setNonblockChk(d, true)
	for {
		rets, err := d.read(buf)
		if err == syscall.EAGAIN {
			break
		}
		if err != 0 {
			e.report(err)
			break
		}
		if pureNoop(rets) {
			continue
		}
		e.out("%s", d.describeAll(rets))
		if _, ok := transaction(rets); ok {
			reply(e, d, []byte("replyB"))
		}
	}
	e.setNonblockChk(d, false)
	e.await()
}

// caseSecondCallC sends a second call from the thread that waits for a reply.
// It prints the first read without blocking, and then reads the replies that
// the first read did not refuse.
func caseSecondCallC(e *env) {
	d := e.clientUp()
	buf := newBuf(256)
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 1, data: []byte("callA")}))
	e.sendChk(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 2, data: []byte("callB")}))
	e.signal() // both calls are sent
	e.setNonblockChk(d, true)
	r1, rerr := d.read(buf)
	e.setNonblockChk(d, false)
	if rerr != 0 {
		e.report(rerr)
	} else {
		e.out("%s", d.describeAll(r1))
	}
	e.signal() // the first read is done
	refusedB := rerr == 0 && hasCode(r1, BR_FAILED_REPLY)
	e.readNow(d, buf)
	if !refusedB {
		e.readNow(d, buf)
	}
}
