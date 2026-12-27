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
	"errors"
	"fmt"
	"syscall"
)

// probeCase is one scenario. Each role runs its function in its own process.
type probeCase struct {
	name           string
	server, client func(*env)
}

// noop is the role of a process that does nothing in a case.
func noop(*env) {}

// exchange runs one write and one read in one call. It returns the codes of
// the read. A caller uses it only when the call always gets a reply. It prints
// a short write as an error.
func (e *env) exchange(d *dev, write, buf []byte) ([]ret, syscall.Errno) {
	wc, rc, err := d.writeRead(write, buf, 0)
	if err != 0 {
		return nil, err
	}
	e.checkShort(wc, len(write))
	rets := decodeRead(buf, rc)
	if oneWay(write) {
		return rets, 0
	}
	return readReply(d, rets, buf)
}

// oneWay reports whether a transaction command has the TF_ONE_WAY flag.
func oneWay(cmd []byte) bool {
	return len(cmd) >= 28 && binary.LittleEndian.Uint32(cmd[24:28])&TF_ONE_WAY != 0
}

// replyCode reports whether a return code ends a sync call.
func replyCode(code uint32) bool {
	switch code {
	case BR_REPLY, BR_FAILED_REPLY, BR_DEAD_REPLY, BR_FROZEN_REPLY:
		return true
	}
	return false
}

// readReply reads again, and blocks, until the codes have a reply. A read can
// return the completion of the call before the reply exists. The codes of
// every read are returned in order.
func readReply(d *dev, all []ret, buf []byte) ([]ret, syscall.Errno) {
	for !hasReplyCode(all) {
		rets, err := d.read(buf)
		if err != 0 {
			return all, err
		}
		all = append(all, rets...)
	}
	return all, 0
}

// hasReplyCode reports whether a list of codes has a reply code.
func hasReplyCode(rets []ret) bool {
	for _, r := range rets {
		if replyCode(r.code) {
			return true
		}
	}
	return false
}

// checkShort prints an error line when the driver consumed fewer bytes than sent.
func (e *env) checkShort(consumed uint64, size int) {
	if consumed != uint64(size) {
		e.out("write-short consumed=%d size=%d", consumed, size)
	}
}

// decodeRead decodes the first rc bytes of buf. It never reads past buf.
func decodeRead(buf []byte, rc uint64) []ret {
	if rc > uint64(len(buf)) {
		rc = uint64(len(buf))
	}
	return decodeReturns(buf[:rc])
}

// callAsync sends one call without a read, tells the peer that the call is
// sent, and then reads the codes of the call. A refused call gives its failure
// in the read at once. An accepted call waits for the reply.
func (e *env) callAsync(d *dev, cmd, buf []byte) ([]ret, syscall.Errno) {
	wc, serr := d.send(cmd)
	if serr == 0 {
		e.checkShort(wc, len(cmd))
	}
	e.signal()
	if serr != 0 {
		return nil, serr
	}
	rets, err := d.read(buf)
	if err != 0 {
		return nil, err
	}
	return readReply(d, rets, buf)
}

// serveCall waits for the peer to say that a call is sent, and then reads one
// call without blocking. It returns nil when no call came. It does not reply.
// EAGAIN is the normal end of the search. Any other errno is printed.
func serveCall(e *env, d *dev) []ret {
	e.await()
	e.setNonblockChk(d, true)
	defer e.setNonblockChk(d, false)
	// A read can return only the completion of an earlier reply, and then the
	// call comes in the next read. So the loop reads until a call or EAGAIN.
	for {
		rets, err := d.read(newBuf(256))
		if err != 0 {
			if err != syscall.EAGAIN {
				e.report(err)
			}
			return nil
		}
		if _, ok := transaction(rets); ok {
			return rets
		}
	}
}

// hasCode reports whether a read has the return code code.
func hasCode(rets []ret, code uint32) bool {
	for _, r := range rets {
		if r.code == code {
			return true
		}
	}
	return false
}

// pureNoop reports whether a read has only BR_NOOP codes. The driver can return
// such a read because of timing, so a loop that prints each read skips it.
func pureNoop(rets []ret) bool {
	for _, r := range rets {
		if r.code != BR_NOOP {
			return false
		}
	}
	return true
}

// call16 is a call to handle 0 with code 7 and 16 bytes of data.
func call16() []byte {
	return txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: []byte("0123456789abcdef")})
}

// brName returns the name of a return code, or its hex value.
func brName(code uint32) string {
	if k, ok := retKinds[code]; ok {
		return k.name
	}
	return fmt.Sprintf("0x%08x", code)
}

// errOf returns the errno of err, or EIO when err has none. It looks inside
// wrapped errors, such as the *os.PathError of a pipe write.
func errOf(err error) syscall.Errno {
	if en, ok := errors.AsType[syscall.Errno](err); ok {
		return en
	}
	return syscall.EIO
}

// pipeWrite writes b to the pipe descriptor fd. It prints the errno when the
// write fails.
func (e *env) pipeWrite(fd int, b []byte) {
	if _, err := syscall.Write(fd, b); err != nil {
		e.report(errOf(err))
	}
}

// pipeRead reads into b from the pipe descriptor fd. It prints the errno when
// the read fails.
func (e *env) pipeRead(fd int, b []byte) {
	if _, err := syscall.Read(fd, b); err != nil {
		e.report(errOf(err))
	}
}

// sendChk runs a write-only call and prints the errno when it fails.
func (e *env) sendChk(d *dev, cmd []byte) {
	wc, err := d.send(cmd)
	if err != 0 {
		e.report(err)
		return
	}
	e.checkShort(wc, len(cmd))
}

// reply sends a reply with the given data and no objects.
func reply(e *env, d *dev, data []byte) {
	e.sendChk(d, txnCmd(txn{cmd: BC_REPLY, data: data}))
}

// replyObj sends a reply with data and an offsets array.
func replyObj(e *env, d *dev, data, offs []byte) {
	e.sendChk(d, txnCmd(txn{cmd: BC_REPLY, data: data, offs: offs}))
}

// extLine prints the extended error of the calling thread.
func (e *env) extLine(d *dev) {
	x, err := d.extError()
	if err != 0 {
		e.report(err)
		return
	}
	e.out("ext command=%s param=%s", brName(x.Command), errnoName(syscall.Errno(-x.Param)))
}

// codes prints the codes of a read, or the errno when the read failed.
func (e *env) codes(d *dev, rets []ret, err syscall.Errno) {
	if err != 0 {
		e.report(err)
		return
	}
	e.out("%s", d.describeAll(rets))
}

// codesExt prints the codes of a read and then the extended error.
func (e *env) codesExt(d *dev, rets []ret, err syscall.Errno) {
	e.codes(d, rets, err)
	if err == 0 {
		e.extLine(d)
	}
}

// transaction returns the first BR_TRANSACTION of a read.
func transaction(rets []ret) (BinderTransactionData, bool) {
	for _, r := range rets {
		if r.code == BR_TRANSACTION {
			return r.td, true
		}
	}
	return BinderTransactionData{}, false
}

// firstFlat returns the handle or the pointer of the flat object at data offset
// 0 of a transaction.
func firstFlat(d *dev, td BinderTransactionData) uint64 {
	data, ok := d.bytesAt(td.Buffer, 24)
	if !ok {
		return 0
	}
	return binary.LittleEndian.Uint64(data[8:])
}

// freeBuf frees the buffer at addr.
func freeBuf(e *env, d *dev, addr uint64) {
	e.sendChk(d, putU64(putU32(nil, BC_FREE_BUFFER), addr))
}

// refCmd returns a reference or death command with a handle and a cookie.
func refCmd(code, handle uint32, cookie uint64) []byte {
	return putU64(putU32(putU32(nil, code), handle), cookie)
}

// setNonblockChk switches O_NONBLOCK and prints the errno on a failure.
func (e *env) setNonblockChk(d *dev, on bool) {
	if err := d.setNonblock(on); err != 0 {
		e.report(err)
	}
}

// readPrint runs one read on a device that is already set up. It prints the
// codes, or the errno when the read fails. It returns the errno, so a thread
// can end at its first error.
func (e *env) readPrint(d *dev, buf []byte) ([]ret, syscall.Errno) {
	rets, err := d.read(buf)
	if err != 0 {
		e.report(err)
		return nil, err
	}
	e.out("%s", d.describeAll(rets))
	return rets, 0
}

// readNow runs one read on a device that is already set up. It prints the
// codes, or the errno when the read fails.
func (e *env) readNow(d *dev, buf []byte) []ret {
	rets, _ := e.readPrint(d, buf)
	return rets
}

// readNB runs one read without blocking, and then restores blocking reads.
func (e *env) readNB(d *dev, buf []byte) {
	e.setNonblockChk(d, true)
	e.readNow(d, buf)
	e.setNonblockChk(d, false)
}

// serveRef gives the client a handle for the server node. It answers the
// client's call with the server's own binder object, if the call came.
func serveRef(e *env, d *dev) {
	if serveCall(e, d) == nil {
		return
	}
	replyObj(e, d, flatObj(BINDER_TYPE_BINDER, 0, 0x5000, 0x6000), u64s(0))
}

// getRef calls the server and returns the handle that the reply gives for the
// server node. It prints no reply and returns false when the call fails.
func getRef(e *env, d *dev) (uint32, bool) {
	rets, err := e.callAsync(d, txnCmd(txn{cmd: BC_TRANSACTION, code: 7, data: []byte("ref!")}), newBuf(256))
	if err != 0 {
		e.report(err)
		return 0, false
	}
	for _, r := range rets {
		if r.code == BR_REPLY {
			h := firstFlat(d, r.td)
			return uint32(h), true
		}
	}
	e.out("no reply")
	return 0, false
}

// patternBytes returns n bytes that start at base and count up.
func patternBytes(base byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = base + byte(i)
	}
	return b
}

// yesNo returns yes or no.
func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// fdClosed reports whether fd is not open.
func fdClosed(fd int) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	return errno == syscall.EBADF
}

// cases lists every scenario in the order of the reference trace
// (e2e/testdata/binder/linux.trace).
var cases = []probeCase{
	{"version", noop, caseVersionC},
	{"mmap-write", noop, caseMmapWriteC},
	{"mmap-twice", noop, caseMmapTwiceC},
	{"manager-twice", caseManagerTwiceS, caseManagerTwiceC},
	{"manager", caseManagerS, noop},
	{"call", caseCallS, caseCallC},
	{"call-split", caseCallS, caseCallSplitC},
	{"oneway", caseOnewayS, caseOnewayC},
	{"bad-handle", caseBadHandleS, caseBadHandleC},
	{"no-manager", caseNoManagerS, caseNoManagerC},
	{"send-binder", caseSendBinderS, caseSendBinderC},
	{"send-back", caseSendBackS, caseSendBackC},
	{"send-fd", caseSendFdS, caseSendFdC},
	{"send-fd-refused", caseSendFdRefusedS, caseSendFdRefusedC},
	{"sg", caseSGS, caseSGC},
	{"death", caseDeathS, caseDeathC},
	{"dead-reply", caseDeadReplyS, caseDeadReplyC},
	{"free-wrong", caseCallS, caseFreeWrongC},
	{"poll", casePollS, casePollC},
	{"looper", caseLooperS, caseLooperC},
	{"freeze", caseFreezeS, caseFreezeC},
	{"nonblock", noop, caseNonblockC},
	{"fault", noop, caseFaultC},
	{"own-handle0", caseOwnHandle0S, noop},
	{"small-read", caseSmallReadS, caseSmallReadC},
	{"write-error", noop, caseWriteErrorC},
	{"bad-offsets", caseBadOffsetsS, caseBadOffsetsC},
	{"death-clear", caseDeathClearS, caseDeathClearC},
	{"death-late", caseDeathLateS, caseDeathLateC},
	{"nested", caseNestedS, caseNestedC},
	{"thread-exit", caseThreadExitS, caseThreadExitC},
	{"fd-array", caseFDArrayS, caseFDArrayC},
	{"spam", caseSpamS, caseSpamC},
	{"node-info", caseNodeInfoS, caseNodeInfoC},
	{"oneway-free", caseOnewayFreeS, caseOnewayFreeC},
	{"reply-without-call", noop, caseReplyNoCallC},
	{"first-read", caseFirstReadS, caseFirstReadC},
	{"sg-first", caseSGFirstS, caseSGFirstC},
	{"second-call", caseSecondCallS, caseSecondCallC},
	{"sender-id", caseSenderIDS, caseSenderIDC},
	{"sender-id-late", caseSenderIDS, caseSenderIDLateC},
	{"refcount", caseRefcountS, caseRefcountC},
	{"refcount-noack", caseRefcountS, caseRefcountNoackC},
	{"weak-handle", caseWeakHandleS, caseWeakHandleC},
	{"register", caseRegisterS, caseRegisterC},
	{"two-readers", caseTwoReadersS, caseTwoReadersC},
	{"client-dies", caseClientDiesS, caseClientDiesC},
	{"death-cancel", caseDeathS, caseDeathCancelC},
	{"call-dead", caseDeathS, caseCallDeadC},
	{"nospace", caseNospaceS, caseNospaceC},
	{"free-merge", caseFreeMergeS, caseFreeMergeC},
	{"reply-fd", caseReplyFDS, caseReplyFDC},
	{"fd-node", caseFDNodeS, caseFDNodeC},
	{"fork-share", caseForkShareS, caseForkShareC},
	{"dup-flush", caseDupFlushS, noop},
	{"signal", caseSignalS, caseSignalC},
	{"freeze-pending", caseFreezePendingS, caseFreezePendingC},
	{"freeze-oneway", caseFreezeOnewayS, caseFreezeOnewayC},
	{"mgr-uid", caseMgrUIDS, caseMgrUIDC},
	{"two-devices", caseTwoDevicesS, caseTwoDevicesC},
}
