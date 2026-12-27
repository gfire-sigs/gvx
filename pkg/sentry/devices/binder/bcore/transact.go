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
	"maps"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// SecLabel is the security label of a call to a node with txnSecCtx. The
// buffer stores it with one zero byte after it.
const SecLabel = "u:r:gvx:s0"

// TxnInput is one transaction that the glue sends. The glue copies all guest
// data before it calls Transact. Transact owns the files of Files.
type TxnInput struct {
	Reply   bool
	Handle  uint32
	Code    uint32
	Flags   uint32
	Data    []byte            // a copy; Transact changes it
	Offsets []uint64          // offsets of the objects in Data
	Extra   uint64            // size of the scatter-gather area
	SG      map[uint64][]byte // key: offset of a PTR object in Data
	Files   map[uint64][]File // key: offset of an FD or FDA object in Data; nil entry = bad descriptor
}

// maxPendingTxns is the most buffers that one target process holds at a time. A
// buffer is a pending transaction until the target frees it. A sync call, a one-way
// call, and a reply each hold one buffer. Each pending transaction costs about 453
// bytes of Go heap, so one target holds at most about 15 MB of heap for them. Each
// buffer also takes one block of the space, so the cap bounds the live blocks too.
const maxPendingTxns = 32768

// Transact runs one transaction of the thread t. A reply answers the call that
// t serves. A call goes to the node of in.Handle, or to the context manager when
// in.Handle is 0. Each error becomes a return command, so Transact returns nothing.
func (t *Thread) Transact(in *TxnInput) {
	d := t.p.d
	d.lock()
	defer d.unlock()
	d.nextID++
	s := &sending{
		t:      t,
		in:     in,
		id:     d.nextID,
		oneWay: !in.Reply && in.Flags&linux.TF_ONE_WAY != 0,
	}
	t.extErr = ExtendedError{ID: uint32(s.id), Command: linux.BR_OK}
	if br, errno := s.prepareLocked(); br != 0 {
		if s.buf != nil {
			s.targetProc.releaseBufferLocked(s.buf)
		}
		t.failLocked(s.id, in, &s.fixes, s.inReplyTo, br, errno)
		return
	}
	s.commitLocked()
}

// sending is the state of one run of Transact. The steps of prepareLocked fill
// it, and commitLocked uses the result.
type sending struct {
	t            *Thread // the sender
	in           *TxnInput
	id           int32
	oneWay       bool
	inReplyTo    *txn    // the call that a reply answers; nil for a call
	targetNode   *node   // nil for a reply
	targetProc   *Proc   // the process that gets the transaction
	targetThread *Thread // the thread that gets the transaction, or nil
	buf          *buffer // nil until the target has a buffer
	spam         bool    // the spam rule matched this one-way call
	fixes        []FileFix
}

// prepareLocked runs each step of the transaction that can fail. It returns br 0
// when the transaction can start. Otherwise it returns the error of the step
// that failed. The caller frees s.buf after an error. It expects the lock.
func (s *sending) prepareLocked() (br uint32, errno int32) {
	if br, errno = s.findTargetLocked(); br != 0 {
		return br, errno
	}
	// Scan the objects, check the sizes, and reserve the space in the target.
	objs, errno := s.in.scan()
	if errno != 0 {
		return linux.BR_FAILED_REPLY, errno
	}
	if br, errno = s.reserveLocked(); br != 0 {
		return br, errno
	}
	// The spam rule counts the new buffer, so it runs after the buffer exists. It
	// runs for every one-way call, even when the sender has spam detection off.
	if s.oneWay {
		s.spam = s.targetProc.spamLocked(s.t.p.opt.PID)
	}
	if errno = s.fillLocked(objs); errno != 0 {
		return linux.BR_FAILED_REPLY, errno
	}
	return s.refusalLocked(), 0
}

// findTargetLocked finds the process and the thread that get the transaction. A
// reply takes the call that it answers off the stack of the sender. A call sets
// the target node too. It returns br 0 on success. It expects the lock.
func (s *sending) findTargetLocked() (br uint32, errno int32) {
	if s.in.Reply {
		// A reply goes to the thread that sent the call.
		s.inReplyTo, br, errno = s.t.popReplyLocked()
		if br != 0 {
			return br, errno
		}
		s.targetThread = s.inReplyTo.from
		s.targetProc = s.targetThread.p
		return 0, 0
	}
	if br, errno = s.findNodeLocked(); br != 0 {
		return br, errno
	}
	if s.oneWay {
		return 0, 0
	}
	return s.findThreadLocked()
}

// findNodeLocked finds the node of a call and the process that owns it. The
// handle or the context manager names the node. It returns br 0 on success. It
// expects the lock.
func (s *sending) findNodeLocked() (br uint32, errno int32) {
	p := s.t.p
	d := p.d
	var n *node
	if s.in.Handle != 0 {
		r, ok := p.refs[s.in.Handle]
		if !ok || r.strong == 0 {
			return linux.BR_FAILED_REPLY, errINVAL
		}
		n = r.n
	} else {
		if d.mgr == nil {
			return linux.BR_DEAD_REPLY, errINVAL
		}
		if d.mgr.p != nil && d.mgr.p.opt.PID == p.opt.PID {
			return linux.BR_FAILED_REPLY, errINVAL
		}
		n = d.mgr
	}
	if n.p == nil {
		return linux.BR_DEAD_REPLY, errINVAL
	}
	if n.p == p {
		return linux.BR_FAILED_REPLY, errINVAL
	}
	s.targetNode = n
	s.targetProc = n.p
	return 0, 0
}

// findThreadLocked verifies the stack of the sender of a sync call, and it finds
// the thread that gets the call. The thread stays nil when no thread of the
// target waits for this call chain. It returns br 0 on success. It expects the
// lock.
func (s *sending) findThreadLocked() (br uint32, errno int32) {
	t := s.t
	if w, ok := t.todo.first(); ok && w.kind == workTxn {
		return linux.BR_FAILED_REPLY, errPROTO
	}
	if t.stack != nil && t.stack.toThread != t {
		return linux.BR_FAILED_REPLY, errPROTO
	}
	for x := t.stack; x != nil; x = x.fromParent {
		if x.from != nil && x.from.p == s.targetProc {
			s.targetThread = x.from
			break
		}
	}
	return 0, 0
}

// scan returns the objects of the transaction, and it verifies the size of the
// scatter-gather area. It returns an errno, or 0.
func (in *TxnInput) scan() ([]Object, int32) {
	objs, err := ScanObjects(in.Data, in.Offsets)
	if err != nil {
		if linuxerr.Equals(linuxerr.EFAULT, err) {
			return nil, errFAULT
		}
		return nil, errINVAL
	}
	if in.Extra%8 != 0 || in.Extra > 1<<30 {
		return nil, errINVAL
	}
	return objs, 0
}

// reserveLocked creates the buffer of the transaction in the space of the
// target, and it holds the target node for the buffer. It returns br 0 on
// success. It expects the lock.
func (s *sending) reserveLocked() (br uint32, errno int32) {
	in, targetProc := s.in, s.targetProc
	if targetProc.mem == nil || !targetProc.baseSet {
		return linux.BR_DEAD_REPLY, errSRCH
	}
	dataArea := align8(uint64(len(in.Data)))
	offsArea := 8 * uint64(len(in.Offsets))
	total := dataArea + offsArea + in.Extra
	hasSec := s.targetNode != nil && s.targetNode.txnSecCtx
	var secRel uint64 // offset of the label area from the start of the buffer
	if hasSec {
		secRel = total
		total += align8(uint64(len(SecLabel)) + 1)
	}
	// The cap bounds the count of buffers of the target. A call past it fails as a
	// call fails when the space has no room.
	if len(targetProc.buffers) >= maxPendingTxns {
		return linux.BR_FAILED_REPLY, errNOSPC
	}
	off, err := targetProc.space.Alloc(total, s.oneWay)
	if err != nil {
		return linux.BR_FAILED_REPLY, errNOSPC
	}

	// Create the buffer and hold the target node for it.
	s.buf = &buffer{
		off:      off,
		size:     max(8, total),
		dataSize: uint64(len(in.Data)),
		offsSize: offsArea,
		hasSec:   hasSec,
		target:   s.targetNode,
		async:    s.oneWay,
		pid:      s.t.p.opt.PID,
	}
	if hasSec {
		s.buf.secOff = off + secRel
	}
	targetProc.addBufferLocked(off, s.buf)
	if s.targetNode != nil {
		s.targetNode.inc(true, false, nil)
	}
	return 0, 0
}

// fillLocked translates the objects objs, and it writes the data, the offsets,
// and the label into the buffer. It returns an errno, or 0. It expects the lock.
func (s *sending) fillLocked(objs []Object) int32 {
	// Translate the objects. A reply takes its permission from the call.
	var allowFDs bool
	if s.in.Reply {
		allowFDs = s.inReplyTo.flags&linux.TF_ACCEPT_FDS != 0
	} else {
		allowFDs = s.targetNode.acceptFDs
	}
	if errno := s.t.translateLocked(s.in, objs, s.buf, s.targetProc, allowFDs, &s.fixes); errno != 0 {
		return errno
	}
	// Write the data, the offsets, and the label.
	if err := writeAreasLocked(s.targetProc.mem, s.buf, s.in); err != nil {
		return errFAULT
	}
	return 0
}

// refusalLocked returns the return command that a frozen or a dead target gives
// to a call. It returns 0 when the target takes the transaction. A reply is
// never refused. It expects the lock.
func (s *sending) refusalLocked() uint32 {
	if s.in.Reply {
		return 0
	}
	// A sync call to a frozen process gets a frozen reply.
	if !s.oneWay && s.targetProc.frozen {
		s.targetProc.syncRecv = true
		return linux.BR_FROZEN_REPLY
	}
	// A call to a dead process gets a dead reply.
	if s.targetProc.dead {
		return linux.BR_DEAD_REPLY
	}
	return 0
}

// commitLocked makes the transaction visible. It queues the transaction for the
// target and the completion for the sender. It cannot fail. It expects the lock.
func (s *sending) commitLocked() {
	t, targetProc := s.t, s.targetProc
	complete := work{kind: workComplete, code: linux.BR_TRANSACTION_COMPLETE}
	x := &txn{
		d:       t.p.d,
		id:      s.id,
		buf:     s.buf,
		code:    s.in.Code,
		flags:   s.in.Flags,
		kuid:    t.p.opt.KUID,
		isReply: s.in.Reply,
		files:   s.fixes,
	}
	s.buf.t = x
	releaseFilesLocked(t.p.d, s.in)
	switch {
	case s.in.Reply:
		// A reply.
		t.enqueue(complete)
		s.targetThread.stack = s.inReplyTo.fromParent
		s.inReplyTo.from = nil
		s.inReplyTo.freeLocked()
		x.toProc = targetProc
		targetProc.outstanding++
		s.targetThread.enqueue(work{kind: workTxn, txn: x})
	case s.oneWay:
		// A one-way call.
		if targetProc.frozen {
			targetProc.asyncRecv = true
			complete.code = linux.BR_TRANSACTION_PENDING_FROZEN
		} else if s.spam && t.p.spamOn { // t.p is the sender
			complete.code = linux.BR_ONEWAY_SPAM_SUSPECT
		}
		targetProc.submitLocked(x, nil)
		t.enqueue(complete)
	default:
		// A call that waits for its reply.
		x.from = t
		x.fromParent = t.stack
		t.stack = x
		t.enqueueDeferred(complete)
		targetProc.submitLocked(x, s.targetThread)
	}
}

// FailTransact ends a transaction that the glue cannot start. With reply, it
// first runs popReplyLocked. When that check fails, its error replaces br and
// errno. The glue releases the files that it resolved before this call.
func (t *Thread) FailTransact(reply bool, br uint32, errno int32) {
	d := t.p.d
	d.lock()
	defer d.unlock()
	d.nextID++
	id := d.nextID
	t.extErr = ExtendedError{ID: uint32(id), Command: linux.BR_OK}

	var inReplyTo *txn
	if reply {
		var stepBR uint32
		var stepErrno int32
		inReplyTo, stepBR, stepErrno = t.popReplyLocked()
		if stepBR != 0 {
			br, errno = stepBR, stepErrno
		}
	}
	var none TxnInput
	var fixes []FileFix
	t.failLocked(id, &none, &fixes, inReplyTo, br, errno)
}

// popReplyLocked verifies a reply and removes the call that t serves from the
// stack of t. It returns br 0 when every condition holds. Otherwise it returns
// the error of the failed condition. A failed condition returns a nil call, and
// the stack of t keeps its call. A dead caller returns the call with
// BR_DEAD_REPLY, and the call leaves the stack. It expects the lock.
func (t *Thread) popReplyLocked() (inReplyTo *txn, br uint32, errno int32) {
	// The thread must serve a call.
	if t.stack == nil {
		return nil, linux.BR_FAILED_REPLY, errPROTO
	}
	// The call on top of the stack must be served by t.
	if t.stack.toThread != t {
		return nil, linux.BR_FAILED_REPLY, errPROTO
	}
	inReplyTo = t.stack
	// The caller must have this call on its stack. A dead caller skips this
	// condition, and it gets BR_DEAD_REPLY below.
	if inReplyTo.from != nil && inReplyTo.from.stack != inReplyTo {
		return nil, linux.BR_FAILED_REPLY, errPROTO
	}
	// Take the call off the stack of the thread. Every condition above holds.
	t.stack = inReplyTo.toParent
	// A dead caller makes the reply fail with BR_DEAD_REPLY.
	if inReplyTo.from == nil {
		return inReplyTo, linux.BR_DEAD_REPLY, 0
	}
	return inReplyTo, 0, 0
}

// failLocked ends a transaction with the error br. It releases the input files
// and the fixes, and it sets the extended error of t. It sends the error to the
// caller of inReplyTo when inReplyTo is not nil. Otherwise it sends the error to
// t. It expects the lock.
func (t *Thread) failLocked(id int32, in *TxnInput, fixes *[]FileFix, inReplyTo *txn, br uint32, errno int32) {
	d := t.p.d
	releaseFilesLocked(d, in)
	releaseFixesLocked(d, *fixes)
	*fixes = nil
	t.extErr = ExtendedError{ID: uint32(id), Command: br, Param: -errno}
	if inReplyTo != nil {
		t.setReturnErrorLocked(linux.BR_TRANSACTION_COMPLETE)
		inReplyTo.sendFailedReplyLocked(br)
		return
	}
	t.setReturnErrorLocked(br)
}

// setReturnErrorLocked sets the return error of t and makes t ready. It expects the lock.
func (t *Thread) setReturnErrorLocked(br uint32) {
	t.returnErr = br
	t.enqueue(work{kind: workReturnError})
}

// submitLocked adds the transaction x to the queue of p. The thread th gets it
// when th is not nil. Otherwise a waiting thread of p gets it. A one-way call
// waits in the async list of its node while another one-way call is pending.
// It expects the lock.
func (p *Proc) submitLocked(x *txn, th *Thread) {
	x.toProc = p
	x.buf.submitted = true
	p.outstanding++
	w := work{kind: workTxn, txn: x}
	if x.flags&linux.TF_ONE_WAY != 0 {
		n := x.buf.target
		if n.hasAsync {
			n.asyncTodo = append(n.asyncTodo, w)
			return
		}
		n.hasAsync = true
	}
	if th == nil {
		th = p.selectThread()
	}
	if th != nil {
		th.enqueue(w)
		return
	}
	p.todo.push(w)
	p.d.notify = append(p.d.notify, p)
}

// freeLocked ends the use of the transaction x. It releases the process count,
// the buffer link, and the fixes. A second call does nothing. It expects the lock.
func (x *txn) freeLocked() {
	if x.toProc != nil {
		x.toProc.outstanding--
		x.toProc = nil
	}
	if x.buf != nil {
		x.buf.t = nil
		x.buf = nil
	}
	releaseFixesLocked(x.d, x.files)
	x.files = nil
}

// sendFailedReplyLocked sends the error br to the first caller of the chain that
// has one. Each transaction of the chain is freed. An error that the caller already
// has is kept, and no second item is queued. It expects the lock.
func (x *txn) sendFailedReplyLocked(br uint32) {
	for {
		if from := x.from; from != nil {
			if from.stack == x {
				from.stack = x.fromParent
			}
			x.from = nil
			if from.replyErr == 0 {
				from.replyErr = br
				from.enqueue(work{kind: workReplyError})
			}
			x.freeLocked()
			return
		}
		next := x.fromParent
		x.freeLocked()
		if next == nil {
			return
		}
		x = next
	}
}

// releaseFilesLocked moves each non-nil file of in.Files to the release list of d,
// in the order of the keys. It sets in.Files to nil. It expects the lock.
func releaseFilesLocked(d *Domain, in *TxnInput) {
	for _, off := range slices.Sorted(maps.Keys(in.Files)) {
		for _, f := range in.Files[off] {
			if f != nil {
				d.release = append(d.release, f)
			}
		}
	}
	in.Files = nil
}

// releaseFixesLocked moves each file of fixes to the release list of d. It expects the lock.
func releaseFixesLocked(d *Domain, fixes []FileFix) {
	for _, fx := range fixes {
		if fx.File != nil {
			d.release = append(d.release, fx.File)
		}
	}
}

// releaseBufferLocked frees the buffer b of p and drops the references that it
// holds. A one-way buffer first gives the next pending one-way call of its node
// to p. A descriptor array holds no count, so it needs no work here. It expects
// the lock.
func (p *Proc) releaseBufferLocked(b *buffer) {
	if n := b.target; b.async && b.submitted && n != nil && n.p != nil {
		if len(n.asyncTodo) == 0 {
			n.hasAsync = false
		} else {
			// The moved call is now the active one, so hasAsync stays true.
			w := n.asyncTodo[0]
			n.asyncTodo = n.asyncTodo[1:]
			p.enqueue(w)
		}
	}
	for _, h := range b.held {
		switch h.kind {
		case heldNode:
			h.n.dec(h.strong, false)
		case heldRef:
			p.decRefLocked(h.handle, h.strong)
		}
	}
	if b.target != nil {
		b.target.dec(true, false)
	}
	p.space.Free(b.off)
	p.removeBufferLocked(b)
}

// addBufferLocked stores the buffer b at offset off of p. An async buffer also adds
// to the count of its sender PID. It expects the lock.
func (p *Proc) addBufferLocked(off uint64, b *buffer) {
	p.buffers[off] = b
	if b.async {
		t := p.asyncBy[b.pid]
		t.count++
		t.bytes += b.size
		p.asyncBy[b.pid] = t
	}
}

// removeBufferLocked deletes the buffer b from p. An async buffer also leaves the
// count of its sender PID. It expects the lock.
func (p *Proc) removeBufferLocked(b *buffer) {
	delete(p.buffers, b.off)
	if !b.async {
		return
	}
	t := p.asyncBy[b.pid]
	t.count--
	t.bytes -= b.size
	if t.count == 0 {
		delete(p.asyncBy, b.pid)
	} else {
		p.asyncBy[b.pid] = t
	}
}

// writeAreasLocked writes the data, the offsets, and the security label of the
// transaction into the buffer b. It skips an empty area. The offsets start at the
// next multiple of 8 after the data. The label is written only when b.hasSec is
// set. It expects the lock, and it calls only mem.WriteAt.
func writeAreasLocked(mem Memory, b *buffer, in *TxnInput) error {
	if len(in.Data) > 0 {
		if err := mem.WriteAt(b.off, in.Data); err != nil {
			return err
		}
	}
	if len(in.Offsets) > 0 {
		raw := make([]byte, 8*len(in.Offsets))
		for i, off := range in.Offsets {
			binary.LittleEndian.PutUint64(raw[8*i:], off)
		}
		if err := mem.WriteAt(b.off+align8(uint64(len(in.Data))), raw); err != nil {
			return err
		}
	}
	if b.hasSec {
		label := make([]byte, len(SecLabel)+1) // the last byte stays zero
		copy(label, SecLabel)
		if err := mem.WriteAt(b.secOff, label); err != nil {
			return err
		}
	}
	return nil
}

// align8 rounds n up to a multiple of 8.
func align8(n uint64) uint64 {
	return (n + 7) &^ 7
}
