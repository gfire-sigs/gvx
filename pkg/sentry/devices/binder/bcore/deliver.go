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

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// Next returns one item of the read of the thread. It returns nil when nothing
// fits in max bytes or nothing waits.
func (t *Thread) Next(max int) *Item {
	d := t.p.d
	d.lock()
	defer d.unlock()
	return t.nextLocked(max)
}

// nextLocked takes the next work item of the thread, or of the process when the
// thread may take process work. It expects the lock.
func (t *Thread) nextLocked(max int) *Item {
	for {
		if max < MaxItem {
			return nil
		}
		var q *queue
		switch {
		case !t.todo.empty():
			q = &t.todo
		case t.procWork && !t.p.todo.empty():
			q = &t.p.todo
		default:
			// A removed item (a death or a node) can leave the flag set.
			if t.todo.empty() {
				t.processTodo = false
			}
			return nil
		}
		w, _ := q.pop()
		if t.todo.empty() {
			t.processTodo = false
		}
		if it := t.itemLocked(w); it != nil {
			return it
		}
	}
}

// itemLocked returns the item of one work entry. It returns nil when the entry
// needs no command. It expects the lock.
func (t *Thread) itemLocked(w work) *Item {
	switch w.kind {
	case workReturnError:
		code := t.returnErr
		t.returnErr = 0
		if code == 0 {
			return nil
		}
		return &Item{Bytes: encodeCode(code)}
	case workReplyError:
		code := t.replyErr
		t.replyErr = 0
		if code == 0 {
			return nil
		}
		return &Item{Bytes: encodeCode(code)}
	case workComplete:
		return &Item{Bytes: encodeCode(w.code)}
	case workNode:
		return t.nodeItemLocked(w.node)
	case workDeath:
		return t.deathItemLocked(w.death)
	case workTxn:
		return txnItemLocked(w.txn)
	}
	return nil
}

// deathItemLocked returns the command of the death dt. A death notification also
// waits in the delivered list of the process. It expects the lock.
func (t *Thread) deathItemLocked(dt *death) *Item {
	switch dt.kind {
	case deathNotify, deathNotifyAndClear:
		t.p.delivered = append(t.p.delivered, dt)
		return &Item{Bytes: encodeCookie(uint32(linux.BR_DEAD_BINDER), dt.cookie), Stop: true}
	case deathCleared:
		return &Item{Bytes: encodeCookie(uint32(linux.BR_CLEAR_DEATH_NOTIFICATION_DONE), dt.cookie)}
	}
	return nil
}

// txnItemLocked returns the delivery of the transaction x. It returns nil when
// the buffer of x is gone. It expects the lock.
func txnItemLocked(x *txn) *Item {
	if x.buf == nil {
		// The buffer is gone, so the transaction is only freed here.
		x.freeLocked()
		return nil
	}
	dl := &Delivery{Files: x.files, x: x}
	// x.from is nil for a one-way call, a reply, and a call whose sender thread exited.
	if x.from != nil {
		dl.Owner = x.from.p.opt.Owner
	}
	return &Item{Delivery: dl, Stop: true}
}

// EncodeDelivery returns the bytes of the delivery dl. It changes no state, so
// the glue can write the bytes to the guest before the commit. It returns nil
// when the buffer of the call is gone.
func (t *Thread) EncodeDelivery(dl *Delivery) []byte {
	d := t.p.d
	d.lock()
	defer d.unlock()
	return t.encodeDeliveryLocked(dl)
}

// encodeDeliveryLocked returns the command of the delivery dl. It returns nil
// when the buffer of the call is gone. It expects the lock.
func (t *Thread) encodeDeliveryLocked(dl *Delivery) []byte {
	p := t.p
	x := dl.x
	b := x.buf
	if b == nil {
		return nil
	}
	td := linux.BinderTransactionData{
		Code:        x.code,
		Flags:       x.flags,
		SenderEUID:  x.kuid,
		DataSize:    b.dataSize,
		OffsetsSize: b.offsSize,
		Buffer:      p.base + b.off,
		Offsets:     p.base + b.off + align8(b.dataSize),
	}
	var code uint32
	var secctx uint64
	switch {
	case x.isReply:
		code = uint32(linux.BR_REPLY)
	case b.hasSec:
		code = uint32(linux.BR_TRANSACTION_SEC_CTX)
		secctx = p.base + b.secOff
	default:
		code = uint32(linux.BR_TRANSACTION)
	}
	if b.target != nil {
		td.Target = b.target.ptr
		td.Cookie = b.target.cookie
	}
	return encodeTransaction(code, td, secctx)
}

// FinishDelivery commits a delivery. The glue calls it after it wrote the bytes
// of EncodeDelivery. It makes the buffer free-able, moves the files to the
// release list, and records the call on the stack of the thread. It does nothing
// when the buffer of the call is gone.
func (t *Thread) FinishDelivery(dl *Delivery) {
	p := t.p
	d := p.d
	d.lock()
	defer d.unlock()
	x := dl.x
	b := x.buf
	if b == nil {
		// The caller freed the call while the delivery was in flight. The
		// files are released already, so there is nothing to commit.
		return
	}
	b.allowFree = true
	releaseFixesLocked(d, x.files)
	x.files = nil

	if !x.isReply && x.flags&linux.TF_ONE_WAY == 0 {
		x.toParent = t.stack
		x.toThread = t
		t.stack = x
	} else {
		x.freeLocked()
	}
}

// FailDelivery ends a delivery that the receiver cannot install. For a reply it
// returns the item that the read writes. Otherwise it returns nil.
func (t *Thread) FailDelivery(dl *Delivery) *Item {
	p := t.p
	d := p.d
	d.lock()
	defer d.unlock()
	x := dl.x
	if b := x.buf; b != nil {
		p.releaseBufferLocked(b)
	}
	switch {
	case x.isReply:
		x.freeLocked()
		return &Item{Bytes: encodeCode(uint32(linux.BR_FAILED_REPLY)), Stop: true}
	case x.flags&linux.TF_ONE_WAY != 0:
		x.freeLocked()
		return nil
	default:
		x.sendFailedReplyLocked(uint32(linux.BR_FAILED_REPLY))
		return nil
	}
}

// FreeBuffer frees the buffer at the user address addr after the receiver has
// finished with it. It returns the descriptor numbers that the glue must close.
func (p *Proc) FreeBuffer(addr uint64) (closeFDs []int32) {
	d := p.d
	d.lock()
	defer d.unlock()
	b, ok := p.buffers[addr-p.base]
	if !ok || !b.allowFree {
		return nil
	}
	if b.t != nil {
		b.t.buf = nil
		b.t = nil
	}
	closeFDs = p.fdNumbersLocked(b)
	p.releaseBufferLocked(b)
	return closeFDs
}

// fdNumbersLocked reads the descriptor numbers of the held arrays of b. Each array
// is read with one call to Memory.ReadAt. An array whose read fails is skipped.
// It expects the lock.
func (p *Proc) fdNumbersLocked(b *buffer) []int32 {
	var nums []int32
	for _, h := range b.held {
		if h.kind != heldFDArray {
			continue
		}
		raw := make([]byte, 4*h.num)
		if err := p.mem.ReadAt(h.off, raw); err != nil {
			continue
		}
		for i := range h.num {
			nums = append(nums, int32(binary.LittleEndian.Uint32(raw[4*i:])))
		}
	}
	return nums
}
