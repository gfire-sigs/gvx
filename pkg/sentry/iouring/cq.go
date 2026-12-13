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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/waiter"
)

// overflowLenLocked returns the number of queued overflow CQEs.
//
// +checklocks:r.mu
func (r *Ring) overflowLenLocked() int {
	return len(r.overflow) - r.overflowHead
}

// cqAvailableLocked returns the unread CQE count visible in the CQ ring.
//
// +checklocks:r.mu
func (r *Ring) cqAvailableLocked() uint32 {
	return r.cqTail - r.mem.loadCQHead()
}

// postCQELocked writes cqe to the CQ ring or appends it to the overflow list
// without dropping any completion. It reports whether the CQ tail advanced and
// how many inflight reservations can be released.
//
// +checklocks:r.mu
func (r *Ring) postCQELocked(cqe linux.IOUringCqe) (wroteToCQ bool, released int) {
	if r.closed {
		return false, 1
	}
	if r.overflowLenLocked() > 0 {
		flushed := r.flushOverflowLocked()
		released += flushed
		if r.overflowLenLocked() > 0 {
			r.overflow = append(r.overflow, cqe)
			r.mem.orSQFlags(linux.IORING_SQ_CQ_OVERFLOW)
			return flushed > 0, released
		}
	}
	// Treat a guest-corrupted cq.head whose distance exceeds cqEntries as full.
	if (r.cqTail - r.mem.loadCQHead()) >= r.cqEntries {
		r.overflow = append(r.overflow, cqe)
		r.mem.orSQFlags(linux.IORING_SQ_CQ_OVERFLOW)
		return released > 0, released
	}
	if err := r.mem.writeCQE(r.cqTail&r.cqMask, cqe); err != nil {
		r.overflow = append(r.overflow, cqe)
		r.mem.orSQFlags(linux.IORING_SQ_CQ_OVERFLOW)
		return released > 0, released
	}
	r.cqTail++
	r.mem.storeCQTail(r.cqTail)
	return true, released + 1
}

// flushOverflowLocked drains queued overflow CQEs into the CQ ring in FIFO
// order as space opens up, clearing IORING_SQ_CQ_OVERFLOW when empty.
//
// +checklocks:r.mu
func (r *Ring) flushOverflowLocked() int {
	if r.overflowLenLocked() == 0 {
		return 0
	}
	flushed := 0
	for r.overflowHead < len(r.overflow) {
		if (r.cqTail - r.mem.loadCQHead()) >= r.cqEntries {
			break
		}
		if err := r.mem.writeCQE(r.cqTail&r.cqMask, r.overflow[r.overflowHead]); err != nil {
			break
		}
		r.cqTail++
		r.mem.storeCQTail(r.cqTail)
		r.overflowHead++
		flushed++
	}
	if r.overflowHead >= len(r.overflow) {
		r.overflow = nil
		r.overflowHead = 0
		r.mem.andNotSQFlags(linux.IORING_SQ_CQ_OVERFLOW)
	} else if r.overflowHead > 64 && r.overflowHead*2 >= len(r.overflow) {
		remaining := copy(r.overflow, r.overflow[r.overflowHead:])
		r.overflow = r.overflow[:remaining]
		r.overflowHead = 0
	}
	return flushed
}

// MoreCQE returns the IORING_CQE_F_MORE result CQE of req for res, or for
// err if err is not nil. A SEND_ZC or SENDMSG_ZC Result carries it in
// Result.AuxCQE.
func MoreCQE(req *Request, res int32, err error) linux.IOUringCqe {
	cqe := linux.IOUringCqe{UserData: req.SQE.UserData, Res: res}
	if err != nil {
		cqe = errorCQE(req.SQE.UserData, err)
	}
	cqe.Flags = linux.IORING_CQE_F_MORE
	return cqe
}

// postResultLocked writes the CQEs of a completed request: res.AuxCQE
// first, if any, then cqe unless skip. Each written CQE except a TIMEOUT
// primary advances cqEventSeq, and fired returns the count timeouts that
// they satisfy. The caller reserved one inflight unit for res.AuxCQE and
// runs fired after it unlocks r.mu.
//
// +checklocks:r.mu
func (r *Ring) postResultLocked(req *Request, res Result, cqe linux.IOUringCqe, skip bool) (wroteToCQ bool, released int, fired []*Request) {
	if res.HasAuxCQE {
		wroteToCQ, released = r.postCQELocked(res.AuxCQE)
		r.cqEventSeq++
		fired = r.collectExpiredCountTimeoutsLocked()
	}
	if skip {
		return wroteToCQ, released + 1, fired
	}
	wrote, rel := r.postCQELocked(cqe)
	if req.SQE.Opcode != linux.IORING_OP_TIMEOUT {
		r.cqEventSeq++
		fired = append(fired, r.collectExpiredCountTimeoutsLocked()...)
	}
	return wroteToCQ || wrote, released + rel, fired
}

// postCQE posts one CQE under r.mu, releases any reservations whose CQEs
// reached the CQ ring, queues satisfied count timeouts on laneCont, and
// reports whether the CQ tail advanced.
//
// +checklocksexclude:r.mu
func (r *Ring) postCQE(cqe linux.IOUringCqe) bool {
	r.mu.Lock()
	wroteToCQ, released := r.postCQELocked(cqe)
	r.cqEventSeq++
	firedTimeouts := r.collectExpiredCountTimeoutsLocked()
	r.mu.Unlock()
	r.registry.releaseInflight(released)
	if len(firedTimeouts) > 0 {
		r.queueFiredTimeouts(firedTimeouts)
	}
	return wroteToCQ
}

// postMultishotCQE writes one intermediate multishot CQE directly into the CQ
// ring without releasing the request's inflight reservation. When the ring is
// closed or the CQ ring has no space, it writes nothing and reports full=true
// so the caller terminates the multishot request with a final CQE without
// IORING_CQE_F_MORE.
// Count timeouts that the CQE satisfies run on laneCont.
//
// +checklocksexclude:r.mu
func (r *Ring) postMultishotCQE(cqe linux.IOUringCqe) (posted bool, full bool) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false, true
	}
	released := r.flushOverflowLocked()
	if r.overflowLenLocked() > 0 || (r.cqTail-r.mem.loadCQHead()) >= r.cqEntries {
		r.mu.Unlock()
		r.registry.releaseInflight(released)
		return false, true
	}
	if err := r.mem.writeCQE(r.cqTail&r.cqMask, cqe); err != nil {
		r.mu.Unlock()
		r.registry.releaseInflight(released)
		return false, true
	}
	r.cqTail++
	r.mem.storeCQTail(r.cqTail)
	r.cqEventSeq++
	firedTimeouts := r.collectExpiredCountTimeoutsLocked()
	r.mu.Unlock()
	r.registry.releaseInflight(released)
	if len(firedTimeouts) > 0 {
		r.queueFiredTimeouts(firedTimeouts)
	}
	return true, false
}

// FlushOverflow moves queued overflow completions into the CQ ring, releases
// their sandbox reservations, wakes CQ waiters, and signals a non-async
// eventfd when the CQ tail advances.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) FlushOverflow(ctx context.Context) int {
	r.mu.Lock()
	flushed := r.flushOverflowLocked()
	r.mu.Unlock()
	if flushed > 0 {
		r.registry.releaseInflight(flushed)
		r.wakeCQWaiters()
		r.flushEventFDSignal(ctx, false)
	}
	return flushed
}

// wakeCQWaiters wakes goroutines waiting for completion availability.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) wakeCQWaiters() {
	r.cqQueue.Notify(waiter.ReadableEvents)
}

// wakeWaiters wakes goroutines matching mask outside all engine locks.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) wakeWaiters(mask waiter.EventMask) {
	if mask != 0 {
		r.cqQueue.Notify(mask)
	}
}
