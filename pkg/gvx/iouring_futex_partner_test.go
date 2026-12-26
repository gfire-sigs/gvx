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

package gvx

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// Values of user_data in the tests of a contended futex.
const (
	contendedWaitTag    = 0x8801
	contendedTimeoutTag = 0x8802
	contendedCancelTag  = 0x8803
	contendedHeadTag    = 0x8804
	contendedNOPTag     = 0x8805
	contendedAgainTag   = 0x8806
	contendedReadyTag   = 0x8807
)

// contendedFutexRing is an owner ring whose parked shared FUTEX_WAIT cannot
// finish fm.WaitComplete, because another process holds the shared futex
// bucket mutex until fault is released.
type contendedFutexRing struct {
	*waitOpRing

	h     *ckptTaskHarness
	fault *blockingFaultMappable
}

// setupContendedFutexRing boots a kernel and gives the owner a ring with
// ringFlags. If linkTimeout is set, the FUTEX_WAIT of the owner has a
// LINK_TIMEOUT of 60 s.
func setupContendedFutexRing(t *testing.T, name string, ringFlags uint32, linkTimeout bool) *contendedFutexRing {
	t.Helper()
	h := bootCkptIOUringKernel(t, name)
	owner := spawnCkptPeerTask(t, h)
	c := &contendedFutexRing{h: h}
	parked := uint64(1)
	owner.run(t, func(task *kernel.Task) error {
		addr, err := mmapSharedFutex(task)
		if err != nil {
			return err
		}
		if c.waitOpRing, err = newWaitOpRing(task, owner, ringFlags); err != nil {
			return err
		}
		wait := ckptFutexSQE(linux.IORING_OP_FUTEX_WAIT, futexSharedU32, addr, 0, contendedWaitTag)
		sqes := []ckptSQE{wait}
		if linkTimeout {
			parked = 2
			if err := c.putTimespec(task, linux.Timespec{Sec: 60}); err != nil {
				return err
			}
			sqes = []ckptSQE{wait.linked(), c.timeoutSQE(linux.IORING_OP_LINK_TIMEOUT, contendedTimeoutTag)}
		}
		if ringFlags&linux.IORING_SETUP_SQPOLL != 0 {
			// Wait for a trailing NOP CQE so the SQPOLL poller has completed
			// FUTEX_WAIT's WaitPrepare and ParkFutexWait before
			// holdSharedFutexBucket locks the shared futex bucket; Inflight
			// reaches parked before issue runs.
			sqes = append(sqes, ckptNopSQE(contendedReadyTag))
		}
		return c.submit(task, sqes...)
	})
	if ringFlags&linux.IORING_SETUP_SQPOLL != 0 {
		c.expectCQEs(t, "the owner FUTEX_WAIT parked", ckptCQE(contendedReadyTag, 0))
	}
	waitIOUringInflight(t, h, "the owner FUTEX_WAIT parked", parked)
	c.fault = holdSharedFutexBucket(t, h)
	return c
}

// putTimespec writes ts at the scratch address that timeoutSQE names.
func (c *contendedFutexRing) putTimespec(task *kernel.Task, ts linux.Timespec) error {
	_, err := ts.CopyOut(task, c.owner.scratch)
	return err
}

func (c *contendedFutexRing) timeoutSQE(opcode uint8, userData uint64) ckptSQE {
	return ckptSQE{Opcode: opcode, AddrOrSpliceOff: uint64(c.owner.scratch), Len: 1, UserData: userData}
}

// submitMustReturn submits sqes and verifies that io_uring_enter returns while
// the fault blocks.
func (c *contendedFutexRing) submitMustReturn(t *testing.T, sqes ...ckptSQE) {
	t.Helper()
	done := c.owner.runAsync(func(task *kernel.Task) error { return c.submit(task, sqes...) })
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		c.fault.release()
		<-done
		t.Fatal("io_uring_enter joined the futex watcher that blocks in WaitComplete")
	}
}

// expectCanceledWait releases the fault and verifies that the CQE of the
// FUTEX_WAIT precedes the CQEs of after.
func (c *contendedFutexRing) expectCanceledWait(t *testing.T, after ...linux.IOUringCqe) {
	t.Helper()
	c.fault.release()
	want := append([]linux.IOUringCqe{ckptCQE(contendedWaitTag, ckptErrno(linuxerr.ECANCELED))}, after...)
	c.expectCQEs(t, "after the fault returned", want...)
}

// TestIOUringSQPollAndLinkedAsyncCancelContendedFutexOrdersCQEsWithoutBlockingPause
// cancels a parked shared FUTEX_WAIT whose fm.WaitComplete blocks. The poller
// of an SQPOLL ring, the owner task after a linked NOP, or laneCont after a
// linked TIMEOUT issues ASYNC_CANCEL. None of them may wait for the futex
// watcher: a later NOP completes and Kernel.Pause returns while the fault
// blocks. Then the CQE of the target precedes the CQE of ASYNC_CANCEL.
func TestIOUringSQPollAndLinkedAsyncCancelContendedFutexOrdersCQEsWithoutBlockingPause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		// head returns the SQE that ASYNC_CANCEL links to.
		head    func(c *contendedFutexRing) ckptSQE
		headRes int32
	}{
		{name: "SQPoll", flags: linux.IORING_SETUP_SQPOLL},
		{name: "Linked", head: func(*contendedFutexRing) ckptSQE { return ckptNopSQE(contendedHeadTag) }},
		{
			name:  "LinkedOffTask",
			flags: linux.IORING_SETUP_SQPOLL,
			head: func(c *contendedFutexRing) ckptSQE {
				// ETIME_SUCCESS keeps the link after the expiry.
				sqe := c.timeoutSQE(linux.IORING_OP_TIMEOUT, contendedHeadTag)
				sqe.opFlags = linux.IORING_TIMEOUT_ETIME_SUCCESS
				return sqe
			},
			headRes: ckptErrno(linuxerr.ETIME),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := setupContendedFutexRing(t, "iouring-futex-cancel-order", tc.flags, false)
			c.owner.run(t, func(task *kernel.Task) error { return c.putTimespec(task, linux.Timespec{Nsec: 1}) })
			sqes := []ckptSQE{ckptCancelSQE(contendedWaitTag, contendedCancelTag)}
			if tc.head != nil {
				sqes = []ckptSQE{tc.head(c).linked(), sqes[0]}
			}
			c.submitMustReturn(t, sqes...)
			if tc.head != nil {
				c.expectCQEs(t, "head of the link", ckptCQE(contendedHeadTag, tc.headRes))
			}
			// A later NOP proves that the issuer moved on.
			c.submitMustReturn(t, ckptNopSQE(contendedNOPTag))
			c.expectCQEs(t, "while the fault blocks", ckptCQE(contendedNOPTag, 0))
			pauseDuringFault(t, c.h, c.fault, nil)
			// Linux io_futex_cancel returns the count of cancelled requests.
			c.expectCanceledWait(t, ckptCQE(contendedCancelTag, 1))
		})
	}
}

// TestIOUringSQPollLinkTimeoutUpdateContendedFutexOrdersCQEsWithoutBlockingPause
// makes the poller expire the LINK_TIMEOUT of a parked shared FUTEX_WAIT with
// IORING_LINK_TIMEOUT_UPDATE, while fm.WaitComplete of the wait blocks. The
// poller must not wait for the futex watcher. A second update no longer finds
// the LINK_TIMEOUT, because Linux io_link_timeout_fn removes it from the list.
func TestIOUringSQPollLinkTimeoutUpdateContendedFutexOrdersCQEsWithoutBlockingPause(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-futex-lt-update-order", linux.IORING_SETUP_SQPOLL, true)
	c.owner.run(t, func(task *kernel.Task) error { return c.putTimespec(task, linux.Timespec{}) })
	update := func(userData uint64) ckptSQE {
		return ckptSQE{
			Opcode:           linux.IORING_OP_TIMEOUT_REMOVE,
			AddrOrSpliceOff:  contendedTimeoutTag,
			OffOrAddrOrCmdOp: uint64(c.owner.scratch),
			UserData:         userData,
			opFlags:          linux.IORING_TIMEOUT_UPDATE | linux.IORING_LINK_TIMEOUT_UPDATE,
		}
	}
	c.submitMustReturn(t, update(contendedCancelTag), ckptNopSQE(contendedNOPTag), update(contendedAgainTag))
	c.expectCQEs(t, "while the fault blocks",
		ckptCQE(contendedNOPTag, 0), ckptCQE(contendedAgainTag, ckptErrno(linuxerr.ENOENT)))
	pauseDuringFault(t, c.h, c.fault, nil)
	// LINK_TIMEOUT posts the count of io_futex_cancel instead of -ETIME.
	c.expectCanceledWait(t, ckptCQE(contendedTimeoutTag, 1), ckptCQE(contendedCancelTag, 0))
}

// TestIOUringAsyncCancelOfContendedFutexWithImmediateLinkTimeout links an
// ASYNC_CANCEL of a parked FUTEX_WAIT to a LINK_TIMEOUT of zero. The cancel
// already ran when its LINK_TIMEOUT arms, so the LINK_TIMEOUT posts -EALREADY
// and leaves the cancel alone.
func TestIOUringAsyncCancelOfContendedFutexWithImmediateLinkTimeout(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-futex-cancel-lt0", 0, false)
	c.owner.run(t, func(task *kernel.Task) error { return c.putTimespec(task, linux.Timespec{}) })
	c.submitMustReturn(t,
		ckptCancelSQE(contendedWaitTag, contendedCancelTag).linked(),
		c.timeoutSQE(linux.IORING_OP_LINK_TIMEOUT, contendedAgainTag))
	c.expectCQEs(t, "while the fault blocks", ckptCQE(contendedAgainTag, ckptErrno(linuxerr.EALREADY)))
	pauseDuringFault(t, c.h, c.fault, nil)
	c.expectCanceledWait(t, ckptCQE(contendedCancelTag, 1))
}

// TestIOUringSQPollFutexWaitvPrepareFailureDoesNotUnwindOnPoller submits a
// FUTEX_WAITV on an SQPOLL ring. Entry 0 is a shared word and queues a waiter.
// The page fault of entry 1 blocks. Meanwhile another process holds the shared
// futex bucket mutex. When entry 1 fails, the removal of the waiter of entry 0
// needs that mutex: the poller must hand it to laneDrop and serve later SQEs.
func TestIOUringSQPollFutexWaitvPrepareFailureDoesNotUnwindOnPoller(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-futex-waitv-unwind")
	owner := spawnCkptPeerTask(t, h)
	entryFault := newBlockingFault(t)
	var r *waitOpRing
	owner.run(t, func(task *kernel.Task) error {
		sharedAddr, err := mmapSharedFutex(task)
		if err != nil {
			return err
		}
		faultAddr, err := entryFault.mmap(task)
		if err != nil {
			return err
		}
		if r, err = newWaitOpRing(task, owner, linux.IORING_SETUP_SQPOLL); err != nil {
			return err
		}
		waitv, err := putCkptWaitv(task, owner.scratch+2048, []linux.FutexWaitv{
			{Uaddr: uint64(sharedAddr), Flags: futexSharedU32},
			{Uaddr: uint64(faultAddr), Flags: futexPrivateU32},
		}, contendedWaitTag)
		if err != nil {
			return err
		}
		return r.submit(task, waitv)
	})
	entryFault.waitStarted(t)
	bucketFault := holdSharedFutexBucket(t, h)
	entryFault.release()

	owner.run(t, func(task *kernel.Task) error { return r.submit(task, ckptNopSQE(contendedNOPTag)) })
	r.expectCQEs(t, "while the bucket stays held", ckptCQE(contendedNOPTag, 0))
	bucketFault.release()
	r.expectCQEs(t, "after the bucket is free", ckptCQE(contendedWaitTag, ckptErrno(linuxerr.EFAULT)))
}

// putCkptWaitv writes entries at addr and returns a FUTEX_WAITV SQE for them.
func putCkptWaitv(task *kernel.Task, addr hostarch.Addr, entries []linux.FutexWaitv, userData uint64) (ckptSQE, error) {
	size := (*linux.FutexWaitv)(nil).SizeBytes()
	buf := make([]byte, len(entries)*size)
	for i := range entries {
		entries[i].MarshalBytes(buf[i*size:])
	}
	_, err := task.CopyOutBytes(addr, buf)
	return ckptSQE{
		Opcode:          linux.IORING_OP_FUTEX_WAITV,
		AddrOrSpliceOff: uint64(addr),
		Len:             uint32(len(entries)),
		UserData:        userData,
	}, err
}
