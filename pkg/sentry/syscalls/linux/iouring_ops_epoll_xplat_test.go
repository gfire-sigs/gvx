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

package linux

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"math"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
)

func putUserSQEWithOpFlags(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, opFlags uint32) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	hostarch.ByteOrder.PutUint32(buf[28:32], opFlags)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

func makePipeFDs(task *kernel.Task, scratch hostarch.Addr) (rFD, wFD int32, rFile, wFile *vfs.FileDescription, err error) {
	fdsAddr := scratch + 3584
	if _, _, err := Pipe2(task, 0, arch.SyscallArguments{
		{Value: uintptr(fdsAddr)},
		{Value: 0},
	}); err != nil {
		return 0, 0, nil, nil, err
	}
	var buf [8]byte
	if _, err := task.CopyInBytes(fdsAddr, buf[:]); err != nil {
		return 0, 0, nil, nil, err
	}
	rFD = int32(hostarch.ByteOrder.Uint32(buf[0:4]))
	wFD = int32(hostarch.ByteOrder.Uint32(buf[4:8]))
	rFile = task.GetFile(rFD)
	wFile = task.GetFile(wFD)
	if rFile == nil || wFile == nil {
		if rFile != nil {
			rFile.DecRef(task)
		}
		if wFile != nil {
			wFile.DecRef(task)
		}
		return 0, 0, nil, nil, linuxerr.EBADF
	}
	return rFD, wFD, rFile, wFile, nil
}

func enterWithTimeout(task *kernel.Task, ringFD int32, scratch hostarch.Addr, toSubmit, minComplete uint32, d time.Duration) (uintptr, error) {
	ts := linux.Timespec{
		Sec:  int64(d / time.Second),
		Nsec: int64(d % time.Second),
	}
	tsAddr := scratch + 3072
	argAddr := scratch + 3136
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return 0, err
	}
	extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
	var argBuf [24]byte
	extArg.MarshalBytes(argBuf[:])
	if _, err := task.CopyOutBytes(argAddr, argBuf[:]); err != nil {
		return 0, err
	}
	rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(toSubmit)},
		{Value: uintptr(minComplete)},
		{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
		{Value: uintptr(argAddr)},
		{Value: 24},
	})
	return rval, err
}

func TestIOUringPollAddOneshotAndMultishotOnRealPipe(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-pipe")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		rFD       int32
		rFile     *vfs.FileDescription
		wFile     *vfs.FileDescription
		cqSeq     uint32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 16)
		if err != nil {
			return err
		}
		if params.Features&linux.IORING_FEAT_POLL_32BITS == 0 {
			return fmt.Errorf("IORING_FEAT_POLL_32BITS not advertised: %#x", params.Features)
		}

		rFD, _, rFile, wFile, err = makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		t.Cleanup(func() {
			sctx := h.k.SupervisorContext()
			rFile.DecRef(sctx)
			wFile.DecRef(sctx)
		})

		ring := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		if err := checkOneshotPollOnPipe(task, h, &ring, rFD, wFile); err != nil {
			return err
		}

		// Drain pipe, then arm multishot POLL_ADD.
		var drain [8]byte
		if _, err := rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{}); err != nil {
			return err
		}
		if err := submitPollInSQE(task, &ring, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			Len:      linux.IORING_POLL_ADD_MULTI,
			UserData: 202,
		}); err != nil {
			return fmt.Errorf("submit multishot: %w", err)
		}
		cqSeq = 1
		return nil
	})

	for i := range 3 {
		h.run(t, func(task *kernel.Task) error {
			if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
				return fmt.Errorf("multishot write %d: %w", i, err)
			}
			return nil
		})
		h.run(t, func(task *kernel.Task) error {
			if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
				return fmt.Errorf("multishot wait %d: %w", i, err)
			}
			cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
			if err != nil {
				return err
			}
			if cqe.UserData != 202 || cqe.Res&linux.POLLIN == 0 || cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
				return fmt.Errorf("multishot cqe[%d] = %+v, want UserData=202 POLLIN F_MORE", i, cqe)
			}
			cqSeq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
				return err
			}
			// Keep data unread on iteration 0 to verify no CQE storm occurs.
			if i == 0 {
				if tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || tail != cqSeq {
					return fmt.Errorf("unread level caused CQE storm: tail=%d want %d", tail, cqSeq)
				}
			}
			return nil
		})
	}

	h.run(t, func(task *kernel.Task) error {
		// Remove the multishot poll with POLL_REMOVE.
		remSQE := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_POLL_REMOVE,
			Fd:              -1,
			AddrOrSpliceOff: 202,
			UserData:        303,
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, 2, remSQE, 0); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 2, 5*time.Second); err != nil {
			return fmt.Errorf("enter POLL_REMOVE: %w", err)
		}
		cqes, err := collectCQEs(task, ringsAddr, params, &cqSeq, 202, 303)
		if err != nil {
			return err
		}
		if cqe := cqes[202]; cqe.Res != -int32(linuxerr.ECANCELED.Errno()) || cqe.Flags != 0 {
			return fmt.Errorf("removed target cqe = %+v, want -ECANCELED Flags=0", cqe)
		}
		if cqe := cqes[303]; cqe.Res != 0 || cqe.Flags != 0 {
			return fmt.Errorf("POLL_REMOVE cqe = %+v, want Res=0 Flags=0", cqe)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}

		// A further write after removal must post no CQE.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("z")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 20*time.Millisecond); !linuxerr.Equals(linuxerr.ETIME, err) {
			return fmt.Errorf("wait after remove err = %w, want ETIME", err)
		}
		return nil
	})
}

// submitPollInSQE writes the poll SQE sqe with the POLLIN event mask at the
// SQ tail of r, publishes the tail, and submits the SQE without waiting.
func submitPollInSQE(task *kernel.Task, r *taskRingCursor, sqe linux.IOUringSqe) error {
	if err := putUserSQEWithOpFlags(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe, linux.POLLIN); err != nil {
		return err
	}
	r.sqTail++
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
	}); err != nil || n != 1 {
		return fmt.Errorf("io_uring_enter = (%d, %w), want (1, nil)", n, err)
	}
	return nil
}

// collectCQEs reads len(userData) CQEs starting at *cqSeq, advances *cqSeq,
// and returns them keyed by user_data. It fails when a CQE carries a
// user_data outside userData or a user_data repeats.
func collectCQEs(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, cqSeq *uint32, userData ...uint64) (map[uint64]linux.IOUringCqe, error) {
	cqes := make(map[uint64]linux.IOUringCqe, len(userData))
	for range userData {
		cqe, err := getUserCQE(task, ringsAddr, params, *cqSeq)
		if err != nil {
			return nil, err
		}
		*cqSeq++
		if _, dup := cqes[cqe.UserData]; dup || !slices.Contains(userData, cqe.UserData) {
			return nil, fmt.Errorf("unexpected cqe = %+v, want user_data in %v", cqe, userData)
		}
		cqes[cqe.UserData] = cqe
	}
	return cqes, nil
}

// checkOneshotPollOnPipe arms a one-shot POLL_ADD on the empty pipe rFD and
// verifies that a write from another goroutine completes it.
func checkOneshotPollOnPipe(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, rFD int32, wFile *vfs.FileDescription) error {
	// Submit one-shot POLL_ADD on empty pipe; it must arm without completing.
	if err := submitPollInSQE(task, r, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Fd:       rFD,
		UserData: 101,
	}); err != nil {
		return fmt.Errorf("submit oneshot: %w", err)
	}
	if tail, err := getUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail)); err != nil || tail != 0 {
		return fmt.Errorf("cq.tail before write = (%d, %w), want (0, nil)", tail, err)
	}

	// Write to the real pipe from another goroutine and await the CQE.
	doneWr := make(chan error, 1)
	go func() {
		_, werr := wFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("hi")), vfs.WriteOptions{})
		doneWr <- werr
	}()
	if _, err := enterWithTimeout(task, r.ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
		return fmt.Errorf("wait oneshot: %w", err)
	}
	select {
	case werr := <-doneWr:
		if werr != nil {
			return fmt.Errorf("pipe write: %w", werr)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("timed out waiting for pipe write goroutine")
	}
	cqe, err := getUserCQE(task, r.ringsAddr, r.params, 0)
	if err != nil {
		return err
	}
	if cqe.UserData != 101 || cqe.Res&linux.POLLIN == 0 || cqe.Flags != 0 {
		return fmt.Errorf("oneshot cqe = %+v, want UserData=101 POLLIN Flags=0", cqe)
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), 1); err != nil {
		return err
	}
	return nil
}

func TestIOUringPollUpdateLevelAnd32Bits(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-update")
	var (
		ring  taskRingCursor
		rFD   int32
		wFD   int32
		rFile *vfs.FileDescription
		wFile *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		ring = taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}

		rFD, wFD, rFile, wFile, err = makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		t.Cleanup(func() {
			sctx := h.k.SupervisorContext()
			rFile.DecRef(sctx)
			wFile.DecRef(sctx)
		})

		if err := checkPollOneshotOverridesMulti(task, h, &ring, rFD, wFile); err != nil {
			return err
		}
		return checkPollExclusiveRejectsUpdate(task, h, &ring, rFD, rFile, wFile)
	})

	h.run(t, func(task *kernel.Task) error {
		if err := checkPollExclusiveWake(task, h, &ring, rFile); err != nil {
			return err
		}
		if err := checkPollUpdateEventsAndUserData(task, h, &ring, wFD); err != nil {
			return err
		}
		return checkPollRemoveMissing(task, h, &ring)
	})
}

// checkPollOneshotOverridesMulti verifies that a 32-bit EPOLLONESHOT
// overrides IORING_POLL_ADD_MULTI.
func checkPollOneshotOverridesMulti(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, rFD int32, wFile *vfs.FileDescription) error {
	if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("a")), vfs.WriteOptions{}); err != nil {
		return err
	}
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Fd:       rFD,
		Len:      linux.IORING_POLL_ADD_MULTI,
		UserData: 10,
	}, linux.POLLIN|linux.EPOLLONESHOT); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if _, err := enterWithTimeout(task, r.ringFD, h.scratch, 1, 1, 5*time.Second); err != nil {
		return fmt.Errorf("enter 32-bit oneshot: %w", err)
	}
	cqe, err := r.popCQE(task)
	if err != nil {
		return err
	}
	if cqe.UserData != 10 || cqe.Res&linux.POLLIN == 0 || cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
		return fmt.Errorf("EPOLLONESHOT+MULTI cqe = %+v, want POLLIN without F_MORE", cqe)
	}
	return nil
}

// checkPollExclusiveRejectsUpdate drains the pipe, arms an EPOLLEXCLUSIVE
// poll, and verifies that IORING_POLL_UPDATE_EVENTS on it fails with EINVAL.
// It then makes the pipe readable for checkPollExclusiveWake.
func checkPollExclusiveRejectsUpdate(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, rFD int32, rFile, wFile *vfs.FileDescription) error {
	var drain [8]byte
	if _, err := rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{}); err != nil {
		return err
	}
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Fd:       rFD,
		UserData: 20,
	}, linux.POLLIN|linux.EPOLLEXCLUSIVE); err != nil {
		return err
	}
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_POLL_REMOVE,
		Fd:              -1,
		AddrOrSpliceOff: 20,
		Len:             linux.IORING_POLL_UPDATE_EVENTS,
		UserData:        21,
	}, linux.POLLOUT); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if _, err := enterWithTimeout(task, r.ringFD, h.scratch, 2, 1, 5*time.Second); err != nil {
		return fmt.Errorf("enter EPOLLEXCLUSIVE update: %w", err)
	}
	cqe, err := r.popCQE(task)
	if err != nil {
		return err
	}
	if cqe.UserData != 21 || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
		return fmt.Errorf("EPOLLEXCLUSIVE update cqe = %+v, want UserData=21 -EINVAL", cqe)
	}

	// Trigger the EPOLLEXCLUSIVE poll; return from h.run so TaskWork runs cleanly.
	_, err = wFile.Write(task, usermem.BytesIOSequence([]byte("b")), vfs.WriteOptions{})
	return err
}

// checkPollExclusiveWake verifies that the EPOLLEXCLUSIVE poll completes
// with POLLIN and without EPOLLEXCLUSIVE in its result, then drains the pipe.
func checkPollExclusiveWake(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, rFile *vfs.FileDescription) error {
	if _, err := enterWithTimeout(task, r.ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
		return fmt.Errorf("wait EPOLLEXCLUSIVE poll: %w", err)
	}
	cqe, err := r.popCQE(task)
	if err != nil {
		return err
	}
	if cqe.UserData != 20 || cqe.Res&linux.POLLIN == 0 || uint32(cqe.Res)&linux.EPOLLEXCLUSIVE != 0 {
		return fmt.Errorf("EPOLLEXCLUSIVE poll cqe = %+v, want POLLIN without EPOLLEXCLUSIVE", cqe)
	}
	var drain [8]byte
	_, err = rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{})
	return err
}

// checkPollUpdateEventsAndUserData arms POLL_ADD(POLLIN) on wFD (not
// readable), then updates its user_data to 31 and its events to POLLOUT
// (immediately writable).
func checkPollUpdateEventsAndUserData(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, wFD int32) error {
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Fd:       wFD,
		UserData: 30,
	}, linux.POLLIN); err != nil {
		return err
	}
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:           linux.IORING_OP_POLL_REMOVE,
		Fd:               -1,
		AddrOrSpliceOff:  30,
		OffOrAddrOrCmdOp: 31,
		Len:              linux.IORING_POLL_UPDATE_USER_DATA | linux.IORING_POLL_UPDATE_EVENTS,
		UserData:         32,
	}, linux.POLLOUT); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if n, err := enterWithTimeout(task, r.ringFD, h.scratch, 2, 2, 5*time.Second); err != nil || n != 2 {
		return fmt.Errorf("enter update events+user_data = (%d, %w), want (2, nil)", n, err)
	}
	return checkPollUpdateCQEs(task, r)
}

// checkPollUpdateCQEs verifies the two CQEs of checkPollUpdateEventsAndUserData
// in either order: the updated target and the update request.
func checkPollUpdateCQEs(task *kernel.Task, r *taskRingCursor) error {
	var sawUpdated, sawUpdateOp bool
	for range 2 {
		cqe, err := r.popCQE(task)
		if err != nil {
			return err
		}
		switch cqe.UserData {
		case 31:
			if cqe.Res&linux.POLLOUT == 0 || cqe.Flags != 0 {
				return fmt.Errorf("updated target cqe = %+v, want UserData=31 POLLOUT", cqe)
			}
			sawUpdated = true
		case 32:
			if cqe.Res != 0 {
				return fmt.Errorf("update op cqe = %+v, want Res=0", cqe)
			}
			sawUpdateOp = true
		default:
			return fmt.Errorf("unexpected update cqe = %+v", cqe)
		}
	}
	if !sawUpdated || !sawUpdateOp {
		return fmt.Errorf("missing update CQEs: target=%v op=%v", sawUpdated, sawUpdateOp)
	}
	return nil
}

// checkPollRemoveMissing verifies that POLL_REMOVE on a missing user_data
// completes with ENOENT.
func checkPollRemoveMissing(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor) error {
	if err := r.queue(task, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_POLL_REMOVE,
		Fd:              -1,
		AddrOrSpliceOff: 9999,
		UserData:        40,
	}, 0); err != nil {
		return err
	}
	if err := r.publish(task); err != nil {
		return err
	}
	if _, err := enterWithTimeout(task, r.ringFD, h.scratch, 1, 1, 5*time.Second); err != nil {
		return err
	}
	cqe, err := r.popCQE(task)
	if err != nil {
		return err
	}
	if cqe.UserData != 40 || cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
		return fmt.Errorf("missing remove cqe = %+v, want -ENOENT", cqe)
	}
	return nil
}

func TestIOUringPollUpdateQueuedReturnsEALREADY(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-ealready")
	h.run(t, func(task *kernel.Task) error {
		flags := uint32(linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN)
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, flags, 16)
		if err != nil {
			return err
		}
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		// Arm POLL_ADD on empty pipe under DEFER_TASKRUN.
		ring := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		if err := submitPollInSQE(task, &ring, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: 601,
		}); err != nil {
			return fmt.Errorf("arm defer poll: %w", err)
		}

		// Write to the pipe: NotifyEvent moves request from reqArmed to reqQueued
		// on the deferred list without running task work yet.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("q")), vfs.WriteOptions{}); err != nil {
			return err
		}

		// Updating an already-woken poll returns -EALREADY; GETEVENTS then drains
		// the queued poll completion.
		if err := ring.queue(task, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_POLL_REMOVE,
			Fd:               -1,
			AddrOrSpliceOff:  601,
			OffOrAddrOrCmdOp: 602,
			Len:              linux.IORING_POLL_UPDATE_USER_DATA,
			UserData:         603,
		}, 0); err != nil {
			return err
		}
		if err := ring.publish(task); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 2, 5*time.Second); err != nil {
			return fmt.Errorf("enter update on queued poll: %w", err)
		}
		var cqSeq uint32
		cqes, err := collectCQEs(task, ringsAddr, params, &cqSeq, 603, 601)
		if err != nil {
			return err
		}
		if cqe := cqes[603]; cqe.Res != -int32(linuxerr.EALREADY.Errno()) {
			return fmt.Errorf("update queued poll cqe = %+v, want -EALREADY", cqe)
		}
		if cqe := cqes[601]; cqe.Res&linux.POLLIN == 0 {
			return fmt.Errorf("original poll cqe = %+v, want POLLIN", cqe)
		}
		return nil
	})
}

func TestIOUringPollRingFDCloseNotifiesHUp(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-ring-fd")
	var (
		ringAFD, ringBFD int32
		paramsA, paramsB linux.IOUringParams
		ringsA, sqesA    hostarch.Addr
		ringsB, sqesB    hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringAFD, paramsA, ringsA, sqesA, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 16)
		if err != nil {
			return err
		}
		ringBFD, paramsB, ringsB, sqesB, err = setupRingForTask(task, h.scratch+256, 8, linux.IORING_SETUP_NO_SQARRAY, 16)
		if err != nil {
			return err
		}

		// Arm multishot POLL_ADD(POLLIN) on ring B inside ring A.
		if err := putUserSQEWithOpFlags(task, sqesA, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       ringBFD,
			Len:      linux.IORING_POLL_ADD_MULTI,
			UserData: 500,
		}, linux.POLLIN); err != nil {
			return err
		}
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringAFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm poll on ringB = (%d, %w)", n, err)
		}

		// Submit a NOP on ring B; ring A must observe POLLIN with F_MORE.
		if err := putUserSQE(task, sqesB, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringBFD, 1, 1, 0, defaultTestEnterTimeout); err != nil || n != 1 {
			return fmt.Errorf("ringB NOP = (%d, %w)", n, err)
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringAFD, h.scratch, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait ringA POLLIN: %w", err)
		}
		cqe, err := getUserCQE(task, ringsA, paramsA, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 500 || cqe.Res&linux.POLLIN == 0 || cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
			return fmt.Errorf("ringA cqe[0] = %+v, want POLLIN|F_MORE", cqe)
		}
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.CqOff.Head), 1); err != nil {
			return err
		}
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.CqOff.Head), 1); err != nil {
			return err
		}

		// Unmap ring B VMAs and close ring B's descriptor so its last VFS ref
		// drops and Release runs immediately (proving ring A holds a weak ref).
		page := uint64(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, ringsB, page); err != nil {
			return fmt.Errorf("MUnmap(ringsB): %w", err)
		}
		if err := task.MemoryManager().MUnmap(task, sqesB, page); err != nil {
			return fmt.Errorf("MUnmap(sqesB): %w", err)
		}
		if _, _, err := Close(task, 0, arch.SyscallArguments{{Value: uintptr(ringBFD)}}); err != nil {
			return fmt.Errorf("Close(ringBFD): %w", err)
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringAFD, h.scratch, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait ringA POLLHUP: %w", err)
		}
		cqe, err := getUserCQE(task, ringsA, paramsA, 1)
		if err != nil {
			return err
		}
		if cqe.UserData != 500 || cqe.Res&linux.POLLHUP == 0 || cqe.Flags != 0 {
			return fmt.Errorf("ringA cqe[1] = %+v, want POLLHUP with Flags=0", cqe)
		}
		return nil
	})
}

func TestIOUringEpollCtlAndWait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}

		epFDVal, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: linux.EPOLL_CLOEXEC}})
		if err != nil {
			return fmt.Errorf("EpollCreate1: %w", err)
		}
		epFD := int32(epFDVal)

		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, 0)
		if err != nil {
			return err
		}
		defer efdFile.DecRef(task)
		efdFD, err := task.NewFDFrom(0, efdFile, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Regular tmpfs file for EPERM test on EPOLL_CTL_ADD.
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		regFile, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root: root, Start: root, Path: fspath.Parse("/regular-epoll-test"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			return err
		}
		defer regFile.DecRef(task)
		regFD, err := task.NewFDFrom(0, regFile, kernel.FDFlags{})
		if err != nil {
			return err
		}

		var sqSeq, cqSeq uint32
		evAddr := h.scratch + 1024
		outAddr := h.scratch + 1536

		submitOne := func(sqe linux.IOUringSqe) (linux.IOUringCqe, error) {
			if err := putUserSQE(task, sqesAddr, sqSeq&(params.SqEntries-1), sqe); err != nil {
				return linux.IOUringCqe{}, err
			}
			sqSeq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
				return linux.IOUringCqe{}, err
			}
			if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 1, 5*time.Second); err != nil {
				return linux.IOUringCqe{}, err
			}
			cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
			if err != nil {
				return linux.IOUringCqe{}, err
			}
			cqSeq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}

		writeEv := func(ev linux.EpollEvent) error {
			_, err := ev.CopyOut(task, evAddr)
			return err
		}

		// EPOLL_CTL_ADD pipe read fd.
		wantData := [2]int32{0x11223344, 0x556677}
		if err := writeEv(linux.EpollEvent{Events: linux.EPOLLIN, Data: wantData}); err != nil {
			return err
		}
		cqe, err := submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(rFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_ADD,
			UserData:         1,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("EPOLL_CTL_ADD pipe = (%+v, %v), want Res=0", cqe, err)
		}

		// Duplicate EPOLL_CTL_ADD returns EEXIST.
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(rFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_ADD,
			UserData:         2,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("duplicate EPOLL_CTL_ADD = (%+v, %v), want -EEXIST", cqe, err)
		}

		// Non-epollable regular file returns EPERM.
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(regFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_ADD,
			UserData:         3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EPERM.Errno()) {
			return fmt.Errorf("regular file EPOLL_CTL_ADD = (%+v, %v), want -EPERM", cqe, err)
		}

		// Adding epFD to itself returns EINVAL.
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(epFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_ADD,
			UserData:         4,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("self EPOLL_CTL_ADD = (%+v, %v), want -EINVAL", cqe, err)
		}

		// EPOLL_CTL_ADD with IOSQE_ASYNC (worker path via req.GetFile).
		efdData := [2]int32{0x77, 0x88}
		if err := writeEv(linux.EpollEvent{Events: linux.EPOLLIN, Data: efdData}); err != nil {
			return err
		}
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(efdFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_ADD,
			UserData:         5,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("async EPOLL_CTL_ADD eventfd = (%+v, %v), want Res=0", cqe, err)
		}

		// Arm IORING_OP_EPOLL_WAIT on empty epoll instance, then write to the pipe.
		if err := putUserSQE(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_EPOLL_WAIT,
			Fd:              epFD,
			AddrOrSpliceOff: uint64(outAddr),
			Len:             4,
			UserData:        10,
		}); err != nil {
			return err
		}
		sqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm EPOLL_WAIT = (%d, %v)", n, err)
		}

		doneWr := make(chan error, 1)
		go func() {
			_, werr := wFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("ep")), vfs.WriteOptions{})
			doneWr <- werr
		}()
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait armed EPOLL_WAIT: %w", err)
		}
		select {
		case werr := <-doneWr:
			if werr != nil {
				return fmt.Errorf("pipe write for epoll: %w", werr)
			}
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timed out waiting for pipe write for epoll goroutine")
		}
		cqe, err = getUserCQE(task, ringsAddr, params, cqSeq)
		if err != nil {
			return err
		}
		if cqe.UserData != 10 || cqe.Res != 1 {
			return fmt.Errorf("armed EPOLL_WAIT cqe = %+v, want UserData=10 Res=1", cqe)
		}
		cqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}
		var gotEv linux.EpollEvent
		if _, err := gotEv.CopyIn(task, outAddr); err != nil {
			return err
		}
		if gotEv.Events&linux.EPOLLIN == 0 || gotEv.Data != wantData {
			return fmt.Errorf("EPOLL_WAIT event = %+v, want EPOLLIN Data=%v", gotEv, wantData)
		}

		// EPOLL_CTL_MOD pipe data, EPOLL_CTL_DEL eventfd, verify immediate EPOLL_WAIT sees modified data.
		modData := [2]int32{0x99, 0xaa}
		if err := writeEv(linux.EpollEvent{Events: linux.EPOLLIN, Data: modData}); err != nil {
			return err
		}
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(rFD),
			AddrOrSpliceOff:  uint64(evAddr),
			Len:              linux.EPOLL_CTL_MOD,
			UserData:         11,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("EPOLL_CTL_MOD = (%+v, %v), want Res=0", cqe, err)
		}
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:           linux.IORING_OP_EPOLL_CTL,
			Fd:               epFD,
			OffOrAddrOrCmdOp: uint64(efdFD),
			Len:              linux.EPOLL_CTL_DEL,
			UserData:         12,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("EPOLL_CTL_DEL = (%+v, %v), want Res=0", cqe, err)
		}
		cqe, err = submitOne(linux.IOUringSqe{
			Opcode:          linux.IORING_OP_EPOLL_WAIT,
			Fd:              epFD,
			AddrOrSpliceOff: uint64(outAddr),
			Len:             4,
			UserData:        13,
		})
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("immediate EPOLL_WAIT = (%+v, %v), want Res=1", cqe, err)
		}
		if _, err := gotEv.CopyIn(task, outAddr); err != nil {
			return err
		}
		if gotEv.Data != modData {
			return fmt.Errorf("modified EPOLL_WAIT data = %v, want %v", gotEv.Data, modData)
		}

		// EPOLL_WAIT error cases: maxevents=0, overflow maxevents, non-epoll fd, bad fd.
		for _, tc := range []struct {
			name    string
			sqe     linux.IOUringSqe
			wantRes int32
		}{
			{
				name:    "maxevents=0",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_EPOLL_WAIT, Fd: epFD, AddrOrSpliceOff: uint64(outAddr), Len: 0, UserData: 20},
				wantRes: -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "maxevents>EP_MAX_EVENTS",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_EPOLL_WAIT, Fd: epFD, AddrOrSpliceOff: uint64(outAddr), Len: uint32(math.MaxInt32/sizeofEpollEvent) + 1, UserData: 21},
				wantRes: -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "non-epoll fd",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_EPOLL_WAIT, Fd: rFD, AddrOrSpliceOff: uint64(outAddr), Len: 1, UserData: 22},
				wantRes: -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name:    "bad fd",
				sqe:     linux.IOUringSqe{Opcode: linux.IORING_OP_EPOLL_WAIT, Fd: 9999, AddrOrSpliceOff: uint64(outAddr), Len: 1, UserData: 23},
				wantRes: -int32(linuxerr.EBADF.Errno()),
			},
		} {
			cqe, err := submitOne(tc.sqe)
			if err != nil || cqe.Res != tc.wantRes {
				return fmt.Errorf("EPOLL_WAIT(%s) = (%+v, %v), want Res=%d", tc.name, cqe, err, tc.wantRes)
			}
		}
		return nil
	})
}

func TestIOUringPollWakeRemoveRaceTaskHarness(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-task-race")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		rig := pollRaceRig{
			h:    h,
			ring: taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr},
		}
		rig.rFD, _, rig.rFile, rig.wFile, err = makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		defer rig.rFile.DecRef(task)
		defer rig.wFile.DecRef(task)

		const rounds = 4
		for i := range rounds {
			if err := rig.round(task, i); err != nil {
				return err
			}
		}
		return nil
	})
}

// pollRaceRig is a ring and a pipe for races between a pipe write and
// POLL_REMOVE.
type pollRaceRig struct {
	h     *ioUringTaskHarness
	ring  taskRingCursor
	rFD   int32
	rFile *vfs.FileDescription
	wFile *vfs.FileDescription
}

// round arms POLL_ADD on the empty pipe, then races a pipe write against
// POLL_REMOVE of that poll and verifies that the two CQEs agree.
func (p *pollRaceRig) round(task *kernel.Task, i int) error {
	pollUD := uint64(700 + i*2)
	remUD := pollUD + 1
	if err := submitPollInSQE(task, &p.ring, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_POLL_ADD,
		Fd:       p.rFD,
		UserData: pollUD,
	}); err != nil {
		return fmt.Errorf("round %d arm: %w", i, err)
	}

	// Race a real pipe write against POLL_REMOVE.
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = p.wFile.Write(p.h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("r")), vfs.WriteOptions{})
	})
	if err := p.ring.queue(task, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_POLL_REMOVE,
		Fd:              -1,
		AddrOrSpliceOff: pollUD,
		UserData:        remUD,
	}, 0); err != nil {
		wg.Wait()
		return err
	}
	if err := p.ring.publish(task); err != nil {
		wg.Wait()
		return err
	}
	if _, err := enterWithTimeout(task, p.ring.ringFD, p.h.scratch, 1, 2, 5*time.Second); err != nil {
		wg.Wait()
		return fmt.Errorf("round %d wait 2 CQEs: %w", i, err)
	}
	wg.Wait()

	cqes, err := collectCQEs(task, p.ring.ringsAddr, p.ring.params, &p.ring.cqHead, pollUD, remUD)
	if err != nil {
		return fmt.Errorf("round %d: %w", i, err)
	}
	if err := putUserU32(task, p.ring.ringsAddr+hostarch.Addr(p.ring.params.CqOff.Head), p.ring.cqHead); err != nil {
		return err
	}
	if err := checkPollRemoveRaceResult(cqes[pollUD].Res, cqes[remUD].Res); err != nil {
		return fmt.Errorf("round %d: %w", i, err)
	}

	var drain [8]byte
	_, _ = p.rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{})
	return nil
}

// checkPollRemoveRaceResult verifies that a poll and its POLL_REMOVE agree:
// a successful remove cancels the poll, and a remove that lost the race
// leaves the poll with POLLIN.
func checkPollRemoveRaceResult(pollRes, remRes int32) error {
	wantCancel := -int32(linuxerr.ECANCELED.Errno())
	wantNoEnt := -int32(linuxerr.ENOENT.Errno())
	wantAlready := -int32(linuxerr.EALREADY.Errno())
	switch {
	case remRes == 0:
		if pollRes != wantCancel {
			return fmt.Errorf("remove=0 but pollRes=%d want -ECANCELED", pollRes)
		}
	case remRes == wantNoEnt || remRes == wantAlready:
		if pollRes&linux.POLLIN == 0 {
			return fmt.Errorf("remove=%d but pollRes=%d want POLLIN", remRes, pollRes)
		}
	default:
		return fmt.Errorf("unexpected remRes=%d", remRes)
	}
	return nil
}
