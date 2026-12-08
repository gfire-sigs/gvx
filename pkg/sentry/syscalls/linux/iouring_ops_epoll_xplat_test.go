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
	"math"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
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

		// Submit one-shot POLL_ADD on empty pipe; it must arm without completing.
		sqe := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: 101,
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, 0, sqe, linux.POLLIN); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit oneshot = (%d, %v), want (1, nil)", n, err)
		}
		if tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || tail != 0 {
			return fmt.Errorf("cq.tail before write = (%d, %v), want (0, nil)", tail, err)
		}

		// Write to the real pipe from another goroutine and await the CQE.
		doneWr := make(chan error, 1)
		go func() {
			_, werr := wFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("hi")), vfs.WriteOptions{})
			doneWr <- werr
		}()
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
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
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 101 || cqe.Res&linux.POLLIN == 0 || cqe.Flags != 0 {
			return fmt.Errorf("oneshot cqe = %+v, want UserData=101 POLLIN Flags=0", cqe)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
			return err
		}

		// Drain pipe, then arm multishot POLL_ADD.
		var drain [8]byte
		if _, err := rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{}); err != nil {
			return err
		}
		msSQE := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			Len:      linux.IORING_POLL_ADD_MULTI,
			UserData: 202,
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, 1, msSQE, linux.POLLIN); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit multishot = (%d, %v), want (1, nil)", n, err)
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
		var sawCancel, sawRemOK bool
		for range 2 {
			cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
			if err != nil {
				return err
			}
			cqSeq++
			switch cqe.UserData {
			case 202:
				if cqe.Res != -int32(linuxerr.ECANCELED.Errno()) || cqe.Flags != 0 {
					return fmt.Errorf("removed target cqe = %+v, want -ECANCELED Flags=0", cqe)
				}
				sawCancel = true
			case 303:
				if cqe.Res != 0 || cqe.Flags != 0 {
					return fmt.Errorf("POLL_REMOVE cqe = %+v, want Res=0 Flags=0", cqe)
				}
				sawRemOK = true
			default:
				return fmt.Errorf("unexpected cqe %+v", cqe)
			}
		}
		if !sawCancel || !sawRemOK {
			return fmt.Errorf("missing expected CQEs: cancel=%v remOK=%v", sawCancel, sawRemOK)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}

		// A further write after removal must post no CQE.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("z")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 20*time.Millisecond); !linuxerr.Equals(linuxerr.ETIME, err) {
			return fmt.Errorf("wait after remove err = %v, want ETIME", err)
		}
		return nil
	})
}

func TestIOUringPollUpdateLevelAnd32Bits(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-update")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		rFD       int32
		wFD       int32
		rFile     *vfs.FileDescription
		wFile     *vfs.FileDescription
		sqSeq     uint32
		cqSeq     uint32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}

		rFD, wFD, rFile, wFile, err = makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		t.Cleanup(func() {
			sctx := h.k.SupervisorContext()
			rFile.DecRef(sctx)
			wFile.DecRef(sctx)
		})

		// 1. 32-bit EPOLLONESHOT overrides IORING_POLL_ADD_MULTI.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("a")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			Len:      linux.IORING_POLL_ADD_MULTI,
			UserData: 10,
		}, linux.POLLIN|linux.EPOLLONESHOT); err != nil {
			return err
		}
		sqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 1, 5*time.Second); err != nil {
			return fmt.Errorf("enter 32-bit oneshot: %w", err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
		if err != nil {
			return err
		}
		if cqe.UserData != 10 || cqe.Res&linux.POLLIN == 0 || cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("EPOLLONESHOT+MULTI cqe = %+v, want POLLIN without F_MORE", cqe)
		}
		cqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}

		// 2. Drain pipe, arm EPOLLEXCLUSIVE poll, reject UPDATE_EVENTS with EINVAL.
		var drain [8]byte
		if _, err := rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{}); err != nil {
			return err
		}
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: 20,
		}, linux.POLLIN|linux.EPOLLEXCLUSIVE); err != nil {
			return err
		}
		sqSeq++
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_POLL_REMOVE,
			Fd:              -1,
			AddrOrSpliceOff: 20,
			Len:             linux.IORING_POLL_UPDATE_EVENTS,
			UserData:        21,
		}, linux.POLLOUT); err != nil {
			return err
		}
		sqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 2, 1, 5*time.Second); err != nil {
			return fmt.Errorf("enter EPOLLEXCLUSIVE update: %w", err)
		}
		cqe, err = getUserCQE(task, ringsAddr, params, cqSeq)
		if err != nil {
			return err
		}
		if cqe.UserData != 21 || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("EPOLLEXCLUSIVE update cqe = %+v, want UserData=21 -EINVAL", cqe)
		}
		cqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}

		// Trigger the EPOLLEXCLUSIVE poll; return from h.run so TaskWork runs cleanly.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("b")), vfs.WriteOptions{}); err != nil {
			return err
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 0, 1, 5*time.Second); err != nil {
			return fmt.Errorf("wait EPOLLEXCLUSIVE poll: %w", err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
		if err != nil {
			return err
		}
		if cqe.UserData != 20 || cqe.Res&linux.POLLIN == 0 || uint32(cqe.Res)&linux.EPOLLEXCLUSIVE != 0 {
			return fmt.Errorf("EPOLLEXCLUSIVE poll cqe = %+v, want POLLIN without EPOLLEXCLUSIVE", cqe)
		}
		cqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}
		var drain [8]byte
		if _, err := rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{}); err != nil {
			return err
		}

		// 3. Arm POLL_ADD(POLLIN) on wFD (not readable), update user_data=31 and events=POLLOUT (immediately writable).
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       wFD,
			UserData: 30,
		}, linux.POLLIN); err != nil {
			return err
		}
		sqSeq++
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_POLL_REMOVE,
			Fd:               -1,
			AddrOrSpliceOff:  30,
			OffOrAddrOrCmdOp: 31,
			Len:              linux.IORING_POLL_UPDATE_USER_DATA | linux.IORING_POLL_UPDATE_EVENTS,
			UserData:         32,
		}, linux.POLLOUT); err != nil {
			return err
		}
		sqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
			return err
		}
		if n, err := enterWithTimeout(task, ringFD, h.scratch, 2, 2, 5*time.Second); err != nil || n != 2 {
			return fmt.Errorf("enter update events+user_data = (%d, %v), want (2, nil)", n, err)
		}
		var sawUpdated, sawUpdateOp bool
		for range 2 {
			cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
			if err != nil {
				return err
			}
			cqSeq++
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
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
			return err
		}

		// 4. POLL_REMOVE on missing user_data returns ENOENT.
		if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_POLL_REMOVE,
			Fd:              -1,
			AddrOrSpliceOff: 9999,
			UserData:        40,
		}, 0); err != nil {
			return err
		}
		sqSeq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 1, 5*time.Second); err != nil {
			return err
		}
		cqe, err = getUserCQE(task, ringsAddr, params, cqSeq)
		if err != nil {
			return err
		}
		if cqe.UserData != 40 || cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
			return fmt.Errorf("missing remove cqe = %+v, want -ENOENT", cqe)
		}
		return nil
	})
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
		if err := putUserSQEWithOpFlags(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: 601,
		}, linux.POLLIN); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm defer poll = (%d, %v)", n, err)
		}

		// Write to the pipe: NotifyEvent moves request from reqArmed to reqQueued
		// on the deferred list without running task work yet.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("q")), vfs.WriteOptions{}); err != nil {
			return err
		}

		// Updating an already-woken poll returns -EALREADY; GETEVENTS then drains
		// the queued poll completion.
		if err := putUserSQEWithOpFlags(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_POLL_REMOVE,
			Fd:               -1,
			AddrOrSpliceOff:  601,
			OffOrAddrOrCmdOp: 602,
			Len:              linux.IORING_POLL_UPDATE_USER_DATA,
			UserData:         603,
		}, 0); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 2, 5*time.Second); err != nil {
			return fmt.Errorf("enter update on queued poll: %w", err)
		}
		var sawAlready, sawOrigPoll bool
		for i := range uint32(2) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			switch cqe.UserData {
			case 603:
				if cqe.Res != -int32(linuxerr.EALREADY.Errno()) {
					return fmt.Errorf("update queued poll cqe = %+v, want -EALREADY", cqe)
				}
				sawAlready = true
			case 601:
				if cqe.Res&linux.POLLIN == 0 {
					return fmt.Errorf("original poll cqe = %+v, want POLLIN", cqe)
				}
				sawOrigPoll = true
			default:
				return fmt.Errorf("unexpected cqe = %+v", cqe)
			}
		}
		if !sawAlready || !sawOrigPoll {
			return fmt.Errorf("missing CQEs already=%v poll=%v", sawAlready, sawOrigPoll)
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
			return fmt.Errorf("arm poll on ringB = (%d, %v)", n, err)
		}

		// Submit a NOP on ring B; ring A must observe POLLIN with F_MORE.
		if err := putUserSQE(task, sqesB, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsB+hostarch.Addr(paramsB.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringBFD, 1, 1, 0, defaultTestEnterTimeout); err != nil || n != 1 {
			return fmt.Errorf("ringB NOP = (%d, %v)", n, err)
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
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		var sqSeq, cqSeq uint32
		const rounds = 4
		for i := range rounds {
			pollUD := uint64(700 + i*2)
			remUD := pollUD + 1
			if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:   linux.IORING_OP_POLL_ADD,
				Fd:       rFD,
				UserData: pollUD,
			}, linux.POLLIN); err != nil {
				return err
			}
			sqSeq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
			}); err != nil || n != 1 {
				return fmt.Errorf("round %d arm: (%d, %v)", i, n, err)
			}

			// Race a real pipe write against POLL_REMOVE.
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = wFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("r")), vfs.WriteOptions{})
			}()

			if err := putUserSQEWithOpFlags(task, sqesAddr, sqSeq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:          linux.IORING_OP_POLL_REMOVE,
				Fd:              -1,
				AddrOrSpliceOff: pollUD,
				UserData:        remUD,
			}, 0); err != nil {
				wg.Wait()
				return err
			}
			sqSeq++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqSeq); err != nil {
				wg.Wait()
				return err
			}
			if _, err := enterWithTimeout(task, ringFD, h.scratch, 1, 2, 5*time.Second); err != nil {
				wg.Wait()
				return fmt.Errorf("round %d wait 2 CQEs: %w", i, err)
			}
			wg.Wait()

			var pollRes, remRes int32
			var sawPoll, sawRem bool
			for range 2 {
				cqe, err := getUserCQE(task, ringsAddr, params, cqSeq)
				if err != nil {
					return err
				}
				cqSeq++
				switch cqe.UserData {
				case pollUD:
					if sawPoll {
						return fmt.Errorf("round %d: duplicate poll CQE", i)
					}
					sawPoll = true
					pollRes = cqe.Res
				case remUD:
					sawRem = true
					remRes = cqe.Res
				default:
					return fmt.Errorf("round %d: unexpected CQE %+v", i, cqe)
				}
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqSeq); err != nil {
				return err
			}
			if !sawPoll || !sawRem {
				return fmt.Errorf("round %d: missing CQE poll=%v rem=%v", i, sawPoll, sawRem)
			}
			wantCancel := -int32(linuxerr.ECANCELED.Errno())
			wantNoEnt := -int32(linuxerr.ENOENT.Errno())
			wantAlready := -int32(linuxerr.EALREADY.Errno())
			if remRes == 0 {
				if pollRes != wantCancel {
					return fmt.Errorf("round %d: remove=0 but pollRes=%d want -ECANCELED", i, pollRes)
				}
			} else if remRes == wantNoEnt || remRes == wantAlready {
				if pollRes&linux.POLLIN == 0 {
					return fmt.Errorf("round %d: remove=%d but pollRes=%d want POLLIN", i, remRes, pollRes)
				}
			} else {
				return fmt.Errorf("round %d: unexpected remRes=%d", i, remRes)
			}

			var drain [8]byte
			_, _ = rFile.Read(task, usermem.BytesIOSequence(drain[:]), vfs.ReadOptions{})
		}
		return nil
	})
}
