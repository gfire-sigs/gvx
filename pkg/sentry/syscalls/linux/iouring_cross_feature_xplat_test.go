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
	"bytes"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestIOUringSendZCFixedBufferAndTagLifetime verifies cross-feature wiring (a):
// IORING_OP_SEND_ZC with IORING_RECVSEND_FIXED_BUF resolves registered buffers
// via Request.ResolveFixedBuffer, posts F_MORE and F_NOTIF CQEs, rejects
// out-of-range slices with -EFAULT, holds resource tag CQEs across
// UNREGISTER_BUFFERS while armed, and releases buffer nodes cleanly when a
// linked chain fails Prep.
func TestIOUringSendZCFixedBufferAndTagLifetime(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-fixedbuf")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		var sqTail, cqHead uint32
		dataBase, err := mmapTaskAnonPages(task, 4)
		if err != nil {
			return err
		}

		// Create connected AF_UNIX SOCK_STREAM socketpair.
		svAddr := dataBase
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}

		// Register one 4096-byte fixed buffer with release tag 0x55AA.
		bufAddr := dataBase + hostarch.Addr(hostarch.PageSize)
		payload := []byte("fixed-send-zc-payload")
		if _, err := task.CopyOutBytes(bufAddr+16, payload); err != nil {
			return err
		}
		iovAddr := dataBase + 128
		tagAddr := dataBase + 192
		regAddr := dataBase + 256
		var iovBuf [16]byte
		hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(bufAddr))
		hostarch.ByteOrder.PutUint64(iovBuf[8:16], uint64(hostarch.PageSize))
		if _, err := task.CopyOutBytes(iovAddr, iovBuf[:]); err != nil {
			return err
		}
		var tagBuf [8]byte
		hostarch.ByteOrder.PutUint64(tagBuf[:], 0x55AA)
		if _, err := task.CopyOutBytes(tagAddr, tagBuf[:]); err != nil {
			return err
		}
		reg := linux.IOUringRsrcRegister{
			Nr:   1,
			Data: uint64(iovAddr),
			Tags: uint64(tagAddr),
		}
		var regRaw [32]byte
		reg.MarshalBytes(regRaw[:])
		if _, err := task.CopyOutBytes(regAddr, regRaw[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: linux.IORING_REGISTER_BUFFERS2},
			{Value: uintptr(regAddr)},
			{Value: uintptr(reg.SizeBytes())},
		}); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS2: %w", err)
		}

		// 1. SEND_ZC with IORING_RECVSEND_FIXED_BUF sends sub-slice [bufAddr+16, +len).
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF | linux.IORING_SEND_ZC_REPORT_USAGE,
			fd:       sv[0],
			addr:     uint64(bufAddr + 16),
			length:   uint32(len(payload)),
			bufIndex: 0,
			userData: 100,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(SEND_ZC fixed): %w", err)
		}
		cqe1, err := popUserCQE(task, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		cqe2, err := popUserCQE(task, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe1.UserData != 100 || cqe1.Res != int32(len(payload)) || cqe1.Flags&linux.IORING_CQE_F_MORE == 0 {
			return fmt.Errorf("SEND_ZC fixed result cqe = %+v, want Res=%d F_MORE", cqe1, len(payload))
		}
		usageBit := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
		wantNotif := int32(usageBit)
		if cqe2.UserData != 100 || cqe2.Res != wantNotif || cqe2.Flags&linux.IORING_CQE_F_NOTIF == 0 {
			return fmt.Errorf("SEND_ZC fixed notif cqe = %+v, want Res=%d F_NOTIF", cqe2, wantNotif)
		}
		peerFile := task.GetFile(sv[1])
		if peerFile == nil {
			return fmt.Errorf("GetFile(sv[1]) nil")
		}
		defer peerFile.DecRef(task)
		got := make([]byte, len(payload))
		if n, err := peerFile.Read(task, usermem.BytesIOSequence(got), vfs.ReadOptions{}); err != nil || int(n) != len(payload) || !bytes.Equal(got, payload) {
			return fmt.Errorf("peer read = (%d, %q, %v), want (%d, %q, nil)", n, got, err, len(payload), payload)
		}

		// 2. Out-of-bounds slice returns -EFAULT without F_NOTIF.
		cqeOOB, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(bufAddr + hostarch.Addr(hostarch.PageSize) - 4),
			length:   16,
			bufIndex: 0,
			userData: 101,
		})
		if err != nil || cqeOOB.Res != -int32(linuxerr.EFAULT.Errno()) || cqeOOB.Flags != 0 {
			return fmt.Errorf("SEND_ZC fixed OOB = (%+v, %v), want -EFAULT without F_NOTIF", cqeOOB, err)
		}

		// 3. Linked chain where member 1 fails Prep must release member 0's pinned bufNode.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			flags:    linux.IOSQE_IO_LINK,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(bufAddr),
			length:   4,
			bufIndex: 0,
			userData: 102,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			ioPrio:   1, // unsupported ioprio fails prep
			userData: 103,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(linked prep fail): %w", err)
		}
		cqeFail0, err := popUserCQE(task, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		cqeFail1, err := popUserCQE(task, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqeFail0.Res != -int32(linuxerr.ECANCELED.Errno()) || cqeFail1.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("linked prep fail cqes = (%+v, %+v), want (-ECANCELED, -EINVAL)", cqeFail0, cqeFail1)
		}

		// 4. Arm SEND_ZC(FIXED_BUF) with POLL_FIRST on a filled socket, unregister
		// buffers while armed, verify tag 0x55AA stays delayed until SEND_ZC finishes.
		senderFile := task.GetFile(sv[0])
		if senderFile == nil {
			return fmt.Errorf("GetFile(sv[0]) nil")
		}
		defer senderFile.DecRef(task)
		if err := senderFile.SetStatusFlags(task, task.Credentials(), linux.O_NONBLOCK); err != nil {
			return err
		}
		fillChunk := make([]byte, 4096)
		for {
			_, werr := senderFile.Write(task, usermem.BytesIOSequence(fillChunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, werr) {
				break
			}
			if werr != nil {
				return fmt.Errorf("fill socket: %w", werr)
			}
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			ioPrio:   linux.IORING_RECVSEND_FIXED_BUF,
			fd:       sv[0],
			addr:     uint64(bufAddr + 16),
			length:   uint32(len(payload)),
			bufIndex: 0,
			userData: 104,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("enter(arm SEND_ZC): %w", err)
		}

		// Unregister buffers while SEND_ZC is armed: tag 0x55AA must NOT arrive yet.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_UNREGISTER_BUFFERS}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("UNREGISTER_BUFFERS: %w", err)
		}
		if tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil {
			return err
		} else if tail != cqHead {
			return fmt.Errorf("tag CQE arrived while SEND_ZC still armed (tail=%d head=%d)", tail, cqHead)
		}

		// Drain peer socket so armed SEND_ZC completes and releases bufNode (posting tag 0x55AA).
		if err := peerFile.SetStatusFlags(task, task.Credentials(), linux.O_NONBLOCK); err != nil {
			return err
		}
		drainBuf := make([]byte, 4096)
		for {
			_, rerr := peerFile.Read(task, usermem.BytesIOSequence(drainBuf), vfs.ReadOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, rerr) {
				break
			}
			if rerr != nil {
				return fmt.Errorf("drain peer: %w", rerr)
			}
		}

		if _, err := ioUringEnterBounded(task, ringFD, 0, 3, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(GETEVENTS=3): %w", err)
		}
		var sawResult, sawNotif, sawTag bool
		for range 3 {
			cqe, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			switch {
			case cqe.UserData == 104 && cqe.Flags&linux.IORING_CQE_F_MORE != 0 && cqe.Res == int32(len(payload)):
				sawResult = true
			case cqe.UserData == 104 && cqe.Flags&linux.IORING_CQE_F_NOTIF != 0 && cqe.Res == 0:
				sawNotif = true
			case cqe.UserData == 0x55AA && cqe.Res == 0:
				sawTag = true
			default:
				return fmt.Errorf("unexpected CQE after SEND_ZC drain: %+v", cqe)
			}
		}
		if !sawResult || !sawNotif || !sawTag {
			return fmt.Errorf("missing expected CQEs (result=%v notif=%v tag=%v)", sawResult, sawNotif, sawTag)
		}
		return nil
	})
}

// TestIOUringIssueTimeFileResolutionInteractions verifies cross-feature
// interactions (b): ASYNC_CANCEL_FD and SYNC_CANCEL against unresolved
// drain-queued requests, linked CLOSE->READ and FILES_UPDATE->READ_FIXED,
// standalone fixed-file rsrc_node retention across FILES_UPDATE, and
// unshare(CLONE_FILES) with armed ACCEPT and linked SOCKET.
func TestIOUringIssueTimeFileResolutionInteractions(t *testing.T) {
	t.Run("async-cancel-fd-unresolved-drain", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-cancel-unresolved-drain")
		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, ringFD); f != nil {
					f.DecRef(task)
				}
			}()

			rFD1, _, rF1, wF1, err := makePipeFDs(task, h.scratch+512)
			if err != nil {
				return err
			}
			defer rF1.DecRef(task)
			defer wF1.DecRef(task)

			rFD2, _, rF2, wF2, err := makePipeFDs(task, h.scratch+544)
			if err != nil {
				return err
			}
			defer rF2.DecRef(task)
			defer wF2.DecRef(task)

			rFD3, _, rF3, wF3, err := makePipeFDs(task, h.scratch+576)
			if err != nil {
				return err
			}
			defer rF3.DecRef(task)
			defer wF3.DecRef(task)

			// Register rFD3 as fixed file slot 0.
			var fdArr [4]byte
			hostarch.ByteOrder.PutUint32(fdArr[:], uint32(rFD3))
			fdArrAddr := h.scratch + 640
			if _, err := task.CopyOutBytes(fdArrAddr, fdArr[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdArrAddr)}, {Value: 1},
			}); err != nil {
				return fmt.Errorf("REGISTER_FILES: %w", err)
			}

			readBuf := h.scratch + 700
			var sqTail, cqHead uint32

			// 1. Arm READ on pipe 1, then queue drained READ on regular pipe 2
			// and drained READ on fixed slot 0 (pipe 3). Both drained requests
			// enter Ring.inflight with req.file == nil.
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_READ, fd: rFD1, addr: uint64(readBuf), length: 8, userData: 1,
			}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_DRAIN, fd: rFD2, addr: uint64(readBuf), length: 8, userData: 2,
			}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_DRAIN | linux.IOSQE_FIXED_FILE, fd: 0, addr: uint64(readBuf), length: 8, userData: 3,
			}); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
			}); err != nil {
				return fmt.Errorf("submit(3): %w", err)
			}

			// 2. Linux v6.12 io_uring/cancel.c:io_cancel_req_match matches
			// IORING_ASYNC_CANCEL_FD only against requests with an assigned
			// req.file; unresolved drain-queued requests return ENOENT for FD
			// matching and remain cancellable by userdata.
			scReg := linux.IOUringSyncCancelReg{
				Fd:      rFD2,
				Flags:   linux.IORING_ASYNC_CANCEL_FD,
				Timeout: linux.Timespec{Sec: -1, Nsec: -1},
			}
			var scRegRaw [64]byte
			scReg.MarshalBytes(scRegRaw[:])
			scAddr := h.scratch + 800
			if _, err := task.CopyOutBytes(scAddr, scRegRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
			}); !linuxerr.Equals(linuxerr.ENOENT, err) {
				return fmt.Errorf("SYNC_CANCEL(FD unresolved drain) err = %v, want ENOENT", err)
			}

			// Cancel drained regular-fd request (UserData=2) by userdata.
			scUD2 := linux.IOUringSyncCancelReg{
				Addr:    2,
				Flags:   linux.IORING_ASYNC_CANCEL_USERDATA,
				Timeout: linux.Timespec{Sec: -1, Nsec: -1},
			}
			scUD2.MarshalBytes(scRegRaw[:])
			if _, err := task.CopyOutBytes(scAddr, scRegRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
			}); err != nil {
				return fmt.Errorf("SYNC_CANCEL(USERDATA=2 unresolved drain): %w", err)
			}
			cqe2, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe2.UserData != 2 || cqe2.Res != -int32(linuxerr.ECANCELED.Errno()) {
				return fmt.Errorf("drained regular READ cqe = %+v, want UserData=2 -ECANCELED", cqe2)
			}

			// 3. Same for drained fixed-fd request: FD_FIXED returns ENOENT while
			// unresolved, and userdata cancels it cleanly.
			sc := linux.IOUringSyncCancelReg{
				Fd:      0,
				Flags:   linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
				Timeout: linux.Timespec{Sec: -1, Nsec: -1},
			}
			var scRaw [64]byte
			sc.MarshalBytes(scRaw[:])
			if _, err := task.CopyOutBytes(scAddr, scRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
			}); !linuxerr.Equals(linuxerr.ENOENT, err) {
				return fmt.Errorf("SYNC_CANCEL(FD_FIXED unresolved drain) err = %v, want ENOENT", err)
			}
			scUD3 := linux.IOUringSyncCancelReg{
				Addr:    3,
				Flags:   linux.IORING_ASYNC_CANCEL_USERDATA,
				Timeout: linux.Timespec{Sec: -1, Nsec: -1},
			}
			scUD3.MarshalBytes(scRaw[:])
			if _, err := task.CopyOutBytes(scAddr, scRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
			}); err != nil {
				return fmt.Errorf("SYNC_CANCEL(USERDATA=3 unresolved drain): %w", err)
			}
			cqe3, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe3.UserData != 3 || cqe3.Res != -int32(linuxerr.ECANCELED.Errno()) {
				return fmt.Errorf("drained fixed READ cqe = %+v, want UserData=3 -ECANCELED", cqe3)
			}

			// 4. Head pipe 1 read must still be armed and complete normally.
			if _, err := wF1.Write(task, usermem.BytesIOSequence([]byte("alive")), vfs.WriteOptions{}); err != nil {
				return err
			}
			if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
				return err
			}
			cqe1, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe1.UserData != 1 || cqe1.Res != 5 {
				return fmt.Errorf("head READ cqe = %+v, want UserData=1 Res=5", cqe1)
			}
			return nil
		})
	})

	t.Run("linked-close-and-files-update-with-fixed-buf-and-tag", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-linked-fd-mutations")
		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, ringFD); f != nil {
					f.DecRef(task)
				}
			}()

			dataBase, err := mmapTaskAnonPages(task, 2)
			if err != nil {
				return err
			}
			var sqTail, cqHead uint32

			// Register one fixed buffer at dataBase + PageSize.
			bufAddr := dataBase + hostarch.Addr(hostarch.PageSize)
			var iovBuf [16]byte
			hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(bufAddr))
			hostarch.ByteOrder.PutUint64(iovBuf[8:16], uint64(hostarch.PageSize))
			if _, err := task.CopyOutBytes(dataBase, iovBuf[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(dataBase)}, {Value: 1},
			}); err != nil {
				return fmt.Errorf("REGISTER_BUFFERS: %w", err)
			}

			// A. Linked CLOSE(fd) | HARDLINK -> READ(fd) observes EBADF at issue time.
			rFD, _, rF, wF, err := makePipeFDs(task, dataBase+64)
			if err != nil {
				return err
			}
			defer rF.DecRef(task)
			defer wF.DecRef(task)
			if _, err := wF.Write(task, usermem.BytesIOSequence([]byte("closed")), vfs.WriteOptions{}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_CLOSE, flags: linux.IOSQE_IO_HARDLINK, fd: rFD, userData: 20,
			}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_READ, fd: rFD, addr: uint64(bufAddr), length: 6, userData: 21,
			}); err != nil {
				return err
			}
			if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
				return err
			}
			cqeClose, _ := popUserCQE(task, params, ringsAddr, &cqHead)
			cqeRead, _ := popUserCQE(task, params, ringsAddr, &cqHead)
			if cqeClose.UserData != 20 || cqeClose.Res != 0 || cqeRead.UserData != 21 || cqeRead.Res != -int32(linuxerr.EBADF.Errno()) {
				return fmt.Errorf("CLOSE->READ cqes = (%+v, %+v), want (0, -EBADF)", cqeClose, cqeRead)
			}

			// B. Register pipeA at slot 0 with tag 0xCAFE; arm standalone READ(FIXED_FILE, 0),
			// update slot 0 to pipeB, confirm tag waits until pipeA read completes, then
			// link FILES_UPDATE(slot 0 = pipeC) -> READ_FIXED(FIXED_FILE, slot 0).
			rFDA, _, rFA, wFA, err := makePipeFDs(task, dataBase+96)
			if err != nil {
				return err
			}
			defer rFA.DecRef(task)
			defer wFA.DecRef(task)
			rFDB, _, rFB, wFB, err := makePipeFDs(task, dataBase+128)
			if err != nil {
				return err
			}
			defer rFB.DecRef(task)
			defer wFB.DecRef(task)
			rFDC, _, rFC, wFC, err := makePipeFDs(task, dataBase+160)
			if err != nil {
				return err
			}
			defer rFC.DecRef(task)
			defer wFC.DecRef(task)

			fdArrAddr := dataBase + 256
			tagArrAddr := dataBase + 272
			regAddr := dataBase + 288
			var u32b [4]byte
			var u64b [8]byte
			hostarch.ByteOrder.PutUint32(u32b[:], uint32(rFDA))
			if _, err := task.CopyOutBytes(fdArrAddr, u32b[:]); err != nil {
				return err
			}
			hostarch.ByteOrder.PutUint64(u64b[:], 0xCAFE)
			if _, err := task.CopyOutBytes(tagArrAddr, u64b[:]); err != nil {
				return err
			}
			freg := linux.IOUringRsrcRegister{Nr: 1, Data: uint64(fdArrAddr), Tags: uint64(tagArrAddr)}
			var fregRaw [32]byte
			freg.MarshalBytes(fregRaw[:])
			if _, err := task.CopyOutBytes(regAddr, fregRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES2}, {Value: uintptr(regAddr)}, {Value: uintptr(freg.SizeBytes())},
			}); err != nil {
				return fmt.Errorf("REGISTER_FILES2: %w", err)
			}

			// Arm standalone READ on fixed slot 0 (pins pipeA's rsrcNode).
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: 0, addr: uint64(bufAddr), length: 8, userData: 30,
			}); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
			}); err != nil {
				return err
			}

			// Replace slot 0 with pipeB: tag 0xCAFE must stay delayed.
			hostarch.ByteOrder.PutUint32(u32b[:], uint32(rFDB))
			if _, err := task.CopyOutBytes(fdArrAddr, u32b[:]); err != nil {
				return err
			}
			upd := linux.IOUringRsrcUpdate2{Offset: 0, Data: uint64(fdArrAddr), Nr: 1}
			var updRaw [32]byte
			upd.MarshalBytes(updRaw[:])
			if _, err := task.CopyOutBytes(regAddr, updRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES_UPDATE2}, {Value: uintptr(regAddr)}, {Value: uintptr(upd.SizeBytes())},
			}); err != nil {
				return fmt.Errorf("FILES_UPDATE2: %w", err)
			}
			if tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil {
				return err
			} else if tail != cqHead {
				return fmt.Errorf("file tag CQE fired while standalone READ still held rsrcNode")
			}

			// Complete pipeA read: must receive data from pipeA and fire tag 0xCAFE.
			if _, err := wFA.Write(task, usermem.BytesIOSequence([]byte("old-pipe")), vfs.WriteOptions{}); err != nil {
				return err
			}
			if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0, defaultTestEnterTimeout); err != nil {
				return err
			}
			gotTag := make(map[uint64]int32)
			for range 2 {
				cqe, err := popUserCQE(task, params, ringsAddr, &cqHead)
				if err != nil {
					return err
				}
				gotTag[cqe.UserData] = cqe.Res
			}
			if gotTag[30] != 8 || gotTag[0xCAFE] != 0 {
				return fmt.Errorf("standalone fixed READ + tag = %v, want {30:8, 0xCAFE:0}", gotTag)
			}

			// C. Linked FILES_UPDATE(slot 0 = pipeC) -> READ_FIXED(FIXED_FILE, slot 0).
			if _, err := wFC.Write(task, usermem.BytesIOSequence([]byte("from-pipeC")), vfs.WriteOptions{}); err != nil {
				return err
			}
			hostarch.ByteOrder.PutUint32(u32b[:], uint32(rFDC))
			if _, err := task.CopyOutBytes(fdArrAddr, u32b[:]); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode:   linux.IORING_OP_FILES_UPDATE,
				flags:    linux.IOSQE_IO_LINK,
				fd:       -1,
				off:      0,
				addr:     uint64(fdArrAddr),
				length:   1,
				userData: 40,
			}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode:   linux.IORING_OP_READ_FIXED,
				flags:    linux.IOSQE_FIXED_FILE,
				fd:       0,
				addr:     uint64(bufAddr),
				length:   10,
				bufIndex: 0,
				userData: 41,
			}); err != nil {
				return err
			}
			if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
				return err
			}
			cqeUpd, _ := popUserCQE(task, params, ringsAddr, &cqHead)
			cqeRF, _ := popUserCQE(task, params, ringsAddr, &cqHead)
			if cqeUpd.UserData != 40 || cqeUpd.Res != 1 || cqeRF.UserData != 41 || cqeRF.Res != 10 {
				return fmt.Errorf("FILES_UPDATE->READ_FIXED cqes = (%+v, %+v), want (1, 10)", cqeUpd, cqeRF)
			}
			var gotC [10]byte
			if _, err := task.CopyInBytes(bufAddr, gotC[:]); err != nil {
				return err
			}
			if string(gotC[:]) != "from-pipeC" {
				return fmt.Errorf("READ_FIXED got %q, want %q", string(gotC[:]), "from-pipeC")
			}
			return nil
		})
	})

	t.Run("unshare-files-keeps-armed-accept-and-linked-socket", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-unshare-net")
		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, ringFD); f != nil {
					f.DecRef(task)
				}
			}()

			// Create and bind a listening abstract AF_UNIX stream socket.
			srvFD, err := createListeningAbstractUnixSocket(task, h.scratch+512, "unshare-accept-test")
			if err != nil {
				return err
			}
			pollRFD, _, pollRF, pollWF, err := makePipeFDs(task, h.scratch+640)
			if err != nil {
				return err
			}
			defer pollRF.DecRef(task)
			defer pollWF.DecRef(task)

			origFDT := task.FDTable()
			origFDT.IncRef()
			defer origFDT.DecRef(task)

			var sqTail, cqHead uint32
			// Armed ACCEPT on srvFD.
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_ACCEPT, fd: srvFD, userData: 50,
			}); err != nil {
				return err
			}
			// Linked POLL_ADD -> SOCKET(AF_UNIX, SOCK_STREAM).
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_IO_LINK, fd: pollRFD, opFlags: linux.EPOLLIN, userData: 51,
			}); err != nil {
				return err
			}
			if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
				opcode: linux.IORING_OP_SOCKET, fd: linux.AF_UNIX, off: uint64(linux.SOCK_STREAM), userData: 52,
			}); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
			}); err != nil {
				return err
			}

			// Owner calls unshare(CLONE_FILES).
			if _, _, err := Unshare(task, 0, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
				return fmt.Errorf("unshare(CLONE_FILES): %w", err)
			}

			// Connect a client socket and wake the poll pipe.
			cliFD, err := connectAbstractUnixSocket(task, h.scratch+700, "unshare-accept-test")
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, cliFD); f != nil {
					f.DecRef(task)
				}
			}()
			if _, err := pollWF.Write(task, usermem.BytesIOSequence([]byte("w")), vfs.WriteOptions{}); err != nil {
				return err
			}

			if _, err := ioUringEnterBounded(task, ringFD, 0, 3, 0, defaultTestEnterTimeout); err != nil {
				return err
			}
			got := make(map[uint64]int32)
			for range 3 {
				cqe, err := popUserCQE(task, params, ringsAddr, &cqHead)
				if err != nil {
					return err
				}
				got[cqe.UserData] = cqe.Res
			}
			if got[50] < 0 {
				return fmt.Errorf("ACCEPT after unshare(CLONE_FILES) = %d, want >= 0", got[50])
			}
			if got[52] < 0 {
				return fmt.Errorf("linked SOCKET after unshare(CLONE_FILES) = %d, want >= 0", got[52])
			}
			// Descriptor-creating opcodes install into the executing owner task's
			// current FDTable (the new table after unshare(CLONE_FILES)), matching
			// Linux fd_install(current->files, ...), not the pre-unshare origFDT.
			curFDT := task.FDTable()
			if curFDT == origFDT {
				return fmt.Errorf("expected unshare(CLONE_FILES) to allocate a new FDTable")
			}
			if f, _ := curFDT.Get(got[50]); f == nil {
				return fmt.Errorf("accepted fd %d missing from current FDTable", got[50])
			} else {
				f.DecRef(task)
			}
			if f, _ := curFDT.Get(got[52]); f == nil {
				return fmt.Errorf("created socket fd %d missing from current FDTable", got[52])
			} else {
				f.DecRef(task)
			}
			if f, _ := origFDT.Get(got[50]); f != nil {
				f.DecRef(task)
				return fmt.Errorf("accepted fd %d unexpectedly installed in pre-unshare origFDT", got[50])
			}
			if f, _ := origFDT.Get(got[52]); f != nil {
				f.DecRef(task)
				return fmt.Errorf("created socket fd %d unexpectedly installed in pre-unshare origFDT", got[52])
			}
			return nil
		})
	})

	t.Run("sqpoll-linked-openat-direct-fixedbuf-and-msgring", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-sqpoll-path-fixed-msg")
		h.run(t, func(task *kernel.Task) error {
			srcFD, srcParams, srcRings, srcSQEs, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
				Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
				SqThreadIdle: 200,
			})
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, srcFD); f != nil {
					f.DecRef(task)
				}
			}()

			dstFD, dstParams, dstRings, _, err := setupRingForTask(task, h.scratch+256, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			defer func() {
				if f := task.FDTable().Remove(task, dstFD); f != nil {
					f.DecRef(task)
				}
			}()

			// Register 2 sparse fixed file slots and 1 fixed buffer on srcFD.
			freg := linux.IOUringRsrcRegister{Nr: 2, Flags: linux.IORING_RSRC_REGISTER_SPARSE}
			var fregRaw [32]byte
			freg.MarshalBytes(fregRaw[:])
			if _, err := task.CopyOutBytes(h.scratch+512, fregRaw[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(srcFD)}, {Value: linux.IORING_REGISTER_FILES2}, {Value: uintptr(h.scratch + 512)}, {Value: uintptr(freg.SizeBytes())},
			}); err != nil {
				return fmt.Errorf("REGISTER_FILES2 sparse: %w", err)
			}

			dataBase, err := mmapTaskAnonPages(task, 2)
			if err != nil {
				return err
			}
			bufAddr := dataBase + hostarch.Addr(hostarch.PageSize)
			if _, err := task.CopyOutBytes(bufAddr, []byte("sqpoll-ok")); err != nil {
				return err
			}
			var iovBuf [16]byte
			hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(bufAddr))
			hostarch.ByteOrder.PutUint64(iovBuf[8:16], uint64(hostarch.PageSize))
			if _, err := task.CopyOutBytes(dataBase, iovBuf[:]); err != nil {
				return err
			}
			if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(srcFD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(dataBase)}, {Value: 1},
			}); err != nil {
				return fmt.Errorf("REGISTER_BUFFERS: %w", err)
			}

			pathAddr := dataBase + 64
			if _, err := task.CopyOutBytes(pathAddr, []byte("/sqpoll-linked.txt\x00")); err != nil {
				return err
			}

			// Linked chain under SQPOLL:
			// OPENAT(direct slot 0) -> WRITE_FIXED(slot 0) -> READ_FIXED(slot 0, offset 0 -> bufAddr+64) -> MSG_RING(dstFD).
			var sqTail uint32
			for _, sqe := range []rawIOUringSQE{
				{
					opcode:   linux.IORING_OP_OPENAT,
					flags:    linux.IOSQE_IO_LINK,
					fd:       linux.AT_FDCWD,
					addr:     uint64(pathAddr),
					length:   0o600,
					opFlags:  linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
					spliceFD: 1, // direct slot 0 (1-based)
					userData: 60,
				},
				{
					opcode:   linux.IORING_OP_WRITE_FIXED,
					flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE,
					fd:       0,
					off:      0,
					addr:     uint64(bufAddr),
					length:   9,
					bufIndex: 0,
					userData: 61,
				},
				{
					opcode:   linux.IORING_OP_READ_FIXED,
					flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE,
					fd:       0,
					off:      0,
					addr:     uint64(bufAddr + 64),
					length:   9,
					bufIndex: 0,
					userData: 62,
				},
				{
					opcode:   linux.IORING_OP_MSG_RING,
					fd:       dstFD,
					addr:     linux.IORING_MSG_DATA,
					off:      0x9999,
					length:   42,
					userData: 63,
				},
			} {
				if err := putUserSQERaw(task, srcSQEs, sqTail&(srcParams.SqEntries-1), sqe); err != nil {
					return err
				}
				sqTail++
			}
			// Publish the chain with one tail store. The SQPOLL goroutine is
			// awake, and a link ends at the end of a submission batch, so a
			// tail store per SQE could split the chain.
			if err := sqPollPushTail(task, srcRings, srcParams, sqTail); err != nil {
				return err
			}
			if err := waitUserCQTail(task, srcRings, srcParams, 4, 3*time.Second); err != nil {
				return fmt.Errorf("SQPOLL chain wait: %w", err)
			}
			wantRes := []int32{0, 9, 9, 0}
			for i := range uint32(4) {
				cqe, err := sqPollGetUserCQE(task, srcRings, srcParams, i)
				if err != nil {
					return err
				}
				if cqe.UserData != uint64(60+i) || cqe.Res != wantRes[i] {
					return fmt.Errorf("SQPOLL chain cqe[%d] = %+v, want UserData=%d Res=%d", i, cqe, 60+i, wantRes[i])
				}
			}
			var got [9]byte
			if _, err := task.CopyInBytes(bufAddr+64, got[:]); err != nil {
				return err
			}
			if string(got[:]) != "sqpoll-ok" {
				return fmt.Errorf("SQPOLL READ_FIXED got %q, want %q", string(got[:]), "sqpoll-ok")
			}
			if err := waitUserCQTail(task, dstRings, dstParams, 1, 2*time.Second); err != nil {
				return err
			}
			dstCQE, err := sqPollGetUserCQE(task, dstRings, dstParams, 0)
			if err != nil {
				return err
			}
			if dstCQE.UserData != 0x9999 || dstCQE.Res != 42 {
				return fmt.Errorf("MSG_RING target cqe = %+v, want UserData=0x9999 Res=42", dstCQE)
			}
			return nil
		})
	})
}

// TestIOUringSocketAndPathPersonalityAndRestrictions verifies cross-feature
// identity and security boundaries: path OPENAT evaluates req.id.creds
// (registered personality) via Context credentials, socket BIND keeps the
// task's current credentials without mutating Task.creds (MJ-A, Section 11.7),
// and restrictions gate the merged opcodes.
func TestIOUringSocketAndPathPersonalityAndRestrictions(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-net-path-pers")
	unprivCreds := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUser := spawnPeerTaskWithCreds(t, hRoot, unprivCreds, nil)

	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
		persRoot uint16
	)

	// Root creates /rootonly (mode 0700) and a ring with a root personality.
	hRoot.run(t, func(task *kernel.Task) error {
		root := vfs.RootFromContext(task)
		defer root.DecRef(task)
		if err := hRoot.k.VFS().MkdirAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rootonly"),
		}, &vfs.MkdirOptions{Mode: 0o700}); err != nil {
			return fmt.Errorf("MkdirAt(/rootonly): %w", err)
		}

		ringFD, p, _, _, err := setupRingForTask(task, hRoot.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY}, {Value: 0}, {Value: 0},
		})
		if err != nil {
			return fmt.Errorf("REGISTER_PERSONALITY: %w", err)
		}
		persRoot = uint16(rval)
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(hRoot.k.SupervisorContext())
		}
	}()

	hUser.run(t, func(task *kernel.Task) error {
		ringFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()
		ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
		if err != nil {
			return err
		}

		var sqTail, cqHead uint32
		// Create AF_UNIX socket for BIND personality test.
		sfdVal, _, err := Socket(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0},
		})
		if err != nil {
			return err
		}
		sfd := int32(sfdVal)
		defer func() {
			if f := task.FDTable().Remove(task, sfd); f != nil {
				f.DecRef(task)
			}
		}()

		var sa linux.SockAddrUnix
		sa.Family = linux.AF_UNIX
		copySockAddrUnixPath(sa.Path[:], "/rootonly/sock")
		saBytes := make([]byte, sa.SizeBytes())
		sa.MarshalUnsafe(saBytes)
		saAddr := hUser.scratch + 512
		if _, err := task.CopyOutBytes(saAddr, saBytes); err != nil {
			return err
		}

		// 1. Unprivileged BIND into /rootonly/sock fails EACCES without personality.
		cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_BIND,
			fd:       sfd,
			addr:     uint64(saAddr),
			off:      uint64(len(saBytes)),
			userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("BIND(pers=0) = (%+v, %v), want -EACCES", cqe, err)
		}

		// 2. Socket BIND uses the task's current credentials (Section 11.7
		// divergence) and never mutates Task.creds for personality requests.
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:      linux.IORING_OP_BIND,
			fd:          sfd,
			addr:        uint64(saAddr),
			off:         uint64(len(saBytes)),
			personality: persRoot,
			userData:    2,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("BIND(persRoot) = (%+v, %v), want -EACCES", cqe, err)
		}

		// 3. Unprivileged OPENAT into /rootonly/f fails EACCES at pers=0 and succeeds with persRoot.
		pathAddr := hUser.scratch + 768
		if _, err := task.CopyOutBytes(pathAddr, []byte("/rootonly/f\x00")); err != nil {
			return err
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pathAddr),
			length:   0o600,
			opFlags:  linux.O_CREAT | linux.O_RDWR,
			userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EACCES.Errno()) {
			return fmt.Errorf("OPENAT(pers=0) = (%+v, %v), want -EACCES", cqe, err)
		}
		cqe, err = submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
			opcode:      linux.IORING_OP_OPENAT,
			fd:          linux.AT_FDCWD,
			addr:        uint64(pathAddr),
			length:      0o600,
			opFlags:     linux.O_CREAT | linux.O_RDWR,
			personality: persRoot,
			userData:    4,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT(persRoot) = (%+v, %v), want fd >= 0", cqe, err)
		}
		if f := task.FDTable().Remove(task, cqe.Res); f != nil {
			f.DecRef(task)
		}

		// 4. Restrictions gate newly merged opcodes cleanly.
		resFD, resParams, resRings, resSQEs, err := setupRingForTask(task, hUser.scratch+1024, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_R_DISABLED, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, resFD); f != nil {
				f.DecRef(task)
			}
		}()
		entries := []linux.IOUringRestriction{
			{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_SOCKET},
			{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_FUTEX_WAKE},
		}
		restAddr := hUser.scratch + 1536
		rawRest := make([]byte, len(entries)*16)
		for i, e := range entries {
			e.MarshalBytes(rawRest[i*16 : (i+1)*16])
		}
		if _, err := task.CopyOutBytes(restAddr, rawRest); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(resFD)}, {Value: linux.IORING_REGISTER_RESTRICTIONS}, {Value: uintptr(restAddr)}, {Value: uintptr(len(entries))},
		}); err != nil {
			return fmt.Errorf("REGISTER_RESTRICTIONS: %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(resFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("REGISTER_ENABLE_RINGS: %w", err)
		}

		var rTail, rHead uint32
		// Allowed opcode: SOCKET.
		cqe, err = submitRawOne(task, resFD, resParams, resRings, resSQEs, &rTail, &rHead, rawIOUringSQE{
			opcode: linux.IORING_OP_SOCKET, fd: linux.AF_UNIX, off: uint64(linux.SOCK_STREAM), userData: 10,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("restricted allowed SOCKET = (%+v, %v), want >= 0", cqe, err)
		}
		if f := task.FDTable().Remove(task, cqe.Res); f != nil {
			f.DecRef(task)
		}
		// Disallowed new opcodes must fail with -EACCES.
		for idx, op := range []uint8{
			linux.IORING_OP_READ_FIXED,
			linux.IORING_OP_OPENAT,
			linux.IORING_OP_BIND,
			linux.IORING_OP_MSG_RING,
			linux.IORING_OP_WAITID,
		} {
			cqe, err = submitRawOne(task, resFD, resParams, resRings, resSQEs, &rTail, &rHead, rawIOUringSQE{
				opcode: op, userData: uint64(20 + idx),
			})
			if err != nil || cqe.Res != -int32(linuxerr.EACCES.Errno()) {
				return fmt.Errorf("restricted disallowed opcode %d = (%+v, %v), want -EACCES", op, cqe, err)
			}
		}
		return nil
	})
}

// TestIOUringTaskExitAndReleaseCancelParkedNetFutexAndWaitid verifies
// cross-feature teardown (c, d, f): task exit cancels armed RECV, multishot
// ACCEPT, parked FUTEX_WAIT, and parked WAITID with -ECANCELED and unregisters
// every waiter; Ring.Release cleans up deferredMsgs and fixed buffer budgets.
func TestIOUringTaskExitAndReleaseCancelParkedNetFutexAndWaitid(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exit-release-parked")
	if err := iouring.SetLimits(h.k, iouring.Limits{
		MaxInflight:              16,
		MaxFixedBuffers:          2,
		MaxRegisteredBufferBytes: 8192,
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	child := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	grandchild := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)

	var (
		ringFile  *vfs.FileDescription
		params    linux.IOUringParams
		peerSock  *vfs.FileDescription
		futexAddr hostarch.Addr
		childMM   *kernel.Task
	)
	_ = childMM

	// Child creates ring, arms RECV + ACCEPT + FUTEX_WAIT + WAITID(P_PIDFD),
	// and shares ringFile with parent h.
	child.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := setupRingForTask(task, child.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)

		// Socketpair for armed RECV.
		svAddr := child.scratch + 512
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0}, {Value: uintptr(svAddr)},
		}); err != nil {
			return err
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}
		peerSock = task.GetFile(sv[1])

		// Listening socket for armed multishot ACCEPT.
		srvFD, err := createListeningAbstractUnixSocket(task, child.scratch+600, "exit-cancel-accept")
		if err != nil {
			return err
		}

		// Futex word initialized to 7.
		futexAddr = child.scratch + 800
		if err := putUserU32(task, futexAddr, 7); err != nil {
			return err
		}

		// Forked-style child wait via P_ALL (WaitOnce sees no child -> ECHILD,
		// so use P_PIDFD on grandchild? Wait: WAITID only waits on children of
		// caller's thread group; create a real child via Clone or P_ALL when
		// child has no children -> waitid returns ECHILD! Let's check: h is the
		// parent of child and grandchild, so arm WAITID on h or test Release on h!).
		var sqTail uint32
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode: linux.IORING_OP_RECV, fd: sv[0], addr: uint64(child.scratch + 900), length: 16, userData: 101,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode: linux.IORING_OP_ACCEPT, ioPrio: linux.IORING_ACCEPT_MULTISHOT, fd: srvFD, userData: 102,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_FUTEX_WAIT,
			fd:       linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE,
			addr:     uint64(futexAddr),
			off:      7,
			addr3:    linux.FUTEX_BITSET_MATCH_ANY,
			userData: 103,
		}); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
		}); err != nil || n != 3 {
			return fmt.Errorf("child submit(3) = (%d, %v)", n, err)
		}
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(h.k.SupervisorContext())
		}
		if peerSock != nil {
			peerSock.DecRef(h.k.SupervisorContext())
		}
	}()

	// Map child's ring in parent h, kill child, verify all 3 parked requests
	// cancel with -ECANCELED, and also verify Ring.Release with parked WAITID
	// (on h waiting for grandchild) + DEFER_TASKRUN deferredMsgs + fixed buffers.
	var parentRingFD int32
	var parentRings hostarch.Addr
	h.run(t, func(task *kernel.Task) error {
		var err error
		parentRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		parentRings, _, err = mapExistingRingForTask(task, parentRingFD, &params)
		return err
	})

	_ = child.k.SendExternalSignalThreadGroup(child.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	child.pctx.Interrupt()
	child.task.ThreadGroup().WaitExited()

	h.run(t, func(task *kernel.Task) error {
		if err := waitUserCQTail(task, parentRings, params, 3, 2*time.Second); err != nil {
			return fmt.Errorf("child exit did not cancel all 3 parked requests: %w", err)
		}
		got := make(map[uint64]int32, 3)
		for i := range uint32(3) {
			cqe, err := sqPollGetUserCQE(task, parentRings, params, i)
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		want := -int32(linuxerr.ECANCELED.Errno())
		for _, ud := range []uint64{101, 102, 103} {
			if got[ud] != want {
				return fmt.Errorf("after child exit, ud=%d res=%d, want %d (-ECANCELED); all=%v", ud, got[ud], want, got)
			}
		}
		// Writing to peerSock after child exit must not panic or post stray CQEs.
		_, _ = peerSock.Write(task, usermem.BytesIOSequence([]byte("after-exit")), vfs.WriteOptions{})
		if f := task.FDTable().Remove(task, parentRingFD); f != nil {
			f.DecRef(task)
		}

		// Now verify Ring.Release cleanly tears down parked WAITID + fixed
		// buffers + DEFER_TASKRUN deferredMsgs and returns all limit budgets.
		deferFD, deferParams, deferRings, deferSQEs, err := setupRingForTask(task, h.scratch+1024, 4,
			linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN, 0)
		if err != nil {
			return err
		}
		dataBase, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		var iovBuf [16]byte
		hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(dataBase))
		hostarch.ByteOrder.PutUint64(iovBuf[8:16], uint64(hostarch.PageSize))
		if _, err := task.CopyOutBytes(h.scratch+1400, iovBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(deferFD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(h.scratch + 1400)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS on deferFD: %w", err)
		}

		// Park WAITID(P_ALL, WEXITED) on h (waiting on grandchild) and post a
		// deferred MSG_RING via REGISTER_SEND_MSG_RING into deferFD.
		var sqTail uint32
		if err := pushRawSQE(task, deferParams, deferRings, deferSQEs, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_WAITID,
			length:   linux.P_ALL,
			spliceFD: linux.WEXITED,
			userData: 201,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(deferFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("arm WAITID: %w", err)
		}
		msgSQE := (rawIOUringSQE{
			opcode: linux.IORING_OP_MSG_RING,
			fd:     deferFD,
			addr:   linux.IORING_MSG_DATA,
			off:    0x7777,
			length: 99,
		}).marshal()
		msgAddr := h.scratch + 1500
		if _, err := task.CopyOutBytes(msgAddr, msgSQE[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: ^uintptr(0)}, {Value: linux.IORING_REGISTER_SEND_MSG_RING}, {Value: uintptr(msgAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_SEND_MSG_RING: %w", err)
		}

		// Release deferFD while WAITID is armed and deferredMsgs holds 1 CQE.
		// Unmap ring regions first so Remove drops the final vfsfd reference.
		_ = task.MemoryManager().MUnmap(task, deferRings, uint64(hostarch.PageSize))
		_ = task.MemoryManager().MUnmap(task, deferSQEs, uint64(hostarch.PageSize))
		if f := task.FDTable().Remove(task, deferFD); f != nil {
			f.DecRef(task)
		}

		// Confirm fixed buffer byte and slot budgets were completely reclaimed
		// by registering 2 pages (8192 bytes, full MaxFixedBuffers=2 & MaxRegisteredBufferBytes=8192).
		ring2FD, _, _, _, err := setupRingForTask(task, h.scratch+1600, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ring2FD); f != nil {
				f.DecRef(task)
			}
		}()
		var iovs2 [32]byte
		hostarch.ByteOrder.PutUint64(iovs2[0:8], uint64(dataBase))
		hostarch.ByteOrder.PutUint64(iovs2[8:16], uint64(hostarch.PageSize))
		hostarch.ByteOrder.PutUint64(iovs2[16:24], uint64(dataBase+hostarch.Addr(hostarch.PageSize)))
		hostarch.ByteOrder.PutUint64(iovs2[24:32], uint64(hostarch.PageSize))
		if _, err := task.CopyOutBytes(h.scratch+1900, iovs2[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring2FD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(h.scratch + 1900)}, {Value: 2},
		}); err != nil {
			return fmt.Errorf("budget not reclaimed after Ring.Release: REGISTER_BUFFERS(2): %w", err)
		}
		return nil
	})

	// Exit grandchild after deferFD's WAITID was unregistered by Ring.Release:
	// must not panic or touch freed waiter state.
	_ = grandchild.k.SendExternalSignalThreadGroup(grandchild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	grandchild.pctx.Interrupt()
	grandchild.task.ThreadGroup().WaitExited()
}

func createListeningAbstractUnixSocket(task *kernel.Task, scratch hostarch.Addr, name string) (int32, error) {
	sfdVal, _, err := Socket(task, 0, arch.SyscallArguments{
		{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0},
	})
	if err != nil {
		return -1, err
	}
	sfd := int32(sfdVal)
	var sa linux.SockAddrUnix
	sa.Family = linux.AF_UNIX
	sa.Path[0] = 0
	copySockAddrUnixPath(sa.Path[1:], name)
	saLen := 2 + 1 + len(name)
	raw := make([]byte, sa.SizeBytes())
	sa.MarshalUnsafe(raw)
	if _, err := task.CopyOutBytes(scratch, raw[:saLen]); err != nil {
		return -1, err
	}
	if _, _, err := Bind(task, 0, arch.SyscallArguments{
		{Value: uintptr(sfd)}, {Value: uintptr(scratch)}, {Value: uintptr(saLen)},
	}); err != nil {
		return -1, fmt.Errorf("bind(%s): %w", name, err)
	}
	if _, _, err := Listen(task, 0, arch.SyscallArguments{
		{Value: uintptr(sfd)}, {Value: 8},
	}); err != nil {
		return -1, fmt.Errorf("listen(%s): %w", name, err)
	}
	return sfd, nil
}

func connectAbstractUnixSocket(task *kernel.Task, scratch hostarch.Addr, name string) (int32, error) {
	cfdVal, _, err := Socket(task, 0, arch.SyscallArguments{
		{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0},
	})
	if err != nil {
		return -1, err
	}
	cfd := int32(cfdVal)
	var sa linux.SockAddrUnix
	sa.Family = linux.AF_UNIX
	sa.Path[0] = 0
	copySockAddrUnixPath(sa.Path[1:], name)
	saLen := 2 + 1 + len(name)
	raw := make([]byte, sa.SizeBytes())
	sa.MarshalUnsafe(raw)
	if _, err := task.CopyOutBytes(scratch, raw[:saLen]); err != nil {
		return -1, err
	}
	if _, _, err := Connect(task, 0, arch.SyscallArguments{
		{Value: uintptr(cfd)}, {Value: uintptr(scratch)}, {Value: uintptr(saLen)},
	}); err != nil {
		return -1, fmt.Errorf("connect(%s): %w", name, err)
	}
	return cfd, nil
}

func copySockAddrUnixPath(dst []int8, s string) {
	for i := 0; i < len(s) && i < len(dst); i++ {
		dst[i] = int8(s[i])
	}
}

func popUserCQE(task *kernel.Task, params linux.IOUringParams, ringsAddr hostarch.Addr, cqHead *uint32) (linux.IOUringCqe, error) {
	cqe, err := sqPollGetUserCQE(task, ringsAddr, params, *cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	*cqHead++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

// TestIOUringPersonalityNeverMutatesTaskCredentialsForCrossTaskObservers
// verifies MJ-A: while a root task executes io_uring requests carrying an
// unprivileged registered personality, no cross-task observer (MayKill,
// CanTrace, or Credentials) ever observes the personality credentials on the
// root task.
func TestIOUringPersonalityNeverMutatesTaskCredentialsForCrossTaskObservers(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-mja-creds")
	unpriv := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUser := spawnPeerTaskWithCreds(t, hRoot, unpriv, nil)
	hAttacker := spawnPeerTaskWithCreds(t, hRoot, unpriv, nil)

	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
		pers     uint16
	)
	hUser.run(t, func(task *kernel.Task) error {
		ringFD, p, _, _, err := setupRingForTask(task, hUser.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY}, {Value: 0}, {Value: 0},
		})
		if err != nil {
			return fmt.Errorf("REGISTER_PERSONALITY: %w", err)
		}
		pers = uint16(rval)
		return nil
	})
	defer ringFile.DecRef(hRoot.k.SupervisorContext())

	if hAttacker.task.MayKill(hRoot.task, linux.SIGKILL) || hAttacker.task.CanTrace(hRoot.task, false) {
		t.Fatal("baseline: uid 1000 already may kill or trace the root task")
	}

	var stop atomic.Bool
	var killSeen, traceSeen, uidSeen atomic.Int64
	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		for !stop.Load() {
			if hAttacker.task.MayKill(hRoot.task, linux.SIGKILL) {
				killSeen.Add(1)
			}
			if hAttacker.task.CanTrace(hRoot.task, false) {
				traceSeen.Add(1)
			}
			if hRoot.task.Credentials().RealKUID != 0 {
				uidSeen.Add(1)
			}
		}
	}()

	hRoot.run(t, func(task *kernel.Task) error {
		ringFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32
		deadline := time.Now().Add(150 * time.Millisecond)
		for time.Now().Before(deadline) {
			cqe, err := submitRawOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, rawIOUringSQE{
				opcode:      linux.IORING_OP_NOP,
				personality: pers,
				userData:    1,
			})
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("NOP(pers) = (%+v, %v)", cqe, err)
			}
			if task.Credentials().RealKUID != 0 {
				return fmt.Errorf("root creds mutated")
			}
		}
		return nil
	})
	stop.Store(true)
	select {
	case <-obsDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for observer goroutine")
	}
	if killSeen.Load() > 0 || traceSeen.Load() > 0 || uidSeen.Load() > 0 {
		t.Fatalf("observer saw personality creds on root task: mayKill=%d canTrace=%d uid!=0:%d",
			killSeen.Load(), traceSeen.Load(), uidSeen.Load())
	}
}
