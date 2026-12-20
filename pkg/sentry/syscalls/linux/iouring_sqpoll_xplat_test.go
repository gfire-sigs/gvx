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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"bytes"
	"sync"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/mm"
)

func setupSQPollRingForTask(task *kernel.Task, scratch hostarch.Addr, entries uint32, params linux.IOUringParams) (int32, linux.IOUringParams, hostarch.Addr, hostarch.Addr, error) {
	if _, err := params.CopyOut(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyOut: %w", err)
	}
	rval, _, err := ioUringSetupXplat(task, ioUringSetupNo, arch.SyscallArguments{
		{Value: uintptr(entries)},
		{Value: uintptr(scratch)},
	})
	if err != nil {
		return 0, params, 0, 0, err
	}
	if _, err := params.CopyIn(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyIn: %w", err)
	}
	ringFD := int32(rval)
	ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
	if err != nil {
		return 0, params, 0, 0, err
	}
	return ringFD, params, ringsAddr, sqesAddr, nil
}

func mapExistingRingForTask(task *kernel.Task, ringFD int32, params *linux.IOUringParams) (hostarch.Addr, hostarch.Addr, error) {
	file := task.GetFile(ringFD)
	if file == nil {
		return 0, 0, fmt.Errorf("GetFile(%d) returned nil", ringFD)
	}
	defer file.DecRef(task)

	ringsEnd := uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16
	if params.Flags&linux.IORING_SETUP_NO_SQARRAY == 0 {
		sqArrEnd := uint64(params.SqOff.Array) + uint64(params.SqEntries)*4
		if sqArrEnd > ringsEnd {
			ringsEnd = sqArrEnd
		}
	}
	ringsLen, ok := hostarch.Addr(ringsEnd).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("rings size overflow")
	}
	sqesLen, ok := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("sqes size overflow")
	}

	ringsOpts := struct {
		len    uint64
		offset uint64
	}{uint64(ringsLen), linux.IORING_OFF_SQ_RING}
	ringsAddr, err := mmapRingRegionForTask(task, file, ringsOpts.len, ringsOpts.offset)
	if err != nil {
		return 0, 0, err
	}
	sqesAddr, err := mmapRingRegionForTask(task, file, uint64(sqesLen), linux.IORING_OFF_SQES)
	if err != nil {
		return 0, 0, err
	}
	return ringsAddr, sqesAddr, nil
}

func mmapRingRegionForTask(task *kernel.Task, file *vfs.FileDescription, length, offset uint64) (hostarch.Addr, error) {
	opts := memmap.MMapOpts{
		Length:   length,
		Offset:   offset,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &opts); err != nil {
		return 0, err
	}
	addr, err := task.MemoryManager().MMap(task, opts)
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(task)
	}
	return addr, err
}

func sqPollGetUserU32(task *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var buf [4]byte
	if _, err := task.CopyInBytes(addr, buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func sqPollGetUserCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	var buf [16]byte
	slot := seq & (params.CqEntries - 1)
	addr := ringsAddr + hostarch.Addr(params.CqOff.Cqes) + hostarch.Addr(slot)*16
	if _, err := task.CopyInBytes(addr, buf[:]); err != nil {
		return linux.IOUringCqe{}, err
	}
	var cqe linux.IOUringCqe
	cqe.UnmarshalBytes(buf[:])
	return cqe, nil
}

func waitUserCQTail(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if tail >= want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for cq.tail >= %d (got %d)", want, tail)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIOUringSQPollNonFixedRWAndReadv(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-rw-readv")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		file, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/sqpoll-data"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			return fmt.Errorf("OpenAt: %w", err)
		}
		defer file.DecRef(task)
		dataFD, err := task.NewFDFrom(0, file, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Write payload via SQPOLL without calling io_uring_enter.
		writeAddr := h.scratch + 512
		payload := []byte("hello-sqpoll-nonfixed")
		if _, err := task.CopyOutBytes(writeAddr, payload); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              dataFD,
			AddrOrSpliceOff: uint64(writeAddr),
			Len:             uint32(len(payload)),
			UserData:        101,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe0, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 101 || cqe0.Res != int32(len(payload)) {
			return fmt.Errorf("write cqe = %+v, want UserData=101 Res=%d", cqe0, len(payload))
		}

		// Read back via READV (exercises sqPollPrepContext.CopyInIovecs).
		readAddr1 := h.scratch + 1024
		readAddr2 := h.scratch + 1056
		iovAddr := h.scratch + 1200
		var iovBuf [32]byte
		hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(readAddr1))
		hostarch.ByteOrder.PutUint64(iovBuf[8:16], 6)
		hostarch.ByteOrder.PutUint64(iovBuf[16:24], uint64(readAddr2))
		hostarch.ByteOrder.PutUint64(iovBuf[24:32], uint64(len(payload)-6))
		if _, err := task.CopyOutBytes(iovAddr, iovBuf[:]); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READV,
			Fd:               dataFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(iovAddr),
			Len:              2,
			UserData:         102,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 2, 2*time.Second); err != nil {
			return err
		}
		cqe1, err := sqPollGetUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 102 || cqe1.Res != int32(len(payload)) {
			return fmt.Errorf("readv cqe = %+v, want UserData=102 Res=%d", cqe1, len(payload))
		}
		got1 := make([]byte, 6)
		got2 := make([]byte, len(payload)-6)
		if _, err := task.CopyInBytes(readAddr1, got1); err != nil {
			return err
		}
		if _, err := task.CopyInBytes(readAddr2, got2); err != nil {
			return err
		}
		if !bytes.Equal(append(got1, got2...), payload) {
			return fmt.Errorf("readv data = %q, want %q", append(got1, got2...), payload)
		}

		// Enter with to_submit=5 returns 5 without consuming SQEs in caller.
		rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 5}, {Value: 0}, {Value: 0},
		})
		if err != nil || rval != 5 {
			return fmt.Errorf("enter(to_submit=5) = (%d, %v), want (5, nil)", rval, err)
		}
		return nil
	})
}

func TestIOUringSQPollRDisabledAndAttachWQ(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-rdisabled-attach")
	h.run(t, func(task *kernel.Task) error {
		if err := checkSQPollSetupRejects(task, h.scratch); err != nil {
			return err
		}

		// SQPOLL | R_DISABLED must stay stopped until REGISTER_ENABLE_RINGS.
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch+512, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 301}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		time.Sleep(10 * time.Millisecond)
		if cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || cqTail != 0 {
			return fmt.Errorf("cq.tail while R_DISABLED = (%d, %w), want (0, nil)", cqTail, err)
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("enter on R_DISABLED err = %w, want EBADFD", err)
		}

		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			return fmt.Errorf("ENABLE_RINGS: %w", err)
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 301 || cqe.Res != 0 {
			return fmt.Errorf("post-enable cqe = %+v, want UserData=301 Res=0", cqe)
		}

		// SQPOLL | ATTACH_WQ to the live SQPOLL ring succeeds.
		attSQFD, _, _, _, err := setupSQPollRingForTask(task, h.scratch+768, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ | linux.IORING_SETUP_NO_SQARRAY,
			WqFd:         uint32(ringFD),
			SqThreadIdle: 20,
		})
		if err != nil {
			return fmt.Errorf("SQPOLL|ATTACH_WQ to SQPOLL: %w", err)
		}
		if f := task.FDTable().Remove(task, attSQFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}

func enterWaitEvents(task *kernel.Task, ringFD int32, minComplete uint32) error {
	deadline := time.Now().Add(defaultTestEnterTimeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return fmt.Errorf("enterWaitEvents(fd=%d, minComplete=%d) timed out after %v", ringFD, minComplete, defaultTestEnterTimeout)
		}
		_, err := ioUringEnterBounded(task, ringFD, 0, minComplete, 0, rem)
		if err == linuxerr.ERESTART_RESTARTBLOCK {
			continue
		}
		return err
	}
}

func TestIOUringSQPollTaskBoundOps(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-taskbound")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		pipeAddr  hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}

		// Submit IORING_OP_PIPE (NeedsTask: true, ClassInline) via SQPOLL.
		pipeAddr = h.scratch + 512
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_PIPE,
			AddrOrSpliceOff: uint64(pipeAddr),
			UserData:        401,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		// Wait via GETEVENTS so task work runs on the creator task.
		if err := enterWaitEvents(task, ringFD, 1); err != nil {
			return fmt.Errorf("enter GETEVENTS for PIPE: %w", err)
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 401 || cqe.Res != 0 {
			return fmt.Errorf("PIPE cqe = %+v, want UserData=401 Res=0", cqe)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
			return err
		}
		var fdsBuf [8]byte
		if _, err := task.CopyInBytes(pipeAddr, fdsBuf[:]); err != nil {
			return err
		}
		rfd := int32(hostarch.ByteOrder.Uint32(fdsBuf[0:4]))
		wfd := int32(hostarch.ByteOrder.Uint32(fdsBuf[4:8]))
		if rfd < 0 || wfd < 0 || rfd == wfd {
			return fmt.Errorf("PIPE fds = (%d, %d), want distinct valid fds", rfd, wfd)
		}

		// Create a second pipe and exercise SPLICE (NeedsTask: true, ClassPoll) via SQPOLL.
		p2R, p2W, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), 0)
		if err != nil {
			return err
		}
		defer p2R.DecRef(task)
		defer p2W.DecRef(task)
		p2WFD, err := task.NewFDFrom(0, p2W, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Write data into pipe 1 write end, then splice pipe 1 read end into pipe 2 write end.
		wFile := task.GetFile(wfd)
		if wFile == nil {
			return fmt.Errorf("GetFile(wfd=%d) nil", wfd)
		}
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("splice-ok")), vfs.WriteOptions{}); err != nil {
			return err
		}

		var spliceSQE linux.IOUringSqe
		var raw [64]byte
		spliceSQE.Opcode = linux.IORING_OP_SPLICE
		spliceSQE.Fd = p2WFD
		spliceSQE.OffOrAddrOrCmdOp = ^uint64(0)
		spliceSQE.AddrOrSpliceOff = ^uint64(0)
		spliceSQE.Len = 9
		spliceSQE.UserData = 402
		spliceSQE.MarshalBytes(raw[:])
		hostarch.ByteOrder.PutUint32(raw[44:48], uint32(rfd))
		if _, err := task.CopyOutBytes(sqesAddr+64, raw[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if err := enterWaitEvents(task, ringFD, 1); err != nil {
			return fmt.Errorf("enter GETEVENTS for SPLICE: %w", err)
		}
		cqe1, err := sqPollGetUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 402 || cqe1.Res != 9 {
			return fmt.Errorf("SPLICE cqe = %+v, want UserData=402 Res=9", cqe1)
		}

		got := make([]byte, 9)
		if _, err := p2R.Read(task, usermem.BytesIOSequence(got), vfs.ReadOptions{}); err != nil {
			return err
		}
		if string(got) != "splice-ok" {
			return fmt.Errorf("spliced bytes = %q, want splice-ok", string(got))
		}
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}

// checkSQPollSetupRejects verifies the io_uring_setup checks of ATTACH_WQ
// and SQ_AFF against a non-SQPOLL ring and a bad descriptor.
func checkSQPollSetupRejects(task *kernel.Task, scratch hostarch.Addr) error {
	// Create a non-SQPOLL ring and verify SQPOLL|ATTACH_WQ rejects it.
	nonSQFD, _, _, _, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	defer func() {
		if f := task.FDTable().Remove(task, nonSQFD); f != nil {
			f.DecRef(task)
		}
	}()

	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ,
		WqFd:  uint32(nonSQFD),
	})
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("SQPOLL|ATTACH_WQ to non-SQPOLL err = %w, want EINVAL", err)
	}

	// Non-SQPOLL ATTACH_WQ to an existing ring succeeds.
	attPlainFD, _, _, _, err := setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_ATTACH_WQ | linux.IORING_SETUP_NO_SQARRAY,
		WqFd:  uint32(nonSQFD),
	})
	if err != nil {
		return fmt.Errorf("ATTACH_WQ to non-SQPOLL: %w", err)
	}
	if f := task.FDTable().Remove(task, attPlainFD); f != nil {
		f.DecRef(task)
	}

	// SQ_AFF without SQPOLL returns EINVAL.
	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags:       linux.IORING_SETUP_SQ_AFF,
		SqThreadCPU: 0,
	})
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		return fmt.Errorf("SQ_AFF without SQPOLL err = %w, want EINVAL", err)
	}

	// ATTACH_WQ to a bad fd returns ENXIO.
	_, _, _, _, err = setupSQPollRingForTask(task, scratch+256, 4, linux.IOUringParams{
		Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_ATTACH_WQ,
		WqFd:  999,
	})
	if !linuxerr.Equals(linuxerr.ENXIO, err) {
		return fmt.Errorf("ATTACH_WQ bad fd err = %w, want ENXIO", err)
	}
	return nil
}

func TestIOUringSQPollWaitSpaceAndKillBound(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-sqwait-kill")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 2, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5,
		})
		if err != nil {
			return err
		}

		// Wait until the poller enters idle with IORING_SQ_NEED_WAKEUP set.
		deadline := time.Now().Add(2 * time.Second)
		for {
			flags, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
			if err != nil {
				return err
			}
			if flags&linux.IORING_SQ_NEED_WAKEUP != 0 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for IORING_SQ_NEED_WAKEUP")
			}
			time.Sleep(2 * time.Millisecond)
		}

		// Fill all 2 SQ slots while the poller sleeps.
		for i := range uint32(2) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: uint64(500 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}

		// Wake poller from a helper goroutine so SQ_WAIT genuinely blocks then wakes.
		ringFile := task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile nil")
		}
		ring, _ := iouring.FromFile(ringFile)
		go func() {
			time.Sleep(15 * time.Millisecond)
			_, _ = ring.EnterSQPoll(nil, 0, linux.IORING_ENTER_SQ_WAKEUP)
			ringFile.DecRef(h.k.SupervisorContext())
		}()

		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAIT},
		}); err != nil {
			return fmt.Errorf("enter SQ_WAIT: %w", err)
		}
		if err := waitUserCQTail(task, ringsAddr, params, 2, 2*time.Second); err != nil {
			return err
		}
		// Leave ringFD open across k.Kill() in t.Cleanup to verify bounded shutdown.
		return nil
	})
}

func TestIOUringSQPollDataAccessAfterMMExitGivesErrorCQE(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-mm-exit")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		dataFD    int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, h.scratch, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		file, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/sqpoll-efault"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			return err
		}
		defer file.DecRef(task)
		if _, err := file.Write(task, usermem.BytesIOSequence([]byte("abcdef")), vfs.WriteOptions{}); err != nil {
			return err
		}
		dataFD, err = task.NewFDFrom(0, file, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Submit READ into an unmapped user address; SQPOLL must post -EFAULT CQE.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Fd:               dataFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  0x1000, // unmapped page
			Len:              6,
			UserData:         601,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 601 || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("unmapped READ cqe = %+v, want UserData=601 Res=-EFAULT", cqe)
		}
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
}

// TestIOUringSQPollForeignFDTableCannotAdoptSplice verifies MJ-1: when an
// SQPOLL creator queues a task-bound SPLICE and no live task shares the
// creator's MM and FDTable, another process with a different FDTable entering
// the ring must not adopt the request or resolve fd_in against its own table;
// the request completes with -ECANCELED and the peer's fd remains untouched.
func TestIOUringSQPollForeignFDTableCannotAdoptSplice(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-foreign-fdtable")
	sctx := h.k.SupervisorContext()

	const targetInFD = int32(20)
	var (
		ringFile    *vfs.FileDescription
		params      linux.IOUringParams
		ringsAddr   hostarch.Addr
		sqesAddr    hostarch.Addr
		outRFile    *vfs.FileDescription
		outWFD      int32
		creatorFDT  *kernel.FDTable
		peerSecretR *vfs.FileDescription
		peerSecretW *vfs.FileDescription
	)

	h.run(t, func(task *kernel.Task) error {
		ringFD, p, rAddr, sAddr, err := setupSQPollRingForTask(task, h.scratch, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 500,
		})
		if err != nil {
			return err
		}
		params, ringsAddr, sqesAddr = p, rAddr, sAddr
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile(ringFD) nil")
		}

		// Create output pipe in creator's FDTable; targetInFD is absent in creator.
		outR, outW, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		outRFile = outR
		defer outW.DecRef(task)
		outWFD, err = task.NewFDFrom(0, outW, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Keep creator's original FDTable alive across unshare(CLONE_FILES) so
		// SQPOLL borrowBatch still resolves outWFD from creatorFDTable while no
		// live task matches creatorFDTable anymore.
		creatorFDT = task.FDTable()
		creatorFDT.IncRef()
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(sctx)
		}
		if outRFile != nil {
			outRFile.DecRef(sctx)
		}
		if creatorFDT != nil {
			creatorFDT.DecRef(sctx)
		}
		if peerSecretR != nil {
			peerSecretR.DecRef(sctx)
		}
		if peerSecretW != nil {
			peerSecretW.DecRef(sctx)
		}
	}()

	// Spawn a separate process with its own MM and FDTable, sharing ringFile
	// and placing a secret pipe containing "SECRET" at fd number targetInFD.
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	var (
		peerRingFD    int32
		peerRingsAddr hostarch.Addr
	)
	peer.run(t, func(task *kernel.Task) error {
		var err error
		peerRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		peerRingsAddr, _, err = mapExistingRingForTask(task, peerRingFD, &params)
		if err != nil {
			return err
		}
		r, w, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		peerSecretR, peerSecretW = r, w
		if _, err := w.Write(task, usermem.BytesIOSequence([]byte("SECRET")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if old, err := task.FDTable().NewFDAt(task, targetInFD, r, kernel.FDFlags{}); err != nil {
			return err
		} else if old != nil {
			old.DecRef(task)
		}
		return nil
	})

	// Unshare creator's FDTable so no live task shares creatorFDTable, then
	// submit SPLICE(fd_in=targetInFD, fd_out=outWFD) via SQPOLL.
	h.run(t, func(task *kernel.Task) error {
		if _, _, err := Unshare(task, 0, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
			return fmt.Errorf("unshare(CLONE_FILES): %w", err)
		}
		raw := (rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			fd:       outWFD,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   6,
			userData: 901,
			spliceFD: targetInFD,
		}).marshal()
		if _, err := task.CopyOutBytes(sqesAddr, raw[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		// Wait until SQPOLL consumes the SPLICE SQE.
		deadline := time.Now().Add(2 * time.Second)
		for {
			head, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Head))
			if err != nil {
				return err
			}
			if head >= 1 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("SQPOLL did not consume SPLICE SQE")
			}
			time.Sleep(time.Millisecond)
		}
		return nil
	})

	// Foreign peer enters the ring. It must NOT adopt SPLICE or read targetInFD
	// from its own FDTable; SPLICE must complete with -ECANCELED.
	peer.run(t, func(task *kernel.Task) error {
		if _, err := ioUringEnterBounded(task, peerRingFD, 0, 1, 0, 2*time.Second); err != nil {
			return fmt.Errorf("peer enter(GETEVENTS): %w", err)
		}
		if err := waitUserCQTail(task, peerRingsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, peerRingsAddr, params, 0)
		if err != nil {
			return err
		}
		want := -int32(linuxerr.ECANCELED.Errno())
		if cqe.UserData != 901 || cqe.Res != want {
			return fmt.Errorf("foreign-adopted SPLICE cqe = %+v, want UserData=901 Res=%d (-ECANCELED)", cqe, want)
		}
		// Confirm peer's secret pipe still holds all 6 bytes untouched.
		var buf [6]byte
		n, err := peerSecretR.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n != 6 || string(buf[:]) != "SECRET" {
			return fmt.Errorf("peer secret pipe read = (%d, %q, %v), want (6, %q, nil)", n, string(buf[:n]), err, "SECRET")
		}
		// Confirm creator's output pipe received nothing.
		if _, err := outRFile.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return fmt.Errorf("creator outR read err = %v, want ErrWouldBlock", err)
		}
		return nil
	})
}

// TestIOUringSQPollEBUSYBacklogWakesOnReleaseInflight verifies MN-2: when an
// SQPOLL poller hits MaxInflight (EBUSY) with unconsumed SQEs remaining and
// parks, completing an in-flight request (releaseInflight) wakes the poller
// automatically without requiring IORING_ENTER_SQ_WAKEUP.
// putPollAddSQEs writes POLL_ADD(EPOLLIN) SQEs on rFD in slots 0 and 1, with
// user_data udBase and udBase+1.
func putPollAddSQEs(task *kernel.Task, sqesAddr hostarch.Addr, rFD int32, udBase uint64) error {
	for i := range uint32(2) {
		if err := putUserSQEWithOpFlags(task, sqesAddr, i, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       rFD,
			UserData: udBase + uint64(i),
		}, linux.EPOLLIN); err != nil {
			return err
		}
	}
	return nil
}

// putNOPSQEs writes NOP SQEs in slots [first, end) with user_data udBase+i
// for slot i.
func putNOPSQEs(task *kernel.Task, sqesAddr hostarch.Addr, first, end uint32, udBase uint64) error {
	for i := first; i < end; i++ {
		if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: udBase + uint64(i),
		}); err != nil {
			return err
		}
	}
	return nil
}

// waitSQHead waits up to 2 seconds until the SQ head equals want and the SQ
// flags contain every bit of wantFlags.
func waitSQHead(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, want, wantFlags uint32) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		head, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Head))
		if err != nil {
			return err
		}
		flags, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if head == want && flags&wantFlags == wantFlags {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sq.head=%d flags=%#x, want sq.head=%d with flags %#x", head, flags, want, wantFlags)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestIOUringSQPollEBUSYBacklogWakesOnReleaseInflight(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-ebusy-backlog")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxInflight: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		wFile     *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		rFD, _, rF, wF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer rF.DecRef(task)
		wFile = wF

		// Queue 2 armed POLL_ADD requests (filling MaxInflight=2) followed by
		// 2 NOPs that stay unconsumed in the SQ ring because of EBUSY.
		if err := putPollAddSQEs(task, sqesAddr, rFD, 10); err != nil {
			return err
		}
		if err := putNOPSQEs(task, sqesAddr, 2, 4, 10); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}

		// Wait until the poller consumes the first 2 SQEs and parks with
		// IORING_SQ_NEED_WAKEUP set while sq.head == 2 < sq.tail == 4.
		if err := waitSQHead(task, ringsAddr, params, 2, linux.IORING_SQ_NEED_WAKEUP); err != nil {
			return fmt.Errorf("poller did not park on EBUSY backlog: %w", err)
		}

		// Trigger pipe readability so the 2 POLL_ADD requests complete and
		// call releaseInflight. Do NOT call IORING_ENTER_SQ_WAKEUP: the poller
		// must wake on its own and drain the 2 remaining NOPs.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		// Drain task work once so the 2 POLL_ADD completions post CQEs and release inflight slots.
		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(GETEVENTS for polls): %w", err)
		}
		// Advance CQ head past the 2 poll CQEs and wait for the 2 NOPs to complete
		// without calling SQ_WAKEUP.
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 2); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 4, 2*time.Second); err != nil {
			return fmt.Errorf("poller failed to wake after EBUSY backlog cleared: %w", err)
		}
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})
	if wFile != nil {
		wFile.DecRef(h.k.SupervisorContext())
	}
}

// TestIOUringSQPollWaitSQReturnsToSubmitOnSignal verifies MN-5: Linux
// io_sqpoll_wait_sq is void, so an interrupted IORING_ENTER_SQ_WAIT returns
// to_submit (with nil error) rather than ERESTARTSYS.
func TestIOUringSQPollWaitSQReturnsToSubmitOnSignal(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-wait-sq-signal")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxInflight: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		// Install a user handler for SIGURG so sending SIGURG interrupts Block.
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 768
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return err
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGURG)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: 8},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(SIGURG): %w", err)
		}

		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 2, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()
		rFD, _, rF, wF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer rF.DecRef(task)
		defer wF.DecRef(task)

		// Saturate MaxInflight=2 with 2 armed POLL_ADD requests, then fill both
		// SQ slots with 2 unconsumed NOPs so sqHasSpace() == false.
		if err := putPollAddSQEs(task, sqesAddr, rFD, 1); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if err := waitSQHead(task, ringsAddr, params, 2, 0); err != nil {
			return fmt.Errorf("poller did not consume initial 2 POLL_ADD SQEs: %w", err)
		}
		if err := putNOPSQEs(task, sqesAddr, 0, 2, 10); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}

		// Queue a pending SIGURG before calling io_uring_enter(to_submit=2, SQ_WAIT).
		if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
			return fmt.Errorf("SendSignal(SIGURG): %w", err)
		}
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
			{Value: 0},
			{Value: linux.IORING_ENTER_SQ_WAIT},
		})
		if err != nil || n != 2 {
			return fmt.Errorf("enter(to_submit=2, SQ_WAIT) with pending SIGURG = (%d, %w), want (2, nil)", n, err)
		}
		return nil
	})
}

// blockingReleaseFile pauses its owner task inside FDTable.DecRef during
// runExitMain (after TaskExitInitiated is published and before
// runTaskExitHooks runs), allowing deterministic observation of an exiting
// SQPOLL creator thread group.
type blockingReleaseFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	once      sync.Once
	inRelease chan struct{}
	allowDone chan struct{}
}

func (f *blockingReleaseFile) Release(context.Context) {
	f.once.Do(func() { close(f.inRelease) })
	select {
	case <-f.allowDone:
	case <-time.After(15 * time.Second):
	}
}

// TestIOUringSQPollExitingCreatorForeignPeerCannotAdoptSplice verifies N-2 /
// MJ-1 and the no-ownerless-park rule: while the creator thread group is
// exiting (TaskExitInitiated, before onSQPollTaskExit stops SQPOLL), SQPOLL
// consumes a task-bound SPLICE and finds no live compatible creator task; a
// foreign peer sharing the ring then enters the ring. Before MJ-1 (d73ef81a),
// adoptOwnerTask adopted the peer and spliced the peer's secret descriptor
// into the creator's pipe. Now SQPOLL cancels the ownerless request
// immediately with -ECANCELED, and the peer's descriptor remains untouched.
func TestIOUringSQPollExitingCreatorForeignPeerCannotAdoptSplice(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-exiting-creator-adopt")
	sctx := h.k.SupervisorContext()

	const targetInFD = int32(20)
	creator := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)

	inRelease := make(chan struct{})
	allowDone := make(chan struct{})
	var releaseOnce sync.Once
	unblockCreator := func() {
		releaseOnce.Do(func() { close(allowDone) })
	}
	defer unblockCreator()

	var (
		ringFile    *vfs.FileDescription
		params      linux.IOUringParams
		outRFile    *vfs.FileDescription
		creatorMM   *mm.MemoryManager
		peerSecretR *vfs.FileDescription
		peerSecretW *vfs.FileDescription
	)

	creator.run(t, func(task *kernel.Task) error {
		ringFD, p, _, _, err := setupSQPollRingForTask(task, creator.scratch, 4, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 500,
		})
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile(ringFD) nil")
		}

		// Register creator's output pipe as fixed file slot 0 so SPLICE with
		// IOSQE_FIXED_FILE resolves fd_out from the ring table while fd_in
		// remains a non-fixed descriptor.
		outR, outW, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		outRFile = outR
		defer outW.DecRef(task)
		outWFD, err := task.NewFDFrom(0, outW, kernel.FDFlags{})
		if err != nil {
			return err
		}
		var fdBuf [4]byte
		hostarch.ByteOrder.PutUint32(fdBuf[:], uint32(outWFD))
		fdArrAddr := creator.scratch + 512
		if _, err := task.CopyOutBytes(fdArrAddr, fdBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: linux.IORING_REGISTER_FILES},
			{Value: uintptr(fdArrAddr)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
		}

		// Pin creator's MM so borrowBatch still succeeds while creator is
		// paused in runExitMain after dropping its own MM reference.
		m := task.MemoryManager()
		if m == nil || !m.IncUsers() {
			return fmt.Errorf("creator MemoryManager.IncUsers failed")
		}
		creatorMM = m

		// Install a blockingReleaseFile owned solely by creator's FDTable so
		// creator pauses in TaskExitInitiated before onSQPollTaskExit runs.
		vd := h.k.VFS().NewAnonVirtualDentry("[sqpoll-exit-barrier]")
		defer vd.DecRef(task)
		blocker := &blockingReleaseFile{
			inRelease: inRelease,
			allowDone: allowDone,
		}
		if err := blocker.vfsfd.Init(blocker, uint32(linux.O_RDONLY), auth.CredentialsFromContext(task), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
			UseDentryMetadata: true,
		}); err != nil {
			return fmt.Errorf("blockingReleaseFile.Init: %w", err)
		}
		defer blocker.vfsfd.DecRef(task)
		if _, err := task.NewFDFrom(0, &blocker.vfsfd, kernel.FDFlags{}); err != nil {
			return fmt.Errorf("NewFDFrom(blocker): %w", err)
		}
		return nil
	})
	defer func() {
		unblockCreator()
		if ringFile != nil {
			ringFile.DecRef(sctx)
		}
		if outRFile != nil {
			outRFile.DecRef(sctx)
		}
		if creatorMM != nil {
			creatorMM.DecUsers(sctx)
		}
		if peerSecretR != nil {
			peerSecretR.DecRef(sctx)
		}
		if peerSecretW != nil {
			peerSecretW.DecRef(sctx)
		}
	}()

	var (
		peerRingFD    int32
		peerRingsAddr hostarch.Addr
		peerSQEsAddr  hostarch.Addr
	)
	peer.run(t, func(task *kernel.Task) error {
		var err error
		peerRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		peerRingsAddr, peerSQEsAddr, err = mapExistingRingForTask(task, peerRingFD, &params)
		if err != nil {
			return err
		}
		r, w, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		peerSecretR, peerSecretW = r, w
		if _, err := w.Write(task, usermem.BytesIOSequence([]byte("SECRET")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if old, err := task.FDTable().NewFDAt(task, targetInFD, r, kernel.FDFlags{}); err != nil {
			return err
		} else if old != nil {
			old.DecRef(task)
		}
		return nil
	})

	// Initiate creator exit and pause it inside FDTable teardown
	// (ExitState == TaskExitInitiated, before onSQPollTaskExit runs).
	_ = creator.k.SendExternalSignalThreadGroup(creator.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	creator.pctx.Interrupt()
	select {
	case <-inRelease:
	case <-time.After(3 * time.Second):
		t.Fatal("creator task did not reach FDTable release during exit")
	}

	// Submit SPLICE(fd_out=fixed slot 0, fd_in=targetInFD) into the shared SQ
	// ring. SQPOLL consumes it, finds no live compatible creator task, and
	// cancels it immediately with -ECANCELED. Peer then enters the ring with a
	// bounded timeout and verifies the CQE and untouched secret pipe.
	peer.run(t, func(task *kernel.Task) error {
		raw := (rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   6,
			userData: 902,
			spliceFD: targetInFD,
		}).marshal()
		if _, err := task.CopyOutBytes(peerSQEsAddr, raw[:]); err != nil {
			return err
		}
		if err := putUserU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}

		// Wait until SQPOLL consumes the SPLICE SQE.
		deadline := time.Now().Add(2 * time.Second)
		for {
			head, err := sqPollGetUserU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Head))
			if err != nil {
				return err
			}
			if head >= 1 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("SQPOLL did not consume SPLICE SQE while creator exiting")
			}
			time.Sleep(time.Millisecond)
		}

		if _, err := ioUringEnterBounded(task, peerRingFD, 0, 1, 0, 2*time.Second); err != nil {
			return fmt.Errorf("peer enter(GETEVENTS): %w", err)
		}
		if err := waitUserCQTail(task, peerRingsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, peerRingsAddr, params, 0)
		if err != nil {
			return err
		}
		want := -int32(linuxerr.ECANCELED.Errno())
		if cqe.UserData != 902 || cqe.Res != want {
			return fmt.Errorf("exiting-creator SPLICE cqe = %+v, want UserData=902 Res=%d (-ECANCELED)", cqe, want)
		}

		var buf [6]byte
		n, err := peerSecretR.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n != 6 || string(buf[:]) != "SECRET" {
			return fmt.Errorf("peer secret pipe read = (%d, %q, %v), want (6, %q, nil)", n, string(buf[:n]), err, "SECRET")
		}
		if _, err := outRFile.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return fmt.Errorf("creator outR read err = %v, want ErrWouldBlock", err)
		}
		if f := task.FDTable().Remove(task, peerRingFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})

	unblockCreator()
	creator.task.ThreadGroup().WaitExited()
}

// TestIOUringArmedSpliceAndDeferredCloseSurviveOwnerUnshareFiles verifies N-3b:
// when the owner task calls unshare(CLONE_FILES) while an armed SPLICE and a
// linked deferred CLOSE are pending, both requests stay alive on the owner
// task and execute against their captured submit-time FDTable as on Linux.
func TestIOUringArmedSpliceAndDeferredCloseSurviveOwnerUnshareFiles(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-unshare-files-keep")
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

		// Pipe pair for armed SPLICE.
		inRFD, _, inRF, inWF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer inRF.DecRef(task)
		defer inWF.DecRef(task)
		_, outWFD, outRF, outWF, err := makePipeFDs(task, h.scratch+544)
		if err != nil {
			return err
		}
		defer outRF.DecRef(task)
		defer outWF.DecRef(task)

		// Pipe pair to trigger a linked deferred CLOSE after unshare(CLONE_FILES).
		pollRFD, _, pollRF, pollWF, err := makePipeFDs(task, h.scratch+576)
		if err != nil {
			return err
		}
		defer pollRF.DecRef(task)
		defer pollWF.DecRef(task)

		closeTargetFD, _, closeRF, closeWF, err := makePipeFDs(task, h.scratch+608)
		if err != nil {
			return err
		}
		defer closeRF.DecRef(task)
		defer closeWF.DecRef(task)

		origFDT := task.FDTable()
		origFDT.IncRef()
		defer origFDT.DecRef(task)

		// SQE 0: armed SPLICE(fd_in=inRFD, fd_out=outWFD) on empty pipe.
		rawSplice := (rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			fd:       outWFD,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   10,
			userData: 701,
			spliceFD: inRFD,
		}).marshal()
		if _, err := task.CopyOutBytes(sqesAddr, rawSplice[:]); err != nil {
			return err
		}
		// SQE 1: armed POLL_ADD(pollRFD, EPOLLIN) | IOSQE_IO_LINK.
		if err := putUserSQEWithOpFlags(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Flags:    linux.IOSQE_IO_LINK,
			Fd:       pollRFD,
			UserData: 702,
		}, linux.EPOLLIN); err != nil {
			return err
		}
		// SQE 2: linked deferred CLOSE(closeTargetFD).
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_CLOSE,
			Fd:       closeTargetFD,
			UserData: 703,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
		}); err != nil || n != 3 {
			return fmt.Errorf("submit(3) = (%d, %v), want (3, nil)", n, err)
		}

		// Confirm nothing completed yet (SPLICE and POLL_ADD are armed).
		if tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil {
			return err
		} else if tail != 0 {
			return fmt.Errorf("cq.tail before unshare = %d, want 0", tail)
		}

		// Owner unshares its descriptor table and removes inRFD/outWFD from
		// the new table; pending requests must continue using origFDT.
		if _, _, err := Unshare(task, 0, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
			return fmt.Errorf("unshare(CLONE_FILES): %w", err)
		}
		if f := task.FDTable().Remove(task, inRFD); f != nil {
			f.DecRef(task)
		}
		if f := task.FDTable().Remove(task, outWFD); f != nil {
			f.DecRef(task)
		}

		// Trigger both pending requests after unshare(CLONE_FILES).
		if _, err := inWF.Write(task, usermem.BytesIOSequence([]byte("unshare-ok")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := pollWF.Write(task, usermem.BytesIOSequence([]byte("p")), vfs.WriteOptions{}); err != nil {
			return err
		}

		if _, err := ioUringEnterBounded(task, ringFD, 0, 3, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(GETEVENTS=3): %w", err)
		}

		got := make(map[uint64]int32, 3)
		for i := range uint32(3) {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		if got[701] != 10 {
			return fmt.Errorf("SPLICE after unshare(CLONE_FILES) res = %d, want 10 (all=%v)", got[701], got)
		}
		if got[702] <= 0 || uint32(got[702])&linux.EPOLLIN == 0 {
			return fmt.Errorf("POLL_ADD after unshare(CLONE_FILES) res = %d, want EPOLLIN (all=%v)", got[702], got)
		}
		if got[703] != 0 {
			return fmt.Errorf("linked CLOSE after unshare(CLONE_FILES) res = %d, want 0 (all=%v)", got[703], got)
		}

		// Confirm SPLICE delivered payload into outRF.
		var buf [10]byte
		n, err := outRF.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n != 10 || string(buf[:]) != "unshare-ok" {
			return fmt.Errorf("outRF read = (%d, %q, %v), want (10, %q, nil)", n, string(buf[:n]), err, "unshare-ok")
		}

		// Confirm linked CLOSE removed closeTargetFD from origFDT while
		// leaving the owner's new unshared FDTable untouched.
		if f, _ := origFDT.Get(closeTargetFD); f != nil {
			f.DecRef(task)
			return fmt.Errorf("closeTargetFD %d still open in origFDT after linked CLOSE", closeTargetFD)
		}
		if f := task.GetFile(closeTargetFD); f == nil {
			return fmt.Errorf("closeTargetFD %d unexpectedly removed from new unshared FDTable", closeTargetFD)
		} else {
			f.DecRef(task)
		}
		return nil
	})
}

// TestIOUringSQPollPathAfterUnshareFSAndMntNSUsesCreatorRoot verifies BL-1:
// after a chrooted SQPOLL creator sets a non-zero umask and calls
// unshare(CLONE_FS) and unshare(CLONE_NEWNS), SQPOLL path opcodes continue
// resolving inside the creator's chroot and mount namespace with the creator's
// umask rather than falling back to the global init root or umask 0.
func TestIOUringSQPollPathAfterUnshareFSAndMntNSUsesCreatorRoot(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-unshare-fs-root")
	h.run(t, func(task *kernel.Task) error {
		vfsObj := h.k.VFS()
		creds := task.Credentials()
		groot := vfs.RootFromContext(task)
		defer groot.DecRef(task)
		if err := vfsObj.MkdirAt(task, creds, &vfs.PathOperation{Root: groot, Start: groot, Path: fspath.Parse("/jail")}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /jail: %w", err)
		}
		f, err := vfsObj.OpenAt(task, creds, &vfs.PathOperation{Root: groot, Start: groot, Path: fspath.Parse("/secret")}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o600})
		if err != nil {
			return fmt.Errorf("create /secret: %w", err)
		}
		f.DecRef(task)
		jail, err := vfsObj.GetDentryAt(task, creds, &vfs.PathOperation{Root: groot, Start: groot, Path: fspath.Parse("/jail")}, &vfs.GetDentryOptions{})
		if err != nil {
			return fmt.Errorf("lookup /jail: %w", err)
		}
		defer jail.DecRef(task)

		// chroot("/jail"); chdir("/"); umask(0o077).
		task.FSContext().SetRootDirectory(task, jail)
		task.FSContext().SetWorkingDirectory(task, jail)
		task.FSContext().SwapUmask(0o077)

		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 5000,
		})
		if err != nil {
			return err
		}
		defer func() {
			if rf := task.FDTable().Remove(task, ringFD); rf != nil {
				rf.DecRef(task)
			}
		}()

		secretPathAddr := h.scratch + 2048
		if _, err := task.CopyOutBytes(secretPathAddr, []byte("/secret\x00")); err != nil {
			return err
		}
		createdPathAddr := h.scratch + 2112
		if _, err := task.CopyOutBytes(createdPathAddr, []byte("/created\x00")); err != nil {
			return err
		}

		var tail uint32
		submitSQPoll := func(sqe rawIOUringSQE) (linux.IOUringCqe, error) {
			if err := putUserSQERaw(task, sqesAddr, tail&(params.SqEntries-1), sqe); err != nil {
				return linux.IOUringCqe{}, err
			}
			tail++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), tail); err != nil {
				return linux.IOUringCqe{}, err
			}
			if err := waitUserCQTail(task, ringsAddr, params, tail, 5*time.Second); err != nil {
				return linux.IOUringCqe{}, err
			}
			return getUserCQEByMask(task, ringsAddr, params, tail-1)
		}

		cqe, err := submitSQPoll(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(secretPathAddr),
			opFlags:  linux.O_RDONLY,
			userData: 1,
		})
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
			return fmt.Errorf("control: OPENAT(/secret) inside chroot = %d, want -ENOENT", cqe.Res)
		}

		if err := task.Unshare(linux.CLONE_FS | linux.CLONE_NEWNS); err != nil {
			return fmt.Errorf("unshare(CLONE_FS|CLONE_NEWNS): %w", err)
		}

		// After unshare(CLONE_FS|CLONE_NEWNS), /secret outside /jail must remain
		// inaccessible via SQPOLL OPENAT.
		cqe, err = submitSQPoll(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(secretPathAddr),
			opFlags:  linux.O_RDONLY,
			userData: 2,
		})
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
			return fmt.Errorf("after unshare(CLONE_FS|CLONE_NEWNS): SQPOLL OPENAT(/secret) = %d, want -ENOENT", cqe.Res)
		}

		// Creating /created inside /jail must honor the creator's 0o077 umask.
		cqe, err = submitSQPoll(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(createdPathAddr),
			length:   0o666,
			opFlags:  linux.O_CREAT | linux.O_RDWR,
			userData: 3,
		})
		if err != nil {
			return err
		}
		if cqe.Res < 0 {
			return fmt.Errorf("SQPOLL OPENAT(/created) = %d, want >= 0", cqe.Res)
		}
		createdFD := task.GetFile(cqe.Res)
		if createdFD == nil {
			return fmt.Errorf("GetFile(created=%d) nil", cqe.Res)
		}
		defer createdFD.DecRef(task)
		st, err := createdFD.Stat(task, vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			return fmt.Errorf("Stat(/created): %w", err)
		}
		if gotMode := st.Mode & 0o777; gotMode != 0o600 {
			return fmt.Errorf("created file mode after unshare(CLONE_FS) = %#o, want 0o600 (umask 0o077)", gotMode)
		}
		return nil
	})
}

// TestIOUringSQPollExitingCreatorTaskBoundNeverStrands races creator task exit
// against SQPOLL dispatching task-bound TEE requests (NEW-4). Even if
// acquireTaskCtx runs after onTaskExit prunes the creator's taskCtx, the new
// taskCtx enters exited state immediately so every request completes without
// stranding until ring close.
func TestIOUringSQPollExitingCreatorTaskBoundNeverStrands(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-exited-taskctx")
	sctx := h.k.SupervisorContext()

	for round := range 8 {
		creator := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
		peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)

		var (
			ringFile  *vfs.FileDescription
			params    linux.IOUringParams
			creatorMM *mm.MemoryManager
		)
		creator.run(t, func(task *kernel.Task) error {
			ringFD, p, _, _, err := setupSQPollRingForTask(task, creator.scratch, 16, linux.IOUringParams{
				Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
				SqThreadIdle: 500,
			})
			if err != nil {
				return err
			}
			params = p
			ringFile = task.GetFile(ringFD)
			if ringFile == nil {
				return fmt.Errorf("GetFile(ringFD) nil")
			}

			r1, w1, err := pipefs.NewConnectedPipeFDs(task, h.k.PipeMount(), linux.O_NONBLOCK)
			if err != nil {
				return err
			}
			defer r1.DecRef(task)
			defer w1.DecRef(task)
			rFD, err := task.NewFDFrom(0, r1, kernel.FDFlags{})
			if err != nil {
				return err
			}
			wFD, err := task.NewFDFrom(0, w1, kernel.FDFlags{})
			if err != nil {
				return err
			}
			fdsAddr := creator.scratch + 512
			var fdBytes [8]byte
			hostarch.ByteOrder.PutUint32(fdBytes[0:4], uint32(rFD))
			hostarch.ByteOrder.PutUint32(fdBytes[4:8], uint32(wFD))
			if _, err := task.CopyOutBytes(fdsAddr, fdBytes[:]); err != nil {
				return err
			}
			if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES, fdsAddr, 2); err != nil {
				return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
			}

			// Pin creator's MM so SQPOLL can continue popping SQEs across exit.
			m := task.MemoryManager()
			if m == nil || !m.IncUsers() {
				return fmt.Errorf("creator MemoryManager.IncUsers failed")
			}
			creatorMM = m
			return nil
		})

		var (
			peerRingFD    int32
			peerRingsAddr hostarch.Addr
			peerSQEsAddr  hostarch.Addr
		)
		peer.run(t, func(task *kernel.Task) error {
			var err error
			peerRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{})
			if err != nil {
				return err
			}
			peerRingsAddr, peerSQEsAddr, err = mapExistingRingForTask(task, peerRingFD, &params)
			return err
		})

		const count = 8
		// Push task-bound TEE SQEs while killing creator concurrently so SQPOLL
		// races enqueueTaskBound / acquireTaskCtx against creator exit.
		peer.run(t, func(task *kernel.Task) error {
			var sqTail uint32
			for i := range count {
				sqe := liburingPrepTee(0, 1, 4, linux.SPLICE_F_FD_IN_FIXED)
				sqe.flags = linux.IOSQE_FIXED_FILE | linux.IOSQE_ASYNC
				sqe.userData = uint64(round*100 + i + 1)
				raw := sqe.marshal()
				slot := sqTail & (params.SqEntries - 1)
				if _, err := task.CopyOutBytes(peerSQEsAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
					return err
				}
				sqTail++
				if err := putUserU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
					return err
				}
				if i == round%count {
					_ = creator.k.SendExternalSignalThreadGroup(creator.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
					creator.pctx.Interrupt()
				}
			}
			return nil
		})

		creator.task.ThreadGroup().WaitExited()

		// Once creator has exited, stopSQPoll has finished and sq.head is
		// final. Every consumed task-bound SQE must post a CQE rather than
		// stranding on an exited taskCtx until ring close.
		peer.run(t, func(task *kernel.Task) error {
			consumed, err := sqPollGetUserU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Head))
			if err != nil {
				return err
			}
			if consumed > 0 {
				if err := waitUserCQTail(task, peerRingsAddr, params, consumed, 2*time.Second); err != nil {
					return fmt.Errorf("round %d: stranded task-bound SQE after creator exit (sq.head=%d): %w", round, consumed, err)
				}
			}
			if f := task.FDTable().Remove(task, peerRingFD); f != nil {
				f.DecRef(task)
			}
			return nil
		})

		if ringFile != nil {
			ringFile.DecRef(sctx)
		}
		if creatorMM != nil {
			creatorMM.DecUsers(sctx)
		}
		_ = peer.k.SendExternalSignalThreadGroup(peer.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		peer.pctx.Interrupt()
		peer.task.ThreadGroup().WaitExited()
	}
}
