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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"

	"sync"
	"testing"
	"time"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func (r *taskRingHelper) submitBatch(sqes []rawIOUringSQE) error {
	for _, sqe := range sqes {
		slot := r.sqTail & (r.params.SqEntries - 1)
		raw := sqe.marshal()
		if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(len(sqes))},
	})
	if err != nil || int(n) != len(sqes) {
		return fmt.Errorf("io_uring_enter(%d,0,0) = (%d, %w)", len(sqes), n, err)
	}
	return nil
}

func (r *taskRingHelper) waitN(n int) ([]linux.IOUringCqe, error) {
	out := make([]linux.IOUringCqe, 0, n)
	for len(out) < n {
		cqe, err := r.waitOne()
		if err != nil {
			return out, err
		}
		out = append(out, cqe)
	}
	return out, nil
}

func registerFixedFilesWithTags(task *kernel.Task, ringFD int32, scratch hostarch.Addr, fds []int32, tags []uint64) error {
	fdsAddr := scratch + 1024
	tagsAddr := scratch + 1280
	regAddr := scratch + 1536
	if err := putInt32Slice(task, fdsAddr, fds); err != nil {
		return err
	}
	reg := linux.IOUringRsrcRegister{
		Nr:   uint32(len(fds)),
		Data: uint64(fdsAddr),
	}
	if tags != nil {
		if err := putUint64Slice(task, tagsAddr, tags); err != nil {
			return err
		}
		reg.Tags = uint64(tagsAddr)
	}
	buf := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(regAddr, buf); err != nil {
		return err
	}
	_, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, regAddr, uint32(reg.SizeBytes()))
	return err
}

func registerSparseFixedFiles(task *kernel.Task, ringFD int32, scratch hostarch.Addr, nr uint32) error {
	regAddr := scratch + 1536
	reg := linux.IOUringRsrcRegister{
		Nr:    nr,
		Flags: linux.IORING_RSRC_REGISTER_SPARSE,
	}
	buf := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(regAddr, buf); err != nil {
		return err
	}
	_, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, regAddr, uint32(reg.SizeBytes()))
	return err
}

func TestIOUringIntegrationCancelFixedFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-int-cancel-fixed")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		r1, w1, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		r2, w2, err := makeFileOpsPipeFDs(task, h.scratch+2080, 0)
		if err != nil {
			return err
		}
		_ = w1
		_ = w2

		// Without a fixed file table, ASYNC_CANCEL_FD_FIXED returns -EBADF.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			fd:       0,
			opFlags:  linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
			userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("cancel FD_FIXED no table = (%+v, %v), want -EBADF", cqe, err)
		}

		// Register [r1, r2, -1] at slots [0, 1, 2].
		if err := registerFixedFilesWithTags(task, ring.ringFD, h.scratch, []int32{r1, r2, -1}, nil); err != nil {
			return fmt.Errorf("register files: %w", err)
		}

		// Arm a fixed-file READ on slot 0 and a regular-FD POLL_ADD on r1 (same
		// underlying file), plus an armed READ on slot 1 (different file).
		bufAddr := h.scratch + 2200
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: 0, addr: uint64(bufAddr), length: 8, userData: 10},
			{opcode: linux.IORING_OP_POLL_ADD, fd: r1, opFlags: linux.POLLIN, userData: 11},
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: 1, addr: uint64(bufAddr + 16), length: 8, userData: 12},
		}); err != nil {
			return err
		}

		// ASYNC_CANCEL(FD | FD_FIXED | ALL, slot 0) must cancel both 10 and 11
		// (same underlying file) and leave 12 armed.
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			fd:       0,
			opFlags:  linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED | linux.IORING_ASYNC_CANCEL_ALL,
			userData: 20,
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(3)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		wantCancel := -int32(linuxerr.ECANCELED.Errno())
		if seen[20] != 2 || seen[10] != wantCancel || seen[11] != wantCancel {
			return fmt.Errorf("cancel FD_FIXED|ALL got %+v, want 20:2, 10:-ECANCELED, 11:-ECANCELED", seen)
		}

		// SYNC_CANCEL with FD | FD_FIXED on slot 1 must cancel request 12.
		reg := linux.IOUringSyncCancelReg{
			Fd:    1,
			Flags: linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
		}
		regAddr := h.scratch + 2300
		regBuf := make([]byte, reg.SizeBytes())
		reg.MarshalBytes(regBuf)
		if _, err := task.CopyOutBytes(regAddr, regBuf); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ring.ringFD, linux.IORING_REGISTER_SYNC_CANCEL, regAddr, 1); err != nil {
			return fmt.Errorf("SYNC_CANCEL FD_FIXED slot 1: %w", err)
		}
		cqe, err = ring.waitOne()
		if err != nil || cqe.UserData != 12 || cqe.Res != wantCancel {
			return fmt.Errorf("after SYNC_CANCEL got (%+v, %v), want 12(-ECANCELED)", cqe, err)
		}
		return nil
	})
}

func TestIOUringIntegrationSpliceTeeFixedAndPipeDirect(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-int-splice-pipe-fixed")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}

		// PIPE direct without registered table returns -ENFILE for
		// IORING_FILE_INDEX_ALLOC (Linux io_file_bitmap_get) and -ENXIO for an
		// explicit slot (Linux io_install_fixed_file).
		pipeOutAddr := h.scratch + 2048
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: -1,
			userData: 1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENFILE.Errno()) {
			return fmt.Errorf("pipe(ALLOC, no table) = (%+v, %v), want -ENFILE", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: 1,
			userData: 11,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENXIO.Errno()) {
			return fmt.Errorf("pipe(explicit, no table) = (%+v, %v), want -ENXIO", cqe, err)
		}

		// Register 6 sparse fixed slots.
		if err := registerSparseFixedFiles(task, ring.ringFD, h.scratch, 6); err != nil {
			return fmt.Errorf("register sparse: %w", err)
		}

		// Create pipe A at explicit 1-based file_index=1 (slots [0, 1]).
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: 1,
			userData: 2,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("pipe(file_index=1) = (%+v, %v)", cqe, err)
		}
		pA, err := getInt32Slice(task, pipeOutAddr, 2)
		if err != nil || pA[0] != 0 || pA[1] != 1 {
			return fmt.Errorf("pipe A slots = (%v, %v), want [0 1]", pA, err)
		}

		// Create pipe B via IORING_FILE_INDEX_ALLOC (slots [2, 3]).
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: -1,
			userData: 3,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("pipe(ALLOC) = (%+v, %v)", cqe, err)
		}
		pB, err := getInt32Slice(task, pipeOutAddr, 2)
		if err != nil || pB[0] != 2 || pB[1] != 3 {
			return fmt.Errorf("pipe B slots = (%v, %v), want [2 3]", pB, err)
		}

		// Duplicate explicit index=1 must return -EEXIST.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: 1,
			userData: 4,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("pipe(occupied) = (%+v, %v), want -EEXIST", cqe, err)
		}

		// EFAULT during direct pipe copyout must roll back slots [4, 5].
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     1,
			spliceFD: 5,
			userData: 5,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("pipe(EFAULT) = (%+v, %v), want -EFAULT", cqe, err)
		}
		// Slots [4, 5] must still be free after rollback.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			addr:     uint64(pipeOutAddr),
			spliceFD: 5,
			userData: 6,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("pipe(slots 4,5 after rollback) = (%+v, %v), want 0", cqe, err)
		}

		// Write "hello" into pipe A (fixed slot 1), TEE from slot 0 to pipe B
		// (slot 3) with SPLICE_F_FD_IN_FIXED + IOSQE_FIXED_FILE, then SPLICE
		// from slot 0 to pipe C (slot 5) and verify both pipe B and pipe C read
		// "hello".
		msgAddr := h.scratch + 2100
		if _, err := task.CopyOutBytes(msgAddr, []byte("hello")); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_WRITE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       1,
			addr:     uint64(msgAddr),
			length:   5,
			userData: 7,
		})
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("fixed write pipe A = (%+v, %v)", cqe, err)
		}

		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_TEE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       3,
			length:   5,
			opFlags:  linux.SPLICE_F_FD_IN_FIXED,
			spliceFD: 0,
			userData: 8,
		})
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("fixed tee A->B = (%+v, %v), want 5", cqe, err)
		}

		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       5,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   5,
			opFlags:  linux.SPLICE_F_FD_IN_FIXED,
			spliceFD: 0,
			userData: 9,
		})
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("fixed splice A->C = (%+v, %v), want 5", cqe, err)
		}

		for idx, slot := range []int32{2, 4} {
			readAddr := h.scratch + 2160 + hostarch.Addr(idx)*16
			cqe, err = ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_FIXED_FILE,
				fd:       slot,
				addr:     uint64(readAddr),
				length:   5,
				userData: uint64(10 + idx),
			})
			if err != nil || cqe.Res != 5 {
				return fmt.Errorf("fixed read slot %d = (%+v, %v)", slot, cqe, err)
			}
			var got [5]byte
			if _, err := task.CopyInBytes(readAddr, got[:]); err != nil {
				return err
			}
			if string(got[:]) != "hello" {
				return fmt.Errorf("slot %d read %q, want hello", slot, got)
			}
		}

		// Verify resource tag CQE for SPLICE_F_FD_IN_FIXED fires ONLY after an
		// armed splice finishes (Invariant B2).
		rFD, wFD, err := makeFileOpsPipeFDs(task, h.scratch+2240, 0)
		if err != nil {
			return err
		}
		_, outWFD, err := makeFileOpsPipeFDs(task, h.scratch+2260, 0)
		if err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ring.ringFD, linux.IORING_UNREGISTER_FILES, 0, 0); err != nil {
			return err
		}
		const inTag = uint64(0x55aa)
		if err := registerFixedFilesWithTags(task, ring.ringFD, h.scratch, []int32{rFD, outWFD}, []uint64{inTag, 0}); err != nil {
			return err
		}
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       1,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   4,
			opFlags:  linux.SPLICE_F_FD_IN_FIXED,
			spliceFD: 0,
			userData: 30,
		}); err != nil {
			return err
		}
		// Close slot 0 while the splice is still armed: tag CQE must NOT appear yet.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_CLOSE,
			spliceFD: 1, // direct slot 0
			userData: 31,
		})
		if err != nil || cqe.UserData != 31 || cqe.Res != 0 {
			return fmt.Errorf("close direct slot 0 = (%+v, %v), want 31(0)", cqe, err)
		}
		if tail, err := ring.cqTail(); err != nil || tail != ring.cqHead {
			return fmt.Errorf("tag CQE fired while armed splice still held node: tail=%d head=%d", tail, ring.cqHead)
		}
		// Feed 4 bytes into wFD so the armed splice completes and drops the node.
		wf := task.GetFile(wFD)
		defer wf.DecRef(task)
		if _, err := wf.Write(task, usermem.BytesIOSequence([]byte("done")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[30] != 4 || seen[inTag] != 0 {
			return fmt.Errorf("after armed splice finish got %+v, want 30:4 and tag %#x:0", seen, inTag)
		}
		return nil
	})
}

func TestIOUringIntegrationFixedFilePollEpollFileOpsAndDeferredFDTable(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-int-fixed-poll-epoll-fileops")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		regFD, err := openTmpfsFileFD(task, "/fixed.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		rPipe, wPipe, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		epFDVal, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: linux.EPOLL_CLOEXEC}})
		if err != nil {
			return fmt.Errorf("epoll_create1: %w", err)
		}
		epFD := int32(epFDVal)
		closeVictim, err := openTmpfsFileFD(task, "/victim.dat", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}

		// Fixed table: slot 0=regFD, slot 1=rPipe, slot 2=epFD, slot 3=nil.
		if err := registerFixedFilesWithTags(task, ring.ringFD, h.scratch, []int32{regFD, rPipe, epFD, -1}, nil); err != nil {
			return err
		}

		// File ops on fixed slot 0: FALLOCATE, SYNC_FILE_RANGE, FADVISE, FTRUNCATE.
		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"fallocate", rawIOUringSQE{opcode: linux.IORING_OP_FALLOCATE, flags: linux.IOSQE_FIXED_FILE, fd: 0, addr: 4096, userData: 1}},
			{"sync_file_range", rawIOUringSQE{opcode: linux.IORING_OP_SYNC_FILE_RANGE, flags: linux.IOSQE_FIXED_FILE, fd: 0, length: 4096, userData: 2}},
			{"fadvise", rawIOUringSQE{opcode: linux.IORING_OP_FADVISE, flags: linux.IOSQE_FIXED_FILE, fd: 0, length: 4096, opFlags: linux.POSIX_FADV_WILLNEED, userData: 3}},
			{"ftruncate", rawIOUringSQE{opcode: linux.IORING_OP_FTRUNCATE, flags: linux.IOSQE_FIXED_FILE, fd: 0, off: 512, userData: 4}},
		} {
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("fixed %s = (%+v, %v), want 0", tc.name, cqe, err)
			}
		}
		if sz, err := fileSizeOfFD(task, regFD); err != nil || sz != 512 {
			return fmt.Errorf("regFD size = (%d, %v), want 512", sz, err)
		}

		// Linked NOP -> EPOLL_CTL (fixed epoll slot 2, adding regular rPipe) ->
		// FIXED_FD_INSTALL (slot 0) -> CLOSE (closeVictim): verifies deferred
		// execution captures FDTable (OpCapNeedFDTable).
		ev := linux.EpollEvent{Events: linux.EPOLLIN, Data: [2]int32{0x42, 0}}
		evAddr := h.scratch + 2100
		if _, err := ev.CopyOut(task, evAddr); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_NOP, flags: linux.IOSQE_IO_LINK, userData: 10},
			{opcode: linux.IORING_OP_EPOLL_CTL, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, fd: 2, off: uint64(rPipe), length: linux.EPOLL_CTL_ADD, addr: uint64(evAddr), userData: 11},
			{opcode: linux.IORING_OP_FIXED_FD_INSTALL, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, fd: 0, userData: 12},
			{opcode: linux.IORING_OP_CLOSE, fd: closeVictim, userData: 13},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(4)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[10] != 0 || seen[11] != 0 || seen[12] < 0 || seen[13] != 0 {
			return fmt.Errorf("deferred FDTable chain got %+v, want 10:0 11:0 12:>=0 13:0", seen)
		}
		// closeVictim must now be closed in task's FDTable.
		if f := task.GetFile(closeVictim); f != nil {
			f.DecRef(task)
			return fmt.Errorf("closeVictim fd %d still open after linked CLOSE", closeVictim)
		}

		// Arm fixed-file EPOLL_WAIT (slot 2) and linked fixed-file POLL_ADD
		// (slot 1) -> fixed-file READ (slot 1) -> NOP.
		epOutAddr := h.scratch + 2160
		readBufAddr := h.scratch + 2240
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_EPOLL_WAIT, flags: linux.IOSQE_FIXED_FILE, fd: 2, addr: uint64(epOutAddr), length: 4, userData: 20},
			{opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, fd: 1, opFlags: linux.POLLIN, userData: 21},
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, fd: 1, addr: uint64(readBufAddr), length: 4, userData: 22},
			{opcode: linux.IORING_OP_NOP, userData: 23},
		}); err != nil {
			return err
		}

		// Write 4 bytes to wPipe; all four requests must complete.
		wf := task.GetFile(wPipe)
		defer wf.DecRef(task)
		if _, err := wf.Write(task, usermem.BytesIOSequence([]byte("ping")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqes, err = ring.waitN(4)
		if err != nil {
			return err
		}
		seen = map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[20] != 1 || seen[21]&linux.POLLIN == 0 || seen[22] != 4 || seen[23] != 0 {
			return fmt.Errorf("fixed epoll+poll+read+nop got %+v", seen)
		}
		var got [4]byte
		if _, err := task.CopyInBytes(readBufAddr, got[:]); err != nil {
			return err
		}
		if string(got[:]) != "ping" {
			return fmt.Errorf("linked fixed read got %q, want ping", got)
		}
		return nil
	})
}

func TestIOUringIntegrationLinkTimeoutOnSpliceAndCancelKinds(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-int-link-timeout-cancel")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		r1, _, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		_, w2, err := makeFileOpsPipeFDs(task, h.scratch+2080, 0)
		if err != nil {
			return err
		}
		epFDVal, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: linux.EPOLL_CLOEXEC}})
		if err != nil {
			return err
		}
		epFD := int32(epFDVal)

		// 1. LINK_TIMEOUT on armed SPLICE fires -ECANCELED + -ETIME.
		ts := linux.DurationToTimespec(20 * time.Millisecond)
		tsAddr := h.scratch + 2120
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_SPLICE, flags: linux.IOSQE_IO_LINK, fd: w2, off: ^uint64(0), addr: ^uint64(0), length: 8, spliceFD: r1, userData: 100},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 101},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		wantCancel := -int32(linuxerr.ECANCELED.Errno())
		wantETIME := -int32(linuxerr.ETIME.Errno())
		if seen[100] != wantCancel || seen[101] != wantETIME {
			return fmt.Errorf("LINK_TIMEOUT on SPLICE got %+v, want 100:-ECANCELED 101:-ETIME", seen)
		}

		// 2. LINK_TIMEOUT on multishot POLL_ADD terminates the multishot poll.
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_IO_LINK, fd: r1, length: linux.IORING_POLL_ADD_MULTI, opFlags: linux.POLLIN, userData: 110},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 111},
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(2)
		if err != nil {
			return err
		}
		seen = map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[110] != wantCancel || seen[111] != wantETIME {
			return fmt.Errorf("LINK_TIMEOUT on multishot POLL got %+v, want 110:-ECANCELED 111:-ETIME", seen)
		}

		// 3. Cancel SPLICE (by OP), TEE (by user_data), EPOLL_WAIT (by FD), and
		// weak ring-target POLL_ADD on a second ring (by FD matching ring2FD).
		ring2FD, _, _, _, err := setupRingForTask(task, h.scratch+2400, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		epOutAddr := h.scratch + 2200
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_SPLICE, fd: w2, off: ^uint64(0), addr: ^uint64(0), length: 8, spliceFD: r1, userData: 200},
			{opcode: linux.IORING_OP_TEE, fd: w2, length: 8, spliceFD: r1, userData: 201},
			{opcode: linux.IORING_OP_EPOLL_WAIT, fd: epFD, addr: uint64(epOutAddr), length: 4, userData: 202},
			{opcode: linux.IORING_OP_POLL_ADD, fd: ring2FD, opFlags: linux.POLLIN, userData: 203},
		}); err != nil {
			return err
		}

		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_ASYNC_CANCEL, opFlags: linux.IORING_ASYNC_CANCEL_OP, length: linux.IORING_OP_SPLICE, userData: 300},
			{opcode: linux.IORING_OP_ASYNC_CANCEL, addr: 201, userData: 301},
			{opcode: linux.IORING_OP_ASYNC_CANCEL, fd: epFD, opFlags: linux.IORING_ASYNC_CANCEL_FD, userData: 302},
			{opcode: linux.IORING_OP_ASYNC_CANCEL, fd: ring2FD, opFlags: linux.IORING_ASYNC_CANCEL_FD, userData: 303},
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(8)
		if err != nil {
			return err
		}
		seen = map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		for _, id := range []uint64{200, 201, 202, 203} {
			if seen[id] != wantCancel {
				return fmt.Errorf("request %d res = %d, want -ECANCELED (%+v)", id, seen[id], seen)
			}
		}
		for _, id := range []uint64{300, 301, 302, 303} {
			if seen[id] != 0 {
				return fmt.Errorf("cancel %d res = %d, want 0 (%+v)", id, seen[id], seen)
			}
		}
		return nil
	})
}

func TestIOUringIntegrationConcurrentFixedSpliceCancelRace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-int-concurrent-splice")
	var (
		ring *taskRingHelper
		w1   *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		r1FD, w1FD, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		_, w2FD, err := makeFileOpsPipeFDs(task, h.scratch+2080, 0)
		if err != nil {
			return err
		}
		w1 = task.GetFile(w1FD)
		if err := registerFixedFilesWithTags(task, ring.ringFD, h.scratch, []int32{r1FD, w2FD}, nil); err != nil {
			return err
		}
		return ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       1,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   4,
			opFlags:  linux.SPLICE_F_FD_IN_FIXED,
			spliceFD: 0,
			userData: 500,
		})
	})
	defer w1.DecRef(h.k.SupervisorContext())

	// Race a real pipe write from another goroutine against ASYNC_CANCEL_FD_FIXED
	// on the task goroutine; the splice must produce exactly one CQE (either 4
	// or -ECANCELED).
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = w1.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("race")), vfs.WriteOptions{})
	}()
	h.run(t, func(task *kernel.Task) error {
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			fd:       1,
			opFlags:  linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
			userData: 501,
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		wantCancel := -int32(linuxerr.ECANCELED.Errno())
		if seen[500] != 4 && seen[500] != wantCancel {
			return fmt.Errorf("raced splice res = %d, want 4 or -ECANCELED", seen[500])
		}
		if seen[501] != 0 && seen[501] != -int32(linuxerr.ENOENT.Errno()) && seen[501] != -int32(linuxerr.EALREADY.Errno()) {
			return fmt.Errorf("raced cancel res = %d, want 0, -ENOENT, or -EALREADY", seen[501])
		}
		return nil
	})
	wg.Wait()
}
