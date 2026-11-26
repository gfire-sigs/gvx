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
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func writeBytesIOSeq(s string) usermem.IOSequence {
	return usermem.BytesIOSequence([]byte(s))
}

func vfsWriteOpts() vfs.WriteOptions {
	return vfs.WriteOptions{}
}

func putUserBufReg(task *kernel.Task, addr hostarch.Addr, reg linux.IOUringBufReg) error {
	var raw [40]byte
	reg.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(addr, raw[:])
	return err
}

func putUserBufStatus(task *kernel.Task, addr hostarch.Addr, st linux.IOUringBufStatus) error {
	var raw [40]byte
	st.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(addr, raw[:])
	return err
}

func getUserBufStatus(task *kernel.Task, addr hostarch.Addr) (linux.IOUringBufStatus, error) {
	var raw [40]byte
	if _, err := task.CopyInBytes(addr, raw[:]); err != nil {
		return linux.IOUringBufStatus{}, err
	}
	var st linux.IOUringBufStatus
	st.UnmarshalBytes(raw[:])
	return st, nil
}

func putUserBufRingEntry(task *kernel.Task, ringAddr hostarch.Addr, slot uint16, b linux.IOUringBuf) error {
	var raw [16]byte
	b.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(ringAddr+hostarch.Addr(uint64(slot)*16), raw[:])
	return err
}

func putUserBufRingTail(task *kernel.Task, ringAddr hostarch.Addr, tail uint16) error {
	var raw [2]byte
	binary.LittleEndian.PutUint16(raw[:], tail)
	_, err := task.CopyOutBytes(ringAddr+14, raw[:])
	return err
}

func mmapTaskAnonPages(task *kernel.Task, pages uint64) (hostarch.Addr, error) {
	length := pages * uint64(hostarch.PageSize)
	return task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   length,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	})
}

func mmapTaskPbufRing(task *kernel.Task, ringFD int32, bgid uint16, entries uint32) (hostarch.Addr, uint64, error) {
	file := task.GetFile(ringFD)
	if file == nil {
		return 0, 0, linuxerr.EBADF
	}
	defer file.DecRef(task)
	ringLen, ok := hostarch.Addr(uint64(entries) * 16).RoundUp()
	if !ok {
		return 0, 0, linuxerr.EOVERFLOW
	}
	opts := memmap.MMapOpts{
		Length:   uint64(ringLen),
		Offset:   linux.IORING_OFF_PBUF_RING | (uint64(bgid) << linux.IORING_OFF_PBUF_SHIFT),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &opts); err != nil {
		return 0, 0, err
	}
	addr, err := task.MemoryManager().MMap(task, opts)
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(task)
	}
	return addr, uint64(ringLen), err
}

func readTaskCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	var cqe linux.IOUringCqe
	slot := seq & (params.CqEntries - 1)
	off := uint64(params.CqOff.Cqes) + uint64(slot)*16
	if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(off)); err != nil {
		return cqe, err
	}
	return cqe, nil
}

func readTaskU32(task *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var raw [4]byte
	if _, err := task.CopyInBytes(addr, raw[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(raw[:]), nil
}

func submitAndWaitOne(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sqTail, cqHead *uint32, sqe linux.IOUringSqe) (linux.IOUringCqe, error) {
	idx := *sqTail & (params.SqEntries - 1)
	if err := putUserSQE(task, sqesAddr, idx, sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	*sqTail++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), *sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: 1},
		{Value: 1},
		{Value: linux.IORING_ENTER_GETEVENTS},
	}); err != nil {
		return linux.IOUringCqe{}, err
	}
	cqe, err := readTaskCQE(task, ringsAddr, params, *cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	*cqHead++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func TestIOUringProvideRemoveAndReadSelect(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-pbuf-legacy-ops")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		dataBase, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}

		// Overflow and invalid counts on PROVIDE_BUFFERS.
		badCases := []struct {
			name string
			sqe  linux.IOUringSqe
			want int32
		}{
			{
				name: "zero-count",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_PROVIDE_BUFFERS, Fd: 0, AddrOrSpliceOff: uint64(dataBase), Len: 64, UserData: 1},
				want: -int32(linuxerr.E2BIG.Errno()),
			},
			{
				name: "bid-overflow",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_PROVIDE_BUFFERS, Fd: 2, AddrOrSpliceOff: uint64(dataBase), Len: 64, OffOrAddrOrCmdOp: 65535, UserData: 2},
				want: -int32(linuxerr.EINVAL.Errno()),
			},
			{
				name: "addr-overflow",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_PROVIDE_BUFFERS, Fd: 2, AddrOrSpliceOff: math.MaxUint64 - 32, Len: 64, UserData: 3},
				want: -int32(linuxerr.EOVERFLOW.Errno()),
			},
			{
				name: "kernel-addr-efault",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_PROVIDE_BUFFERS, Fd: 1, AddrOrSpliceOff: 0xffff800000000000, Len: 64, UserData: 4},
				want: -int32(linuxerr.EFAULT.Errno()),
			},
			{
				name: "unsupported-op-buffer-select",
				sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_BUFFER_SELECT, UserData: 5},
				want: -int32(linuxerr.EOPNOTSUPP.Errno()),
			},
		}
		for _, tc := range badCases {
			cqe, err := submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, tc.sqe)
			if err != nil {
				return fmt.Errorf("%s enter: %w", tc.name, err)
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("%s res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
		}

		// Provide 3 legacy buffers of 32 bytes each in group 5 starting at bid 100.
		cqe, err := submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:               3,
			AddrOrSpliceOff:  uint64(dataBase),
			Len:              32,
			BufIndexOrGroup:  5,
			OffOrAddrOrCmdOp: 100,
			UserData:         10,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS = (%+v, %v), want Res=0", cqe, err)
		}

		// A legacy group cannot become a buffer ring and returns EEXIST.
		regAddr := h.scratch + 512
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 4,
			Bgid:        5,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("REGISTER_PBUF_RING(legacy bgid) err = %v, want EEXIST", err)
		}

		// PBUF_STATUS on a legacy group returns EINVAL.
		stAddr := h.scratch + 640
		if err := putUserBufStatus(task, stAddr, linux.IOUringBufStatus{BufGroup: 5}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_STATUS, stAddr, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PBUF_STATUS(legacy bgid) err = %v, want EINVAL", err)
		}

		// Regular file read with IOSQE_BUFFER_SELECT and length truncation (len=10 < bufLen=32).
		regFD, err := createTaskRegularFD(task, "/pbuf_read.txt", []byte("0123456789ABCDEF"))
		if err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              regFD,
			Len:             10,
			BufIndexOrGroup: 5,
			UserData:        11,
		})
		if err != nil {
			return err
		}
		if cqe.Res != 10 || cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 100 {
			return fmt.Errorf("READ(trunc) cqe = %+v, want Res=10 bid=100", cqe)
		}
		got := make([]byte, 10)
		if _, err := task.CopyInBytes(dataBase, got); err != nil {
			return err
		}
		if string(got) != "0123456789" {
			return fmt.Errorf("READ(trunc) data = %q, want 0123456789", got)
		}

		// Read remaining 6 bytes at offset 10 with sqe.Len=0 (uses full buffer len).
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 10,
			Len:              0,
			BufIndexOrGroup:  5,
			UserData:         12,
		})
		if err != nil {
			return err
		}
		if cqe.Res != 6 || cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 101 {
			return fmt.Errorf("READ(rest) cqe = %+v, want Res=6 bid=101", cqe)
		}
		got2 := make([]byte, 6)
		if _, err := task.CopyInBytes(dataBase+32, got2); err != nil {
			return err
		}
		if string(got2) != "ABCDEF" {
			return fmt.Errorf("READ(rest) data = %q, want ABCDEF", got2)
		}

		// Read at EOF recycles bid 102 and omits IORING_CQE_F_BUFFER.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 16,
			Len:              32,
			BufIndexOrGroup:  5,
			UserData:         13,
		})
		if err != nil {
			return err
		}
		if cqe.Res != 0 || cqe.Flags&linux.IORING_CQE_F_BUFFER != 0 {
			return fmt.Errorf("READ(eof) cqe = %+v, want Res=0 no F_BUFFER", cqe)
		}

		// Remove the recycled 1 remaining buffer; then next read gets -ENOBUFS.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_REMOVE_BUFFERS,
			Fd:              10,
			BufIndexOrGroup: 5,
			UserData:        14,
		})
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("REMOVE_BUFFERS = (%+v, %v), want Res=1", cqe, err)
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              regFD,
			Len:             16,
			BufIndexOrGroup: 5,
			UserData:        15,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENOBUFS.Errno()) {
			return fmt.Errorf("READ(empty group) cqe = %+v, err=%v, want -ENOBUFS", cqe, err)
		}

		// Linux allows registering a buffer ring over an emptied legacy group.
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(drained legacy bgid) err = %v, want nil", err)
		}

		// Invalid guest buffer address returns -EFAULT and recycles the buffer.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:               1,
			AddrOrSpliceOff:  0x1000, // unmapped guest address
			Len:              32,
			BufIndexOrGroup:  9,
			OffOrAddrOrCmdOp: 1,
			UserData:         16,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS(unmapped) = (%+v, %v), want Res=0", cqe, err)
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              regFD,
			Len:             16,
			BufIndexOrGroup: 9,
			UserData:        17,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) || cqe.Flags != 0 {
			return fmt.Errorf("READ(unmapped pbuf) = (%+v, %v), want -EFAULT Flags=0", cqe, err)
		}
		// Buffer was recycled on EFAULT, so REMOVE_BUFFERS finds 1 buffer still in group 9.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_REMOVE_BUFFERS,
			Fd:              1,
			BufIndexOrGroup: 9,
			UserData:        18,
		})
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("REMOVE_BUFFERS(after EFAULT recycle) = (%+v, %v), want Res=1", cqe, err)
		}
		return nil
	})
}

func TestIOUringPbufRingUserMmapStatusAndMultishot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-pbuf-ring-mshot")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 8)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		// Validate registration errors: IOU_PBUF_RING_INC, non-power-of-two, nonzero addr with MMAP.
		regAddr := h.scratch + 512
		stAddr := h.scratch + 640
		invalidRegs := []linux.IOUringBufReg{
			{RingEntries: 4, Bgid: 1, Flags: linux.IOU_PBUF_RING_INC},
			{RingEntries: 3, Bgid: 1, Flags: linux.IOU_PBUF_RING_MMAP},
			{RingEntries: 65536, Bgid: 1, Flags: linux.IOU_PBUF_RING_MMAP},
			{RingAddr: uint64(h.scratch), RingEntries: 4, Bgid: 1, Flags: linux.IOU_PBUF_RING_MMAP},
		}
		for i, r := range invalidRegs {
			if err := putUserBufReg(task, regAddr, r); err != nil {
				return err
			}
			if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
				return fmt.Errorf("invalid reg[%d] err = %v, want EINVAL", i, err)
			}
		}

		// Register a user-supplied buffer ring (bgid=1, 4 entries).
		userRingAddr, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		dataPages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingAddr:    uint64(userRingAddr),
			RingEntries: 4,
			Bgid:        1,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(user): %w", err)
		}
		// Duplicate registration returns EEXIST.
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("duplicate REGISTER_PBUF_RING err = %v, want EEXIST", err)
		}
		// REMOVE_BUFFERS on a ring group returns EINVAL.
		cqe, err := submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_REMOVE_BUFFERS,
			Fd:              1,
			BufIndexOrGroup: 1,
			UserData:        1,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("REMOVE_BUFFERS(ring) = (%+v, %v), want -EINVAL", cqe, err)
		}

		// Populate 2 buffers in user ring (bid 10 and 11).
		if err := putUserBufRingEntry(task, userRingAddr, 0, linux.IOUringBuf{Addr: uint64(dataPages), Len: 16, Bid: 10}); err != nil {
			return err
		}
		if err := putUserBufRingEntry(task, userRingAddr, 1, linux.IOUringBuf{Addr: uint64(dataPages + 64), Len: 16, Bid: 11}); err != nil {
			return err
		}
		if err := putUserBufRingTail(task, userRingAddr, 2); err != nil {
			return err
		}

		// Create a real pipe and arm a single-shot READ(IOSQE_BUFFER_SELECT) while empty:
		// head must remain 0 (no buffer held while waiting!).
		rfd, wfd, err := createTaskPipeFDs(task, h.scratch+1024)
		if err != nil {
			return err
		}
		idx := sqTail & (params.SqEntries - 1)
		if err := putUserSQE(task, sqesAddr, idx, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              rfd,
			Len:             16,
			BufIndexOrGroup: 1,
			UserData:        20,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
		}); err != nil {
			return err
		}
		if err := putUserBufStatus(task, stAddr, linux.IOUringBufStatus{BufGroup: 1}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_STATUS, stAddr, 1); err != nil {
			return err
		}
		st, err := getUserBufStatus(task, stAddr)
		if err != nil {
			return err
		}
		if st.Head != 0 {
			return fmt.Errorf("PBUF_STATUS while armed = %d, want 0", st.Head)
		}

		// Write to pipe; armed READ wakes, selects bid 10, and advances head to 1.
		wFile := task.GetFile(wfd)
		if wFile == nil {
			return fmt.Errorf("GetFile(wfd) nil")
		}
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, writeBytesIOSeq("hello-pbuf"), vfsWriteOpts()); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return err
		}
		cqe, err = readTaskCQE(task, ringsAddr, params, cqHead)
		if err != nil {
			return err
		}
		cqHead++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if cqe.UserData != 20 || cqe.Res != 10 || cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 10 {
			return fmt.Errorf("armed READ cqe = %+v, want UserData=20 Res=10 bid=10", cqe)
		}
		got := make([]byte, 10)
		if _, err := task.CopyInBytes(dataPages, got); err != nil {
			return err
		}
		if string(got) != "hello-pbuf" {
			return fmt.Errorf("armed READ data = %q, want hello-pbuf", got)
		}

		if err := putUserBufStatus(task, stAddr, linux.IOUringBufStatus{BufGroup: 1}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_STATUS, stAddr, 1); err != nil {
			return err
		}
		st, err = getUserBufStatus(task, stAddr)
		if err != nil {
			return err
		}
		if st.Head != 1 {
			return fmt.Errorf("PBUF_STATUS after read = %d, want 1", st.Head)
		}

		// Register an IOU_PBUF_RING_MMAP ring (bgid=2, 4 entries) and mmap it.
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 4,
			Bgid:        2,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(mmap): %w", err)
		}
		mmapRingAddr, _, err := mmapTaskPbufRing(task, ringFD, 2, 4)
		if err != nil {
			return fmt.Errorf("mmap pbuf ring: %w", err)
		}
		for i := range uint16(3) {
			if err := putUserBufRingEntry(task, mmapRingAddr, i, linux.IOUringBuf{
				Addr: uint64(dataPages + hostarch.Addr(uint64(i)*64)),
				Len:  8,
				Bid:  50 + i,
			}); err != nil {
				return err
			}
		}
		if err := putUserBufRingTail(task, mmapRingAddr, 3); err != nil {
			return err
		}

		// READ_MULTISHOT on a regular file fails with -EBADFD.
		regFD, err := createTaskRegularFD(task, "/mshot_reg.txt", []byte("abc"))
		if err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_MULTISHOT,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              regFD,
			BufIndexOrGroup: 2,
			UserData:        30,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADFD.Errno()) {
			return fmt.Errorf("READ_MULTISHOT(regular) = (%+v, %v), want -EBADFD", cqe, err)
		}

		// Submit READ_MULTISHOT on pipe with bgid=2 (3 buffers of 8 bytes each).
		idx = sqTail & (params.SqEntries - 1)
		if err := putUserSQE(task, sqesAddr, idx, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_MULTISHOT,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              rfd,
			BufIndexOrGroup: 2,
			UserData:        40,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
		}); err != nil {
			return err
		}

		// Write 20 bytes in one call: spans 3 buffers (8 + 8 + 4), then write 4 more
		// to exhaust the ring and trigger final -ENOBUFS without F_MORE.
		if _, err := wFile.Write(task, writeBytesIOSeq("0123456789abcdefghij"), vfsWriteOpts()); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 3},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return err
		}
		var combined bytes.Buffer
		for i := range uint16(3) {
			cqe, err = readTaskCQE(task, ringsAddr, params, cqHead)
			if err != nil {
				return err
			}
			cqHead++
			if cqe.UserData != 40 || cqe.Res <= 0 ||
				cqe.Flags&linux.IORING_CQE_F_MORE == 0 ||
				cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 ||
				(cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != uint32(50+i) {
				return fmt.Errorf("mshot cqe[%d] = %+v, want F_MORE+F_BUFFER bid=%d", i, cqe, 50+i)
			}
			chunk := make([]byte, cqe.Res)
			if _, err := task.CopyInBytes(dataPages+hostarch.Addr(uint64(i)*64), chunk); err != nil {
				return err
			}
			combined.Write(chunk)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if combined.String() != "0123456789abcdefghij" {
			return fmt.Errorf("mshot data = %q, want 0123456789abcdefghij", combined.String())
		}

		// Next write hits the empty ring and returns final -ENOBUFS without F_MORE.
		if _, err := wFile.Write(task, writeBytesIOSeq("more"), vfsWriteOpts()); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return err
		}
		cqe, err = readTaskCQE(task, ringsAddr, params, cqHead)
		if err != nil {
			return err
		}
		cqHead++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if cqe.UserData != 40 || cqe.Res != -int32(linuxerr.ENOBUFS.Errno()) || cqe.Flags != 0 {
			return fmt.Errorf("mshot final cqe = %+v, want -ENOBUFS Flags=0", cqe)
		}

		// Writing again after termination produces zero additional CQEs.
		if _, err := wFile.Write(task, writeBytesIOSeq("after"), vfsWriteOpts()); err != nil {
			return err
		}
		tailNow, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if tailNow != cqHead {
			return fmt.Errorf("cq.tail after final multishot CQE = %d, want %d", tailNow, cqHead)
		}

		// Unregister both rings and verify ENOENT on second unregister.
		for _, bgid := range []uint16{1, 2} {
			if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{Bgid: bgid}); err != nil {
				return err
			}
			if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_PBUF_RING, regAddr, 1); err != nil {
				return fmt.Errorf("UNREGISTER_PBUF_RING(%d): %w", bgid, err)
			}
			if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_PBUF_RING, regAddr, 1); !linuxerr.Equals(linuxerr.ENOENT, err) {
				return fmt.Errorf("second UNREGISTER_PBUF_RING(%d) err = %v, want ENOENT", bgid, err)
			}
		}
		return nil
	})
}

func TestIOUringReadMultishotStopsOnCQFullAndCancelRace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-pbuf-mshot-cqfull")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, 4)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		regAddr := h.scratch + 512
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 8,
			Bgid:        3,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return err
		}
		ringAddr, _, err := mmapTaskPbufRing(task, ringFD, 3, 8)
		if err != nil {
			return err
		}
		dataPages, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		for i := range uint16(8) {
			if err := putUserBufRingEntry(task, ringAddr, i, linux.IOUringBuf{
				Addr: uint64(dataPages + hostarch.Addr(uint64(i)*16)),
				Len:  4,
				Bid:  i,
			}); err != nil {
				return err
			}
		}
		if err := putUserBufRingTail(task, ringAddr, 8); err != nil {
			return err
		}

		rfd, wfd, err := createTaskPipeFDs(task, h.scratch+1024)
		if err != nil {
			return err
		}
		wFile := task.GetFile(wfd)
		if wFile == nil {
			return fmt.Errorf("GetFile(wfd) nil")
		}
		defer wFile.DecRef(task)

		// Arm READ_MULTISHOT, then write 24 bytes (6 x 4-byte chunks) into a 4-slot CQ.
		// First 4 chunks fill CQ with F_MORE; 5th chunk hits CQ full and terminates
		// without F_MORE (landing in overflow so no data is lost).
		idx := sqTail & (params.SqEntries - 1)
		if err := putUserSQE(task, sqesAddr, idx, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_MULTISHOT,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              rfd,
			BufIndexOrGroup: 3,
			UserData:        77,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
		}); err != nil {
			return err
		}

		if _, err := wFile.Write(task, writeBytesIOSeq("AAAABBBBCCCCDDDDEEEEFFFF"), vfsWriteOpts()); err != nil {
			return err
		}
		// Trigger task work through enter(GETEVENTS).
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 4},
			{Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return err
		}

		var sawFinal bool
		var got []byte
		for {
			tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			if err != nil {
				return err
			}
			if cqHead == tail {
				if sawFinal {
					break
				}
				// Flush overflow CQE now that CQ space is open.
				if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
					{Value: uintptr(ringFD)},
				}); err != nil {
					return err
				}
				afterFlush, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
				if err != nil {
					return err
				}
				if afterFlush == cqHead {
					return fmt.Errorf("cqfull stalled without final CQE (sawFinal=%v)", sawFinal)
				}
				continue
			}
			for cqHead != tail {
				cqe, err := readTaskCQE(task, ringsAddr, params, cqHead)
				if err != nil {
					return err
				}
				cqHead++
				if sawFinal {
					return fmt.Errorf("unexpected CQE after final multishot CQE: %+v", cqe)
				}
				if cqe.Res != 4 || cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 {
					return fmt.Errorf("unexpected cqfull cqe: %+v", cqe)
				}
				bid := cqe.Flags >> linux.IORING_CQE_BUFFER_SHIFT
				chunk := make([]byte, 4)
				if _, err := task.CopyInBytes(dataPages+hostarch.Addr(uint64(bid)*16), chunk); err != nil {
					return err
				}
				got = append(got, chunk...)
				if cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
					sawFinal = true
				}
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
				return err
			}
		}
		if !sawFinal {
			return fmt.Errorf("did not observe final CQE without F_MORE")
		}
		if string(got) != "AAAABBBBCCCCDDDDEEEE" {
			return fmt.Errorf("cqfull data = %q, want AAAABBBBCCCCDDDDEEEE", string(got))
		}

		// Race concurrent pipe write against ASYNC_CANCEL of a fresh multishot read
		// to verify single-winner termination (no CQE after final).
		for round := range 10 {
			if err := putUserBufRingTail(task, ringAddr, uint16(8+round*2)); err != nil {
				return err
			}
			uid := uint64(200 + round)
			idx = sqTail & (params.SqEntries - 1)
			if err := putUserSQE(task, sqesAddr, idx, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ_MULTISHOT,
				Flags:           linux.IOSQE_BUFFER_SELECT,
				Fd:              rfd,
				BufIndexOrGroup: 3,
				UserData:        uid,
			}); err != nil {
				return err
			}
			sqTail++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)},
				{Value: 1},
			}); err != nil {
				return err
			}

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = wFile.Write(task.Kernel().SupervisorContext(), writeBytesIOSeq("xy"), vfsWriteOpts())
			}()

			// Submit ASYNC_CANCEL for uid.
			idx = sqTail & (params.SqEntries - 1)
			if err := putUserSQE(task, sqesAddr, idx, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_ASYNC_CANCEL,
				AddrOrSpliceOff: uid,
				UserData:        uid + 1000,
			}); err != nil {
				return err
			}
			sqTail++
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)},
				{Value: 1},
				{Value: 2},
				{Value: linux.IORING_ENTER_GETEVENTS},
			}); err != nil && !linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
				wg.Wait()
				return err
			}
			wg.Wait()

			// Drain CQEs until both cancel CQE and final uid CQE (without F_MORE) arrive.
			gotCancel := false
			gotFinal := false
			for !gotCancel || !gotFinal {
				tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
				if err != nil {
					return err
				}
				if cqHead == tail {
					if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
						{Value: uintptr(ringFD)},
						{Value: 0},
						{Value: 1},
						{Value: linux.IORING_ENTER_GETEVENTS},
					}); err != nil && !linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
						return err
					}
					continue
				}
				for cqHead != tail {
					cqe, err := readTaskCQE(task, ringsAddr, params, cqHead)
					if err != nil {
						return err
					}
					cqHead++
					switch cqe.UserData {
					case uid + 1000:
						gotCancel = true
					case uid:
						if gotFinal {
							return fmt.Errorf("round %d: extra CQE after final multishot CQE: %+v", round, cqe)
						}
						if cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
							gotFinal = true
						}
					}
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// TestIOUringPbufLinuxFidelityAndForkedSharerSelect verifies MN-5 buffer
// semantics (PROVIDE_BUFFERS on ring group -> EINVAL, REGISTER_PBUF_RING over
// emptied legacy group succeeds, UNREGISTER_PBUF_RING ignores RingAddr and
// RingEntries, READ_MULTISHOT accepts nonzero off and classic provided buffers)
// and buffer-ring selection from a second process sharing the ring descriptor.
func TestIOUringPbufLinuxFidelityAndForkedSharerSelect(t *testing.T) {
	h := bootIOUringTestTask(t, "pbuf-fidelity-sharer")
	sctx := h.k.SupervisorContext()

	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
		ringPage hostarch.Addr
		peerData hostarch.Addr
	)

	// Spawn a forked-like peer with a separate MM and FDTable first so we know
	// a valid mapped buffer address inside the peer's MM.
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	peer.run(t, func(task *kernel.Task) error {
		var err error
		peerData, err = mmapTaskAnonPages(task, 1)
		return err
	})

	h.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile(ringFD) nil")
		}
		var sqTail, cqHead uint32

		pages, err := mmapTaskAnonPages(task, 3)
		if err != nil {
			return err
		}
		ringPage = pages
		dataPage := pages + hostarch.Addr(hostarch.PageSize)
		legacyPage := pages + 2*hostarch.Addr(hostarch.PageSize)
		regAddr := h.scratch + 512

		// 1. Register guest buffer ring in bgid 1, then verify PROVIDE_BUFFERS
		// onto that ring group fails with EINVAL (not EEXIST).
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingAddr:    uint64(ringPage),
			RingEntries: 4,
			Bgid:        1,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(bgid=1): %w", err)
		}
		cqe, err := submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:              1,
			AddrOrSpliceOff: uint64(dataPage),
			Len:             32,
			BufIndexOrGroup: 1,
			UserData:        101,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("PROVIDE_BUFFERS on ring group = (%+v, %v), want -EINVAL", cqe, err)
		}

		// 2. UNREGISTER_PBUF_RING succeeds even when RingAddr and RingEntries
		// are left populated from registration (Linux validates only resv and flags).
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("UNREGISTER_PBUF_RING(nonzero addr/entries): %w", err)
		}

		// 3. Provide 1 legacy buffer in bgid 2, remove it so the legacy group is
		// empty, then REGISTER_PBUF_RING over bgid 2 succeeds.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:              1,
			AddrOrSpliceOff: uint64(dataPage),
			Len:             32,
			BufIndexOrGroup: 2,
			UserData:        102,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS(bgid=2) = (%+v, %v), want 0", cqe, err)
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_REMOVE_BUFFERS,
			Fd:              1,
			BufIndexOrGroup: 2,
			UserData:        103,
		})
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("REMOVE_BUFFERS(bgid=2) = (%+v, %v), want 1", cqe, err)
		}
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingAddr:    uint64(ringPage),
			RingEntries: 4,
			Bgid:        2,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PBUF_RING, regAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING over emptied legacy bgid=2: %w", err)
		}

		// 4. READ_MULTISHOT accepts nonzero sqe.off and classic provided buffers.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:               3,
			AddrOrSpliceOff:  uint64(legacyPage),
			Len:              8,
			BufIndexOrGroup:  3,
			OffOrAddrOrCmdOp: 20,
			UserData:         104,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS(bgid=3) = (%+v, %v), want 0", cqe, err)
		}
		rfd, wfd, rFile, wFile, err := makePipeFDs(task, h.scratch+640)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("hello-mshot")), vfs.WriteOptions{}); err != nil {
			wFile.DecRef(task)
			return err
		}
		wFile.DecRef(task)
		if f := task.FDTable().Remove(task, wfd); f != nil {
			f.DecRef(task)
		}
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ_MULTISHOT,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               rfd,
			OffOrAddrOrCmdOp: 42, // nonzero off accepted by Linux io_read_mshot_prep
			BufIndexOrGroup:  3,
			UserData:         105,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 3}, {Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter(READ_MULTISHOT classic): %w", err)
		}
		var gotBytes []byte
		for range 3 {
			c, err := readTaskCQE(task, ringsAddr, params, cqHead)
			if err != nil {
				return err
			}
			cqHead++
			if c.Res > 0 {
				if c.Flags&linux.IORING_CQE_F_BUFFER == 0 {
					return fmt.Errorf("classic READ_MULTISHOT CQE missing F_BUFFER: %+v", c)
				}
				bid := c.Flags >> linux.IORING_CQE_BUFFER_SHIFT
				chunk := make([]byte, c.Res)
				if _, err := task.CopyInBytes(legacyPage+hostarch.Addr(uint64(bid-20)*8), chunk); err != nil {
					return err
				}
				gotBytes = append(gotBytes, chunk...)
			} else if c.Res != 0 {
				return fmt.Errorf("classic READ_MULTISHOT final CQE = %+v, want 0 (EOF)", c)
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if string(gotBytes) != "hello-mshot" {
			return fmt.Errorf("classic READ_MULTISHOT payload = %q, want %q", string(gotBytes), "hello-mshot")
		}

		// 5. Publish one buffer entry in bgid=2 (registered in creator's ringPage)
		// pointing to peerData (mapped in peer's MM) with bid=77 for the sharer test.
		if err := putUserBufRingEntry(task, ringPage, 0, linux.IOUringBuf{
			Addr: uint64(peerData),
			Len:  64,
			Bid:  77,
		}); err != nil {
			return err
		}
		if err := putUserBufRingTail(task, ringPage, 1); err != nil {
			return err
		}
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(sctx)
		}
	}()

	// Forked sharer (different MM and FDTable) submits READ|BUFFER_SELECT on
	// bgid=2; selectBuffer reads the ring entry from creator's MM (ringPage)
	// and writes pipe data into peer's MM (peerData).
	peer.run(t, func(task *kernel.Task) error {
		peerRingFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		peerRingsAddr, peerSQEsAddr, err := mapExistingRingForTask(task, peerRingFD, &params)
		if err != nil {
			return err
		}
		rfd, _, rFile, wFile, err := makePipeFDs(task, peer.scratch+512)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("shared-ring")), vfs.WriteOptions{}); err != nil {
			wFile.DecRef(task)
			return err
		}
		wFile.DecRef(task)

		sqTail, err := readTaskU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Tail))
		if err != nil {
			return err
		}
		cqHead, err := readTaskU32(task, peerRingsAddr+hostarch.Addr(params.CqOff.Head))
		if err != nil {
			return err
		}
		cqe, err := submitAndWaitOne(task, peerRingFD, params, peerRingsAddr, peerSQEsAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              rfd,
			Len:             64,
			BufIndexOrGroup: 2,
			UserData:        201,
		})
		if err != nil {
			return fmt.Errorf("peer READ|BUFFER_SELECT: %w", err)
		}
		wantFlags := linux.IORING_CQE_F_BUFFER | (uint32(77) << linux.IORING_CQE_BUFFER_SHIFT)
		if cqe.Res != 11 || cqe.Flags != wantFlags {
			return fmt.Errorf("peer READ|BUFFER_SELECT cqe = %+v, want Res=11 Flags=%#x", cqe, wantFlags)
		}
		got := make([]byte, 11)
		if _, err := task.CopyInBytes(peerData, got); err != nil {
			return err
		}
		if string(got) != "shared-ring" {
			return fmt.Errorf("peer buffer data = %q, want %q", string(got), "shared-ring")
		}
		return nil
	})
}
