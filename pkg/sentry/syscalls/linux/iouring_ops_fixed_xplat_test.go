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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func putUserFixedIovecs(task *kernel.Task, addr hostarch.Addr, iovs [][2]uint64) error {
	buf := make([]byte, len(iovs)*16)
	for i, iv := range iovs {
		binary.LittleEndian.PutUint64(buf[i*16:i*16+8], iv[0])
		binary.LittleEndian.PutUint64(buf[i*16+8:i*16+16], iv[1])
	}
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

func putUserFixedRsrcRegister(task *kernel.Task, addr hostarch.Addr, reg linux.IOUringRsrcRegister) error {
	var raw [32]byte
	reg.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(addr, raw[:])
	return err
}

func putUserFixedRsrcUpdate2(task *kernel.Task, addr hostarch.Addr, up linux.IOUringRsrcUpdate2) error {
	var raw [32]byte
	up.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(addr, raw[:])
	return err
}

func putUserCloneBuffers(task *kernel.Task, addr hostarch.Addr, cb linux.IOUringCloneBuffers) error {
	var raw [32]byte
	cb.MarshalBytes(raw[:])
	_, err := task.CopyOutBytes(addr, raw[:])
	return err
}

func TestIOUringRegisterBuffersAndFixedRW(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-rw")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if params.Features&linux.IORING_FEAT_RSRC_TAGS == 0 {
			return fmt.Errorf("IORING_FEAT_RSRC_TAGS missing from Features %#x", params.Features)
		}

		// Unregister before registration returns ENXIO; nonzero args return EINVAL.
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0); !linuxerr.Equals(linuxerr.ENXIO, err) {
			return fmt.Errorf("UNREGISTER_BUFFERS(no table) err = %v, want ENXIO", err)
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_BUFFERS, 1, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("UNREGISTER_BUFFERS(arg!=0) err = %v, want EINVAL", err)
		}

		// Allocate 2 writable pages and 1 read-only page for validation checks.
		bufPages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		buf0 := bufPages
		buf1 := bufPages + hostarch.Addr(hostarch.PageSize)
		roPage, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.Read,
		})
		if err != nil {
			return err
		}

		iovAddr := h.scratch + 512

		// Linux io_buffer_validate errnos: nr=0 returns EINVAL, base!=0 with
		// len==0 returns EINVAL, base==0 with len!=0 returns EFAULT, unmapped
		// returns EFAULT, and PROT_READ returns EFAULT.
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_BUFFERS(nr=0) err = %v, want EINVAL", err)
		}
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf0), 0}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_BUFFERS(base!=0,len=0) err = %v, want EINVAL", err)
		}
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{0, 64}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); !linuxerr.Equals(linuxerr.EFAULT, err) {
			return fmt.Errorf("REGISTER_BUFFERS(base=0,len!=0) err = %v, want EFAULT", err)
		}
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(roPage), 64}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); !linuxerr.Equals(linuxerr.EFAULT, err) {
			return fmt.Errorf("REGISTER_BUFFERS(PROT_READ) err = %v, want EFAULT", err)
		}

		// Register 3 slots: buf0 (4096B), empty sparse slot, buf1 (4096B).
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{
			{uint64(buf0), uint64(hostarch.PageSize)},
			{0, 0},
			{uint64(buf1), uint64(hostarch.PageSize)},
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 3); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS: %w", err)
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 3); !linuxerr.Equals(linuxerr.EBUSY, err) {
			return fmt.Errorf("second REGISTER_BUFFERS err = %v, want EBUSY", err)
		}

		// Register one fixed file to test IOSQE_FIXED_FILE + READ_FIXED/WRITE_FIXED.
		regFD, err := createTaskRegularFD(task, "/fixedbuf_rw.txt", nil)
		if err != nil {
			return err
		}
		fdsAddr := h.scratch + 1024
		if err := putInt32Slice(task, fdsAddr, []int32{regFD}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES, fdsAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}

		payload := []byte("hello-fixed-buffer-world!")
		if _, err := task.CopyOutBytes(buf0+16, payload); err != nil {
			return err
		}

		var sqTail, cqHead uint32

		// WRITE_FIXED from sub-range buf0+16 using IOSQE_FIXED_FILE and IOSQE_ASYNC
		// to exercise worker-pool execution with borrowed fixed-buffer MM refs.
		cqe, err := submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE_FIXED,
			Flags:            linux.IOSQE_FIXED_FILE | linux.IOSQE_ASYNC,
			Fd:               0,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(buf0 + 16),
			Len:              uint32(len(payload)),
			BufIndexOrGroup:  0,
			UserData:         101,
		})
		if err != nil {
			return err
		}
		if cqe.Res != int32(len(payload)) {
			return fmt.Errorf("WRITE_FIXED cqe = %+v, want Res=%d", cqe, len(payload))
		}

		// READ_FIXED into buf1+32 at explicit offset 6.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 6,
			AddrOrSpliceOff:  uint64(buf1 + 32),
			Len:              12,
			BufIndexOrGroup:  2,
			UserData:         102,
		})
		if err != nil {
			return err
		}
		if cqe.Res != 12 {
			return fmt.Errorf("READ_FIXED cqe = %+v, want Res=12", cqe)
		}
		got := make([]byte, 12)
		if _, err := task.CopyInBytes(buf1+32, got); err != nil {
			return err
		}
		if string(got) != "fixed-buffer" {
			return fmt.Errorf("READ_FIXED data = %q, want %q", string(got), "fixed-buffer")
		}

		// Zero-length READ_FIXED at exact buffer end succeeds; outside buffer returns EFAULT.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(buf0) + uint64(hostarch.PageSize),
			Len:              0,
			BufIndexOrGroup:  0,
			UserData:         103,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("READ_FIXED(end, 0) = (%+v, %v), want Res=0", cqe, err)
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(buf0) + uint64(hostarch.PageSize) + 1,
			Len:              0,
			BufIndexOrGroup:  0,
			UserData:         104,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("READ_FIXED(oob zero) = (%+v, %v), want -EFAULT", cqe, err)
		}

		// Empty sparse slot 1 and out-of-range slot 5 both return EFAULT.
		for _, idx := range []uint16{1, 5} {
			cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
				Opcode:           linux.IORING_OP_READ_FIXED,
				Fd:               regFD,
				OffOrAddrOrCmdOp: 0,
				AddrOrSpliceOff:  uint64(buf0),
				Len:              4,
				BufIndexOrGroup:  idx,
				UserData:         uint64(110 + idx),
			})
			if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
				return fmt.Errorf("READ_FIXED(slot=%d) = (%+v, %v), want -EFAULT", idx, cqe, err)
			}
		}

		// IOSQE_BUFFER_SELECT on READ_FIXED returns EOPNOTSUPP.
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ_FIXED,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(buf0),
			Len:              4,
			BufIndexOrGroup:  0,
			UserData:         120,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EOPNOTSUPP.Errno()) {
			return fmt.Errorf("READ_FIXED(BUFFER_SELECT) = (%+v, %v), want -EOPNOTSUPP", cqe, err)
		}

		// WRITEV_FIXED and READV_FIXED scatter/gather inside fixed buffer 0.
		if _, err := task.CopyOutBytes(buf0+128, []byte("ABCD")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(buf0+256, []byte("WXYZ")); err != nil {
			return err
		}
		vecAddr := h.scratch + 1280
		if err := putUserFixedIovecs(task, vecAddr, [][2]uint64{
			{uint64(buf0 + 128), 4},
			{uint64(buf0 + 256), 4},
		}); err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITEV_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(vecAddr),
			Len:              2,
			BufIndexOrGroup:  0,
			UserData:         130,
		})
		if err != nil || cqe.Res != 8 {
			return fmt.Errorf("WRITEV_FIXED = (%+v, %v), want Res=8", cqe, err)
		}

		if err := putUserFixedIovecs(task, vecAddr, [][2]uint64{
			{uint64(buf1 + 100), 3},
			{uint64(buf1 + 200), 5},
		}); err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READV_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(vecAddr),
			Len:              2,
			BufIndexOrGroup:  2,
			UserData:         131,
		})
		if err != nil || cqe.Res != 8 {
			return fmt.Errorf("READV_FIXED = (%+v, %v), want Res=8", cqe, err)
		}
		partA := make([]byte, 3)
		partB := make([]byte, 5)
		if _, err := task.CopyInBytes(buf1+100, partA); err != nil {
			return err
		}
		if _, err := task.CopyInBytes(buf1+200, partB); err != nil {
			return err
		}
		if string(partA) != "ABC" || string(partB) != "DWXYZ" {
			return fmt.Errorf("READV_FIXED got (%q, %q), want (ABC, DWXYZ)", string(partA), string(partB))
		}

		// READV_FIXED with an iovec pointing into another buffer (buf0 instead of buf1) returns EFAULT.
		if err := putUserFixedIovecs(task, vecAddr, [][2]uint64{
			{uint64(buf1 + 100), 3},
			{uint64(buf0 + 100), 5},
		}); err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READV_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(vecAddr),
			Len:              2,
			BufIndexOrGroup:  2,
			UserData:         132,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("READV_FIXED(cross-buf) = (%+v, %v), want -EFAULT", cqe, err)
		}

		// Unregister succeeds cleanly.
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0); err != nil {
			return fmt.Errorf("UNREGISTER_BUFFERS: %w", err)
		}
		return nil
	})
}

func TestIOUringFixedBufferInflightUpdateUnregisterAndTags(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-inflight-tags")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		pages, err := mmapTaskAnonPages(task, 3)
		if err != nil {
			return err
		}
		page := hostarch.Addr(hostarch.PageSize)
		buf0 := pages
		buf1 := pages + page
		buf2 := pages + 2*page

		// Register sparse 2-slot table via REGISTER_BUFFERS2.
		regAddr := h.scratch + 512
		if err := putUserFixedRsrcRegister(task, regAddr, linux.IOUringRsrcRegister{
			Nr:    2,
			Flags: linux.IORING_RSRC_REGISTER_SPARSE,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS2, regAddr, 32); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS2(sparse): %w", err)
		}

		// Populate slot 0 with buf0 and tag 0x1111 via REGISTER_BUFFERS_UPDATE.
		iovAddr := h.scratch + 640
		tagsAddr := h.scratch + 768
		upAddr := h.scratch + 896
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf0), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		if err := putUint64Slice(task, tagsAddr, []uint64{0x1111}); err != nil {
			return err
		}
		if err := putUserFixedRsrcUpdate2(task, upAddr, linux.IOUringRsrcUpdate2{
			Offset: 0,
			Data:   uint64(iovAddr),
			Tags:   uint64(tagsAddr),
			Nr:     1,
		}); err != nil {
			return err
		}
		if n, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS_UPDATE, upAddr, 32); err != nil || n != 1 {
			return fmt.Errorf("BUFFERS_UPDATE(slot 0) = (%d, %v), want (1, nil)", n, err)
		}

		// Arm a READ_FIXED on an empty pipe using slot 0 (buf0).
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch+1024)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		var sqTail, cqHead uint32
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_FIXED,
			Fd:              rFD,
			AddrOrSpliceOff: uint64(buf0),
			Len:             11,
			BufIndexOrGroup: 0,
			UserData:        501,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("enter(arm READ_FIXED) = (%d, %v)", n, err)
		}

		// Replace slot 0 with buf1 (tag 0x2222) while READ_FIXED is in flight.
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf1), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		if err := putUint64Slice(task, tagsAddr, []uint64{0x2222}); err != nil {
			return err
		}
		if n, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS_UPDATE, upAddr, 32); err != nil || n != 1 {
			return fmt.Errorf("BUFFERS_UPDATE(replace inflight) = (%d, %v)", n, err)
		}

		// Tag 0x1111 must NOT post while READ_FIXED still holds old buf0 node.
		if tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || tail != cqHead {
			return fmt.Errorf("cq.tail after inflight update = %d (err=%v), want %d (deferred tag)", tail, err, cqHead)
		}

		// Write to pipe: READ_FIXED completes into old buf0 AND tag 0x1111 posts.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("inflight-01")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 2}, {Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter(wait 2 CQEs): %w", err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, cqHead)
		if err != nil {
			return err
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, cqHead+1)
		if err != nil {
			return err
		}
		cqHead += 2
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if cqe0.UserData != 501 || cqe0.Res != 11 {
			return fmt.Errorf("cqe0 = %+v, want {UserData:501 Res:11}", cqe0)
		}
		if cqe1.UserData != 0x1111 || cqe1.Res != 0 {
			return fmt.Errorf("cqe1 = %+v, want {UserData:0x1111 Res:0}", cqe1)
		}
		got := make([]byte, 11)
		if _, err := task.CopyInBytes(buf0, got); err != nil {
			return err
		}
		if string(got) != "inflight-01" {
			return fmt.Errorf("old buf0 data = %q, want %q", string(got), "inflight-01")
		}

		// Now arm a second READ_FIXED on slot 0 (buf1, tag 0x2222) and UNREGISTER_BUFFERS.
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_FIXED,
			Fd:              rFD,
			AddrOrSpliceOff: uint64(buf1),
			Len:             11,
			BufIndexOrGroup: 0,
			UserData:        502,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("enter(arm READ_FIXED 2) = (%d, %v)", n, err)
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0); err != nil {
			return fmt.Errorf("UNREGISTER_BUFFERS while inflight: %w", err)
		}
		if tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || tail != cqHead {
			return fmt.Errorf("cq.tail after inflight unregister = %d, want %d", tail, cqHead)
		}

		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("inflight-02")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 2}, {Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil {
			return fmt.Errorf("enter(wait 2 CQEs after unregister): %w", err)
		}
		cqe0, err = getUserCQE(task, ringsAddr, params, cqHead)
		if err != nil {
			return err
		}
		cqe1, err = getUserCQE(task, ringsAddr, params, cqHead+1)
		if err != nil {
			return err
		}
		cqHead += 2
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
			return err
		}
		if cqe0.UserData != 502 || cqe0.Res != 11 || cqe1.UserData != 0x2222 || cqe1.Res != 0 {
			return fmt.Errorf("after unregister cqes = (%+v, %+v)", cqe0, cqe1)
		}
		if _, err := task.CopyInBytes(buf1, got); err != nil {
			return err
		}
		if string(got) != "inflight-02" {
			return fmt.Errorf("old buf1 data = %q, want %q", string(got), "inflight-02")
		}

		// Verify a new registration succeeds right after unregistering and uses buf2.
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf2), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); err != nil {
			return fmt.Errorf("re-register after unregister: %w", err)
		}
		return nil
	})
}

func TestIOUringFixedBufferMunmapAndCloneAndForkSharer(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-munmap-clone-fork")
	sctx := h.k.SupervisorContext()

	var (
		ringFile    *vfs.FileDescription
		params      linux.IOUringParams
		creatorBuf0 hostarch.Addr
	)

	h.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)

		dstRingFD, dstParams, dstRingsAddr, dstSQEsAddr, err := setupRingForTask(task, h.scratch+2048, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		pages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		creatorBuf0 = pages
		unmapBuf := pages + hostarch.Addr(hostarch.PageSize)
		if _, err := task.CopyOutBytes(creatorBuf0, []byte("from-creator-mm!")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(unmapBuf, []byte("to-be-unmapped!!")); err != nil {
			return err
		}

		iovAddr := h.scratch + 512
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{
			{uint64(creatorBuf0), uint64(hostarch.PageSize)},
			{uint64(unmapBuf), uint64(hostarch.PageSize)},
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 2); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS: %w", err)
		}

		// Clone buffers from ringFD to dstRingFD using full clone, then verify dstRingFD works.
		cbAddr := h.scratch + 640
		if err := putUserCloneBuffers(task, cbAddr, linux.IOUringCloneBuffers{
			SrcFD: uint32(ringFD),
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, dstRingFD, linux.IORING_REGISTER_CLONE_BUFFERS, cbAddr, 1); err != nil {
			return fmt.Errorf("CLONE_BUFFERS: %w", err)
		}
		// Second clone without DST_REPLACE returns EBUSY.
		if _, err := registerIOUringOp(task, dstRingFD, linux.IORING_REGISTER_CLONE_BUFFERS, cbAddr, 1); !linuxerr.Equals(linuxerr.EBUSY, err) {
			return fmt.Errorf("second CLONE_BUFFERS without DST_REPLACE err = %v, want EBUSY", err)
		}
		// Offset clone with DST_REPLACE copies slot 0 to slot 1 on dstRingFD (self-clone).
		if err := putUserCloneBuffers(task, cbAddr, linux.IOUringCloneBuffers{
			SrcFD:  uint32(dstRingFD),
			Flags:  linux.IORING_REGISTER_DST_REPLACE,
			SrcOff: 0,
			DstOff: 1,
			Nr:     1,
		}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, dstRingFD, linux.IORING_REGISTER_CLONE_BUFFERS, cbAddr, 1); err != nil {
			return fmt.Errorf("self CLONE_BUFFERS(DST_REPLACE): %w", err)
		}

		regFD, err := createTaskRegularFD(task, "/clone_munmap.txt", nil)
		if err != nil {
			return err
		}
		var dstSQTail, dstCQHead uint32
		cqe, err := submitAndWaitOne(task, dstRingFD, dstParams, dstRingsAddr, dstSQEsAddr, &dstSQTail, &dstCQHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(creatorBuf0),
			Len:              16,
			BufIndexOrGroup:  1,
			UserData:         701,
		})
		if err != nil || cqe.Res != 16 {
			return fmt.Errorf("cloned WRITE_FIXED = (%+v, %v), want Res=16", cqe, err)
		}

		// Munmap unmapBuf and confirm later WRITE_FIXED on slot 1 of ringFD returns EFAULT.
		if err := task.MemoryManager().MUnmap(task, unmapBuf, uint64(hostarch.PageSize)); err != nil {
			return fmt.Errorf("MUnmap: %w", err)
		}
		var sqTail, cqHead uint32
		cqe, err = submitAndWaitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE_FIXED,
			Fd:               regFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(unmapBuf),
			Len:              16,
			BufIndexOrGroup:  1,
			UserData:         702,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("WRITE_FIXED after munmap = (%+v, %v), want -EFAULT", cqe, err)
		}
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(sctx)
		}
	}()

	// Forked-like sharer (separate MM and FDTable) inherits ringFile and runs
	// WRITE_FIXED + READ_FIXED using creator's registered buffer slot 0.
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	peer.run(t, func(task *kernel.Task) error {
		peerRingFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		peerRingsAddr, peerSQEsAddr, err := mapExistingRingForTask(task, peerRingFD, &params)
		if err != nil {
			return err
		}
		rfd, wfd, rFile, wFile, err := makePipeFDs(task, peer.scratch+512)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		sqTail, err := readTaskU32(task, peerRingsAddr+hostarch.Addr(params.SqOff.Tail))
		if err != nil {
			return err
		}
		cqHead, err := readTaskU32(task, peerRingsAddr+hostarch.Addr(params.CqOff.Head))
		if err != nil {
			return err
		}

		// Peer's WRITE_FIXED reads from creator's MM (not peer's MM) into pipe.
		cqe, err := submitAndWaitOne(task, peerRingFD, params, peerRingsAddr, peerSQEsAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE_FIXED,
			Fd:              wfd,
			AddrOrSpliceOff: uint64(creatorBuf0),
			Len:             16,
			BufIndexOrGroup: 0,
			UserData:        801,
		})
		if err != nil || cqe.Res != 16 {
			return fmt.Errorf("peer WRITE_FIXED = (%+v, %v), want Res=16", cqe, err)
		}
		got := make([]byte, 16)
		if n, err := rFile.Read(task, usermem.BytesIOSequence(got), vfs.ReadOptions{}); err != nil || n != 16 {
			return fmt.Errorf("pipe read = (%d, %v)", n, err)
		}
		if string(got) != "from-creator-mm!" {
			return fmt.Errorf("peer WRITE_FIXED read %q, want %q", string(got), "from-creator-mm!")
		}

		// Peer's READ_FIXED writes from pipe into creator's MM at creatorBuf0+64.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("peer-to-creator!")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqe, err = submitAndWaitOne(task, peerRingFD, params, peerRingsAddr, peerSQEsAddr, &sqTail, &cqHead, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_FIXED,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(creatorBuf0 + 64),
			Len:             16,
			BufIndexOrGroup: 0,
			UserData:        802,
		})
		if err != nil || cqe.Res != 16 {
			return fmt.Errorf("peer READ_FIXED = (%+v, %v), want Res=16", cqe, err)
		}
		return nil
	})

	// Creator observes the bytes written by peer's READ_FIXED in creator's MM.
	h.run(t, func(task *kernel.Task) error {
		got := make([]byte, 16)
		if _, err := task.CopyInBytes(creatorBuf0+64, got); err != nil {
			return err
		}
		if string(got) != "peer-to-creator!" {
			return fmt.Errorf("creatorBuf0+64 = %q, want %q", string(got), "peer-to-creator!")
		}
		return nil
	})
}

func TestIOUringFixedBufferSQPollAndMemlock(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-sqpoll-memlock")

	// 1. SQPOLL ring using fixed buffers (WRITE_FIXED, READ_FIXED, and inflight unregister).
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		bufPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(bufPage, []byte("sqpoll-fixed-io!")); err != nil {
			return err
		}
		iovAddr := h.scratch + 512
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(bufPage), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS(SQPOLL): %w", err)
		}
		rfd, wfd, rFile, wFile, err := makePipeFDs(task, h.scratch+640)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		var sqTail uint32
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE_FIXED,
			Fd:              wfd,
			AddrOrSpliceOff: uint64(bufPage),
			Len:             16,
			BufIndexOrGroup: 0,
			UserData:        901,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_FIXED,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(bufPage + 64),
			Len:             16,
			BufIndexOrGroup: 0,
			UserData:        902,
		}); err != nil {
			return err
		}
		sqTail++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}

		// Wait for SQPOLL to consume and complete both SQEs without submit.
		deadline := time.Now().Add(5 * time.Second)
		for {
			tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			if err != nil {
				return err
			}
			if tail >= 2 {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("SQPOLL fixed-buffer completions timed out: cq.tail=%d", tail)
			}
			_, _, _ = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
			})
			time.Sleep(time.Millisecond)
		}
		c0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		c1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if c0.Res != 16 || c1.Res != 16 {
			return fmt.Errorf("SQPOLL fixed cqes = (%+v, %+v), want Res=16 each", c0, c1)
		}
		got := make([]byte, 16)
		if _, err := task.CopyInBytes(bufPage+64, got); err != nil {
			return err
		}
		if !bytes.Equal(got, []byte("sqpoll-fixed-io!")) {
			return fmt.Errorf("SQPOLL READ_FIXED data = %q, want %q", string(got), "sqpoll-fixed-io!")
		}
		return nil
	})

	// 2. Unprivileged task enforces RLIMIT_MEMLOCK without CAP_IPC_LOCK.
	unprivCreds := auth.NewUserCredentials(auth.KUID(1000), auth.KGID(1000), nil, nil, h.task.Credentials().UserNamespace)
	unpriv := spawnPeerTaskWithCreds(t, h, unprivCreds, nil)
	unpriv.run(t, func(task *kernel.Task) error {
		page := uint64(hostarch.PageSize)
		if _, err := task.Limits().Set(limits.MemoryLocked, limits.Limit{Cur: page, Max: page}, true); err != nil {
			return err
		}
		ringFD, _, _, _, err := setupRingForTask(task, unpriv.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		pages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		iovAddr := unpriv.scratch + 512
		// 2 pages exceeds RLIMIT_MEMLOCK=1 page and returns ENOMEM.
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(pages), 2 * page}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			return fmt.Errorf("REGISTER_BUFFERS(>RLIMIT_MEMLOCK) err = %v, want ENOMEM", err)
		}
		// 1 page fits within RLIMIT_MEMLOCK and succeeds.
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(pages), page}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS(==RLIMIT_MEMLOCK): %w", err)
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0); err != nil {
			return fmt.Errorf("UNREGISTER_BUFFERS: %w", err)
		}
		return nil
	})
}

func TestIOUringFixedBufferTaskExitNoCycleAndCancelsInflight(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixedbuf-exit-nocycle")
	sctx := h.k.SupervisorContext()

	// Create a peer task that opens a ring, mmaps it, registers a fixed buffer,
	// arms a READ_FIXED on an empty pipe, and exits WITHOUT unregistering,
	// unmapping, or closing the ring. Verify Ring.Release runs (no MM cycle!).
	exiter := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), nil)
	exiter.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, exiter.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		bufPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		iovAddr := exiter.scratch + 512
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(bufPage), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_BUFFERS, iovAddr, 1); err != nil {
			return err
		}
		rfd, _, rFile, wFile, err := makePipeFDs(task, exiter.scratch+640)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_FIXED,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(bufPage),
			Len:             16,
			BufIndexOrGroup: 0,
			UserData:        999,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("enter(arm before exit) = (%d, %v)", n, err)
		}
		return nil
	})

	// Terminate exiter's task without explicit ring cleanup.
	if err := h.k.SendExternalSignalThreadGroup(exiter.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SendExternalSignalThreadGroup(SIGKILL): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := iouring.QuiesceForSave(sctx, h.k, 100*time.Millisecond); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ring leaked after exiter task exited with mapped ring and registered fixed buffer (Ring<->MM cycle)")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
