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

//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and structs for fixed buffers from
// include/uapi/linux/io_uring.h.
const (
	ioRingFeatRsrcTags = 1 << 10

	ioRingOpReadFixed   = 4
	ioRingOpWriteFixed  = 5
	ioRingOpReadvFixed  = 60
	ioRingOpWritevFixed = 61

	ioRingRegisterBuffers       = 0
	ioRingUnregisterBuffers     = 1
	ioRingRegisterBuffers2      = 15
	ioRingRegisterBuffersUpdate = 16
	ioRingRegisterCloneBuffers  = 30

	ioRingRegisterSrcRegistered = 1 << 0
	ioRingRegisterDstReplace    = 1 << 1
)

type probeIovec struct {
	Base uint64
	Len  uint64
}

type ioUringCloneBuffers struct {
	SrcFD  uint32
	Flags  uint32
	SrcOff uint32
	DstOff uint32
	Nr     uint32
	Pad    [3]uint32
}

func init() {
	registerSubtest("buffers", "read-fixed", testBuffersReadFixed)
	registerSubtest("buffers", "write-fixed", testBuffersWriteFixed)
	registerSubtest("buffers", "readv-fixed", testBuffersReadvFixed)
	registerSubtest("buffers", "buffers-update", testBuffersUpdate)
	registerSubtest("buffers", "clone-buffers", testBuffersClone)
	registerSubtest("buffers", "fixed-after-munmap-efault", testBuffersAfterMunmapEFAULT)
	registerSubtest("buffers", "memlock-enomem", testBuffersMemlockENOMEM)
	registerSubtest("buffers", "rsrc-tags-buffers", testBuffersRsrcTags)
	registerSubtest("buffers", "fixed-fork-sharer", testBuffersForkSharer)
	registerSubtest("buffers", "fixed-sqpoll", testBuffersSQPoll)
	registerSubtest("buffers", "fixed-exit-inflight", testBuffersExitInflight)
}

func mmapAnonBuf(pages int) ([]byte, error) {
	size := pages * os.Getpagesize()
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
}

func submitFixedOne(r *probeRing, sqe ioUringSQE) (ioUringCQE, error) {
	r.pushSQE(sqe)
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return ioUringCQE{}, fmt.Errorf("enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return ioUringCQE{}, err
	}
	return cqes[0], nil
}

func testBuffersReadFixed() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.Features&ioRingFeatRsrcTags == 0 {
		return fmt.Errorf("IORING_FEAT_RSRC_TAGS missing from Features %#x", r.params.Features)
	}

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)

	iovs := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))},
		{Base: 0, Len: 0},
	}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), uint32(len(iovs))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	fd, dir, err := probeTempFile("iouring-rf-", []byte("0123456789abcdef-fixed-read"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)

	// Register file fd in fixed slot 0 to verify IOSQE_FIXED_FILE + READ_FIXED.
	fds := [1]int32{int32(fd)}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1); errno != 0 {
		return fmt.Errorf("REGISTER_FILES: %v", errno)
	}

	// Read 10 bytes from offset 17 into b0[32:42] using fixed file and fixed buffer.
	cqe, err := submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Off:      17,
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[32]))),
		Len:      10,
		BufIndex: 0,
		UserData: 1001,
	})
	if err != nil {
		return err
	}
	if cqe.Res != 10 || string(b0[32:42]) != "fixed-read" {
		return fmt.Errorf("READ_FIXED = (%+v, %q), want (10, fixed-read)", cqe, string(b0[32:42]))
	}

	// Read from current file position (Off = ^uint64(0)).
	if _, err := unix.Seek(fd, 4, unix.SEEK_SET); err != nil {
		return err
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(fd),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[64]))),
		Len:      6,
		BufIndex: 0,
		UserData: 1002,
	})
	if err != nil {
		return err
	}
	if cqe.Res != 6 || string(b0[64:70]) != "456789" {
		return fmt.Errorf("READ_FIXED(curpos) = (%+v, %q), want (6, 456789)", cqe, string(b0[64:70]))
	}

	// Out-of-bounds range inside buffer returns -EFAULT; empty sparse slot returns -EFAULT.
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[len(b0)-4]))),
		Len:      8,
		BufIndex: 0,
		UserData: 1003,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("READ_FIXED(oob) = (%+v, %v), want -EFAULT", cqe, err)
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[0]))),
		Len:      4,
		BufIndex: 1,
		UserData: 1004,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("READ_FIXED(sparse slot) = (%+v, %v), want -EFAULT", cqe, err)
	}
	return nil
}

func testBuffersWriteFixed() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)
	b1, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b1)

	copy(b0[8:], "linked-fixed-write-read!")
	iovs := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))},
		{Base: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: uint64(len(b1))},
	}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), uint32(len(iovs))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	fd, dir, err := probeTempFile("iouring-wf-", nil)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)

	// Linked chain: WRITE_FIXED from b0[8:32] followed by READ_FIXED into b1[16:40].
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		Flags:    ioSQEIOLink,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[8]))),
		Len:      24,
		BufIndex: 0,
		UserData: 2001,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&b1[16]))),
		Len:      24,
		BufIndex: 1,
		UserData: 2002,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter(linked) = (%d, %v), want (2, 0)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 2001 || cqes[0].Res != 24 || cqes[1].UserData != 2002 || cqes[1].Res != 24 {
		return fmt.Errorf("linked cqes = %+v, want Res=24 each", cqes)
	}
	if string(b1[16:40]) != "linked-fixed-write-read!" {
		return fmt.Errorf("b1[16:40] = %q, want %q", string(b1[16:40]), "linked-fixed-write-read!")
	}
	return nil
}

func testBuffersReadvFixed() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)
	b1, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b1)

	copy(b0[0:5], "HELLO")
	copy(b0[100:106], "-WORLD")

	iovs := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))},
		{Base: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: uint64(len(b1))},
	}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), uint32(len(iovs))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	fd, dir, err := probeTempFile("iouring-rvf-", nil)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)

	wVec := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: 5},
		{Base: uint64(uintptr(unsafe.Pointer(&b0[100]))), Len: 6},
	}
	cqe, err := submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWritevFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&wVec[0]))),
		Len:      uint32(len(wVec)),
		BufIndex: 0,
		UserData: 3001,
	})
	if err != nil || cqe.Res != 11 {
		return fmt.Errorf("WRITEV_FIXED = (%+v, %v), want Res=11", cqe, err)
	}

	rVec := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b1[16]))), Len: 6},
		{Base: uint64(uintptr(unsafe.Pointer(&b1[128]))), Len: 5},
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadvFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&rVec[0]))),
		Len:      uint32(len(rVec)),
		BufIndex: 1,
		UserData: 3002,
	})
	if err != nil || cqe.Res != 11 {
		return fmt.Errorf("READV_FIXED = (%+v, %v), want Res=11", cqe, err)
	}
	if string(b1[16:22]) != "HELLO-" || string(b1[128:133]) != "WORLD" {
		return fmt.Errorf("READV_FIXED got (%q, %q), want (HELLO-, WORLD)", string(b1[16:22]), string(b1[128:133]))
	}

	// Out-of-buffer iovec returns -EFAULT.
	badVec := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b1[16]))), Len: 4},
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: 4},
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadvFixed,
		FD:       int32(fd),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&badVec[0]))),
		Len:      uint32(len(badVec)),
		BufIndex: 1,
		UserData: 3003,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("READV_FIXED(oob vec) = (%+v, %v), want -EFAULT", cqe, err)
	}
	return nil
}

func testBuffersUpdate() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Unregister without table returns ENXIO.
	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != unix.ENXIO {
		return fmt.Errorf("UNREGISTER_BUFFERS(empty) errno = %v, want ENXIO", errno)
	}

	// Register sparse 3-slot table via REGISTER_BUFFERS2.
	reg := ioUringRsrcRegister{
		Nr:    3,
		Flags: ioRingRsrcRegisterSparse,
	}
	if _, errno := r.register(ioRingRegisterBuffers2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS2(sparse): %v", errno)
	}

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)
	b1, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b1)
	copy(b0, "slot-zero-buf")
	copy(b1, "slot-one!-buf")

	// Update slot 1 with b0.
	iov0 := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))}}
	up := ioUringRsrcUpdate2{
		Offset: 1,
		Data:   uint64(uintptr(unsafe.Pointer(&iov0[0]))),
		Nr:     1,
	}
	if n, errno := r.register(ioRingRegisterBuffersUpdate, unsafe.Pointer(&up), uint32(unsafe.Sizeof(up))); errno != 0 || n != 1 {
		return fmt.Errorf("BUFFERS_UPDATE(install slot 1) = (%d, %v), want (1, 0)", n, errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	cqe, err := submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[0]))),
		Len:      13,
		BufIndex: 1,
		UserData: 4001,
	})
	if err != nil || cqe.Res != 13 {
		return fmt.Errorf("WRITE_FIXED(slot 1 b0) = (%+v, %v), want Res=13", cqe, err)
	}
	got := make([]byte, 13)
	if _, err := unix.Read(pipeFDs[0], got); err != nil {
		return err
	}
	if string(got) != "slot-zero-buf" {
		return fmt.Errorf("slot 1 data = %q, want slot-zero-buf", string(got))
	}

	// Replace slot 1 with b1.
	iov1 := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: uint64(len(b1))}}
	up.Data = uint64(uintptr(unsafe.Pointer(&iov1[0])))
	if n, errno := r.register(ioRingRegisterBuffersUpdate, unsafe.Pointer(&up), uint32(unsafe.Sizeof(up))); errno != 0 || n != 1 {
		return fmt.Errorf("BUFFERS_UPDATE(replace slot 1) = (%d, %v)", n, errno)
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b1[0]))),
		Len:      13,
		BufIndex: 1,
		UserData: 4002,
	})
	if err != nil || cqe.Res != 13 {
		return fmt.Errorf("WRITE_FIXED(slot 1 b1) = (%+v, %v)", cqe, err)
	}
	if _, err := unix.Read(pipeFDs[0], got); err != nil {
		return err
	}
	if string(got) != "slot-one!-buf" {
		return fmt.Errorf("replaced slot 1 data = %q, want slot-one!-buf", string(got))
	}

	// Clear slot 1 via zero iovec, then verify slot 1 returns EFAULT.
	empty := [1]probeIovec{{0, 0}}
	up.Data = uint64(uintptr(unsafe.Pointer(&empty[0])))
	if n, errno := r.register(ioRingRegisterBuffersUpdate, unsafe.Pointer(&up), uint32(unsafe.Sizeof(up))); errno != 0 || n != 1 {
		return fmt.Errorf("BUFFERS_UPDATE(clear slot 1) = (%d, %v)", n, errno)
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b1[0]))),
		Len:      4,
		BufIndex: 1,
		UserData: 4003,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("WRITE_FIXED(cleared slot 1) = (%+v, %v), want -EFAULT", cqe, err)
	}

	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_BUFFERS: %v", errno)
	}
	return nil
}

func testBuffersClone() error {
	src, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer dst.Close()

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)
	b1, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b1)
	copy(b0, "cloned-buf-0")
	copy(b1, "cloned-buf-1")

	iovs := []probeIovec{
		{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))},
		{Base: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: uint64(len(b1))},
	}
	if _, errno := src.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), uint32(len(iovs))); errno != 0 {
		return fmt.Errorf("src REGISTER_BUFFERS: %v", errno)
	}

	// Register src ring fd for SRC_REGISTERED clone check.
	regFD := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(src.fd)}
	if n, errno := src.register(ioRingRegisterRingFDs, unsafe.Pointer(&regFD), 1); errno != 0 || n != 1 {
		return fmt.Errorf("REGISTER_RING_FDS(src) = (%d, %v)", n, errno)
	}
	defer func() {
		unreg := ioUringRsrcUpdate{Offset: regFD.Offset}
		_, _ = src.register(ioRingUnregisterRingFDs, unsafe.Pointer(&unreg), 1)
	}()

	// Full clone from src using SRC_REGISTERED into dst.
	cb := ioUringCloneBuffers{
		SrcFD: regFD.Offset,
		Flags: ioRingRegisterSrcRegistered,
	}
	if _, errno := dst.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&cb), 1); errno != 0 {
		return fmt.Errorf("CLONE_BUFFERS(SRC_REGISTERED): %v", errno)
	}
	// Duplicate clone without DST_REPLACE returns EBUSY.
	if _, errno := dst.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&cb), 1); errno != unix.EBUSY {
		return fmt.Errorf("second CLONE_BUFFERS without DST_REPLACE errno = %v, want EBUSY", errno)
	}

	// Offset clone with DST_REPLACE: copy src[1] into dst[0].
	cbReplace := ioUringCloneBuffers{
		SrcFD:  uint32(src.fd),
		Flags:  ioRingRegisterDstReplace,
		SrcOff: 1,
		DstOff: 0,
		Nr:     1,
	}
	if _, errno := dst.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&cbReplace), 1); errno != 0 {
		return fmt.Errorf("CLONE_BUFFERS(DST_REPLACE): %v", errno)
	}

	// Unregister src buffers; dst's cloned slot 0 still works.
	if _, errno := src.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("src UNREGISTER_BUFFERS: %v", errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	cqe, err := submitFixedOne(dst, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b1[0]))),
		Len:      12,
		BufIndex: 0,
		UserData: 5001,
	})
	if err != nil || cqe.Res != 12 {
		return fmt.Errorf("dst WRITE_FIXED(cloned) = (%+v, %v), want Res=12", cqe, err)
	}
	got := make([]byte, 12)
	if _, err := unix.Read(pipeFDs[0], got); err != nil {
		return err
	}
	if string(got) != "cloned-buf-1" {
		return fmt.Errorf("cloned WRITE_FIXED data = %q, want cloned-buf-1", string(got))
	}
	return nil
}

func testBuffersAfterMunmapEFAULT() error {
	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	mem, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	base := uint64(uintptr(unsafe.Pointer(&mem[0])))
	copy(mem, "before-unmap")

	iov := [1]probeIovec{{Base: base, Len: uint64(len(mem))}}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1); errno != 0 {
		_ = unix.Munmap(mem)
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		_ = unix.Munmap(mem)
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	// Works before munmap.
	cqe, err := submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     base,
		Len:      12,
		BufIndex: 0,
		UserData: 6001,
	})
	if err != nil || cqe.Res != 12 {
		_ = unix.Munmap(mem)
		return fmt.Errorf("WRITE_FIXED before munmap = (%+v, %v)", cqe, err)
	}
	discard := make([]byte, 12)
	_, _ = unix.Read(pipeFDs[0], discard)

	// Munmap buffer; subsequent WRITE_FIXED and READ_FIXED return -EFAULT (Section 11.7).
	if err := unix.Munmap(mem); err != nil {
		return fmt.Errorf("munmap: %w", err)
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     base,
		Len:      12,
		BufIndex: 0,
		UserData: 6002,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("WRITE_FIXED after munmap = (%+v, %v), want -EFAULT", cqe, err)
	}
	if _, err := unix.Write(pipeFDs[1], []byte("1234")); err != nil {
		return err
	}
	cqe, err = submitFixedOne(r, ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(pipeFDs[0]),
		Addr:     base,
		Len:      4,
		BufIndex: 0,
		UserData: 6003,
	})
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("READ_FIXED after munmap = (%+v, %v), want -EFAULT", cqe, err)
	}
	return nil
}

func testBuffersMemlockENOMEM() error {
	cmd := exec.Command("/proc/self/exe", "buffers-memlock-child")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("buffers-memlock-child failed: %v\n%s", err, string(out))
	}
	return nil
}

func runBuffersMemlockChild() error {
	page := uint64(os.Getpagesize())
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: page, Max: page}); err != nil {
		return fmt.Errorf("setrlimit(RLIMIT_MEMLOCK): %w", err)
	}
	// Drop privileges to remove CAP_IPC_LOCK so RLIMIT_MEMLOCK is enforced.
	if err := unix.Setresgid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("setresgid: %w", err)
	}
	if err := unix.Setresuid(65534, 65534, 65534); err != nil {
		return fmt.Errorf("setresuid: %w", err)
	}

	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	mem, err := mmapAnonBuf(2)
	if err != nil {
		return err
	}
	defer unix.Munmap(mem)

	// 2 pages exceeds RLIMIT_MEMLOCK = 1 page and returns ENOMEM.
	iov2 := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: 2 * page}}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov2[0]), 1); errno != unix.ENOMEM {
		return fmt.Errorf("REGISTER_BUFFERS(2 pages) errno = %v, want ENOMEM", errno)
	}

	// 1 page fits within RLIMIT_MEMLOCK = 1 page.
	iov1 := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: page}}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov1[0]), 1); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS(1 page): %v", errno)
	}
	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_BUFFERS: %v", errno)
	}
	// Re-registering 1 page succeeds after unregister released RLIMIT_MEMLOCK charge.
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov1[0]), 1); errno != 0 {
		return fmt.Errorf("re-REGISTER_BUFFERS(1 page): %v", errno)
	}
	return nil
}

func testBuffersRsrcTags() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	b0, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b0)
	b1, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(b1)

	iovs := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: uint64(len(b0))}}
	tags := [1]uint64{0x7a9001}
	reg := ioUringRsrcRegister{
		Nr:   1,
		Data: uint64(uintptr(unsafe.Pointer(&iovs[0]))),
		Tags: uint64(uintptr(unsafe.Pointer(&tags[0]))),
	}
	if _, errno := r.register(ioRingRegisterBuffers2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS2: %v", errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	// Arm READ_FIXED on empty pipe using tagged b0.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(pipeFDs[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b0[0]))),
		Len:      10,
		BufIndex: 0,
		UserData: 7001,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(arm) = (%d, %v)", n, errno)
	}

	// Replace slot 0 with b1 (tag 0x7a9002) while READ_FIXED is in flight.
	iov1 := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: uint64(len(b1))}}
	tag1 := [1]uint64{0x7a9002}
	up := ioUringRsrcUpdate2{
		Offset: 0,
		Data:   uint64(uintptr(unsafe.Pointer(&iov1[0]))),
		Tags:   uint64(uintptr(unsafe.Pointer(&tag1[0]))),
		Nr:     1,
	}
	if n, errno := r.register(ioRingRegisterBuffersUpdate, unsafe.Pointer(&up), uint32(unsafe.Sizeof(up))); errno != 0 || n != 1 {
		return fmt.Errorf("BUFFERS_UPDATE while inflight = (%d, %v)", n, errno)
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("tag CQE posted early while READ_FIXED still in flight")
	}

	// Unblock pipe: READ_FIXED writes old b0 and deferred tag 0x7a9001 posts.
	if _, err := unix.Write(pipeFDs[1], []byte("tag-buf-01")); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 7001 || cqes[0].Res != 10 || cqes[1].UserData != 0x7a9001 || cqes[1].Res != 0 {
		return fmt.Errorf("update-inflight cqes = %+v, want (7001/10, 0x7a9001/0)", cqes)
	}
	if string(b0[:10]) != "tag-buf-01" {
		return fmt.Errorf("old b0 = %q, want tag-buf-01", string(b0[:10]))
	}

	// Arm READ_FIXED on b1 (tag 0x7a9002), then UNREGISTER_BUFFERS while in flight.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(pipeFDs[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&b1[0]))),
		Len:      10,
		BufIndex: 0,
		UserData: 7002,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(arm 2) = (%d, %v)", n, errno)
	}
	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_BUFFERS while inflight: %v", errno)
	}
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("unregister tag CQE posted early while READ_FIXED still in flight")
	}
	if _, err := unix.Write(pipeFDs[1], []byte("tag-buf-02")); err != nil {
		return err
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 7002 || cqes[0].Res != 10 || cqes[1].UserData != 0x7a9002 || cqes[1].Res != 0 {
		return fmt.Errorf("unregister-inflight cqes = %+v, want (7002/10, 0x7a9002/0)", cqes)
	}
	if string(b1[:10]) != "tag-buf-02" {
		return fmt.Errorf("old b1 = %q, want tag-buf-02", string(b1[:10]))
	}
	return nil
}

func testBuffersForkSharer() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	parentBuf, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(parentBuf)
	copy(parentBuf[0:16], "parent-mm-fixed!")

	parentAddr := uint64(uintptr(unsafe.Pointer(&parentBuf[0])))
	iov := [1]probeIovec{{Base: parentAddr, Len: uint64(len(parentBuf))}}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	var pOut, pIn [2]int
	if err := unix.Pipe(pOut[:]); err != nil {
		return err
	}
	defer unix.Close(pOut[0])
	defer unix.Close(pOut[1])
	if err := unix.Pipe(pIn[:]); err != nil {
		return err
	}
	defer unix.Close(pIn[0])
	defer unix.Close(pIn[1])

	if _, err := unix.Write(pIn[1], []byte("child-to-parent!")); err != nil {
		return err
	}

	ringDup, err := unix.Dup(r.fd)
	if err != nil {
		return err
	}
	wOutDup, err := unix.Dup(pOut[1])
	if err != nil {
		unix.Close(ringDup)
		return err
	}
	rInDup, err := unix.Dup(pIn[0])
	if err != nil {
		unix.Close(ringDup)
		unix.Close(wOutDup)
		return err
	}
	fRing := os.NewFile(uintptr(ringDup), "ring")
	fOut := os.NewFile(uintptr(wOutDup), "pout")
	fIn := os.NewFile(uintptr(rInDup), "pin")
	defer fRing.Close()
	defer fOut.Close()
	defer fIn.Close()

	cmd := exec.Command("/proc/self/exe", "buffers-fork-child",
		"3", "4", "5",
		strconv.FormatUint(parentAddr, 10),
		strconv.FormatUint(uint64(r.params.SQEntries), 10),
		strconv.FormatUint(uint64(r.params.SQOff.Tail), 10),
		strconv.FormatUint(uint64(r.params.CQOff.Tail), 10),
		strconv.FormatUint(uint64(r.params.CQOff.Head), 10),
		strconv.FormatUint(uint64(r.params.CQOff.Cqes), 10),
	)
	cmd.ExtraFiles = []*os.File{fRing, fOut, fIn}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("buffers-fork-child failed: %v\n%s", err, string(out))
	}

	got := make([]byte, 16)
	if _, err := unix.Read(pOut[0], got); err != nil {
		return err
	}
	if string(got) != "parent-mm-fixed!" {
		return fmt.Errorf("child WRITE_FIXED sent %q, want parent-mm-fixed!", string(got))
	}
	if string(parentBuf[64:80]) != "child-to-parent!" {
		return fmt.Errorf("parentBuf[64:80] = %q, want child-to-parent!", string(parentBuf[64:80]))
	}
	return nil
}

func runBuffersForkChild(args []string) error {
	if len(args) < 9 {
		return fmt.Errorf("buffers-fork-child needs 9 args")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	outFD, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	inFD, err := strconv.Atoi(args[2])
	if err != nil {
		return err
	}
	parentAddr, err := strconv.ParseUint(args[3], 10, 64)
	if err != nil {
		return err
	}
	sqEntries, err := strconv.ParseUint(args[4], 10, 32)
	if err != nil {
		return err
	}
	sqTailOff, err := strconv.ParseUint(args[5], 10, 32)
	if err != nil {
		return err
	}
	cqTailOff, err := strconv.ParseUint(args[6], 10, 32)
	if err != nil {
		return err
	}
	cqHeadOff, err := strconv.ParseUint(args[7], 10, 32)
	if err != nil {
		return err
	}
	cqesOff, err := strconv.ParseUint(args[8], 10, 32)
	if err != nil {
		return err
	}

	page := os.Getpagesize()
	ringMap, err := unix.Mmap(ringFD, ioRingOffSQRing, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap ring: %w", err)
	}
	defer unix.Munmap(ringMap)
	sqesMap, err := unix.Mmap(ringFD, ioRingOffSQEs, int(sqEntries)*64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap sqes: %w", err)
	}
	defer unix.Munmap(sqesMap)

	sqes := unsafe.Slice((*ioUringSQE)(unsafe.Pointer(&sqesMap[0])), sqEntries)
	sqes[0] = ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(outFD),
		Addr:     parentAddr,
		Len:      16,
		BufIndex: 0,
		UserData: 8101,
	}
	sqes[1] = ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(inFD),
		Addr:     parentAddr + 64,
		Len:      16,
		BufIndex: 0,
		UserData: 8102,
	}
	sqTailPtr := (*uint32)(unsafe.Pointer(&ringMap[sqTailOff]))
	atomic.AddUint32(sqTailPtr, 2)
	if n, errno := rawEnter(ringFD, 2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("child enter = (%d, %v), want (2, 0)", n, errno)
	}
	cqTailPtr := (*uint32)(unsafe.Pointer(&ringMap[cqTailOff]))
	if tail := atomic.LoadUint32(cqTailPtr); tail < 2 {
		return fmt.Errorf("child cq.tail = %d, want >= 2", tail)
	}
	cqes := unsafe.Slice((*ioUringCQE)(unsafe.Pointer(&ringMap[cqesOff])), sqEntries*2)
	for i := range 2 {
		if cqes[i].Res != 16 {
			return fmt.Errorf("child cqe[%d] = %+v, want Res=16", i, cqes[i])
		}
	}
	cqHeadPtr := (*uint32)(unsafe.Pointer(&ringMap[cqHeadOff]))
	atomic.StoreUint32(cqHeadPtr, 2)
	return nil
}

func testBuffersSQPoll() error {
	params := ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	}
	r, _, err := openRingWithParams(8, params)
	if err != nil {
		return err
	}
	defer r.Close()

	mem, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(mem)
	copy(mem[0:14], "sqpoll-fixed!!")

	iov := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem))}}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1); errno != 0 {
		return fmt.Errorf("SQPOLL REGISTER_BUFFERS: %v", errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWriteFixed,
		FD:       int32(pipeFDs[1]),
		Addr:     uint64(uintptr(unsafe.Pointer(&mem[0]))),
		Len:      14,
		BufIndex: 0,
		UserData: 9001,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		FD:       int32(pipeFDs[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&mem[64]))),
		Len:      14,
		BufIndex: 0,
		UserData: 9002,
	})
	if errno := waitCQETimeout(r, 2, 5*time.Second); errno != 0 {
		_, _ = r.enter(0, 0, ioRingEnterSQWakeup, nil, 0)
		if errno = waitCQETimeout(r, 2, 5*time.Second); errno != 0 {
			return fmt.Errorf("SQPOLL wait fixed cqes: %v", errno)
		}
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	if cqes[0].Res != 14 || cqes[1].Res != 14 {
		return fmt.Errorf("SQPOLL fixed cqes = %+v, want Res=14 each", cqes)
	}
	if !bytes.Equal(mem[64:78], []byte("sqpoll-fixed!!")) {
		return fmt.Errorf("SQPOLL READ_FIXED got %q, want sqpoll-fixed!!", string(mem[64:78]))
	}
	return nil
}

func testBuffersExitInflight() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	mem, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	defer unix.Munmap(mem)

	iov := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem))}}
	tag := [1]uint64{0xe11701}
	reg := ioUringRsrcRegister{
		Nr:   1,
		Data: uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Tags: uint64(uintptr(unsafe.Pointer(&tag[0]))),
	}
	if _, errno := r.register(ioRingRegisterBuffers2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS2: %v", errno)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	// Ensure the submitting goroutine runs on a non-m0 OS thread (tid != pid):
	// Go's mexit never terminates the thread group leader (m0), so pinning m0
	// guarantees the nested goroutine exits via SYS_exit and fires onTaskExit.
	var runOnExitingThread func(fn func() error) error
	runOnExitingThread = func(fn func() error) error {
		done := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			if unix.Gettid() == unix.Getpid() {
				defer runtime.UnlockOSThread()
				done <- runOnExitingThread(fn)
				return
			}
			done <- fn()
		}()
		return <-done
	}
	if err := runOnExitingThread(func() error {
		r.pushSQE(ioUringSQE{
			Opcode:   ioRingOpReadFixed,
			FD:       int32(pipeFDs[0]),
			Addr:     uint64(uintptr(unsafe.Pointer(&mem[0]))),
			Len:      16,
			BufIndex: 0,
			UserData: 9501,
		})
		if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("exiting thread submit = (%d, %v)", n, errno)
		}
		return nil
	}); err != nil {
		return err
	}

	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return fmt.Errorf("wait ECANCELED after thread exit: %w", err)
	}
	if cqes[0].UserData != 9501 || cqes[0].Res != -int32(unix.ECANCELED) {
		return fmt.Errorf("exit cqe = %+v, want UserData=9501 Res=-ECANCELED", cqes[0])
	}

	// Unregister after cancelled request dropped its ref: tag CQE posts immediately.
	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_BUFFERS: %v", errno)
	}
	tagCQEs, err := probeWaitCQE(r, 1)
	if err != nil {
		return fmt.Errorf("wait tag CQE after exit+unregister: %w", err)
	}
	if tagCQEs[0].UserData != 0xe11701 || tagCQEs[0].Res != 0 {
		return fmt.Errorf("tag cqe = %+v, want UserData=0xe11701 Res=0", tagCQEs[0])
	}
	return nil
}

func runMaxBufBytes(expect string) bool {
	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: openRing: %v\n", expect, err)
		return false
	}
	defer r.Close()

	mem, err := mmapAnonBuf(4)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: mmap: %v\n", expect, err)
		return false
	}
	defer unix.Munmap(mem)

	iov := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem))}}
	_, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1)

	switch expect {
	case "enomem":
		if errno != unix.ENOMEM {
			fmt.Printf("FAIL max-buf-bytes-enomem: REGISTER_BUFFERS errno = %v, want ENOMEM\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-enomem")
		return true
	case "ok":
		if errno != 0 {
			fmt.Printf("FAIL max-buf-bytes-ok: REGISTER_BUFFERS failed: %v\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-ok")
		return true
	default:
		fmt.Printf("FAIL max-buf-bytes: unknown mode %q\n", expect)
		return false
	}
}
