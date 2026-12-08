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
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h (v6.12).
const (
	ioRingOpProvideBuffers = 31
	ioRingOpRemoveBuffers  = 32
	ioRingOpReadMultishot  = 49

	ioRingRegisterPbufRing   = 22
	ioRingUnregisterPbufRing = 23
	ioRingRegisterPbufStatus = 26

	ioSQEBufferSelect = 1 << 5

	ioRingCQEFBuffer     = 1 << 0
	ioRingCQEBufferShift = 16

	ioRingOffPbufRing  int64 = 0x80000000
	ioRingOffPbufShift       = 16

	iouPbufRingMmap = 1
	iouPbufRingInc  = 2
)

type ioUringBuf struct {
	Addr uint64
	Len  uint32
	Bid  uint16
	Resv uint16
}

type ioUringBufReg struct {
	RingAddr    uint64
	RingEntries uint32
	Bgid        uint16
	Flags       uint16
	Resv        [3]uint64
}

type ioUringBufStatus struct {
	BufGroup uint32
	Head     uint32
	Resv     [8]uint32
}

func init() {
	registerSubtest("pbuf", "provide-remove", testPbufProvideRemove)
	registerSubtest("pbuf", "buf-ring-user", testPbufRingUser)
	registerSubtest("pbuf", "buf-ring-mmap", testPbufRingMmap)
	registerSubtest("pbuf", "pbuf-status", testPbufStatus)
	registerSubtest("pbuf", "select-read", testPbufSelectRead)
	registerSubtest("pbuf", "enobufs", testPbufENOBUFS)
	registerSubtest("pbuf", "read-multishot", testPbufReadMultishot)
}

func writeBufRingEntry(mem []byte, slot uint16, addr uint64, length uint32, bid uint16) {
	off := int(slot) * 16
	binary.LittleEndian.PutUint64(mem[off:off+8], addr)
	binary.LittleEndian.PutUint32(mem[off+8:off+12], length)
	binary.LittleEndian.PutUint16(mem[off+12:off+14], bid)
}

func storeBufRingTail(mem []byte, tail uint16) {
	wordPtr := (*uint32)(unsafe.Pointer(&mem[12]))
	for {
		old := atomic.LoadUint32(wordPtr)
		next := (old & 0xffff) | (uint32(tail) << 16)
		if atomic.CompareAndSwapUint32(wordPtr, old, next) {
			return
		}
	}
}

func submitOnePbufSQE(r *probeRing, cqSeq *uint32, sqe ioUringSQE) (ioUringCQE, error) {
	r.pushSQE(sqe)
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return ioUringCQE{}, fmt.Errorf("enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(*cqSeq)
	*cqSeq++
	r.setCQHead(*cqSeq)
	return cqe, nil
}

func testPbufProvideRemove() error {
	if unsafe.Sizeof(ioUringBuf{}) != 16 || unsafe.Sizeof(ioUringBufReg{}) != 40 || unsafe.Sizeof(ioUringBufStatus{}) != 40 {
		return fmt.Errorf("unexpected pbuf uapi struct sizes")
	}
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	pool := make([]byte, 4*32)
	poolAddr := uint64(uintptr(unsafe.Pointer(&pool[0])))

	// Overflow and count validation in PROVIDE_BUFFERS.
	checks := []struct {
		name string
		sqe  ioUringSQE
		want int32
	}{
		{
			name: "zero-count",
			sqe:  ioUringSQE{Opcode: ioRingOpProvideBuffers, FD: 0, Addr: poolAddr, Len: 32, UserData: 1},
			want: -int32(unix.E2BIG),
		},
		{
			name: "bid-overflow",
			sqe:  ioUringSQE{Opcode: ioRingOpProvideBuffers, FD: 2, Addr: poolAddr, Len: 32, Off: 65535, UserData: 2},
			want: -int32(unix.EINVAL),
		},
		{
			name: "addr-overflow",
			sqe:  ioUringSQE{Opcode: ioRingOpProvideBuffers, FD: 2, Addr: math.MaxUint64 - 16, Len: 32, UserData: 3},
			want: -int32(unix.EOVERFLOW),
		},
		{
			name: "remove-missing",
			sqe:  ioUringSQE{Opcode: ioRingOpRemoveBuffers, FD: 1, BufIndex: 99, UserData: 4},
			want: -int32(unix.ENOENT),
		},
	}
	for _, tc := range checks {
		cqe, err := submitOnePbufSQE(r, &cqSeq, tc.sqe)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if cqe.Res != tc.want {
			return fmt.Errorf("%s: res = %d, want %d", tc.name, cqe.Res, tc.want)
		}
	}

	// Provide 4 legacy buffers in bgid 7 starting at bid 10.
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpProvideBuffers,
		FD:       4,
		Addr:     poolAddr,
		Len:      32,
		BufIndex: 7,
		Off:      10,
		UserData: 10,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("provide(4) = (%+v, %v), want Res=0", cqe, err)
	}

	// A legacy group cannot become a buffer ring and returns EEXIST.
	reg := ioUringBufReg{RingEntries: 4, Bgid: 7, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != unix.EEXIST {
		return fmt.Errorf("REGISTER_PBUF_RING on legacy group errno = %v, want EEXIST", errno)
	}

	// Remove 2, then request 5 (gets remaining 2), then request 1 (gets 0).
	for _, tc := range []struct {
		req  int32
		want int32
	}{
		{2, 2},
		{5, 2},
		{1, 0},
	} {
		cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
			Opcode:   ioRingOpRemoveBuffers,
			FD:       tc.req,
			BufIndex: 7,
			UserData: 11,
		})
		if err != nil || cqe.Res != tc.want {
			return fmt.Errorf("remove(%d) = (%+v, %v), want Res=%d", tc.req, cqe, err, tc.want)
		}
	}
	return nil
}

func testPbufRingUser() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	ringMem, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("mmap user buf ring: %w", err)
	}
	defer unix.Munmap(ringMem)

	// Reject IOU_PBUF_RING_INC and non-power-of-two entries.
	badInc := ioUringBufReg{RingAddr: uint64(uintptr(unsafe.Pointer(&ringMem[0]))), RingEntries: 4, Bgid: 1, Flags: iouPbufRingInc}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&badInc), 1); errno != unix.EINVAL {
		return fmt.Errorf("IOU_PBUF_RING_INC errno = %v, want EINVAL", errno)
	}
	badPow := ioUringBufReg{RingAddr: uint64(uintptr(unsafe.Pointer(&ringMem[0]))), RingEntries: 6, Bgid: 1}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&badPow), 1); errno != unix.EINVAL {
		return fmt.Errorf("non-pow2 errno = %v, want EINVAL", errno)
	}

	reg := ioUringBufReg{RingAddr: uint64(uintptr(unsafe.Pointer(&ringMem[0]))), RingEntries: 4, Bgid: 1}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_PBUF_RING(user) failed: %v", errno)
	}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != unix.EEXIST {
		return fmt.Errorf("duplicate REGISTER_PBUF_RING errno = %v, want EEXIST", errno)
	}

	// REMOVE_BUFFERS on ring group returns EINVAL.
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRemoveBuffers,
		FD:       1,
		BufIndex: 1,
		UserData: 20,
	})
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("REMOVE_BUFFERS(ring) = (%+v, %v), want -EINVAL", cqe, err)
	}

	dataBuf := make([]byte, 64)
	writeBufRingEntry(ringMem, 0, uint64(uintptr(unsafe.Pointer(&dataBuf[0]))), 32, 42)
	// With bufs[0].bid=42 written at offset 12 but tail still 0 at offset 14,
	// selection must observe an empty ring and return -ENOBUFS.
	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	if _, err := unix.Write(wfd, []byte("user-ring-ok")); err != nil {
		return err
	}
	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		Len:      32,
		BufIndex: 1,
		UserData: 205,
	})
	if err != nil || cqe.Res != -int32(unix.ENOBUFS) {
		return fmt.Errorf("user-ring before tail advance = (%+v, %v), want -ENOBUFS", cqe, err)
	}

	storeBufRingTail(ringMem, 1)

	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		Len:      32,
		BufIndex: 1,
		UserData: 21,
	})
	if err != nil {
		return err
	}
	if cqe.Res != 12 || cqe.Flags&ioRingCQEFBuffer == 0 || (cqe.Flags>>ioRingCQEBufferShift) != 42 {
		return fmt.Errorf("user-ring read cqe = %+v, want Res=12 bid=42", cqe)
	}
	if string(dataBuf[:12]) != "user-ring-ok" {
		return fmt.Errorf("user-ring data = %q, want user-ring-ok", string(dataBuf[:12]))
	}

	unreg := ioUringBufReg{Bgid: 1}
	if _, errno := r.register(ioRingUnregisterPbufRing, unsafe.Pointer(&unreg), 1); errno != 0 {
		return fmt.Errorf("UNREGISTER_PBUF_RING failed: %v", errno)
	}
	if _, errno := r.register(ioRingUnregisterPbufRing, unsafe.Pointer(&unreg), 1); errno != unix.ENOENT {
		return fmt.Errorf("second UNREGISTER_PBUF_RING errno = %v, want ENOENT", errno)
	}
	// Re-registering the unregistered bgid succeeds.
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("re-register after unregister failed: %v", errno)
	}
	return nil
}

func testPbufRingMmap() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	// Nonzero ring_addr with IOU_PBUF_RING_MMAP must return EINVAL.
	bad := ioUringBufReg{RingAddr: 0x1000, RingEntries: 8, Bgid: 3, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&bad), 1); errno != unix.EINVAL {
		return fmt.Errorf("MMAP with nonzero addr errno = %v, want EINVAL", errno)
	}

	reg := ioUringBufReg{RingEntries: 8, Bgid: 3, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_PBUF_RING(mmap) failed: %v", errno)
	}

	mapOff := ioRingOffPbufRing | (int64(3) << ioRingOffPbufShift)
	ringMem, err := unix.Mmap(r.fd, mapOff, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap IORING_OFF_PBUF_RING: %w", err)
	}

	dataBuf := make([]byte, 64)
	writeBufRingEntry(ringMem, 0, uint64(uintptr(unsafe.Pointer(&dataBuf[0]))), 32, 77)
	storeBufRingTail(ringMem, 1)

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		_ = unix.Munmap(ringMem)
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	if _, err := unix.Write(wfd, []byte("mmap-ring-ok")); err != nil {
		_ = unix.Munmap(ringMem)
		return err
	}
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		Len:      32,
		BufIndex: 3,
		UserData: 31,
	})
	if err != nil {
		_ = unix.Munmap(ringMem)
		return err
	}
	if cqe.Res != 12 || cqe.Flags&ioRingCQEFBuffer == 0 || (cqe.Flags>>ioRingCQEBufferShift) != 77 {
		_ = unix.Munmap(ringMem)
		return fmt.Errorf("mmap-ring read cqe = %+v, want Res=12 bid=77", cqe)
	}
	if string(dataBuf[:12]) != "mmap-ring-ok" {
		_ = unix.Munmap(ringMem)
		return fmt.Errorf("mmap-ring data = %q, want mmap-ring-ok", string(dataBuf[:12]))
	}

	// Unregister while VMA remains mapped, confirm memory stays safe, then unmap.
	unreg := ioUringBufReg{Bgid: 3}
	if _, errno := r.register(ioRingUnregisterPbufRing, unsafe.Pointer(&unreg), 1); errno != 0 {
		_ = unix.Munmap(ringMem)
		return fmt.Errorf("UNREGISTER_PBUF_RING(mmap) failed: %v", errno)
	}
	ringMem[0] = 0xaa
	if err := unix.Munmap(ringMem); err != nil {
		return fmt.Errorf("munmap pbuf ring: %w", err)
	}
	return nil
}

func testPbufStatus() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	// Missing group returns ENOENT.
	st := ioUringBufStatus{BufGroup: 5}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != unix.ENOENT {
		return fmt.Errorf("PBUF_STATUS(missing) errno = %v, want ENOENT", errno)
	}

	// Legacy group returns EINVAL.
	pool := make([]byte, 32)
	if cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpProvideBuffers,
		FD:       1,
		Addr:     uint64(uintptr(unsafe.Pointer(&pool[0]))),
		Len:      32,
		BufIndex: 6,
		UserData: 40,
	}); err != nil || cqe.Res != 0 {
		return fmt.Errorf("provide legacy: %+v, %v", cqe, err)
	}
	st = ioUringBufStatus{BufGroup: 6}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != unix.EINVAL {
		return fmt.Errorf("PBUF_STATUS(legacy) errno = %v, want EINVAL", errno)
	}

	// Register mmap ring bgid=5 and verify Head tracks consumed entries.
	reg := ioUringBufReg{RingEntries: 4, Bgid: 5, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("register ring 5: %v", errno)
	}
	ringMem, err := unix.Mmap(r.fd, ioRingOffPbufRing|(int64(5)<<ioRingOffPbufShift), unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer unix.Munmap(ringMem)

	data := make([]byte, 128)
	writeBufRingEntry(ringMem, 0, uint64(uintptr(unsafe.Pointer(&data[0]))), 32, 1)
	writeBufRingEntry(ringMem, 1, uint64(uintptr(unsafe.Pointer(&data[32]))), 32, 2)
	storeBufRingTail(ringMem, 2)

	st = ioUringBufStatus{BufGroup: 5}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != 0 || st.Head != 0 {
		return fmt.Errorf("initial PBUF_STATUS = (%d, %v), want (0, 0)", st.Head, errno)
	}

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	defer unix.Close(wfd)

	// Arm read on empty pipe: head stays 0 while waiting.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		Len:      32,
		BufIndex: 5,
		UserData: 41,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm read = (%d, %v), want (1, 0)", n, errno)
	}
	st = ioUringBufStatus{BufGroup: 5}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != 0 || st.Head != 0 {
		return fmt.Errorf("armed PBUF_STATUS = (%d, %v), want (0, 0)", st.Head, errno)
	}

	if _, err := unix.Write(wfd, []byte("abc")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait armed read: %v", errno)
	}
	cqe := r.readCQE(cqSeq)
	cqSeq++
	r.setCQHead(cqSeq)
	if cqe.Res != 3 || (cqe.Flags>>ioRingCQEBufferShift) != 1 {
		return fmt.Errorf("woken read cqe = %+v, want Res=3 bid=1", cqe)
	}

	st = ioUringBufStatus{BufGroup: 5}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != 0 || st.Head != 1 {
		return fmt.Errorf("post-read PBUF_STATUS = (%d, %v), want (1, 0)", st.Head, errno)
	}
	return nil
}

func testPbufSelectRead() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	f, err := os.CreateTemp("", "pbuf-select-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write([]byte("ABCDEFGHIJKLMNOP")); err != nil {
		return err
	}

	pool := make([]byte, 3*32)
	if cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpProvideBuffers,
		FD:       3,
		Addr:     uint64(uintptr(unsafe.Pointer(&pool[0]))),
		Len:      32,
		BufIndex: 8,
		Off:      20,
		UserData: 50,
	}); err != nil || cqe.Res != 0 {
		return fmt.Errorf("provide: %+v, %v", cqe, err)
	}

	// Unsupported IOSQE_BUFFER_SELECT on WRITE returns -EOPNOTSUPP.
	if cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Len:      4,
		BufIndex: 8,
		UserData: 51,
	}); err != nil || cqe.Res != -int32(unix.EOPNOTSUPP) {
		return fmt.Errorf("WRITE with BUFFER_SELECT = (%+v, %v), want -EOPNOTSUPP", cqe, err)
	}

	// Truncate read to sqe.Len=6 (< buf.Len=32) at offset 0.
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Off:      0,
		Len:      6,
		BufIndex: 8,
		UserData: 52,
	})
	if err != nil || cqe.Res != 6 || cqe.Flags&ioRingCQEFBuffer == 0 || (cqe.Flags>>ioRingCQEBufferShift) != 20 {
		return fmt.Errorf("truncated read = (%+v, %v), want Res=6 bid=20", cqe, err)
	}
	if string(pool[:6]) != "ABCDEF" {
		return fmt.Errorf("truncated data = %q, want ABCDEF", string(pool[:6]))
	}

	// Read remaining 10 bytes with sqe.Len=0 (uses full buffer length 32).
	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Off:      6,
		Len:      0,
		BufIndex: 8,
		UserData: 53,
	})
	if err != nil || cqe.Res != 10 || cqe.Flags&ioRingCQEFBuffer == 0 || (cqe.Flags>>ioRingCQEBufferShift) != 21 {
		return fmt.Errorf("full-buf read = (%+v, %v), want Res=10 bid=21", cqe, err)
	}
	if string(pool[32:42]) != "GHIJKLMNOP" {
		return fmt.Errorf("full-buf data = %q, want GHIJKLMNOP", string(pool[32:42]))
	}

	// EOF recycles bid=22 and sets no F_BUFFER flag.
	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Off:      16,
		Len:      32,
		BufIndex: 8,
		UserData: 54,
	})
	if err != nil || cqe.Res != 0 || cqe.Flags&ioRingCQEFBuffer != 0 {
		return fmt.Errorf("eof read = (%+v, %v), want Res=0 no F_BUFFER", cqe, err)
	}

	// Recycled bid=22 is still available for the next read.
	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Off:      0,
		Len:      4,
		BufIndex: 8,
		UserData: 55,
	})
	if err != nil || cqe.Res != 4 || (cqe.Flags>>ioRingCQEBufferShift) != 22 {
		return fmt.Errorf("recycled read = (%+v, %v), want Res=4 bid=22", cqe, err)
	}
	return nil
}

func testPbufENOBUFS() error {
	r, _, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	f, err := os.CreateTemp("", "pbuf-enobufs-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write([]byte("data")); err != nil {
		return err
	}

	// Missing group returns -ENOBUFS.
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Len:      4,
		BufIndex: 123,
		UserData: 60,
	})
	if err != nil || cqe.Res != -int32(unix.ENOBUFS) || cqe.Flags != 0 {
		return fmt.Errorf("missing bgid = (%+v, %v), want -ENOBUFS", cqe, err)
	}

	// Empty mmap ring (head == tail == 0) returns -ENOBUFS.
	reg := ioUringBufReg{RingEntries: 4, Bgid: 124, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("register empty ring: %v", errno)
	}
	cqe, err = submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		Len:      4,
		BufIndex: 124,
		UserData: 61,
	})
	if err != nil || cqe.Res != -int32(unix.ENOBUFS) || cqe.Flags != 0 {
		return fmt.Errorf("empty ring = (%+v, %v), want -ENOBUFS", cqe, err)
	}
	return nil
}

func testPbufReadMultishot() error {
	r, _, err := openRing(8, ioRingSetupCQSize|ioRingSetupNoSQArray, 8)
	if err != nil {
		return err
	}
	defer r.Close()
	var cqSeq uint32

	// Register mmap ring bgid=10 (8 entries).
	reg := ioUringBufReg{RingEntries: 8, Bgid: 10, Flags: iouPbufRingMmap}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		return fmt.Errorf("register mshot ring: %v", errno)
	}
	ringMem, err := unix.Mmap(r.fd, ioRingOffPbufRing|(int64(10)<<ioRingOffPbufShift), unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer unix.Munmap(ringMem)

	// Regular file returns -EBADFD.
	f, err := os.CreateTemp("", "pbuf-mshot-reg-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpReadMultishot,
		Flags:    ioSQEBufferSelect,
		FD:       int32(f.Fd()),
		BufIndex: 10,
		UserData: 70,
	})
	if err != nil || cqe.Res != -int32(unix.EBADFD) {
		return fmt.Errorf("mshot regular = (%+v, %v), want -EBADFD", cqe, err)
	}

	// Classic provided buffers and nonzero off succeed on READ_MULTISHOT (Linux v6.12).
	legacyPool := make([]byte, 32)
	if cqe, err := submitOnePbufSQE(r, &cqSeq, ioUringSQE{
		Opcode:   ioRingOpProvideBuffers,
		FD:       2,
		Addr:     uint64(uintptr(unsafe.Pointer(&legacyPool[0]))),
		Len:      16,
		BufIndex: 11,
		UserData: 71,
	}); err != nil || cqe.Res != 0 {
		return fmt.Errorf("provide legacy for mshot: %+v, %v", cqe, err)
	}
	lrfd, lwfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	if _, err := unix.Write(lwfd, []byte("legacy")); err != nil {
		_ = unix.Close(lrfd)
		_ = unix.Close(lwfd)
		return err
	}
	_ = unix.Close(lwfd)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadMultishot,
		Flags:    ioSQEBufferSelect,
		FD:       int32(lrfd),
		Off:      7,
		BufIndex: 11,
		UserData: 72,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		_ = unix.Close(lrfd)
		return fmt.Errorf("enter mshot legacy = (%d, %v)", n, errno)
	}
	if errno := waitCQETimeout(r, 2, 5*time.Second); errno != 0 {
		_ = unix.Close(lrfd)
		return fmt.Errorf("wait mshot legacy: %v", errno)
	}
	lc0 := r.readCQE(cqSeq)
	lc1 := r.readCQE(cqSeq + 1)
	cqSeq += 2
	r.setCQHead(cqSeq)
	_ = unix.Close(lrfd)
	if lc0.Res != 6 || lc0.Flags&ioRingCQEFBuffer == 0 || string(legacyPool[:6]) != "legacy" {
		return fmt.Errorf("mshot legacy cqe[0] = %+v payload=%q, want Res=6 legacy", lc0, string(legacyPool[:6]))
	}
	if lc1.Res != 0 || lc1.Flags&ioRingCQEFMore != 0 {
		return fmt.Errorf("mshot legacy cqe[1] = %+v, want EOF", lc1)
	}

	rfd, wfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(rfd)
	wClosed := false
	defer func() {
		if !wClosed {
			_ = unix.Close(wfd)
		}
	}()

	// Populate 3 x 8-byte buffers (bid 0, 1, 2).
	bufs := make([]byte, 8*8)
	for i := range uint16(3) {
		writeBufRingEntry(ringMem, i, uint64(uintptr(unsafe.Pointer(&bufs[int(i)*8]))), 8, i)
	}
	storeBufRingTail(ringMem, 3)

	// Arm READ_MULTISHOT on empty pipe.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadMultishot,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		BufIndex: 10,
		UserData: 73,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("arm mshot = (%d, %v), want (1, 0)", n, errno)
	}

	// Write 18 bytes in two messages (8, 8, and 2 across 3 buffers), then 4 more for -ENOBUFS.
	go func() {
		_, _ = unix.Write(wfd, []byte("0123456789"))
		_, _ = unix.Write(wfd, []byte("abcdefgh"))
	}()
	if errno := waitCQETimeout(r, 3, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait 3 mshot CQEs: %v", errno)
	}
	var got bytes.Buffer
	for i := range 3 {
		cqe = r.readCQE(cqSeq)
		cqSeq++
		if cqe.UserData != 73 || cqe.Res <= 0 ||
			cqe.Flags&ioRingCQEFMore == 0 ||
			cqe.Flags&ioRingCQEFBuffer == 0 {
			return fmt.Errorf("mshot data cqe[%d] = %+v, want F_MORE+F_BUFFER", i, cqe)
		}
		bid := int(cqe.Flags >> ioRingCQEBufferShift)
		got.Write(bufs[bid*8 : bid*8+int(cqe.Res)])
	}
	r.setCQHead(cqSeq)
	if got.String() != "0123456789abcdefgh" {
		return fmt.Errorf("mshot stream = %q, want 0123456789abcdefgh", got.String())
	}

	// Exhausted ring terminates with -ENOBUFS without F_MORE.
	if _, err := unix.Write(wfd, []byte("boom")); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait ENOBUFS: %v", errno)
	}
	cqe = r.readCQE(cqSeq)
	cqSeq++
	r.setCQHead(cqSeq)
	if cqe.UserData != 73 || cqe.Res != -int32(unix.ENOBUFS) || cqe.Flags != 0 {
		return fmt.Errorf("mshot enobufs cqe = %+v, want -ENOBUFS Flags=0", cqe)
	}

	// Replenish 2 buffers, start a second READ_MULTISHOT, drain "boom", then close
	// write end to verify EOF (Res=0, no F_MORE, no F_BUFFER, buffer recycled).
	writeBufRingEntry(ringMem, 3, uint64(uintptr(unsafe.Pointer(&bufs[3*8]))), 8, 3)
	writeBufRingEntry(ringMem, 4, uint64(uintptr(unsafe.Pointer(&bufs[4*8]))), 8, 4)
	storeBufRingTail(ringMem, 5)

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadMultishot,
		Flags:    ioSQEBufferSelect,
		FD:       int32(rfd),
		BufIndex: 10,
		UserData: 74,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("second mshot = (%d, %v), want (1, 0)", n, errno)
	}
	cqe = r.readCQE(cqSeq)
	cqSeq++
	r.setCQHead(cqSeq)
	if cqe.UserData != 74 || cqe.Res != 4 || cqe.Flags&ioRingCQEFMore == 0 || (cqe.Flags>>ioRingCQEBufferShift) != 3 {
		return fmt.Errorf("second mshot data cqe = %+v, want Res=4 F_MORE bid=3", cqe)
	}
	if string(bufs[3*8:3*8+4]) != "boom" {
		return fmt.Errorf("second mshot data = %q, want boom", string(bufs[3*8:3*8+4]))
	}

	wClosed = true
	if err := unix.Close(wfd); err != nil {
		return err
	}
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait mshot EOF: %v", errno)
	}
	cqe = r.readCQE(cqSeq)
	cqSeq++
	r.setCQHead(cqSeq)
	if cqe.UserData != 74 || cqe.Res != 0 || cqe.Flags != 0 {
		return fmt.Errorf("mshot EOF cqe = %+v, want Res=0 Flags=0", cqe)
	}
	// Verify bid=4 was recycled (head stayed at 4).
	st := ioUringBufStatus{BufGroup: 10}
	if _, errno := r.register(ioRingRegisterPbufStatus, unsafe.Pointer(&st), 1); errno != 0 || st.Head != 4 {
		return fmt.Errorf("PBUF_STATUS after EOF recycle = (%d, %v), want (4, 0)", st.Head, errno)
	}

	// Verify CQ-full termination on a 4-slot CQ without dropping data.
	small, _, err := openRing(4, ioRingSetupCQSize|ioRingSetupNoSQArray, 4)
	if err != nil {
		return err
	}
	defer small.Close()
	sreg := ioUringBufReg{RingEntries: 8, Bgid: 12, Flags: iouPbufRingMmap}
	if _, errno := small.register(ioRingRegisterPbufRing, unsafe.Pointer(&sreg), 1); errno != 0 {
		return fmt.Errorf("register small mshot ring: %v", errno)
	}
	sRingMem, err := unix.Mmap(small.fd, ioRingOffPbufRing|(int64(12)<<ioRingOffPbufShift), unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	defer unix.Munmap(sRingMem)
	sBufs := make([]byte, 8*4)
	for i := range uint16(8) {
		writeBufRingEntry(sRingMem, i, uint64(uintptr(unsafe.Pointer(&sBufs[int(i)*4]))), 4, i)
	}
	storeBufRingTail(sRingMem, 8)

	srfd, swfd, err := makeProbePipe()
	if err != nil {
		return err
	}
	defer unix.Close(srfd)
	defer unix.Close(swfd)
	if _, err := unix.Write(swfd, []byte("AAAABBBBCCCCDDDDEEEE")); err != nil {
		return err
	}
	small.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadMultishot,
		Flags:    ioSQEBufferSelect,
		FD:       int32(srfd),
		BufIndex: 12,
		UserData: 75,
	})
	if n, errno := small.enter(1, 4, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("small mshot enter = (%d, %v), want (1, 0)", n, errno)
	}
	var sSeq uint32
	var sGot bytes.Buffer
	sawFinal := false
	for !sawFinal {
		tail := small.cqTail()
		if sSeq == tail {
			if _, errno := small.enter(0, 0, 0, nil, 0); errno != 0 {
				return fmt.Errorf("small mshot flush: %v", errno)
			}
			tail = small.cqTail()
			if sSeq == tail {
				return fmt.Errorf("small mshot stalled without final CQE")
			}
		}
		for sSeq != tail {
			c := small.readCQE(sSeq)
			sSeq++
			if sawFinal {
				return fmt.Errorf("small mshot extra CQE after final: %+v", c)
			}
			if c.Res != 4 || c.Flags&ioRingCQEFBuffer == 0 {
				return fmt.Errorf("small mshot cqe = %+v, want Res=4 F_BUFFER", c)
			}
			bid := int(c.Flags >> ioRingCQEBufferShift)
			sGot.Write(sBufs[bid*4 : bid*4+4])
			if c.Flags&ioRingCQEFMore == 0 {
				sawFinal = true
			}
		}
		small.setCQHead(sSeq)
	}
	if sGot.String() != "AAAABBBBCCCCDDDDEEEE" {
		return fmt.Errorf("small mshot data = %q, want AAAABBBBCCCCDDDDEEEE", sGot.String())
	}
	return nil
}
