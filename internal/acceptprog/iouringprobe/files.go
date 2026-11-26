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
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and structs for fixed files and direct
// descriptors (include/uapi/linux/io_uring.h).
const (
	ioSQEFixedFile = 1 << 0

	ioRingOpClose          = 19
	ioRingOpFilesUpdate    = 20
	ioRingOpFixedFDInstall = 54

	ioRingFixedFDNoCloexec = 1 << 0

	ioRingRegisterFiles          = 2
	ioRingUnregisterFiles        = 3
	ioRingRegisterFilesUpdate    = 6
	ioRingRegisterFiles2         = 13
	ioRingRegisterFilesUpdate2   = 14
	ioRingRegisterFileAllocRange = 25

	ioRingRsrcRegisterSparse = 1 << 0
	ioRingRegisterFilesSkip  = -2
	ioRingFileIndexAlloc     = 0xffffffff
)

type ioUringRsrcRegister struct {
	Nr    uint32
	Flags uint32
	Resv2 uint64
	Data  uint64
	Tags  uint64
}

type ioUringRsrcUpdate2 struct {
	Offset uint32
	Resv   uint32
	Data   uint64
	Tags   uint64
	Nr     uint32
	Resv2  uint32
}

type ioUringFilesUpdate struct {
	Offset uint32
	Resv   uint32
	Fds    uint64
}

type ioUringFileIndexRange struct {
	Off  uint32
	Len  uint32
	Resv uint64
}

func init() {
	registerSubtest("files", "files-register", testFilesRegister)
	registerSubtest("files", "files-update", testFilesUpdate)
	registerSubtest("files", "files-sparse-alloc", testFilesSparseAlloc)
	registerSubtest("files", "file-alloc-range", testFileAllocRange)
	registerSubtest("files", "fixed-file-read", testFixedFileRead)
	registerSubtest("files", "fixed-fd-install", testFixedFDInstall)
	registerSubtest("files", "close-direct", testCloseDirect)
	registerSubtest("files", "rsrc-tags-files", testRsrcTagsFiles)
}

func probeWaitCQE(r *probeRing, want uint32) ([]ioUringCQE, error) {
	ts := kernelTimespec{Sec: 5}
	arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&ts)))}
	head := r.cqHead()
	for r.cqTail()-head < want {
		_, errno := r.enter(0, want-(r.cqTail()-head), ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
		if errno != 0 {
			return nil, fmt.Errorf("enter wait(%d): %v", want, errno)
		}
	}
	out := make([]ioUringCQE, want)
	for i := range want {
		out[i] = r.readCQE(head + i)
	}
	r.setCQHead(head + want)
	return out, nil
}

func probeTempFile(prefix string, content []byte) (int, string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return -1, "", err
	}
	p := filepath.Join(dir, "f")
	fd, err := unix.Open(p, unix.O_CREAT|unix.O_RDWR|unix.O_TRUNC, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return -1, "", err
	}
	if len(content) > 0 {
		if _, err := unix.Write(fd, content); err != nil {
			_ = unix.Close(fd)
			_ = os.RemoveAll(dir)
			return -1, "", err
		}
	}
	return fd, dir, nil
}

func testFilesRegister() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Unregister without a table returns ENXIO.
	if _, errno := r.register(ioRingUnregisterFiles, nil, 0); errno != unix.ENXIO {
		return fmt.Errorf("UNREGISTER_FILES without table errno = %v, want ENXIO", errno)
	}

	// Registering the ring fd itself returns EBADF.
	ringFD := [1]int32{int32(r.fd)}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&ringFD[0]), 1); errno != unix.EBADF {
		return fmt.Errorf("REGISTER_FILES(ring fd) errno = %v, want EBADF", errno)
	}

	fd, dir, err := probeTempFile("iouring-freg-", []byte("fixed-register-ok"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fds := [2]int32{int32(fd), -1}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 2); errno != 0 {
		_ = unix.Close(fd)
		return fmt.Errorf("REGISTER_FILES failed: %v", errno)
	}

	// Second registration while table exists returns EBUSY.
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 2); errno != unix.EBUSY {
		_ = unix.Close(fd)
		return fmt.Errorf("second REGISTER_FILES errno = %v, want EBUSY", errno)
	}

	// Close the regular fd; slot 0 must retain its own file reference.
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close regular fd: %w", err)
	}

	buf := make([]byte, 32)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 101,
	})
	// Reading empty slot 1 must return EBADF.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       1,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 102,
	})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter(2) = (%d, %v), want (2, 0)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if byUD[101] != int32(len("fixed-register-ok")) || string(buf[:byUD[101]]) != "fixed-register-ok" {
		return fmt.Errorf("slot 0 read = (%d, %q), want fixed-register-ok", byUD[101], string(buf[:max(0, byUD[101])]))
	}
	if byUD[102] != -int32(unix.EBADF) {
		return fmt.Errorf("empty slot 1 read res = %d, want -EBADF", byUD[102])
	}

	if _, errno := r.register(ioRingUnregisterFiles, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_FILES failed: %v", errno)
	}
	if _, errno := r.register(ioRingUnregisterFiles, nil, 0); errno != unix.ENXIO {
		return fmt.Errorf("second UNREGISTER_FILES errno = %v, want ENXIO", errno)
	}
	return nil
}

func testFilesUpdate() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	fd1, dir1, err := probeTempFile("iouring-fup1-", []byte("alpha"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir1)
	defer unix.Close(fd1)

	fd2, dir2, err := probeTempFile("iouring-fup2-", []byte("bravo"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir2)
	defer unix.Close(fd2)

	initFDs := [3]int32{int32(fd1), -1, -1}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&initFDs[0]), 3); errno != 0 {
		return fmt.Errorf("REGISTER_FILES: %v", errno)
	}

	// Update slot 0 with SKIP and slot 1 with fd2 via REGISTER_FILES_UPDATE.
	updFDs := [2]int32{ioRingRegisterFilesSkip, int32(fd2)}
	up := ioUringFilesUpdate{
		Offset: 0,
		Fds:    uint64(uintptr(unsafe.Pointer(&updFDs[0]))),
	}
	if n, errno := r.register(ioRingRegisterFilesUpdate, unsafe.Pointer(&up), 2); errno != 0 || n != 2 {
		return fmt.Errorf("REGISTER_FILES_UPDATE = (%d, %v), want (2, 0)", n, errno)
	}

	// Verify slot 0 kept fd1 and slot 1 now reads fd2.
	b0, b1 := make([]byte, 16), make([]byte, 16)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 0, Addr: uint64(uintptr(unsafe.Pointer(&b0[0]))), Len: 16, UserData: 1})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 1, Addr: uint64(uintptr(unsafe.Pointer(&b1[0]))), Len: 16, UserData: 2})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if byUD[1] != 5 || string(b0[:5]) != "alpha" || byUD[2] != 5 || string(b1[:5]) != "bravo" {
		return fmt.Errorf("after update reads = (%d:%q, %d:%q)", byUD[1], string(b0[:max(0, byUD[1])]), byUD[2], string(b1[:max(0, byUD[2])]))
	}

	// Remove slot 0 and fill slot 2 via IORING_OP_FILES_UPDATE.
	opFDs := [3]int32{-1, ioRingRegisterFilesSkip, int32(fd1)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&opFDs[0]))),
		Len:      3,
		UserData: 3,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(FILES_UPDATE) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != 3 {
		return fmt.Errorf("IORING_OP_FILES_UPDATE res = %d, want 3", cqes[0].Res)
	}

	// Slot 0 must now return EBADF; slot 2 must read "alpha".
	b2 := make([]byte, 16)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 0, Addr: uint64(uintptr(unsafe.Pointer(&b2[0]))), Len: 16, UserData: 4})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 2, Addr: uint64(uintptr(unsafe.Pointer(&b2[0]))), Len: 16, UserData: 5})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter(verify) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD = map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if byUD[4] != -int32(unix.EBADF) {
		return fmt.Errorf("removed slot 0 res = %d, want -EBADF", byUD[4])
	}
	if byUD[5] != 5 || string(b2[:5]) != "alpha" {
		return fmt.Errorf("slot 2 read = (%d, %q), want (5, alpha)", byUD[5], string(b2[:max(0, byUD[5])]))
	}
	return nil
}

func testFilesSparseAlloc() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	reg := ioUringRsrcRegister{
		Nr:    2,
		Flags: ioRingRsrcRegisterSparse,
	}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2(SPARSE): %v", errno)
	}

	fd1, dir1, err := probeTempFile("iouring-sp1-", []byte("one"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir1)
	defer unix.Close(fd1)

	fd2, dir2, err := probeTempFile("iouring-sp2-", []byte("two"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir2)
	defer unix.Close(fd2)

	// Allocate two slots via IORING_OP_FILES_UPDATE with IORING_FILE_INDEX_ALLOC.
	allocFDs := [2]int32{int32(fd1), int32(fd2)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      ioRingFileIndexAlloc,
		Addr:     uint64(uintptr(unsafe.Pointer(&allocFDs[0]))),
		Len:      2,
		UserData: 1,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(alloc) = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != 2 {
		return fmt.Errorf("alloc update res = %d, want 2", cqes[0].Res)
	}
	if allocFDs[0] != 0 || allocFDs[1] != 1 {
		return fmt.Errorf("allocated slots = %v, want [0 1]", allocFDs)
	}

	// Third allocation must fail with ENFILE because both slots are full.
	extra := [1]int32{int32(fd1)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      ioRingFileIndexAlloc,
		Addr:     uint64(uintptr(unsafe.Pointer(&extra[0]))),
		Len:      1,
		UserData: 2,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(full alloc) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.ENFILE) {
		return fmt.Errorf("full alloc res = %d, want -ENFILE", cqes[0].Res)
	}
	return nil
}

func testFileAllocRange() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Without a table, REGISTER_FILE_ALLOC_RANGE returns ENXIO.
	rng := ioUringFileIndexRange{Off: 0, Len: 2}
	if _, errno := r.register(ioRingRegisterFileAllocRange, unsafe.Pointer(&rng), 0); errno != unix.ENXIO {
		return fmt.Errorf("ALLOC_RANGE without table errno = %v, want ENXIO", errno)
	}

	reg := ioUringRsrcRegister{Nr: 6, Flags: ioRingRsrcRegisterSparse}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2(SPARSE): %v", errno)
	}

	// Overflow returns EOVERFLOW; beyond table length returns EINVAL.
	over := ioUringFileIndexRange{Off: 0xffffffff, Len: 2}
	if _, errno := r.register(ioRingRegisterFileAllocRange, unsafe.Pointer(&over), 0); errno != unix.EOVERFLOW {
		return fmt.Errorf("ALLOC_RANGE overflow errno = %v, want EOVERFLOW", errno)
	}
	oob := ioUringFileIndexRange{Off: 4, Len: 3}
	if _, errno := r.register(ioRingRegisterFileAllocRange, unsafe.Pointer(&oob), 0); errno != unix.EINVAL {
		return fmt.Errorf("ALLOC_RANGE oob errno = %v, want EINVAL", errno)
	}

	// Restrict allocation to slots [2, 4).
	sub := ioUringFileIndexRange{Off: 2, Len: 2}
	if _, errno := r.register(ioRingRegisterFileAllocRange, unsafe.Pointer(&sub), 0); errno != 0 {
		return fmt.Errorf("ALLOC_RANGE([2,4)): %v", errno)
	}

	fd, dir, err := probeTempFile("iouring-rng-", []byte("range"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)

	fds := [2]int32{int32(fd), int32(fd)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      ioRingFileIndexAlloc,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		Len:      2,
		UserData: 10,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != 2 || fds[0] != 2 || fds[1] != 3 {
		return fmt.Errorf("range alloc = (res=%d, slots=%v), want (2, [2 3])", cqes[0].Res, fds)
	}

	// Slots 0, 1, 4, 5 are empty, yet another allocation must return ENFILE.
	one := [1]int32{int32(fd)}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      ioRingFileIndexAlloc,
		Addr:     uint64(uintptr(unsafe.Pointer(&one[0]))),
		Len:      1,
		UserData: 11,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(exhausted) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != -int32(unix.ENFILE) {
		return fmt.Errorf("exhausted range alloc res = %d, want -ENFILE", cqes[0].Res)
	}
	return nil
}

func testFixedFileRead() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Exercise fixed regular file (WRITE, FSYNC, READV) and fixed pipe (armed READ).
	regFD, dir, err := probeTempFile("iouring-ffrw-", nil)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(regFD)

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	socks, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(socks[0])
	defer unix.Close(socks[1])

	table := [3]int32{int32(regFD), int32(pipeFDs[0]), int32(socks[0])}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&table[0]), 3); errno != 0 {
		return fmt.Errorf("REGISTER_FILES: %v", errno)
	}

	payload := []byte("hello-fixed-io")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&payload[0]))),
		Len:      uint32(len(payload)),
		UserData: 1,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed write enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != int32(len(payload)) {
		return fmt.Errorf("fixed write cqe = %+v, err=%v", cqes, err)
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpFsync, Flags: ioSQEFixedFile, FD: 0, UserData: 2})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed fsync enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("fixed fsync cqe = %+v, err=%v", cqes, err)
	}

	partA := make([]byte, 6)
	partB := make([]byte, 8)
	iov := [2]unix.Iovec{
		{Base: &partA[0], Len: uint64(len(partA))},
		{Base: &partB[0], Len: uint64(len(partB))},
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Len:      2,
		UserData: 3,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed readv enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != int32(len(payload)) || string(partA)+string(partB) != string(payload) {
		return fmt.Errorf("fixed readv = (%+v, %q%q)", cqes, string(partA), string(partB))
	}

	// Armed fixed read on empty pipe slot 1.
	pipeBuf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       1,
		Addr:     uint64(uintptr(unsafe.Pointer(&pipeBuf[0]))),
		Len:      uint32(len(pipeBuf)),
		UserData: 4,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed pipe submit = (%d, %v)", n, errno)
	}
	if _, err := unix.Write(pipeFDs[1], []byte("pipe-fixed")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 10 || string(pipeBuf[:10]) != "pipe-fixed" {
		return fmt.Errorf("fixed pipe read = (%+v, %q)", cqes, string(pipeBuf[:10]))
	}

	// Fixed write on unix socket slot 2.
	sockMsg := []byte("sock-ok")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Addr:     uint64(uintptr(unsafe.Pointer(&sockMsg[0]))),
		Len:      uint32(len(sockMsg)),
		UserData: 5,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed sock write enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != int32(len(sockMsg)) {
		return fmt.Errorf("fixed sock write = %+v, err=%v", cqes, err)
	}
	peerBuf := make([]byte, 16)
	gotN, err := unix.Read(socks[1], peerBuf)
	if err != nil || !bytes.Equal(peerBuf[:gotN], sockMsg) {
		return fmt.Errorf("peer sock read = (%d, %q, %v)", gotN, string(peerBuf[:max(0, gotN)]), err)
	}
	return nil
}

func testFixedFDInstall() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	fd, dir, err := probeTempFile("iouring-inst-", []byte("installed-file"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fds := [1]int32{int32(fd)}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1); errno != 0 {
		_ = unix.Close(fd)
		return fmt.Errorf("REGISTER_FILES: %v", errno)
	}
	_ = unix.Close(fd)

	// Missing IOSQE_FIXED_FILE returns EBADF at prep time.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFixedFDInstall, FD: 0, UserData: 1})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(non-fixed) = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res != -int32(unix.EBADF) {
		return fmt.Errorf("non-fixed FIXED_FD_INSTALL cqe = %+v, want -EBADF", cqes[0])
	}

	// Default install sets FD_CLOEXEC; IORING_FIXED_FD_NO_CLOEXEC clears it.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFixedFDInstall, Flags: ioSQEFixedFile, FD: 0, UserData: 2})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpFixedFDInstall, Flags: ioSQEFixedFile, FD: 0, OpFlags: ioRingFixedFDNoCloexec, UserData: 3})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter(install) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{}
	for _, c := range cqes {
		byUD[c.UserData] = c.Res
	}
	fdCloexec := int(byUD[2])
	fdNoCloexec := int(byUD[3])
	if fdCloexec < 0 || fdNoCloexec < 0 {
		return fmt.Errorf("install fds = (%d, %d), want >= 0", fdCloexec, fdNoCloexec)
	}
	defer unix.Close(fdCloexec)
	defer unix.Close(fdNoCloexec)

	fl1, err := unix.FcntlInt(uintptr(fdCloexec), unix.F_GETFD, 0)
	if err != nil || fl1&unix.FD_CLOEXEC == 0 {
		return fmt.Errorf("default install F_GETFD = (%#x, %v), want FD_CLOEXEC", fl1, err)
	}
	fl2, err := unix.FcntlInt(uintptr(fdNoCloexec), unix.F_GETFD, 0)
	if err != nil || fl2&unix.FD_CLOEXEC != 0 {
		return fmt.Errorf("NO_CLOEXEC install F_GETFD = (%#x, %v), want 0", fl2, err)
	}

	buf := make([]byte, 32)
	n, err := unix.Pread(fdCloexec, buf, 0)
	if err != nil || string(buf[:n]) != "installed-file" {
		return fmt.Errorf("pread(installed fd) = (%d, %q, %v)", n, string(buf[:max(0, n)]), err)
	}
	return nil
}

func testCloseDirect() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	fd1, dir1, err := probeTempFile("iouring-cls1-", []byte("c1"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir1)

	fd2, dir2, err := probeTempFile("iouring-cls2-", []byte("c2"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir2)
	defer unix.Close(fd2)

	// Close regular fd1 via IORING_OP_CLOSE.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpClose, FD: int32(fd1), UserData: 1})
	// Closing ring fd must return EBADF without closing the ring.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpClose, FD: int32(r.fd), UserData: 2})
	if n, errno := r.enter(2, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("enter(close regular) = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if byUD[1] != 0 || byUD[2] != -int32(unix.EBADF) {
		return fmt.Errorf("regular close results = %v, want {1:0 2:-EBADF}", byUD)
	}
	var tmp [4]byte
	if _, err := unix.Read(fd1, tmp[:]); err != syscall.EBADF {
		return fmt.Errorf("read closed fd1 err = %v, want EBADF", err)
	}

	// Register fd2 in slot 0 and close direct slot 0 (1-based file_index = 1).
	fds := [1]int32{int32(fd2)}
	if _, errno := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1); errno != 0 {
		return fmt.Errorf("REGISTER_FILES: %v", errno)
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpClose, FD: 0, SpliceFD: 1, UserData: 3})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(close direct) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != 0 {
		return fmt.Errorf("close direct cqe = %+v, err=%v", cqes, err)
	}

	// Second direct close on the now-empty slot returns EBADF.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpClose, FD: 0, SpliceFD: 1, UserData: 4})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(second close direct) = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil || cqes[0].Res != -int32(unix.EBADF) {
		return fmt.Errorf("second close direct cqe = %+v, want -EBADF", cqes)
	}
	return nil
}

func testRsrcTagsFiles() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	const (
		tag1 = uint64(0x7a61_0001)
		tag2 = uint64(0x7a61_0002)
	)
	fds := [1]int32{int32(pipeFDs[0])}
	tags := [1]uint64{tag1}
	reg := ioUringRsrcRegister{
		Nr:   1,
		Data: uint64(uintptr(unsafe.Pointer(&fds[0]))),
		Tags: uint64(uintptr(unsafe.Pointer(&tags[0]))),
	}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2(tags): %v", errno)
	}

	// Arm a fixed read on slot 0 while the pipe is empty.
	buf := make([]byte, 16)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 500,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed read = (%d, %v)", n, errno)
	}

	// Replace slot 0 with tag2 while the read holds tag1's resource node.
	newFDs := [1]int32{int32(pipeFDs[0])}
	newTags := [1]uint64{tag2}
	up2 := ioUringRsrcUpdate2{
		Offset: 0,
		Data:   uint64(uintptr(unsafe.Pointer(&newFDs[0]))),
		Tags:   uint64(uintptr(unsafe.Pointer(&newTags[0]))),
		Nr:     1,
	}
	if n, errno := r.register(ioRingRegisterFilesUpdate2, unsafe.Pointer(&up2), uint32(unsafe.Sizeof(up2))); errno != 0 || n != 1 {
		return fmt.Errorf("REGISTER_FILES_UPDATE2 = (%d, %v), want (1, 0)", n, errno)
	}

	// tag1 must not post while the read is still in flight.
	if r.cqTail() != r.cqHead() {
		return fmt.Errorf("tag1 CQE posted prematurely while read is in flight")
	}

	// Complete the armed read; both the read CQE and tag1 CQE must arrive.
	if _, err := unix.Write(pipeFDs[1], []byte("tag-data")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if byUD[500] != 8 || string(buf[:8]) != "tag-data" {
		return fmt.Errorf("armed read = (%d, %q), want (8, tag-data)", byUD[500], string(buf[:max(0, byUD[500])]))
	}
	if res, ok := byUD[tag1]; !ok || res != 0 {
		return fmt.Errorf("missing or bad tag1 CQE: %+v", cqes)
	}

	// Unregistering posts tag2 immediately because no request holds it.
	if _, errno := r.register(ioRingUnregisterFiles, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_FILES: %v", errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].UserData != tag2 || cqes[0].Res != 0 || cqes[0].Flags != 0 {
		return fmt.Errorf("tag2 CQE = %+v, want {UserData:%#x Res:0 Flags:0}", cqes[0], tag2)
	}
	return nil
}
