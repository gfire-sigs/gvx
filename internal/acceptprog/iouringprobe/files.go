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
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"bytes"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for fixed files
// (include/uapi/linux/io_uring.h).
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

func probeWaitCQE(r *probeRing, want uint32) ([]ioUringCQE, error) {
	head := r.cqHead()
	if r.cqTail()-head < want {
		if errno := waitCQETimeout(r, want, 5*time.Second); errno != 0 {
			return nil, fmt.Errorf("enter wait(%d): %w", want, errno)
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

var filesSubtests = []subtest{
	{"files-register", testFilesRegister},
	{"files-update", testFilesUpdate},
	{"files-sparse-alloc", testFilesSparseAlloc},
	{"file-alloc-range", testFileAllocRange},
	{"fixed-file-read", testFixedFileRead},
	{"fixed-fd-install", testFixedFDInstall},
	{"close-direct", testCloseDirect},
	{"rsrc-tags-files", testRsrcTagsFiles},
}

// submitBatch submits sqes, waits for one CQE for each, and returns the results
// by user data.
func submitBatch(r *probeRing, step string, sqes ...ioUringSQE) (map[uint64]int32, error) {
	for _, sqe := range sqes {
		r.pushSQE(sqe)
	}
	nr := uint32(len(sqes))
	if n, errno := r.enter(nr, nr, ioRingEnterGetEvents, nil, 0); errno != 0 || n != len(sqes) {
		return nil, fmt.Errorf("%s: enter(%d) = (%d, %w)", step, nr, n, errno)
	}
	cqes, err := probeWaitCQE(r, nr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", step, err)
	}
	byUD := make(map[uint64]int32, len(cqes))
	for _, cqe := range cqes {
		byUD[cqe.UserData] = cqe.Res
	}
	return byUD, nil
}

// expectRegister calls io_uring_register and reports an errno other than want.
func expectRegister(r *probeRing, step string, op uint32, arg unsafe.Pointer, nrArgs uint32, want syscall.Errno) error {
	if _, errno := r.register(op, arg, nrArgs); errno != want {
		return fmt.Errorf("%s: want errno %d, got: %w", step, int(want), errno)
	}
	return nil
}

// fixedRead returns a READ of slot into buf.
func fixedRead(slot int32, buf []byte, userData uint64) ioUringSQE {
	return ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       slot,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: userData,
	}
}

// fixedReadIs reads slot and reports content other than want.
func fixedReadIs(r *probeRing, slot int32, want string) error {
	buf := make([]byte, 64)
	step := fmt.Sprintf("fixed read of slot %d", slot)
	if err := expectRes(r, step, fixedRead(slot, buf, 1), int32(len(want))); err != nil {
		return err
	}
	if got := string(buf[:len(want)]); got != want {
		return fmt.Errorf("%s = %q, want %q", step, got, want)
	}
	return nil
}

// fixedReadFails reads the empty slot and expects EBADF.
func fixedReadFails(r *probeRing, slot int32) error {
	return expectRes(r, fmt.Sprintf("fixed read of empty slot %d", slot), fixedRead(slot, make([]byte, 16), 1), -int32(unix.EBADF))
}

// filesUpdate runs IORING_OP_FILES_UPDATE on fds and expects the result want.
func filesUpdate(r *probeRing, step string, off uint64, fds []int32, want int32) error {
	err := expectRes(r, step, ioUringSQE{
		Opcode:   ioRingOpFilesUpdate,
		FD:       -1,
		Off:      off,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		Len:      uint32(len(fds)),
		UserData: 1,
	}, want)
	runtime.KeepAlive(fds)
	return err
}

func testFilesRegister() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if err := expectRegister(r, "UNREGISTER_FILES without table", ioRingUnregisterFiles, nil, 0, unix.ENXIO); err != nil {
		return err
	}
	ringFD := [1]int32{int32(r.fd)}
	if err := expectRegister(r, "REGISTER_FILES(ring fd)", ioRingRegisterFiles, unsafe.Pointer(&ringFD[0]), 1, unix.EBADF); err != nil {
		return err
	}

	fd, dir, err := probeTempFile("iouring-freg-", []byte("fixed-register-ok"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fds := [2]int32{int32(fd), -1}
	err = expectRegister(r, "REGISTER_FILES", ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 2, 0)
	if err == nil {
		err = expectRegister(r, "second REGISTER_FILES", ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 2, unix.EBUSY)
	}
	// Close the regular fd; slot 0 must retain its own file reference.
	if err := errors.Join(err, unix.Close(fd)); err != nil {
		return err
	}
	if err := fixedReadIs(r, 0, "fixed-register-ok"); err != nil {
		return err
	}
	if err := fixedReadFails(r, 1); err != nil {
		return err
	}

	if err := expectRegister(r, "UNREGISTER_FILES", ioRingUnregisterFiles, nil, 0, 0); err != nil {
		return err
	}
	if err := expectRegister(r, "second UNREGISTER_FILES", ioRingUnregisterFiles, nil, 0, unix.ENXIO); err != nil {
		return err
	}
	return nil
}

func testFilesUpdate() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	if err := expectRegister(r, "REGISTER_FILES", ioRingRegisterFiles, unsafe.Pointer(&initFDs[0]), 3, 0); err != nil {
		return err
	}

	// Update slot 0 with SKIP and slot 1 with fd2 via REGISTER_FILES_UPDATE.
	updFDs := [2]int32{ioRingRegisterFilesSkip, int32(fd2)}
	up := ioUringFilesUpdate{
		Offset: 0,
		Fds:    uint64(uintptr(unsafe.Pointer(&updFDs[0]))),
	}
	if n, errno := r.register(ioRingRegisterFilesUpdate, unsafe.Pointer(&up), 2); errno != 0 || n != 2 {
		return fmt.Errorf("REGISTER_FILES_UPDATE = (%d, %w), want (2, 0)", n, errno)
	}
	if err := fixedReadIs(r, 0, "alpha"); err != nil {
		return err
	}
	if err := fixedReadIs(r, 1, "bravo"); err != nil {
		return err
	}

	// Remove slot 0 and fill slot 2 via IORING_OP_FILES_UPDATE.
	if err := filesUpdate(r, "FILES_UPDATE", 0, []int32{-1, ioRingRegisterFilesSkip, int32(fd1)}, 3); err != nil {
		return err
	}
	if err := fixedReadFails(r, 0); err != nil {
		return err
	}
	return fixedReadIs(r, 2, "alpha")
}

func testFilesSparseAlloc() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	reg := ioUringRsrcRegister{
		Nr:    2,
		Flags: ioRingRsrcRegisterSparse,
	}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2(SPARSE): %w", errno)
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
	allocFDs := []int32{int32(fd1), int32(fd2)}
	if err := filesUpdate(r, "FILES_UPDATE alloc", ioRingFileIndexAlloc, allocFDs, 2); err != nil {
		return err
	}
	if !slices.Equal(allocFDs, []int32{0, 1}) {
		return fmt.Errorf("allocated slots = %v, want [0 1]", allocFDs)
	}

	// Third allocation must fail with ENFILE because both slots are full.
	return filesUpdate(r, "FILES_UPDATE alloc on a full table", ioRingFileIndexAlloc, []int32{int32(fd1)}, -int32(unix.ENFILE))
}

func testFileAllocRange() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	allocRange := func(step string, off, length uint32, want syscall.Errno) error {
		rng := ioUringFileIndexRange{Off: off, Len: length}
		return expectRegister(r, step, ioRingRegisterFileAllocRange, unsafe.Pointer(&rng), 0, want)
	}
	if err := allocRange("ALLOC_RANGE without table", 0, 2, unix.EINVAL); err != nil {
		return err
	}
	if err := registerSparseFileTable(r, 6); err != nil {
		return err
	}
	if err := allocRange("ALLOC_RANGE overflow", 0xffffffff, 2, unix.EOVERFLOW); err != nil {
		return err
	}
	if err := allocRange("ALLOC_RANGE beyond the table", 4, 3, unix.EINVAL); err != nil {
		return err
	}
	if err := allocRange("ALLOC_RANGE([2,4))", 2, 2, 0); err != nil {
		return err
	}

	fd, dir, err := probeTempFile("iouring-rng-", []byte("range"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(fd)

	fds := []int32{int32(fd), int32(fd)}
	if err := filesUpdate(r, "FILES_UPDATE alloc in range", ioRingFileIndexAlloc, fds, 2); err != nil {
		return err
	}
	if !slices.Equal(fds, []int32{2, 3}) {
		return fmt.Errorf("allocated slots = %v, want [2 3]", fds)
	}

	// Slots 0, 1, 4, 5 are empty, yet another allocation must return ENFILE.
	return filesUpdate(r, "FILES_UPDATE alloc in an exhausted range", ioRingFileIndexAlloc, []int32{int32(fd)}, -int32(unix.ENFILE))
}

func testFixedFileRead() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("REGISTER_FILES: %w", errno)
	}

	if err := fixedRegularIO(r, 0); err != nil {
		return err
	}
	if err := fixedArmedPipeRead(r, 1, pipeFDs[1]); err != nil {
		return err
	}
	return fixedSocketWrite(r, 2, socks[1])
}

// fixedRegularIO writes, syncs, and reads back a regular file in slot.
func fixedRegularIO(r *probeRing, slot int32) error {
	payload := []byte("hello-fixed-io")
	if err := expectRes(r, "fixed write", ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile,
		FD:       slot,
		Addr:     uint64(uintptr(unsafe.Pointer(&payload[0]))),
		Len:      uint32(len(payload)),
		UserData: 1,
	}, int32(len(payload))); err != nil {
		return err
	}
	if err := expectRes(r, "fixed fsync", ioUringSQE{Opcode: ioRingOpFsync, Flags: ioSQEFixedFile, FD: slot, UserData: 2}, 0); err != nil {
		return err
	}

	partA := make([]byte, 6)
	partB := make([]byte, 8)
	iov := [2]unix.Iovec{
		{Base: &partA[0], Len: uint64(len(partA))},
		{Base: &partB[0], Len: uint64(len(partB))},
	}
	err := expectRes(r, "fixed readv", ioUringSQE{
		Opcode:   ioRingOpReadv,
		Flags:    ioSQEFixedFile,
		FD:       slot,
		Addr:     uint64(uintptr(unsafe.Pointer(&iov[0]))),
		Len:      2,
		UserData: 3,
	}, int32(len(payload)))
	runtime.KeepAlive(&iov)
	if err != nil {
		return err
	}
	if got := string(partA) + string(partB); got != string(payload) {
		return fmt.Errorf("fixed readv = %q, want %q", got, payload)
	}
	return nil
}

// fixedArmedPipeRead submits a read of the empty pipe in slot and then writes to
// its write end wfd.
func fixedArmedPipeRead(r *probeRing, slot int32, wfd int) error {
	buf := make([]byte, 16)
	r.pushSQE(fixedRead(slot, buf, 4))
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("fixed pipe submit = (%d, %w)", n, errno)
	}
	const msg = "pipe-fixed"
	if _, err := unix.Write(wfd, []byte(msg)); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].Res != int32(len(msg)) || string(buf[:len(msg)]) != msg {
		return fmt.Errorf("fixed pipe read = (%+v, %q), want %q", cqes[0], buf, msg)
	}
	return nil
}

// fixedSocketWrite writes to the socket in slot and reads from its peer.
func fixedSocketWrite(r *probeRing, slot int32, peer int) error {
	msg := []byte("sock-ok")
	if err := expectRes(r, "fixed socket write", ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile,
		FD:       slot,
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 5,
	}, int32(len(msg))); err != nil {
		return err
	}
	buf := make([]byte, 16)
	n, err := unix.Read(peer, buf)
	if err != nil {
		return fmt.Errorf("read peer socket: %w", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		return fmt.Errorf("peer socket read = %q, want %q", buf[:n], msg)
	}
	return nil
}

func testFixedFDInstall() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	err = expectRegister(r, "REGISTER_FILES", ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1, 0)
	if err := errors.Join(err, unix.Close(fd)); err != nil {
		return err
	}

	// Missing IOSQE_FIXED_FILE returns EBADF at prep time.
	if err := expectRes(r, "FIXED_FD_INSTALL without IOSQE_FIXED_FILE", ioUringSQE{Opcode: ioRingOpFixedFDInstall, FD: 0, UserData: 1}, -int32(unix.EBADF)); err != nil {
		return err
	}

	// Default install sets FD_CLOEXEC; IORING_FIXED_FD_NO_CLOEXEC clears it.
	for _, tc := range []struct {
		flags   uint32
		cloexec bool
	}{{0, true}, {ioRingFixedFDNoCloexec, false}} {
		if err := installFixedFD(r, tc.flags, tc.cloexec, "installed-file"); err != nil {
			return fmt.Errorf("install flags %#x: %w", tc.flags, err)
		}
	}
	return nil
}

// installFixedFD installs slot 0 as a regular descriptor, and checks its
// FD_CLOEXEC state and its content.
func installFixedFD(r *probeRing, flags uint32, cloexec bool, content string) error {
	fd, err := expectFD(r, "FIXED_FD_INSTALL", ioUringSQE{Opcode: ioRingOpFixedFDInstall, Flags: ioSQEFixedFile, FD: 0, OpFlags: flags, UserData: 2})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := expectCloexec(fd, cloexec); err != nil {
		return err
	}
	buf := make([]byte, 32)
	n, err := unix.Pread(fd, buf, 0)
	if err != nil {
		return fmt.Errorf("pread: %w", err)
	}
	if got := string(buf[:n]); got != content {
		return fmt.Errorf("pread = %q, want %q", got, content)
	}
	return nil
}

func testCloseDirect() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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

	// Closing the ring fd must return EBADF without closing the ring.
	byUD, err := submitBatch(r, "close regular",
		ioUringSQE{Opcode: ioRingOpClose, FD: int32(fd1), UserData: 1},
		ioUringSQE{Opcode: ioRingOpClose, FD: int32(r.fd), UserData: 2})
	if err != nil {
		return err
	}
	if want := map[uint64]int32{1: 0, 2: -int32(unix.EBADF)}; !maps.Equal(byUD, want) {
		return fmt.Errorf("regular close results = %v, want %v", byUD, want)
	}
	var tmp [4]byte
	if n, err := unix.Read(fd1, tmp[:]); err == nil {
		return fmt.Errorf("read of closed fd1 succeeded with %d bytes, want EBADF", n)
	} else if !errors.Is(err, unix.EBADF) {
		return fmt.Errorf("read of closed fd1, want EBADF: %w", err)
	}

	// Register fd2 in slot 0 and close direct slot 0 (1-based file_index = 1).
	fds := [1]int32{int32(fd2)}
	if err := expectRegister(r, "REGISTER_FILES", ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1, 0); err != nil {
		return err
	}
	closeDirect := ioUringSQE{Opcode: ioRingOpClose, FD: 0, SpliceFD: 1, UserData: 3}
	if err := expectRes(r, "close direct", closeDirect, 0); err != nil {
		return err
	}
	return expectRes(r, "second close direct", closeDirect, -int32(unix.EBADF))
}

func testRsrcTagsFiles() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
		return fmt.Errorf("REGISTER_FILES2(tags): %w", errno)
	}

	if err := tagHeldByArmedRead(r, pipeFDs, tag1, tag2); err != nil {
		return err
	}

	// Unregistering posts tag2 immediately because no request holds it.
	if err := expectRegister(r, "UNREGISTER_FILES", ioRingUnregisterFiles, nil, 0, 0); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if want := (ioUringCQE{UserData: tag2}); cqes[0] != want {
		return fmt.Errorf("tag2 CQE = %+v, want %+v", cqes[0], want)
	}
	return nil
}

// tagHeldByArmedRead arms a read of the empty pipe in slot 0 and replaces the
// slot. It verifies that the CQE of oldTag waits until the read completes.
func tagHeldByArmedRead(r *probeRing, pipeFDs [2]int, oldTag, newTag uint64) error {
	buf := make([]byte, 16)
	r.pushSQE(fixedRead(0, buf, 500))
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed read = (%d, %w)", n, errno)
	}

	newFDs := [1]int32{int32(pipeFDs[0])}
	newTags := [1]uint64{newTag}
	up2 := ioUringRsrcUpdate2{
		Offset: 0,
		Data:   uint64(uintptr(unsafe.Pointer(&newFDs[0]))),
		Tags:   uint64(uintptr(unsafe.Pointer(&newTags[0]))),
		Nr:     1,
	}
	n, errno := r.register(ioRingRegisterFilesUpdate2, unsafe.Pointer(&up2), uint32(unsafe.Sizeof(up2)))
	runtime.KeepAlive(&newFDs)
	runtime.KeepAlive(&newTags)
	if errno != 0 || n != 1 {
		return fmt.Errorf("REGISTER_FILES_UPDATE2 = (%d, %w), want (1, 0)", n, errno)
	}
	if r.cqTail() != r.cqHead() {
		return errors.New("CQE of the old tag posted while the read is in flight")
	}

	// Complete the armed read; both the read CQE and the tag CQE must arrive.
	if _, err := unix.Write(pipeFDs[1], []byte("tag-data")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		return err
	}
	byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	if want := map[uint64]int32{500: 8, oldTag: 0}; !maps.Equal(byUD, want) {
		return fmt.Errorf("CQEs = %+v, want results %v", cqes, want)
	}
	if got := string(buf[:8]); got != "tag-data" {
		return fmt.Errorf("armed read = %q, want tag-data", got)
	}
	return nil
}
