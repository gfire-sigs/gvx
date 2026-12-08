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
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and layouts for path and xattr opcodes
// (include/uapi/linux/io_uring.h, openat2.h, xattr.h).
const (
	ioRingFeatLinkedFile = 1 << 12

	ioRingOpOpenat    = 18
	ioRingOpStatx     = 21
	ioRingOpOpenat2   = 28
	ioRingOpRenameat  = 35
	ioRingOpUnlinkat  = 36
	ioRingOpMkdirat   = 37
	ioRingOpSymlinkat = 38
	ioRingOpLinkat    = 39
	ioRingOpFsetxattr = 41
	ioRingOpSetxattr  = 42
	ioRingOpFgetxattr = 43
	ioRingOpGetxattr  = 44

	uapiResolveNoSymlinks = 0x04
	uapiResolveBeneath    = 0x08
	uapiResolveInRoot     = 0x10
	uapiResolveCached     = 0x20

	uapiXattrCreate  = 1
	uapiXattrReplace = 2
)

type uapiOpenHow struct {
	Flags   uint64
	Mode    uint64
	Resolve uint64
}

func init() {
	registerSubtest("path", "openat", testPathOpenat)
	registerSubtest("path", "openat2-resolve-beneath", testPathOpenat2ResolveBeneath)
	registerSubtest("path", "openat-direct-linked-read", testPathOpenatDirectLinkedRead)
	registerSubtest("path", "statx", testPathStatx)
	registerSubtest("path", "renameat", testPathRenameat)
	registerSubtest("path", "unlinkat", testPathUnlinkat)
	registerSubtest("path", "mkdirat", testPathMkdirat)
	registerSubtest("path", "symlinkat", testPathSymlinkat)
	registerSubtest("path", "linkat", testPathLinkat)
	registerSubtest("path", "xattr", testPathXattr)
	registerSubtest("path", "path-personality", testPathPersonality)
	registerSubtest("path", "path-sharer-cwd-root", testPathSharerCwdRoot)
	registerSubtest("path", "path-cancel-close-sqpoll", testPathCancelCloseSQPoll)
}

func pathBaseDir(prefix string) (string, func(), error) {
	root := os.Getenv("GVX_IOURING_PATH_ROOT")
	dir, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", nil, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

func cstrBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

func pathSubmitOne(r *probeRing, sqe ioUringSQE) (ioUringCQE, error) {
	r.pushSQE(sqe)
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return ioUringCQE{}, fmt.Errorf("enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
	if err != nil {
		return ioUringCQE{}, err
	}
	return cqes[0], nil
}

func registerSparseFileTable(r *probeRing, nr uint32) error {
	reg := ioUringRsrcRegister{
		Nr:    nr,
		Flags: ioRingRsrcRegisterSparse,
	}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2 sparse(%d): %v", nr, errno)
	}
	return nil
}

func testPathOpenat() error {
	dir, cleanup, err := pathBaseDir("iouring-openat-")
	if err != nil {
		return err
	}
	defer cleanup()

	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.Features&ioRingFeatLinkedFile == 0 {
		return fmt.Errorf("Features = %#x, missing IORING_FEAT_LINKED_FILE", r.params.Features)
	}

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	name := cstrBytes("hello.txt")
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o640,
		OpFlags:  unix.O_CREAT | unix.O_RDWR | unix.O_EXCL | unix.O_CLOEXEC,
		UserData: 1,
	})
	if err != nil || cqe.Res < 0 {
		return fmt.Errorf("OPENAT create = (%+v, %v)", cqe, err)
	}
	fd := int(cqe.Res)
	defer unix.Close(fd)

	// Confirm O_CLOEXEC was applied.
	fdFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		return fmt.Errorf("F_GETFD = (%#x, %v), want FD_CLOEXEC", fdFlags, err)
	}
	if _, err := unix.Write(fd, []byte("openat-ok")); err != nil {
		return err
	}

	// Duplicate O_EXCL fails with EEXIST.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o640,
		OpFlags:  unix.O_CREAT | unix.O_EXCL | unix.O_RDWR,
		UserData: 2,
	})
	if err != nil || cqe.Res != -int32(unix.EEXIST) {
		return fmt.Errorf("OPENAT O_EXCL duplicate = (%+v, %v), want -EEXIST", cqe, err)
	}

	// Missing file fails with ENOENT.
	missing := cstrBytes("missing.txt")
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&missing[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 3,
	})
	if err != nil || cqe.Res != -int32(unix.ENOENT) {
		return fmt.Errorf("OPENAT missing = (%+v, %v), want -ENOENT", cqe, err)
	}

	// Direct descriptor with O_CLOEXEC returns EINVAL.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		OpFlags:  unix.O_RDONLY | unix.O_CLOEXEC,
		SpliceFD: 1,
		UserData: 4,
	})
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("OPENAT direct O_CLOEXEC = (%+v, %v), want -EINVAL", cqe, err)
	}
	return nil
}

func testPathOpenat2ResolveBeneath() error {
	dir, cleanup, err := pathBaseDir("iouring-openat2-")
	if err != nil {
		return err
	}
	defer cleanup()

	subDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "outside.txt"), []byte("out"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(subDir, "inside.txt"), []byte("in-data"), 0o644); err != nil {
		return err
	}

	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	subFD, err := unix.Open(subDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(subFD)

	// RESOLVE_BENEATH allows inside.txt.
	inside := cstrBytes("inside.txt")
	how := uapiOpenHow{Flags: unix.O_RDONLY, Resolve: uapiResolveBeneath}
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat2,
		FD:       int32(subFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&inside[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&how))),
		Len:      uint32(unsafe.Sizeof(how)),
		UserData: 1,
	})
	if err != nil || cqe.Res < 0 {
		return fmt.Errorf("OPENAT2 RESOLVE_BENEATH inside = (%+v, %v)", cqe, err)
	}
	_ = unix.Close(int(cqe.Res))

	// RESOLVE_BENEATH rejects "../outside.txt" with EXDEV.
	escape := cstrBytes("../outside.txt")
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat2,
		FD:       int32(subFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&escape[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&how))),
		Len:      uint32(unsafe.Sizeof(how)),
		UserData: 2,
	})
	if err != nil || cqe.Res != -int32(unix.EXDEV) {
		return fmt.Errorf("OPENAT2 RESOLVE_BENEATH escape = (%+v, %v), want -EXDEV", cqe, err)
	}

	// RESOLVE_IN_ROOT re-roots "/inside.txt" inside subFD and accepts RESOLVE_CACHED.
	inRoot := cstrBytes("/inside.txt")
	howRoot := uapiOpenHow{Flags: unix.O_RDONLY, Resolve: uapiResolveInRoot | uapiResolveCached}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat2,
		FD:       int32(subFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&inRoot[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&howRoot))),
		Len:      uint32(unsafe.Sizeof(howRoot)),
		UserData: 3,
	})
	if err != nil || cqe.Res < 0 {
		return fmt.Errorf("OPENAT2 RESOLVE_IN_ROOT = (%+v, %v)", cqe, err)
	}
	_ = unix.Close(int(cqe.Res))

	// RESOLVE_CACHED with O_CREAT returns EAGAIN.
	howBadCached := uapiOpenHow{Flags: unix.O_CREAT | unix.O_RDWR, Mode: 0o600, Resolve: uapiResolveCached}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat2,
		FD:       int32(subFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&inside[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&howBadCached))),
		Len:      uint32(unsafe.Sizeof(howBadCached)),
		UserData: 4,
	})
	if err != nil || cqe.Res != -int32(unix.EAGAIN) {
		return fmt.Errorf("OPENAT2 RESOLVE_CACHED|O_CREAT = (%+v, %v), want -EAGAIN", cqe, err)
	}
	return nil
}

func testPathOpenatDirectLinkedRead() error {
	dir, cleanup, err := pathBaseDir("iouring-linked-")
	if err != nil {
		return err
	}
	defer cleanup()

	want := []byte("direct-open-linked-read-close-payload")
	filePath := filepath.Join(dir, "data.txt")
	if err := os.WriteFile(filePath, want, 0o644); err != nil {
		return err
	}

	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if err := registerSparseFileTable(r, 4); err != nil {
		return err
	}

	// Chain: OPENAT (direct slot 0), linked READ (FIXED_FILE fd=0), linked CLOSE (direct slot 0).
	cpath := cstrBytes(filePath)
	readBuf := make([]byte, len(want))
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		Flags:    ioSQEIOLink,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDONLY,
		SpliceFD: 1, // direct slot 0
		UserData: 101,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		Off:      0,
		UserData: 102,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: 1, // direct slot 0
		UserData: 103,
	})

	if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
		return fmt.Errorf("linked chain enter = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 3)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 101 || cqes[0].Res != 0 {
		return fmt.Errorf("openat direct cqe = %+v", cqes[0])
	}
	if cqes[1].UserData != 102 || cqes[1].Res != int32(len(want)) {
		return fmt.Errorf("linked read cqe = %+v", cqes[1])
	}
	if cqes[2].UserData != 103 || cqes[2].Res != 0 {
		return fmt.Errorf("linked close cqe = %+v", cqes[2])
	}
	if !bytes.Equal(readBuf, want) {
		return fmt.Errorf("linked read = %q, want %q", readBuf, want)
	}

	// Verify IORING_FILE_INDEX_ALLOC returns a slot index and IOSQE_CQE_SKIP_SUCCESS suppresses intermediate CQEs.
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDONLY,
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		UserData: 201,
	})
	if err != nil || cqe.Res < 0 || cqe.Res >= 4 {
		return fmt.Errorf("OPENAT IORING_FILE_INDEX_ALLOC = (%+v, %v)", cqe, err)
	}
	allocSlot := cqe.Res

	clear(readBuf)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink | ioSQECQESkipSuccess,
		FD:       allocSlot,
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		Off:      0,
		UserData: 202,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: allocSlot + 1,
		UserData: 203,
	})
	if n, errno := r.enter(2, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("skip chain enter = (%d, %v)", n, errno)
	}
	cqes, err = probeWaitCQE(r, 1)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 203 || cqes[0].Res != 0 {
		return fmt.Errorf("skip chain final cqe = %+v, want {203 0}", cqes[0])
	}
	if !bytes.Equal(readBuf, want) {
		return fmt.Errorf("alloc slot read = %q, want %q", readBuf, want)
	}
	return nil
}

func testPathStatx() error {
	dir, cleanup, err := pathBaseDir("iouring-statx-")
	if err != nil {
		return err
	}
	defer cleanup()

	filePath := filepath.Join(dir, "s.dat")
	if err := os.WriteFile(filePath, []byte("0123456789abcdef"), 0o640); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	name := cstrBytes("s.dat")
	var st unix.Statx_t
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("STATX = (%+v, %v)", cqe, err)
	}
	if st.Size != 16 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("STATX size=%d mode=%#o, want 16 S_IFREG", st.Size, st.Mode)
	}

	// AT_EMPTY_PATH on open file descriptor.
	fFD, err := unix.Open(filePath, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fFD)
	empty := cstrBytes("")
	var st2 unix.Statx_t
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       int32(fFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&empty[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st2))),
		Len:      unix.STATX_BASIC_STATS,
		OpFlags:  unix.AT_EMPTY_PATH,
		UserData: 2,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("STATX AT_EMPTY_PATH = (%+v, %v)", cqe, err)
	}
	if st2.Ino != st.Ino || st2.Size != 16 {
		return fmt.Errorf("STATX AT_EMPTY_PATH ino=%d size=%d, want %d 16", st2.Ino, st2.Size, st.Ino)
	}
	return nil
}

func testPathRenameat() error {
	dir, cleanup, err := pathBaseDir("iouring-rename-")
	if err != nil {
		return err
	}
	defer cleanup()

	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("alpha"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("beta"), 0o644); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	a := cstrBytes("a.txt")
	b := cstrBytes("b.txt")
	c := cstrBytes("c.txt")

	// RENAME_NOREPLACE onto existing b.txt fails with EEXIST.
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&a[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&b[0]))),
		OpFlags:  unix.RENAME_NOREPLACE,
		UserData: 1,
	})
	if err != nil || cqe.Res != -int32(unix.EEXIST) {
		return fmt.Errorf("RENAMEAT NOREPLACE = (%+v, %v), want -EEXIST", cqe, err)
	}

	// RENAME_EXCHANGE swaps a.txt and b.txt.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&a[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&b[0]))),
		OpFlags:  unix.RENAME_EXCHANGE,
		UserData: 2,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("RENAMEAT EXCHANGE = (%+v, %v)", cqe, err)
	}
	gotA, err := os.ReadFile(filepath.Join(dir, "a.txt"))
	if err != nil || string(gotA) != "beta" {
		return fmt.Errorf("a.txt after exchange = (%q, %v), want beta", gotA, err)
	}

	// Basic rename from b.txt to c.txt.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&b[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&c[0]))),
		UserData: 3,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("RENAMEAT = (%+v, %v)", cqe, err)
	}
	gotC, err := os.ReadFile(filepath.Join(dir, "c.txt"))
	if err != nil || string(gotC) != "alpha" {
		return fmt.Errorf("c.txt after rename = (%q, %v), want alpha", gotC, err)
	}
	return nil
}

func testPathUnlinkat() error {
	dir, cleanup, err := pathBaseDir("iouring-unlink-")
	if err != nil {
		return err
	}
	defer cleanup()

	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0o755); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	fName := cstrBytes("f.txt")
	dName := cstrBytes("empty")

	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpUnlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&fName[0]))),
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("UNLINKAT file = (%+v, %v)", cqe, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "f.txt")); !os.IsNotExist(err) {
		return fmt.Errorf("f.txt still exists after UNLINKAT")
	}

	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpUnlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&dName[0]))),
		OpFlags:  unix.AT_REMOVEDIR,
		UserData: 2,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("UNLINKAT AT_REMOVEDIR = (%+v, %v)", cqe, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "empty")); !os.IsNotExist(err) {
		return fmt.Errorf("empty dir still exists after UNLINKAT AT_REMOVEDIR")
	}
	return nil
}

func testPathMkdirat() error {
	dir, cleanup, err := pathBaseDir("iouring-mkdir-")
	if err != nil {
		return err
	}
	defer cleanup()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	name := cstrBytes("created-dir")
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpMkdirat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o750,
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("MKDIRAT = (%+v, %v)", cqe, err)
	}
	info, err := os.Stat(filepath.Join(dir, "created-dir"))
	if err != nil || !info.IsDir() {
		return fmt.Errorf("stat created-dir = (%v, %v), want dir", info, err)
	}

	// Duplicate MKDIRAT returns EEXIST.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpMkdirat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o750,
		UserData: 2,
	})
	if err != nil || cqe.Res != -int32(unix.EEXIST) {
		return fmt.Errorf("duplicate MKDIRAT = (%+v, %v), want -EEXIST", cqe, err)
	}
	return nil
}

func testPathSymlinkat() error {
	dir, cleanup, err := pathBaseDir("iouring-symlink-")
	if err != nil {
		return err
	}
	defer cleanup()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	target := cstrBytes("target-name")
	link := cstrBytes("link-name")
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpSymlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&target[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&link[0]))),
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("SYMLINKAT = (%+v, %v)", cqe, err)
	}
	got, err := os.Readlink(filepath.Join(dir, "link-name"))
	if err != nil || got != "target-name" {
		return fmt.Errorf("readlink = (%q, %v), want target-name", got, err)
	}
	return nil
}

func testPathLinkat() error {
	dir, cleanup, err := pathBaseDir("iouring-link-")
	if err != nil {
		return err
	}
	defer cleanup()

	origPath := filepath.Join(dir, "orig.txt")
	if err := os.WriteFile(origPath, []byte("hardlink-content"), 0o644); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	oldName := cstrBytes("orig.txt")
	newName := cstrBytes("hard.txt")
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpLinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&oldName[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&newName[0]))),
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("LINKAT = (%+v, %v)", cqe, err)
	}

	var st1, st2 unix.Stat_t
	if err := unix.Stat(origPath, &st1); err != nil {
		return err
	}
	if err := unix.Stat(filepath.Join(dir, "hard.txt"), &st2); err != nil {
		return err
	}
	if st1.Ino != st2.Ino || st2.Nlink < 2 {
		return fmt.Errorf("hardlink stat mismatch: ino=(%d,%d) nlink=%d", st1.Ino, st2.Ino, st2.Nlink)
	}
	return nil
}

func testPathXattr() error {
	dir, cleanup, err := pathBaseDir("iouring-xattr-")
	if err != nil {
		return err
	}
	defer cleanup()

	filePath := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(filePath, []byte("xattr-file"), 0o644); err != nil {
		return err
	}

	r, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	cpath := cstrBytes(filePath)
	cname := cstrBytes("user.gvxtest")
	val := []byte("value-one")
	out := make([]byte, 64)

	// SETXATTR with XATTR_CREATE.
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpSetxattr,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&val[0]))),
		Addr3:    uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		Len:      uint32(len(val)),
		OpFlags:  uapiXattrCreate,
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("SETXATTR CREATE = (%+v, %v)", cqe, err)
	}

	// Duplicate XATTR_CREATE returns EEXIST.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpSetxattr,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&val[0]))),
		Addr3:    uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		Len:      uint32(len(val)),
		OpFlags:  uapiXattrCreate,
		UserData: 2,
	})
	if err != nil || cqe.Res != -int32(unix.EEXIST) {
		return fmt.Errorf("SETXATTR duplicate CREATE = (%+v, %v), want -EEXIST", cqe, err)
	}

	// GETXATTR size query (len=0) and full read.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpGetxattr,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      0,
		Addr3:    uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		Len:      0,
		UserData: 3,
	})
	if err != nil || cqe.Res != int32(len(val)) {
		return fmt.Errorf("GETXATTR size query = (%+v, %v), want %d", cqe, err, len(val))
	}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpGetxattr,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&out[0]))),
		Addr3:    uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		Len:      uint32(len(out)),
		UserData: 4,
	})
	if err != nil || cqe.Res != int32(len(val)) || !bytes.Equal(out[:cqe.Res], val) {
		return fmt.Errorf("GETXATTR = (%+v, %q, %v), want %q", cqe, out[:max(0, int(cqe.Res))], err, val)
	}

	// Linux v6.12 io_uring/xattr.c rejects IOSQE_FIXED_FILE on FSETXATTR and
	// FGETXATTR with -EBADF; regular descriptors succeed with XATTR_REPLACE.
	if err := registerSparseFileTable(r, 2); err != nil {
		return err
	}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDWR,
		SpliceFD: 1, // direct slot 0
		UserData: 5,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("OPENAT direct for fxattr = (%+v, %v)", cqe, err)
	}

	val2 := []byte("replaced-via-fd")
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpFsetxattr,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&val2[0]))),
		Len:      uint32(len(val2)),
		OpFlags:  uapiXattrReplace,
		UserData: 6,
	})
	if err != nil || cqe.Res != -int32(unix.EBADF) {
		return fmt.Errorf("FSETXATTR fixed REPLACE = (%+v, %v), want -EBADF", cqe, err)
	}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpFgetxattr,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&out[0]))),
		Len:      uint32(len(out)),
		UserData: 7,
	})
	if err != nil || cqe.Res != -int32(unix.EBADF) {
		return fmt.Errorf("FGETXATTR fixed = (%+v, %v), want -EBADF", cqe, err)
	}

	regFD, err := unix.Open(filePath, unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open for fxattr: %w", err)
	}
	defer unix.Close(regFD)
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpFsetxattr,
		FD:       int32(regFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&val2[0]))),
		Len:      uint32(len(val2)),
		OpFlags:  uapiXattrReplace,
		UserData: 8,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("FSETXATTR REPLACE = (%+v, %v)", cqe, err)
	}
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpFgetxattr,
		FD:       int32(regFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&cname[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&out[0]))),
		Len:      uint32(len(out)),
		UserData: 9,
	})
	if err != nil || cqe.Res != int32(len(val2)) || !bytes.Equal(out[:cqe.Res], val2) {
		return fmt.Errorf("FGETXATTR = (%+v, %q, %v), want %q", cqe, out[:max(0, int(cqe.Res))], err, val2)
	}
	return nil
}

func testPathPersonality() error {
	dir, cleanup, err := pathBaseDir("iouring-path-pers-")
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := exec.Command("/proc/self/exe", "path-personality-child", dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("path-personality-child failed: %v\n%s", err, string(out))
	}
	return nil
}

func runPathPersonalityChild(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("missing dir arg")
	}
	dir := args[0]
	secretDir := filepath.Join(dir, "secret")
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		return err
	}
	secretFile := filepath.Join(secretDir, "f.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Register root personality first, then drop privileges to nobody and register unpriv personality.
	persRoot, errno := r.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persRoot < 1 {
		return fmt.Errorf("REGISTER_PERSONALITY(root) = (%d, %v)", persRoot, errno)
	}
	if err := unix.Setresgid(65534, 65534, 65534); err != nil {
		return err
	}
	if err := unix.Setresuid(65534, 65534, 65534); err != nil {
		return err
	}
	persUnpriv, errno := r.register(ioRingRegisterPersonality, nil, 0)
	if errno != 0 || persUnpriv < 1 {
		return fmt.Errorf("REGISTER_PERSONALITY(unpriv) = (%d, %v)", persUnpriv, errno)
	}

	cpath := cstrBytes(secretFile)
	// Unprivileged personality is denied with EACCES.
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:      ioRingOpOpenat,
		FD:          unix.AT_FDCWD,
		Addr:        uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:     unix.O_RDONLY,
		Personality: uint16(persUnpriv),
		UserData:    1,
	})
	if err != nil || cqe.Res != -int32(unix.EACCES) {
		return fmt.Errorf("OPENAT(unpriv pers) = (%+v, %v), want -EACCES", cqe, err)
	}

	// Root personality succeeds even after the child dropped privileges.
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:      ioRingOpOpenat,
		FD:          unix.AT_FDCWD,
		Addr:        uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:     unix.O_RDONLY,
		Personality: uint16(persRoot),
		UserData:    2,
	})
	if err != nil || cqe.Res < 0 {
		return fmt.Errorf("OPENAT(root pers) = (%+v, %v)", cqe, err)
	}
	_ = unix.Close(int(cqe.Res))
	return nil
}

func testPathSharerCwdRoot() error {
	dir, cleanup, err := pathBaseDir("iouring-sharer-")
	if err != nil {
		return err
	}
	defer cleanup()

	dirA := filepath.Join(dir, "dirA")
	dirB := filepath.Join(dir, "dirB")
	if err := os.Mkdir(dirA, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dirB, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dirA, "item.txt"), []byte("AAA"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dirB, "item.txt"), []byte("BBBBBBB"), 0o644); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Change parent's cwd to dirA while child uses dirB on the same shared ring.
	origWD, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := unix.Chdir(dirA); err != nil {
		return err
	}
	defer func() { _ = unix.Chdir(origWD) }()

	dupFD, err := unix.Dup(r.fd)
	if err != nil {
		return err
	}
	ringFile := os.NewFile(uintptr(dupFD), "io_uring")
	defer ringFile.Close()

	paramBytes := unsafe.Slice((*byte)(unsafe.Pointer(&r.params)), unsafe.Sizeof(r.params))
	cmd := exec.Command("/proc/self/exe", "path-sharer-child", "3", dirB, dirA, hex.EncodeToString(paramBytes))
	cmd.ExtraFiles = []*os.File{ringFile}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("path-sharer-child failed: %v\n%s", err, string(out))
	}
	return nil
}

func runPathSharerChild(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("missing args")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	dirB := args[1]
	dirA := args[2]
	rawParams, err := hex.DecodeString(args[3])
	if err != nil {
		return err
	}
	var params ioUringParams
	if len(rawParams) != int(unsafe.Sizeof(params)) {
		return fmt.Errorf("params len = %d, want %d", len(rawParams), unsafe.Sizeof(params))
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params)), rawParams)

	ringSize := max(ringRegionSizeSQ(&params), ringRegionSizeCQ(&params))
	ringMem, err := unix.Mmap(ringFD, ioRingOffSQRing, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("child mmap ring: %w", err)
	}
	defer unix.Munmap(ringMem)
	sqesSize := int(params.SQEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	sqesMem, err := unix.Mmap(ringFD, ioRingOffSQEs, sqesSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("child mmap sqes: %w", err)
	}
	defer unix.Munmap(sqesMem)
	r := &probeRing{fd: ringFD, params: params, sqMem: ringMem, cqMem: ringMem, sqesMem: sqesMem, singleMMap: true}

	// Change child cwd to dirB and verify relative STATX sees dirB/item.txt (7 bytes), not dirA/item.txt (3 bytes).
	if err := unix.Chdir(dirB); err != nil {
		return fmt.Errorf("chdir(%s): %w", dirB, err)
	}
	rel := cstrBytes("item.txt")
	var st unix.Statx_t
	cqe, err := pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&rel[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 1,
	})
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("child relative STATX = (%+v, %v)", cqe, err)
	}
	if st.Size != 7 {
		return fmt.Errorf("child relative STATX size = %d, want 7 (dirB)", st.Size)
	}

	// Chroot child to dirB and verify absolute "/item.txt" resolves under dirB while parent dirA path is invisible.
	if err := unix.Chroot(dirB); err != nil {
		return fmt.Errorf("chroot(%s): %w", dirB, err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir(/): %w", err)
	}
	absItem := cstrBytes("/item.txt")
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&absItem[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 2,
	})
	if err != nil || cqe.Res < 0 {
		return fmt.Errorf("child chroot OPENAT(/item.txt) = (%+v, %v)", cqe, err)
	}
	_ = unix.Close(int(cqe.Res))

	outside := cstrBytes(filepath.Join(dirA, "item.txt"))
	cqe, err = pathSubmitOne(r, ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&outside[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 3,
	})
	if err != nil || cqe.Res != -int32(unix.ENOENT) {
		return fmt.Errorf("child chroot STATX(outside) = (%+v, %v), want -ENOENT", cqe, err)
	}
	return nil
}

func testPathCancelCloseSQPoll() error {
	dir, cleanup, err := pathBaseDir("iouring-sqpoll-path-")
	if err != nil {
		return err
	}
	defer cleanup()

	// 1. Cancel a blocked FIFO OPENAT worker.
	fifoPath := filepath.Join(dir, "block.fifo")
	if err := unix.Mkfifo(fifoPath, 0o666); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	cfifo := cstrBytes(fifoPath)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cfifo[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 501,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		r.Close()
		return fmt.Errorf("submit blocking FIFO open = (%d, %v)", n, errno)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAsyncCancel,
		Addr:     501,
		UserData: 502,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		r.Close()
		return fmt.Errorf("cancel blocking FIFO open = (%d, %v)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 2)
	if err != nil {
		r.Close()
		return err
	}
	for _, cqe := range cqes {
		switch cqe.UserData {
		case 501:
			if cqe.Res != -int32(unix.EINTR) && cqe.Res != -int32(unix.ECANCELED) {
				r.Close()
				return fmt.Errorf("cancelled FIFO open res = %d", cqe.Res)
			}
		case 502:
			if cqe.Res != 0 && cqe.Res != -int32(unix.EALREADY) {
				r.Close()
				return fmt.Errorf("cancel res = %d", cqe.Res)
			}
		}
	}

	// 2. Submit another blocking FIFO OPENAT and close the ring while the worker runs.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cfifo[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 503,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		r.Close()
		return fmt.Errorf("submit second FIFO open = (%d, %v)", n, errno)
	}
	r.Close()

	// 3. SQPOLL submit of linked OPENAT (direct), READ, and CLOSE.
	want := []byte("sqpoll-probe-path")
	filePath := filepath.Join(dir, "sqp.txt")
	if err := os.WriteFile(filePath, want, 0o644); err != nil {
		return err
	}
	sqp, _, err := openRing(16, ioRingSetupSQPoll|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer sqp.Close()

	if err := registerSparseFileTable(sqp, 2); err != nil {
		return err
	}
	cpath := cstrBytes(filePath)
	readBuf := make([]byte, len(want))
	sqp.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		Flags:    ioSQEIOLink,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDONLY,
		SpliceFD: 1,
		UserData: 601,
	})
	sqp.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		Off:      0,
		UserData: 602,
	})
	sqp.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: 1,
		UserData: 603,
	})
	if _, errno := sqp.enter(0, 3, ioRingEnterSQWakeup|ioRingEnterGetEvents, nil, 0); errno != 0 {
		return fmt.Errorf("SQPOLL enter: %v", errno)
	}
	cqes, err = probeWaitCQE(sqp, 3)
	if err != nil {
		return err
	}
	if cqes[0].Res != 0 || cqes[1].Res != int32(len(want)) || cqes[2].Res != 0 {
		return fmt.Errorf("SQPOLL chain cqes = %+v", cqes)
	}
	if !bytes.Equal(readBuf, want) {
		return fmt.Errorf("SQPOLL read = %q, want %q", readBuf, want)
	}
	return nil
}
