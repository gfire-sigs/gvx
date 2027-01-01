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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and layouts for path opcodes
// (include/uapi/linux/io_uring.h, openat2.h).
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

	uapiResolveNoSymlinks = 0x04
	uapiResolveBeneath    = 0x08
	uapiResolveInRoot     = 0x10
	uapiResolveCached     = 0x20
)

type uapiOpenHow struct {
	Flags   uint64
	Mode    uint64
	Resolve uint64
}

var pathSubtests = []subtest{
	{"openat", testPathOpenat},
	{"openat2-resolve-beneath", testPathOpenat2ResolveBeneath},
	{"openat-direct-linked-read", testPathOpenatDirectLinkedRead},
	{"statx", testPathStatx},
	{"renameat", testPathRenameat},
	{"unlinkat", testPathUnlinkat},
	{"mkdirat", testPathMkdirat},
	{"symlinkat", testPathSymlinkat},
	{"linkat", testPathLinkat},
	{"xattr", testPathXattr},
	{"path-personality", testPathPersonality},
	{"path-proc-self", testPathProcSelf},
	{"path-sharer-cwd-root", testPathSharerCwdRoot},
	{"path-cancel-close-sqpoll", testPathCancelCloseSQPoll},
	{"openat-pty", testPathOpenatPTY},
	{"pty-background-read", testPathPTYBackgroundRead},
}

func pathBaseDir(prefix string) (string, func(), error) {
	parent := os.Getenv("GVX_IOURING_PATH_ROOT")
	if parent == "" {
		parent = os.TempDir()
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(root.Name(), prefix)
	if err != nil {
		return "", nil, errors.Join(err, root.Close())
	}
	return dir, func() {
		_ = root.RemoveAll(filepath.Base(dir))
		_ = root.Close()
	}, nil
}

func cstrBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

// expectRes submits sqe, waits for its CQE, and reports a result other than
// want.
func expectRes(r *probeRing, step string, sqe ioUringSQE, want int32) error {
	cqe, err := pathSubmitOne(r, sqe)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqe.Res != want {
		return fmt.Errorf("%s cqe = %+v, want res %d", step, cqe, want)
	}
	return nil
}

// expectFD submits sqe, waits for its CQE, and returns the descriptor in it.
func expectFD(r *probeRing, step string, sqe ioUringSQE) (int, error) {
	cqe, err := pathSubmitOne(r, sqe)
	if err != nil {
		return -1, fmt.Errorf("%s: %w", step, err)
	}
	if cqe.Res < 0 {
		return -1, fmt.Errorf("%s cqe = %+v, want a descriptor", step, cqe)
	}
	return int(cqe.Res), nil
}

// expectContent reports a file at path whose content is not want.
func expectContent(path, want string) error {
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(got) != want {
		return fmt.Errorf("%s = %q, want %q", filepath.Base(path), got, want)
	}
	return nil
}

// expectCloexec reports a descriptor fd whose FD_CLOEXEC state is not want.
func expectCloexec(fd int, want bool) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return fmt.Errorf("F_GETFD: %w", err)
	}
	if got := flags&unix.FD_CLOEXEC != 0; got != want {
		return fmt.Errorf("fd %d FD_CLOEXEC = %v, want %v", fd, got, want)
	}
	return nil
}

func pathSubmitOne(r *probeRing, sqe ioUringSQE) (ioUringCQE, error) {
	r.pushSQE(sqe)
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return ioUringCQE{}, fmt.Errorf("enter = (%d, %w)", n, errno)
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
		return fmt.Errorf("REGISTER_FILES2 sparse(%d): %w", nr, errno)
	}
	return nil
}

func testPathOpenat() error {
	dir, cleanup, err := pathBaseDir("iouring-openat-")
	if err != nil {
		return err
	}
	defer cleanup()

	r, err := openRing(16, ioRingSetupNoSQArray, 0)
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
	fd, err := expectFD(r, "OPENAT create", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o640,
		OpFlags:  unix.O_CREAT | unix.O_RDWR | unix.O_EXCL | unix.O_CLOEXEC,
		UserData: 1,
	})
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	// Confirm O_CLOEXEC was applied.
	if err := expectCloexec(fd, true); err != nil {
		return err
	}
	if _, err := unix.Write(fd, []byte("openat-ok")); err != nil {
		return err
	}

	// Duplicate O_EXCL fails with EEXIST.
	if err := expectRes(r, "OPENAT O_EXCL duplicate", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o640,
		OpFlags:  unix.O_CREAT | unix.O_EXCL | unix.O_RDWR,
		UserData: 2,
	}, -int32(unix.EEXIST)); err != nil {
		return err
	}

	// Missing file fails with ENOENT.
	missing := cstrBytes("missing.txt")
	if err := expectRes(r, "OPENAT missing", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&missing[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 3,
	}, -int32(unix.ENOENT)); err != nil {
		return err
	}

	// Direct descriptor with O_CLOEXEC returns EINVAL.
	return expectRes(r, "OPENAT direct O_CLOEXEC", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		OpFlags:  unix.O_RDONLY | unix.O_CLOEXEC,
		SpliceFD: 1,
		UserData: 4,
	}, -int32(unix.EINVAL))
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
	for path, data := range map[string]string{
		filepath.Join(dir, "outside.txt"):   "out",
		filepath.Join(subDir, "inside.txt"): "in-data",
	} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			return err
		}
	}

	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	subFD, err := unix.Open(subDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(subFD)

	inside := uapiOpenHow{Flags: unix.O_RDONLY, Resolve: uapiResolveBeneath}
	inRoot := uapiOpenHow{Flags: unix.O_RDONLY, Resolve: uapiResolveInRoot | uapiResolveCached}
	create := uapiOpenHow{Flags: unix.O_CREAT | unix.O_RDWR, Mode: 0o600, Resolve: uapiResolveCached}
	for _, tc := range []struct {
		name string
		path string
		how  uapiOpenHow
		// want is the errno, or 0 for a descriptor.
		want unix.Errno
	}{
		{"RESOLVE_BENEATH inside", "inside.txt", inside, 0},
		{"RESOLVE_BENEATH escape", "../outside.txt", inside, unix.EXDEV},
		{"RESOLVE_IN_ROOT|RESOLVE_CACHED", "/inside.txt", inRoot, 0},
		{"RESOLVE_CACHED|O_CREAT", "inside.txt", create, unix.EAGAIN},
	} {
		if err := openat2Is(r, subFD, tc.path, tc.how, tc.want); err != nil {
			return fmt.Errorf("OPENAT2 %s: %w", tc.name, err)
		}
	}
	return nil
}

// openat2Is opens path relative to dirFD and expects the errno want, or a
// descriptor if want is 0.
func openat2Is(r *probeRing, dirFD int, path string, how uapiOpenHow, want unix.Errno) error {
	cpath := cstrBytes(path)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&cpath[0])
	pin.Pin(&how)
	sqe := ioUringSQE{
		Opcode:   ioRingOpOpenat2,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&how))),
		Len:      uint32(unsafe.Sizeof(how)),
		UserData: 1,
	}
	if want != 0 {
		return expectRes(r, path, sqe, -int32(want))
	}
	fd, err := expectFD(r, path, sqe)
	if err != nil {
		return err
	}
	return unix.Close(fd)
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

	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := registerSparseFileTable(r, 4); err != nil {
		return err
	}

	if err := directOpenReadClose(r, filePath, want, func() error {
		if n, errno := r.enter(3, 3, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 3 {
			return fmt.Errorf("linked chain enter = (%d, %w)", n, errno)
		}
		return nil
	}); err != nil {
		return err
	}
	return allocSlotReadSkipClose(r, filePath, want)
}

// directOpenReadClose links OPENAT into direct slot 0, a fixed READ of it, and
// CLOSE of the slot. It then calls enter and checks the three CQEs in order.
func directOpenReadClose(r *probeRing, path string, want []byte, enter func() error) error {
	cpath := cstrBytes(path)
	readBuf := make([]byte, len(want))
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		Flags:    ioSQEIOLink,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDONLY,
		SpliceFD: 1, // direct slot 0
		UserData: 101,
	}, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		Off:      0,
		UserData: 102,
	}, ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: 1, // direct slot 0
		UserData: 103,
	})
	if err := enter(); err != nil {
		return err
	}
	cqes, err := probeWaitCQE(r, 3)
	runtime.KeepAlive(cpath)
	if err != nil {
		return err
	}
	for i, res := range []int32{0, int32(len(want)), 0} {
		if cqes[i].UserData != uint64(101+i) || cqes[i].Res != res {
			return fmt.Errorf("chain cqe[%d] = %+v, want {%d %d}", i, cqes[i], 101+i, res)
		}
	}
	if !bytes.Equal(readBuf, want) {
		return fmt.Errorf("chain read = %q, want %q", readBuf, want)
	}
	return nil
}

// allocSlotReadSkipClose verifies that IORING_FILE_INDEX_ALLOC returns a slot
// index and that IOSQE_CQE_SKIP_SUCCESS suppresses the CQE of a linked read.
func allocSlotReadSkipClose(r *probeRing, path string, want []byte) error {
	cpath := cstrBytes(path)
	slot, err := expectFD(r, "OPENAT IORING_FILE_INDEX_ALLOC", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDONLY,
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		UserData: 201,
	})
	runtime.KeepAlive(cpath)
	if err != nil {
		return err
	}
	if slot >= 4 {
		return fmt.Errorf("allocated slot = %d, want a slot below 4", slot)
	}

	readBuf := make([]byte, len(want))
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile | ioSQEIOLink | ioSQECQESkipSuccess,
		FD:       int32(slot),
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		Off:      0,
		UserData: 202,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpClose,
		SpliceFD: int32(slot) + 1,
		UserData: 203,
	})
	if n, errno := r.enter(2, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("skip chain enter = (%d, %w)", n, errno)
	}
	cqes, err := probeWaitCQE(r, 1)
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	if err := expectRes(r, "STATX", ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st))),
		Len:      unix.STATX_BASIC_STATS,
		UserData: 1,
	}, 0); err != nil {
		return err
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
	if err := expectRes(r, "STATX AT_EMPTY_PATH", ioUringSQE{
		Opcode:   ioRingOpStatx,
		FD:       int32(fFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&empty[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&st2))),
		Len:      unix.STATX_BASIC_STATS,
		OpFlags:  unix.AT_EMPTY_PATH,
		UserData: 2,
	}, 0); err != nil {
		return err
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	if err := expectRes(r, "RENAMEAT NOREPLACE", ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&a[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&b[0]))),
		OpFlags:  unix.RENAME_NOREPLACE,
		UserData: 1,
	}, -int32(unix.EEXIST)); err != nil {
		return err
	}

	// RENAME_EXCHANGE swaps a.txt and b.txt.
	if err := expectRes(r, "RENAMEAT EXCHANGE", ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&a[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&b[0]))),
		OpFlags:  unix.RENAME_EXCHANGE,
		UserData: 2,
	}, 0); err != nil {
		return err
	}
	if err := expectContent(filepath.Join(dir, "a.txt"), "beta"); err != nil {
		return err
	}

	// Basic rename from b.txt to c.txt.
	if err := expectRes(r, "RENAMEAT", ioUringSQE{
		Opcode:   ioRingOpRenameat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&b[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&c[0]))),
		UserData: 3,
	}, 0); err != nil {
		return err
	}
	if err := expectContent(filepath.Join(dir, "c.txt"), "alpha"); err != nil {
		return err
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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

	if err := expectRes(r, "UNLINKAT file", ioUringSQE{
		Opcode:   ioRingOpUnlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&fName[0]))),
		UserData: 1,
	}, 0); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "f.txt")); !os.IsNotExist(err) {
		return fmt.Errorf("f.txt still exists after UNLINKAT")
	}

	if err := expectRes(r, "UNLINKAT AT_REMOVEDIR", ioUringSQE{
		Opcode:   ioRingOpUnlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&dName[0]))),
		OpFlags:  unix.AT_REMOVEDIR,
		UserData: 2,
	}, 0); err != nil {
		return err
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	if err := expectRes(r, "MKDIRAT", ioUringSQE{
		Opcode:   ioRingOpMkdirat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o750,
		UserData: 1,
	}, 0); err != nil {
		return err
	}
	info, err := os.Stat(filepath.Join(dir, "created-dir"))
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("created-dir mode = %v, want a directory", info.Mode())
	}

	// Duplicate MKDIRAT returns EEXIST.
	if err := expectRes(r, "duplicate MKDIRAT", ioUringSQE{
		Opcode:   ioRingOpMkdirat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		Len:      0o750,
		UserData: 2,
	}, -int32(unix.EEXIST)); err != nil {
		return err
	}
	return nil
}

func testPathSymlinkat() error {
	dir, cleanup, err := pathBaseDir("iouring-symlink-")
	if err != nil {
		return err
	}
	defer cleanup()

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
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
	if err := expectRes(r, "SYMLINKAT", ioUringSQE{
		Opcode:   ioRingOpSymlinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&target[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&link[0]))),
		UserData: 1,
	}, 0); err != nil {
		return err
	}
	got, err := os.Readlink(filepath.Join(dir, "link-name"))
	if err != nil {
		return err
	}
	if got != "target-name" {
		return fmt.Errorf("readlink = %q, want target-name", got)
	}
	return nil
}

// testPathLinkat verifies LINKAT against linkat(2). Android SELinux refuses hard
// links to app data with EACCES, and LINKAT must then report the same error.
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

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	var want int32
	switch err := unix.Linkat(dirFD, "orig.txt", dirFD, "reference.txt", 0); {
	case errors.Is(err, unix.EACCES):
		want = -int32(unix.EACCES)
	case err != nil:
		return fmt.Errorf("linkat(2): %w", err)
	}

	oldName := cstrBytes("orig.txt")
	newName := cstrBytes("hard.txt")
	if err := expectRes(r, "LINKAT", ioUringSQE{
		Opcode:   ioRingOpLinkat,
		FD:       int32(dirFD),
		Addr:     uint64(uintptr(unsafe.Pointer(&oldName[0]))),
		Len:      uint32(dirFD),
		Off:      uint64(uintptr(unsafe.Pointer(&newName[0]))),
		UserData: 1,
	}, want); err != nil || want != 0 {
		return err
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
