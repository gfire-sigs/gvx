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
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for the xattr opcodes
// (include/uapi/linux/io_uring.h, xattr.h).
const (
	ioRingOpFsetxattr = 41
	ioRingOpSetxattr  = 42
	ioRingOpFgetxattr = 43
	ioRingOpGetxattr  = 44

	uapiXattrCreate  = 1
	uapiXattrReplace = 2
)

// xattrTarget names the attribute of one file, by path or by descriptor.
type xattrTarget struct {
	path  []byte
	name  []byte
	fd    int32
	flags uint8
}

// set sets the attribute to val and expects the result want. It uses SETXATTR,
// or FSETXATTR when t has no path.
func (t *xattrTarget) set(r *probeRing, step string, val []byte, flags uint32, want int32) error {
	sqe := ioUringSQE{
		Opcode:   ioRingOpFsetxattr,
		Flags:    t.flags,
		FD:       t.fd,
		Addr:     uint64(uintptr(unsafe.Pointer(&t.name[0]))),
		Off:      uint64(uintptr(unsafe.Pointer(&val[0]))),
		Len:      uint32(len(val)),
		OpFlags:  flags,
		UserData: 1,
	}
	if t.path != nil {
		sqe.Opcode = ioRingOpSetxattr
		sqe.Addr3 = uint64(uintptr(unsafe.Pointer(&t.path[0])))
	}
	err := expectRes(r, step, sqe, want)
	runtime.KeepAlive(t)
	runtime.KeepAlive(val)
	return err
}

// get reads the attribute into out and expects the result want. An empty out
// queries the size. It uses GETXATTR, or FGETXATTR when t has no path.
func (t *xattrTarget) get(r *probeRing, step string, out []byte, want int32) error {
	sqe := ioUringSQE{
		Opcode:   ioRingOpFgetxattr,
		Flags:    t.flags,
		FD:       t.fd,
		Addr:     uint64(uintptr(unsafe.Pointer(&t.name[0]))),
		Len:      uint32(len(out)),
		UserData: 2,
	}
	if len(out) > 0 {
		sqe.Off = uint64(uintptr(unsafe.Pointer(&out[0])))
	}
	if t.path != nil {
		sqe.Opcode = ioRingOpGetxattr
		sqe.Addr3 = uint64(uintptr(unsafe.Pointer(&t.path[0])))
	}
	err := expectRes(r, step, sqe, want)
	runtime.KeepAlive(t)
	runtime.KeepAlive(out)
	return err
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
	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if err := xattrByPath(r, filePath); err != nil {
		return err
	}
	if err := xattrFixedFile(r, filePath); err != nil {
		return err
	}
	return xattrByFD(r, filePath)
}

// xattrByPath covers SETXATTR with XATTR_CREATE, and GETXATTR as a size query
// and as a full read.
func xattrByPath(r *probeRing, path string) error {
	file := &xattrTarget{path: cstrBytes(path), name: cstrBytes("user.gvxtest")}
	val := []byte("value-one")
	if err := file.set(r, "SETXATTR CREATE", val, uapiXattrCreate, 0); err != nil {
		return err
	}
	if err := file.set(r, "SETXATTR duplicate CREATE", val, uapiXattrCreate, -int32(unix.EEXIST)); err != nil {
		return err
	}
	if err := file.get(r, "GETXATTR size query", nil, int32(len(val))); err != nil {
		return err
	}
	out := make([]byte, 64)
	if err := file.get(r, "GETXATTR", out, int32(len(val))); err != nil {
		return err
	}
	if got := out[:len(val)]; !bytes.Equal(got, val) {
		return fmt.Errorf("GETXATTR value = %q, want %q", got, val)
	}
	return nil
}

// xattrFixedFile covers FSETXATTR and FGETXATTR on a fixed file, which Linux
// v6.18 io_uring/xattr.c accepts.
func xattrFixedFile(r *probeRing, path string) error {
	if err := registerSparseFileTable(r, 2); err != nil {
		return err
	}
	cpath := cstrBytes(path)
	err := expectRes(r, "OPENAT direct for fxattr", ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&cpath[0]))),
		OpFlags:  unix.O_RDWR,
		SpliceFD: 1, // direct slot 0
		UserData: 5,
	}, 0)
	runtime.KeepAlive(cpath)
	if err != nil {
		return err
	}
	slot := &xattrTarget{name: cstrBytes("user.gvxtest"), fd: 0, flags: ioSQEFixedFile}
	val := []byte("fixed")
	if err := slot.set(r, "FSETXATTR fixed REPLACE", val, uapiXattrReplace, 0); err != nil {
		return err
	}
	out := make([]byte, 64)
	if err := slot.get(r, "FGETXATTR fixed", out, int32(len(val))); err != nil {
		return err
	}
	if got := out[:len(val)]; !bytes.Equal(got, val) {
		return fmt.Errorf("FGETXATTR fixed value = %q, want %q", got, val)
	}
	return nil
}

// xattrByFD covers FSETXATTR with XATTR_REPLACE and FGETXATTR on a regular
// descriptor.
func xattrByFD(r *probeRing, path string) error {
	fd, err := unix.Open(path, unix.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open for fxattr: %w", err)
	}
	defer unix.Close(fd)
	file := &xattrTarget{name: cstrBytes("user.gvxtest"), fd: int32(fd)}
	val := []byte("replaced-via-fd")
	if err := file.set(r, "FSETXATTR REPLACE", val, uapiXattrReplace, 0); err != nil {
		return err
	}
	out := make([]byte, 64)
	if err := file.get(r, "FGETXATTR", out, int32(len(val))); err != nil {
		return err
	}
	if got := out[:len(val)]; !bytes.Equal(got, val) {
		return fmt.Errorf("FGETXATTR value = %q, want %q", got, val)
	}
	return nil
}
