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

package ashmem

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// amReadPerms is a read-only access type.
var amReadPerms = hostarch.AccessType{Read: true}

// amSetSize sets the size of fd to n through worker w.
func amSetSize(t *testing.T, w *amWorker, fd *vfs.FileDescription, n uint64) {
	t.Helper()
	if _, err := w.ioctl(fd, linux.ASHMEM_SET_SIZE, hostarch.Addr(n)); err != nil {
		t.Fatalf("SET_SIZE(%d): %v", n, err)
	}
}

// amSetMask sets the protection mask of fd to m through worker w.
func amSetMask(t *testing.T, w *amWorker, fd *vfs.FileDescription, m uint32) {
	t.Helper()
	if _, err := w.ioctl(fd, linux.ASHMEM_SET_PROT_MASK, hostarch.Addr(m)); err != nil {
		t.Fatalf("SET_PROT_MASK(%d): %v", m, err)
	}
}

// amMapLen is the length of the maps that amMap makes. It is two pages of 4 KiB.
const amMapLen = 8192

// amMap maps amMapLen bytes of fd through worker w and fails the test on an error.
func amMap(t *testing.T, w *amWorker, fd *vfs.FileDescription, perms hostarch.AccessType, private bool) hostarch.Addr {
	t.Helper()
	addr, err := w.mmap(fd, amMapLen, perms, private)
	if err != nil {
		t.Fatalf("mmap(%d, %v, private=%t): %v", amMapLen, perms, private, err)
	}
	return addr
}

// amGetName runs GET_NAME and returns the bytes before the zero byte that it writes.
func amGetName(t *testing.T, w *amWorker, fd *vfs.FileDescription) string {
	t.Helper()
	buf := w.scratch
	w.put(t, buf, make([]byte, linux.ASHMEM_NAME_LEN))
	if _, err := w.ioctl(fd, linux.ASHMEM_GET_NAME, buf); err != nil {
		t.Fatalf("GET_NAME: %v", err)
	}
	b := w.get(t, buf, linux.ASHMEM_NAME_LEN)
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		t.Fatal("GET_NAME wrote no zero byte")
	}
	return string(b[:i])
}

// amPinArg writes the {offset, length} argument of the pin calls to the
// scratch memory of w. It returns the address of the argument.
func amPinArg(t *testing.T, w *amWorker, off, n uint32) hostarch.Addr {
	t.Helper()
	b := binary.LittleEndian.AppendUint32(nil, off)
	b = binary.LittleEndian.AppendUint32(b, n)
	addr := w.scratch + 0x1000
	w.put(t, addr, b)
	return addr
}

// amRead reads up to n bytes from the offset of fd. It runs on the task of w.
func amRead(w *amWorker, fd *vfs.FileDescription, n int) ([]byte, error) {
	b := make([]byte, n)
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = fd.Read(task, usermem.BytesIOSequence(b), vfs.ReadOptions{})
	})
	return b[:got], err
}

// amPRead reads up to n bytes from the offset off of fd. It runs on the task of w.
func amPRead(w *amWorker, fd *vfs.FileDescription, n int, off int64) ([]byte, error) {
	b := make([]byte, n)
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = fd.PRead(task, usermem.BytesIOSequence(b), off, vfs.ReadOptions{})
	})
	return b[:got], err
}

// amSeek seeks fd. It runs on the task of w.
func amSeek(w *amWorker, fd *vfs.FileDescription, off int64, whence int32) (int64, error) {
	var pos int64
	var err error
	w.run(func(task *kernel.Task) {
		pos, err = fd.Seek(task, off, whence)
	})
	return pos, err
}

// amWrite writes data to fd at its offset. It runs on the task of w.
func amWrite(w *amWorker, fd *vfs.FileDescription, data []byte) error {
	var err error
	w.run(func(task *kernel.Task) {
		_, err = fd.Write(task, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	})
	return err
}

// amPWrite writes data to fd at the offset off. It runs on the task of w.
func amPWrite(w *amWorker, fd *vfs.FileDescription, data []byte, off int64) error {
	var err error
	w.run(func(task *kernel.Task) {
		_, err = fd.PWrite(task, usermem.BytesIOSequence(data), off, vfs.WriteOptions{})
	})
	return err
}

// TestAshmemRegion checks each method of region with table tests.
func TestAshmemRegion(t *testing.T) {
	page := uint64(hostarch.PageSize)
	t.Run("setName", func(t *testing.T) {
		keep255 := bytes.Repeat([]byte{'x'}, 255)
		tests := []struct {
			name    string
			start   region
			in      []byte
			wantErr error
			want    string
		}{
			{name: "plain name", start: region{mask: protAll}, in: []byte("abc"), want: "abc"},
			{name: "zero byte ends the name", start: region{mask: protAll}, in: []byte("ab\x00cd"), want: "ab"},
			{name: "zero first gives the default name", start: region{mask: protAll}, in: []byte{0, 'a'}, want: defaultName},
			{name: "255 bytes are kept", start: region{mask: protAll}, in: keep255, want: string(keep255)},
			{name: "256 bytes are cut to 255", start: region{mask: protAll}, in: bytes.Repeat([]byte{'x'}, 256), want: string(keep255)},
			{name: "mapped region gives EINVAL", start: region{mask: protAll, mapped: true}, in: []byte("abc"), wantErr: linuxerr.EINVAL, want: defaultName},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.start
				if err := r.setName(tc.in); err != tc.wantErr {
					t.Fatalf("setName: error %v, want %v", err, tc.wantErr)
				}
				if got := r.getName(); got != tc.want {
					t.Errorf("getName() = %q (%d bytes), want %q (%d bytes)", got, len(got), tc.want, len(tc.want))
				}
			})
		}
	})

	t.Run("getName default", func(t *testing.T) {
		r := region{mask: protAll}
		if got := r.getName(); got != "dev/ashmem" {
			t.Errorf("getName() = %q, want dev/ashmem", got)
		}
	})

	t.Run("setSize", func(t *testing.T) {
		tests := []struct {
			name    string
			start   region
			size    uint64
			wantErr error
			want    uint64
		}{
			{name: "unmapped region takes the size", start: region{mask: protAll}, size: 4096, want: 4096},
			{name: "size 0 is stored", start: region{mask: protAll, size: 4096}, size: 0, want: 0},
			{name: "mapped region keeps the size", start: region{mask: protAll, size: 8192, mapped: true}, size: 4096, wantErr: linuxerr.EINVAL, want: 8192},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.start
				if err := r.setSize(tc.size); err != tc.wantErr {
					t.Fatalf("setSize(%d): error %v, want %v", tc.size, err, tc.wantErr)
				}
				if r.size != tc.want {
					t.Errorf("size = %d, want %d", r.size, tc.want)
				}
			})
		}
	})

	t.Run("setMask", func(t *testing.T) {
		tests := []struct {
			name    string
			start   uint32
			m       uint32
			wantErr error
			want    uint32
		}{
			{name: "remove a bit", start: 7, m: 3, want: 3},
			{name: "same mask", start: 3, m: 3, want: 3},
			{name: "clear all bits", start: 7, m: 0, want: 0},
			{name: "add a bit gives EINVAL", start: 3, m: 7, wantErr: linuxerr.EINVAL, want: 3},
			{name: "bit above exec gives EINVAL", start: 7, m: 8, wantErr: linuxerr.EINVAL, want: 7},
			{name: "add to an empty mask gives EINVAL", start: 0, m: 1, wantErr: linuxerr.EINVAL, want: 0},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				r := region{mask: tc.start}
				if err := r.setMask(tc.m); err != tc.wantErr {
					t.Fatalf("setMask(%d): error %v, want %v", tc.m, err, tc.wantErr)
				}
				if r.mask != tc.want {
					t.Errorf("mask = %d, want %d", r.mask, tc.want)
				}
			})
		}
	})

	t.Run("checkMap", func(t *testing.T) {
		limit := uint64(math.MaxInt64) - uint64(hostarch.PageSize)
		rw := hostarch.ReadWrite
		tests := []struct {
			name    string
			start   region
			end     uint64
			perms   hostarch.AccessType
			wantErr error
		}{
			{name: "size 0 gives EINVAL", start: region{mask: protAll}, end: 1, perms: amReadPerms, wantErr: linuxerr.EINVAL},
			{name: "size at the limit is accepted", start: region{mask: protAll, size: limit}, end: page, perms: amReadPerms},
			{name: "size above the limit gives EINVAL", start: region{mask: protAll, size: limit + 1}, end: page, perms: amReadPerms, wantErr: linuxerr.EINVAL},
			{name: "length 1 with size 1", start: region{mask: protAll, size: 1}, end: 1, perms: amReadPerms},
			{name: "length 1 with size 4096", start: region{mask: protAll, size: 4096}, end: 1, perms: amReadPerms},
			{name: "size 4097 with length 8192", start: region{mask: protAll, size: 4097}, end: 2 * page, perms: rw},
			{name: "length above the rounded size", start: region{mask: protAll, size: 4097}, end: 2*page + 1, perms: amReadPerms, wantErr: linuxerr.EINVAL},
			{name: "length beyond the size", start: region{mask: protAll, size: 8192}, end: 3 * page, perms: amReadPerms, wantErr: linuxerr.EINVAL},
			{name: "length that overflows when rounded", start: region{mask: protAll, size: 8192}, end: math.MaxUint64, perms: amReadPerms, wantErr: linuxerr.EINVAL},
			{name: "read-only mask allows read", start: region{mask: protRead, size: 8192}, end: 2 * page, perms: amReadPerms},
			{name: "write above read-only mask gives EPERM", start: region{mask: protRead, size: 8192}, end: 2 * page, perms: rw, wantErr: linuxerr.EPERM},
			{name: "exec with mask 3 gives EPERM", start: region{mask: 3, size: 8192}, end: 2 * page, perms: hostarch.AccessType{Read: true, Execute: true}, wantErr: linuxerr.EPERM},
			{name: "exec with mask 7 is accepted", start: region{mask: protAll, size: 8192}, end: 2 * page, perms: hostarch.AnyAccess},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.start
				if err := r.checkMap(tc.end, tc.perms); err != tc.wantErr {
					t.Errorf("checkMap(%d, %v) = %v, want %v", tc.end, tc.perms, err, tc.wantErr)
				}
			})
		}
	})

	t.Run("checkPin", func(t *testing.T) {
		mapped := func(size uint64) region { return region{mask: protAll, size: size, mapped: true} }
		tests := []struct {
			name    string
			start   region
			off     uint32
			n       uint32
			wantErr error
		}{
			{name: "not mapped gives EINVAL", start: region{mask: protAll, size: 8192}, off: 0, n: 4096, wantErr: linuxerr.EINVAL},
			{name: "one page", start: mapped(8192), off: 0, n: 4096},
			{name: "whole region", start: mapped(8192), off: 0, n: 8192},
			{name: "zero length means the rest", start: mapped(8192), off: 4096, n: 0},
			{name: "zero length from zero is the whole region", start: mapped(8192), off: 0, n: 0},
			{name: "zero length uses the rounded size", start: mapped(4097), off: 0, n: 0},
			{name: "offset not a page multiple", start: mapped(8192), off: 1, n: 4096, wantErr: linuxerr.EINVAL},
			{name: "length not a page multiple", start: mapped(8192), off: 0, n: 1, wantErr: linuxerr.EINVAL},
			{name: "range past the rounded size", start: mapped(8192), off: 4096, n: 8192, wantErr: linuxerr.EINVAL},
			{name: "offset above the rounded size", start: mapped(8192), off: 3 * 4096, n: 0, wantErr: linuxerr.EINVAL},
			{name: "sum does not wrap at 32 bits", start: mapped(8192), off: 4096, n: 0xfffff000, wantErr: linuxerr.EINVAL},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.start
				if err := r.checkPin(tc.off, tc.n); err != tc.wantErr {
					t.Errorf("checkPin(%d, %d) = %v, want %v", tc.off, tc.n, err, tc.wantErr)
				}
			})
		}
	})
}

// TestAshmemRegister checks that Register adds device 10:58 once.
func TestAshmemRegister(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	if err := Register(&vfsObj); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.MISC_MAJOR, ashmemMinor) {
		t.Fatal("device 10:58 is not registered")
	}
	var pathname string
	var perms uint16
	if err := vfsObj.ForEachDevice(func(p string, kind vfs.DeviceKind, major, minor uint32, fperms uint16) error {
		if kind == vfs.CharDevice && major == linux.MISC_MAJOR && minor == ashmemMinor {
			pathname, perms = p, fperms
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	if pathname != "ashmem" || perms != 0o666 {
		t.Errorf("device 10:58 has path %q and mode %#o, want ashmem and 0666", pathname, perms)
	}
	if err := Register(&vfsObj); err == nil {
		t.Error("second Register returned nil, want an error")
	}
}

// TestAshmemIoctl checks the ioctl commands on a real task with guest memory.
func TestAshmemIoctl(t *testing.T) {
	f := newAmFixture(t)
	w := f.a
	buf := w.scratch
	unmapped := hostarch.Addr(0x10000)

	t.Run("GET_NAME default", func(t *testing.T) {
		fd := f.open(t, w)
		if got := amGetName(t, w, fd); got != "dev/ashmem" {
			t.Errorf("GET_NAME = %q, want dev/ashmem", got)
		}
	})

	t.Run("SET_NAME then GET_NAME", func(t *testing.T) {
		fd := f.open(t, w)
		w.put(t, buf, []byte("abc\x00def"))
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_NAME, buf); err != nil {
			t.Fatalf("SET_NAME: %v", err)
		}
		if got := amGetName(t, w, fd); got != "abc" {
			t.Errorf("GET_NAME = %q, want abc", got)
		}
	})

	t.Run("SET_NAME keeps a 255 byte name", func(t *testing.T) {
		fd := f.open(t, w)
		w.put(t, buf, append(bytes.Repeat([]byte{'x'}, 255), 0))
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_NAME, buf); err != nil {
			t.Fatalf("SET_NAME: %v", err)
		}
		if got := amGetName(t, w, fd); got != string(bytes.Repeat([]byte{'x'}, 255)) {
			t.Errorf("GET_NAME has %d bytes, want 255 x", len(got))
		}
	})

	t.Run("SET_NAME cuts a 256 byte name to 255", func(t *testing.T) {
		fd := f.open(t, w)
		w.put(t, buf, bytes.Repeat([]byte{'x'}, 256))
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_NAME, buf); err != nil {
			t.Fatalf("SET_NAME: %v", err)
		}
		if got := amGetName(t, w, fd); got != string(bytes.Repeat([]byte{'x'}, 255)) {
			t.Errorf("GET_NAME has %d bytes, want 255 x", len(got))
		}
	})

	t.Run("SET_NAME EFAULT on unmapped memory", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_NAME, unmapped); err != linuxerr.EFAULT {
			t.Errorf("SET_NAME error = %v, want EFAULT", err)
		}
	})

	t.Run("GET_NAME EFAULT on unmapped memory", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := w.ioctl(fd, linux.ASHMEM_GET_NAME, unmapped); err != linuxerr.EFAULT {
			t.Errorf("GET_NAME error = %v, want EFAULT", err)
		}
	})

	t.Run("SET_NAME and SET_SIZE give EINVAL after the map", func(t *testing.T) {
		fd := f.open(t, w)
		amSetSize(t, w, fd, 8192)
		amMap(t, w, fd, hostarch.ReadWrite, false)
		w.put(t, buf, []byte("late\x00"))
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_NAME, buf); err != linuxerr.EINVAL {
			t.Errorf("SET_NAME error = %v, want EINVAL", err)
		}
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_SIZE, hostarch.Addr(4096)); err != linuxerr.EINVAL {
			t.Errorf("SET_SIZE error = %v, want EINVAL", err)
		}
		if got, err := w.ioctl(fd, linux.ASHMEM_GET_SIZE, 0); err != nil || got != 8192 {
			t.Errorf("GET_SIZE = %d, %v, want 8192", got, err)
		}
	})

	t.Run("SET_SIZE then GET_SIZE", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_SIZE, hostarch.Addr(8192)); err != nil {
			t.Fatalf("SET_SIZE: %v", err)
		}
		if got, err := w.ioctl(fd, linux.ASHMEM_GET_SIZE, 0); err != nil || got != 8192 {
			t.Errorf("GET_SIZE = %d, %v, want 8192", got, err)
		}
	})

	t.Run("GET_PROT_MASK default is all bits", func(t *testing.T) {
		fd := f.open(t, w)
		if got, err := w.ioctl(fd, linux.ASHMEM_GET_PROT_MASK, 0); err != nil || got != 7 {
			t.Errorf("GET_PROT_MASK = %d, %v, want 7", got, err)
		}
	})

	t.Run("SET_PROT_MASK removes bits", func(t *testing.T) {
		fd := f.open(t, w)
		amSetMask(t, w, fd, 3)
		if got, err := w.ioctl(fd, linux.ASHMEM_GET_PROT_MASK, 0); err != nil || got != 3 {
			t.Errorf("GET_PROT_MASK = %d, %v, want 3", got, err)
		}
	})

	t.Run("SET_PROT_MASK adds bits gives EINVAL", func(t *testing.T) {
		fd := f.open(t, w)
		amSetMask(t, w, fd, 3)
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_PROT_MASK, hostarch.Addr(7)); err != linuxerr.EINVAL {
			t.Errorf("SET_PROT_MASK(7) error = %v, want EINVAL", err)
		}
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_PROT_MASK, hostarch.Addr(8)); err != linuxerr.EINVAL {
			t.Errorf("SET_PROT_MASK(8) error = %v, want EINVAL", err)
		}
		if got, err := w.ioctl(fd, linux.ASHMEM_GET_PROT_MASK, 0); err != nil || got != 3 {
			t.Errorf("GET_PROT_MASK = %d, %v, want 3", got, err)
		}
	})

	t.Run("SET_PROT_MASK above 32 bits gives EINVAL", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := w.ioctl(fd, linux.ASHMEM_SET_PROT_MASK, hostarch.Addr(1<<32|1)); err != linuxerr.EINVAL {
			t.Errorf("SET_PROT_MASK error = %v, want EINVAL", err)
		}
	})

	t.Run("PURGE_ALL_CACHES with CAP_SYS_ADMIN returns 0", func(t *testing.T) {
		fd := f.open(t, w)
		if got, err := w.ioctl(fd, linux.ASHMEM_PURGE_ALL_CACHES, 0); err != nil || got != 0 {
			t.Errorf("PURGE_ALL_CACHES = %d, %v, want 0, nil", got, err)
		}
	})

	t.Run("PURGE_ALL_CACHES without CAP_SYS_ADMIN gives EPERM", func(t *testing.T) {
		user := f.newUserWorker(t, 1000)
		fd := f.open(t, user)
		if _, err := user.ioctl(fd, linux.ASHMEM_PURGE_ALL_CACHES, 0); err != linuxerr.EPERM {
			t.Errorf("PURGE_ALL_CACHES error = %v, want EPERM", err)
		}
	})

	t.Run("unknown command gives ENOTTY", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := w.ioctl(fd, 0x1234, 0); err != linuxerr.ENOTTY {
			t.Errorf("unknown ioctl error = %v, want ENOTTY", err)
		}
	})
}

// TestAshmemMap checks that maps share one tmpfs file and that the limits hold.
func TestAshmemMap(t *testing.T) {
	f := newAmFixture(t)
	a, b := f.a, f.b

	fd := f.open(t, a)
	amSetSize(t, a, fd, 8192)
	shared := amMap(t, a, fd, hostarch.ReadWrite, false)
	// Process B maps the same file description.
	sharedB := amMap(t, b, fd, hostarch.ReadWrite, false)

	a.put(t, shared, []byte("hello"))
	if got := string(b.get(t, sharedB, 5)); got != "hello" {
		t.Errorf("B reads %q, want hello written by A", got)
	}
	b.put(t, sharedB+5, []byte("WORLD"))
	if got := string(a.get(t, shared+5, 5)); got != "WORLD" {
		t.Errorf("A reads %q, want WORLD written by B", got)
	}

	private := amMap(t, a, fd, hostarch.ReadWrite, true)
	if got := string(a.get(t, private, 5)); got != "hello" {
		t.Errorf("private map reads %q, want the shared bytes", got)
	}
	a.put(t, private, []byte("xxxxx"))
	if got := string(b.get(t, sharedB, 5)); got != "hello" {
		t.Errorf("shared bytes are %q after a private write, want hello", got)
	}

	t.Run("map beyond the size gives EINVAL", func(t *testing.T) {
		if _, err := a.mmap(fd, 16384, hostarch.ReadWrite, false); err != linuxerr.EINVAL {
			t.Errorf("mmap error = %v, want EINVAL", err)
		}
	})

	t.Run("size 0 gives EINVAL", func(t *testing.T) {
		zero := f.open(t, a)
		if _, err := a.mmap(zero, 4096, hostarch.ReadWrite, false); err != linuxerr.EINVAL {
			t.Errorf("mmap error = %v, want EINVAL", err)
		}
	})

	t.Run("read-only mask", func(t *testing.T) {
		ro := f.open(t, a)
		amSetSize(t, a, ro, 8192)
		amSetMask(t, a, ro, 1)
		if _, err := a.mmap(ro, 8192, hostarch.ReadWrite, false); err != linuxerr.EPERM {
			t.Errorf("read-write mmap error = %v, want EPERM", err)
		}
		roAddr := amMap(t, a, ro, amReadPerms, false)
		if err := a.mprotect(roAddr, 8192, hostarch.ReadWrite); err != linuxerr.EACCES {
			t.Errorf("mprotect to write error = %v, want EACCES", err)
		}
	})
}

// TestAshmemReadSeek checks Read, PRead, Seek, Write, and PWrite.
func TestAshmemReadSeek(t *testing.T) {
	f := newAmFixture(t)
	w := f.a
	const size = 5000

	t.Run("size 0 reads no bytes", func(t *testing.T) {
		fd := f.open(t, w)
		got, err := amRead(w, fd, 16)
		if err != nil || len(got) != 0 {
			t.Errorf("Read = %d bytes, %v, want 0 bytes, nil", len(got), err)
		}
	})

	t.Run("size 0 seek gives EINVAL", func(t *testing.T) {
		fd := f.open(t, w)
		if _, err := amSeek(w, fd, 0, linux.SEEK_SET); err != linuxerr.EINVAL {
			t.Errorf("Seek error = %v, want EINVAL", err)
		}
	})

	t.Run("size without a map gives EBADF", func(t *testing.T) {
		fd := f.open(t, w)
		amSetSize(t, w, fd, size)
		if _, err := amRead(w, fd, 16); err != linuxerr.EBADF {
			t.Errorf("Read error = %v, want EBADF", err)
		}
		if _, err := amPRead(w, fd, 16, 0); err != linuxerr.EBADF {
			t.Errorf("PRead error = %v, want EBADF", err)
		}
		if _, err := amSeek(w, fd, 0, linux.SEEK_SET); err != linuxerr.EBADF {
			t.Errorf("Seek error = %v, want EBADF", err)
		}
	})

	t.Run("after the map", func(t *testing.T) {
		fd := f.open(t, w)
		amSetSize(t, w, fd, size)
		addr := amMap(t, w, fd, hostarch.ReadWrite, false)
		pattern := make([]byte, size)
		for i := range pattern {
			pattern[i] = byte(i % 251)
		}
		w.put(t, addr, pattern)

		amWantReads(t, w, fd, pattern)
		amWantSeeks(t, w, fd, pattern)
		if err := amWrite(w, fd, []byte("x")); err != linuxerr.EINVAL {
			t.Errorf("Write error = %v, want EINVAL", err)
		}
		if err := amPWrite(w, fd, []byte("x"), 0); err != linuxerr.EINVAL {
			t.Errorf("PWrite error = %v, want EINVAL", err)
		}
	})
}

// amWantReads reads the region of fd, which holds want, with Read and PRead. The
// first Read starts at offset 0, and the reads end at the end of want.
func amWantReads(t *testing.T, w *amWorker, fd *vfs.FileDescription, want []byte) {
	t.Helper()
	if got, err := amRead(w, fd, 8192); err != nil || !bytes.Equal(got, want) {
		t.Errorf("Read = %d bytes, %v, want the %d bytes at the raw size", len(got), err, len(want))
	}
	// The file returns io.EOF at the end. The syscall layer turns it into a
	// read of 0 bytes, so the test accepts it as the end.
	if got, err := amRead(w, fd, 16); (err != nil && err != io.EOF) || len(got) != 0 {
		t.Errorf("Read at the end = %d bytes, %v, want 0 bytes", len(got), err)
	}
	if got, err := amPRead(w, fd, 16, 4000); err != nil || !bytes.Equal(got, want[4000:4016]) {
		t.Errorf("PRead(4000) = %d bytes, %v, want 16 bytes", len(got), err)
	}
	if got, err := amPRead(w, fd, 32, 4990); err != nil || !bytes.Equal(got, want[4990:]) {
		t.Errorf("PRead(4990) = %d bytes, %v, want 10 bytes", len(got), err)
	}
}

// amWantSeeks moves the offset of fd, whose region holds want. It reads after a
// seek, seeks to the end, and seeks to an offset below 0.
func amWantSeeks(t *testing.T, w *amWorker, fd *vfs.FileDescription, want []byte) {
	t.Helper()
	if pos, err := amSeek(w, fd, 100, linux.SEEK_SET); err != nil || pos != 100 {
		t.Errorf("Seek(100) = %d, %v, want 100", pos, err)
	}
	if got, err := amRead(w, fd, 4); err != nil || !bytes.Equal(got, want[100:104]) {
		t.Errorf("Read after Seek = %d bytes, %v, want bytes 100 to 103", len(got), err)
	}
	if pos, err := amSeek(w, fd, 0, linux.SEEK_END); err != nil || pos != int64(len(want)) {
		t.Errorf("Seek(SEEK_END) = %d, %v, want %d", pos, err, len(want))
	}
	if _, err := amSeek(w, fd, -1, linux.SEEK_SET); err != linuxerr.EINVAL {
		t.Errorf("Seek(-1) error = %v, want EINVAL", err)
	}
}

// TestAshmemPin checks PIN, UNPIN, and GET_PIN_STATUS.
func TestAshmemPin(t *testing.T) {
	f := newAmFixture(t)
	w := f.a
	fd := f.open(t, w)
	amSetSize(t, w, fd, 8192)

	pin := func(cmd uint32, off, n uint32) (uintptr, error) {
		return w.ioctl(fd, cmd, amPinArg(t, w, off, n))
	}

	t.Run("before the map gives EINVAL", func(t *testing.T) {
		if _, err := pin(linux.ASHMEM_PIN, 0, 4096); err != linuxerr.EINVAL {
			t.Errorf("PIN error = %v, want EINVAL", err)
		}
		if _, err := pin(linux.ASHMEM_GET_PIN_STATUS, 0, 4096); err != linuxerr.EINVAL {
			t.Errorf("GET_PIN_STATUS error = %v, want EINVAL", err)
		}
	})

	amMap(t, w, fd, hostarch.ReadWrite, false)

	t.Run("after the map", func(t *testing.T) {
		if got, err := pin(linux.ASHMEM_PIN, 0, 4096); err != nil || got != uintptr(linux.ASHMEM_NOT_PURGED) {
			t.Errorf("PIN = %d, %v, want ASHMEM_NOT_PURGED", got, err)
		}
		if got, err := pin(linux.ASHMEM_GET_PIN_STATUS, 0, 4096); err != nil || got != uintptr(linux.ASHMEM_IS_PINNED) {
			t.Errorf("GET_PIN_STATUS = %d, %v, want ASHMEM_IS_PINNED", got, err)
		}
		if got, err := pin(linux.ASHMEM_UNPIN, 0, 4096); err != nil || got != 0 {
			t.Errorf("UNPIN = %d, %v, want 0", got, err)
		}
		if _, err := pin(linux.ASHMEM_PIN, 4096, 0); err != nil {
			t.Errorf("PIN of the rest = %v, want nil", err)
		}
	})

	t.Run("bad ranges give EINVAL", func(t *testing.T) {
		bad := []struct {
			name string
			off  uint32
			n    uint32
		}{
			{name: "offset not a page multiple", off: 1, n: 4096},
			{name: "length not a page multiple", off: 0, n: 1},
			{name: "range past the size", off: 4096, n: 8192},
			{name: "offset above the size", off: 12288, n: 0},
		}
		for _, tc := range bad {
			for _, cmd := range []uint32{linux.ASHMEM_PIN, linux.ASHMEM_UNPIN, linux.ASHMEM_GET_PIN_STATUS} {
				if _, err := pin(cmd, tc.off, tc.n); err != linuxerr.EINVAL {
					t.Errorf("%s, command %#x: error = %v, want EINVAL", tc.name, cmd, err)
				}
			}
		}
	})
}

// TestAshmemRelease checks that a mapping keeps the memory after the close, and that
// the tmpfs file goes away after the last unmap.
func TestAshmemRelease(t *testing.T) {
	f := newAmFixture(t)
	w := f.a
	fd := f.open(t, w)
	amSetSize(t, w, fd, 8192)
	addr := amMap(t, w, fd, hostarch.ReadWrite, false)
	w.put(t, addr, []byte("keep"))

	impl := fd.Impl().(*fileDescription)
	impl.mu.Lock()
	file := impl.file
	impl.mu.Unlock()
	if file == nil {
		t.Fatal("no tmpfs file after the map")
	}
	// The file has one reference from the region and one from the mapping.
	mapped := file.ReadRefs()

	f.release(fd)
	if got := file.ReadRefs(); got != mapped-1 {
		t.Fatalf("after close the tmpfs file has %d references, want %d", got, mapped-1)
	}
	impl.mu.Lock()
	dropped := impl.file == nil
	impl.mu.Unlock()
	if !dropped {
		t.Error("Release kept the tmpfs file in the region")
	}

	if got := string(w.get(t, addr, 4)); got != "keep" {
		t.Errorf("mapping reads %q after close, want keep", got)
	}
	w.munmap(t, addr, 8192)
	if got := file.ReadRefs(); got != 0 {
		t.Errorf("after munmap the tmpfs file has %d references, want 0", got)
	}
}

// TestAshmemParallel maps one region from eight tasks at the same time.
func TestAshmemParallel(t *testing.T) {
	f := newAmFixture(t)
	workers := []*amWorker{f.a, f.b}
	for len(workers) < 8 {
		workers = append(workers, f.newWorker(t))
	}
	fd := f.open(t, f.a)
	amSetSize(t, f.a, fd, 8192)

	addrs := make([]hostarch.Addr, len(workers))
	errs := make([]error, len(workers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, w := range workers {
		wg.Add(1)
		go func(i int, w *amWorker) {
			defer wg.Done()
			<-start
			addrs[i], errs[i] = w.mmap(fd, 8192, hostarch.ReadWrite, false)
		}(i, w)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("task %d: mmap: %v", i, err)
		}
	}

	want := []byte("shared")
	workers[0].put(t, addrs[0], want)
	for i, w := range workers {
		if got := w.get(t, addrs[i], len(want)); !bytes.Equal(got, want) {
			t.Errorf("task %d reads %q, want %q", i, got, want)
		}
	}

	impl := fd.Impl().(*fileDescription)
	impl.mu.Lock()
	file := impl.file
	impl.mu.Unlock()
	// One reference from the region and one from each mapping.
	if got, want := file.ReadRefs(), int64(1+len(workers)); got != want {
		t.Errorf("tmpfs file has %d references, want %d for one file and %d mappings", got, want, len(workers))
	}
}
