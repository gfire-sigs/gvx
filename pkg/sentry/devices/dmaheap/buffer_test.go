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

package dmaheap

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// dhConfigureMap runs ConfigureMMap on fd for a map of length bytes at offset
// off. It releases the mapping identity that the call returns.
func dhConfigureMap(w *dhWorker, fd *vfs.FileDescription, off, length uint64) error {
	var err error
	w.run(func(task *kernel.Task) {
		opts := memmap.MMapOpts{
			Offset:   off,
			Length:   length,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}
		defer func() {
			if opts.MappingIdentity != nil {
				opts.MappingIdentity.DecRef(task)
			}
		}()
		err = fd.ConfigureMMap(task, &opts)
	})
	return err
}

// TestDMAHeapBufferSeek verifies that lseek accepts only offset 0 with
// SEEK_SET or SEEK_END. SEEK_END gives the size of the buffer.
func TestDMAHeapBufferSeek(t *testing.T) {
	page := int64(hostarch.PageSize)
	for _, tc := range []struct {
		name    string
		off     int64
		whence  int32
		want    int64
		wantErr *errors.Error
	}{
		{name: "SEEK_END gives the size", off: 0, whence: linux.SEEK_END, want: 2 * page},
		{name: "SEEK_SET gives zero", off: 0, whence: linux.SEEK_SET, want: 0},
		{name: "SEEK_CUR gives EINVAL", off: 0, whence: linux.SEEK_CUR, wantErr: linuxerr.EINVAL},
		{name: "offset with SEEK_SET gives EINVAL", off: page, whence: linux.SEEK_SET, wantErr: linuxerr.EINVAL},
		{name: "negative offset gives EINVAL", off: -1, whence: linux.SEEK_END, wantErr: linuxerr.EINVAL},
		{name: "offset at the size gives EINVAL", off: 2 * page, whence: linux.SEEK_END, wantErr: linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, uint64(2*page), uint32(linux.O_RDWR))
			var got int64
			var err error
			w.run(func(task *kernel.Task) {
				got, err = buf.Seek(task, tc.off, tc.whence)
			})
			dhExpectErr(t, err, tc.wantErr)
			if tc.wantErr == nil && got != tc.want {
				t.Errorf("lseek = %d, want %d", got, tc.want)
			}
		})
	}
}

// dhSyncFlags writes the flags of DMA_BUF_IOCTL_SYNC to the scratch memory of
// w and runs the ioctl on buf.
func dhSyncFlags(t *testing.T, w *dhWorker, buf *vfs.FileDescription, flags uint64) error {
	t.Helper()
	var raw [syncLen]byte
	binary.LittleEndian.PutUint64(raw[:], flags)
	w.put(t, w.scratch, raw[:])
	return w.ioctl(t, buf, ioctlBufSync, w.scratch)
}

// TestDMAHeapBufferSync verifies the flags of DMA_BUF_IOCTL_SYNC. A sync needs
// a direction, and it accepts only the read, write, and end bits.
func TestDMAHeapBufferSync(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   uint64
		wantErr *errors.Error
	}{
		{name: "read gives no error", flags: syncRead},
		{name: "write gives no error", flags: syncWrite},
		{name: "read, write, and end give no error", flags: syncRead | syncWrite | syncEnd},
		{name: "no flags gives EINVAL", flags: 0, wantErr: linuxerr.EINVAL},
		{name: "end without a direction gives EINVAL", flags: syncEnd, wantErr: linuxerr.EINVAL},
		{name: "an unknown bit gives EINVAL", flags: syncRead | 1<<3, wantErr: linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), uint32(linux.O_RDWR))
			dhExpectErr(t, dhSyncFlags(t, w, buf, tc.flags), tc.wantErr)
		})
	}
}

// dhSetName writes the zero-terminated name to the scratch memory of w and
// runs the name ioctl cmd on buf.
func dhSetName(t *testing.T, w *dhWorker, buf *vfs.FileDescription, cmd uint32, name string) error {
	t.Helper()
	w.put(t, w.scratch, append([]byte(name), 0))
	return w.ioctl(t, buf, cmd, w.scratch)
}

// TestDMAHeapBufferSetName verifies that both name ioctls store a name of at
// most 31 bytes, and that a longer name gives EINVAL and keeps the old name.
func TestDMAHeapBufferSetName(t *testing.T) {
	name31 := string(bytes.Repeat([]byte{'n'}, maxNameBytes-1))
	name32 := string(bytes.Repeat([]byte{'n'}, maxNameBytes))
	for _, tc := range []struct {
		name    string
		cmd     uint32
		first   string
		value   string
		want    string
		wantErr *errors.Error
	}{
		{name: "32-bit name ioctl stores 31 bytes", cmd: ioctlBufSetName32, value: name31, want: name31},
		{name: "64-bit name ioctl stores 31 bytes", cmd: ioctlBufSetName64, value: name31, want: name31},
		{name: "empty name gives no error", cmd: ioctlBufSetName64, value: "", want: ""},
		{name: "32 bytes and the zero byte give EINVAL", cmd: ioctlBufSetName64, first: "keep", value: name32, want: "keep", wantErr: linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), uint32(linux.O_RDWR))
			if tc.first != "" {
				if err := dhSetName(t, w, buf, ioctlBufSetName64, tc.first); err != nil {
					t.Fatalf("set the first name: %v", err)
				}
			}
			dhExpectErr(t, dhSetName(t, w, buf, tc.cmd, tc.value), tc.wantErr)
			if got := buf.Impl().(*bufferFD).nameOf(); got != tc.want {
				t.Errorf("name %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDMAHeapBufferSetNameFault verifies that a name at an address outside
// guest memory gives EFAULT.
func TestDMAHeapBufferSetNameFault(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), uint32(linux.O_RDWR))
	dhExpectErr(t, w.ioctl(t, buf, ioctlBufSetName64, hostarch.Addr(0)), linuxerr.EFAULT)
}

// TestDMAHeapBufferMapBounds verifies that a map must end inside the buffer.
// A map that starts or ends past the size gives EINVAL.
func TestDMAHeapBufferMapBounds(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name    string
		off     uint64
		length  uint64
		wantErr *errors.Error
	}{
		{name: "whole buffer", off: 0, length: 2 * page},
		{name: "last page", off: page, length: page},
		{name: "map past the end", off: page, length: 2 * page, wantErr: linuxerr.EINVAL},
		{name: "map that starts at the end", off: 2 * page, length: page, wantErr: linuxerr.EINVAL},
		{name: "offset that overflows", off: math.MaxUint64 - page + 1, length: page, wantErr: linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, 2*page, uint32(linux.O_RDWR))
			dhExpectErr(t, dhConfigureMap(w, buf, tc.off, tc.length), tc.wantErr)
		})
	}
}

// TestDMAHeapBufferReadWriteRefused verifies that read and write on a buffer
// give EINVAL. The pages change only through a mapping.
func TestDMAHeapBufferReadWriteRefused(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), uint32(linux.O_RDWR))
	var rerr, werr error
	w.run(func(task *kernel.Task) {
		_, rerr = buf.Read(task, usermem.BytesIOSequence(make([]byte, 8)), vfs.ReadOptions{})
		_, werr = buf.Write(task, usermem.BytesIOSequence([]byte("dmaheap!")), vfs.WriteOptions{})
	})
	dhExpectErr(t, rerr, linuxerr.EINVAL)
	dhExpectErr(t, werr, linuxerr.EINVAL)
}

// TestDMAHeapHeapReadWriteRefused verifies that read and write on the heap
// give EINVAL, as they do for a buffer.
func TestDMAHeapHeapReadWriteRefused(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	heap := f.open(t, w, linux.O_RDWR)
	var rerr, werr error
	w.run(func(task *kernel.Task) {
		_, rerr = heap.Read(task, usermem.BytesIOSequence(make([]byte, 8)), vfs.ReadOptions{})
		_, werr = heap.Write(task, usermem.BytesIOSequence([]byte("dmaheap!")), vfs.WriteOptions{})
	})
	dhExpectErr(t, rerr, linuxerr.EINVAL)
	dhExpectErr(t, werr, linuxerr.EINVAL)
}

// TestDMAHeapBuffersDoNotShare verifies that two buffers have their own pages.
// A write to one buffer does not change the other.
func TestDMAHeapBuffersDoNotShare(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	page := uint64(hostarch.PageSize)
	bufA, _ := dhBuffer(t, f, w, page, uint32(linux.O_RDWR))
	bufB, _ := dhBuffer(t, f, w, page, uint32(linux.O_RDWR))
	addrA := w.mapBuffer(t, bufA)
	addrB := w.mapBuffer(t, bufB)

	w.put(t, addrA, []byte("buffer A"))
	w.put(t, addrB, []byte("buffer B"))
	if got := string(w.get(t, addrA, 8)); got != "buffer A" {
		t.Errorf("buffer A reads %q, want %q", got, "buffer A")
	}
	if got := string(w.get(t, addrB, 8)); got != "buffer B" {
		t.Errorf("buffer B reads %q, want %q", got, "buffer B")
	}
}

// TestDMAHeapBufferMappingsShare verifies that two mappings of one buffer show
// the same pages. A mapping stays readable after the buffer is closed.
func TestDMAHeapBufferMappingsShare(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	page := uint64(hostarch.PageSize)
	buf, fd := dhBuffer(t, f, w, page, uint32(linux.O_RDWR))
	first := w.mapBuffer(t, buf)
	second := w.mapBuffer(t, buf)

	w.put(t, first, []byte("shared"))
	if got := string(w.get(t, second, 6)); got != "shared" {
		t.Fatalf("second mapping reads %q, want %q", got, "shared")
	}

	dhCloseDescriptor(w, fd)
	if got := string(w.get(t, first, 6)); got != "shared" {
		t.Errorf("mapping after close reads %q, want %q", got, "shared")
	}
}

// TestDMAHeapBufferSurvivesHeapClose verifies that a buffer stays usable after
// the heap descriptor is closed.
func TestDMAHeapBufferSurvivesHeapClose(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	page := uint64(hostarch.PageSize)
	heap := f.open(t, w, linux.O_RDONLY)
	_, fd, err := dhAlloc(t, w, heap, dhAllocRequest{len: page, fdFlags: uint32(linux.O_RDWR)})
	if err != nil {
		t.Fatalf("ALLOC: %v", err)
	}
	f.release(heap)

	var buf *vfs.FileDescription
	w.run(func(task *kernel.Task) {
		buf, _ = task.FDTable().Get(fd)
	})
	if buf == nil {
		t.Fatalf("descriptor %d is not installed", fd)
	}
	f.track(buf)
	addr := w.mapBuffer(t, buf)
	w.put(t, addr, []byte("alive"))
	if got := string(w.get(t, addr, 5)); got != "alive" {
		t.Errorf("buffer after heap close reads %q, want %q", got, "alive")
	}
}

// mapBuffer maps the first page of buf shared with read and write access. It
// fails the test on an error and returns the address of the mapping.
func (w *dhWorker) mapBuffer(t *testing.T, buf *vfs.FileDescription) hostarch.Addr {
	t.Helper()
	addr, err := w.mmap(buf, uint64(hostarch.PageSize), hostarch.ReadWrite, false)
	if err != nil {
		t.Fatalf("mmap of a buffer: %v", err)
	}
	return addr
}

// nameOf returns the name that SET_NAME stored in b.
func (b *bufferFD) nameOf() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.name
}

// TestDMAHeapBufferIoctlHighBitsIgnored verifies that a buffer reads the request
// number as 32 bits, as Linux does. Bit 32 set in the register does not change SYNC.
func TestDMAHeapBufferIoctlHighBitsIgnored(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cmd   uint64
		flags uint64
	}{
		{name: "bit 32 set on SYNC gives SYNC", cmd: 1<<32 | ioctlBufSync, flags: syncRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), uint32(linux.O_RDWR))
			var raw [syncLen]byte
			binary.LittleEndian.PutUint64(raw[:], tc.flags)
			w.put(t, w.scratch, raw[:])
			dhExpectErr(t, dhIoctlRegister(w, buf, tc.cmd, w.scratch), nil)
		})
	}
}
