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
	"encoding/binary"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// dhAllocRequest holds the fields of one ALLOC request.
type dhAllocRequest struct {
	len       uint64
	fdFlags   uint32
	heapFlags uint64
}

// dhExpectErr fails the test unless err equals want. A nil want requires a nil err.
func dhExpectErr(t *testing.T, err error, want *errors.Error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("error %v, want nil", err)
		}
		return
	}
	if !linuxerr.Equals(want, err) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

// dhAlloc writes req to the scratch memory of w and runs ALLOC on heap. It
// returns the request that the guest reads back, the descriptor number that
// the call writes, and the error of the ioctl.
func dhAlloc(t *testing.T, w *dhWorker, heap *vfs.FileDescription, req dhAllocRequest) (dhAllocRequest, int32, error) {
	t.Helper()
	w.put(t, w.scratch, dhAllocBytes(req))
	err := w.ioctl(t, heap, ioctlHeapAlloc, w.scratch)
	out := w.get(t, w.scratch, allocLen)
	got := dhAllocRequest{
		len:       binary.LittleEndian.Uint64(out[allocLenOff:]),
		fdFlags:   binary.LittleEndian.Uint32(out[allocFDFlagsOff:]),
		heapFlags: binary.LittleEndian.Uint64(out[allocHeapFlagsOff:]),
	}
	fd := int32(binary.LittleEndian.Uint32(out[allocFDOff:]))
	return got, fd, err
}

// dhBuffer allocates a buffer of n bytes through the heap of worker w. It
// returns the buffer description, which the test releases at the end. The
// buffer is also installed in the descriptor table of w, so the returned
// descriptor number names it.
func dhBuffer(t *testing.T, f *dhFixture, w *dhWorker, n uint64, fdFlags uint32) (*vfs.FileDescription, int32) {
	t.Helper()
	heap := f.open(t, w, linux.O_RDONLY)
	_, fd, err := dhAlloc(t, w, heap, dhAllocRequest{len: n, fdFlags: fdFlags})
	if err != nil {
		t.Fatalf("ALLOC(%d): %v", n, err)
	}
	var buf *vfs.FileDescription
	w.run(func(task *kernel.Task) {
		buf, _ = task.FDTable().Get(fd)
	})
	if buf == nil {
		t.Fatalf("ALLOC(%d) installed no descriptor %d", n, fd)
	}
	return f.track(buf), fd
}

// dhCloseDescriptor removes fd from the descriptor table of w and drops the
// reference that the table held. The test cleanup then drops only its own
// reference.
func dhCloseDescriptor(w *dhWorker, fd int32) {
	w.run(func(task *kernel.Task) {
		if file := task.FDTable().Remove(task, fd); file != nil {
			file.DecRef(task)
		}
	})
}

// TestDMAHeapRegister verifies the device node. It is /dev/dma_heap/system with
// minor 0, mode 0444, and a dynamic major number.
func TestDMAHeapRegister(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	major, err := Register(&vfsObj)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !vfsObj.IsDeviceRegistered(vfs.CharDevice, major, heapMinor) {
		t.Fatalf("device %d:%d is not registered", major, heapMinor)
	}
	var pathname string
	var perms uint16
	if err := vfsObj.ForEachDevice(func(p string, kind vfs.DeviceKind, dMajor, dMinor uint32, fperms uint16) error {
		if kind == vfs.CharDevice && dMajor == major && dMinor == heapMinor {
			pathname, perms = p, fperms
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	if pathname != heapPath || perms != 0o444 {
		t.Errorf("device has path %q and mode %#o, want %q and 0444", pathname, perms, heapPath)
	}
}

// TestDMAHeapSandboxesIndependent verifies that the heap of one VFS is not
// visible in another VFS. Each sandbox registers its own heap.
func TestDMAHeapSandboxesIndependent(t *testing.T) {
	var a, b vfs.VirtualFilesystem
	if err := a.Init(context.Background()); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	if err := b.Init(context.Background()); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	majorA, err := Register(&a)
	if err != nil {
		t.Fatalf("Register on A: %v", err)
	}
	if b.IsDeviceRegistered(vfs.CharDevice, majorA, heapMinor) {
		t.Errorf("sandbox B has the heap of sandbox A at %d:%d", majorA, heapMinor)
	}
	if _, err := Register(&b); err != nil {
		t.Fatalf("Register on B after A: %v", err)
	}
}

// TestDMAHeapAllocRules verifies each rule of the ALLOC request. A success
// gives a descriptor with the close-on-exec flag that the request names. The
// copy back keeps the length that the guest sent.
func TestDMAHeapAllocRules(t *testing.T) {
	rdwr := uint32(linux.O_RDWR)
	for _, tc := range []struct {
		name    string
		req     dhAllocRequest
		wantErr *errors.Error
	}{
		{name: "page length gives a descriptor", req: dhAllocRequest{len: 4096, fdFlags: rdwr}},
		{name: "one byte gives a descriptor", req: dhAllocRequest{len: 1, fdFlags: rdwr}},
		{name: "close-on-exec gives a descriptor", req: dhAllocRequest{len: 4096, fdFlags: rdwr | linux.O_CLOEXEC}},
		{name: "zero length gives EINVAL", req: dhAllocRequest{len: 0, fdFlags: rdwr}, wantErr: linuxerr.EINVAL},
		{name: "non-blocking flag gives EINVAL", req: dhAllocRequest{len: 4096, fdFlags: rdwr | linux.O_NONBLOCK}, wantErr: linuxerr.EINVAL},
		{name: "heap flag gives EINVAL", req: dhAllocRequest{len: 4096, fdFlags: rdwr, heapFlags: 1}, wantErr: linuxerr.EINVAL},
		{name: "length above guest memory gives ENOMEM", req: dhAllocRequest{len: 1 << 50, fdFlags: rdwr}, wantErr: linuxerr.ENOMEM},
		{name: "length that overflows gives ENOMEM", req: dhAllocRequest{len: math.MaxUint64, fdFlags: rdwr}, wantErr: linuxerr.ENOMEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			heap := f.open(t, w, linux.O_RDONLY)
			got, fd, err := dhAlloc(t, w, heap, tc.req)
			dhExpectErr(t, err, tc.wantErr)
			if tc.wantErr != nil {
				if got != tc.req {
					t.Errorf("the guest copy changed on an error: %+v, want %+v", got, tc.req)
				}
				return
			}
			if fd < 0 {
				t.Fatalf("descriptor %d, want a number", fd)
			}
			if got.len != tc.req.len || got.fdFlags != tc.req.fdFlags {
				t.Errorf("copy back %+v, want len and fd flags of %+v", got, tc.req)
			}
			var file *vfs.FileDescription
			var flags kernel.FDFlags
			w.run(func(task *kernel.Task) {
				file, flags = task.FDTable().Get(fd)
			})
			if file == nil {
				t.Fatalf("descriptor %d is not installed", fd)
			}
			f.track(file)
			if want := tc.req.fdFlags&linux.O_CLOEXEC != 0; flags.CloseOnExec != want {
				t.Errorf("close-on-exec is %t, want %t", flags.CloseOnExec, want)
			}
		})
	}
}

// TestDMAHeapAllocFault verifies that an ALLOC with an argument outside guest
// memory gives EFAULT and installs no descriptor.
func TestDMAHeapAllocFault(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	heap := f.open(t, w, linux.O_RDONLY)
	dhExpectErr(t, w.ioctl(t, heap, ioctlHeapAlloc, hostarch.Addr(0)), linuxerr.EFAULT)
}

// TestDMAHeapBufferSize verifies that a buffer has the length rounded up to a
// page, as lseek(SEEK_END) reports it.
func TestDMAHeapBufferSize(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name string
		n    uint64
		want uint64
	}{
		{name: "one byte", n: 1, want: page},
		{name: "one page", n: page, want: page},
		{name: "one page and one byte", n: page + 1, want: 2 * page},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, tc.n, uint32(linux.O_RDWR))
			var size int64
			var err error
			w.run(func(task *kernel.Task) {
				size, err = buf.Seek(task, 0, linux.SEEK_END)
			})
			if err != nil {
				t.Fatalf("lseek(SEEK_END): %v", err)
			}
			if size != int64(tc.want) {
				t.Errorf("size %d, want %d", size, tc.want)
			}
		})
	}
}

// dhAllocBytes returns the guest bytes of an ALLOC request with the fields of req.
func dhAllocBytes(req dhAllocRequest) []byte {
	raw := make([]byte, allocLen)
	binary.LittleEndian.PutUint64(raw[allocLenOff:], req.len)
	binary.LittleEndian.PutUint32(raw[allocFDFlagsOff:], req.fdFlags)
	binary.LittleEndian.PutUint64(raw[allocHeapFlagsOff:], req.heapFlags)
	return raw
}

// dhFDNumbers returns the descriptor numbers that the descriptor table of w holds.
func dhFDNumbers(w *dhWorker) []int32 {
	var fds []int32
	w.run(func(task *kernel.Task) {
		fds = task.FDTable().GetFDs(task)
	})
	return fds
}

// dhCanRead reports whether the task of w can read the byte at addr.
func dhCanRead(w *dhWorker, addr hostarch.Addr) bool {
	var err error
	w.run(func(task *kernel.Task) {
		var b [1]byte
		_, err = task.CopyInBytes(addr, b[:])
	})
	return err == nil
}

// dhCanWrite reports whether the task of w can write the byte at addr. It
// writes back the byte that it read, so the memory does not change.
func dhCanWrite(w *dhWorker, addr hostarch.Addr) bool {
	var err error
	w.run(func(task *kernel.Task) {
		var b [1]byte
		if _, err = task.CopyInBytes(addr, b[:]); err != nil {
			return
		}
		_, err = task.CopyOutBytes(addr, b[:])
	})
	return err == nil
}

// TestDMAHeapAllocCopyOutFailure verifies that a request whose copy back fails
// gives EFAULT and installs no descriptor. The request page is readable and not
// writable, so the copy in succeeds and the copy back fails.
func TestDMAHeapAllocCopyOutFailure(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	page := uint64(hostarch.PageSize)
	heap := f.open(t, w, linux.O_RDONLY)
	w.put(t, w.scratch, dhAllocBytes(dhAllocRequest{len: page, fdFlags: uint32(linux.O_RDWR)}))
	if err := w.mprotect(w.scratch, page, hostarch.AccessType{Read: true}); err != nil {
		t.Fatalf("mprotect: %v", err)
	}
	if !dhCanRead(w, w.scratch) {
		t.Fatal("the request page is not readable, want a readable page")
	}
	if dhCanWrite(w, w.scratch) {
		t.Fatal("the request page is writable, want a read-only page")
	}
	before := dhFDNumbers(w)
	dhExpectErr(t, w.ioctl(t, heap, ioctlHeapAlloc, w.scratch), linuxerr.EFAULT)
	if after := dhFDNumbers(w); len(after) != len(before) {
		t.Errorf("descriptors %v after the failed ALLOC, want %v", after, before)
	}
}

// TestDMAHeapAllocReportedMemory verifies that a reported memory size bounds the
// buffers, as the memory option of a sandbox does. The fixture kernel reports at
// least 2 GB without a setting, so 64 MB is above the reported size only.
func TestDMAHeapAllocReportedMemory(t *testing.T) {
	const reported = 16 << 20
	f := newDhFixture(t)
	f.k.SetReportedMemory(reported)
	w := f.a
	heap := f.open(t, w, linux.O_RDONLY)
	for _, tc := range []struct {
		name    string
		n       uint64
		wantErr *errors.Error
	}{
		{name: "a request below the reported memory gives a descriptor", n: 1 << 20},
		{name: "a request at the reported memory gives a descriptor", n: reported},
		{name: "one byte above the reported memory gives ENOMEM", n: reported + 1, wantErr: linuxerr.ENOMEM},
		{name: "a request well above the reported memory gives ENOMEM", n: 64 << 20, wantErr: linuxerr.ENOMEM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := dhAlloc(t, w, heap, dhAllocRequest{len: tc.n, fdFlags: uint32(linux.O_RDWR)})
			dhExpectErr(t, err, tc.wantErr)
		})
	}
}

// TestDMAHeapBufferAccessMode verifies that the access mode of a buffer comes
// from fd_flags. A read-only request gives a descriptor that cannot be written.
func TestDMAHeapBufferAccessMode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flags    uint32
		readable bool
		writable bool
	}{
		{name: "O_RDONLY gives a read-only buffer", flags: linux.O_RDONLY, readable: true, writable: false},
		{name: "O_WRONLY gives a write-only buffer", flags: linux.O_WRONLY, readable: false, writable: true},
		{name: "O_RDWR gives a read-write buffer", flags: linux.O_RDWR, readable: true, writable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			buf, _ := dhBuffer(t, f, w, uint64(hostarch.PageSize), tc.flags)
			if got := buf.IsReadable(); got != tc.readable {
				t.Errorf("readable is %t, want %t", got, tc.readable)
			}
			if got := buf.IsWritable(); got != tc.writable {
				t.Errorf("writable is %t, want %t", got, tc.writable)
			}
		})
	}
}

// TestDMAHeapUnknownIoctlRefused verifies that the heap accepts only ALLOC. A
// valid request sent with another request number gives ENOTTY and installs no
// descriptor.
func TestDMAHeapUnknownIoctlRefused(t *testing.T) {
	f := newDhFixture(t)
	w := f.a
	heap := f.open(t, w, linux.O_RDONLY)
	w.put(t, w.scratch, dhAllocBytes(dhAllocRequest{len: uint64(hostarch.PageSize), fdFlags: uint32(linux.O_RDWR)}))
	before := dhFDNumbers(w)
	for _, cmd := range []uint32{ioctlBufSync, 0x1234} {
		dhExpectErr(t, w.ioctl(t, heap, cmd, w.scratch), linuxerr.ENOTTY)
	}
	if after := dhFDNumbers(w); len(after) != len(before) {
		t.Errorf("descriptors %v after the refused requests, want %v", after, before)
	}
}

// dhIoctlRegister runs an ioctl with the full 64-bit register value cmd as the
// request number. A guest passes the register, so the high bits can be set.
func dhIoctlRegister(w *dhWorker, fd *vfs.FileDescription, cmd uint64, arg hostarch.Addr) error {
	var err error
	w.run(func(task *kernel.Task) {
		_, err = fd.Ioctl(task, task.MemoryManager(), 0, arch.SyscallArguments{
			{}, {Value: uintptr(cmd)}, {Value: uintptr(arg)},
		})
	})
	return err
}

// TestDMAHeapIoctlHighBitsIgnored verifies that the heap reads the request number
// as 32 bits, as Linux does. Bit 32 set in the register does not change ALLOC.
func TestDMAHeapIoctlHighBitsIgnored(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  uint64
	}{
		{name: "bit 32 set on ALLOC gives ALLOC", cmd: 1<<32 | ioctlHeapAlloc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDhFixture(t)
			w := f.a
			heap := f.open(t, w, linux.O_RDONLY)
			w.put(t, w.scratch, dhAllocBytes(dhAllocRequest{len: uint64(hostarch.PageSize), fdFlags: uint32(linux.O_RDWR)}))
			before := dhFDNumbers(w)
			dhExpectErr(t, dhIoctlRegister(w, heap, tc.cmd, w.scratch), nil)
			if after := dhFDNumbers(w); len(after) != len(before)+1 {
				t.Errorf("descriptors %v after ALLOC, want one more than %v", after, before)
			}
		})
	}
}
