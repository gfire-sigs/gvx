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

// Package dmaheap implements /dev/dma_heap/system, the DMA buffer heap of an
// Android guest.
//
// The heap allocates buffers. A buffer is a file whose pages are memory of the
// sandbox. Android uses the heap to find out whether the guest has a hardware
// buffer path, so the software codecs start only after the heap exists.
package dmaheap

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Register registers /dev/dma_heap/system in vfsObj. The major number is
// dynamic, so each VFS gets its own number, and Register returns it.
func Register(vfsObj *vfs.VirtualFilesystem) (uint32, error) {
	major, err := vfsObj.GetDynamicCharDevMajor()
	if err != nil {
		return 0, err
	}
	if err := vfsObj.RegisterDevice(vfs.CharDevice, major, heapMinor, heapDevice{}, &vfs.RegisterDeviceOptions{
		GroupName: heapGroupName,
		Pathname:  heapPath,
		FilePerms: heapPerms,
	}); err != nil {
		return 0, err
	}
	return major, nil
}

// heapDevice implements vfs.Device for the heap.
type heapDevice struct{}

// Open implements vfs.Device.Open. Every open mode succeeds. The heap has no
// data to read or write, so only ALLOC does work on the descriptor.
func (heapDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &heapFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// heapFD implements vfs.FileDescriptionImpl for the heap. Its read and write
// methods come from vfs.FileDescriptionDefaultImpl and return EINVAL.
type heapFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release. The heap holds no
// resources. Each buffer holds its own reference.
func (fd *heapFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The heap accepts ALLOC only.
func (fd *heapFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	cmd := args[1].Uint()
	if cmd != ioctlHeapAlloc {
		return 0, linuxerr.ENOTTY
	}
	return 0, fd.alloc(ctx, t, args[2].Pointer())
}

// alloc serves ALLOC. It reads the request at arg, creates a buffer, installs
// the buffer in the descriptor table of t, and writes the request back with the
// descriptor number.
func (fd *heapFD) alloc(ctx context.Context, t *kernel.Task, arg hostarch.Addr) error {
	var raw [allocLen]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return linuxerr.EFAULT
	}
	var req allocation
	req.unmarshal(raw[:])
	if err := req.validate(); err != nil {
		return err
	}
	k := t.Kernel()
	size, err := bufferSize(k, req.len)
	if err != nil {
		return err
	}
	creds := auth.CredentialsFromContext(ctx)
	pages, err := tmpfs.NewZeroFile(ctx, creds, k.ShmMount(), size)
	if err != nil {
		return err
	}
	buf := &bufferFD{pages: pages, size: size}
	// The buffer keeps the access mode of the request. The close-on-exec flag
	// belongs to the descriptor, so the file description does not get it.
	if err := buf.vfsfd.Init(buf, req.fdFlags&^linux.O_CLOEXEC, creds, fd.vfsfd.Mount(), fd.vfsfd.Dentry(), &vfs.FileDescriptionOptions{
		SpecialFile: true,
	}); err != nil {
		pages.DecRef(ctx)
		return err
	}
	// The table takes its own reference. The creation reference ends here, so
	// closing the last descriptor releases the buffer and its pages.
	num, err := t.NewFDFrom(0, &buf.vfsfd, kernel.FDFlags{CloseOnExec: req.fdFlags&linux.O_CLOEXEC != 0})
	buf.vfsfd.DecRef(ctx)
	if err != nil {
		return err
	}
	req.fd = uint32(num)
	req.marshal(raw[:])
	if _, err := t.CopyOutBytes(arg, raw[:]); err != nil {
		if file := t.FDTable().Remove(ctx, num); file != nil {
			file.DecRef(ctx)
		}
		return linuxerr.EFAULT
	}
	return nil
}

// bufferSize returns the size of a buffer that holds n bytes. It rounds n up to
// a page. It gives ENOMEM when the rounded size overflows or when the guest of k
// does not have that much memory.
func bufferSize(k *kernel.Kernel, n uint64) (uint64, error) {
	size, ok := hostarch.Addr(n).RoundUp()
	if !ok {
		return 0, linuxerr.ENOMEM
	}
	total, err := guestMemory(k)
	if err != nil {
		return 0, err
	}
	if uint64(size) > total {
		return 0, linuxerr.ENOMEM
	}
	return uint64(size), nil
}

// guestMemory returns the memory size that the guest of k reports. It is the
// size that the configuration sets. Without a setting, it is the size that
// sysinfo(2) derives from the memory file.
func guestMemory(k *kernel.Kernel) (uint64, error) {
	if reported, ok := k.ReportedMemory(); ok {
		return reported, nil
	}
	mf := k.MemoryFile()
	used, err := mf.TotalUsage()
	if err != nil {
		return 0, err
	}
	return usage.TotalMemory(mf.TotalSize(), used), nil
}
