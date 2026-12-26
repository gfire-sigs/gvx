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

package virtgpu

import (
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// dmaBufFD is a DMA buffer file: the descriptor that PRIME_HANDLE_TO_FD makes
// for one resource. It holds one reference of the resource and one owner of its
// blob until Release. It belongs to no DRM file and no context, so it stays
// valid after the DRM file that exported it is closed.
//
// The size of the file is the size of the buffer, and lseek serves SEEK_SET and
// SEEK_END, as it does for a Linux DMA buffer. Two differences remain. First,
// each export makes a new file. Two exports of one resource give two files that
// share the resource and its blob, where Linux gives one file for both. Second,
// every DMA buffer file has the inode number of the anonymous file system. So a
// caller cannot use the inode number to tell two buffers apart.
type dmaBufFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	dev  *Device
	res  *sharedResource
	blob *blob

	// queue holds the waiters of poll and epoll. A DMA buffer has no implicit
	// fence, so nothing notifies it.
	queue waiter.Queue
}

var _ vfs.FileDescriptionImpl = (*dmaBufFD)(nil)

// newDMABuf returns a new DMA buffer file for r with one reference. flags are
// the open flags of the file. The caller already took one reference of r and
// one owner of its blob for the file. On an error, the caller still owns both.
func newDMABuf(ctx context.Context, d *Device, r *sharedResource, flags uint32) (*vfs.FileDescription, error) {
	vd := d.vfs.NewAnonVirtualDentry("dmabuf")
	defer vd.DecRef(ctx)

	df := &dmaBufFD{dev: d, res: r, blob: r.blob}
	if err := df.vfsfd.Init(df, flags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		DenyPRead:   true,
		DenyPWrite:  true,
		SpecialFile: true,
	}); err != nil {
		return nil, err
	}
	return &df.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (df *dmaBufFD) Release(context.Context) {
	df.res.drop(0)
	df.blob.decOwner()
}

// size returns the size of the buffer in bytes.
func (df *dmaBufFD) size() int64 {
	return int64(df.blob.guestSize)
}

// Stat implements vfs.FileDescriptionImpl.Stat. It gives the metadata of an
// anonymous file, with the size of the buffer.
func (df *dmaBufFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	vd := df.vfsfd.VirtualDentry()
	stat, err := df.dev.vfs.StatAt(ctx, auth.CredentialsFromContext(ctx), &vfs.PathOperation{Root: vd, Start: vd}, &opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.Size = uint64(df.size())
	stat.Mask |= linux.STATX_SIZE
	return stat, nil
}

// StatFS implements vfs.FileDescriptionImpl.StatFS. It gives the data of the
// anonymous file system that holds the file.
func (df *dmaBufFD) StatFS(ctx context.Context) (linux.Statfs, error) {
	vd := df.vfsfd.VirtualDentry()
	return df.dev.vfs.StatFSAt(ctx, auth.CredentialsFromContext(ctx), &vfs.PathOperation{Root: vd, Start: vd})
}

// SetStat implements vfs.FileDescriptionImpl.SetStat. The size of a DMA buffer
// is fixed, so a request to change it gives EINVAL. Like an anonymous file, the
// file ignores a change of any other field.
func (df *dmaBufFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// Seek implements vfs.FileDescriptionImpl.Seek. The file has no position that
// a read or write moves. Only the offset 0 from the start or from the end is
// valid, so that a caller can learn the size of the buffer.
func (df *dmaBufFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	switch whence {
	case linux.SEEK_SET:
		return 0, nil
	case linux.SEEK_END:
		return df.size(), nil
	default:
		return 0, linuxerr.EINVAL
	}
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. It maps the
// backing of the resource, as a mapping through the render node does. The file
// offset is the offset in the backing.
func (df *dmaBufFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if opts.Private {
		return linuxerr.EINVAL
	}
	end := opts.Offset + opts.Length
	if end < opts.Offset || end > df.blob.guestSize {
		return linuxerr.EINVAL
	}
	if err := df.blob.ConfigureMMap(opts); err != nil {
		return err
	}
	// The file holds an owner of the blob, and the caller holds the file.
	opts.MappingIdentity = newBlobMapping(df.blob, &df.vfsfd)
	opts.Mappable = df.blob
	return nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. DMA_BUF_IOCTL_SYNC reads its
// argument and gives 0: the backing is one shared memory, so no access needs a
// flush. The call does not validate the flag bits, because the public
// description of the request names the flags but gives no values for them. Every
// other request, also one with the same number and another direction or size,
// gives ENOTTY.
func (df *dmaBufFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	if args[1].Uint() != cmdDMABufSync {
		return 0, linuxerr.ENOTTY
	}
	var sync [unsafe.Sizeof(dmaBufSync{})]byte
	if _, err := uio.CopyIn(ctx, args[2].Pointer(), sync[:], usermem.IOOpts{}); err != nil {
		return 0, linuxerr.EFAULT
	}
	return 0, nil
}

// Readiness implements waiter.Waitable.Readiness. A DMA buffer with no implicit
// fence is ready for every access.
func (df *dmaBufFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return mask & (waiter.ReadableEvents | waiter.WritableEvents)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (df *dmaBufFD) EventRegister(e *waiter.Entry) error {
	df.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (df *dmaBufFD) EventUnregister(e *waiter.Entry) {
	df.queue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (df *dmaBufFD) Epollable() bool {
	return true
}
