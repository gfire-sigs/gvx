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

package ext4ro

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// loopMajor is the block major number of the loop devices.
const loopMajor = 7

// FilesystemType is the file system type ext4 of an Android guest. A mount
// names a loop device, and the mount reads the image of that device. A mount
// with InternalData goes to Inner, the volume driver of the Sentry.
//
// The file system type gets no mount flags. MS_RDONLY sets the read-only flag of
// the mount, so that mount shows ro. Only a mount without MS_RDONLY shows rw. The
// image refuses every write with EROFS, so the write fails on both mounts.
type FilesystemType struct {
	// Inner serves the mounts that carry InternalData.
	Inner vfs.FilesystemType
}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string {
	return "ext4"
}

// Release implements vfs.FilesystemType.Release. It releases Inner, when Inner is set.
func (f FilesystemType) Release(ctx context.Context) {
	if f.Inner != nil {
		f.Inner.Release(ctx)
	}
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem. The source is the
// block special file of a loop device. The mount holds the device until the
// file system is released. The source path resolves in the root and the working
// directory of the calling task, so the context must be a task context.
func (f FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	if opts.InternalData != nil {
		if f.Inner == nil {
			return nil, nil, linuxerr.ENODEV
		}
		return f.Inner.GetFilesystem(ctx, vfsObj, creds, source, opts)
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return nil, nil, linuxerr.EINVAL
	}
	if creds == nil || !creds.HasRootCapability(linux.CAP_SYS_ADMIN) {
		return nil, nil, linuxerr.EPERM
	}
	dev, err := loopDeviceAt(ctx, t, vfsObj, creds, source)
	if err != nil {
		return nil, nil, err
	}
	mnt, err := dev.Mount(ctx)
	if err != nil {
		return nil, nil, err
	}
	size, err := dev.Capacity(ctx)
	if err != nil {
		mnt.Release(ctx)
		return nil, nil, err
	}
	b := &loopBacking{
		dev:    dev,
		mnt:    mnt,
		sctx:   t.Kernel().SupervisorContext(),
		size:   int64(size),
		source: source,
	}
	return NewFilesystem(ctx, vfsObj, creds, f, b)
}

// loopDeviceAt returns the loop device that the path source names. It returns
// ENOENT when source does not exist, and ENOTBLK when source is not a block
// special file of major 7. It returns ENXIO when the registry or the device
// does not exist.
func loopDeviceAt(ctx context.Context, t *kernel.Task, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string) (*loopdev.Device, error) {
	root := t.FSContext().RootDirectory()
	defer root.DecRef(ctx)
	path := fspath.Parse(source)
	// An absolute path starts at the root. The VFS requires Start == Root for it.
	// Start borrows the reference of Root in that case.
	start := root
	if !path.Absolute {
		start = t.FSContext().WorkingDirectory()
		defer start.DecRef(ctx)
	}
	pop := &vfs.PathOperation{
		Root:               root,
		Start:              start,
		Path:               path,
		FollowFinalSymlink: true,
	}
	st, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		return nil, err
	}
	if st.Mode&linux.S_IFMT != linux.S_IFBLK || st.RdevMajor != loopMajor {
		return nil, linuxerr.ENOTBLK
	}
	if err := vfs.GenericCheckPermissions(creds, vfs.MayRead, linux.FileMode(st.Mode), nil, auth.KUID(st.UID), auth.KGID(st.GID)); err != nil {
		return nil, err
	}
	reg := loopdev.Of(vfsObj)
	if reg == nil {
		return nil, linuxerr.ENXIO
	}
	dev := reg.Device(st.RdevMinor)
	if dev == nil {
		return nil, linuxerr.ENXIO
	}
	return dev, nil
}

// loopBacking reads the image of a mounted loop device. It holds the mount
// reference of the device, and Release drops that reference.
type loopBacking struct {
	// dev is the loop device of the image.
	dev *loopdev.Device
	// mnt is the mount reference of dev.
	mnt *loopdev.MountRef
	// sctx is the supervisor context of the kernel. The reads use it.
	sctx context.Context
	// size is the capacity of dev when the image was mounted.
	size int64
	// source is the source string of the mount, as mount(2) received it.
	source string
}

// Source implements sourcedBacking.Source. It returns the source string of the mount.
func (b *loopBacking) Source() string {
	return b.source
}

// ReadAt implements image.Source.ReadAt. It reads the device at off.
func (b *loopBacking) ReadAt(p []byte, off int64) (int, error) {
	n, err := b.dev.ReadAt(b.sctx, usermem.BytesIOSequence(p), off)
	return int(n), err
}

// Size implements Backing.Size. It returns the capacity of the device at the mount.
func (b *loopBacking) Size() int64 {
	return b.size
}

// Release implements Backing.Release. It drops the mount reference of the device.
func (b *loopBacking) Release(ctx context.Context) {
	b.mnt.Release(ctx)
}

// ReadOnlyImage reports that the file system mounts a read-only image. The
// overlay file system refuses such a file system as its upper layer.
func (*filesystem) ReadOnlyImage() bool {
	return true
}
