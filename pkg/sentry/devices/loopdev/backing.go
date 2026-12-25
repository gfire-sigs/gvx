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

package loopdev

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fileBacking is a Backing that reads and writes an open file.
//
// The fileBacking holds one reference to fd. Release drops that reference.
type fileBacking struct {
	fd *vfs.FileDescription
	// loop is the loop device of fd, or nil when fd is not a loop device.
	loop *loopDevice
	// writable is the value of fd.IsWritable when the backing was made.
	writable bool
	// dev, ino, and rdev are the identity of fd. They come from Stat when the backing was made.
	dev, ino, rdev uint64
}

// newFileBacking returns a backing for fd. It takes one reference to fd. The caller
// keeps its own reference. The file must be a regular file or a loop device. Otherwise,
// newFileBacking returns EINVAL and takes no reference.
func newFileBacking(ctx context.Context, fd *vfs.FileDescription) (*fileBacking, error) {
	stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		return nil, err
	}
	loop := loopOf(fd)
	if loop == nil && stat.Mode&linux.S_IFMT != linux.S_IFREG {
		return nil, linuxerr.EINVAL
	}
	fd.IncRef()
	return &fileBacking{
		fd:       fd,
		loop:     loop,
		writable: fd.IsWritable(),
		dev:      uint64(linux.MakeDeviceID(uint16(stat.DevMajor), stat.DevMinor)),
		ino:      stat.Ino,
		rdev:     uint64(linux.MakeDeviceID(uint16(stat.RdevMajor), stat.RdevMinor)),
	}, nil
}

// loopOf returns the loop device of fd, or nil when fd is not a loop block file.
func loopOf(fd *vfs.FileDescription) *loopDevice {
	if f, ok := fd.Impl().(*blockFile); ok {
		return f.lp
	}
	return nil
}

// Size returns the size of the file in bytes. A loop device file reports the capacity
// of its device, because the metadata of a device node has no size.
func (b *fileBacking) Size(ctx context.Context) (uint64, error) {
	if b.loop != nil {
		return b.loop.dev.Capacity(ctx)
	}
	stat, err := b.fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return 0, err
	}
	return stat.Size, nil
}

// ReadAt reads from the file at off. It passes the context of the caller to the file.
func (b *fileBacking) ReadAt(ctx context.Context, dst usermem.IOSequence, off int64) (int64, error) {
	return b.fd.PRead(ctx, dst, off, vfs.ReadOptions{})
}

// WriteAt writes to the file at off. It passes the context of the caller to the file.
func (b *fileBacking) WriteAt(ctx context.Context, src usermem.IOSequence, off int64) (int64, error) {
	return b.fd.PWrite(ctx, src, off, vfs.WriteOptions{})
}

// Writable reports whether the file was opened for writing.
func (b *fileBacking) Writable() bool {
	return b.writable
}

// Identity returns the device, inode, and rdev numbers of the file.
func (b *fileBacking) Identity() (dev, ino, rdev uint64) {
	return b.dev, b.ino, b.rdev
}

// Release drops the reference that newFileBacking took.
func (b *fileBacking) Release(ctx context.Context) {
	b.fd.DecRef(ctx)
}

// backingInfo returns the state of d that the sysfs folder of the disk shows. It
// returns false when d is unbound. It takes Device.mu only, because sysfs calls it
// under a lock of its own file system.
func (d *Device) backingInfo() (blockdev.BackingInfo, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bind == nil {
		return blockdev.BackingInfo{}, false
	}
	return blockdev.BackingInfo{
		Offset:    d.info.Offset,
		SizeLimit: d.info.SizeLimit,
		AutoClear: d.info.Flags&LO_FLAGS_AUTOCLEAR != 0,
		PartScan:  d.info.Flags&LO_FLAGS_PARTSCAN != 0,
		DirectIO:  d.info.Flags&LO_FLAGS_DIRECT_IO != 0,
	}, true
}

// backingPath returns the path of the file that lp is bound to, as seen from the
// root of the task in ctx. It returns ENOENT when lp is unbound, when its backing
// is not a file, or when the task cannot reach the file from its root. It returns
// ESRCH when ctx has no task, and ENODEV when the VFS of lp is gone.
//
// The path lookup runs with no lock of this package held. The reference that
// acquire takes keeps the file open for the lookup.
func (lp *loopDevice) backingPath(ctx context.Context) (string, error) {
	ref, _ := lp.dev.acquire()
	if ref == nil {
		return "", linuxerr.ENOENT
	}
	defer lp.dev.unref(ctx, ref)
	fb, ok := ref.b.(*fileBacking)
	if !ok {
		return "", linuxerr.ENOENT
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return "", linuxerr.ESRCH
	}
	vfsObj := lp.reg.vfs.Value()
	if vfsObj == nil {
		return "", linuxerr.ENODEV
	}
	root := t.FSContext().RootDirectory()
	defer root.DecRef(ctx)
	vd := fb.fd.VirtualDentry()
	reachable, err := vfsObj.PathnameReachable(ctx, root, vd)
	if err != nil {
		return "", err
	}
	if reachable == "" {
		return "", linuxerr.ENOENT
	}
	// PathnameWithDeleted appends " (deleted)" to the path of an unlinked file, as
	// Linux does for a file that the process still holds.
	return vfsObj.PathnameWithDeleted(ctx, root, vd)
}
