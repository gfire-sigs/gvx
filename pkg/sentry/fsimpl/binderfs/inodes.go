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

package binderfs

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// dirInode is a directory of binderfs: the root, features, or binder_logs.
type dirInode struct {
	dirInodeRefs
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeDirectoryNoNewChildren
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeNotAnonymous
	kernfs.InodeFSOwned
	kernfs.OrderedChildren

	fs       *filesystem
	locks    vfs.FileLocks
	writable bool
}

var _ kernfs.Inode = (*dirInode)(nil)

// newDirInode returns a directory of mode 0755. Only a writable directory
// accepts the unlink of a device.
func (fs *filesystem) newDirInode(ctx context.Context, creds *auth.Credentials, writable bool) *dirInode {
	d := &dirInode{fs: fs, writable: writable}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|0o755)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: writable})
	d.InitRefs()
	return d
}

// DecRef implements kernfs.Inode.DecRef. The last reference destroys the children.
func (d *dirInode) DecRef(ctx context.Context) {
	d.dirInodeRefs.DecRef(func() { d.Destroy(ctx) })
}

// Open implements kernfs.Inode.Open.
func (d *dirInode) Open(ctx context.Context, rp *vfs.ResolvingPath, dentry *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), dentry, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// Keep implements kernfs.Inode.Keep. The directories exist only in memory, so
// the dentry cache must not evict them.
func (*dirInode) Keep() bool {
	return true
}

// StatFS implements kernfs.Inode.StatFS.
func (*dirInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}

// Unlink implements kernfs.Inode.Unlink. Only a binder device can be removed.
// The other entries are fixed, and binder-control stays. The minor number of the
// device returns to the pool. An open file of the device keeps the number in its
// stat until it closes, so a new device can then report the same number.
func (d *dirInode) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	dev, ok := child.(*deviceInode)
	if !ok {
		return linuxerr.EPERM
	}
	d.fs.devMu.Lock()
	defer d.fs.devMu.Unlock()
	if err := d.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	d.fs.devices--
	d.fs.freeMinorLocked(dev.minor)
	return nil
}

// HasChildren implements kernfs.Inode.HasChildren. kernfs asks it only before
// RmDir. A fixed directory reports no children, so rmdir fails with EPERM for
// every state of the directory, as on Linux where the directory has no rmdir.
func (d *dirInode) HasChildren() bool {
	return d.writable && d.OrderedChildren.HasChildren()
}

// Rename implements kernfs.Inode.Rename. No entry of binderfs moves.
func (*dirInode) Rename(context.Context, string, string, kernfs.Inode, kernfs.Inode) error {
	return linuxerr.EPERM
}

// RmDir implements kernfs.Inode.RmDir. No directory of binderfs is removed.
func (*dirInode) RmDir(context.Context, string, kernfs.Inode) error {
	return linuxerr.EPERM
}

// deviceInode is a binder device node. Its open starts a process of the device.
type deviceInode struct {
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeAlwaysValid
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	// dev is the device. Each open file of the device joins its domain.
	dev *binder.Device
	// major and minor are the device numbers that Stat reports.
	major, minor uint32
}

var _ kernfs.Inode = (*deviceInode)(nil)

// newDevice returns a device inode with a new domain and the minor number
// that the caller reserved.
func (fs *filesystem) newDevice(ctx context.Context, creds *auth.Credentials, minor uint32) *deviceInode {
	d := &deviceInode{dev: binder.NewDevice(), major: fs.major, minor: minor}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeCharacterDevice|0o600)
	return d
}

// Open implements kernfs.Inode.Open. It opens a process of the device.
func (d *deviceInode) Open(ctx context.Context, rp *vfs.ResolvingPath, dentry *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	return d.dev.OpenFile(ctx, rp.Mount(), dentry.VFSDentry(), opts.Flags)
}

// Keep implements kernfs.Inode.Keep. The devices exist only in memory, so the
// dentry cache must not evict them.
func (*deviceInode) Keep() bool {
	return true
}

// Stat implements kernfs.Inode.Stat. It reports the device numbers.
func (d *deviceInode) Stat(ctx context.Context, vfsfs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := d.InodeAttrs.Stat(ctx, vfsfs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.RdevMajor = d.major
	stat.RdevMinor = d.minor
	return stat, nil
}

// SetStat implements kernfs.Inode.SetStat. A device has no size, so truncate
// fails.
func (d *deviceInode) SetStat(ctx context.Context, vfsfs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		return linuxerr.EINVAL
	}
	return d.InodeAttrs.SetStat(ctx, vfsfs, creds, opts)
}

// StatFS implements kernfs.Inode.StatFS.
func (*deviceInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}

// controlInode is binder-control. Its open returns a file that answers
// BINDER_CTL_ADD.
type controlInode struct {
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeAlwaysValid
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	fs *filesystem
}

var _ kernfs.Inode = (*controlInode)(nil)

// newControlInode returns binder-control with mode 0600 and minor number 0.
func (fs *filesystem) newControlInode(ctx context.Context, creds *auth.Credentials) *controlInode {
	c := &controlInode{fs: fs}
	c.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeCharacterDevice|0o600)
	return c
}

// Open implements kernfs.Inode.Open.
func (c *controlInode) Open(ctx context.Context, rp *vfs.ResolvingPath, dentry *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &controlFD{fs: c.fs}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), rp.Mount(), dentry.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// Keep implements kernfs.Inode.Keep. The control device exists only in memory,
// so the dentry cache must not evict it.
func (*controlInode) Keep() bool {
	return true
}

// Stat implements kernfs.Inode.Stat. It reports the device numbers.
func (c *controlInode) Stat(ctx context.Context, vfsfs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := c.InodeAttrs.Stat(ctx, vfsfs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.RdevMajor = c.fs.major
	stat.RdevMinor = controlMinor
	return stat, nil
}

// SetStat implements kernfs.Inode.SetStat. A device has no size, so truncate
// fails.
func (c *controlInode) SetStat(ctx context.Context, vfsfs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		return linuxerr.EINVAL
	}
	return c.InodeAttrs.SetStat(ctx, vfsfs, creds, opts)
}

// StatFS implements kernfs.Inode.StatFS.
func (*controlInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}

// controlFD is an open of binder-control. It answers BINDER_CTL_ADD.
type controlFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	fs *filesystem
}

var _ vfs.FileDescriptionImpl = (*controlFD)(nil)

// Release implements vfs.FileDescriptionImpl.Release.
func (*controlFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. It needs a task, and it
// returns ESRCH without one. Only BINDER_CTL_ADD is known.
func (fd *controlFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	switch args[1].Uint() {
	case linux.BINDER_CTL_ADD:
		return 0, fd.fs.addDevice(ctx, auth.CredentialsFromContext(ctx), t, args[2].Pointer())
	default:
		return 0, linuxerr.EINVAL
	}
}

// fileInode is a read-only file of binderfs. Its contents are fixed.
type fileInode struct {
	kernfs.DynamicBytesFile
}

// newFileInode returns a read-only file with mode 0444 and the contents data.
func (fs *filesystem) newFileInode(ctx context.Context, creds *auth.Credentials, data string) *fileInode {
	f := &fileInode{}
	f.DynamicBytesFile.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), &vfs.StaticData{Data: data}, 0o444)
	return f
}

// StatFS implements kernfs.Inode.StatFS.
func (*fileInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.BINDERFS_SUPER_MAGIC), nil
}
