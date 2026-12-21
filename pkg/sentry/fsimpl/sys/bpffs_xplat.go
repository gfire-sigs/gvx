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

package sys

import (
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Linux creates the empty directory /sys/fs/bpf at boot. User space mounts
// bpffs on it. The filesystem type "bpf" holds directories and the regular
// files of pinned BPF objects. Only the pin command of Android guests creates
// a regular file. Programs that mount bpffs, such as the Calico init
// container, see the magic number and the mount entry of Linux.

const (
	// BPFName is the name of the bpffs filesystem type.
	BPFName = "bpf"

	// bpfFSMagic is BPF_FS_MAGIC in include/uapi/linux/magic.h.
	bpfFSMagic = 0xcafe4a11

	// bpfRootMode is the root mode of Linux bpffs: S_ISVTX | 0777.
	bpfRootMode = linux.FileMode(0777 | linux.ModeSticky)
)

// BPFFilesystemType implements vfs.FilesystemType for bpffs.
//
// +stateify savable
type BPFFilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (BPFFilesystemType) Name() string {
	return BPFName
}

// Release implements vfs.FilesystemType.Release.
func (BPFFilesystemType) Release(context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem. It accepts the
// data string of Linux without any option.
func (t BPFFilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, _ string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}
	fs := &bpfFilesystem{}
	fs.devMinor = devMinor
	fs.MaxCachedDentries = defaultMaxCachedDentries
	fs.VFSFilesystem().Init(vfsObj, &t, fs)

	root := fs.newBPFDir(ctx, creds, bpfRootMode)
	fs.root = &root.dir
	var rootD kernfs.Dentry
	rootD.InitRoot(&fs.Filesystem, root)
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// bpfFilesystem is a bpffs instance. It shares the kernfs plumbing of sysfs.
//
// +stateify savable
type bpfFilesystem struct {
	filesystem
}

// MountOptions implements vfs.FilesystemImpl.MountOptions. Linux bpffs shows
// no option of this kernel.
func (*bpfFilesystem) MountOptions() string {
	return ""
}

// bpfDir is a directory of bpffs. Users create and remove directories in it. The
// directory also holds the regular files of pinned BPF objects.
//
// +stateify savable
type bpfDir struct {
	dir

	fs *bpfFilesystem
}

var _ kernfs.Inode = (*bpfDir)(nil)

func (fs *bpfFilesystem) newBPFDir(ctx context.Context, creds *auth.Credentials, mode linux.FileMode) *bpfDir {
	d := &bpfDir{fs: fs}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|mode)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	d.InitRefs()
	return d
}

// Keep implements kernfs.Inode.Keep. The directories exist only in memory,
// so the dentry cache must not evict them.
func (*bpfDir) Keep() bool {
	return true
}

// StatFS implements kernfs.Inode.StatFS.
func (*bpfDir) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(bpfFSMagic), nil
}

// SetStat implements kernfs.Inode.SetStat. Linux bpffs allows chmod and chown.
func (d *bpfDir) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	return d.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// NewDir implements kernfs.Inode.NewDir.
func (d *bpfDir) NewDir(ctx context.Context, name string, opts vfs.MkdirOptions) (kernfs.Inode, error) {
	mode := opts.Mode.Permissions()
	child, err := d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		d.IncLinks(1)
		return d.fs.newBPFDir(ctx, auth.CredentialsFromContext(ctx), mode)
	})
	if err != nil {
		return nil, err
	}
	d.TouchCMtime(ctx)
	return child, nil
}

// RmDir implements kernfs.Inode.RmDir.
func (d *bpfDir) RmDir(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.RmDir(ctx, name, child); err != nil {
		return err
	}
	d.DecLinks()
	d.TouchCMtime(ctx)
	return nil
}

// Unlink implements kernfs.Inode.Unlink. kernfs rejects directories before this
// call, so the child is a regular file. The file loses one link.
func (d *bpfDir) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	if node, ok := child.(*bpfObjectNode); ok {
		node.DecLinks()
	}
	d.TouchCMtime(ctx)
	return nil
}

// NewNode implements kernfs.Inode.NewNode. Only PinBPFObject creates a regular file,
// because it passes the reference of the object in the context. Any other mknod gives
// EPERM, and so does a name with a dot.
func (d *bpfDir) NewNode(ctx context.Context, name string, opts vfs.MknodOptions) (kernfs.Inode, error) {
	pin, ok := ctx.Value(bpfPinKey{}).(bpfPin)
	if !ok || pin.ref == nil || strings.ContainsRune(name, '.') {
		return nil, linuxerr.EPERM
	}
	child, err := d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		return d.fs.newBPFObjectNode(ctx, pin, opts.Mode.Permissions())
	})
	if err != nil {
		return nil, err
	}
	d.TouchCMtime(ctx)
	return child, nil
}

// NewLink implements kernfs.Inode.NewLink. A hard link adds a name for a regular file
// of bpffs. Directories are not linked, and kernfs rejects them before this call.
func (d *bpfDir) NewLink(ctx context.Context, name string, target kernfs.Inode) (kernfs.Inode, error) {
	node, ok := target.(*bpfObjectNode)
	if !ok {
		return nil, linuxerr.EPERM
	}
	child, err := d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		// The new dentry takes its own reference and its own link.
		node.IncRef()
		node.IncLinks(1)
		return node
	})
	if err != nil {
		return nil, err
	}
	d.TouchCMtime(ctx)
	return child, nil
}

// Rename implements kernfs.Inode.Rename. The name newname of dstDir can hold a
// regular file that the rename replaces. See replaceTarget for the other cases.
func (d *bpfDir) Rename(ctx context.Context, oldname, newname string, child, dstDir kernfs.Inode) error {
	dst, ok := dstDir.(*bpfDir)
	if !ok {
		return linuxerr.EXDEV
	}
	target, err := dst.OrderedChildren.Lookup(ctx, newname)
	if err == nil {
		// Lookup returns a reference to the target. Drop it when the rename no
		// longer uses the target.
		err = replaceTarget(ctx, dst, newname, child, target)
		target.DecRef(ctx)
		if err != nil {
			return err
		}
	}
	return d.OrderedChildren.Rename(ctx, oldname, newname, child, dstDir)
}

// replaceTarget validates a rename of child onto the existing name newname of dst.
// A regular file replaces a regular file of another node, and it removes the replaced
// name from dst. A regular file onto a directory gives EISDIR, and a directory onto a
// regular file gives ENOTDIR, as in rename(2). Two directories give EEXIST. So does the
// same node under two names. These two EEXIST results differ from rename(2). For two
// directories, rename(2) replaces an empty directory. For the same node, rename(2)
// succeeds without a change. Android renames only files in bpffs, so replaceTarget
// keeps both EEXIST results.
func replaceTarget(ctx context.Context, dst *bpfDir, newname string, child, target kernfs.Inode) error {
	targetDir := target.Mode().IsDir()
	childDir := child.Mode().IsDir()
	switch {
	case target == child || (targetDir && childDir):
		return linuxerr.EEXIST
	case targetDir:
		return linuxerr.EISDIR
	case childDir:
		return linuxerr.ENOTDIR
	}
	node, ok := target.(*bpfObjectNode)
	if !ok {
		return linuxerr.EEXIST
	}
	if err := dst.OrderedChildren.Unlink(ctx, newname, target); err != nil {
		return err
	}
	node.DecLinks()
	return nil
}

// bpfMountDir is the empty /sys/fs/bpf directory of sysfs. A mount of bpffs
// covers it.
//
// +stateify savable
type bpfMountDir struct {
	dir
}

var _ kernfs.Inode = (*bpfMountDir)(nil)

func (fs *filesystem) newBPFMountDir(ctx context.Context, creds *auth.Credentials) kernfs.Inode {
	d := &bpfMountDir{}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|defaultSysDirMode)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	return d
}

// IsEmptyDir implements kernfs.emptyDirInode.IsEmptyDir.
func (*bpfMountDir) IsEmptyDir() bool {
	return true
}

// Sysfs directories have no new children. Linux fails the creation of an
// existing name with EEXIST before it checks the filesystem for support, so
// "mkdir -p" on an existing directory such as /sys/fs/bpf succeeds. The
// kernfs lookup cache lists only the names that a walk has seen, so look the
// name up here.
func (d *dir) existsOrPermission(ctx context.Context, name string) error {
	child, err := d.OrderedChildren.Lookup(ctx, name)
	if err != nil {
		return linuxerr.EPERM
	}
	child.DecRef(ctx)
	return linuxerr.EEXIST
}

// NewFile implements kernfs.Inode.NewFile.
func (d *dir) NewFile(ctx context.Context, name string, _ vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, d.existsOrPermission(ctx, name)
}

// NewDir implements kernfs.Inode.NewDir.
func (d *dir) NewDir(ctx context.Context, name string, _ vfs.MkdirOptions) (kernfs.Inode, error) {
	return nil, d.existsOrPermission(ctx, name)
}

// NewLink implements kernfs.Inode.NewLink.
func (d *dir) NewLink(ctx context.Context, name string, _ kernfs.Inode) (kernfs.Inode, error) {
	return nil, d.existsOrPermission(ctx, name)
}

// NewSymlink implements kernfs.Inode.NewSymlink.
func (d *dir) NewSymlink(ctx context.Context, name, _ string) (kernfs.Inode, error) {
	return nil, d.existsOrPermission(ctx, name)
}

// NewNode implements kernfs.Inode.NewNode.
func (d *dir) NewNode(ctx context.Context, name string, _ vfs.MknodOptions) (kernfs.Inode, error) {
	return nil, d.existsOrPermission(ctx, name)
}
