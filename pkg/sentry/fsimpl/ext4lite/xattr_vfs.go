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

package ext4lite

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// ext4Xattrs is the name policy of ext4lite. It accepts the POSIX ACL names,
// which the node stores in the ext4 layout.
var ext4Xattrs = fsutilx.XattrPolicy{POSIXACL: true}

// listXattr returns the names of the attributes that the caller may see. The
// trusted namespace stays hidden from a caller without CAP_SYS_ADMIN, as in
// fs/xattr.c:simple_xattr_list().
func (i *inode) listXattr(creds *auth.Credentials, size uint64) ([]string, error) {
	all, err := i.n.listXattr()
	if err != nil {
		return nil, toLinuxErr(err)
	}
	return ext4Xattrs.FilterList(all, creds, size)
}

func (i *inode) getXattr(creds *auth.Credentials, opts *vfs.GetXattrOptions) (string, error) {
	if fsutilx.IsPOSIXACLName(opts.Name) {
		return i.getPosixACLXattr(creds, opts)
	}
	mode, uid, gid, acl, err := i.ownerACL()
	if err != nil {
		return "", err
	}
	if err := ext4Xattrs.CheckGet(creds, mode, uid, gid, acl, opts.Name); err != nil {
		return "", err
	}
	raw, err := i.n.getXattr(opts.Name)
	if err != nil {
		return "", toLinuxErr(err)
	}
	return fsutilx.FinishGetXattr(creds, opts, raw)
}

func (i *inode) setXattr(creds *auth.Credentials, mnt *vfs.Mount, opts *vfs.SetXattrOptions) error {
	if fsutilx.IsPOSIXACLName(opts.Name) {
		return i.setPosixACLXattr(creds, mnt, opts)
	}
	mode, uid, gid, acl, err := i.ownerACL()
	if err != nil {
		return err
	}
	if err := ext4Xattrs.CheckSet(creds, mode, uid, gid, acl, opts.Name); err != nil {
		return err
	}
	value, err := fsutilx.PrepareSetXattrValue(creds, uid, gid, opts)
	if err != nil {
		return err
	}
	create := opts.Flags&linux.XATTR_CREATE != 0
	replace := opts.Flags&linux.XATTR_REPLACE != 0
	return i.fs.writeOp(mnt, func(policy allocPolicy) error {
		if err := i.n.setXattrPolicy(opts.Name, []byte(value), create, replace, policy); err != nil {
			return toWriteOpErr(err)
		}
		i.touchCtime()
		return nil
	})
}

func (i *inode) removeXattr(creds *auth.Credentials, mnt *vfs.Mount, name string) error {
	if fsutilx.IsPOSIXACLName(name) {
		return i.removePosixACLXattr(creds, mnt, name)
	}
	mode, uid, gid, acl, err := i.ownerACL()
	if err != nil {
		return err
	}
	if err := ext4Xattrs.CheckRemove(creds, mode, uid, gid, acl, name); err != nil {
		return err
	}
	return i.fs.writeOp(mnt, func(policy allocPolicy) error {
		if err := i.n.removeXattrPolicy(name, policy); err != nil {
			return toWriteOpErr(err)
		}
		i.touchCtime()
		return nil
	})
}

// ListXattrAt implements vfs.FilesystemImpl.ListXattrAt.
func (fs *filesystem) ListXattrAt(ctx context.Context, rp *vfs.ResolvingPath, size uint64) ([]string, error) {
	fs.lock(ctx)
	defer fs.unlock(ctx)
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		return nil, err
	}
	return d.inode.listXattr(rp.Credentials(), size)
}

// GetXattrAt implements vfs.FilesystemImpl.GetXattrAt.
func (fs *filesystem) GetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	fs.lock(ctx)
	defer fs.unlock(ctx)
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		return "", err
	}
	return d.inode.getXattr(rp.Credentials(), &opts)
}

// SetXattrAt implements vfs.FilesystemImpl.SetXattrAt.
func (fs *filesystem) SetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetXattrOptions) error {
	fs.lock(ctx)
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		fs.unlock(ctx)
		return err
	}
	err = d.inode.setXattr(rp.Credentials(), rp.Mount(), &opts)
	fs.unlock(ctx)
	if err != nil {
		return err
	}
	d.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}

// RemoveXattrAt implements vfs.FilesystemImpl.RemoveXattrAt.
func (fs *filesystem) RemoveXattrAt(ctx context.Context, rp *vfs.ResolvingPath, name string) error {
	fs.lock(ctx)
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		fs.unlock(ctx)
		return err
	}
	err = d.inode.removeXattr(rp.Credentials(), rp.Mount(), name)
	fs.unlock(ctx)
	if err != nil {
		return err
	}
	d.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *fileDescription) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return fd.dentry.inode.listXattr(auth.CredentialsFromContext(ctx), size)
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *fileDescription) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return fd.dentry.inode.getXattr(auth.CredentialsFromContext(ctx), &opts)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *fileDescription) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	if err := fd.dentry.inode.setXattr(auth.CredentialsFromContext(ctx), fd.vfsfd.Mount(), &opts); err != nil {
		return err
	}
	fd.dentry.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *fileDescription) RemoveXattr(ctx context.Context, name string) error {
	if err := fd.dentry.inode.removeXattr(auth.CredentialsFromContext(ctx), fd.vfsfd.Mount(), name); err != nil {
		return err
	}
	fd.dentry.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}
