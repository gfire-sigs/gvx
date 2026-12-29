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

package kernfs

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// xattrs returns the inode of fd if it supports extended attributes and the
// caller may access the attribute name.
//
// The checks equal those of Filesystem.GetXattrAt and Filesystem.SetXattrAt.
func (fd *GenericDirectoryFD) xattrs(ctx context.Context, name string, ats vfs.AccessTypes) (InodeWithXattrs, error) {
	inode := fd.inode()
	xi, ok := inode.(InodeWithXattrs)
	if !ok {
		return nil, linuxerr.ENOTSUP
	}
	creds := auth.CredentialsFromContext(ctx)
	if ats.MayWrite() || vfs.XattrReadNeedsFilePermission(name) {
		if err := vfs.GenericCheckPermissions(creds, ats, inode.Mode(), nil, inode.UID(), inode.GID()); err != nil {
			return nil, err
		}
	}
	return xi, vfs.CheckXattrPermissions(creds, ats, inode.Mode(), inode.UID(), name)
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *GenericDirectoryFD) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	xi, ok := fd.inode().(InodeWithXattrs)
	if !ok {
		return nil, linuxerr.ENOTSUP
	}
	names, err := xi.ListXattr(ctx, size)
	if err != nil {
		return nil, err
	}
	creds := auth.CredentialsFromContext(ctx)
	visible := make([]string, 0, len(names))
	for _, name := range names {
		if vfs.CheckXattrPermissions(creds, vfs.MayRead, fd.inode().Mode(), fd.inode().UID(), name) == nil {
			visible = append(visible, name)
		}
	}
	return visible, nil
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *GenericDirectoryFD) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	xi, err := fd.xattrs(ctx, opts.Name, vfs.MayRead)
	if err != nil {
		return "", err
	}
	return xi.GetXattr(ctx, opts)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *GenericDirectoryFD) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	xi, err := fd.xattrs(ctx, opts.Name, vfs.MayWrite)
	if err != nil {
		return err
	}
	return xi.SetXattr(ctx, opts)
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *GenericDirectoryFD) RemoveXattr(ctx context.Context, name string) error {
	xi, err := fd.xattrs(ctx, name, vfs.MayWrite)
	if err != nil {
		return err
	}
	return xi.RemoveXattr(ctx, name)
}
