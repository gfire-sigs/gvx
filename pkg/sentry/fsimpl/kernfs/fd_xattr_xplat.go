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

// Directory descriptors and path lookups share the same xattr permission checks.
func listInodeXattr(ctx context.Context, inode Inode, creds *auth.Credentials, size uint64) ([]string, error) {
	xi, ok := inode.(InodeWithXattrs)
	if !ok {
		return nil, linuxerr.ENOTSUP
	}
	names, err := xi.ListXattr(ctx, size)
	if err != nil {
		return nil, err
	}
	mode, uid := inode.Mode(), inode.UID()
	for i, name := range names {
		if vfs.CheckXattrPermissions(creds, vfs.MayRead, mode, uid, name) == nil {
			continue
		}
		// Keep the inode's list intact; copy only if a name must be hidden.
		visible := make([]string, i, len(names)-1)
		copy(visible, names[:i])
		for _, rest := range names[i+1:] {
			if vfs.CheckXattrPermissions(creds, vfs.MayRead, mode, uid, rest) == nil {
				visible = append(visible, rest)
			}
		}
		return visible, nil
	}
	return names, nil
}

func checkInodeXattrPermissions(inode Inode, creds *auth.Credentials, access vfs.AccessTypes, name string) error {
	mode, uid := inode.Mode(), inode.UID()
	if access.MayWrite() || vfs.XattrReadNeedsFilePermission(name) {
		if err := vfs.GenericCheckPermissions(creds, access, mode, nil, uid, inode.GID()); err != nil {
			return err
		}
	}
	return vfs.CheckXattrPermissions(creds, access, mode, uid, name)
}

func getInodeXattr(ctx context.Context, inode Inode, creds *auth.Credentials, opts vfs.GetXattrOptions) (string, error) {
	xi, ok := inode.(InodeWithXattrs)
	if !ok {
		return "", linuxerr.ENOTSUP
	}
	if err := checkInodeXattrPermissions(inode, creds, vfs.MayRead, opts.Name); err != nil {
		return "", err
	}
	return xi.GetXattr(ctx, opts)
}

func setInodeXattr(ctx context.Context, mnt *vfs.Mount, inode Inode, creds *auth.Credentials, opts vfs.SetXattrOptions) error {
	xi, ok := inode.(InodeWithXattrs)
	if !ok {
		return linuxerr.ENOTSUP
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := checkInodeXattrPermissions(inode, creds, vfs.MayWrite, opts.Name); err != nil {
		return err
	}
	return xi.SetXattr(ctx, opts)
}

func removeInodeXattr(ctx context.Context, mnt *vfs.Mount, inode Inode, creds *auth.Credentials, name string) error {
	xi, ok := inode.(InodeWithXattrs)
	if !ok {
		return linuxerr.ENOTSUP
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := checkInodeXattrPermissions(inode, creds, vfs.MayWrite, name); err != nil {
		return err
	}
	return xi.RemoveXattr(ctx, name)
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *GenericDirectoryFD) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return listInodeXattr(ctx, fd.inode(), auth.CredentialsFromContext(ctx), size)
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *GenericDirectoryFD) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return getInodeXattr(ctx, fd.inode(), auth.CredentialsFromContext(ctx), opts)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *GenericDirectoryFD) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	return setInodeXattr(ctx, fd.vfsfd.Mount(), fd.inode(), auth.CredentialsFromContext(ctx), opts)
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *GenericDirectoryFD) RemoveXattr(ctx context.Context, name string) error {
	return removeInodeXattr(ctx, fd.vfsfd.Mount(), fd.inode(), auth.CredentialsFromContext(ctx), name)
}
