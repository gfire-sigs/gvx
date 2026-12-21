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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// dirInode is a directory of the image. Its entries are the children of the
// OrderedChildren.
type dirInode struct {
	imageMeta
	kernfs.OrderedChildren

	locks vfs.FileLocks
}

// DecRef implements kernfs.Inode.DecRef. The last reference releases the entries.
func (d *dirInode) DecRef(ctx context.Context) {
	if d.decRef() {
		d.OrderedChildren.Destroy(ctx)
	}
}

// Open implements kernfs.Inode.Open. A write request gives EROFS.
func (d *dirInode) Open(_ context.Context, rp *vfs.ResolvingPath, dentry *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	// Unreachable: kernfs gives EISDIR for every write access to a directory before Open runs.
	if err := checkWriteOpen(opts.Flags); err != nil {
		return nil, err
	}
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), dentry, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	// Unreachable: checkWriteOpen rejects every flag that makes NewGenericDirectoryFD fail.
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// Unlink implements kernfs.Inode.Unlink. It gives EROFS.
func (*dirInode) Unlink(context.Context, string, kernfs.Inode) error {
	return linuxerr.EROFS
}

// RmDir implements kernfs.Inode.RmDir. It gives EROFS.
func (*dirInode) RmDir(context.Context, string, kernfs.Inode) error {
	return linuxerr.EROFS
}

// Rename implements kernfs.Inode.Rename. It gives EROFS.
func (*dirInode) Rename(context.Context, string, string, kernfs.Inode, kernfs.Inode) error {
	return linuxerr.EROFS
}
