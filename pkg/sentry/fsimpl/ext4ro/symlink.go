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

// symlink is a symbolic link of the image. The mount keeps no copy of its
// target. Each call reads the target from the image, and the mount validated the
// target when it built the tree.
type symlink struct {
	imageMeta
	nonDir
}

// Open implements kernfs.Inode.Open. A write request gives EROFS, and any other
// open gives ELOOP, as a symbolic link does not open.
func (s *symlink) Open(_ context.Context, _ *vfs.ResolvingPath, _ *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if err := checkWriteOpen(opts.Flags); err != nil {
		return nil, err
	}
	return nil, linuxerr.ELOOP
}

// Readlink implements kernfs.Inode.Readlink. It reads the target from the image.
func (s *symlink) Readlink(context.Context, *vfs.Mount) (string, error) {
	target, err := s.fs.img.Readlink(s.ino)
	if err != nil {
		return "", mountError(err)
	}
	return target, nil
}

// Getlink implements kernfs.Inode.Getlink. The target is not a dentry.
func (s *symlink) Getlink(ctx context.Context, mnt *vfs.Mount) (vfs.VirtualDentry, string, error) {
	target, err := s.Readlink(ctx, mnt)
	return vfs.VirtualDentry{}, target, err
}

// DecRef implements kernfs.Inode.DecRef. A symbolic link holds no resource.
func (s *symlink) DecRef(context.Context) {
	s.decRef()
}
