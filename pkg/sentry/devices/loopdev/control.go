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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Open implements vfs.Device.Open. The registry is the device of /dev/loop-control.
func (r *Registry) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	f := &controlFile{reg: r}
	if err := f.vfsfd.Init(f, opts.Flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &f.vfsfd, nil
}

// controlFile is an open /dev/loop-control. It has no state of its own.
type controlFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	reg *Registry
}

// Release implements vfs.FileDescriptionImpl.Release. The control file holds no reference.
func (f *controlFile) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The control ioctls take their
// number as a plain integer argument.
func (f *controlFile) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	n := args[2].Int()
	switch cmd {
	case LOOP_CTL_ADD:
		minor, err := f.reg.add(ctx, n)
		return uintptr(minor), err
	case LOOP_CTL_REMOVE:
		return 0, f.reg.remove(ctx, n)
	case LOOP_CTL_GET_FREE:
		minor, err := f.reg.getFree(ctx)
		return uintptr(minor), err
	default:
		return 0, linuxerr.ENOSYS
	}
}
