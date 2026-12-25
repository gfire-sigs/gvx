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

package memdev

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// hwRandomMinor is the minor number of /dev/hw_random in the misc major.
	hwRandomMinor = 183

	// hwRandomMaxRead is the largest number of bytes that one read returns.
	hwRandomMaxRead = 4096
)

// RegisterHWRandom registers /dev/hw_random in vfsObj. The device gives the
// same random bytes as /dev/urandom. Android needs this device at boot, so
// that prng_seeder does not hang.
func RegisterHWRandom(vfsObj *vfs.VirtualFilesystem) error {
	return vfsObj.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, hwRandomMinor, hwRandomDevice{}, &vfs.RegisterDeviceOptions{
		GroupName: "misc",
		Pathname:  "hw_random",
		FilePerms: 0o600,
	})
}

// hwRandomDevice implements vfs.Device for /dev/hw_random.
type hwRandomDevice struct{}

// Open implements vfs.Device.Open. Only a read-only open succeeds. Every
// open with write access, and every open without read access, gives EINVAL.
func (hwRandomDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if err := hwRandomAccessError(opts.Flags); err != nil {
		return nil, err
	}
	fd := &hwRandomFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// hwRandomAccessError returns EINVAL unless flags select the read-only access
// mode. The write-only and the read-write access modes both fail.
func hwRandomAccessError(flags uint32) error {
	if flags&linux.O_ACCMODE != linux.O_RDONLY {
		return linuxerr.EINVAL
	}
	return nil
}

// hwRandomFD implements vfs.FileDescriptionImpl for /dev/hw_random.
type hwRandomFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *hwRandomFD) Release(context.Context) {
	// noop
}

// Read implements vfs.FileDescriptionImpl.Read. One read returns at most
// hwRandomMaxRead random bytes.
func (fd *hwRandomFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if dst.NumBytes() > hwRandomMaxRead {
		dst = dst.TakeFirst(hwRandomMaxRead)
	}
	return dst.CopyOutFrom(ctx, safemem.FromIOReader{Reader: rand.Reader})
}

// Write implements vfs.FileDescriptionImpl.Write. The open refuses write
// access, so a write does not reach this method. The method returns EBADF.
func (fd *hwRandomFD) Write(context.Context, usermem.IOSequence, vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EBADF
}
