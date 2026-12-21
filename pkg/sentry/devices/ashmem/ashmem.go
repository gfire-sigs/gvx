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

// Package ashmem implements /dev/ashmem, the Android shared memory device.
//
// A region has a size and a protection mask. The first map creates a tmpfs
// file of that size. Every later map uses the same file. The Sentry never
// purges the memory of a region.
package ashmem

import (
	"bytes"
	"encoding/binary"
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// ashmemMinor is the minor number of /dev/ashmem in the misc major.
	ashmemMinor = 58

	// defaultName is the name of a region that has no name.
	defaultName = "dev/ashmem"

	// maxNameLen is the longest name that a region keeps. The last byte of
	// the ioctl buffer is for the zero byte.
	maxNameLen = linux.ASHMEM_NAME_LEN - 1

	// pinArgLen is the size of the argument of PIN, UNPIN, and GET_PIN_STATUS.
	pinArgLen = 8
)

// pageSize is the size of a page as an unsigned number. It is a variable
// because the page size of arm64 is not a constant.
var pageSize = uint64(hostarch.PageSize)

// Protection bits of a region mask. They have the values of PROT_READ,
// PROT_WRITE, and PROT_EXEC.
const (
	protRead  uint32 = 1
	protWrite uint32 = 2
	protExec  uint32 = 4
	protAll          = protRead | protWrite | protExec
)

// Register registers /dev/ashmem in vfsObj. The device is minor 58 of the misc
// major.
func Register(vfsObj *vfs.VirtualFilesystem) error {
	return vfsObj.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, ashmemMinor, device{}, &vfs.RegisterDeviceOptions{
		GroupName: "misc",
		Pathname:  "ashmem",
		FilePerms: 0o666,
	})
}

// roundUpPage returns n rounded up to a page. It returns false when the
// rounded value does not fit in a uint64.
func roundUpPage(n uint64) (uint64, bool) {
	end, ok := hostarch.Addr(n).RoundUp()
	return uint64(end), ok
}

// region is the state of one region. It has no lock. The caller holds the
// lock of the file description that owns the region.
type region struct {
	// name is the name of the region. It has no zero byte.
	name string
	// size is the size of the region in bytes.
	size uint64
	// mask holds the protections that the region allows.
	mask uint32
	// mapped is true after the first map. The size cannot change after that.
	mapped bool
}

// setName stores the name of the region. The name ends at the first zero byte.
// It keeps at most maxNameLen bytes.
func (r *region) setName(b []byte) error {
	if r.mapped {
		return linuxerr.EINVAL
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	if len(b) > maxNameLen {
		b = b[:maxNameLen]
	}
	r.name = string(b)
	return nil
}

// getName returns the name of the region. A region without a name returns
// defaultName.
func (r *region) getName() string {
	if r.name == "" {
		return defaultName
	}
	return r.name
}

// setSize sets the size of the region. It fails after the first map.
func (r *region) setSize(size uint64) error {
	if r.mapped {
		return linuxerr.EINVAL
	}
	r.size = size
	return nil
}

// setMask sets the protection mask of the region. A new mask can only remove
// bits. A bit that the current mask does not hold gives EINVAL.
func (r *region) setMask(m uint32) error {
	if m&^r.mask != 0 {
		return linuxerr.EINVAL
	}
	r.mask = m
	return nil
}

// roundedSize returns the size of the region rounded up to a page. The caller
// checks the size with checkMap first, so the rounding cannot overflow.
func (r *region) roundedSize() uint64 {
	return (r.size + pageSize - 1) &^ (pageSize - 1)
}

// checkMap checks a map that ends at end bytes into the file. It asks for the
// protections perms. The end is the offset of the map plus its length.
func (r *region) checkMap(end uint64, perms hostarch.AccessType) error {
	if r.size == 0 || r.size > uint64(math.MaxInt64)-pageSize {
		return linuxerr.EINVAL
	}
	need, ok := roundUpPage(end)
	if !ok || need > r.roundedSize() {
		return linuxerr.EINVAL
	}
	allowed := (!perms.Read || r.mask&protRead != 0) &&
		(!perms.Write || r.mask&protWrite != 0) &&
		(!perms.Execute || r.mask&protExec != 0)
	if !allowed {
		return linuxerr.EPERM
	}
	return nil
}

// checkPin checks the range that starts at off and has n bytes. A zero n means
// the range ends at the rounded size. Off and the length must be multiples of
// the page size.
func (r *region) checkPin(off, n uint32) error {
	if !r.mapped {
		return linuxerr.EINVAL
	}
	size := r.roundedSize()
	start := uint64(off)
	if start > size {
		return linuxerr.EINVAL
	}
	length := uint64(n)
	if n == 0 {
		length = size - start
	}
	if start%pageSize != 0 || length%pageSize != 0 {
		return linuxerr.EINVAL
	}
	if start+length > size {
		return linuxerr.EINVAL
	}
	return nil
}

// device implements vfs.Device for /dev/ashmem.
type device struct{}

// Open implements vfs.Device.Open. Each file description has its own region.
func (device) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &fileDescription{region: region{mask: protAll}}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// fileDescription implements vfs.FileDescriptionImpl for /dev/ashmem.
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	mu sync.Mutex

	// region is the state of the region of this file description.
	// +checklocks:mu
	region region

	// file is the tmpfs file that backs the region. It is nil before the
	// first map.
	// +checklocks:mu
	file *vfs.FileDescription
}

// Release implements vfs.FileDescriptionImpl.Release. The mappings keep the
// tmpfs file alive after the release.
func (fd *fileDescription) Release(ctx context.Context) {
	fd.mu.Lock()
	file := fd.file
	fd.file = nil
	fd.mu.Unlock()
	if file != nil {
		file.DecRef(ctx)
	}
}

// mapFile checks the map that opts describes. It creates the tmpfs file at the
// first map, and it limits the permissions of the map to the mask. It returns a
// reference of the tmpfs file. The caller drops that reference.
func (fd *fileDescription) mapFile(ctx context.Context, opts *memmap.MMapOpts) (*vfs.FileDescription, error) {
	end := opts.Offset + opts.Length
	if end < opts.Length {
		return nil, linuxerr.EINVAL
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if err := fd.region.checkMap(end, opts.Perms); err != nil {
		return nil, err
	}
	if !fd.region.mapped {
		k := kernel.KernelFromContext(ctx)
		if k == nil {
			return nil, linuxerr.ENODEV
		}
		file, err := tmpfs.NewZeroFile(ctx, auth.CredentialsFromContext(ctx), k.ShmMount(), fd.region.size)
		if err != nil {
			return nil, err
		}
		fd.file = file
		fd.region.mapped = true
	}
	opts.MaxPerms.Read = opts.MaxPerms.Read && fd.region.mask&protRead != 0
	opts.MaxPerms.Write = opts.MaxPerms.Write && fd.region.mask&protWrite != 0
	opts.MaxPerms.Execute = opts.MaxPerms.Execute && fd.region.mask&protExec != 0
	fd.file.IncRef()
	return fd.file, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. The map uses
// the tmpfs file of the region.
func (fd *fileDescription) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	file, err := fd.mapFile(ctx, opts)
	if err != nil {
		return err
	}
	defer file.DecRef(ctx)
	return file.ConfigureMMap(ctx, opts)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The call needs a task to
// copy the arguments from guest memory.
func (fd *fileDescription) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	cmd := args[1].Uint()
	arg := args[2].Pointer()
	switch cmd {
	case linux.ASHMEM_SET_NAME:
		return 0, fd.setName(t, arg)

	case linux.ASHMEM_GET_NAME:
		return 0, fd.getName(t, arg)

	case linux.ASHMEM_SET_SIZE:
		fd.mu.Lock()
		defer fd.mu.Unlock()
		return 0, fd.region.setSize(args[2].Uint64())

	case linux.ASHMEM_GET_SIZE:
		fd.mu.Lock()
		defer fd.mu.Unlock()
		return uintptr(fd.region.size), nil

	case linux.ASHMEM_SET_PROT_MASK:
		v := args[2].Uint64()
		if v > math.MaxUint32 {
			return 0, linuxerr.EINVAL
		}
		fd.mu.Lock()
		defer fd.mu.Unlock()
		return 0, fd.region.setMask(uint32(v))

	case linux.ASHMEM_GET_PROT_MASK:
		fd.mu.Lock()
		defer fd.mu.Unlock()
		return uintptr(fd.region.mask), nil

	case linux.ASHMEM_PIN, linux.ASHMEM_UNPIN, linux.ASHMEM_GET_PIN_STATUS:
		return fd.pin(t, cmd, arg)

	case linux.ASHMEM_PURGE_ALL_CACHES:
		if !t.HasCapabilityIn(linux.CAP_SYS_ADMIN, t.UserNamespace()) {
			return 0, linuxerr.EPERM
		}
		return 0, nil

	default:
		return 0, linuxerr.ENOTTY
	}
}

// setName runs ASHMEM_SET_NAME. It copies the name from arg.
func (fd *fileDescription) setName(t *kernel.Task, arg hostarch.Addr) error {
	var b [linux.ASHMEM_NAME_LEN]byte
	n, err := t.CopyInBytes(arg, b[:])
	// A fault after a zero byte still gives a name.
	if err != nil && bytes.IndexByte(b[:n], 0) < 0 {
		return linuxerr.EFAULT
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	return fd.region.setName(b[:n])
}

// getName runs ASHMEM_GET_NAME. It copies the name and a zero byte to arg.
func (fd *fileDescription) getName(t *kernel.Task, arg hostarch.Addr) error {
	fd.mu.Lock()
	name := append([]byte(fd.region.getName()), 0)
	fd.mu.Unlock()
	if _, err := t.CopyOutBytes(arg, name); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// pin runs ASHMEM_PIN, ASHMEM_UNPIN, or ASHMEM_GET_PIN_STATUS on the range that
// arg gives. The Sentry never purges a region, so every range counts as pinned.
func (fd *fileDescription) pin(t *kernel.Task, cmd uint32, arg hostarch.Addr) (uintptr, error) {
	var b [pinArgLen]byte
	if _, err := t.CopyInBytes(arg, b[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	off := binary.LittleEndian.Uint32(b[0:4])
	n := binary.LittleEndian.Uint32(b[4:8])
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if err := fd.region.checkPin(off, n); err != nil {
		return 0, err
	}
	switch cmd {
	case linux.ASHMEM_PIN:
		return uintptr(linux.ASHMEM_NOT_PURGED), nil
	case linux.ASHMEM_UNPIN:
		return 0, nil
	default:
		return uintptr(linux.ASHMEM_IS_PINNED), nil
	}
}

// lookup returns the size of the region and a reference of its tmpfs file. The
// file is nil before the first map. The caller drops the reference.
func (fd *fileDescription) lookup() (uint64, *vfs.FileDescription) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if !fd.region.mapped {
		return fd.region.size, nil
	}
	fd.file.IncRef()
	return fd.region.size, fd.file
}

// acquireFile returns the tmpfs file of the region with a reference that the
// caller drops. A region with size 0 gives a nil file and no error, so the caller
// picks its own result. A region without a map gives EBADF.
func (fd *fileDescription) acquireFile() (*vfs.FileDescription, error) {
	size, file := fd.lookup()
	if size == 0 {
		return nil, nil
	}
	if file == nil {
		return nil, linuxerr.EBADF
	}
	return file, nil
}

// Read implements vfs.FileDescriptionImpl.Read. A region with size 0 reads no
// bytes. A region without a map gives EBADF.
func (fd *fileDescription) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	file, err := fd.acquireFile()
	if err != nil {
		return 0, err
	}
	if file == nil {
		return 0, nil
	}
	defer file.DecRef(ctx)
	return file.Read(ctx, dst, opts)
}

// PRead implements vfs.FileDescriptionImpl.PRead. It follows the rules of Read.
func (fd *fileDescription) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	file, err := fd.acquireFile()
	if err != nil {
		return 0, err
	}
	if file == nil {
		return 0, nil
	}
	defer file.DecRef(ctx)
	return file.PRead(ctx, dst, offset, opts)
}

// Seek implements vfs.FileDescriptionImpl.Seek. A region with size 0 gives
// EINVAL. A region without a map gives EBADF.
func (fd *fileDescription) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	file, err := fd.acquireFile()
	if err != nil {
		return 0, err
	}
	if file == nil {
		return 0, linuxerr.EINVAL
	}
	defer file.DecRef(ctx)
	return file.Seek(ctx, offset, whence)
}

// Write implements vfs.FileDescriptionImpl.Write. The device does not accept
// writes through the file.
func (fd *fileDescription) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EINVAL
}

// PWrite implements vfs.FileDescriptionImpl.PWrite. The device does not accept
// writes through the file.
func (fd *fileDescription) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EINVAL
}
