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
	"encoding/binary"
	"io"
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

// loopNode is the vfs.Device of one loop block device. The device node is registered with it.
type loopNode struct {
	lp *loopDevice
}

// Open implements vfs.Device.Open. The open file counts as an opener of the loop device.
// Open returns ENXIO when the device has been removed.
//
// The VFS may hold devicesMu for reading while it calls Open, so Open takes Device.mu
// only and never Registry.mu.
func (n loopNode) Open(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	lp := n.lp
	if err := lp.dev.openUnlessRemoved(); err != nil {
		return nil, err
	}

	f := &blockFile{lp: lp}
	if err := f.vfsfd.Init(f, opts.Flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		lp.dev.Close(ctx)
		return nil, err
	}
	return &f.vfsfd, nil
}

// blockFile is an open loop block device.
type blockFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	lp *loopDevice

	// offMu guards off.
	offMu sync.Mutex
	// off is the file offset of Read, Write, and Seek.
	off int64 // +checklocks:offMu
}

// Release implements vfs.FileDescriptionImpl.Release. The file stops to count as an opener.
func (f *blockFile) Release(ctx context.Context) {
	f.lp.dev.Close(ctx)
}

// PRead implements vfs.FileDescriptionImpl.PRead. A read at or past the end of the device
// returns zero bytes and no error.
func (f *blockFile) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	n, err := f.lp.dev.ReadAt(ctx, dst, offset)
	if err == io.EOF {
		// The backing may return bytes together with io.EOF. The bytes count as read.
		return n, nil
	}
	return n, err
}

// Read implements vfs.FileDescriptionImpl.Read. It reads at the file offset and moves it.
func (f *blockFile) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	f.offMu.Lock()
	defer f.offMu.Unlock()
	n, err := f.PRead(ctx, dst, f.off, opts)
	f.off += n
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite. A write at the end returns ENOSPC.
func (f *blockFile) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return f.lp.dev.WriteAt(ctx, src, offset)
}

// Write implements vfs.FileDescriptionImpl.Write. It writes at the file offset and moves it.
func (f *blockFile) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	f.offMu.Lock()
	defer f.offMu.Unlock()
	n, err := f.PWrite(ctx, src, f.off, opts)
	f.off += n
	return n, err
}

// Seek implements vfs.FileDescriptionImpl.Seek. It supports SEEK_SET, SEEK_CUR, and
// SEEK_END. The end is the capacity of the device.
func (f *blockFile) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	f.offMu.Lock()
	defer f.offMu.Unlock()
	var base int64
	switch whence {
	case linux.SEEK_SET:
		base = 0
	case linux.SEEK_CUR:
		base = f.off
	case linux.SEEK_END:
		size, err := f.lp.dev.Capacity(ctx)
		if err != nil {
			return 0, err
		}
		// The capacity is at most 1<<63-1, so it fits in an int64.
		base = int64(size)
	default:
		return 0, linuxerr.EINVAL
	}
	if offset > 0 && base > math.MaxInt64-offset {
		return 0, linuxerr.EINVAL
	}
	pos := base + offset
	if pos < 0 {
		return 0, linuxerr.EINVAL
	}
	f.off = pos
	return pos, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. A loop device has no mapping.
func (f *blockFile) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return linuxerr.ENODEV
}

// Sync implements vfs.FileDescriptionImpl.Sync. Writes reach the backing file at once,
// so Sync has nothing to flush.
func (f *blockFile) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	return nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The call needs a task to copy the
// arguments from guest memory. Ioctl serves the requests of a loop device, and blockIoctl
// serves the requests of every block device.
func (f *blockFile) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	cmd := args[1].Uint()
	arg := args[2].Pointer()
	lp := f.lp
	switch cmd {
	case LOOP_SET_FD:
		return 0, lp.setFD(ctx, t, args[2].Int(), Info{}, sectorSize)
	case LOOP_CONFIGURE:
		return 0, lp.configure(ctx, t, arg)
	case LOOP_CLR_FD:
		return 0, lp.dev.Clear(ctx)
	case LOOP_SET_STATUS64:
		return 0, lp.setStatus(t, arg)
	case LOOP_GET_STATUS64:
		return 0, lp.getStatus(ctx, t, arg)
	case LOOP_SET_CAPACITY:
		// The capacity follows the backing file, so the call has no other effect.
		if !lp.dev.Bound() {
			return 0, linuxerr.ENXIO
		}
		return 0, nil
	case LOOP_SET_DIRECT_IO:
		// Zero clears the direct I/O flag, and any other value sets it.
		return 0, lp.dev.SetDirectIO(args[2].Uint64() != 0)
	case LOOP_SET_BLOCK_SIZE:
		return 0, lp.dev.SetBlockSize(blockSizeArg(args[2].Uint64()))
	default:
		return 0, lp.blockIoctl(ctx, t, cmd, args[2])
	}
}

// blockIoctl serves the requests that every block device accepts. It returns ENOTTY for any
// other request.
func (lp *loopDevice) blockIoctl(ctx context.Context, t *kernel.Task, cmd uint32, arg arch.SyscallArgument) error {
	addr := arg.Pointer()
	switch cmd {
	case BLKROSET:
		return lp.setReadOnly(t, addr)
	case BLKROGET:
		var ro uint64
		if lp.dev.ReadOnly() {
			ro = 1
		}
		return copyOutUint(t, addr, ro, 4)
	case BLKGETSIZE:
		size, err := lp.dev.Capacity(ctx)
		if err != nil {
			return err
		}
		return copyOutUint(t, addr, size/sectorSize, 8)
	case BLKGETSIZE64:
		size, err := lp.dev.Capacity(ctx)
		if err != nil {
			return err
		}
		return copyOutUint(t, addr, size, 8)
	case BLKSSZGET, BLKPBSZGET:
		return copyOutUint(t, addr, uint64(lp.dev.BlockSize()), 4)
	case BLKRASET:
		if !hasSysAdmin(t) {
			return linuxerr.EACCES
		}
		lp.readAhead.Store(arg.Uint64())
		return nil
	case BLKRAGET:
		return copyOutUint(t, addr, lp.readAhead.Load(), 8)
	case BLKFLSBUF:
		if !hasSysAdmin(t) {
			return linuxerr.EACCES
		}
		return nil
	default:
		return linuxerr.ENOTTY
	}
}

// setReadOnly applies the 32-bit integer at addr to the read-only state of lp. Zero makes the
// device writable, and any other value makes it read-only. The task t needs CAP_SYS_ADMIN.
func (lp *loopDevice) setReadOnly(t *kernel.Task, addr hostarch.Addr) error {
	if !hasSysAdmin(t) {
		return linuxerr.EACCES
	}
	v, err := copyInUint32(t, addr)
	if err != nil {
		return err
	}
	return lp.dev.SetReadOnly(v != 0)
}

// setFD binds the file that the descriptor fd of task t names to lp. It uses the
// information info and the block size blockSize.
func (lp *loopDevice) setFD(ctx context.Context, t *kernel.Task, fd int32, info Info, blockSize uint32) error {
	file := t.GetFile(fd)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(ctx)
	b, err := newFileBacking(ctx, file)
	if err != nil {
		return err
	}
	return lp.bind(ctx, b, info, blockSize)
}

// configure binds the file that the loop_config at addr names.
func (lp *loopDevice) configure(ctx context.Context, t *kernel.Task, addr hostarch.Addr) error {
	var b [ConfigSize]byte
	if _, err := t.CopyInBytes(addr, b[:]); err != nil {
		return linuxerr.EFAULT
	}
	cfg, err := ParseConfig(b[:])
	if err != nil {
		return err
	}
	return lp.setFD(ctx, t, cfg.FD, cfg.Info, cfg.BlockSize)
}

// setStatus applies the loop_info64 at addr to lp.
func (lp *loopDevice) setStatus(t *kernel.Task, addr hostarch.Addr) error {
	var b [InfoSize]byte
	if _, err := t.CopyInBytes(addr, b[:]); err != nil {
		return linuxerr.EFAULT
	}
	info, err := ParseInfo(b[:])
	if err != nil {
		return err
	}
	return lp.dev.SetStatus(info)
}

// getStatus writes the state of lp to the loop_info64 at addr.
func (lp *loopDevice) getStatus(ctx context.Context, t *kernel.Task, addr hostarch.Addr) error {
	info, err := lp.dev.Status(ctx)
	if err != nil {
		return err
	}
	b := info.Bytes()
	if _, err := t.CopyOutBytes(addr, b[:]); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// hasSysAdmin reports whether the task t has CAP_SYS_ADMIN in the root user namespace.
// Like the capable() test of Linux, it does not accept the capability of a child namespace.
func hasSysAdmin(t *kernel.Task) bool {
	return t.HasRootCapability(linux.CAP_SYS_ADMIN)
}

// blockSizeArg narrows the argument of LOOP_SET_BLOCK_SIZE to 32 bits. A value above
// 32 bits becomes zero, which is not a block size.
func blockSizeArg(v uint64) uint32 {
	if v > math.MaxUint32 {
		return 0
	}
	return uint32(v)
}

// copyInUint32 reads a 32-bit integer from guest memory at addr.
func copyInUint32(t *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var b [4]byte
	if _, err := t.CopyInBytes(addr, b[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

// copyOutUint writes the low n bytes of v, in little endian order, to guest memory at addr.
func copyOutUint(t *kernel.Task, addr hostarch.Addr, v uint64, n int) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	if _, err := t.CopyOutBytes(addr, b[:n]); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}
