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

package dmaheap

import (
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

// bufferFD implements vfs.FileDescriptionImpl for a DMA buffer. The pages of
// the buffer are a tmpfs file of the sandbox, so the memory limit of the guest
// applies to them. Read and write come from vfs.FileDescriptionDefaultImpl and
// return EINVAL.
type bufferFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	// pages is the tmpfs file that holds the pages of the buffer. The buffer
	// owns one reference of it. Mappings keep their own references.
	pages *vfs.FileDescription

	// size is the size of the buffer in bytes. It is a multiple of the page
	// size, and it does not change.
	size uint64

	mu sync.Mutex

	// name is the name that SET_NAME stored. It is empty when no name is set.
	// No production code reads it yet, because gvx does not implement the
	// dma-buf lines of /proc/[pid]/fdinfo. SET_NAME stores it for that later use.
	// +checklocks:mu
	name string
}

// Release implements vfs.FileDescriptionImpl.Release. The mappings of the
// buffer keep the pages after the release.
func (b *bufferFD) Release(ctx context.Context) {
	b.pages.DecRef(ctx)
}

// Stat implements vfs.FileDescriptionImpl.Stat. It reports the pages of the
// buffer, so the size is the size of the buffer.
func (b *bufferFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return b.pages.Stat(ctx, opts)
}

// SetStat implements vfs.FileDescriptionImpl.SetStat. A buffer keeps its size
// and its mode, so every change gives EINVAL.
func (b *bufferFD) SetStat(context.Context, vfs.SetStatOptions) error {
	return linuxerr.EINVAL
}

// Seek implements vfs.FileDescriptionImpl.Seek. Only offset 0 works, with
// SEEK_SET or SEEK_END. SEEK_END gives the size of the buffer.
func (b *bufferFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	switch whence {
	case linux.SEEK_SET:
		return 0, nil
	case linux.SEEK_END:
		return int64(b.size), nil
	default:
		return 0, linuxerr.EINVAL
	}
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. A map must
// end inside the buffer, and the map uses the pages of the buffer.
func (b *bufferFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	end := opts.Offset + opts.Length
	if end < opts.Length || end > b.size {
		return linuxerr.EINVAL
	}
	return b.pages.ConfigureMMap(ctx, opts)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The buffer accepts the
// DMA_BUF_IOCTL_SYNC and DMA_BUF_SET_NAME requests.
func (b *bufferFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.ESRCH
	}
	cmd := args[1].Uint()
	arg := args[2].Pointer()
	switch cmd {
	case ioctlBufSync:
		return 0, b.sync(t, arg)
	case ioctlBufSetName32, ioctlBufSetName64:
		return 0, b.setName(t, arg)
	default:
		return 0, linuxerr.ENOTTY
	}
}

// sync serves DMA_BUF_IOCTL_SYNC. The pages have one view for every
// accessor, so a valid sync changes nothing.
func (b *bufferFD) sync(t *kernel.Task, arg hostarch.Addr) error {
	var raw [syncLen]byte
	if _, err := t.CopyInBytes(arg, raw[:]); err != nil {
		return linuxerr.EFAULT
	}
	return validateSync(binary.LittleEndian.Uint64(raw[:]))
}

// setName serves DMA_BUF_SET_NAME. It reads a zero-terminated name of at most
// maxNameBytes bytes, with the zero byte. A longer name gives EINVAL.
func (b *bufferFD) setName(t *kernel.Task, arg hostarch.Addr) error {
	name, err := t.CopyInString(arg, maxNameBytes)
	if err != nil {
		if linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
			return linuxerr.EINVAL
		}
		return linuxerr.EFAULT
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.name = name
	return nil
}
