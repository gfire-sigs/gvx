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
	"io"
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
)

// readChunk is the largest number of bytes that one read of the image takes.
const readChunk = 64 << 10

// regularFile is a regular file of the image. Reads take the content from the
// image. A memory mapping takes it from a memory file that the inode loads once.
type regularFile struct {
	imageMeta
	nonDir

	locks vfs.FileLocks

	// memMu protects mem. The load of the content runs under memMu.
	memMu sync.Mutex
	// mem holds the content for memory mappings. It is nil until a mapping loads
	// the content, and it is nil again after a failed load.
	// +checklocks:memMu
	mem *vfs.FileDescription
}

// Open implements kernfs.Inode.Open. A write request gives EROFS.
func (f *regularFile) Open(ctx context.Context, rp *vfs.ResolvingPath, dentry *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if err := checkWriteOpen(opts.Flags); err != nil {
		return nil, err
	}
	fd := &regularFileFD{inode: f}
	// Unreachable: Init fails only for write flags, and checkWriteOpen rejects them first.
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), rp.Mount(), dentry.VFSDentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return nil, err
	}
	fd.LockFD.Init(&f.locks)
	return &fd.vfsfd, nil
}

// DecRef implements kernfs.Inode.DecRef. The last reference drops the memory file.
func (f *regularFile) DecRef(ctx context.Context) {
	if !f.decRef() {
		return
	}
	f.memMu.Lock()
	defer f.memMu.Unlock()
	if f.mem != nil {
		f.mem.DecRef(ctx)
		f.mem = nil
	}
}

// read copies the content at offset into dst. It returns the number of bytes that it
// copied. The content ends at the size of the inode.
func (f *regularFile) read(ctx context.Context, dst usermem.IOSequence, offset int64) (int64, error) {
	// Unreachable: pread64 rejects a negative offset, and Seek never stores one.
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	want := int64(dst.NumBytes())
	buf := make([]byte, min(want, readChunk))
	var total int64
	for total < want {
		chunk := buf[:min(int64(len(buf)), want-total)]
		n, err := f.fs.img.ReadAt(f.ino, chunk, offset+total)
		if n > 0 {
			w, cerr := dst.DropFirst64(total).CopyOut(ctx, chunk[:n])
			total += int64(w)
			if cerr != nil {
				return total, cerr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return total, mountError(err)
		}
		// Unreachable: ReadAt returns the full request or an error, and a chunk is never empty.
		if n == 0 {
			break
		}
	}
	return total, nil
}

// memoryFile returns the memory file of the content. The first call loads the
// content. A failed load releases its memory file, so the next call loads again.
func (f *regularFile) memoryFile(ctx context.Context) (*vfs.FileDescription, error) {
	f.memMu.Lock()
	defer f.memMu.Unlock()
	if f.mem != nil {
		return f.mem, nil
	}
	k := kernel.KernelFromContext(ctx)
	if k == nil {
		return nil, linuxerr.ENODEV
	}
	sctx := k.SupervisorContext()
	mem, err := tmpfs.NewMemfd(sctx, auth.NewRootCredentials(k.RootUserNamespace()), k.ShmMount(), false, "ext4ro")
	// Unreachable in tests: NewMemfd fails only when the shared memory mount fails.
	if err != nil {
		return nil, err
	}
	if err := f.load(sctx, mem); err != nil {
		mem.DecRef(sctx)
		return nil, err
	}
	f.mem = mem
	return mem, nil
}

// load truncates mem to the size of the file, and it writes the data runs of the file
// to mem. A hole stays a hole, so the load writes no byte of a hole.
//
// +checklocks:f.memMu
func (f *regularFile) load(ctx context.Context, mem *vfs.FileDescription) error {
	size := f.ino.Size
	if size > math.MaxInt64 {
		return linuxerr.EOVERFLOW
	}
	if err := mem.SetStat(ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
		return err
	}
	return f.loadRuns(func(off uint64, p []byte) error {
		// Unreachable in tests: a write to a new memory file fails only when memory runs out.
		_, err := mem.PWrite(ctx, usermem.BytesIOSequence(p), int64(off), vfs.WriteOptions{})
		return err
	})
}

// loadRuns calls write for each chunk of at most readChunk bytes of the data runs of
// the file, in order. The chunk gives its offset in the file and its bytes. An error
// of write stops the walk, and loadRuns returns that error unchanged.
func (f *regularFile) loadRuns(write func(off uint64, p []byte) error) error {
	buf := make([]byte, readChunk)
	// inner holds the error of a read or a write. It is already mapped to a Linux error.
	var inner error
	err := f.fs.img.DataRuns(f.ino, func(off, length uint64) error {
		for done := uint64(0); done < length; {
			n := min(uint64(len(buf)), length-done)
			got, err := f.fs.img.ReadAt(f.ino, buf[:n], int64(off+done))
			if err != nil && err != io.EOF {
				inner = mountError(err)
				return inner
			}
			// Unreachable: ReadAt returns the full request or an error, and no EOF occurs inside the size.
			if uint64(got) != n {
				inner = linuxerr.EIO
				return inner
			}
			if inner = write(off+done, buf[:n]); inner != nil {
				return inner
			}
			done += n
		}
		return nil
	})
	if inner != nil {
		return inner
	}
	if err != nil {
		return mountError(err)
	}
	return nil
}

// regularFileFD is an open file of a regular file of the image.
type regularFileFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD

	inode *regularFile

	// mu protects off.
	mu sync.Mutex
	// off is the offset of the next Read.
	// +checklocks:mu
	off int64
}

var _ vfs.FileDescriptionImpl = (*regularFileFD)(nil)

// Release implements vfs.FileDescriptionImpl.Release.
func (*regularFileFD) Release(context.Context) {}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *regularFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, _ vfs.ReadOptions) (int64, error) {
	return fd.inode.read(ctx, dst, offset)
}

// Read implements vfs.FileDescriptionImpl.Read. It reads at the offset of the
// descriptor, and it advances the offset.
func (fd *regularFileFD) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.inode.read(ctx, dst, fd.off)
	fd.off += n
	return n, err
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *regularFileFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	var base int64
	switch whence {
	case linux.SEEK_SET:
	case linux.SEEK_CUR:
		base = fd.off
	case linux.SEEK_END:
		if fd.inode.ino.Size > math.MaxInt64 {
			return 0, linuxerr.EOVERFLOW
		}
		base = int64(fd.inode.ino.Size)
	default:
		return 0, linuxerr.EINVAL
	}
	if offset > 0 && base > math.MaxInt64-offset {
		return 0, linuxerr.EOVERFLOW
	}
	off := base + offset
	if off < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = off
	return off, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap. The mapping
// uses the memory file of the inode. It holds the file description, so that the
// mapping keeps the content after the last descriptor closes. A shared mapping
// cannot write, because the file is read-only.
func (fd *regularFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if !opts.Private {
		if opts.Perms.Write {
			return linuxerr.EACCES
		}
		opts.MaxPerms.Write = false
	}
	mem, err := fd.inode.memoryFile(ctx)
	if err != nil {
		return err
	}
	if err := mem.ConfigureMMap(ctx, opts); err != nil {
		return err
	}
	// The memory file took a reference for the mapping. The mapping holds the
	// file description instead, so that /proc/[pid]/maps shows the path.
	opts.MappingIdentity.DecRef(ctx)
	fd.vfsfd.IncRef()
	opts.MappingIdentity = &fd.vfsfd
	opts.NameMut = memmap.NameMutDisallowed
	return nil
}
