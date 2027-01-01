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

package tmpfs

import (
	"bytes"
	"io"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	fallocKeep  = linux.FALLOC_FL_KEEP_SIZE
	fallocPunch = linux.FALLOC_FL_PUNCH_HOLE | fallocKeep
)

var fallocPage = uint64(hostarch.PageSize)

func openFallocateFile(t *testing.T, f *tmpfsTestMount, name string, flags uint32) *vfs.FileDescription {
	t.Helper()
	fd, err := f.vfs.OpenAt(f.ctx, f.creds, f.pop(name), &vfs.OpenOptions{Flags: flags, Mode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func allocateFile(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, mode, offset, length uint64) {
	t.Helper()
	if err := fd.Allocate(f.ctx, mode, offset, length); err != nil {
		t.Fatalf("Allocate(%#x, %d, %d): %v", mode, offset, length, err)
	}
}

func statAllocation(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, size, pages uint64) {
	t.Helper()
	st, err := fd.Stat(f.ctx, vfs.StatOptions{Mask: linux.STATX_SIZE | linux.STATX_BLOCKS})
	if err != nil || st.Size != size || st.Blocks != pages*(fallocPage/512) {
		t.Fatalf("stat = (size %d, blocks %d, err %v), want size %d and %d allocated pages", st.Size, st.Blocks, err, size, pages)
	}
}

func truncateAllocation(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, size uint64) {
	t.Helper()
	if err := fd.SetStat(f.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
		t.Fatalf("truncate to %d: %v", size, err)
	}
}

func writeAllocation(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, offset uint64, data []byte) {
	t.Helper()
	if n, err := fd.PWrite(f.ctx, usermem.BytesIOSequence(data), int64(offset), vfs.WriteOptions{}); n != int64(len(data)) || err != nil {
		t.Fatalf("write at %d = %d, %v", offset, n, err)
	}
}

func checkAllocationContents(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, offset uint64, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := fd.PRead(f.ctx, usermem.BytesIOSequence(got), int64(offset), vfs.ReadOptions{}); n != int64(len(got)) || (err != nil && err != io.EOF) || !bytes.Equal(got, want) {
		t.Fatalf("read at %d = %d, %v, contents match: %v", offset, n, err, bytes.Equal(got, want))
	}
}

func TestFallocateKeepSizeQuota(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=3"})
	fd, err := NewMemfd(f.ctx, f.creds, f.root.Mount(), true, "reserved")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(f.ctx)
	other := openFallocateFile(t, f, "other", linux.O_RDWR|linux.O_CREAT)
	defer other.DecRef(f.ctx)

	allocateFile(t, f, fd, 0, 0, fallocPage-13)
	allocateFile(t, f, fd, fallocKeep, 2*fallocPage+10, fallocPage)
	allocateFile(t, f, fd, fallocKeep, 2*fallocPage, 2*fallocPage)
	statAllocation(t, f, fd, fallocPage-13, 3)
	if n, err := fd.PRead(f.ctx, usermem.BytesIOSequence(make([]byte, 1)), int64(2*fallocPage), vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Fatalf("pread into beyond-EOF reservation = %d, %v, want EOF", n, err)
	}
	if err := other.Allocate(f.ctx, fallocKeep, 0, fallocPage); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Fatalf("reserve on full tmpfs = %v, want ENOSPC", err)
	}

	// Punch just one reservation. The other is still charged and remains
	// usable even after a different file takes the last free page.
	allocateFile(t, f, fd, fallocPunch, 3*fallocPage, fallocPage)
	allocateFile(t, f, other, fallocKeep, 0, fallocPage)
	statAllocation(t, f, fd, fallocPage-13, 2)
	truncateAllocation(t, f, fd, 3*fallocPage)
	checkAllocationContents(t, f, fd, 2*fallocPage, make([]byte, fallocPage))
	writeAllocation(t, f, fd, 2*fallocPage, []byte{0x58})

	// Shrinking drops pages past the new end. Truncating to the unchanged
	// size then also drops a new reservation beyond EOF.
	truncateAllocation(t, f, fd, fallocPage-13)
	statAllocation(t, f, fd, fallocPage-13, 1)
	allocateFile(t, f, fd, fallocKeep, 4*fallocPage, fallocPage)
	truncateAllocation(t, f, fd, fallocPage-13)
	statAllocation(t, f, fd, fallocPage-13, 1)
	allocateFile(t, f, other, fallocKeep, fallocPage, fallocPage)
}

func TestFallocatePunchPartialPages(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=3"})
	fd := openFallocateFile(t, f, "sparse", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	page := bytes.Repeat([]byte{0x72}, int(fallocPage))
	const tail = 79
	writeAllocation(t, f, fd, 0, page)
	writeAllocation(t, f, fd, 2*fallocPage, page)
	writeAllocation(t, f, fd, 3*fallocPage, page[:tail])
	allocateFile(t, f, fd, fallocPunch, 11, 23)
	const edge = 37
	for range 2 {
		allocateFile(t, f, fd, fallocPunch, fallocPage-edge, 2*fallocPage+2*edge)
	}
	statAllocation(t, f, fd, 3*fallocPage+tail, 2)
	want := make([]byte, 3*fallocPage+tail)
	copy(want, page[:fallocPage-edge])
	clear(want[11:34])
	copy(want[3*fallocPage+edge:], page[:tail-edge])
	checkAllocationContents(t, f, fd, 0, want)
	if off, err := fd.Seek(f.ctx, 0, linux.SEEK_HOLE); off != int64(fallocPage) || err != nil {
		t.Fatalf("SEEK_HOLE = %d, %v, want %d", off, err, fallocPage)
	}
	if off, err := fd.Seek(f.ctx, int64(fallocPage), linux.SEEK_DATA); off != int64(3*fallocPage) || err != nil {
		t.Fatalf("SEEK_DATA = %d, %v, want %d", off, err, 3*fallocPage)
	}
}

func TestFallocateSealAndRangeErrors(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd, err := NewMemfd(f.ctx, f.creds, f.root.Mount(), true, "sealed")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(f.ctx)
	before := []byte{0x54, 0x41}
	writeAllocation(t, f, fd, fallocPage, before)
	for _, tc := range []struct {
		mode, offset, length uint64
		want                 error
	}{
		{linux.FALLOC_FL_PUNCH_HOLE, 0, fallocPage, linuxerr.EOPNOTSUPP},
		{fallocKeep | linux.FALLOC_FL_ZERO_RANGE, 0, fallocPage, linuxerr.EOPNOTSUPP},
		{fallocKeep, 0, 0, linuxerr.EINVAL},
		{fallocPunch, math.MaxUint64, 1, linuxerr.EINVAL},
		{fallocPunch, math.MaxInt64, 1, linuxerr.EFBIG},
	} {
		if got := fd.Allocate(f.ctx, tc.mode, tc.offset, tc.length); got != tc.want {
			t.Errorf("Allocate(%#x, %d, %d) = %v, want %v", tc.mode, tc.offset, tc.length, got, tc.want)
		}
	}
	ls := limits.NewLimitSet()
	ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: 2 * fallocPage, Max: 2 * fallocPage})
	limited := gvcontext.WithValue(f.ctx, limits.CtxLimits, ls)
	if err := fd.Allocate(limited, fallocKeep, 2*fallocPage, fallocPage); err != linuxerr.ErrExceedsFileSizeLimit {
		t.Fatalf("KEEP_SIZE exceeding RLIMIT_FSIZE = %v", err)
	}
	if err := fd.Allocate(limited, fallocPunch, 2*fallocPage, fallocPage); err != nil {
		t.Fatalf("punch exceeding RLIMIT_FSIZE: %v", err)
	}

	if err := AddSeals(fd, linux.F_SEAL_GROW); err != nil {
		t.Fatal(err)
	}
	if err := fd.Allocate(f.ctx, fallocKeep, 2*fallocPage, fallocPage); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("grow-sealed reservation = %v, want EPERM", err)
	}
	allocateFile(t, f, fd, fallocPunch, 0, fallocPage)
	if err := AddSeals(fd, linux.F_SEAL_FUTURE_WRITE); err != nil {
		t.Fatal(err)
	}
	// Reserve within EOF without writing file data. Both punch and FD
	// writes, unlike reservation, must fail on a future-write seal.
	allocateFile(t, f, fd, fallocKeep, 0, fallocPage)
	if _, err := fd.PWrite(f.ctx, usermem.BytesIOSequence([]byte{0}), int64(fallocPage), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("future-write sealed pwrite = %v, want EPERM", err)
	}
	if err := fd.Allocate(f.ctx, fallocPunch, fallocPage, fallocPage); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("future-write sealed punch = %v, want EPERM", err)
	}
	statAllocation(t, f, fd, fallocPage+2, 2)
	checkAllocationContents(t, f, fd, fallocPage, before)
}

func TestFallocateReadOnlyMount(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd := openFallocateFile(t, f, "readonly", linux.O_CREAT|linux.O_RDONLY)
	defer fd.DecRef(f.ctx)
	if err := f.vfs.SetMountReadOnly(fd.Mount(), true); err != nil {
		t.Fatal(err)
	}
	// A writable FD would keep the mount busy. Exercise the filesystem
	// operation directly, without the VFS writable-FD check.
	if err := fd.Impl().(*regularFileFD).Allocate(f.ctx, fallocKeep, 0, fallocPage); !linuxerr.Equals(linuxerr.EROFS, err) {
		t.Fatalf("reservation on read-only mount = %v, want EROFS", err)
	}
}

func TestFallocatePunchRacesSeal(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd, err := NewMemfd(f.ctx, f.creds, f.root.Mount(), true, "punch-seal")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(f.ctx)
	original := bytes.Repeat([]byte{0x67}, int(3*fallocPage))
	writeAllocation(t, f, fd, 0, original)

	start, sealed := make(chan struct{}), make(chan error, 1)
	go func() {
		<-start
		sealed <- AddSeals(fd, linux.F_SEAL_WRITE)
	}()
	close(start)
	err = fd.Allocate(f.ctx, fallocPunch, 1, 3*fallocPage-2)
	if sealErr := <-sealed; sealErr != nil {
		t.Fatalf("AddSeals: %v", sealErr)
	}
	switch err {
	case nil:
		clear(original[1 : len(original)-1])
		statAllocation(t, f, fd, 3*fallocPage, 2)
	case linuxerr.EPERM:
		statAllocation(t, f, fd, 3*fallocPage, 3)
	default:
		t.Fatalf("concurrent punch: %v", err)
	}
	if err := fd.Allocate(f.ctx, fallocPunch, 0, 3*fallocPage); err != linuxerr.EPERM {
		t.Fatalf("punch once sealed = %v, want EPERM", err)
	}
	checkAllocationContents(t, f, fd, 0, original)
}

// The address space is unused: the real memory managers access these mappings
// through MemoryFile directly, not by executing guest code.
type allocationTestPlatform struct {
	platform.Platform
	as *allocationTestAddressSpace
}

func (allocationTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (allocationTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(fallocPage) }
func (allocationTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (allocationTestPlatform) MapUnit() uint64               { return 0 }
func (p allocationTestPlatform) HostBlockSize() uint64       { return p.as.blockSize }
func (p allocationTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return p.as, nil
}

type allocationTestAddressSpace struct {
	platform.AddressSpace
	blockSize uint64
	onUnmap   func(hostarch.Addr, uint64)
}

func (*allocationTestAddressSpace) Release() {}
func (as *allocationTestAddressSpace) Unmap(addr hostarch.Addr, length uint64) {
	if as.onUnmap != nil {
		as.onUnmap(addr, length)
	}
}

func newAllocationManager(t *testing.T, f *tmpfsTestMount, as *allocationTestAddressSpace) *mm.MemoryManager {
	t.Helper()
	cpuid.Initialize()
	m, err := mm.NewMemoryManager(allocationTestPlatform{as: as}, pgalloc.MemoryFileFromContext(f.ctx))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.DecUsers(f.ctx) })
	if _, err := m.SetMmapLayout(arch.New(arch.Host), limits.FromContext(f.ctx)); err != nil {
		t.Fatal(err)
	}
	return m
}

func mapAllocation(t *testing.T, f *tmpfsTestMount, fd *vfs.FileDescription, m *mm.MemoryManager, length uint64, private bool) hostarch.Addr {
	t.Helper()
	opts := memmap.MMapOpts{Length: length, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite, Private: private}
	if err := fd.ConfigureMMap(f.ctx, &opts); err != nil {
		t.Fatal(err)
	}
	defer opts.MappingIdentity.DecRef(f.ctx)
	addr, err := m.MMap(f.ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func (f *tmpfsTestMount) checkAllocationSeek(fd *vfs.FileDescription, offset uint64, whence int32, want uint64, wantErr error) {
	t := f.t
	t.Helper()
	got, err := fd.Seek(f.ctx, int64(offset), whence)
	if got != int64(want) || err != wantErr {
		t.Fatalf("seek(%d, %d) = %d, %v, want %d, %v", offset, whence, got, err, want, wantErr)
	}
}

func TestFallocateDropsPrivileges(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=1"})
	fd := openFallocateFile(t, f, "privileged", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	writeAllocation(t, f, fd, 0, []byte{1})
	for _, mode := range []uint64{fallocPunch, fallocKeep, 0} {
		if err := fd.SetStat(f.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o6755}}); err != nil {
			t.Fatal(err)
		}
		// VFS_CAP_REVISION_2 with an empty capability set.
		value := make([]byte, 20)
		value[3] = 2
		if err := f.setAs(f.creds, "privileged", linux.XATTR_SECURITY_CAPABILITY, string(value)); err != nil {
			t.Fatal(err)
		}
		if err := fd.Allocate(f.ctx, fallocKeep, 0, 2*fallocPage); !linuxerr.Equals(linuxerr.ENOSPC, err) {
			t.Fatalf("over-quota reservation = %v, want ENOSPC", err)
		}
		if st, err := fd.Stat(f.ctx, vfs.StatOptions{Mask: linux.STATX_MODE}); err != nil || st.Mode&0o6000 != 0o6000 {
			t.Fatalf("mode after failed reservation = %#o, %v", st.Mode, err)
		}
		if _, err := f.vfs.GetXattrAt(f.ctx, f.creds, f.pop("privileged"), &vfs.GetXattrOptions{Name: linux.XATTR_SECURITY_CAPABILITY, Size: 64}); err != nil {
			t.Fatalf("capabilities after failed reservation: %v", err)
		}
		allocateFile(t, f, fd, mode, 0, fallocPage)
		if st, err := fd.Stat(f.ctx, vfs.StatOptions{Mask: linux.STATX_MODE}); err != nil || st.Mode&0o6000 != 0 {
			t.Fatalf("mode after fallocate(%#x) = %#o, %v", mode, st.Mode, err)
		}
		if _, err := f.vfs.GetXattrAt(f.ctx, f.creds, f.pop("privileged"), &vfs.GetXattrOptions{Name: linux.XATTR_SECURITY_CAPABILITY, Size: 64}); !linuxerr.Equals(linuxerr.ENODATA, err) {
			t.Fatalf("capabilities after fallocate(%#x): %v, want ENODATA", mode, err)
		}
	}
}

func TestFallocateRepeatedReservation(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd := openFallocateFile(t, f, "repeat", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	allocateFile(t, f, fd, fallocKeep, fallocPage, fallocPage)
	allocateFile(t, f, fd, 0, 0, 3*fallocPage)
	f.checkAllocationSeek(fd, 0, linux.SEEK_DATA, fallocPage, nil)
	f.checkAllocationSeek(fd, fallocPage, linux.SEEK_HOLE, 2*fallocPage, nil)
	allocateFile(t, f, fd, fallocKeep, 0, 3*fallocPage)
	f.checkAllocationSeek(fd, 0, linux.SEEK_HOLE, 3*fallocPage, nil)
	statAllocation(t, f, fd, 3*fallocPage, 3)
}

func TestFallocateSparseSeeks(t *testing.T) {
	for _, mode := range []uint64{0, fallocKeep} {
		f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
		fd := openFallocateFile(t, f, "seek", linux.O_RDWR|linux.O_CREAT)
		t.Cleanup(func() { fd.DecRef(f.ctx) })
		truncateAllocation(t, f, fd, 4*fallocPage)
		allocateFile(t, f, fd, mode, 0, 4*fallocPage)
		statAllocation(t, f, fd, 4*fallocPage, 4)
		checkAllocationContents(t, f, fd, 0, make([]byte, 4*fallocPage))
		f.checkAllocationSeek(fd, 0, linux.SEEK_DATA, 0, linuxerr.ENXIO)
		f.checkAllocationSeek(fd, 0, linux.SEEK_HOLE, 0, nil)

		writeAllocation(t, f, fd, fallocPage+5, []byte{0x57})
		f.checkAllocationSeek(fd, 0, linux.SEEK_DATA, fallocPage, nil)
		f.checkAllocationSeek(fd, fallocPage, linux.SEEK_HOLE, 2*fallocPage, nil)
		m := newAllocationManager(t, f, &allocationTestAddressSpace{})
		addr := mapAllocation(t, f, fd, m, 4*fallocPage, false)
		var got [1]byte
		if n, err := m.CopyIn(f.ctx, addr+hostarch.Addr(2*fallocPage), got[:], usermem.IOOpts{}); n != 1 || err != nil || got[0] != 0 {
			t.Fatalf("mapped reservation read = %d, %v, byte %x", n, err, got[0])
		}
		f.checkAllocationSeek(fd, fallocPage, linux.SEEK_HOLE, 3*fallocPage, nil)
		f.checkAllocationSeek(fd, 3*fallocPage, linux.SEEK_DATA, 0, linuxerr.ENXIO)
	}
}

type allocationInterruptContext struct {
	gvcontext.Context
	interrupt func()
}

func (c allocationInterruptContext) Interrupted() bool {
	c.interrupt()
	return true
}

func TestFallocateInterruptedReservationRollback(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=6"})
	fd := openFallocateFile(t, f, "rollback", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	truncateAllocation(t, f, fd, 5*fallocPage)
	writeAllocation(t, f, fd, fallocPage, []byte{0x13})
	allocateFile(t, f, fd, fallocKeep, 2*fallocPage, fallocPage)
	m := newAllocationManager(t, f, &allocationTestAddressSpace{})
	addr := mapAllocation(t, f, fd, m, 5*fallocPage, false)
	ctx := allocationInterruptContext{Context: f.ctx, interrupt: func() {
		// Populate one of the newly reserved pages before Allocate gets
		// control back. Rollback must preserve this mapping and its data.
		if n, err := m.CopyOut(f.ctx, addr+hostarch.Addr(3*fallocPage), []byte{0x9b}, usermem.IOOpts{}); n != 1 || err != nil {
			t.Fatalf("mapped reservation write = %d, %v", n, err)
		}
	}}
	if err := fd.Allocate(ctx, fallocKeep, 0, 6*fallocPage); err != linuxerr.EINTR {
		t.Fatalf("interrupted reserve = %v, want EINTR", err)
	}
	statAllocation(t, f, fd, 5*fallocPage, 3)
	f.checkAllocationSeek(fd, 0, linux.SEEK_DATA, fallocPage, nil)
	f.checkAllocationSeek(fd, 2*fallocPage, linux.SEEK_DATA, 3*fallocPage, nil)
	f.checkAllocationSeek(fd, 3*fallocPage, linux.SEEK_HOLE, 4*fallocPage, nil)
	checkAllocationContents(t, f, fd, fallocPage, []byte{0x13})
	checkAllocationContents(t, f, fd, 3*fallocPage, []byte{0x9b})

	other := openFallocateFile(t, f, "quota-after-rollback", linux.O_RDWR|linux.O_CREAT)
	defer other.DecRef(f.ctx)
	allocateFile(t, f, other, fallocKeep, 0, 3*fallocPage)
}

func TestFallocatePunchInsideHostBlock(t *testing.T) {
	const block = 16 << 10
	if fallocPage >= block {
		t.Skip("host block must contain multiple guest pages")
	}
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd := openFallocateFile(t, f, "hostblock", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	data := bytes.Repeat([]byte{0x47}, 3*block)
	writeAllocation(t, f, fd, 0, data)
	as := &allocationTestAddressSpace{blockSize: block}
	m := newAllocationManager(t, f, as)
	addr := mapAllocation(t, f, fd, m, uint64(len(data)), false)
	if _, err := m.CopyIn(f.ctx, addr, data, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	base := (addr + block - 1) &^ hostarch.Addr(block-1)
	offset := uint64(base-addr) + fallocPage
	unmapped := false
	as.onUnmap = func(start hostarch.Addr, length uint64) {
		unmapped = true
		if start > base || start+hostarch.Addr(length) < base+block {
			t.Errorf("partial platform unmap at %#x length %#x leaves punched page pending for repopulation", start, length)
		}
	}
	allocateFile(t, f, fd, fallocPunch, offset, fallocPage)
	as.onUnmap = nil
	if !unmapped {
		t.Fatal("punch did not invalidate the host mapping")
	}
	statAllocation(t, f, fd, uint64(len(data)), uint64(len(data))/fallocPage-1)
	f.checkAllocationSeek(fd, 0, linux.SEEK_HOLE, offset, nil)
	checkAllocationContents(t, f, fd, offset-1, []byte{0x47, 0})
	checkAllocationContents(t, f, fd, offset+fallocPage, []byte{0x47})
}

func TestFallocatePunchMappedAliases(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
	fd := openFallocateFile(t, f, "mapped", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	const edge = 16
	content := bytes.Repeat([]byte{0x29}, int(3*fallocPage))
	writeAllocation(t, f, fd, 0, content)
	allocateFile(t, f, fd, fallocKeep, 3*fallocPage, fallocPage)

	primaryAS := &allocationTestAddressSpace{}
	primary := newAllocationManager(t, f, primaryAS)
	secondary := newAllocationManager(t, f, &allocationTestAddressSpace{})
	mapFile := func(m *mm.MemoryManager, private bool) hostarch.Addr {
		return mapAllocation(t, f, fd, m, 4*fallocPage, private)
	}
	checkMap := func(m *mm.MemoryManager, addr hostarch.Addr, want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		n, err := m.CopyIn(f.ctx, addr, got, usermem.IOOpts{})
		if n != len(want) || err != nil || !bytes.Equal(got, want) {
			t.Fatalf("mapped read at %#x = %d, %v, contents match: %v", addr, n, err, bytes.Equal(got, want))
		}
	}
	shared1, shared2 := mapFile(primary, false), mapFile(secondary, false)
	clean, dirty := mapFile(primary, true), mapFile(secondary, true)
	checkMap(primary, shared1, content)
	checkMap(secondary, shared2, content)
	checkMap(primary, clean, content)
	if n, err := secondary.CopyOut(f.ctx, dirty+hostarch.Addr(fallocPage+edge), []byte{0xa1}, usermem.IOOpts{}); n != 1 || err != nil {
		t.Fatalf("COW write = %d, %v", n, err)
	}
	if n, err := primary.CopyIn(f.ctx, shared1+hostarch.Addr(3*fallocPage), make([]byte, 1), usermem.IOOpts{}); n != 0 || err == nil {
		t.Fatalf("mapped read on beyond-EOF reservation = %d, %v, want fault", n, err)
	}

	// A fault in another mapping space can translate while this space is
	// being invalidated. At that point it must not find the old extent.
	rf := fd.Impl().(*regularFileFD).inode().impl.(*regularFile)
	primaryAS.onUnmap = func(hostarch.Addr, uint64) {
		if off, err := rf.seekData(int64(fallocPage)); off != int64(2*fallocPage) || err != nil {
			t.Errorf("next data during invalidation = %d, %v, want %d", off, err, 2*fallocPage)
		}
	}
	allocateFile(t, f, fd, fallocPunch, fallocPage-edge, fallocPage+2*edge)
	primaryAS.onUnmap = nil
	statAllocation(t, f, fd, 3*fallocPage, 3)
	clear(content[fallocPage-edge : 2*fallocPage+edge])
	checkMap(primary, shared1, content)
	checkMap(secondary, shared2, content)
	checkMap(primary, clean, content)
	cow := bytes.Repeat([]byte{0x29}, int(fallocPage))
	cow[edge] = 0xa1
	checkMap(secondary, dirty+hostarch.Addr(fallocPage), cow)
}

func TestFallocatePunchHugeReservation(t *testing.T) {
	huge := uint64(hostarch.HugePageSize)
	if huge > 32<<20 {
		t.Skip("test would require allocating more than 32 MiB")
	}
	mf := newTmpfsTestMemoryFile(t, pgalloc.MemoryFileOpts{ExpectHugepages: true})
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{
		Data:         "huge=always",
		InternalData: FilesystemOpts{MemoryFile: mf},
	})
	fd := openFallocateFile(t, f, "huge", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	allocateFile(t, f, fd, fallocKeep, 0, huge)
	allocateFile(t, f, fd, fallocPunch, fallocPage, fallocPage)
	statAllocation(t, f, fd, 0, huge/fallocPage-1)
	truncateAllocation(t, f, fd, huge)
	writeAllocation(t, f, fd, 2*fallocPage, []byte{0x35})
	allocateFile(t, f, fd, fallocPunch, 0, 2*fallocPage)
	statAllocation(t, f, fd, huge, huge/fallocPage-2)
	checkAllocationContents(t, f, fd, 2*fallocPage, []byte{0x35})
	truncateAllocation(t, f, fd, 0)
	statAllocation(t, f, fd, 0, 0)
}

func TestFallocateReservationCheckpoint(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=5"})
	fd := openFallocateFile(t, f, "checkpoint", linux.O_RDWR|linux.O_CREAT)
	defer fd.DecRef(f.ctx)
	page := bytes.Repeat([]byte{0x39}, int(fallocPage))
	writeAllocation(t, f, fd, 0, page)
	writeAllocation(t, f, fd, fallocPage, page)
	writeAllocation(t, f, fd, 2*fallocPage, page)
	allocateFile(t, f, fd, fallocPunch, fallocPage, fallocPage)
	allocateFile(t, f, fd, fallocKeep, 3*fallocPage, 3*fallocPage)
	writeAllocation(t, f, fd, 4*fallocPage, page)

	var archive, memory bytes.Buffer
	if err := FSCheckpointWrite(f.ctx, fd.Mount().Filesystem(), &archive); err != nil {
		t.Fatal(err)
	}
	if err := pgalloc.MemoryFileFromContext(f.ctx).SaveTo(f.ctx, &memory, &pgalloc.SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	mf := newTmpfsTestMemoryFile(t, pgalloc.MemoryFileOpts{})
	if err := mf.LoadFrom(f.ctx, &memory, &pgalloc.LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	r := newTmpfsTestMount(t, vfs.GetFilesystemOptions{
		Data: "nr_blocks=5",
		InternalData: FilesystemOpts{
			SourceTar:             io.NopCloser(&archive),
			SourceTarFSCheckpoint: true,
			MemoryFile:            mf,
		},
	})
	func() {
		restored := openFallocateFile(t, r, "checkpoint", linux.O_RDWR)
		defer restored.DecRef(r.ctx)
		statAllocation(t, r, restored, 5*fallocPage, 5)
		checkAllocationContents(t, r, restored, 0, page)
		checkAllocationContents(t, r, restored, fallocPage, make([]byte, fallocPage))
		checkAllocationContents(t, r, restored, 2*fallocPage, page)
		checkAllocationContents(t, r, restored, 4*fallocPage, page)
		r.checkAllocationSeek(restored, 2*fallocPage, linux.SEEK_HOLE, 3*fallocPage, nil)
		r.checkAllocationSeek(restored, 3*fallocPage, linux.SEEK_DATA, 4*fallocPage, nil)
		if err := restored.Allocate(r.ctx, fallocKeep, 6*fallocPage, fallocPage); !linuxerr.Equals(linuxerr.ENOSPC, err) {
			t.Fatalf("reservation on full restored tmpfs = %v, want ENOSPC", err)
		}
		allocateFile(t, r, restored, fallocPunch, 5*fallocPage, fallocPage)
		allocateFile(t, r, restored, fallocKeep, 6*fallocPage, fallocPage)
		ns, err := r.vfs.NewMountNamespace(r.ctx, r.creds, "", Name, &vfs.MountOptions{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer ns.DecRef(r.ctx)
		if err := r.vfs.UnlinkAt(vfs.WithMountNamespace(r.ctx, ns), r.creds, r.pop("checkpoint")); err != nil {
			t.Fatal(err)
		}
	}()
	other := openFallocateFile(t, r, "new", linux.O_RDWR|linux.O_CREAT)
	defer other.DecRef(r.ctx)
	allocateFile(t, r, other, fallocKeep, 0, 5*fallocPage)
}

func TestFallocateReservationFullState(t *testing.T) {
	f := newTmpfsTestMount(t, vfs.GetFilesystemOptions{Data: "nr_blocks=3"})
	fd, err := NewMemfd(f.ctx, f.creds, f.root.Mount(), true, "state-reservation")
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(f.ctx)
	truncateAllocation(t, f, fd, 2*fallocPage)
	allocateFile(t, f, fd, fallocKeep, 0, 3*fallocPage)
	writeAllocation(t, f, fd, fallocPage, []byte{0xb4})
	if err := AddSeals(fd, linux.F_SEAL_GROW); err != nil {
		t.Fatal(err)
	}

	mf := pgalloc.MemoryFileFromContext(f.ctx)
	mf.MarkSavable()
	if err := f.vfs.PrepareSave(f.ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatal(err)
	}
	defer f.vfs.BeforeResume(f.ctx)
	var objects, memory bytes.Buffer
	if _, err := state.Save(f.ctx, &objects, &fd); err != nil {
		t.Fatal(err)
	}
	if err := mf.SaveTo(f.ctx, &memory, &pgalloc.SaveOpts{}); err != nil {
		t.Fatal(err)
	}
	restoredMF := newTmpfsTestMemoryFile(t, pgalloc.MemoryFileOpts{})
	ctx := gvcontext.WithValue(f.ctx, pgalloc.CtxMemoryFile, restoredMF)
	if err := restoredMF.LoadFrom(ctx, &memory, &pgalloc.LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	var restored *vfs.FileDescription
	if _, err := state.Load(ctx, &objects, &restored); err != nil {
		t.Fatal(err)
	}
	mnt := restored.Mount()
	restoredVFS := mnt.Filesystem().VirtualFilesystem()
	root := vfs.MakeVirtualDentry(mnt, mnt.Root())
	// The snapshot also contains the references held by the source fixture.
	defer restoredVFS.Release(ctx)
	defer mnt.DecRef(ctx)
	defer root.DecRef(ctx)
	defer restored.DecRef(ctx)
	if err := restoredVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	r := &tmpfsTestMount{t: t, ctx: ctx, vfs: restoredVFS, root: root, creds: f.creds}
	statAllocation(t, r, restored, 2*fallocPage, 3)
	r.checkAllocationSeek(restored, 0, linux.SEEK_HOLE, 0, nil)
	r.checkAllocationSeek(restored, 0, linux.SEEK_DATA, fallocPage, nil)
	checkAllocationContents(t, r, restored, fallocPage, []byte{0xb4})
	if seals, err := GetSeals(restored); err != nil || seals != linux.F_SEAL_GROW {
		t.Fatalf("restored seals = %#x, %v, want F_SEAL_GROW", seals, err)
	}
	allocateFile(t, r, restored, fallocPunch, 2*fallocPage, fallocPage)
	other := openFallocateFile(t, r, "reused", linux.O_RDWR|linux.O_CREAT)
	defer other.DecRef(ctx)
	allocateFile(t, r, other, fallocKeep, 0, fallocPage)
}
