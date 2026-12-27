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
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4ro/image"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// exPageRound returns n rounded up to the host page size.
func exPageRound(n uint64) uint64 {
	page := uint64(hostarch.PageSize)
	return (n + page - 1) / page * page
}

// exSum returns the SHA-256 of b as the listing writes it.
func exSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// exMapOpts returns the options of a shared read-only mapping of length bytes.
func exMapOpts(length uint64) memmap.MMapOpts {
	return memmap.MMapOpts{Length: length, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
}

// exMapOnce maps length bytes of fd with ConfigureMMap and drops the reference
// of the mapping identity. It fails the test on an error.
func exMapOnce(t *testing.T, f *exFixture, fd *vfs.FileDescription, length uint64) {
	t.Helper()
	opts := exMapOpts(length)
	if err := fd.ConfigureMMap(f.sctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	opts.MappingIdentity.DecRef(f.sctx)
}

// TestExt4roMmapReadsContent maps two files of the image and compares the
// mapped bytes with the listing.
func TestExt4roMmapReadsContent(t *testing.T) {
	f := newExFixture(t)
	listing := exLoadListing(t, "default4k")
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	for _, path := range []string{"/hello.txt", "/dir/long.txt"} {
		want := listing[path]
		fd, err := m.open(path, linux.O_RDONLY)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		addr, err := f.w.mmapFile(fd, exPageRound(want.size), hostarch.Read, false)
		if err != nil {
			t.Fatalf("mmap %s: %v", path, err)
		}
		if got := exSum(f.w.get(t, addr, int(want.size))); got != want.sum {
			t.Errorf("%s: mapped sha256 %s, want %s", path, got, want.sum)
		}
		fd.DecRef(f.sctx)
	}
}

// TestExt4roMmapSharedWriteRefused verifies that a shared mapping with write
// access fails with EACCES, because the file is read-only.
func TestExt4roMmapSharedWriteRefused(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	if _, err := f.w.mmapFile(fd, exPageRound(11), hostarch.ReadWrite, false); err != linuxerr.EACCES {
		t.Fatalf("shared PROT_WRITE mmap: %v, want EACCES", err)
	}
}

// TestExt4roMmapPrivateWriteKeepsFile writes to a private mapping. The write
// stays in the mapping, and a later mapping of the file shows the original content.
func TestExt4roMmapPrivateWriteKeepsFile(t *testing.T) {
	f := newExFixture(t)
	listing := exLoadListing(t, "default4k")
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	addr, err := f.w.mmapFile(fd, exPageRound(11), hostarch.ReadWrite, true)
	if err != nil {
		t.Fatalf("private PROT_WRITE mmap: %v", err)
	}
	f.w.put(t, addr, []byte("HELLO"))
	if got := f.w.get(t, addr, 5); string(got) != "HELLO" {
		t.Fatalf("private mapping reads %q after the write, want HELLO", got)
	}

	again, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open again: %v", err)
	}
	defer again.DecRef(f.sctx)
	addr2, err := f.w.mmapFile(again, exPageRound(11), hostarch.Read, false)
	if err != nil {
		t.Fatalf("shared mmap after the write: %v", err)
	}
	if got := exSum(f.w.get(t, addr2, 11)); got != listing["/hello.txt"].sum {
		t.Fatalf("file content changed: sha256 %s, want %s", got, listing["/hello.txt"].sum)
	}
}

// TestExt4roMmapSurvivesClose maps a file and closes its last descriptor. The
// mapping still reads the content, because it holds the file description.
func TestExt4roMmapSurvivesClose(t *testing.T) {
	f := newExFixture(t)
	listing := exLoadListing(t, "default4k")
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	want := listing["/dir/long.txt"]
	fd, err := m.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	addr, err := f.w.mmapFile(fd, exPageRound(want.size), hostarch.Read, false)
	if err != nil {
		t.Fatalf("mmap: %v", err)
	}
	fd.DecRef(f.sctx)
	if got := exSum(f.w.get(t, addr, int(want.size))); got != want.sum {
		t.Fatalf("after close: sha256 %s, want %s", got, want.sum)
	}
}

// TestExt4roMmapLoadsOnce maps one file from sixteen goroutines. The backing
// must read as many bytes as one load of the same file reads.
func TestExt4roMmapLoadsOnce(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	want := exLoadListing(t, "default4k")["/dir/long.txt"]
	length := exPageRound(want.size)

	single := &exBacking{data: data}
	m1 := f.mount(t, single)
	fd1, err := m1.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd1.DecRef(f.sctx)
	before := single.bytes.Load()
	exMapOnce(t, f, fd1, length)
	oneLoad := single.bytes.Load() - before
	if oneLoad == 0 {
		t.Fatal("one load reads no bytes from the backing")
	}

	shared := &exBacking{data: data}
	m2 := f.mount(t, shared)
	fd2, err := m2.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd2.DecRef(f.sctx)
	before = shared.bytes.Load()
	const maps = 16
	var wg sync.WaitGroup
	errs := make(chan error, maps)
	for range maps {
		wg.Go(func() {
			mo := exMapOpts(length)
			if err := fd2.ConfigureMMap(f.sctx, &mo); err != nil {
				errs <- err
				return
			}
			mo.MappingIdentity.DecRef(f.sctx)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent map: %v", err)
	}
	if got := shared.bytes.Load() - before; got != oneLoad {
		t.Fatalf("%d maps read %d bytes from the backing, one load reads %d", maps, got, oneLoad)
	}
}

// TestExt4roMmapFailedLoadRetries fails the first read of a load. The failed
// load releases its memory file, and the next map loads again and succeeds.
func TestExt4roMmapFailedLoadRetries(t *testing.T) {
	f := newExFixture(t)
	want := exLoadListing(t, "default4k")["/dir/long.txt"]
	b := &exBacking{data: exLoadImage(t, "default4k")}
	m := f.mount(t, b)
	fd, err := m.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)

	b.failNext.Store(true)
	mo := exMapOpts(exPageRound(want.size))
	if err := fd.ConfigureMMap(f.sctx, &mo); err == nil {
		mo.MappingIdentity.DecRef(f.sctx)
		t.Fatal("the map of a failed load succeeded")
	}
	inode := fd.Impl().(*regularFileFD).inode
	inode.memMu.Lock()
	kept := inode.mem
	inode.memMu.Unlock()
	if kept != nil {
		t.Fatal("the inode keeps the memory file of a failed load")
	}

	exMapOnce(t, f, fd, exPageRound(want.size))
	addr, err := f.w.mmapFile(fd, exPageRound(want.size), hostarch.Read, false)
	if err != nil {
		t.Fatalf("mmap after the failed load: %v", err)
	}
	if got := exSum(f.w.get(t, addr, int(want.size))); got != want.sum {
		t.Fatalf("after the retry: sha256 %s, want %s", got, want.sum)
	}
}

// TestExt4roReadAndSeek tests the offset of a descriptor, Seek with its
// whence values, and a read at the end of a file.
func TestExt4roReadAndSeek(t *testing.T) {
	f := newExFixture(t)
	want := exLoadListing(t, "default4k")["/dir/long.txt"]
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)

	if off, err := fd.Seek(f.sctx, 0, linux.SEEK_END); err != nil || uint64(off) != want.size {
		t.Fatalf("SEEK_END: %d %v, want %d", off, err, want.size)
	}
	if _, err := fd.Seek(f.sctx, -1, linux.SEEK_SET); err != linuxerr.EINVAL {
		t.Fatalf("negative SEEK_SET: %v, want EINVAL", err)
	}
	if off, err := fd.Seek(f.sctx, 11, linux.SEEK_SET); err != nil || off != 11 {
		t.Fatalf("SEEK_SET 11: %d %v", off, err)
	}
	buf := make([]byte, 100)
	n, err := fd.Read(f.sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	ref := make([]byte, 100)
	rn, err := fd.PRead(f.sctx, usermem.BytesIOSequence(ref), 11, vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("PRead: %v", err)
	}
	if n != rn || !bytes.Equal(buf[:n], ref[:rn]) {
		t.Fatalf("Read gives %d bytes, PRead at the same offset gives %d", n, rn)
	}
	if off, err := fd.Seek(f.sctx, 0, linux.SEEK_END); err != nil || uint64(off) != want.size {
		t.Fatalf("SEEK_END again: %d %v", off, err)
	}
	if n, err := fd.Read(f.sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); err != nil || n != 0 {
		t.Fatalf("Read at the end: %d %v, want 0 and no error", n, err)
	}
}

// TestExt4roSizeAboveMaxInt64 makes the size of /hello.txt 1<<63 plus 11. The size
// high word of the inode holds the bits above 32. A memory mapping and a seek to
// the end both give EOVERFLOW, and the failed load leaves no memory file.
func TestExt4roSizeAboveMaxInt64(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	helloNo := exImageNode(t, exOpenImage(t, data), "/hello.txt").Number
	patched, off := exInodeBytes(t, data, helloNo)
	binary.LittleEndian.PutUint32(patched[off+108:], 0x80000000)
	b := &exBacking{data: patched}
	m := f.mount(t, b)
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)

	// The first read of the load fails. A correct check gives EOVERFLOW before
	// any read, so the failure stays unused. A load that goes on gives EIO at once,
	// instead of writing an image of 2^63 bytes.
	b.failNext.Store(true)
	opts := exMapOpts(exPageRound(11))
	if err := fd.ConfigureMMap(f.sctx, &opts); err != linuxerr.EOVERFLOW {
		t.Errorf("ConfigureMMap: %v, want EOVERFLOW", err)
	}
	if !b.failNext.Load() {
		t.Errorf("the load read the image of a file above MaxInt64")
	}
	inode := fd.Impl().(*regularFileFD).inode
	inode.memMu.Lock()
	kept := inode.mem
	inode.memMu.Unlock()
	if kept != nil {
		t.Errorf("the failed load kept a memory file")
	}
	if _, err := fd.Seek(f.sctx, 0, linux.SEEK_END); err != linuxerr.EOVERFLOW {
		t.Errorf("SEEK_END: %v, want EOVERFLOW", err)
	}
}

// TestExt4roSeekCurOverflow verifies that a seek past the largest offset gives
// EOVERFLOW, and that the offset of the descriptor does not change.
func TestExt4roSeekCurOverflow(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/dir/long.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	if off, err := fd.Seek(f.sctx, 11, linux.SEEK_SET); err != nil || off != 11 {
		t.Fatalf("SEEK_SET 11: %d %v", off, err)
	}
	if _, err := fd.Seek(f.sctx, math.MaxInt64, linux.SEEK_CUR); err != linuxerr.EOVERFLOW {
		t.Fatalf("SEEK_CUR by MaxInt64 from 11: %v, want EOVERFLOW", err)
	}
	if off, err := fd.Seek(f.sctx, 0, linux.SEEK_CUR); err != nil || off != 11 {
		t.Fatalf("offset after the failed seek: %d %v, want 11", off, err)
	}
}

// TestExt4roConfigureMMapSharedWrite calls ConfigureMMap without a task. A shared
// mapping with write access gives EACCES, because the file is read-only. A shared
// read mapping has no write access in MaxPerms, and a private mapping keeps it.
func TestExt4roConfigureMMapSharedWrite(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)

	shared := memmap.MMapOpts{Length: exPageRound(11), Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
	if err := fd.ConfigureMMap(f.sctx, &shared); err != linuxerr.EACCES {
		t.Fatalf("shared PROT_WRITE ConfigureMMap: %v, want EACCES", err)
	}

	read := exMapOpts(exPageRound(11))
	if err := fd.ConfigureMMap(f.sctx, &read); err != nil {
		t.Fatalf("shared read ConfigureMMap: %v", err)
	}
	if read.MaxPerms.Write {
		t.Errorf("shared read mapping keeps write access in MaxPerms")
	}
	read.MappingIdentity.DecRef(f.sctx)

	private := memmap.MMapOpts{Length: exPageRound(11), Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
	if err := fd.ConfigureMMap(f.sctx, &private); err != nil {
		t.Fatalf("private PROT_WRITE ConfigureMMap: %v", err)
	}
	if !private.MaxPerms.Write {
		t.Errorf("private mapping lost write access in MaxPerms")
	}
	private.MappingIdentity.DecRef(f.sctx)
}

// TestExt4roLoadReadErrorIsMapped makes the backing fail the load of /hello.txt with
// a corrupt-block error. The load gives EUCLEAN, and it keeps no memory file.
func TestExt4roLoadReadErrorIsMapped(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	m := f.mount(t, b)
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	b.failWith = image.ErrCorrupt
	b.failNext.Store(true)
	opts := exMapOpts(exPageRound(11))
	if err := fd.ConfigureMMap(f.sctx, &opts); err != linuxerr.EUCLEAN {
		t.Fatalf("ConfigureMMap: %v, want EUCLEAN", err)
	}
	inode := fd.Impl().(*regularFileFD).inode
	inode.memMu.Lock()
	kept := inode.mem
	inode.memMu.Unlock()
	if kept != nil {
		t.Fatal("the failed load kept a memory file")
	}
}

// TestExt4roMemoryFileNeedsKernel maps a file with a context that has no kernel.
// The memory file of a mapping comes from the kernel, so the map gives ENODEV.
func TestExt4roMemoryFileNeedsKernel(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	opts := exMapOpts(exPageRound(11))
	if err := fd.ConfigureMMap(context.Background(), &opts); err != linuxerr.ENODEV {
		t.Fatalf("ConfigureMMap without a kernel: %v, want ENODEV", err)
	}
}

// TestExt4roConfigureMMapLengthAboveMaxInt64 maps a length that overflows the
// offset range. The memory file rejects the mapping with EOVERFLOW, and the
// mapping keeps no identity reference.
func TestExt4roConfigureMMapLengthAboveMaxInt64(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	opts := memmap.MMapOpts{Length: 1 << 63, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
	if err := fd.ConfigureMMap(f.sctx, &opts); err != linuxerr.EOVERFLOW {
		t.Fatalf("ConfigureMMap with length 1<<63: %v, want EOVERFLOW", err)
	}
	if opts.MappingIdentity != nil {
		t.Errorf("a failed mapping kept its identity")
	}
}

// TestExt4roReadBadBufferIsEFAULT reads /hello.txt into a buffer at an unmapped
// address of the worker. The copy to guest memory fails with EFAULT.
func TestExt4roReadBadBufferIsEFAULT(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	var rerr error
	f.w.run(func(task *kernel.Task) {
		dst := usermem.IOSequence{
			IO:    task.MemoryManager(),
			Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: 0x10000000, End: 0x10000010}),
		}
		_, rerr = fd.PRead(task, dst, 0, vfs.ReadOptions{})
	})
	if rerr != linuxerr.EFAULT {
		t.Fatalf("PRead into an unmapped buffer: %v, want EFAULT", rerr)
	}
}

// TestExt4roReadBackingErrorIsEIO makes the backing fail the read of the content of
// /hello.txt. The read gives EIO, and it does not report a short read.
func TestExt4roReadBackingErrorIsEIO(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	m := f.mount(t, b)
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	b.failNext.Store(true)
	buf := make([]byte, 16)
	if n, err := fd.PRead(f.sctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != linuxerr.EIO {
		t.Fatalf("PRead: %d %v, want EIO", n, err)
	}
}

// exDataRuns returns the offset and the length of each data run of the file inode, and the
// number of data bytes in all runs.
func exDataRuns(t *testing.T, inode *regularFile) (runs [][2]uint64, dataBytes uint64) {
	t.Helper()
	if err := inode.fs.img.DataRuns(inode.ino, func(off, length uint64) error {
		runs = append(runs, [2]uint64{off, length})
		dataBytes += length
		return nil
	}); err != nil {
		t.Fatalf("DataRuns: %v", err)
	}
	return runs, dataBytes
}

// errExBudget is the error of a load write that goes beyond the data bytes of a file.
var errExBudget = errors.New("the load writes more than the data bytes")

// TestExt4roSparseFileLoadWritesOnlyData patches the size of sparse.bin to 1 TiB and
// keeps its extents. The load writes the data runs of the file and no byte of a hole.
// The first part counts the bytes of the load. A write beyond the data bytes fails at
// once, so a load that writes the holes fails before it writes a terabyte. The second
// part maps the memory file and reads a data block and a hole.
func TestExt4roSparseFileLoadWritesOnlyData(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	sparseNo := exImageNode(t, exOpenImage(t, data), "/sparse.bin").Number
	patched, off := exInodeBytes(t, data, sparseNo)
	const size = uint64(1) << 40
	binary.LittleEndian.PutUint32(patched[off+4:], 0)
	binary.LittleEndian.PutUint32(patched[off+108:], uint32(size>>32))
	m := f.mount(t, &exBacking{data: patched})
	fd, err := m.open("/sparse.bin", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	inode := fd.Impl().(*regularFileFD).inode

	runs, dataBytes := exDataRuns(t, inode)
	if len(runs) == 0 {
		t.Fatal("sparse.bin has no data run")
	}
	if dataBytes >= size {
		t.Fatalf("the data bytes %d fill the file, want holes", dataBytes)
	}

	var written uint64
	err = inode.loadRuns(func(off uint64, p []byte) error {
		if written+uint64(len(p)) > dataBytes {
			return errExBudget
		}
		written += uint64(len(p))
		return nil
	})
	if err != nil {
		t.Fatalf("load: %v after %d bytes, the data bytes are %d", err, written, dataBytes)
	}
	if written != dataBytes {
		t.Fatalf("load wrote %d bytes, want the %d data bytes", written, dataBytes)
	}

	// The real path truncates the memory file to the size of the file.
	opts := exMapOpts(exPageRound(4096))
	if err := fd.ConfigureMMap(f.sctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	opts.MappingIdentity.DecRef(f.sctx)
	inode.memMu.Lock()
	mem := inode.mem
	inode.memMu.Unlock()
	st, err := mem.Stat(f.sctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		t.Fatalf("Stat of the memory file: %v", err)
	}
	if st.Size != size {
		t.Fatalf("memory file size %d, want %d", st.Size, size)
	}

	// The first data block reads its content in the image.
	first := runs[0][0]
	want := make([]byte, 4096)
	if n, err := inode.fs.img.ReadAt(inode.ino, want, int64(first)); n != 4096 {
		t.Fatalf("ReadAt of the data block: %d %v", n, err)
	}
	addr, err := f.w.mmapFileAt(fd, first, 4096, hostarch.Read, false)
	if err != nil {
		t.Fatalf("mmap of a data block: %v", err)
	}
	if got := f.w.get(t, addr, 4096); !bytes.Equal(got, want) {
		t.Fatal("the mapped data block differs from the image")
	}

	// The bytes after the last run are a hole, so the mapping reads zeros.
	last := runs[len(runs)-1]
	hole := last[0] + last[1]
	addr, err = f.w.mmapFileAt(fd, hole, 4096, hostarch.Read, false)
	if err != nil {
		t.Fatalf("mmap of a hole: %v", err)
	}
	for i, b := range f.w.get(t, addr, 4096) {
		if b != 0 {
			t.Fatalf("byte %d of the hole at %d is %#x, want zero", i, hole, b)
		}
	}
}

// TestExt4roAliasedExtentsMmapIsEUCLEAN maps the physical block 1 of default4k through four
// extents. The file maps more data bytes than the image holds, which a valid image never does.
// The first mapping gives EUCLEAN, and the load writes no more bytes than the size of the image.
func TestExt4roAliasedExtentsMmapIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	img := exOpenImage(t, data)
	helloNo := exImageNode(t, img, "/hello.txt").Number
	bs := uint64(img.BlockSize())
	size := uint64(len(data))
	// Four extents of length blocks hold more than size bytes.
	length := size/(4*bs) + 1
	patched, off := exInodeBytes(t, data, helloNo)
	// The i_block holds a depth-0 node of four entries. The entries follow the 12-byte header.
	binary.LittleEndian.PutUint16(patched[off+40:], 0xF30A)
	binary.LittleEndian.PutUint16(patched[off+42:], 4)
	binary.LittleEndian.PutUint16(patched[off+44:], 4)
	binary.LittleEndian.PutUint16(patched[off+46:], 0)
	for k := range 4 {
		e := off + 52 + k*12
		binary.LittleEndian.PutUint32(patched[e:], uint32(uint64(k)*length))
		binary.LittleEndian.PutUint16(patched[e+4:], uint16(length))
		binary.LittleEndian.PutUint16(patched[e+6:], 0)
		binary.LittleEndian.PutUint32(patched[e+8:], 1)
	}
	total := 4 * length * bs
	binary.LittleEndian.PutUint32(patched[off+4:], uint32(total))
	binary.LittleEndian.PutUint32(patched[off+108:], uint32(total>>32))

	m := f.mount(t, &exBacking{data: patched})
	fd, err := m.open("/hello.txt", linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer fd.DecRef(f.sctx)
	opts := exMapOpts(exPageRound(bs))
	if err := fd.ConfigureMMap(f.sctx, &opts); err != linuxerr.EUCLEAN {
		t.Fatalf("ConfigureMMap: %v, want EUCLEAN", err)
	}
	inode := fd.Impl().(*regularFileFD).inode
	inode.memMu.Lock()
	kept := inode.mem
	inode.memMu.Unlock()
	if kept != nil {
		t.Errorf("the failed load kept a memory file")
	}

	var written uint64
	err = inode.loadRuns(func(off uint64, p []byte) error {
		written += uint64(len(p))
		return nil
	})
	if err != linuxerr.EUCLEAN {
		t.Fatalf("loadRuns: %v, want EUCLEAN", err)
	}
	if written > size {
		t.Fatalf("the load wrote %d bytes, want at most the image size %d", written, size)
	}
}
