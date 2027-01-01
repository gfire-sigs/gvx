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

package ext4lite

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// recordingSpace is a memmap.MappingSpace that records invalidations.
type recordingSpace struct {
	mu          sync.Mutex
	invalidated []hostarch.AddrRange
	private     bool // the last invalidation covered private copies

	// onInvalidate runs inside Invalidate, before the call returns. Tests use
	// it to observe the state of the file cache at that moment.
	onInvalidate func()
}

func (s *recordingSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	s.mu.Lock()
	s.private = opts.InvalidatePrivate
	s.invalidated = append(s.invalidated, ar)
	hook := s.onInvalidate
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// mapping is a memory mapping that a test sets up without a memory manager.
type mapping struct {
	e        *env
	m        memmap.Mappable
	ms       *recordingSpace
	ar       hostarch.AddrRange
	id       memmap.MappingIdentity
	writable bool
}

// mapFile maps the first length bytes of fd. The mapping holds a reference on
// the file description until remove runs, as a vma does.
func (e *env) mapFile(fd *vfs.FileDescription, length uint64, writable bool) *mapping {
	e.t.Helper()
	opts := &memmap.MMapOpts{Length: length, Offset: 0, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
	if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
		e.t.Fatalf("ConfigureMMap: %v", err)
	}
	mp := &mapping{e: e, m: opts.Mappable, ms: &recordingSpace{}, id: opts.MappingIdentity, writable: writable,
		ar: hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(length)}}
	if err := mp.m.AddMapping(e.ctx, mp.ms, mp.ar, 0, writable); err != nil {
		e.t.Fatalf("AddMapping: %v", err)
	}
	return mp
}

// remove ends the mapping and drops its reference on the file description.
func (mp *mapping) remove() {
	mp.m.RemoveMapping(mp.e.ctx, mp.ms, mp.ar, 0, mp.writable)
	mp.id.DecRef(mp.e.ctx)
}

// read returns the bytes of the file range [start, end) as the guest sees them
// through the mapping.
func (mp *mapping) read(start, end uint64) []byte {
	mp.e.t.Helper()
	r := memmap.MappableRange{Start: start, End: end}
	ts, err := mp.m.Translate(mp.e.ctx, r, r, hostarch.Read)
	if err != nil {
		mp.e.t.Fatalf("Translate: %v", err)
	}
	var out []byte
	for _, tr := range ts {
		bs, err := tr.File.MapInternal(memmap.FileRange{Start: tr.Offset, End: tr.Offset + tr.Source.Length()}, hostarch.Read)
		if err != nil {
			mp.e.t.Fatalf("MapInternal: %v", err)
		}
		for ; !bs.IsEmpty(); bs = bs.Tail() {
			out = append(out, bs.Head().ToSlice()...)
		}
	}
	return out
}

// store writes data into the mapped memory at file offset off, as a guest
// store through the mapping does.
func (mp *mapping) store(off uint64, data []byte) {
	mp.e.t.Helper()
	r := memmap.MappableRange{Start: off, End: off + uint64(len(data))}
	ts, err := mp.m.Translate(mp.e.ctx, r, r, hostarch.ReadWrite)
	if err != nil {
		mp.e.t.Fatalf("Translate for write: %v", err)
	}
	done := 0
	for _, tr := range ts {
		bs, err := tr.File.MapInternal(memmap.FileRange{Start: tr.Offset, End: tr.Offset + tr.Source.Length()}, hostarch.ReadWrite)
		if err != nil {
			mp.e.t.Fatalf("MapInternal: %v", err)
		}
		for ; !bs.IsEmpty(); bs = bs.Tail() {
			done += copy(bs.Head().ToSlice(), data[done:])
		}
	}
	if done != len(data) {
		mp.e.t.Fatalf("wrote %d of %d bytes through the mapping", done, len(data))
	}
}

// testChunkMemory backs chunks with a pgalloc.MemoryFile, the way pkg/gvx does
// on Linux. It counts the references that ext4lite drops.
type testChunkMemory struct {
	*pgalloc.MemoryFile
	releases *atomic.Int64
}

func (m testChunkMemory) DecRef(fr memmap.FileRange) {
	m.releases.Add(1)
	m.MemoryFile.DecRef(fr)
}

func (m testChunkMemory) AllocateChunk(length uint64) (memmap.FileRange, error) {
	return m.Allocate(length, pgalloc.AllocOpts{Kind: usage.Anonymous})
}

func newTestChunkMemory(t *testing.T) testChunkMemory {
	t.Helper()
	const name = "ext4lite-chunk-test"
	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), name), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return testChunkMemory{MemoryFile: mf, releases: new(atomic.Int64)}
}

// forEachChunkMode runs fn twice: with chunks on the Go heap, which the
// hardware backends and the macOS systrap engine map by host pointer, and with
// chunks in a memory file, which the Linux systrap platform maps by descriptor.
func forEachChunkMode(t *testing.T, fn func(t *testing.T, e *env)) {
	t.Run("heap", func(t *testing.T) { fn(t, newEnv(t)) })
	t.Run("memfile", func(t *testing.T) {
		e := newEnv(t)
		e.vol.SetChunkMemory(newTestChunkMemory(t))
		fn(t, e)
	})
}

func TestMappedPagesWriteBackAndStayCoherent(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		content := []byte(strings.Repeat("a", 3*int(hostarch.PageSize)+100))
		e.writeFile("m", content)
		fd := e.mustOpen("m", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, uint64(len(content)), true)

		wantBytes(t, "mapped content", mp.read(0, uint64(len(content)))[:len(content)], content)

		// A store through the mapping reaches read(2) before any fsync.
		mp.store(100, []byte("MAPPED"))
		want := append([]byte(nil), content...)
		copy(want[100:], "MAPPED")
		wantBytes(t, "read after a mapped store", e.readAll(fd), want)

		// A write(2) shows in the mapped pages.
		e.pwrite(fd, []byte("syscall"), 2000)
		copy(want[2000:], "syscall")
		wantBytes(t, "mapped content after pwrite", mp.read(0, uint64(len(content)))[:len(content)], want)

		// fsync writes the dirty chunk to the volume, and a crash clone has it.
		mp.store(3000, []byte("durable"))
		copy(want[3000:], "durable")
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatal(err)
		}
		c := crashClone(t, e)
		wantBytes(t, "mapped store in the crash clone", c.readFile("m"), want)

		// A store after the last fsync reaches the volume at unmap.
		mp.store(3500, []byte("unmapped"))
		copy(want[3500:], "unmapped")
		mp.remove()
		wantBytes(t, "content after unmap", e.readFile("m"), want)
		if err := fd.OnClose(e.ctx); err != nil {
			t.Fatalf("OnClose: %v", err)
		}
	})
}

// TestMappedStoreSurvivesUnmapAndRelease unmaps a file after a store, closes
// every reference, and mounts the image again.
func TestMappedStoreSurvivesUnmapAndRelease(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		e.writeFile("m", make([]byte, 2*blockSize))
		fd := e.mustOpen("m", linux.O_RDWR)
		mp := e.mapFile(fd, 2*blockSize, true)
		mp.store(blockSize+10, []byte("never synced"))
		mp.remove()
		fd.DecRef(e.ctx)
		e = e.remount()
		got := e.readFile("m")
		if len(got) != 2*blockSize || string(got[blockSize+10:blockSize+22]) != "never synced" {
			t.Fatalf("content after release: %d bytes, %q", len(got), got[blockSize+10:blockSize+22])
		}
	})
}

// TestReleaseFlushesDirtyChunks drops the cache of an inode that keeps a dirty
// chunk, as the last dentry reference does. The data must reach the volume,
// except for a file that no name reaches any more.
func TestReleaseFlushesDirtyChunks(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		e.writeFile("kept", make([]byte, blockSize))
		fd := e.mustOpen("kept", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, blockSize, true)
		mp.store(7, []byte("flushed at release"))
		data := &fd.Impl().(*regularFD).dentry.inode.data
		if err := data.release(true); err != nil {
			t.Fatalf("release: %v", err)
		}
		if got := e.readFile("kept"); string(got[7:25]) != "flushed at release" {
			t.Fatalf("content after release = %q", got[7:25])
		}
		mp.remove()
	})
}

// TestMappedWriteBackJoinsAdjacentPages fills a sparse file through a mapping,
// as a linker does. The write-back must run in file order and join adjacent
// pages, or the file breaks into extents that each later write rebuilds.
func TestMappedWriteBackJoinsAdjacentPages(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		const chunks = 64
		size := uint64(chunks*chunkSize) - 100 // The last page is partial.
		fd := e.mustOpen("out", linux.O_CREAT|linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
			t.Fatal(err)
		}
		want := make([]byte, size)
		for i := range want {
			want[i] = byte(i/blockSize+i) | 1
		}
		hole := uint64(5*chunkSize + 3*blockSize)
		clear(want[hole : hole+2*blockSize])

		mp := e.mapFile(fd, uint64(chunks*chunkSize), true)
		mp.store(0, want)
		n := e.nodeOf("out")
		writes := 0
		n.v.hf = &writeCounter{hostFile: n.v.hf, writes: &writes}
		mp.remove()
		n.v.hf = n.v.hf.(*writeCounter).hostFile

		wantBytes(t, "content after unmap", e.readFile("out"), want)
		// The hole splits one chunk. The partial last page is zeroed and
		// written separately so it cannot preempt the preceding pages.
		if most := chunks + 3; writes > most {
			t.Errorf("the write-back made %d host writes, want at most %d", writes, most)
		}
		if got := len(n.exts); got != 2 {
			t.Errorf("the file has %d extents, want 2", got)
		}
	})
}

func TestMappedWriteBackPartialEOFOnFullDisk(t *testing.T) {
	for _, kind := range []string{"hole", "unwritten"} {
		t.Run(kind, func(t *testing.T) {
			forEachChunkMode(t, func(t *testing.T, e *env) {
				const size = blockSize + 100
				fd := e.mustOpen("tail", linux.O_CREAT|linux.O_RDWR)
				defer fd.DecRef(e.ctx)
				if kind == "hole" {
					if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
						t.Fatal(err)
					}
				} else if err := fd.Allocate(e.ctx, 0, 0, size); err != nil {
					t.Fatal(err)
				}
				mp := e.mapFile(fd, 2*blockSize, true)
				want := bytes.Repeat([]byte{0x71}, size)
				mp.store(0, want)
				n := e.nodeOf("tail")
				host := n.v.hf
				n.v.hf = &fullDisk{hostFile: host, room: blockSize}
				mp.remove()
				n.v.hf = host
				if err := fd.Sync(e.ctx); !errors.Is(err, linuxerr.ENOSPC) {
					t.Fatalf("sync = %v, want ENOSPC", err)
				}
				clear(want[blockSize:])
				wantBytes(t, "prefix before partial EOF", e.readFile("tail"), want)
			})
		})
	}
}

type failedComparison struct{ hostFile }

func (f failedComparison) ReadAt(p []byte, off int64) (int, error) {
	if len(p) <= blockSize {
		return f.hostFile.ReadAt(p, off)
	}
	n, err := f.hostFile.ReadAt(p[:blockSize+15], off)
	if err != nil {
		return n, err
	}
	return n, linuxerr.EIO
}

func TestMappedWriteBackComparisonError(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		const size = 2 * blockSize
		e.writeFile("compare", make([]byte, size))
		fd := e.mustOpen("compare", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, size, true)
		want := bytes.Repeat([]byte{0x39}, size)
		mp.store(0, want)
		n := e.nodeOf("compare")
		host := n.v.hf
		n.v.hf = failedComparison{host}
		mp.remove()
		n.v.hf = host
		if err := fd.Sync(e.ctx); !errors.Is(err, linuxerr.EIO) {
			t.Fatalf("sync = %v, want EIO", err)
		}
		clear(want[blockSize:])
		wantBytes(t, "complete prefix before EIO", e.readFile("compare"), want)
	})
}

// TestMappedWriteBackKeepsBlocksThatFit fills the host disk in the middle of a
// joined write-back. The blocks that fit must stay, the rest of a hole must
// read as zeros, the times must change, and the error must reach the caller.
func TestMappedWriteBackKeepsBlocksThatFit(t *testing.T) {
	for _, kind := range []string{"hole", "unwritten", "written"} {
		for _, room := range []int{blockSize, blockSize + 100} {
			for _, live := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/room=%d/live=%t", kind, room, live), func(t *testing.T) {
					forEachChunkMode(t, func(t *testing.T, e *env) {
						testWriteBackOnFullDisk(t, e, kind, room, live)
					})
				})
			}
		}
	}
}

// testWriteBackOnFullDisk stores four pages through a mapping of a file of the
// given kind and writes them back to a disk with room for room bytes. With
// live, the mapping stays, and a second write-back must complete the file.
func testWriteBackOnFullDisk(t *testing.T, e *env, kind string, room int, live bool) {
	const size = 4 * blockSize
	want := bytes.Repeat([]byte{7}, size)
	fd := e.mustOpen("f", linux.O_CREAT|linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	var err error
	switch kind {
	case "hole":
		err = fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}})
	case "unwritten":
		err = fd.Allocate(e.ctx, 0, 0, size)
	case "written":
		e.writeFile("f", make([]byte, size))
	}
	if err != nil {
		t.Fatal(err)
	}
	mp := e.mapFile(fd, size, true)
	mp.store(0, want)
	setOldMtime(t, e, fd)

	n := e.nodeOf("f")
	host := n.v.hf
	n.v.hf = &fullDisk{hostFile: host, room: room}
	if live {
		err = fd.Impl().(*regularFD).dentry.inode.data.SyncData()
	} else {
		mp.remove()
	}
	n.v.hf = host
	if !live {
		err = fd.Sync(e.ctx)
	}
	if !errors.Is(err, linuxerr.ENOSPC) {
		t.Errorf("the write-back on a full disk reports %v, want ENOSPC", err)
	}

	got := make([]byte, size)
	if _, err := n.readAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:blockSize], want[:blockSize]) {
		t.Error("the block that fits was lost")
	}
	rest := got[blockSize:]
	if kind == "written" {
		rest = got[room:]
	}
	if !isZero(rest) {
		t.Error("bytes that did not reach the disk in a full block show in the file")
	}
	wantNewMtime(t, e, fd)
	if live {
		mp.remove()
		wantBytes(t, "content after space returns", e.readFile("f"), want)
	}
}

// oldMtime is a modification time in seconds that no write sets.
const oldMtime = 1000

func setOldMtime(t *testing.T, e *env, fd *vfs.FileDescription) {
	t.Helper()
	if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{
		Mask:  linux.STATX_MTIME,
		Mtime: linux.StatxTimestamp{Sec: oldMtime},
	}}); err != nil {
		t.Fatal(err)
	}
}

func wantNewMtime(t *testing.T, e *env, fd *vfs.FileDescription) {
	t.Helper()
	st, err := fd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MTIME})
	if err != nil {
		t.Fatal(err)
	}
	if st.Mtime.Sec == oldMtime {
		t.Error("the modification time did not change")
	}
}

// TestMappedWriteBackLeavesRoomForExtents writes back adjacent pages to a
// volume with two free blocks. The first page overwrites a block. The second
// needs both free blocks: one for its data and one for the first extent leaf of
// the file. Data of the third page must not take the block of that leaf.
func TestMappedWriteBackLeavesRoomForExtents(t *testing.T) {
	for _, pages := range []int{3, 4} {
		t.Run(fmt.Sprintf("pages=%d", pages), func(t *testing.T) {
			testWriteBackExtentSpace(t, pages)
		})
	}
}

func testWriteBackExtentSpace(t *testing.T, pages int) {
	const size = 10 * blockSize
	d := newAuDrvCapped(t, tierNative, MinVolumeBytes)
	e := d.e
	fd := e.mustOpen("/out", linux.O_CREAT|linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
		t.Fatal(err)
	}
	page := bytes.Repeat([]byte{1}, blockSize)
	for _, lb := range []int64{0, 2, 4, 6} {
		if _, err := fd.PWrite(e.ctx, usermem.BytesIOSequence(page), lb*blockSize, vfs.WriteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	n := e.nodeOf("/out")
	free := func() uint64 {
		n.v.mu.Lock()
		defer n.v.mu.Unlock()
		return n.v.freeBlocksTotal - n.v.heldBlocksTotal
	}
	fill := e.mustOpen("/fill", linux.O_CREAT|linux.O_RDWR)
	defer fill.DecRef(e.ctx)
	if err := fill.Allocate(e.ctx, 0, 0, (free()-2)*blockSize); err != nil {
		t.Fatal(err)
	}
	if got := free(); got != 2 {
		t.Fatalf("the volume has %d free blocks, want 2", got)
	}

	mp := e.mapFile(fd, size, true)
	mp.store(6*blockSize, bytes.Repeat([]byte{7}, pages*blockSize))
	setOldMtime(t, e, fd)
	mp.remove()

	got := make([]byte, size)
	if _, err := n.readAt(got, 0); err != nil {
		t.Fatal(err)
	}
	if a, b, c := got[6*blockSize], got[7*blockSize], got[8*blockSize]; a != 7 || b != 7 || c != 0 {
		t.Errorf("the pages start with %d, %d, %d, want 7, 7, 0", a, b, c)
	}
	wantNewMtime(t, e, fd)
	if err := fd.Sync(e.ctx); !errors.Is(err, linuxerr.ENOSPC) {
		t.Errorf("fsync = %v, want ENOSPC", err)
	}
}

func TestMappedWriteBackExtentSpaceAndHostFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		free  uint64
		start int
	}{
		{"short write needs a leaf", 2, 7},
		{"hole before existing data", 1, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const size = 10 * blockSize
			e := newAuDrvCapped(t, tierNative, MinVolumeBytes).e
			fd := e.mustOpen("/out", linux.O_CREAT|linux.O_RDWR)
			defer fd.DecRef(e.ctx)
			if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
				t.Fatal(err)
			}
			want := make([]byte, size)
			for _, lb := range []int{0, 2, 4, 6} {
				page := want[lb*blockSize : (lb+1)*blockSize]
				page[0] = 1
				e.pwrite(fd, page, int64(lb*blockSize))
			}
			n := e.nodeOf("/out")
			fill := e.mustOpen("/fill", linux.O_CREAT|linux.O_RDWR)
			defer fill.DecRef(e.ctx)
			n.v.mu.Lock()
			free := n.v.freeBlocksTotal - n.v.heldBlocksTotal
			n.v.mu.Unlock()
			if err := fill.Allocate(e.ctx, 0, 0, (free-tc.free)*blockSize); err != nil {
				t.Fatal(err)
			}
			mp := e.mapFile(fd, size, true)
			data := bytes.Repeat([]byte{7}, 2*blockSize)
			mp.store(uint64(tc.start*blockSize), data)
			host := n.v.hf
			if tc.free == 2 {
				n.v.hf = &fullDisk{hostFile: host, room: blockSize}
				copy(want[7*blockSize:], data[:blockSize])
			}
			mp.remove()
			n.v.hf = host
			if err := fd.Sync(e.ctx); !errors.Is(err, linuxerr.ENOSPC) {
				t.Fatalf("sync = %v, want ENOSPC", err)
			}
			wantBytes(t, "data after extent exhaustion", e.readFile("/out"), want)
		})
	}
}

// TestWriteKeepsBlocksThatFit fills the host disk in the middle of a write
// call that starts inside a block. The call reports the bytes up to the last
// full block.
func TestWriteKeepsBlocksThatFit(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", make([]byte, 4*blockSize))
	fd := e.mustOpen("f", linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	for _, tc := range []struct{ room, want int64 }{
		{50, 0},
		{blockSize - 100, blockSize - 100},
		{2 * blockSize, 2*blockSize - 100},
	} {
		n := e.nodeOf("f")
		host := n.v.hf
		n.v.hf = &fullDisk{hostFile: host, room: int(tc.room)}
		got, err := fd.PWrite(e.ctx, usermem.BytesIOSequence(bytes.Repeat([]byte{7}, 3*blockSize)), 100, vfs.WriteOptions{})
		n.v.hf = host
		if got != tc.want || !errors.Is(err, linuxerr.ENOSPC) {
			t.Errorf("a write with room for %d bytes = (%d, %v), want (%d, ENOSPC)", tc.room, got, err, tc.want)
		}
	}
}

// fullDisk is a host file that takes room more bytes and then refuses writes.
type fullDisk struct {
	hostFile
	room int
}

func (d *fullDisk) WriteAt(p []byte, off int64) (int, error) {
	fit := min(len(p), d.room)
	d.room -= fit
	n, err := d.hostFile.WriteAt(p[:fit], off)
	if err == nil && fit < len(p) {
		err = errHostDiskFull
	}
	return n, err
}

// writeCounter counts the writes to a host file.
type writeCounter struct {
	hostFile
	writes *int
}

func (w *writeCounter) WriteAt(p []byte, off int64) (int, error) {
	*w.writes++
	return w.hostFile.WriteAt(p, off)
}

func TestMappedHolesStayHoles(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		fd := e.mustOpen("sparse", linux.O_CREAT|linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 1 << 20}}); err != nil {
			t.Fatal(err)
		}
		mp := e.mapFile(fd, 1<<20, true)
		// A load from a hole reads zeros. One store allocates one block.
		if got := mp.read(0, 4*blockSize); !isZero(got) {
			t.Fatal("a hole does not read as zeros through the mapping")
		}
		mp.store(200*blockSize, []byte("island"))
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatal(err)
		}
		if st := e.mustStat("sparse"); st.Blocks != blockSize/512 {
			t.Fatalf("a sparse file with one stored page owns %d sectors, want %d", st.Blocks, blockSize/512)
		}
		if pos, err := fd.Seek(e.ctx, 0, linux.SEEK_DATA); err != nil || pos != 200*blockSize {
			t.Fatalf("SEEK_DATA = (%d, %v), want %d", pos, err, 200*blockSize)
		}
		mp.remove()
	})
}

// TestTruncateInvalidatesBeforeItReleasesChunkMemory checks the order that
// makes shared chunk memory safe. A mapping may hold a translation that it has
// not yet referenced, so the filesystem must stop the mapping before it drops
// its own reference. Invalidate also calls into the memory manager, so it must
// run without the data lock.
func TestTruncateInvalidatesBeforeItReleasesChunkMemory(t *testing.T) {
	mem := newTestChunkMemory(t)
	e := newEnv(t)
	e.vol.SetChunkMemory(mem)
	e.writeFile("t", make([]byte, 3*chunkSize))
	fd := e.mustOpen("t", linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	mp := e.mapFile(fd, 3*chunkSize, true)
	data := &fd.Impl().(*regularFD).dentry.inode.data
	full := memmap.MappableRange{Start: 0, End: 3 * chunkSize}
	if _, err := mp.m.Translate(e.ctx, full, full, hostarch.ReadWrite); err != nil {
		t.Fatalf("Translate: %v", err)
	}

	var releasesAtInvalidate int64 = -1
	var dataLockHeld bool
	mp.ms.onInvalidate = func() {
		releasesAtInvalidate = mem.releases.Load()
		if data.DataMu.TryLock() {
			data.DataMu.Unlock() // +checklocksforce: TryLock succeeded
		} else {
			dataLockHeld = true
		}
	}
	if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: chunkSize / 2}}); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if releasesAtInvalidate != 0 {
		t.Errorf("released %d chunks before the invalidation of the mappings, want 0", releasesAtInvalidate)
	}
	if dataLockHeld {
		t.Error("Invalidate ran with the data lock held")
	}
	if got := mem.releases.Load(); got != 2 {
		t.Errorf("released %d chunks after truncating to half a chunk, want 2", got)
	}
	mp.remove()
}

// TestFileChangesRemovePrivateCopies covers pages that a private write copied
// together with the written page. After a change that moves or removes the bytes
// of the file, the copies from the start of the change on must go.
func TestFileChangesRemovePrivateCopies(t *testing.T) {
	const size = 4 * blockSize
	for _, tc := range []struct {
		name   string
		change func(e *env, fd *vfs.FileDescription) error
	}{
		{"truncate", func(e *env, fd *vfs.FileDescription) error {
			return fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: blockSize}})
		}},
		{"collapse", func(e *env, fd *vfs.FileDescription) error { return e.allocate(fd, collapse, blockSize, blockSize) }},
		{"insert", func(e *env, fd *vfs.FileDescription) error { return e.allocate(fd, insert, blockSize, blockSize) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			fd := e.fileWith("f", blocksPattern(1, 4))
			mp := e.mapFile(fd, size, false)
			defer mp.remove()
			mp.read(0, size)
			if err := tc.change(e, fd); err != nil {
				t.Fatal(err)
			}
			mp.ms.mu.Lock()
			defer mp.ms.mu.Unlock()
			want := hostarch.AddrRange{Start: mp.ar.Start + blockSize, End: mp.ar.End}
			if got := mp.ms.invalidated; len(got) != 1 || got[0] != want || !mp.ms.private {
				t.Errorf("invalidated %v, private copies %t; want %v with private copies", got, mp.ms.private, want)
			}
		})
	}
}

// TestWideTranslationsReadAndWriteTheRightBytes translates from the middle of a
// chunk, with an optional range that also starts inside a chunk. It checks the
// bytes of the whole result, and stores through a neighbor chunk that the last
// write fault mapped as well.
func TestWideTranslationsReadAndWriteTheRightBytes(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		const blocks = 4 * chunkSize / blockSize
		content := blocksPattern(1, blocks)
		fd := e.fileWith("f", content)
		mp := e.mapFile(fd, uint64(len(content)), true)
		defer mp.remove()
		optional := memmap.MappableRange{Start: 3 * blockSize, End: uint64(len(content)) - blockSize}
		page := func(off uint64, at hostarch.AccessType) (memmap.MappableRange, []byte) {
			t.Helper()
			required := memmap.MappableRange{Start: off, End: off + blockSize}
			ts, err := mp.m.Translate(e.ctx, required, optional, at)
			if cerr := memmap.CheckTranslateResult(required, optional, at, ts, err); cerr != nil || err != nil {
				t.Fatalf("Translate(%v) = (%v, %v)", required, err, cerr)
			}
			bs, err := ts[0].File.MapInternal(ts[0].FileRange(), at)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 0, ts[0].Source.Length())
			for ; !bs.IsEmpty(); bs = bs.Tail() {
				buf = append(buf, bs.Head().ToSlice()...)
			}
			return ts[0].Source, buf
		}

		page(4*blockSize, hostarch.Read)
		src, got := page(chunkSize+5*blockSize, hostarch.Read)
		if src != optional {
			t.Fatalf("the second fault mapped %v, want %v", src, optional)
		}
		wantBytes(t, "mapped bytes", got, content[src.Start:src.End])

		page(chunkSize, hostarch.ReadWrite)
		src, _ = page(2*chunkSize, hostarch.ReadWrite)
		if want := (memmap.MappableRange{Start: chunkSize, End: 3 * chunkSize}); src != want {
			t.Fatalf("the write fault mapped %v, want the two dirty chunks %v", src, want)
		}
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatal(err)
		}
		// The guest can still store through the neighbor, without a new fault.
		off := uint64(chunkSize + 7*blockSize)
		data := &fd.Impl().(*regularFD).dentry.inode.data
		data.DataMu.Lock()
		copy(data.Chunks[off>>chunkShift].Buf[off&(chunkSize-1):], "stored")
		data.DataMu.Unlock()
		copy(content[off:], "stored")
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatal(err)
		}
		// Read the volume and not the cache: a later flush must not hide a loss.
		onVolume := make([]byte, len(content))
		if _, err := data.ino.n.readAt(onVolume, 0); err != nil {
			t.Fatal(err)
		}
		wantBytes(t, "content on the volume after the sync", onVolume, content)
	})
}

func TestChunkMemoryTranslationsSpanChunks(t *testing.T) {
	mem := newTestChunkMemory(t)
	e := newEnv(t)
	e.vol.SetChunkMemory(mem)
	content := make([]byte, 3*chunkSize)
	for i := range content {
		content[i] = byte(i / chunkSize)
	}
	e.writeFile("big", content)
	fd := e.mustOpen("big", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	mp := e.mapFile(fd, uint64(len(content)), false)
	// Load the chunks out of order, so that they are not adjacent in memory.
	for _, start := range []uint64{chunkSize, 0} {
		mr := memmap.MappableRange{Start: start, End: start + chunkSize}
		if _, err := mp.m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
			t.Fatalf("Translate(%v): %v", mr, err)
		}
	}
	ts, err := mp.m.Translate(e.ctx,
		memmap.MappableRange{Start: chunkSize - 4096, End: chunkSize + 4096},
		memmap.MappableRange{Start: 0, End: 3 * chunkSize}, hostarch.Read)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if len(ts) < 2 {
		t.Fatalf("Translate over two scattered chunks returned %d translations, want one per chunk", len(ts))
	}
	for _, tr := range ts {
		if tr.File != memmap.File(mem) {
			t.Fatalf("translation file = %T, want the chunk memory", tr.File)
		}
		bs, err := tr.File.MapInternal(memmap.FileRange{Start: tr.Offset, End: tr.Offset + tr.Source.Length()}, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal: %v", err)
		}
		got := bs.Head().ToSlice()
		for i := 0; i < len(got); i += 4096 {
			if want := byte((tr.Source.Start + uint64(i)) / chunkSize); got[i] != want {
				t.Fatalf("byte at file offset %d = %d, want %d", tr.Source.Start+uint64(i), got[i], want)
			}
		}
	}
	mp.remove()
}

func TestMapBeyondEndOfFile(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		e.writeFile("short", []byte("0123456789"))
		fd := e.mustOpen("short", linux.O_RDONLY)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, 3*uint64(hostarch.PageSize), false)
		r := memmap.MappableRange{Start: uint64(hostarch.PageSize), End: 2 * uint64(hostarch.PageSize)}
		_, err := mp.m.Translate(e.ctx, r, r, hostarch.Read)
		if _, ok := err.(*memmap.BusError); !ok {
			t.Fatalf("Translate beyond the last page = %v, want a bus error", err)
		}
		mp.remove()
	})
}

func TestGrowthAndPunchKeepMappedPagesCoherent(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		e.writeFile("g", []byte(strings.Repeat("x", 2*blockSize)))
		fd := e.mustOpen("g", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, 4*blockSize, true)
		// A store beyond the end of the file but inside the last mapped page
		// must not show after the file grows.
		mp.store(2*blockSize-10, []byte("0123456789"))
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: blockSize + 5}}); err != nil {
			t.Fatal(err)
		}
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 3 * blockSize}}); err != nil {
			t.Fatal(err)
		}
		got := mp.read(0, 3*blockSize)
		if !isZero(got[blockSize+5 : 3*blockSize]) {
			t.Fatal("the region between the old and the new end of the file does not read as zeros")
		}
		// Punching a hole zeroes the mapped pages too.
		punch := uint64(linux.FALLOC_FL_PUNCH_HOLE | linux.FALLOC_FL_KEEP_SIZE)
		if err := fd.Allocate(e.ctx, punch, 0, blockSize); err != nil {
			t.Fatal(err)
		}
		if got := mp.read(0, blockSize); !isZero(got) {
			t.Fatal("a punched page does not read as zeros through the mapping")
		}
		mp.remove()
	})
}

// TestStoreBeyondEndIsDiscardedWhenFileGrows stores bytes into the last mapped
// page beyond the end of the file. The file never holds them, so a later
// growth of the file must read zeros there, through read(2) and through the
// mapping.
func TestStoreBeyondEndIsDiscardedWhenFileGrows(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		e.writeFile("g", []byte(strings.Repeat("x", 100)))
		fd := e.mustOpen("g", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		mp := e.mapFile(fd, blockSize, true)
		mp.store(3000, []byte("STALE"))
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatal(err)
		}
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 2 * blockSize}}); err != nil {
			t.Fatal(err)
		}
		got := e.readAll(fd)
		if len(got) != 2*blockSize || !isZero(got[100:]) {
			t.Fatalf("read(2) after growth: %d bytes, first stale byte at %d", len(got), 100+firstNonZero(got[100:]))
		}
		if viaMap := mp.read(0, blockSize); !isZero(viaMap[100:]) {
			t.Fatalf("mapped read after growth: first stale byte at %d", 100+firstNonZero(viaMap[100:]))
		}
		// A write(2) that leaves a gap clears the gap in the mapped page too.
		mp.store(200, []byte("JUNK"))
		if err := fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 150}}); err != nil {
			t.Fatal(err)
		}
		e.pwrite(fd, []byte("end"), 300)
		if viaMap := mp.read(0, blockSize); !isZero(viaMap[150:300]) || string(viaMap[300:303]) != "end" {
			t.Fatalf("mapped page after a write beyond the end: gap is zero %v, tail %q", isZero(viaMap[150:300]), viaMap[300:303])
		}
		mp.remove()
	})
}

func firstNonZero(p []byte) int {
	for i, b := range p {
		if b != 0 {
			return i
		}
	}
	return -1
}

func TestStoreThroughOneMappingIsVisibleToReadOnAnotherDescriptor(t *testing.T) {
	e := newEnv(t)
	e.writeFile("shared", []byte(strings.Repeat("-", 2*blockSize)))
	w := e.mustOpen("shared", linux.O_RDWR)
	defer w.DecRef(e.ctx)
	mp := e.mapFile(w, 2*blockSize, true)
	mp.store(5, []byte("via mmap"))
	// A second descriptor reads the store without an fsync.
	got := e.readFile("shared")
	if string(got[5:13]) != "via mmap" {
		t.Fatalf("second descriptor reads %q", got[5:13])
	}
	mp.remove()
}
