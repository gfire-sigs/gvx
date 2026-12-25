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

package binder

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// guardPages is the number of host pages that the fixture allocates before the
// buffer. The buffer then starts at a nonzero file offset.
const guardPages = 3

// pageSize is the page size as a uint64, so that it mixes with file offsets.
var pageSize = uint64(hostarch.PageSize)

// hostPageSize is the page size of the host, which is 16 KB on macOS. The
// memory file starts a range at a host page when it can, so each guard fills
// whole host pages.
var hostPageSize = max(pageSize, uint64(os.Getpagesize()))

// newTestMemoryFile returns a memory file that the test destroys at the end.
func newTestMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	const name = "binder-test"
	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), name), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

// memoryFileContext is a context whose only value is a memory file.
type memoryFileContext struct {
	context.Context
	mf *pgalloc.MemoryFile
}

// Value returns the memory file for pgalloc.CtxMemoryFile, and the value of the
// parent context for every other key.
func (c memoryFileContext) Value(key any) any {
	if key == pgalloc.CtxMemoryFile {
		return c.mf
	}
	return c.Context.Value(key)
}

// newTestFileDescription returns a file description without a kernel behind it.
// Its reference count starts at 1, which is what InitRefs sets.
func newTestFileDescription() *vfs.FileDescription {
	fd := new(vfs.FileDescription)
	fd.InitRefs()
	return fd
}

// fakeSpace is a fake memmap.MappingSpace. It has a field, so that each value
// has its own address. Pointers to empty structs can compare equal.
type fakeSpace struct {
	id int
}

// Invalidate implements memmap.MappingSpace.Invalidate. It does nothing.
func (*fakeSpace) Invalidate(hostarch.AddrRange, memmap.InvalidateOpts) {}

// nullMemory is a buffer that accepts every access.
type nullMemory struct{}

// WriteAt implements bcore.Memory.WriteAt. It does nothing.
func (nullMemory) WriteAt(uint64, []byte) error { return nil }

// ReadAt implements bcore.Memory.ReadAt. It does nothing.
func (nullMemory) ReadAt(uint64, []byte) error { return nil }

// bufferFixture holds one buffer map, its process, and its memory file. The
// memory file has guard pages before the buffer and after it, so a write past
// either end of the buffer changes a guard page.
type bufferFixture struct {
	mf   *pgalloc.MemoryFile
	ctx  context.Context
	fd   *vfs.FileDescription
	dom  *bcore.Domain
	proc *bcore.Proc
	b    *bufferMap
	ms   *fakeSpace
	// pre holds the guard pages before the buffer.
	pre memmap.FileRange
	// post holds the guard page after the buffer. mapBuffer sets it.
	post memmap.FileRange
}

// newBufferFixture returns a fixture with the guard pages before the buffer
// and an opened process. It does not configure the buffer.
func newBufferFixture(t *testing.T) *bufferFixture {
	t.Helper()
	mf := newTestMemoryFile(t)
	pre, err := mf.Allocate(guardPages*hostPageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate guard pages: %v", err)
	}
	dom := bcore.NewDomain()
	proc := dom.OpenProc(bcore.ProcOptions{PID: 1, KUID: 1000})
	return &bufferFixture{
		mf:   mf,
		ctx:  memoryFileContext{Context: context.Background(), mf: mf},
		fd:   newTestFileDescription(),
		dom:  dom,
		proc: proc,
		b:    &bufferMap{proc: proc},
		ms:   &fakeSpace{id: 1},
		pre:  pre,
	}
}

// configure calls configure with the given length and a read-only mapping.
func (f *bufferFixture) configure(length uint64) (*memmap.MMapOpts, error) {
	opts := &memmap.MMapOpts{Length: length, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
	err := f.b.configure(f.fd, opts)
	return opts, err
}

// addMapping calls AddMapping for the first address space. The mapping is
// length bytes at 0x700000.
func (f *bufferFixture) addMapping(length uint64) error {
	return f.b.AddMapping(f.ctx, f.ms, hostarch.AddrRange{Start: 0x700000, End: 0x700000 + hostarch.Addr(length)}, 0, false)
}

// mappingSpace returns the first address space of b, or nil. It takes b.mu,
// because the lock guards ms.
func mappingSpace(b *bufferMap) memmap.MappingSpace {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ms
}

// mapBuffer configures the buffer and maps it. It then keeps one guard page
// after the buffer.
func (f *bufferFixture) mapBuffer(t *testing.T, length uint64) {
	t.Helper()
	if _, err := f.configure(length); err != nil {
		t.Fatalf("configure: %v", err)
	}
	if err := f.addMapping(length); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	if want := predictBufferRange(t, length); f.b.fr != want {
		t.Fatalf("buffer range = %v, want %v", f.b.fr, want)
	}
	f.keepGuardAfter(t)
}

// keepGuardAfter allocates the guard page after the buffer. Call it after the
// buffer is allocated. The page must be the first host page after the buffer.
func (f *bufferFixture) keepGuardAfter(t *testing.T) {
	t.Helper()
	post, err := f.mf.Allocate(hostPageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate guard page: %v", err)
	}
	if want := (f.b.fr.End + hostPageSize - 1) &^ (hostPageSize - 1); post.Start != want {
		t.Fatalf("guard page = %v, want it at %#x, right after the buffer %v", post, want, f.b.fr)
	}
	f.post = post
}

// checkGuards fails the test when a guard page is not zero. Call it after
// mapBuffer or keepGuardAfter.
func (f *bufferFixture) checkGuards(t *testing.T) {
	t.Helper()
	for _, g := range []struct {
		name string
		fr   memmap.FileRange
	}{{"before", f.pre}, {"after", f.post}} {
		for i, c := range readFile(t, f.mf, g.fr) {
			if c != 0 {
				t.Fatalf("guard page %s the buffer: byte %d = %#x, want 0", g.name, i, c)
			}
		}
	}
}

// fileRangeOf returns the memory-file range of the n buffer bytes at off. It
// takes the offset from Translate, so the test does not read b.fr.
func (f *bufferFixture) fileRangeOf(t *testing.T, off, n uint64) memmap.FileRange {
	t.Helper()
	start := off &^ (pageSize - 1)
	end := (off + n + pageSize - 1) &^ (pageSize - 1)
	req := memmap.MappableRange{Start: start, End: end}
	ts, err := f.b.Translate(f.ctx, req, req, hostarch.Read)
	if err != nil {
		t.Fatalf("Translate(%v): %v", req, err)
	}
	if len(ts) != 1 || ts[0].Source != req {
		t.Fatalf("Translate(%v) = %v, want one translation of the whole range", req, ts)
	}
	fileOff := ts[0].Offset + (off - start)
	return memmap.FileRange{Start: fileOff, End: fileOff + n}
}

// predictBufferRange returns the range that the buffer gets in a fresh memory
// file, after the guard pages. A fresh file gives the lowest free range first,
// so the same calls give the same range in the fixture.
func predictBufferRange(t *testing.T, length uint64) memmap.FileRange {
	t.Helper()
	mf := newTestMemoryFile(t)
	if _, err := mf.Allocate(guardPages*hostPageSize, pgalloc.AllocOpts{Kind: usage.Anonymous}); err != nil {
		t.Fatalf("probe Allocate guard pages: %v", err)
	}
	fr, err := mf.Allocate(min(length, maxBufferSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("probe Allocate buffer: %v", err)
	}
	return fr
}

// readFile returns the bytes of the memory file in fr.
func readFile(t *testing.T, mf *pgalloc.MemoryFile, fr memmap.FileRange) []byte {
	t.Helper()
	out := make([]byte, fr.Length())
	ims, err := mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal(%v): %v", fr, err)
	}
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(out)), ims); err != nil {
		t.Fatalf("CopySeq(%v): %v", fr, err)
	}
	return out
}

// firstDiff returns the index of the first byte that differs in a and b, or
// -1 when they are equal.
func firstDiff(a, b []byte) int {
	for i := range a {
		if i >= len(b) || a[i] != b[i] {
			return i
		}
	}
	if len(b) > len(a) {
		return len(a)
	}
	return -1
}

// requireFreed fails the test when fr still has a reference. DecRef panics
// when a range has no reference, so a panic means that fr was freed.
func requireFreed(t *testing.T, mf *pgalloc.MemoryFile, fr memmap.FileRange) {
	t.Helper()
	dropped := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		mf.DecRef(fr)
		return true
	}()
	if dropped {
		t.Fatalf("range %v still had a reference, so it was not freed", fr)
	}
}

func TestBufferMapReadWrite(t *testing.T) {
	f := newBufferFixture(t)
	const size = 64 << 10
	f.mapBuffer(t, size)
	const off = 4090
	want := make([]byte, 10000)
	for i := range want {
		want[i] = byte(i%251 + 1)
	}
	if err := f.b.WriteAt(off, want); err != nil {
		t.Fatalf("WriteAt(%d, %d bytes): %v", off, len(want), err)
	}
	got := make([]byte, len(want))
	if err := f.b.ReadAt(off, got); err != nil {
		t.Fatalf("ReadAt(%d, %d bytes): %v", off, len(got), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadAt returned different bytes than WriteAt wrote")
	}

	// The whole buffer in the memory file must be the written bytes and zeros.
	// The offsets come from Translate.
	image := make([]byte, size)
	copy(image[off:], want)
	file := readFile(t, f.mf, f.fileRangeOf(t, 0, size))
	if !bytes.Equal(file, image) {
		i := firstDiff(file, image)
		t.Fatalf("memory file byte %d = %#x, want %#x", i, file[i], image[i])
	}
	f.checkGuards(t)
}

func TestBufferMapRange(t *testing.T) {
	f := newBufferFixture(t)
	const size = 64 << 10
	f.mapBuffer(t, size)
	fill := bytes.Repeat([]byte{0xaa}, size)
	if err := f.b.WriteAt(0, fill); err != nil {
		t.Fatalf("WriteAt(0, fill): %v", err)
	}

	bad := []struct {
		name string
		off  uint64
		n    int
	}{
		{"at the end", size, 1},
		{"past the end", size + 1, 1},
		{"maximum offset", ^uint64(0), 1},
		{"longer than the rest", size - 10, 11},
		{"whole buffer shifted", 1, size},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := f.b.WriteAt(tc.off, bytes.Repeat([]byte{0x55}, tc.n)); err != linuxerr.EFAULT {
				t.Fatalf("WriteAt: got %v, want EFAULT", err)
			}
			if err := f.b.ReadAt(tc.off, make([]byte, tc.n)); err != linuxerr.EFAULT {
				t.Fatalf("ReadAt: got %v, want EFAULT", err)
			}
		})
	}

	// The failed writes must not change any byte.
	if got := readFile(t, f.mf, f.fileRangeOf(t, 0, size)); !bytes.Equal(got, fill) {
		t.Fatalf("a failed WriteAt changed the buffer: first change at byte %d", firstDiff(got, fill))
	}

	// A zero length is always valid, even past the end.
	for _, off := range []uint64{0, size, size + 5, ^uint64(0)} {
		if err := f.b.WriteAt(off, nil); err != nil {
			t.Fatalf("WriteAt(%#x, nil): %v", off, err)
		}
		if err := f.b.ReadAt(off, nil); err != nil {
			t.Fatalf("ReadAt(%#x, nil): %v", off, err)
		}
	}
	f.checkGuards(t)
}

func TestBufferMapSize(t *testing.T) {
	cases := []struct {
		name   string
		length uint64
		want   uint64
	}{
		{"one page", 4096, 4096},
		{"three pages", 3 * 4096, 3 * 4096},
		{"larger than the maximum", 8 << 20, 4 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBufferFixture(t)
			if _, err := f.configure(tc.length); err != nil {
				t.Fatalf("configure: %v", err)
			}
			if err := f.addMapping(tc.length); err != nil {
				t.Fatalf("AddMapping(%d bytes): %v", tc.length, err)
			}
			if f.b.size != tc.want {
				t.Fatalf("size = %d, want %d", f.b.size, tc.want)
			}
		})
	}
}

func TestBufferMapRefuse(t *testing.T) {
	const size = 8 << 10
	cases := []struct {
		name string
		opts memmap.MMapOpts
		want error
	}{
		{
			name: "writable",
			opts: memmap.MMapOpts{Length: size, Perms: hostarch.AccessType{Read: true, Write: true}, MaxPerms: hostarch.AnyAccess},
			want: linuxerr.EPERM,
		},
		{
			name: "zero length",
			opts: memmap.MMapOpts{Length: 0, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess},
			want: linuxerr.EINVAL,
		},
		{
			name: "nonzero offset",
			opts: memmap.MMapOpts{Offset: 4096, Length: size, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess},
			want: linuxerr.EINVAL,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBufferFixture(t)
			opts := tc.opts
			if err := f.b.configure(f.fd, &opts); err != tc.want {
				t.Fatalf("configure: got %v, want %v", err, tc.want)
			}
			if f.b.size != 0 {
				t.Fatalf("size = %d after a refusal, want 0", f.b.size)
			}
			// A later good configure works, so the refusal left no state behind.
			if _, err := f.configure(size); err != nil {
				t.Fatalf("configure after the refusal: %v", err)
			}
		})
	}

	t.Run("second configure", func(t *testing.T) {
		f := newBufferFixture(t)
		f.mapBuffer(t, size)
		if _, err := f.configure(size); err != linuxerr.EBUSY {
			t.Fatalf("second configure: got %v, want EBUSY", err)
		}
		if f.b.size != size {
			t.Fatalf("size = %d after EBUSY, want %d", f.b.size, size)
		}
		// The memory of the first mapping stays valid.
		if err := f.b.WriteAt(0, []byte{1, 2, 3}); err != nil {
			t.Fatalf("WriteAt after EBUSY: %v", err)
		}
		got := make([]byte, 3)
		if err := f.b.ReadAt(0, got); err != nil {
			t.Fatalf("ReadAt after EBUSY: %v", err)
		}
		if !bytes.Equal(got, []byte{1, 2, 3}) {
			t.Fatalf("ReadAt = %v, want [1 2 3]", got)
		}
		f.checkGuards(t)
	})
}

func TestBufferMapNoCommit(t *testing.T) {
	const size = 8 << 10

	t.Run("configure only", func(t *testing.T) {
		f := newBufferFixture(t)
		if _, err := f.configure(size); err != nil {
			t.Fatalf("configure: %v", err)
		}
		if _, err := f.configure(size); err != nil {
			t.Fatalf("second configure: %v", err)
		}
		if f.b.size != 0 || f.b.mf != nil {
			t.Fatalf("configure set the buffer: size %d, mf %p", f.b.size, f.b.mf)
		}
		// The next allocation of the file gets the buffer range. So configure
		// took no memory.
		got, err := f.mf.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		if want := predictBufferRange(t, size); got != want {
			t.Fatalf("next allocation = %v, want %v: configure took memory", got, want)
		}
	})

	t.Run("no memory file", func(t *testing.T) {
		f := newBufferFixture(t)
		if _, err := f.configure(size); err != nil {
			t.Fatalf("configure: %v", err)
		}
		ar := hostarch.AddrRange{Start: 0x700000, End: 0x700000 + hostarch.Addr(size)}
		if err := f.b.AddMapping(context.Background(), f.ms, ar, 0, false); err != linuxerr.ENOMEM {
			t.Fatalf("AddMapping without a memory file: got %v, want ENOMEM", err)
		}
		if mappingSpace(f.b) != nil || f.b.size != 0 {
			t.Fatalf("after the failure: ms %v, size %d, want none and 0", mappingSpace(f.b), f.b.size)
		}
		// A later AddMapping with the good context works.
		if err := f.addMapping(size); err != nil {
			t.Fatalf("AddMapping after the failure: %v", err)
		}
		if mappingSpace(f.b) == nil {
			t.Fatalf("ms is nil after a good AddMapping")
		}
	})

	t.Run("process has a buffer", func(t *testing.T) {
		f := newBufferFixture(t)
		if _, err := f.configure(size); err != nil {
			t.Fatalf("configure: %v", err)
		}
		if err := f.proc.SetBuffer(size, nullMemory{}); err != nil {
			t.Fatalf("SetBuffer: %v", err)
		}
		if err := f.addMapping(size); err != linuxerr.EBUSY {
			t.Fatalf("AddMapping: got %v, want EBUSY", err)
		}
		if mappingSpace(f.b) != nil || f.b.size != 0 || f.b.mf != nil || f.b.fr != (memmap.FileRange{}) {
			t.Fatalf("fields are not clear after EBUSY: ms %v, size %d, mf %p, fr %v", mappingSpace(f.b), f.b.size, f.b.mf, f.b.fr)
		}
		// The memory of the failed call must be freed.
		requireFreed(t, f.mf, predictBufferRange(t, size))
	})
}

func TestBufferMapMaxPerms(t *testing.T) {
	f := newBufferFixture(t)
	opts, err := f.configure(8 << 10)
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	if !opts.MaxPerms.Read || opts.MaxPerms.Write || opts.MaxPerms.Execute {
		t.Fatalf("MaxPerms = %+v, want Read only", opts.MaxPerms)
	}
	if opts.Mappable != memmap.Mappable(f.b) {
		t.Fatalf("Mappable = %T, want the buffer map", opts.Mappable)
	}
	if opts.MappingIdentity != memmap.MappingIdentity(f.fd) {
		t.Fatalf("MappingIdentity = %T, want the file description", opts.MappingIdentity)
	}
}

func TestBufferMapTranslate(t *testing.T) {
	f := newBufferFixture(t)
	const size = 16 << 10
	f.mapBuffer(t, size)
	fr := f.b.fr

	t.Run("required range", func(t *testing.T) {
		req := memmap.MappableRange{Start: 4096, End: 8192}
		ts, err := f.b.Translate(f.ctx, req, req, hostarch.Read)
		if err != nil {
			t.Fatalf("Translate: %v", err)
		}
		if len(ts) != 1 {
			t.Fatalf("got %d translations, want 1", len(ts))
		}
		if ts[0].Source != req {
			t.Fatalf("Source = %v, want %v", ts[0].Source, req)
		}
		if ts[0].File != memmap.File(f.mf) {
			t.Fatalf("File is not the memory file")
		}
		if ts[0].Offset != fr.Start+4096 {
			t.Fatalf("Offset = %#x, want %#x", ts[0].Offset, fr.Start+4096)
		}
		if ts[0].Perms != hostarch.Read {
			t.Fatalf("Perms = %+v, want Read", ts[0].Perms)
		}
		if err := memmap.CheckTranslateResult(req, req, hostarch.Read, ts, err); err != nil {
			t.Fatalf("CheckTranslateResult: %v", err)
		}
	})

	t.Run("required range ends at the size", func(t *testing.T) {
		req := memmap.MappableRange{Start: size - 4096, End: size}
		ts, err := f.b.Translate(f.ctx, req, req, hostarch.Read)
		if err != nil {
			t.Fatalf("Translate: %v", err)
		}
		if len(ts) != 1 || ts[0].Source != req {
			t.Fatalf("translations = %v, want one of %v", ts, req)
		}
		if err := memmap.CheckTranslateResult(req, req, hostarch.Read, ts, err); err != nil {
			t.Fatalf("CheckTranslateResult: %v", err)
		}
	})

	t.Run("optional range is cut", func(t *testing.T) {
		req := memmap.MappableRange{Start: 0, End: 4096}
		opt := memmap.MappableRange{Start: 0, End: 1 << 20}
		ts, err := f.b.Translate(f.ctx, req, opt, hostarch.Read)
		if err != nil {
			t.Fatalf("Translate: %v", err)
		}
		if len(ts) != 1 || ts[0].Source != (memmap.MappableRange{Start: 0, End: size}) {
			t.Fatalf("translations = %v, want one of [0, %d)", ts, size)
		}
		if err := memmap.CheckTranslateResult(req, opt, hostarch.Read, ts, err); err != nil {
			t.Fatalf("CheckTranslateResult: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		req  memmap.MappableRange
	}{
		{"required starts at the size", memmap.MappableRange{Start: size, End: size + 4096}},
		{"required past the size", memmap.MappableRange{Start: size + 4096, End: size + 8192}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, err := f.b.Translate(f.ctx, tc.req, tc.req, hostarch.Read)
			var busErr *memmap.BusError
			if !errors.As(err, &busErr) || busErr.Err != linuxerr.EFAULT {
				t.Fatalf("Translate error = %v, want a BusError with EFAULT", err)
			}
			if ts != nil {
				t.Fatalf("translations = %v, want none", ts)
			}
			if err := memmap.CheckTranslateResult(tc.req, tc.req, hostarch.Read, ts, err); err != nil {
				t.Fatalf("CheckTranslateResult: %v", err)
			}
		})
	}

	t.Run("required range past the end", func(t *testing.T) {
		req := memmap.MappableRange{Start: size - 4096, End: size + 4096}
		ts, err := f.b.Translate(f.ctx, req, req, hostarch.Read)
		var busErr *memmap.BusError
		if !errors.As(err, &busErr) || busErr.Err != linuxerr.EFAULT {
			t.Fatalf("Translate error = %v, want a BusError with EFAULT", err)
		}
		if len(ts) != 1 || ts[0].Source != (memmap.MappableRange{Start: size - 4096, End: size}) {
			t.Fatalf("translations = %v, want the part inside the buffer", ts)
		}
		if err := memmap.CheckTranslateResult(req, req, hostarch.Read, ts, err); err != nil {
			t.Fatalf("CheckTranslateResult: %v", err)
		}
	})

	for _, at := range []struct {
		name string
		a    hostarch.AccessType
	}{
		{"write", hostarch.Write},
		{"execute", hostarch.Execute},
	} {
		t.Run(at.name+" access", func(t *testing.T) {
			req := memmap.MappableRange{Start: 0, End: 4096}
			ts, err := f.b.Translate(f.ctx, req, req, at.a)
			var busErr *memmap.BusError
			if !errors.As(err, &busErr) || busErr.Err != linuxerr.EFAULT {
				t.Fatalf("Translate error = %v, want a BusError with EFAULT", err)
			}
			if len(ts) != 0 {
				t.Fatalf("got %d translations, want none", len(ts))
			}
		})
	}
}

func TestBufferMapBase(t *testing.T) {
	const size = 8 << 10
	f := newBufferFixture(t)
	if _, err := f.configure(size); err != nil {
		t.Fatalf("configure: %v", err)
	}
	// The fixture process is the context manager. Calls with handle 0 go to it.
	if err := f.proc.SetContextManager(0, 0, 0, 0); err != nil {
		t.Fatalf("SetContextManager: %v", err)
	}
	client := f.dom.OpenProc(bcore.ProcOptions{PID: 2, KUID: 1000})

	// Each call uses a new thread of each process. A thread that has a
	// transaction in flight cannot send another one.
	var clientTID, mgrTID int32
	nextClient := func() int32 { clientTID++; return clientTID }
	nextMgr := func() int32 { mgrTID++; return mgrTID }

	// sendCall sends one call to the manager. It does not read the reply.
	sendCall := func() {
		c := client.Thread(nextClient())
		c.Transact(&bcore.TxnInput{Code: 1, Data: make([]byte, 8)})
	}
	// expectDead sends one call and checks that the sender reads BR_DEAD_REPLY.
	expectDead := func() {
		c := client.Thread(nextClient())
		c.Transact(&bcore.TxnInput{Code: 1, Data: make([]byte, 8)})
		it := c.Next(bcore.MaxItem)
		if it == nil || len(it.Bytes) != 4 || binary.LittleEndian.Uint32(it.Bytes) != linux.BR_DEAD_REPLY {
			t.Fatalf("call without a base: got %+v, want BR_DEAD_REPLY", it)
		}
	}
	// deliver reads the call at the manager. It returns the buffer address
	// that the receiver gets, and then frees the buffer.
	deliver := func() uint64 {
		s := f.proc.Thread(nextMgr())
		s.BeginRead()
		it := s.Next(bcore.MaxItem)
		if it == nil || it.Delivery == nil {
			t.Fatalf("manager has no delivery")
		}
		data := s.EncodeDelivery(it.Delivery)
		s.FinishDelivery(it.Delivery)
		if got := binary.LittleEndian.Uint32(data[0:4]); got != linux.BR_TRANSACTION {
			t.Fatalf("command = %#x, want BR_TRANSACTION", got)
		}
		addr := binary.LittleEndian.Uint64(data[52:60])
		f.proc.FreeBuffer(addr)
		return addr
	}
	// wantAddr sends one call. It fails the test unless want is the buffer address
	// that is delivered. The message starts with after.
	wantAddr := func(after string, want uint64) {
		sendCall()
		if got := deliver(); got != want {
			t.Fatalf("%sbuffer address = %#x, want %#x", after, got, want)
		}
	}

	base := hostarch.AddrRange{Start: 0x700000, End: 0x700000 + size}
	ms1 := &fakeSpace{id: 1}
	ms2 := &fakeSpace{id: 2}
	ms3 := &fakeSpace{id: 3}

	// No mapping yet, so there is no base.
	expectDead()

	// The first mapping allocates the buffer and sets the base.
	if err := f.b.AddMapping(f.ctx, ms1, base, 0, false); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	f.keepGuardAfter(t)
	wantAddr("", 0x700000)

	// A second space does not change the base.
	if err := f.b.AddMapping(f.ctx, ms2, hostarch.AddrRange{Start: 0xa00000, End: 0xa00000 + size}, 0, false); err != nil {
		t.Fatalf("AddMapping of a second space: %v", err)
	}
	wantAddr("after a second AddMapping, ", 0x700000)

	// Removing the range of the base in the second space changes nothing.
	f.b.RemoveMapping(f.ctx, ms2, base, 0, false)
	wantAddr("after RemoveMapping of the base range in a second space, ", 0x700000)

	// Copying the range of the base in the second space changes nothing.
	if err := f.b.CopyMapping(f.ctx, ms2, base, hostarch.AddrRange{Start: 0x800000, End: 0x800000 + size}, 0, false); err != nil {
		t.Fatalf("CopyMapping of a second space: %v", err)
	}
	wantAddr("after CopyMapping of the base range in a second space, ", 0x700000)

	// Copying the first space at offset 4096 changes nothing.
	if err := f.b.CopyMapping(f.ctx, ms1, base, hostarch.AddrRange{Start: 0x850000, End: 0x850000 + size}, 4096, false); err != nil {
		t.Fatalf("CopyMapping at offset 4096: %v", err)
	}
	wantAddr("after CopyMapping at offset 4096, ", 0x700000)

	// Copying the first space at offset 0 moves the base.
	if err := f.b.CopyMapping(f.ctx, ms1, base, hostarch.AddrRange{Start: 0x900000, End: 0x900000 + size}, 0, false); err != nil {
		t.Fatalf("CopyMapping: %v", err)
	}
	wantAddr("after CopyMapping, ", 0x900000)

	// The old range is removed after the copy. It must not clear the new base.
	f.b.RemoveMapping(f.ctx, ms1, base, 0, false)
	wantAddr("after RemoveMapping of the old range, ", 0x900000)

	// Removing the range of the base clears it.
	f.b.RemoveMapping(f.ctx, ms1, hostarch.AddrRange{Start: 0x900000, End: 0x900000 + size}, 0, false)
	expectDead()

	// The stored space stays. A new space does not set a base after that.
	if err := f.b.AddMapping(f.ctx, ms3, hostarch.AddrRange{Start: 0xb00000, End: 0xb00000 + size}, 0, false); err != nil {
		t.Fatalf("AddMapping after the base was cleared: %v", err)
	}
	expectDead()
	// The calls wrote the buffer, so the guard pages must not change.
	f.checkGuards(t)
}

func TestBufferMapRelease(t *testing.T) {
	f := newBufferFixture(t)
	const size = 8 << 10
	f.mapBuffer(t, size)
	fr := f.b.fr
	f.b.release()
	// The second call must do nothing. A second DecRef would panic.
	f.b.release()
	requireFreed(t, f.mf, fr)
}

func TestBufferMapLocks(t *testing.T) {
	f := newBufferFixture(t)
	f.mapBuffer(t, 8<<10)

	// Hold the mutex. WriteAt and ReadAt run under the domain lock in the
	// core, so they must not wait for this mutex.
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		err := f.b.WriteAt(0, []byte("abc"))
		if err == nil {
			err = f.b.ReadAt(0, make([]byte, 3))
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WriteAt or ReadAt: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WriteAt or ReadAt waited for b.mu")
	}
}
