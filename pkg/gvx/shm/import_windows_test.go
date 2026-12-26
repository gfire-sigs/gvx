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

//go:build windows

package shm

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

const (
	testAlign = 0x4000
	// memMapped is MEM_MAPPED, the memory type of a view of a section.
	memMapped = 0x40000
)

// newTestSection makes a pagefile section of size bytes. The test closes the
// handle at cleanup, and the returned function closes it earlier.
func newTestSection(t *testing.T, size uint64) (windows.Handle, func()) {
	t.Helper()
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, uint32(size>>32), uint32(size), nil)
	if err != nil {
		t.Fatalf("CreateFileMapping(%d): %v", size, err)
	}
	closed := false
	closeFn := func() {
		if !closed {
			closed = true
			_ = windows.CloseHandle(h)
		}
	}
	t.Cleanup(closeFn)
	return h, closeFn
}

// mapTestView maps size bytes of h at offset with read and write access. The
// test unmaps the view at cleanup.
func mapTestView(t *testing.T, h windows.Handle, offset, size uint64) []byte {
	t.Helper()
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, uint32(offset>>32), uint32(offset), uintptr(size))
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	t.Cleanup(func() { _ = windows.UnmapViewOfFile(addr) })
	return unsafe.Slice((*byte)(viewPointer(addr)), size)
}

func queryView(t *testing.T, buf []byte) windows.MemoryBasicInformation {
	t.Helper()
	var info windows.MemoryBasicInformation
	if err := windows.VirtualQuery(uintptr(unsafe.Pointer(unsafe.SliceData(buf))), &info, unsafe.Sizeof(info)); err != nil {
		t.Fatalf("VirtualQuery: %v", err)
	}
	return info
}

func stillMapped(t *testing.T, base uintptr) bool {
	t.Helper()
	var info windows.MemoryBasicInformation
	if err := windows.VirtualQuery(base, &info, unsafe.Sizeof(info)); err != nil {
		return false
	}
	return info.State == windows.MEM_COMMIT && info.Type == memMapped && info.AllocationBase == base
}

func TestWindowsSectionImportHasTheSectionSize(t *testing.T) {
	const sectionSize = 0x8000
	h, _ := newTestSection(t, sectionSize)
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})

	guestSize := uint64(hostarch.PageSize)
	reg, err := imp.ImportWholeFD(int(h), guestSize, 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD: %v", err)
	}
	if reg.Size() != guestSize || reg.HostSize() != sectionSize {
		t.Fatalf("Size, HostSize = %d, %d, want %d, %d", reg.Size(), reg.HostSize(), guestSize, uint64(sectionSize))
	}
	if got := imp.UsedBytes(); got != sectionSize {
		t.Fatalf("UsedBytes = %d, want %d", got, sectionSize)
	}
	if got := len(reg.Bytes()); got != sectionSize {
		t.Fatalf("len(Bytes()) = %d, want %d", got, sectionSize)
	}
	if _, err := imp.ImportWholeFD(int(h), guestSize, sectionSize/2, true); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("ImportWholeFD(maxHostSize below the section) = %v, want ErrInvalidRange", err)
	}
	reg.Release()
	if !reg.Unmapped() || imp.UsedBytes() != 0 {
		t.Fatalf("after Release: Unmapped=%v UsedBytes=%d", reg.Unmapped(), imp.UsedBytes())
	}
}

func TestWindowsSectionViewsShareBytes(t *testing.T) {
	const sectionSize = 0x8000
	h, _ := newTestSection(t, sectionSize)
	own := mapTestView(t, h, 0, sectionSize)
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: sectionSize})
	reg, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD: %v", err)
	}
	defer reg.Release()

	copy(own[100:], "from the test view")
	if got := reg.Bytes()[100 : 100+len("from the test view")]; !bytes.Equal(got, []byte("from the test view")) {
		t.Fatalf("the imported view reads %q, want the bytes of the test view", got)
	}
	copy(reg.Bytes()[200:], "from the imported view")
	if got := own[200 : 200+len("from the imported view")]; !bytes.Equal(got, []byte("from the imported view")) {
		t.Fatalf("the test view reads %q, want the bytes of the imported view", got)
	}

	fr := memmap.FileRange{Start: 0, End: uint64(hostarch.PageSize)}
	reg.IncRef(fr, 0)
	defer reg.DecRef(fr)
	blocks, err := reg.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	if blocks.NumBlocks() != 1 || blocks.Head().Len() != int(hostarch.PageSize) {
		t.Fatalf("MapInternal gave %d blocks of head length %d, want one page", blocks.NumBlocks(), blocks.Head().Len())
	}
	if got := blocks.Head().ToSlice()[100 : 100+len("from the test view")]; !bytes.Equal(got, []byte("from the test view")) {
		t.Fatalf("MapInternal reads %q, want the bytes of the section", got)
	}
}

func TestWindowsSectionImportRefusesBadHandles(t *testing.T) {
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: 1 << 20})
	guestSize := uint64(hostarch.PageSize)

	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	defer windows.CloseHandle(event)

	stale, closeStale := newTestSection(t, 0x4000)
	closeStale()

	for _, tc := range []struct {
		name    string
		handle  int
		wantErr error
	}{
		{name: "zero", handle: 0, wantErr: ErrInvalidRange},
		{name: "negative", handle: -1, wantErr: ErrInvalidRange},
		{name: "not a section", handle: int(event)},
		{name: "closed section", handle: int(stale)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := imp.ImportWholeFD(tc.handle, guestSize, 1<<20, true)
			if err == nil {
				reg.Release()
				t.Fatal("ImportWholeFD succeeded, want an error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("ImportWholeFD = %v, want %v", err, tc.wantErr)
			}
			reg, err = imp.ImportFD(tc.handle, 0, 0x4000, true)
			if err == nil {
				reg.Release()
				t.Fatal("ImportFD succeeded, want an error")
			}
			if got := imp.UsedBytes(); got != 0 {
				t.Fatalf("UsedBytes = %d after the refusals, want 0", got)
			}
		})
	}
}

func TestWindowsSectionImportFDRefusesRangesAndOffsets(t *testing.T) {
	const sectionSize = 0x20000
	h, _ := newTestSection(t, sectionSize)
	own := mapTestView(t, h, 0, sectionSize)
	copy(own[0x10000:], "second half")
	imp := NewImporter(Options{HostMappingAlign: 0x1000, QuotaBytes: 4 * sectionSize})

	if _, err := imp.ImportFD(int(h), 0, 2*sectionSize, true); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("ImportFD past the end of the section = %v, want ErrInvalidRange", err)
	}
	if _, err := imp.ImportFD(int(h), 0x10000, sectionSize, true); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("ImportFD with offset and size past the end = %v, want ErrInvalidRange", err)
	}
	if _, err := imp.ImportFD(int(h), 0x1000, 0x1000, true); !errors.Is(err, ErrMisaligned) {
		t.Fatalf("ImportFD at an offset that is no multiple of 64 KiB = %v, want ErrMisaligned", err)
	}
	if got := imp.UsedBytes(); got != 0 {
		t.Fatalf("UsedBytes = %d after the refusals, want 0", got)
	}

	reg, err := imp.ImportFD(int(h), 0x10000, 0x10000, true)
	if err != nil {
		t.Fatalf("ImportFD at 64 KiB: %v", err)
	}
	defer reg.Release()
	if got := reg.Bytes()[:len("second half")]; !bytes.Equal(got, []byte("second half")) {
		t.Fatalf("view at offset 64 KiB reads %q, want %q", got, "second half")
	}
	if got := len(reg.Bytes()); got != 0x10000 {
		t.Fatalf("len(Bytes()) = %d, want %d", got, 0x10000)
	}
}

func TestWindowsSectionViewProtection(t *testing.T) {
	const sectionSize = 0x4000
	h, _ := newTestSection(t, sectionSize)
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})

	rw, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD(writable): %v", err)
	}
	defer rw.Release()
	if got := queryView(t, rw.Bytes()).Protect; got != windows.PAGE_READWRITE {
		t.Fatalf("writable view protection = %#x, want PAGE_READWRITE %#x with no execute", got, windows.PAGE_READWRITE)
	}

	ro, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, false)
	if err != nil {
		t.Fatalf("ImportWholeFD(read only): %v", err)
	}
	defer ro.Release()
	if got := queryView(t, ro.Bytes()).Protect; got != windows.PAGE_READONLY {
		t.Fatalf("read-only view protection = %#x, want PAGE_READONLY %#x", got, windows.PAGE_READONLY)
	}
}

func TestWindowsSectionReleaseUnmapsTheView(t *testing.T) {
	const sectionSize = 0x4000
	h, closeHandle := newTestSection(t, sectionSize)
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})
	reg, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD: %v", err)
	}
	buf := reg.Bytes()
	base := uintptr(unsafe.Pointer(unsafe.SliceData(buf)))
	copy(buf, "kept after the handle closes")

	// The device closes the handle after the import. The view keeps the section.
	closeHandle()
	if !stillMapped(t, base) {
		t.Fatal("the view is gone after the handle closed")
	}
	if got := reg.Bytes()[:len("kept after the handle closes")]; !bytes.Equal(got, []byte("kept after the handle closes")) {
		t.Fatalf("view reads %q after the handle closed", got)
	}

	reg.Release()
	if !reg.Unmapped() {
		t.Fatal("Release left the region mapped")
	}
	if stillMapped(t, base) {
		t.Fatal("Release left the view mapped in the process")
	}
	if got := imp.UsedBytes(); got != 0 {
		t.Fatalf("UsedBytes = %d after Release, want 0", got)
	}
}

func TestWindowsSectionRefusesOtherPlatforms(t *testing.T) {
	const sectionSize = 0x4000
	h, _ := newTestSection(t, sectionSize)

	imp := NewImporter(Options{PlatformName: "systrap", HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})
	if _, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, true); !errors.Is(err, ErrUnsupportedBackend) {
		t.Fatalf("ImportWholeFD on platform systrap = %v, want ErrUnsupportedBackend", err)
	}
	if got := imp.UsedBytes(); got != 0 {
		t.Fatalf("UsedBytes = %d after the refusal, want 0", got)
	}

	imp = NewImporter(Options{PlatformName: "whpx", HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})
	reg, err := imp.ImportWholeFD(int(h), uint64(hostarch.PageSize), 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD on platform whpx: %v", err)
	}
	reg.Release()
}

func TestWindowsSectionImportRefusesSectionsThatAreNotCommitted(t *testing.T) {
	const sectionSize = 0x4000
	imp := NewImporter(Options{HostMappingAlign: testAlign, QuotaBytes: 4 * sectionSize})
	guestSize := uint64(hostarch.PageSize)

	// A touch of a page of a reserved section that nobody committed raises an
	// access violation.
	reserved, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE|secReserve, 0, sectionSize, nil)
	if err != nil {
		t.Fatalf("CreateFileMapping(SEC_RESERVE): %v", err)
	}
	defer windows.CloseHandle(reserved)

	// A section of a file takes its pages from the disk, and a read can fail.
	f, err := os.Create(filepath.Join(t.TempDir(), "backing"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer f.Close()
	if err := f.Truncate(sectionSize); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	fileSection, err := windows.CreateFileMapping(windows.Handle(f.Fd()), nil, windows.PAGE_READWRITE, 0, 0, nil)
	if err != nil {
		t.Fatalf("CreateFileMapping(file): %v", err)
	}
	defer windows.CloseHandle(fileSection)

	for _, tc := range []struct {
		name   string
		handle windows.Handle
	}{
		{"SEC_RESERVE", reserved},
		{"SEC_FILE", fileSection},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs, err := sectionAttributes(int(tc.handle))
			if err != nil {
				t.Fatalf("sectionAttributes: %v", err)
			}
			if attrs&(secReserve|secFile|secImage) == 0 {
				t.Fatalf("attributes = %#x, want the attribute of the test section", attrs)
			}
			if reg, err := imp.ImportWholeFD(int(tc.handle), guestSize, 1<<20, true); !errors.Is(err, ErrUncommittedSection) {
				if err == nil {
					reg.Release()
				}
				t.Fatalf("ImportWholeFD = %v, want ErrUncommittedSection", err)
			}
			if reg, err := imp.ImportFD(int(tc.handle), 0, sectionSize, true); !errors.Is(err, ErrUncommittedSection) {
				if err == nil {
					reg.Release()
				}
				t.Fatalf("ImportFD = %v, want ErrUncommittedSection", err)
			}
			if got := imp.UsedBytes(); got != 0 {
				t.Fatalf("UsedBytes = %d after the refusals, want 0", got)
			}
		})
	}

	// A committed section reports SEC_COMMIT and is accepted.
	committed, _ := newTestSection(t, sectionSize)
	attrs, err := sectionAttributes(int(committed))
	if err != nil || attrs&secCommit == 0 || attrs&(secReserve|secFile|secImage) != 0 {
		t.Fatalf("attributes of a committed section = %#x, %v, want SEC_COMMIT alone", attrs, err)
	}
	reg, err := imp.ImportWholeFD(int(committed), guestSize, 1<<20, true)
	if err != nil {
		t.Fatalf("ImportWholeFD(committed): %v", err)
	}
	reg.Release()
}

// sectionAttributes returns the allocation attributes of the section of fd.
func sectionAttributes(fd int) (uint32, error) {
	_, attrs, err := querySection(fd)
	return attrs, err
}
