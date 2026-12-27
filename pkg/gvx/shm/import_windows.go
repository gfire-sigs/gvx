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
	"errors"
	"fmt"
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUncommittedSection reports a section that is not all committed pagefile
// memory. A touch of such a view can fail with an exception.
var ErrUncommittedSection = errors.New("shm: section is not committed pagefile memory")

// The allocation attributes of a section, as NtQuerySection reports them.
const (
	secFile    = 0x800000
	secImage   = 0x1000000
	secReserve = 0x4000000
	secCommit  = 0x8000000
)

// sectionViewAlign is the allocation granularity of the offset of a view.
const sectionViewAlign = 64 << 10

var (
	modNtdll           = windows.NewLazySystemDLL("ntdll.dll")
	procNtQuerySection = modNtdll.NewProc("NtQuerySection")
)

// sectionBasicInformation is SECTION_BASIC_INFORMATION. The Go layout has the
// padding of the C layout on amd64 and arm64.
type sectionBasicInformation struct {
	BaseAddress          uintptr
	AllocationAttributes uint32
	MaximumSize          int64
}

// windowsBacking is one view of a section. The view stays mapped until unmap.
type windowsBacking struct {
	base uintptr
	data []byte
}

func (b *windowsBacking) bytes() []byte { return b.data }
func (b *windowsBacking) fd() int       { return -1 }

func (b *windowsBacking) unmap() error {
	if b.base == 0 {
		return nil
	}
	base := b.base
	b.base = 0
	b.data = nil
	return windows.UnmapViewOfFile(base)
}

// viewPointer converts the address of a mapped view into a pointer. The Go
// runtime does not own the memory of a view.
func viewPointer(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

// querySection returns the size and the allocation attributes of the section
// that the handle fd names. The handle needs the right to query the section.
func querySection(fd int) (size uint64, attrs uint32, err error) {
	if fd <= 0 {
		return 0, 0, fmt.Errorf("%w: handle %d", ErrInvalidRange, fd)
	}
	var info sectionBasicInformation
	var resultLen uintptr // SIZE_T
	status, _, _ := procNtQuerySection.Call(
		uintptr(fd),
		0, // SectionBasicInformation
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		uintptr(unsafe.Pointer(&resultLen)),
	)
	if status != 0 {
		return 0, 0, fmt.Errorf("shm: NtQuerySection handle %#x: status %#x", fd, uint32(status))
	}
	if info.MaximumSize <= 0 {
		return 0, 0, fmt.Errorf("%w: section size %d", ErrInvalidRange, info.MaximumSize)
	}
	return uint64(info.MaximumSize), info.AllocationAttributes, nil
}

// statBackingFD returns the size of the section that the handle fd names. It
// refuses a section that is not an all-committed section of the pagefile. This
// refusal is the counterpart of the seal of a Linux memfd. After it, a touch of
// the view cannot fail with an exception in the sandbox.
func statBackingFD(fd int) (uint64, error) {
	size, attrs, err := querySection(fd)
	if err != nil {
		return 0, err
	}
	if attrs&secCommit == 0 || attrs&(secReserve|secImage|secFile) != 0 {
		return 0, fmt.Errorf("%w: handle %#x has attributes %#x", ErrUncommittedSection, fd, attrs)
	}
	return size, nil
}

// mapBackingFD maps size bytes of the section that the handle fd names, from
// offset. The view has no execute right. It stays valid after the caller closes
// the handle.
func mapBackingFD(platformName string, fd int, offset, size uint64, writable bool) (backingView, error) {
	if platformName != "" && platformName != "whpx" {
		return nil, fmt.Errorf("%w: windows only supports whpx, got %q", ErrUnsupportedBackend, platformName)
	}
	sectionSize, err := statBackingFD(fd)
	if err != nil {
		return nil, err
	}
	if size == 0 || size > math.MaxInt || offset+size < offset || offset+size > sectionSize {
		return nil, fmt.Errorf("%w: section size %d smaller than requested end of offset %#x and size %#x", ErrInvalidRange, sectionSize, offset, size)
	}
	if offset%sectionViewAlign != 0 {
		return nil, fmt.Errorf("%w: view offset %#x is not a multiple of %#x", ErrMisaligned, offset, uint64(sectionViewAlign))
	}
	access := uint32(windows.FILE_MAP_READ)
	if writable {
		access |= windows.FILE_MAP_WRITE
	}
	addr, err := windows.MapViewOfFile(windows.Handle(fd), access, uint32(offset>>32), uint32(offset), uintptr(size))
	if err != nil {
		return nil, fmt.Errorf("shm: MapViewOfFile handle %#x: %w", fd, err)
	}
	return &windowsBacking{base: addr, data: unsafe.Slice((*byte)(viewPointer(addr)), int(size))}, nil
}
