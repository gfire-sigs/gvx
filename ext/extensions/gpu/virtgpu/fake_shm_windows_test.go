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

package virtgpu

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/fd"
)

// allocFakeShm makes a committed pagefile section of size bytes and one view
// of it. The handle goes to the device, which maps its own view.
func allocFakeShm(size int64) (*fd.HostHandle, []byte, error) {
	section, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, uint32(uint64(size)>>32), uint32(size), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("CreateFileMapping(%d): %w", size, err)
	}
	var view []byte
	if size > 0 {
		addr, err := windows.MapViewOfFile(section, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
		if err != nil {
			_ = windows.CloseHandle(section)
			return nil, nil, fmt.Errorf("MapViewOfFile(%d): %w", size, err)
		}
		// The Go runtime does not own the memory of a view.
		view = unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&addr))), int(size))
	}
	h, err := fd.NewHostHandle(uintptr(section))
	if err != nil {
		if view != nil {
			_ = windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&view[0])))
		}
		_ = windows.CloseHandle(section)
		return nil, nil, fmt.Errorf("NewHostHandle: %w", err)
	}
	return h, view, nil
}

func unmapFakeShm(view []byte) {
	if len(view) > 0 {
		_ = windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&view[0])))
	}
}
