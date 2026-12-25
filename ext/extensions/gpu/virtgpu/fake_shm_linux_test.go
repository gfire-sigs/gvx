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

//go:build linux

package virtgpu

import (
	"fmt"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/fd"
)

// allocFakeShm returns a sealed memory file of the given size and a
// writable view of it. The Linux import path refuses a memory file that a
// holder can still shrink, so the file carries the shrink seal.
func allocFakeShm(size int64) (*fd.HostHandle, []byte, error) {
	memfd, err := unix.MemfdCreate("virtgpu-fake-blob", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, nil, fmt.Errorf("MemfdCreate: %w", err)
	}
	if err := unix.Ftruncate(memfd, size); err != nil {
		_ = unix.Close(memfd)
		return nil, nil, fmt.Errorf("Ftruncate(%d): %w", size, err)
	}
	if _, err := unix.FcntlInt(uintptr(memfd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK); err != nil {
		_ = unix.Close(memfd)
		return nil, nil, fmt.Errorf("F_ADD_SEALS: %w", err)
	}
	var view []byte
	if size > 0 {
		view, err = unix.Mmap(memfd, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(memfd)
			return nil, nil, fmt.Errorf("Mmap(%d): %w", size, err)
		}
	}
	h, err := fd.NewHostHandle(memfd)
	if err != nil {
		if view != nil {
			_ = unix.Munmap(view)
		}
		_ = unix.Close(memfd)
		return nil, nil, fmt.Errorf("NewHostHandle: %w", err)
	}
	return h, view, nil
}

func unmapFakeShm(view []byte) {
	if view != nil {
		_ = unix.Munmap(view)
	}
}
