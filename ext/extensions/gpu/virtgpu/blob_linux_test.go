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
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func TestBlobDataFDRoutesToImportedRegion(t *testing.T) {
	const (
		hostSize  = 0x8000
		guestSize = 0x4000
		wantByte  = 0xa5
	)
	d := &Device{
		importer: testImporter(Limits{}),
		budget:   blobBudget{limit: defaultBlobBytes},
		blobs:    make(map[*blob]struct{}),
	}
	reserved := roundUpBlobSize(guestSize)
	if err := d.budget.reserve(reserved); err != nil {
		t.Fatalf("reserve blob bytes: %v", err)
	}
	handle, view, err := allocFakeShm(hostSize)
	if err != nil {
		t.Fatalf("allocate sealed memfd: %v", err)
	}
	defer unmapFakeShm(view)
	view[0] = wantByte

	b, err := newBlob(d, handle, guestSize, reserved)
	if err != nil {
		t.Fatalf("newBlob: %v", err)
	}
	fr := memmap.FileRange{End: guestSize}
	b.IncRef(fr, 0)
	b.decOwner()
	t.Run("with page reference", func(t *testing.T) {
		for _, invalid := range []memmap.FileRange{
			{End: hostSize},                    // Extends into host padding.
			{Start: guestSize, End: guestSize}, // Empty.
			{Start: guestSize, End: 0},         // Inverted.
		} {
			if fd, err := b.DataFD(invalid); fd != -1 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("DataFD(%+v) = (%d, %v), want (-1, EINVAL)", invalid, fd, err)
			}
		}

		fd, err := b.DataFD(fr)
		if err != nil || fd < 0 {
			t.Fatalf("DataFD(%+v) = (%d, %v), want a live descriptor", fr, fd, err)
		}
		mapped, err := unix.Mmap(fd, 0, guestSize, unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			t.Fatalf("mmap DataFD: %v", err)
		}
		defer unix.Munmap(mapped)
		if got := mapped[0]; got != wantByte {
			t.Errorf("mapped byte = %#x, want %#x", got, wantByte)
		}
	})

	b.DecRef(fr)
	if fd, err := b.DataFD(fr); fd != -1 || !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("DataFD after last page reference = (%d, %v), want (-1, EIO)", fd, err)
	}
}
