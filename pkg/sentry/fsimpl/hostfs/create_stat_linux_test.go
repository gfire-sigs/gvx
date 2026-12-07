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

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

// TestFstatCreatedInfoMatchesRegularFile verifies that fstatCreatedInfo
// (statx with AT_EMPTY_PATH|AT_STATX_DONT_SYNC) returns the same identity and
// kind as synced fstatInfo on a newly created descriptor.
func TestFstatCreatedInfoMatchesRegularFile(t *testing.T) {
	dir := resolvedTempDir(t)
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer func() { _ = unix.Close(dirFD) }()

	f, got, err := createIn(dirFD, "created", "created", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		t.Fatalf("createIn: %v", err)
	}
	defer func() { _ = f.Close() }()

	var synced hostInfo
	if err := withFileFD(f, func(fd int) error {
		var serr error
		synced, serr = fstatInfo(fd)
		return serr
	}); err != nil {
		t.Fatalf("fstatInfo: %v", err)
	}
	if got.kind != hostKindRegular || got.id != synced.id || got.nlink != synced.nlink {
		t.Fatalf("createIn info = %+v, want matching regular file %+v", got, synced)
	}
	if _, err := os.Lstat(filepath.Join(dir, "created")); err != nil {
		t.Fatalf("created file missing: %v", err)
	}
}
