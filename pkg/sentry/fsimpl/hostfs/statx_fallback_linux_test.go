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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

// TestStatInfoWithoutStatx verifies that every stat helper answers through
// fstatat or fstat once hostfs knows that the kernel has no statx. Where the
// kernel has statx, the answer must equal the statx answer in every field but
// the birth time and the identity, which fstatat cannot report.
func TestStatInfoWithoutStatx(t *testing.T) {
	dir := resolvedTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "file"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	fileFD, err := unix.Openat(dirFD, "file", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	defer func() { _ = unix.Close(fileFD) }()

	// Read the statx answers before the fallback is on. A kernel without
	// statx has none, and the checks below then use the kind, size and mode
	// that the test created.
	statxWant := func(fd int, name string, flags int) (hostInfo, bool) {
		var st unix.Statx_t
		if err := unix.Statx(fd, name, flags, statxMask, &st); err != nil {
			if errors.Is(err, unix.ENOSYS) {
				return hostInfo{}, false
			}
			t.Fatalf("statx(%q): %v", name, err)
		}
		info := statxToHostInfo(&st)
		info.fid.btime, info.fidOK, info.btime = 0, false, info.ctime
		return info, true
	}
	fileWant, haveStatx := statxWant(dirFD, "file", unix.AT_SYMLINK_NOFOLLOW)
	linkWant, linkHaveStatx := statxWant(dirFD, "link", unix.AT_SYMLINK_NOFOLLOW)
	if linkHaveStatx != haveStatx {
		t.Fatalf("statx availability mismatch: file=%v link=%v", haveStatx, linkHaveStatx)
	}
	if !haveStatx {
		t.Log("the kernel has no statx, so the test checks only the fields it created")
	}

	missing := statxMissing.Load()
	statxMissing.Store(true)
	t.Cleanup(func() { statxMissing.Store(missing) })

	check := func(what string, got hostInfo, err error, want hostInfo, kind hostKind) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got.fidOK {
			t.Errorf("%s: fidOK is true without a birth time", what)
		}
		if got.kind != kind {
			t.Errorf("%s: kind %v, want %v", what, got.kind, kind)
		}
		if haveStatx && got != want {
			t.Errorf("%s = %+v\nwant the statx answer %+v", what, got, want)
		}
	}
	info, err := lstatatInfo(dirFD, "file")
	check("lstatatInfo(file)", info, err, fileWant, hostKindRegular)
	if info.size != 5 || info.perm != 0o640 {
		t.Errorf("lstatatInfo(file): size %d, perm %o; want 5 and 640", info.size, info.perm)
	}
	info, err = lstatatInfo(dirFD, "link")
	check("lstatatInfo(link)", info, err, linkWant, hostKindSymlink)
	info, err = lstatatCachedInfo(dirFD, "file")
	check("lstatatCachedInfo(file)", info, err, fileWant, hostKindRegular)
	info, err = fstatInfo(fileFD)
	check("fstatInfo", info, err, fileWant, hostKindRegular)
	info, err = fstatCreatedInfo(fileFD)
	check("fstatCreatedInfo", info, err, fileWant, hostKindRegular)

	if _, err := lstatatInfo(dirFD, "missing"); !errors.Is(err, unix.ENOENT) {
		t.Errorf("lstatatInfo(missing) = %v, want ENOENT", err)
	}
}

// TestFstatatCallMatchesTheSeccompRule verifies the fallback syscalls that
// replace statx on older kernels. Descriptors use fstat. Names use fstatat
// with AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT, matching embedderRules.
// fstatat rejects statx sync flags before Linux 4.11.
func TestFstatatCallMatchesTheSeccompRule(t *testing.T) {
	const pathFlags = unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT
	for _, tc := range []struct {
		name      string
		flags     int
		wantFstat bool
		wantFlags int
	}{
		{"x", pathFlags, false, pathFlags},
		{"x", pathFlags | unix.AT_STATX_DONT_SYNC, false, pathFlags},
		{"x", pathFlags | unix.AT_STATX_FORCE_SYNC, false, pathFlags},
		{"", unix.AT_EMPTY_PATH, true, 0},
		{"", unix.AT_EMPTY_PATH | unix.AT_STATX_DONT_SYNC, true, 0},
	} {
		useFstat, flags := fstatatCall(tc.name, tc.flags)
		if useFstat != tc.wantFstat || flags != tc.wantFlags {
			t.Errorf("fstatatCall(%q, %#x) = (%v, %#x), want (%v, %#x)", tc.name, tc.flags, useFstat, flags, tc.wantFstat, tc.wantFlags)
		}
	}
}
