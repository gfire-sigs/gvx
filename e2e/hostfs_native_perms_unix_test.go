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

//go:build darwin || linux

package e2e

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

func e2eHostMode(t *testing.T, p string) uint32 {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", p, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint32(st.Mode) & 0o7777
	}
	return uint32(info.Mode().Perm())
}

func e2eHostGID(t *testing.T, p string) (int, bool) {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", p, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

func e2eSupportsNoFollowChmodZero(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS == "darwin" {
		return true
	}
	if runtime.GOOS == "android" {
		return false
	}
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", probe, err)
	}
	if err := os.Chmod(probe, 0o000); err != nil {
		t.Fatalf("Chmod(%q, 0000): %v", probe, err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	defer func() { _ = unix.Close(dfd) }()
	err = unix.Fchmodat(dfd, "probe", 0o640, unix.AT_SYMLINK_NOFOLLOW)
	_ = os.Chmod(probe, 0o600)
	return err == nil
}
