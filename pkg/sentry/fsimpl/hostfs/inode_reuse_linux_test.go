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
	"strings"
	"testing"
	"time"
)

// TestReusedInodeNumberOnTheHostVolume is the variant of
// TestReusedInodeNumberKeepsNamesApart with inode numbers that the host file
// system really reuses. It skips on a volume that gives every file a new number.
func TestReusedInodeNumberOnTheHostVolume(t *testing.T) {
	dir := resolvedTempDir(t)
	clock := &testClock{}
	clock.advance(time.Hour)
	ws, err := openWorkspace(dir, false, workspaceOptions{
		coalesce:   time.Hour,
		clock:      clock.now,
		noOrphanGC: true,
	})
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	e := mountEnv(t, ws, dir)
	t.Cleanup(func() {
		e.root.DecRef(e.ctx)
		_ = ws.Close()
	})
	write := func(name string, size int) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("x", size)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	statInfo := func(name string) hostInfo {
		t.Helper()
		info, err := ws.host.lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		if !info.fidOK {
			t.Skip("the volume reports no usable file identity")
		}
		return info
	}

	write("a", 100)
	write("b", 5000)
	const attempts = 100
	swapped := false
	for range attempts {
		clock.advance(2 * cacheTTL)
		oldB := statInfo("b")
		e.mustStat("a")
		e.mustStat("b")
		if err := os.Remove(filepath.Join(dir, "b")); err != nil {
			t.Fatal(err)
		}
		// Advance past a coarse kernel clock tick so the recreated file gets
		// a distinct birth time on ext4 before Linux 6.13.
		time.Sleep(5 * time.Millisecond)
		write("a.new", 300)
		if err := os.Rename(filepath.Join(dir, "a.new"), filepath.Join(dir, "a")); err != nil {
			t.Fatal(err)
		}
		write("b", 7000)
		aInfo := statInfo("a")
		if aInfo.id.ino == oldB.id.ino && aInfo.fid != oldB.fid {
			swapped = true
			break
		}
	}
	if !swapped {
		t.Skipf("the volume did not reuse an inode number with a new birth time in %d attempts", attempts)
	}

	clock.advance(2 * cacheTTL)
	wantA := statInfo("a").id.ino
	wantB := statInfo("b").id.ino
	for round := range 5 {
		a, b := e.mustStat("a"), e.mustStat("b")
		if a.Size != 300 || a.Ino != wantA {
			t.Errorf("round %d: a has size %d and inode %d, want 300 and %d", round, a.Size, a.Ino, wantA)
		}
		if b.Size != 7000 || b.Ino != wantB {
			t.Errorf("round %d: b has size %d and inode %d, want 7000 and %d", round, b.Size, b.Ino, wantB)
		}
		clock.advance(cacheTTL * 3 / 4)
	}
}
