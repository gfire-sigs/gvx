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

package hostfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestReusedInodeNumberKeepsNamesApart replaces two files on the host. Each new
// file has the inode number of the other old file, as ext4 does it. The guest
// knows both names from before. A stat of one name must not give the attributes
// of the other one, even while a loop over both names keeps them fresh.
func TestReusedInodeNumberKeepsNamesApart(t *testing.T) {
	if !keysCarryBirthTime {
		t.Skip("the key holds no birth time here, and the inode number of a deleted file is never reused")
	}
	dir := resolvedTempDir(t)
	clock := &testClock{}
	clock.advance(time.Hour)
	host := &identityHost{}
	ws, err := openWorkspace(dir, false, workspaceOptions{
		coalesce:   time.Hour,
		clock:      clock.now,
		noOrphanGC: true,
		wrapHost: func(b hostBackend) hostBackend {
			host.hostBackend = b
			return host
		},
	})
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	e := mountEnv(t, ws, dir)
	t.Cleanup(func() {
		e.root.DecRef(e.ctx)
		_ = ws.Close()
	})

	replace := func(name string, size int) hostInfo {
		t.Helper()
		tmp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(tmp, []byte(strings.Repeat("x", size)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		info, err := host.hostBackend.lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		if !info.fidOK {
			t.Skip("the volume reports no usable file identity")
		}
		return info
	}
	oldA, oldB := replace("a", 100), replace("b", 5000)
	if got := e.mustStat("a").Size; got != 100 {
		t.Fatalf("size of a = %d, want 100", got)
	}
	if got := e.mustStat("b").Size; got != 5000 {
		t.Fatalf("size of b = %d, want 5000", got)
	}

	newA, newB := replace("a", 300), replace("b", 7000)
	take := func(info, old hostInfo) hostInfo {
		info.id = old.id
		info.fid = old.fid
		info.fid.btime++
		return info
	}
	host.set(func(info hostInfo) hostInfo {
		switch info.fid {
		case newA.fid:
			return take(info, oldB)
		case newB.fid:
			return take(info, oldA)
		}
		return info
	})

	clock.advance(2 * cacheTTL)
	for round := range 5 {
		a, b := e.mustStat("a"), e.mustStat("b")
		if a.Size != 300 || a.Ino != oldB.id.ino {
			t.Errorf("round %d: a has size %d and inode %d, want 300 and %d", round, a.Size, a.Ino, oldB.id.ino)
		}
		if b.Size != 7000 || b.Ino != oldA.id.ino {
			t.Errorf("round %d: b has size %d and inode %d, want 7000 and %d", round, b.Size, b.Ino, oldA.id.ino)
		}
		clock.advance(cacheTTL * 3 / 4)
	}
}
