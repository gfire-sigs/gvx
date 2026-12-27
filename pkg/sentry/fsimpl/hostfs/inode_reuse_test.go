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
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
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

func mustWriteHostFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustLstatHost(t *testing.T, host *identityHost, rel string) hostInfo {
	t.Helper()
	info, err := host.hostBackend.lstat(rel)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func replaceFileReusingID(t *testing.T, host *identityHost, dir string, oldA hostInfo, newBody string) {
	t.Helper()
	mustWriteHostFile(t, filepath.Join(dir, "a.new"), newBody)
	if err := host.hostBackend.rename("a.new", "a"); err != nil {
		t.Fatal(err)
	}
	newA := mustLstatHost(t, host, "a")
	host.set(func(info hostInfo) hostInfo {
		if info.fid == newA.fid {
			info.id = oldA.id
			info.fid = oldA.fid
			info.fid.btime++
			info.fidOK = true
		}
		return info
	})
}

func assertOldInodeUnchanged(t *testing.T, e *env, oldFD *vfs.FileDescription, oldIno *inode, wantBody string) {
	t.Helper()
	if got := oldFD.Dentry().Impl().(*dentry).inode; got != oldIno {
		t.Fatalf("oldFD inode changed across replacement")
	}
	oldStat, err := oldFD.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("oldFD.Stat: %v", err)
	}
	if oldStat.Size != uint64(len(wantBody)) {
		t.Fatalf("oldFD.Stat().Size = %d, want %d", oldStat.Size, len(wantBody))
	}
	if got := string(e.readAll(oldFD)); got != wantBody {
		t.Fatalf("read(oldFD) = %q, want %q", got, wantBody)
	}
}

// TestReusedInodeNumberInPlaceReplacement exercises inode.matches() directly by
// replacing a single path in place with a new file that reuses the old file's
// own hostID (with a new fid) while a cached dentry and open FD exist.
func TestReusedInodeNumberInPlaceReplacement(t *testing.T) {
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

	const oldBody = "old-content"
	const newBody = "new-replacement-content"
	mustWriteHostFile(t, filepath.Join(dir, "a"), oldBody)
	oldA := mustLstatHost(t, host, "a")
	if !oldA.fidOK {
		t.Skip("the volume reports no usable file identity")
	}

	oldFD := e.mustOpen("a", linux.O_RDONLY)
	oldClosed := false
	t.Cleanup(func() {
		if !oldClosed {
			oldFD.DecRef(e.ctx)
		}
	})
	oldIno := oldFD.Dentry().Impl().(*dentry).inode
	if got := e.mustStat("a").Size; got != uint64(len(oldBody)) {
		t.Fatalf("initial stat(a).Size = %d, want %d", got, len(oldBody))
	}

	replaceFileReusingID(t, host, dir, oldA, newBody)
	clock.advance(2 * cacheTTL)
	st := e.mustStat("a")
	if st.Size != uint64(len(newBody)) || st.Ino != oldA.id.ino {
		t.Fatalf("stat(a) after replacement = (size=%d, ino=%d), want (size=%d, ino=%d)", st.Size, st.Ino, len(newBody), oldA.id.ino)
	}
	assertOldInodeUnchanged(t, e, oldFD, oldIno, oldBody)

	newFD := e.mustOpen("a", linux.O_RDONLY)
	defer newFD.DecRef(e.ctx)
	newIno := newFD.Dentry().Impl().(*dentry).inode
	if newIno == oldIno {
		t.Fatalf("open(a) after replacement reused old inode")
	}
	if got := string(e.readAll(newFD)); got != newBody {
		t.Fatalf("read(newFD) = %q, want %q", got, newBody)
	}

	// Closing oldFD destroys oldIno and must not evict newIno from fs.inodes.
	_, oldKey := oldIno.mapIdentity()
	_, newKey := newIno.mapIdentity()
	oldFD.DecRef(e.ctx)
	oldClosed = true

	fs := e.root.Dentry().Impl().(*dentry).fs
	fs.mu.Lock()
	gotNew := fs.inodes[newKey]
	gotOld := fs.inodes[oldKey]
	fs.mu.Unlock()
	if gotNew != newIno || gotOld != nil {
		t.Fatalf("fs.inodes after closing oldFD = (new=%p, old=%p), want (new=%p, old=nil)", gotNew, gotOld, newIno)
	}

	if err := e.link("a", "a-link"); err != nil {
		t.Fatalf("link(a, a-link): %v", err)
	}
	linkFD := e.mustOpen("a-link", linux.O_RDONLY)
	defer linkFD.DecRef(e.ctx)
	if got := linkFD.Dentry().Impl().(*dentry).inode; got != newIno {
		t.Fatalf("hard link resolved to %p, want newIno %p", got, newIno)
	}
}

func TestROContentCacheRejectsReusedInodeWithDifferentFID(t *testing.T) {
	c := newROContentCache(4 * (roCacheEntryOverhead + 64))
	now := time.Unix(1_700_000_000, 0)
	base := hostInfo{
		kind:  hostKindRegular,
		id:    hostID{dev: 7, ino: 42},
		fid:   fileKey{dev: 7, ino: 42, btime: 1000},
		fidOK: true,
		size:  8,
		mtime: now,
		ctime: now,
	}
	c.put(base, []byte("old-data"))

	if got, _, ok := c.get(base); !ok || string(got) != "old-data" {
		t.Fatalf("get(base) = (%q, %v), want (%q, true)", got, ok, "old-data")
	}

	// Same hostID, size, mtime, and ctime, but different birth time (ext4 reuse).
	reused := base
	reused.fid.btime = 2000
	if got, _, ok := c.get(reused); ok {
		t.Fatalf("get(reused btime) hit with %q, want miss", got)
	}

	// Same 64-bit hostID, different upper 64 bits of 128-bit file ID (ReFS).
	refsOther := base
	refsOther.fid.ino2 = 99
	if got, _, ok := c.get(refsOther); ok {
		t.Fatalf("get(ReFS collision) hit with %q, want miss", got)
	}

	// All distinct file identities coexist cleanly in the cache.
	c.put(reused, []byte("new-data"))
	c.put(refsOther, []byte("refs-val"))
	if got, _, ok := c.get(base); !ok || string(got) != "old-data" {
		t.Fatalf("get(base) after other puts = (%q, %v), want (%q, true)", got, ok, "old-data")
	}
	if got, _, ok := c.get(reused); !ok || string(got) != "new-data" {
		t.Fatalf("get(reused) = (%q, %v), want (%q, true)", got, ok, "new-data")
	}
	if got, _, ok := c.get(refsOther); !ok || string(got) != "refs-val" {
		t.Fatalf("get(refsOther) = (%q, %v), want (%q, true)", got, ok, "refs-val")
	}
}

func TestWatcherDetectsReusedInodeReplacement(t *testing.T) {
	t.Run("sameFile and diffDir/diffSelf", func(t *testing.T) {
		mk := func(ino uint64, btime int64) nameStat {
			return nameStat{
				kind:  hostKindRegular,
				id:    hostID{dev: 1, ino: ino},
				fid:   fileKey{dev: 1, ino: ino, btime: btime},
				fidOK: true,
				size:  16,
				mtime: 100,
				ctime: 100,
			}
		}
		oldA := mk(7, 1000)
		newA := mk(7, 2000)
		if oldA.sameFile(newA) {
			t.Fatal("sameFile returned true for reused hostID with different fid")
		}
		if !oldA.sameFile(mk(7, 1000)) {
			t.Fatal("sameFile returned false for identical fid")
		}

		// In-place replacement with identical hostID, size, mtime, and ctime.
		got := describeAll(diffDir(dirSnapshot{"a": oldA}, dirSnapshot{"a": newA}))
		if want := []string{"delete a", "create a"}; !slices.Equal(got, want) {
			t.Fatalf("diffDir(in-place reuse) = %q, want %q", got, want)
		}

		// Delete "a" + create "b" reusing "a"'s hostID with same size and mtime
		// must not pair as a move.
		got = describeAll(diffDir(dirSnapshot{"a": oldA}, dirSnapshot{"b": newA}))
		if want := []string{"delete a", "create b"}; !slices.Equal(got, want) {
			t.Fatalf("diffDir(cross-name reuse) = %q, want %q", got, want)
		}

		// Watched object replaced in place reports gone.
		if sc := diffSelf(oldA, newA, true); sc != (selfChange{gone: true}) {
			t.Fatalf("diffSelf(in-place reuse) = %+v, want {gone: true}", sc)
		}
	})

	t.Run("statSelf detects in-place replacement", func(t *testing.T) {
		dir := resolvedTempDir(t)
		host := &identityHost{}
		ws, err := openWorkspace(dir, false, workspaceOptions{
			coalesce:   time.Hour,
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

		if err := os.WriteFile(filepath.Join(dir, "w"), []byte("v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		oldInfo, err := host.hostBackend.lstat("w")
		if err != nil {
			t.Fatal(err)
		}
		if !oldInfo.fidOK {
			t.Skip("the volume reports no usable file identity")
		}
		fd := e.mustOpen("w", linux.O_RDONLY)
		defer fd.DecRef(e.ctx)
		d := fd.Dentry().Impl().(*dentry)

		we := &watchEntry{ws: ws, ino: d.inode, d: d}
		if _, exists, err := we.statSelf(); err != nil || !exists {
			t.Fatalf("initial statSelf = (exists=%v, err=%v), want (true, nil)", exists, err)
		}

		if err := os.WriteFile(filepath.Join(dir, "w.new"), []byte("v2"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := host.hostBackend.rename("w.new", "w"); err != nil {
			t.Fatal(err)
		}
		newInfo, err := host.hostBackend.lstat("w")
		if err != nil {
			t.Fatal(err)
		}
		host.set(func(info hostInfo) hostInfo {
			if info.fid == newInfo.fid {
				info.id = oldInfo.id
				info.fid = oldInfo.fid
				info.fid.btime++
				info.fidOK = true
			}
			return info
		})

		if _, exists, err := we.statSelf(); err != nil || exists {
			t.Fatalf("statSelf after reused-inode replacement = (exists=%v, err=%v), want (false, nil)", exists, err)
		}
	})
}

func replaceSubdirReusingID(t *testing.T, host *identityHost, dir string, oldInfo hostInfo, btimeDelta int64, child string) {
	t.Helper()
	sub := filepath.Join(dir, "sub")
	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteHostFile(t, filepath.Join(sub, child), child)
	newInfo := mustLstatHost(t, host, "sub")
	host.set(func(info hostInfo) hostInfo {
		if info.fid == newInfo.fid {
			info.id = oldInfo.id
			info.fid = oldInfo.fid
			info.fid.btime += btimeDelta
			info.fidOK = true
		}
		return info
	})
}

func TestDirPinRetiresOnReusedDirInodeNumber(t *testing.T) {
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
	t.Cleanup(func() { _ = ws.Close() })

	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteHostFile(t, filepath.Join(dir, "sub", "old"), "1")
	oldInfo := mustLstatHost(t, host, "sub")
	if !oldInfo.fidOK {
		t.Skip("the volume reports no usable file identity")
	}

	if _, err := ws.lookupIn("sub", "old"); err != nil {
		t.Fatalf("lookupIn(sub, old): %v", err)
	}

	// checkPin via lookupIn(".", "sub") must retire the stale pin even while
	// within cacheTTL and with the same hostID.
	replaceSubdirReusingID(t, host, dir, oldInfo, 1, "fresh")
	if _, err := ws.lookupIn(".", "sub"); err != nil {
		t.Fatalf("lookupIn(., sub): %v", err)
	}
	if _, err := ws.lookupIn("sub", "fresh"); err != nil {
		t.Fatalf("lookupIn(sub, fresh) after checkPin: %v", err)
	}

	// acquireFreshPin (pinStillNamedLocked) must also retire a stale pin.
	pin1, err := ws.acquirePin("sub")
	if err != nil {
		t.Fatalf("acquirePin(sub): %v", err)
	}
	ws.releasePin(pin1)

	replaceSubdirReusingID(t, host, dir, oldInfo, 2, "newest")
	pin2, err := ws.acquireFreshPin("sub")
	if err != nil {
		t.Fatalf("acquireFreshPin(sub): %v", err)
	}
	ws.releasePin(pin2)
	if _, err := ws.lookupIn("sub", "newest"); err != nil {
		t.Fatalf("lookupIn(sub, newest) after acquireFreshPin: %v", err)
	}
}
