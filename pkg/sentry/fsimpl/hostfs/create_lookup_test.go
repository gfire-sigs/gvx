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
	"fmt"
	"os"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// createN creates n empty files d/f0000.. through the VFS.
func (e *env) createN(dir string, from, n int) {
	e.t.Helper()
	for i := from; i < from+n; i++ {
		fd, err := e.open(fmt.Sprintf("%s/f%04d", dir, i), linux.O_CREAT|linux.O_WRONLY, 0o644)
		if err != nil {
			e.t.Fatalf("create %d: %v", i, err)
		}
		fd.DecRef(e.ctx)
	}
}

// TestCreateAndUnlinkSkipParentRevalidation checks that a guest create or
// unlink in a directory does not force a host lookup of that directory on the
// next walk through it.
func TestCreateAndUnlinkSkipParentRevalidation(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	e.mustMkdir("d")
	e.createN("d", 0, 2)
	const n = 10

	ch.reset()
	e.createN("d", 2, n)
	if got := ch.got("lstatAt"); got > 2*n {
		t.Errorf("%d creates made %d lstatAt calls, want at most %d (no parent lookup): %s", n, got, 2*n, ch.dump())
	}

	ch.reset()
	for i := 2; i < 2+n; i++ {
		if err := e.unlink(fmt.Sprintf("d/f%04d", i)); err != nil {
			t.Fatalf("unlink %d: %v", i, err)
		}
	}
	if got := ch.got("lstatAt"); got > n {
		t.Errorf("%d unlinks made %d lstatAt calls, want at most %d (no parent lookup): %s", n, got, n, ch.dump())
	}
}

// TestParentStatAfterCreateSeesNewTimes checks that the parent directory's own
// attributes still refresh after a guest create, so its mtime is current.
func TestParentStatAfterCreateSeesNewTimes(t *testing.T) {
	e, _, clock := newCountEnv(t)
	e.mustMkdir("d")
	old := time.Unix(1_000_000, 0)
	if err := os.Chtimes(e.host("d"), old, old); err != nil {
		t.Fatal(err)
	}
	// Advance past cacheTTL so the guest rereads the old mtime.
	clock.advance(2 * cacheTTL)
	before := e.mustStat("d")
	if before.Mtime.Sec != old.Unix() {
		t.Fatalf("mtime before = %d, want %d", before.Mtime.Sec, old.Unix())
	}
	e.createN("d", 0, 1)
	after := e.mustStat("d")
	if after.Mtime.Sec == old.Unix() {
		t.Fatalf("parent mtime after create = %d, still the old value", after.Mtime.Sec)
	}
}

// TestReadLookupThroughMutatedDirStaysWarm checks that read-side lookups
// through a directory whose timesStale flag was set by a guest create stay on
// the shared RLock path without host calls.
func TestReadLookupThroughMutatedDirStaysWarm(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	e.mustMkdir("d")
	e.writeFile("d/existing", []byte("ok"))
	_ = e.mustStat("d/existing")
	e.createN("d", 0, 1)
	ch.reset()
	st := e.mustStat("d/existing")
	if st.Size != 2 {
		t.Fatalf("size = %d, want 2", st.Size)
	}
	if got := ch.total(); got != 0 {
		t.Errorf("stat through mutated parent made %d host calls %s, want 0", got, ch.dump())
	}
}

// TestUnlinkOfStaleEntryLooksUpOnce checks that unlink reuses the host entry
// that the VFS lookup of a stale name just read, instead of reading it again.
func TestUnlinkOfStaleEntryLooksUpOnce(t *testing.T) {
	e, ch, clock := newCountEnv(t)
	if !e.ws.plainNames() {
		t.Skip("the volume folds case or keeps name state; unlink keeps its second lookup")
	}
	e.mustMkdir("d")
	const n = 10
	e.createN("d", 0, n)
	clock.advance(2 * cacheTTL)
	// Refresh d so that only the names are stale.
	e.mustStat("d")
	ch.reset()
	for i := 0; i < n; i++ {
		if err := e.unlink(fmt.Sprintf("d/f%04d", i)); err != nil {
			t.Fatalf("unlink %d: %v", i, err)
		}
	}
	if got := ch.got("lstatAt"); got != n {
		t.Errorf("%d unlinks of stale names made %d lstatAt calls, want %d: %s", n, got, n, ch.dump())
	}
	for i := 0; i < n; i++ {
		if _, err := os.Lstat(e.host(fmt.Sprintf("d/f%04d", i))); !os.IsNotExist(err) {
			t.Errorf("host d/f%04d after unlink: %v, want not exist", i, err)
		}
	}
}

// TestCreateFirstSkipsNameLookup checks that a steady stream of new files in
// one directory makes no host lookup of names: the first create sets the
// directory's create-first hint, and later creates go straight to the host.
func TestCreateFirstSkipsNameLookup(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	if !e.ws.plainNames() {
		t.Skip("the volume folds case or keeps name state; create keeps its lookup")
	}
	e.mustMkdir("d")
	e.createN("d", 0, 2)
	const n = 10
	ch.reset()
	e.createN("d", 2, n)
	if got := ch.got("lstatAt"); got != 0 {
		t.Errorf("%d creates made %d lstatAt calls, want 0: %s", n, got, ch.dump())
	}
	if got := ch.got("openChildAt"); got != n {
		t.Errorf("%d creates made %d openChildAt calls, want %d: %s", n, got, n, ch.dump())
	}
}

// TestCreateFirstHintStopsOnExistingFiles checks that O_CREAT opens of
// existing files pay at most one failed host create before the directory
// returns to looking names up first.
func TestCreateFirstHintStopsOnExistingFiles(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	if !e.ws.plainNames() {
		t.Skip("the volume folds case or keeps name state; create keeps its lookup")
	}
	e.mustMkdir("d")
	// A guest create sets the hint of d.
	e.createN("d", 0, 1)
	// Files that a host process made are uncached in the guest.
	const n = 5
	for i := 0; i < n; i++ {
		if err := os.WriteFile(e.host(fmt.Sprintf("d/h%d", i)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ch.reset()
	for i := 0; i < n; i++ {
		fd, err := e.open(fmt.Sprintf("d/h%d", i), linux.O_CREAT|linux.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("open existing %d: %v", i, err)
		}
		if fd.IsCreated() {
			t.Errorf("open existing %d reported a create", i)
		}
		fd.DecRef(e.ctx)
	}
	if got := ch.got("openChildAt") - n; got > 1 {
		t.Errorf("%d O_CREAT opens of existing files made %d failed creates, want at most 1: %s", n, got, ch.dump())
	}
	for i := 0; i < n; i++ {
		if data, err := os.ReadFile(e.host(fmt.Sprintf("d/h%d", i))); err != nil || string(data) != "x" {
			t.Errorf("host d/h%d = %q, %v; want unchanged", i, data, err)
		}
	}
	// O_EXCL on an existing uncached name still fails.
	if err := os.WriteFile(e.host("d/x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if fd, err := e.open("d/x", linux.O_CREAT|linux.O_EXCL|linux.O_WRONLY, 0o644); !linuxerr.Equals(linuxerr.EEXIST, err) {
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		t.Errorf("O_EXCL open of existing file = %v, want EEXIST", err)
	}
}

// TestExclusiveCreateOfHostEntriesFails checks that a guest O_EXCL create
// fails with EEXIST on names that a host process created, whatever their type.
func TestExclusiveCreateOfHostEntriesFails(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	if err := os.WriteFile(e.host("d/file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.host("d/sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{"file", "sub"}
	if err := os.Symlink("missing", e.host("d/dangling")); err == nil {
		names = append(names, "dangling")
	} else {
		t.Logf("skipping dangling symlink subcase (host cannot create symlinks: %v)", err)
	}
	for _, name := range names {
		fd, err := e.open("d/"+name, linux.O_CREAT|linux.O_EXCL|linux.O_WRONLY, 0o644)
		if err == nil {
			fd.DecRef(e.ctx)
		}
		if !linuxerr.Equals(linuxerr.EEXIST, err) {
			t.Errorf("O_EXCL create of host %s = %v, want EEXIST", name, err)
		}
	}
}

// TestCreateOverHostClutterReplacesIt checks that a create at a name that
// holds hidden host clutter still replaces the clutter, which the create-first
// path leaves to the lookup path.
func TestCreateOverHostClutterReplacesIt(t *testing.T) {
	e := newClutterEnv(t, hostOSDarwin)
	writeHost(t, e, ".DS_Store", []byte("finder"))
	fd, err := e.open(".DS_Store", linux.O_CREAT|linux.O_EXCL|linux.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("O_EXCL create over clutter: %v", err)
	}
	fd.DecRef(e.ctx)
	data, err := os.ReadFile(e.host(".DS_Store"))
	if err != nil || len(data) != 0 {
		t.Fatalf("host .DS_Store after create = %q, %v; want empty", data, err)
	}
}

// TestStatDotAndDotDotReflectDirectoryMutations checks that stat("d/."),
// stat("d/sub/.."), and statat(subfd, "..") refresh directory metadata after
// child mutations mark the directory timesStale.
func TestStatDotAndDotDotReflectDirectoryMutations(t *testing.T) {
	e, ch, _ := newCountEnv(t)
	e.mustMkdir("d")
	before := e.mustStat("d")

	e.mustMkdir("d/sub")
	ch.reset()
	afterDot := e.mustStat("d/.")
	if afterDot.Nlink != before.Nlink+1 {
		t.Errorf("stat(d/.) Nlink = %d after mkdir, want %d", afterDot.Nlink, before.Nlink+1)
	}

	e.mustMkdir("d/sub2")
	afterDotDot := e.mustStat("d/sub/..")
	if afterDotDot.Nlink != before.Nlink+2 {
		t.Errorf("stat(d/sub/..) Nlink = %d after second mkdir, want %d", afterDotDot.Nlink, before.Nlink+2)
	}

	subFD := e.mustOpen("d/sub", linux.O_RDONLY|linux.O_DIRECTORY)
	defer subFD.DecRef(e.ctx)
	if err := e.Rmdir("d/sub2"); err != nil {
		t.Fatalf("Rmdir(d/sub2): %v", err)
	}
	stFromSub, err := e.vfsObj.StatAt(e.ctx, e.creds, &vfs.PathOperation{
		Root:  e.root,
		Start: subFD.VirtualDentry(),
		Path:  fspath.Parse(".."),
	}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(subfd, ..): %v", err)
	}
	if stFromSub.Nlink != before.Nlink+1 {
		t.Errorf("StatAt(subfd, ..) Nlink = %d after rmdir, want %d", stFromSub.Nlink, before.Nlink+1)
	}
}

// TestOpenCreateAtUnlinkedDirFDReturnsENOENT verifies that openat(O_CREAT) on
// a directory FD whose directory was unlinked and recreated returns ENOENT
// rather than creating a file in the new directory at the same path.
func TestOpenCreateAtUnlinkedDirFDReturnsENOENT(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	e.createN("d", 0, 1) // arm createFirst on the original directory inode
	if err := e.unlink("d/f0000"); err != nil {
		t.Fatalf("unlink(d/f0000): %v", err)
	}
	dirFD := e.mustOpen("d", linux.O_RDONLY|linux.O_DIRECTORY)
	defer dirFD.DecRef(e.ctx)
	if err := e.Rmdir("d"); err != nil {
		t.Fatalf("Rmdir(d): %v", err)
	}
	e.mustMkdir("d")

	for _, flags := range []uint32{
		linux.O_CREAT | linux.O_WRONLY,
		linux.O_CREAT | linux.O_EXCL | linux.O_WRONLY,
	} {
		fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, &vfs.PathOperation{
			Root:  e.root,
			Start: dirFD.VirtualDentry(),
			Path:  fspath.Parse("escaped"),
		}, &vfs.OpenOptions{Flags: flags, Mode: 0o644})
		if err == nil {
			fd.DecRef(e.ctx)
		}
		if !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("OpenAt(deadDirFD, flags=%#x) = %v, want ENOENT", flags, err)
		}
	}
	if _, err := os.Lstat(e.host("d/escaped")); !os.IsNotExist(err) {
		t.Errorf("openat on unlinked dir FD created host file in recreated dir: %v", err)
	}
}

func TestMountSetattrAfterCreateRetry(t *testing.T) {
	e, _, clock := newCountEnv(t)
	const path = "target"
	if err := os.WriteFile(e.host(path), []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Simulate a negative entry cached before the host created the file.
	root := e.root.Dentry().Impl().(*dentry)
	root.fs.mu.Lock()
	root.inode.negAdd(path, clock.now())
	root.fs.mu.Unlock()
	fd := e.mustOpen(path, linux.O_CREAT|linux.O_RDONLY)
	created := fd.IsCreated()
	fd.DecRef(e.ctx)
	if created {
		t.Fatal("O_CREAT reported creating the host's existing file")
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after create retry: %v", err)
	}
	if got := string(e.readFile(path)); got != "existing" {
		t.Fatalf("file after create retry = %q, want existing", got)
	}
}

// TestOpenCreateExistingUncachedFileSucceedsWhenMetaFull verifies that O_CREAT
// still opens an existing uncached file (and O_CREAT|O_EXCL returns EEXIST)
// even when .gvx_meta is at maxMetaBytes and the directory has createFirst set.
func TestOpenCreateExistingUncachedFileSucceedsWhenMetaFull(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("d")
	e.createN("d", 0, 1) // arm createFirst
	if err := os.WriteFile(e.host("d/existing"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.ws.mu.Lock()
	e.ws.maxMetaBytes = e.ws.meta.memBytes()
	e.ws.mu.Unlock()

	fd, err := e.open("d/existing", linux.O_CREAT|linux.O_RDONLY, 0o644)
	if err != nil {
		t.Fatalf("O_CREAT open of existing uncached file when meta full = %v, want nil", err)
	}
	data := e.readAll(fd)
	fd.DecRef(e.ctx)
	if string(data) != "hello" {
		t.Errorf("existing file data = %q, want %q", data, "hello")
	}

	if fd, err := e.open("d/existing", linux.O_CREAT|linux.O_EXCL|linux.O_WRONLY, 0o644); !linuxerr.Equals(linuxerr.EEXIST, err) {
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		t.Errorf("O_CREAT|O_EXCL on existing uncached file when meta full = %v, want EEXIST", err)
	}
	if fd, err := e.open("d/brandnew", linux.O_CREAT|linux.O_WRONLY, 0o644); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		t.Errorf("O_CREAT on missing file when meta full = %v, want ENOSPC", err)
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after failed creates: %v", err)
	}
}
