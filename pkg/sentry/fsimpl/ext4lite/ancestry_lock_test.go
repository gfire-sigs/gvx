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

package ext4lite

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// ancestryWaitTimeout bounds the wait for a call that must not need fs.mu.
const ancestryWaitTimeout = 10 * time.Second

// heldMuCall runs call on a new goroutine while the test holds fs.mu. Renames
// and unlinks also hold fs.mu while waiting for the VFS mount lock. It fails
// the test when call exceeds ancestryWaitTimeout.
func heldMuCall(t *testing.T, fs *filesystem, what string, call func()) {
	t.Helper()
	fs.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
		fs.mu.Unlock()
	case <-time.After(ancestryWaitTimeout):
		fs.mu.Unlock()
		<-done
		t.Fatalf("%s waited for fs.mu, but the VFS lock order puts its locks after the mount lock, and a rename holds fs.mu while it waits for that lock", what)
	}
}

// raceAncestry calls write count times on a new goroutine while the test
// goroutine reads the ancestry of vd without fs.mu. Each path that the reader
// sees must be in want.
func raceAncestry(t *testing.T, e *env, vd vfs.VirtualDentry, count int, write func(i int) error, want ...string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		for i := range count {
			if err := write(i); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	probe := func() string {
		if !e.fs.IsDescendant(e.root, vd) {
			return "IsDescendant(/, moved directory) = false, want true"
		}
		path, err := e.vfsObj.PathnameWithDeleted(e.ctx, e.root, vd)
		if err != nil || !slices.Contains(want, path) {
			return fmt.Sprintf("PathnameWithDeleted(moved directory) = %q, %v, want one of %q", path, err, want)
		}
		return ""
	}
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			return
		default:
		}
		if msg := probe(); msg != "" {
			// The writer still uses the environment that the cleanup of the
			// test closes. Wait for it before the test stops.
			if err := <-done; err != nil {
				t.Errorf("writer: %v", err)
			}
			t.Fatal(msg)
		}
	}
}

func (e *env) dentryAt(p string) vfs.VirtualDentry {
	e.t.Helper()
	vd, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.fpop(p), &vfs.GetDentryOptions{})
	if err != nil {
		e.t.Fatalf("GetDentryAt(%s): %v", p, err)
	}
	e.t.Cleanup(func() { vd.DecRef(e.ctx) })
	return vd
}

// TestAncestryReadersDoNotTakeFilesystemMu verifies the lock order of
// pkg/sentry/vfs/vfs.go for IsDescendant, PrependPath, and InotifyWithParent.
// That order puts their locks last. For example, the VFS calls IsDescendant
// under its mount lock. A rename or unlink holds fs.mu while waiting for that
// lock in Prepare*Dentry. So none of these methods may take fs.mu. When
// IsDescendant took it, a docker build whose RUN steps mounted and renamed at
// the same time stopped every file system call of the guest.
func TestAncestryReadersDoNotTakeFilesystemMu(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("a")
	e.mustMkdir("a/b")
	vd := e.dentryAt("a/b")

	var descendant bool
	heldMuCall(t, e.fs, "IsDescendant", func() {
		descendant = e.fs.IsDescendant(e.root, vd)
	})
	if !descendant {
		t.Errorf("IsDescendant(/, /a/b) = false, want true")
	}

	var path string
	var err error
	heldMuCall(t, e.fs, "PrependPath through VirtualFilesystem.PathnameWithDeleted", func() {
		path, err = e.vfsObj.PathnameWithDeleted(e.ctx, e.root, vd)
	})
	if err != nil || path != "/a/b" {
		t.Errorf("PathnameWithDeleted(/a/b) = %q, %v, want %q, nil", path, err, "/a/b")
	}

	d := vd.Dentry().Impl().(*dentry)
	heldMuCall(t, e.fs, "InotifyWithParent", func() {
		d.InotifyWithParent(e.ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	})

	var visited []*vfs.Dentry
	heldMuCall(t, e.fs, "WalkAncestors", func() {
		e.fs.WalkAncestors(vd.Dentry(), func(cur *vfs.Dentry) bool {
			visited = append(visited, cur)
			return true
		})
	})
	if len(visited) != 3 || visited[0] != vd.Dentry() || visited[len(visited)-1] != e.root.Dentry() {
		t.Errorf("WalkAncestors(/a/b) visited %d dentries (first=%p last=%p), want 3 ending at root %p", len(visited), visited[0], visited[len(visited)-1], e.root.Dentry())
	}
}

// TestAncestryReadersRaceWithRenames changes the place of a directory while
// readers that do not hold fs.mu walk its ancestry. Each reader must see one
// of the two places. Under the race detector the test also fails when a
// writer of a parent or a name does not hold fs.ancestryMu. The two subtests
// cover the two writers: moveLocked and exchangeDentriesLocked.
func TestAncestryReadersRaceWithRenames(t *testing.T) {
	e := newEnv(t)
	for _, d := range []string{"a", "c", "x", "y", "a/b", "x/m", "y/n"} {
		e.mustMkdir(d)
	}
	t.Run("move", func(t *testing.T) {
		raceAncestry(t, e, e.dentryAt("a/b"), 200, func(i int) error {
			if i%2 == 0 {
				return e.rename("a/b", "c/b")
			}
			return e.rename("c/b", "a/b")
		}, "/a/b", "/c/b")
	})
	t.Run("exchange", func(t *testing.T) {
		raceAncestry(t, e, e.dentryAt("x/m"), 200, func(int) error {
			return e.renameFlags("x/m", "y/n", linux.RENAME_EXCHANGE)
		}, "/x/m", "/y/n")
	})
}

// TestMountPropagationDoesNotDeadlockWithRename runs the two operations of the
// deadlock against each other. A bind mount on a shared mount with a peer
// propagates under the VFS mount lock and calls IsDescendant on the peer. A
// rename holds fs.mu and waits for that mount lock in PrepareRenameDentry.
func TestMountPropagationDoesNotDeadlockWithRename(t *testing.T) {
	e := newEnv(t)
	for _, d := range []string{"peer", "src", "dst", "r", "r/x"} {
		e.mustMkdir(d)
	}
	if err := e.vfsObj.SetMountPropagation(e.root.Mount(), linux.MS_SHARED, false); err != nil {
		t.Fatalf("SetMountPropagation(MS_SHARED): %v", err)
	}
	if err := e.vfsObj.BindAt(e.ctx, e.creds, e.pop("."), e.pop("peer"), false); err != nil {
		t.Fatalf("BindAt(/, /peer): %v", err)
	}
	t.Cleanup(func() {
		if !e.done {
			_ = e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("peer"), &vfs.UmountOptions{})
		}
	})

	const runFor = 2 * time.Second
	var mounts, renames atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	stop := time.Now().Add(runFor)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for time.Now().Before(stop) {
			if err := e.vfsObj.BindAt(e.ctx, e.creds, e.pop("src"), e.pop("dst"), false); err != nil {
				errs <- fmt.Errorf("bind /src at /dst: %w", err)
				return
			}
			// A lazy unmount also removes the propagated copy below /peer.
			if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("dst"), &vfs.UmountOptions{Flags: linux.MNT_DETACH}); err != nil {
				errs <- fmt.Errorf("unmount /dst: %w", err)
				return
			}
			mounts.Add(1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; time.Now().Before(stop); i++ {
			from, to := "r/x", "r/y"
			if i%2 == 1 {
				from, to = to, from
			}
			if err := e.rename(from, to); err != nil {
				errs <- fmt.Errorf("rename %s to %s: %w", from, to, err)
				return
			}
			renames.Add(1)
		}
	}()
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(runFor + ancestryWaitTimeout):
		// The stuck goroutines hold the locks that the clean unmount needs.
		e.done = true
		t.Fatalf("bind mounts and renames deadlocked after %d mounts and %d renames", mounts.Load(), renames.Load())
	}
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if mounts.Load() == 0 || renames.Load() == 0 {
		t.Fatalf("got %d mounts and %d renames, want both above zero", mounts.Load(), renames.Load())
	}
}
