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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestUnlinkReadsCachedAttributesInPermHost checks that a guest unlink with
// PermHost uses lstatAtCached for uncached non-surviving files in non-sticky
// directories, skips AT_STATX_DONT_SYNC for sticky directories, open FDs, and
// PermVirtual, avoids leaking unsynced attributes on failed unlinks (including
// hard links), and reuses fresh cache entries for warm create-then-unlink.
func TestUnlinkReadsCachedAttributesInPermHost(t *testing.T) {
	for _, tc := range []struct {
		mode             PermMode
		cached, uncached int
	}{
		{PermHost, 1, 0},
		{PermVirtual, 0, 1},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			dir := resolvedTempDir(t)
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			clock := &testClock{}
			clock.advance(time.Hour)
			ch := &countingHost{}
			ws, err := openWorkspace(dir, false, workspaceOptions{
				coalesce:   time.Hour,
				clock:      clock.now,
				permMode:   tc.mode,
				noOrphanGC: true,
				wrapHost: func(b hostBackend) hostBackend {
					ch.hostBackend = b
					return ch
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
			e.mkdirChain("a/b")
			e.writeFile("a/b/f", []byte("x"))
			// The host creates the file behind the guest, so the guest
			// lookup of the name has no cached entry to reuse.
			if err := os.WriteFile(dir+"/a/b/g", []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			ch.reset()
			if err := e.unlink("a/b/g"); err != nil {
				t.Fatalf("unlink: %v", err)
			}
			if got := ch.got("lstatAtCached"); got != tc.cached {
				t.Errorf("unlink made %d lstatAtCached calls %s, want %d", got, ch.dump(), tc.cached)
			}
			if got := ch.got("lstatAt"); got != tc.uncached {
				t.Errorf("unlink made %d lstatAt calls %s, want %d", got, ch.dump(), tc.uncached)
			}
			if _, err := os.Lstat(dir + "/a/b/g"); !os.IsNotExist(err) {
				t.Errorf("host file still there after unlink: %v", err)
			}

			if tc.mode == PermHost {
				// Warm create-then-unlink within cacheTTL reuses the fresh snapshot
				// without issuing either lstatAt or lstatAtCached.
				e.writeFile("a/b/warm", []byte("w"))
				_ = e.mustStat("a/b/warm")
				ch.reset()
				if err := e.unlink("a/b/warm"); err != nil {
					t.Fatalf("warm unlink: %v", err)
				}
				if got := ch.got("lstatAt") + ch.got("lstatAtCached"); got != 0 {
					t.Errorf("warm unlink made %d stat calls %s, want 0", got, ch.dump())
				}

				// Failed unlink (EISDIR) must not cache unsynced attributes as fresh.
				if err := os.Mkdir(dir+"/a/b/subdir", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := e.unlink("a/b/subdir"); !linuxerr.Equals(linuxerr.EISDIR, err) {
					t.Fatalf("unlink(dir) = %v, want EISDIR", err)
				}
				ch.reset()
				_ = e.mustStat("a/b/subdir")
				if got := ch.got("lstatAt"); got == 0 {
					t.Errorf("stat after failed cached unlink reused unsynced cache: %s", ch.dump())
				}

				// Failed unlink of an uncached hard link must not clobber the
				// fresh cached attributes of its sibling link.
				if err := os.WriteFile(dir+"/a/b/hl_a", []byte("12345"), 0o644); err != nil {
					t.Fatal(err)
				}
				stBefore := e.mustStat("a/b/hl_a")
				if err := os.Link(dir+"/a/b/hl_a", dir+"/a/b/hl_b"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+"/a/b/hl_a", []byte("1234567890"), 0o644); err != nil {
					t.Fatal(err)
				}
				// Trailing slash triggers ENOTDIR after lookupChildStatLocked attaches hl_b.
				if err := e.unlink("a/b/hl_b/"); !linuxerr.Equals(linuxerr.ENOTDIR, err) {
					t.Fatalf("unlink(hl_b/) = %v, want ENOTDIR", err)
				}
				ch.reset()
				stAfter := e.mustStat("a/b/hl_a")
				if stAfter.Size != stBefore.Size {
					t.Errorf("failed cached unlink of hard link clobbered fresh sibling size: got %d, want %d", stAfter.Size, stBefore.Size)
				}
				if got := ch.got("lstatAt"); got != 0 {
					t.Errorf("fresh hard link unexpectedly re-statted: %s", ch.dump())
				}

				// Unlinking a file with an open FD must use synced lstatAt so
				// nlink and inode.unlinked are not decided from unsynced cache.
				openFD := e.mustOpen("a/b/openf", linux.O_CREAT|linux.O_RDWR)
				clock.advance(2 * cacheTTL)
				_ = e.mustStat("a/b")
				ch.reset()
				if err := e.unlink("a/b/openf"); err != nil {
					openFD.DecRef(e.ctx)
					t.Fatalf("unlink(openf): %v", err)
				}
				openFD.DecRef(e.ctx)
				if got := ch.got("lstatAtCached"); got != 0 {
					t.Errorf("unlink of open FD made %d lstatAtCached calls %s, want 0", got, ch.dump())
				}
				if got := ch.got("lstatAt"); got == 0 {
					t.Errorf("unlink of open FD made 0 lstatAt calls %s, want >= 1", ch.dump())
				}

				// Sticky directories revalidate owner metadata without AT_STATX_DONT_SYNC.
				if err := os.Mkdir(dir+"/a/sticky", 0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir+"/a/sticky", os.ModeSticky|0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+"/a/sticky/k", []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = e.mustStat("a/sticky")
				ch.reset()
				if err := e.unlink("a/sticky/k"); err != nil {
					t.Fatalf("unlink in sticky dir: %v", err)
				}
				if got := ch.got("lstatAtCached"); got != 0 {
					t.Errorf("unlink in sticky dir made %d lstatAtCached calls %s, want 0", got, ch.dump())
				}
				if got := ch.got("lstatAt"); got == 0 {
					t.Errorf("unlink in sticky dir made 0 lstatAt calls %s, want >= 1", ch.dump())
				}

				// UnlinkAt reached via ".." must refresh an expired parent before
				// checking ModeSticky (for example unlinkat(subfd, "../victim")).
				if err := os.MkdirAll(dir+"/a/parent/child", 0o777); err != nil {
					t.Fatal(err)
				}
				childFD := e.mustOpen("a/parent/child", linux.O_RDONLY|linux.O_DIRECTORY)
				defer childFD.DecRef(e.ctx)
				if err := os.Chmod(dir+"/a/parent", os.ModeSticky|0o777); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+"/a/parent/victim", []byte("v"), 0o644); err != nil {
					t.Fatal(err)
				}
				clock.advance(2 * cacheTTL)
				ch.reset()
				if err := e.vfsObj.UnlinkAt(e.ctx, e.creds, &vfs.PathOperation{
					Root:  e.root,
					Start: childFD.VirtualDentry(),
					Path:  fspath.Parse("../victim"),
				}); err != nil {
					t.Fatalf("UnlinkAt(childFD, ../victim): %v", err)
				}
				if got := ch.got("lstatAtCached"); got != 0 {
					t.Errorf("unlink via .. in newly sticky parent made %d lstatAtCached calls %s, want 0", got, ch.dump())
				}
				if got := ch.got("lstatAt"); got == 0 {
					t.Errorf("unlink via .. in newly sticky parent made 0 lstatAt calls %s, want >= 1", ch.dump())
				}
			} else {
				// In PermVirtual, warm unlink must still check live host nlink
				// via lstatAt so an external hard link created within cacheTTL
				// does not lose its .gvx_meta record.
				fd := e.mustOpen("a/b/vkeep", linux.O_CREAT|linux.O_RDWR)
				fd.DecRef(e.ctx)
				if err := e.SetStat("a/b/vkeep", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
					t.Fatalf("SetStat(vkeep): %v", err)
				}
				_ = e.mustStat("a/b/vkeep")
				if err := os.Link(dir+"/a/b/vkeep", dir+"/a/b/vlink"); err != nil {
					t.Fatal(err)
				}
				ch.reset()
				if err := e.unlink("a/b/vkeep"); err != nil {
					t.Fatalf("warm PermVirtual unlink: %v", err)
				}
				if got := ch.got("lstatAt"); got == 0 {
					t.Errorf("warm PermVirtual unlink skipped synced lstatAt: %s", ch.dump())
				}
				if !ws.pathKeys {
					stLink := e.mustStat("a/b/vlink")
					if got := stLink.Mode & 0o777; got != 0o640 {
						t.Errorf("surviving hard link lost .gvx_meta mode: got %#o, want 0640", got)
					}
				}
			}
		})
	}
}
