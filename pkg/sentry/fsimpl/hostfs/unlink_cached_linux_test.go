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
	"testing"
)

// TestUnlinkReadsCachedAttributesInPermHost checks that a guest unlink with
// PermHost looks the name up with lstatAtCached, which may answer
// from the NFS client cache, and that PermVirtual, which keys .gvx_meta
// on the link count, keeps the current lstatAt.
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
			ch := &countingHost{}
			ws, err := openWorkspace(dir, false, workspaceOptions{
				coalesce:   defaultCoalesceWindow,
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
			// The host removes the file behind the guest, so the guest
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
		})
	}
}
