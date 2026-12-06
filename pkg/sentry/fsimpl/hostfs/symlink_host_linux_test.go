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
	"fmt"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// hostLinkTarget is an absolute target that resolves inside the guest (the
// guest root is the workspace root) and must not exist on the host.
const hostLinkTarget = "/gvxhl_real/shots"

// openHostLinkEnv creates a workspace directory, lets setup populate it on the
// host, and mounts it in SymlinkHost mode. readOnly selects a read-only mount.
func openHostLinkEnv(t *testing.T, readOnly bool, setup func(dir string)) *env {
	t.Helper()
	return openHostLinkEnvOpts(t, readOnly, workspaceOptions{}, setup)
}

func openHostLinkEnvOpts(t *testing.T, readOnly bool, opts workspaceOptions, setup func(dir string)) *env {
	t.Helper()
	if _, err := os.Lstat("/gvxhl_real"); err == nil {
		t.Skip("/gvxhl_real exists on the host")
	}
	dir := resolvedTempDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(dir)
	}
	opts.coalesce = defaultCoalesceWindow
	opts.symlinkMode = SymlinkHost
	opts.noOrphanGC = true
	ws, err := openWorkspace(dir, readOnly, opts)
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	e := mountEnv(t, ws, dir)
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() {
			e.root.DecRef(e.ctx)
			if err := ws.Close(); err != nil {
				t.Errorf("Workspace.Close: %v", err)
			}
		})
	})
	return e
}

func mustWrite(t *testing.T, p, data string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, p string) {
	t.Helper()
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// linkFarm builds gvxhl_real/shots/f, file, and farm/{abs,up,rel} in dir.
func linkFarm(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir+"/gvxhl_real/shots", 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir+"/gvxhl_real/shots/f", "payload")
	mustWrite(t, dir+"/file", "x")
	if err := os.Mkdir(dir+"/farm", 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, hostLinkTarget, dir+"/farm/abs")
	mustSymlink(t, "../../outside", dir+"/farm/up")
	mustSymlink(t, "../gvxhl_real/shots", dir+"/farm/rel")
}

func hostReadlink(t *testing.T, p string) string {
	t.Helper()
	got, err := os.Readlink(p)
	if err != nil {
		t.Fatalf("host readlink %q: %v", p, err)
	}
	return got
}

func wantHostMissing(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("host lstat %q = %v, want not-exist", p, err)
	}
}

func virtualSymlinks(t *testing.T, e *env) []VirtualSymlink {
	t.Helper()
	v, err := e.ws.VirtualSymlinks()
	if err != nil {
		t.Fatalf("VirtualSymlinks: %v", err)
	}
	return v
}

func guestReadlink(t *testing.T, e *env, p string) string {
	t.Helper()
	got, err := e.readlink(p)
	if err != nil {
		t.Fatalf("readlink %q: %v", p, err)
	}
	return got
}

func TestSymlinkHostModeOpensOnLinux(t *testing.T) {
	ws, err := OpenWorkspaceWithOptions(t.TempDir(), OpenOptions{SymlinkMode: SymlinkHost})
	if err != nil {
		t.Fatalf("OpenWorkspaceWithOptions: %v", err)
	}
	if got := ws.SymlinkMode(); got != SymlinkHost {
		t.Errorf("SymlinkMode() = %q, want %q", got, SymlinkHost)
	}
	ws.Close()

	f := t.TempDir() + "/single"
	mustWrite(t, f, "x")
	if ws, err := OpenWorkspaceWithOptions(f, OpenOptions{SymlinkMode: SymlinkHost}); err == nil {
		ws.Close()
		t.Fatal("SymlinkHost on a single-file mount succeeded")
	}
}

func TestSymlinkHostExposesAbsoluteAndEscapingLinks(t *testing.T) {
	outside := t.TempDir()
	mustWrite(t, outside+"/secret", "secret")
	e := openHostLinkEnv(t, false, func(dir string) {
		linkFarm(t, dir)
		mustSymlink(t, outside, dir+"/hostabs")
	})

	if got, want := e.readdir("farm"), []string{"abs", "rel", "up"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("readdir farm = %v, want %v", got, want)
	}
	for name, typ := range e.direntTypes("farm") {
		if name != "." && name != ".." && typ != linux.DT_LNK {
			t.Errorf("dirent type of %q = %d, want DT_LNK", name, typ)
		}
	}
	if got := guestReadlink(t, e, "farm/abs"); got != hostLinkTarget {
		t.Errorf("readlink farm/abs = %q", got)
	}
	if got := guestReadlink(t, e, "farm/up"); got != "../../outside" {
		t.Errorf("readlink farm/up = %q", got)
	}
	st, err := e.lstat("farm/abs")
	if err != nil {
		t.Fatalf("lstat farm/abs: %v", err)
	}
	if st.Mode&linux.S_IFMT != linux.S_IFLNK || st.Mode&0o777 != 0o777 || st.Size != uint64(len(hostLinkTarget)) || st.UID != 0 || st.GID != 0 {
		t.Errorf("lstat farm/abs = mode %#o size %d owner %d:%d", st.Mode, st.Size, st.UID, st.GID)
	}

	// The guest resolves the absolute target in its own namespace.
	if got := e.readFile("farm/abs/f"); string(got) != "payload" {
		t.Errorf("read farm/abs/f = %q", got)
	}
	if st := e.mustStat("farm/abs"); st.Mode&linux.S_IFMT != linux.S_IFDIR {
		t.Errorf("stat farm/abs mode = %#o, want a directory", st.Mode)
	}
	_, err = e.open("farm/up/x", linux.O_RDONLY, 0)
	wantErrno(t, "open farm/up/x", err, linuxerr.ENOENT)

	// A host-absolute target never reaches the host path.
	_, err = e.open("hostabs/secret", linux.O_RDONLY, 0)
	wantErrno(t, "open hostabs/secret", err, linuxerr.ENOENT)

	_, err = e.vfsObj.OpenAt(e.ctx, e.creds, e.fpop("farm/abs"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NOFOLLOW})
	wantErrno(t, "open farm/abs O_NOFOLLOW", err, linuxerr.ELOOP)

	if got := hostReadlink(t, e.host("farm/abs")); got != hostLinkTarget {
		t.Errorf("host readlink farm/abs = %q", got)
	}
	if v := virtualSymlinks(t, e); len(v) != 0 {
		t.Errorf("VirtualSymlinks = %v, want none", v)
	}
}

func TestSymlinkHostReadOnlyMount(t *testing.T) {
	e := openHostLinkEnv(t, true, func(dir string) { linkFarm(t, dir) })
	if got, want := e.readdir("farm"), []string{"abs", "rel", "up"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("readdir farm = %v, want %v", got, want)
	}
	if got := guestReadlink(t, e, "farm/abs"); got != hostLinkTarget {
		t.Errorf("readlink farm/abs = %q", got)
	}
	wantErrno(t, "unlink", e.unlink("farm/abs"), linuxerr.EROFS)
	wantErrno(t, "rename", e.rename("farm/abs", "x"), linuxerr.EROFS)
	wantErrno(t, "symlink", e.symlink("new", "/a"), linuxerr.EROFS)
	wantHostMissing(t, e.host(MetaFileName))
}

func TestSymlinkHostUnlinkAndLchown(t *testing.T) {
	e := openHostLinkEnv(t, false, func(dir string) { linkFarm(t, dir) })

	err := e.vfsObj.SetStatAt(e.ctx, e.creds, e.pop("farm/rel"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: 1001, GID: 2002}})
	if err != nil {
		t.Fatalf("lchown farm/rel: %v", err)
	}
	st, err := e.lstat("farm/rel")
	if err != nil || st.UID != 1001 || st.GID != 2002 {
		t.Fatalf("lstat farm/rel = %d:%d, %v; want 1001:2002", st.UID, st.GID, err)
	}
	if got := hostReadlink(t, e.host("farm/rel")); got != "../gvxhl_real/shots" {
		t.Errorf("host readlink farm/rel = %q", got)
	}

	if err := e.unlink("farm/abs"); err != nil {
		t.Fatalf("unlink farm/abs: %v", err)
	}
	wantHostMissing(t, e.host("farm/abs"))
	if got := e.readFile("gvxhl_real/shots/f"); string(got) != "payload" {
		t.Errorf("target content = %q", got)
	}
	if v := virtualSymlinks(t, e); len(v) != 0 {
		t.Errorf("VirtualSymlinks = %v, want none", v)
	}
}

func TestSymlinkHostRenameKeepsAbsoluteLinksNative(t *testing.T) {
	e := openHostLinkEnv(t, false, func(dir string) { linkFarm(t, dir) })

	e.mustMkdir("other")
	if err := e.rename("farm/abs", "other/abs2"); err != nil {
		t.Fatalf("rename farm/abs: %v", err)
	}
	if got := hostReadlink(t, e.host("other/abs2")); got != hostLinkTarget {
		t.Errorf("host readlink other/abs2 = %q", got)
	}
	wantHostMissing(t, e.host("farm/abs"))
	if v := virtualSymlinks(t, e); len(v) != 0 {
		t.Errorf("VirtualSymlinks = %v, want none", v)
	}
	if got := e.readFile("other/abs2/f"); string(got) != "payload" {
		t.Errorf("read other/abs2/f = %q", got)
	}

	// An escaping relative link is demoted to a virtual record.
	if err := e.rename("farm/up", "up2"); err != nil {
		t.Fatalf("rename farm/up: %v", err)
	}
	wantHostMissing(t, e.host("up2"))
	wantHostMissing(t, e.host("farm/up"))
	if v, want := virtualSymlinks(t, e), []VirtualSymlink{{Path: "up2", Target: "../../outside"}}; !reflect.DeepEqual(v, want) {
		t.Errorf("VirtualSymlinks = %v, want %v", v, want)
	}
	if got := guestReadlink(t, e, "up2"); got != "../../outside" {
		t.Errorf("readlink up2 = %q", got)
	}

	// A directory holding absolute and escaping links can move.
	mustSymlink(t, hostLinkTarget, e.host("farm/abs"))
	mustSymlink(t, "../../outside", e.host("farm/up"))
	// The guest rename of farm/up left a cached negative entry. Refresh the
	// directory so the guest sees the links recreated behind its back.
	if got, want := e.readdir("farm"), []string{"abs", "rel", "up"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("readdir farm after host recreate = %v, want %v", got, want)
	}
	relBefore := guestReadlink(t, e, "farm/rel")
	if err := e.rename("farm", "farm2"); err != nil {
		t.Fatalf("rename farm: %v", err)
	}
	if got := hostReadlink(t, e.host("farm2/abs")); got != hostLinkTarget {
		t.Errorf("host readlink farm2/abs = %q", got)
	}
	wantHostMissing(t, e.host("farm2/up"))
	if got := guestReadlink(t, e, "farm2/up"); got != "../../outside" {
		t.Errorf("readlink farm2/up = %q", got)
	}
	if got := guestReadlink(t, e, "farm2/rel"); got != relBefore {
		t.Errorf("readlink farm2/rel = %q, want %q", got, relBefore)
	}

	// Exchange keeps the absolute link native.
	if err := e.renameFlags("other/abs2", "file", linux.RENAME_EXCHANGE); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got := hostReadlink(t, e.host("file")); got != hostLinkTarget {
		t.Errorf("host readlink file = %q", got)
	}
	if data, err := os.ReadFile(e.host("other/abs2")); err != nil || string(data) != "x" {
		t.Errorf("host other/abs2 = %q, %v; want regular file \"x\"", data, err)
	}
}

func TestSymlinkHostGuestCreatedLinksFollowContained(t *testing.T) {
	e := openHostLinkEnv(t, false, func(dir string) { linkFarm(t, dir) })

	if err := e.symlink("g_abs", hostLinkTarget); err != nil {
		t.Fatalf("symlink g_abs: %v", err)
	}
	wantHostMissing(t, e.host("g_abs"))
	if got := guestReadlink(t, e, "g_abs"); got != hostLinkTarget {
		t.Errorf("readlink g_abs = %q", got)
	}
	if got := e.readFile("g_abs/f"); string(got) != "payload" {
		t.Errorf("read g_abs/f = %q", got)
	}

	if err := e.symlink("g_rel", "gvxhl_real/shots"); err != nil {
		t.Fatalf("symlink g_rel: %v", err)
	}
	if got := hostReadlink(t, e.host("g_rel")); got != "gvxhl_real/shots" {
		t.Errorf("host readlink g_rel = %q", got)
	}

	if err := e.symlink("g_up", "../x"); err != nil {
		t.Fatalf("symlink g_up: %v", err)
	}
	wantHostMissing(t, e.host("g_up"))

	want := []VirtualSymlink{{Path: "g_abs", Target: hostLinkTarget}, {Path: "g_up", Target: "../x"}}
	if v := virtualSymlinks(t, e); !reflect.DeepEqual(v, want) {
		t.Errorf("VirtualSymlinks = %v, want %v", v, want)
	}
}

func TestSymlinkHostRmdirSeesHostLinks(t *testing.T) {
	e := openHostLinkEnv(t, false, func(dir string) {
		if err := os.Mkdir(dir+"/d", 0o755); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, "/nowhere", dir+"/d/l")
	})
	wantErrno(t, "rmdir d", e.vfsObj.RmdirAt(e.ctx, e.creds, e.pop("d")), linuxerr.ENOTEMPTY)
	if got := hostReadlink(t, e.host("d/l")); got != "/nowhere" {
		t.Errorf("host readlink d/l = %q", got)
	}
}

func TestSymlinkHostListingSkipsReadlink(t *testing.T) {
	ch := &countingHost{}
	clock := &testClock{}
	clock.ns.Store(int64(time.Hour))
	e := openHostLinkEnvOpts(t, false, workspaceOptions{
		clock: clock.now,
		wrapHost: func(b hostBackend) hostBackend {
			ch.hostBackend = b
			return ch
		},
	}, func(dir string) {
		if err := os.Mkdir(dir+"/farm", 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			mustSymlink(t, fmt.Sprintf("/t/%d", i), fmt.Sprintf("%s/farm/l%02d", dir, i))
		}
	})
	if got := len(e.readdir("farm")); got != 20 {
		t.Fatalf("readdir farm lists %d names, want 20", got)
	}
	ch.reset()
	clock.Advance(2 * cacheTTL)
	if got := len(e.readdir("farm")); got != 20 {
		t.Fatalf("readdir farm lists %d names, want 20", got)
	}
	if n := ch.got("readlinkAt"); n != 0 {
		t.Errorf("readlinkAt calls during listing = %d, want 0", n)
	}
}

func TestSymlinkHostShadowedByVirtualRecord(t *testing.T) {
	e := openHostLinkEnv(t, false, nil)
	// An absolute guest link stays virtual even in SymlinkHost mode.
	if err := e.symlink("s", "/v"); err != nil {
		t.Fatalf("symlink s: %v", err)
	}
	mustSymlink(t, "/h", e.host("s"))
	if got := guestReadlink(t, e, "s"); got != "/v" {
		t.Errorf("readlink s = %q, want /v", got)
	}
	if got := e.readdir("."); !reflect.DeepEqual(got, []string{"s"}) {
		t.Errorf("readdir . = %v, want [s]", got)
	}
}

// TestSymlinkHostPermHostCreatesVerbatim checks that PermHost with SymlinkHost
// creates every guest symbolic link on the host with its target unchanged and
// keeps host links native across renames, escaping relative links included.
func TestSymlinkHostPermHostCreatesVerbatim(t *testing.T) {
	e := openHostLinkEnvOpts(t, false, workspaceOptions{permMode: PermHost}, func(dir string) { linkFarm(t, dir) })

	for _, c := range []struct{ name, target string }{
		{"g_abs", hostLinkTarget},
		{"g_rel", "gvxhl_real/shots"},
		{"g_up", "../x"},
	} {
		if err := e.symlink(c.name, c.target); err != nil {
			t.Fatalf("symlink %s: %v", c.name, err)
		}
		if got := hostReadlink(t, e.host(c.name)); got != c.target {
			t.Errorf("host readlink %s = %q, want %q", c.name, got, c.target)
		}
		if got := guestReadlink(t, e, c.name); got != c.target {
			t.Errorf("readlink %s = %q, want %q", c.name, got, c.target)
		}
	}
	if got := e.readFile("g_abs/f"); string(got) != "payload" {
		t.Errorf("read g_abs/f = %q", got)
	}

	e.mustMkdir("d")
	if err := e.rename("farm/up", "d/up2"); err != nil {
		t.Fatalf("rename farm/up: %v", err)
	}
	if got := hostReadlink(t, e.host("d/up2")); got != "../../outside" {
		t.Errorf("host readlink d/up2 = %q", got)
	}
	if err := e.rename("farm", "farm2"); err != nil {
		t.Fatalf("rename farm: %v", err)
	}
	if got := hostReadlink(t, e.host("farm2/abs")); got != hostLinkTarget {
		t.Errorf("host readlink farm2/abs = %q", got)
	}
	if v := virtualSymlinks(t, e); len(v) != 0 {
		t.Errorf("VirtualSymlinks = %v, want none", v)
	}
}
