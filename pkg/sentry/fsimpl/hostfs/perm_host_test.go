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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestPermHostValidation(t *testing.T) {
	dir := resolvedTempDir(t)
	metaDir := resolvedTempDir(t)
	singleFile := filepath.Join(dir, "single.txt")
	if err := os.WriteFile(singleFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenWorkspaceWithOptions(dir, OpenOptions{PermMode: "bogus"}); err == nil {
		t.Fatal("OpenWorkspaceWithOptions(PermMode=bogus) succeeded, want error")
	}
	if _, err := OpenWorkspaceWithOptions(dir, OpenOptions{PermMode: PermHost, MetaDir: metaDir}); err == nil {
		t.Fatal("OpenWorkspaceWithOptions(PermHost + MetaDir) succeeded, want error")
	}
	if _, err := OpenWorkspaceWithOptions(dir, OpenOptions{PermMode: PermHost, SymlinkMode: SymlinkVirtual}); err == nil {
		t.Fatal("OpenWorkspaceWithOptions(PermHost + SymlinkVirtual) succeeded, want error")
	}
	if _, err := OpenWorkspaceWithOptions(singleFile, OpenOptions{PermMode: PermHost}); err == nil {
		t.Fatal("OpenWorkspaceWithOptions(single-file + PermHost) succeeded, want error")
	}
	if _, err := openWorkspace(dir, false, workspaceOptions{permMode: PermHost, hostOS: "windows"}); err == nil {
		t.Fatal("openWorkspace(PermHost, hostOS=windows) succeeded, want error")
	}

	if runtime.GOOS == "windows" {
		if _, err := OpenWorkspaceWithOptions(dir, OpenOptions{PermMode: PermHost}); err == nil {
			t.Fatal("OpenWorkspaceWithOptions(PermHost) on Windows succeeded, want error")
		}
		return
	}

	ws, err := OpenWorkspaceWithOptions(dir, OpenOptions{PermMode: PermHost})
	if err != nil {
		t.Fatalf("OpenWorkspaceWithOptions(PermHost): %v", err)
	}
	defer func() { _ = ws.Close() }()
	if ws.PermMode() != PermHost {
		t.Fatalf("PermMode() = %q, want %q", ws.PermMode(), PermHost)
	}
	if !ws.IgnoreMeta() {
		t.Fatal("IgnoreMeta() = false, want true under PermHost")
	}
	if ws.SymlinkMode() != SymlinkContained {
		t.Fatalf("SymlinkMode() = %q, want %q under PermHost", ws.SymlinkMode(), SymlinkContained)
	}
}

func TestPermHostZeroWriteProbesAndNoMetaFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	// Pre-populate a plain file named .gvx_meta to confirm it stays visible and untouched.
	metaPath := filepath.Join(dir, MetaFileName)
	if err := os.WriteFile(metaPath, []byte("plain-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	ch := &countingHost{}
	ws, err := openWorkspace(dir, false, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
		wrapHost: func(b hostBackend) hostBackend {
			ch.hostBackend = b
			return ch
		},
	})
	if err != nil {
		t.Fatalf("openWorkspace(PermHost): %v", err)
	}
	for _, call := range []string{"open", "openChildAt", "unlink", "unlinkAt", "mkdir", "mkdirAt", "mkdirModeAt"} {
		if got := ch.got(call); got != 0 {
			t.Fatalf("openWorkspace(PermHost) made %d %s calls, want 0 write probes", got, call)
		}
	}

	e := mountEnv(t, ws, dir)
	t.Cleanup(func() {
		e.root.DecRef(e.ctx)
		if cerr := ws.Close(); cerr != nil {
			t.Errorf("Close: %v", cerr)
		}
	})

	// Existing .gvx_meta must remain visible as an ordinary file.
	if got := string(e.readFile(MetaFileName)); got != "plain-data" {
		t.Fatalf("ReadFile(%s) = %q, want plain-data", MetaFileName, got)
	}

	// Mutate files and directories, sync, and verify no .gvx_meta.lock appears
	// and existing .gvx_meta content is untouched.
	e.writeFile("a.txt", []byte("hello"))
	e.mustMkdir("sub")
	if err := e.setStat("a.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o664}); err != nil {
		t.Fatalf("setStat: %v", err)
	}
	if err := ws.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, MetaLockFileName)); !os.IsNotExist(err) {
		t.Fatalf("%s exists under PermHost (err=%v)", MetaLockFileName, err)
	}
	gotMeta, err := os.ReadFile(metaPath)
	if err != nil || string(gotMeta) != "plain-data" {
		t.Fatalf("host %s = (%q, %v), want untouched plain-data", MetaFileName, gotMeta, err)
	}
}

func TestPermHostModesSanitizationAndOwnership(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	// The host keeps S_ISGID on a directory only for a member of its group.
	// macOS gives a new directory the group of its parent. Without TMPDIR
	// the parent is /tmp, whose group is wheel on macOS.
	if err := os.Chown(dir, -1, os.Getegid()); err != nil {
		t.Fatalf("chown %s to the effective group: %v", dir, err)
	}
	ch := &countingHost{}
	e, _ := openEnvAt(t, dir, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
		wrapHost: func(b hostBackend) hostBackend {
			ch.hostBackend = b
			return ch
		},
	})

	// File creation honors group-writable modes (even if host umask is 0022) and
	// strips S_ISUID, S_ISGID, and sticky bits on regular files.
	for _, tc := range []struct {
		name string
		req  linux.FileMode
		want uint32
	}{
		{"group_rw", 0o664, 0o664},
		{"group_ro", 0o640, 0o640},
		{"exec_all", 0o755, 0o755},
		{"strip_suid", 0o4755, 0o755},
		{"strip_sgid", 0o2755, 0o755},
		{"strip_sticky", 0o1755, 0o755},
		{"strip_all_special", 0o7664, 0o664},
	} {
		fd, err := e.open(tc.name, linux.O_RDWR|linux.O_CREAT|linux.O_EXCL, tc.req)
		if err != nil {
			t.Fatalf("Open(%s, %#o): %v", tc.name, tc.req, err)
		}
		fd.DecRef(e.ctx)
		if got := hostUnixMode(t, e.host(tc.name)); got != tc.want {
			t.Errorf("host mode of %s (requested %#o) = %#o, want %#o", tc.name, tc.req, got, tc.want)
		}
		st := e.mustStat(tc.name)
		if got := uint32(st.Mode) & 0o7777; got != tc.want {
			t.Errorf("guest stat mode of %s = %#o, want %#o", tc.name, got, tc.want)
		}
		if uid, gid, ok := hostUnixOwner(t, e.host(tc.name)); ok {
			if st.UID != uid || st.GID != gid {
				t.Errorf("guest stat owner of %s = %d:%d, want host %d:%d", tc.name, st.UID, st.GID, uid, gid)
			}
		}
	}

	// Directory creation honors requested mode and sticky bit, chmod on a
	// directory strips S_ISUID while keeping S_ISGID, and child directories
	// inherit S_ISGID from setgid parent directories.
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop("shared_dir"), &vfs.MkdirOptions{Mode: 0o775}); err != nil {
		t.Fatalf("MkdirAt(shared_dir, 0775): %v", err)
	}
	if err := e.setStat("shared_dir", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o6775}); err != nil {
		t.Fatalf("chmod(shared_dir, 06775): %v", err)
	}
	if got := hostUnixMode(t, e.host("shared_dir")); got != 0o2775 {
		t.Errorf("host mode of shared_dir = %#o, want 02775 (S_ISUID stripped, S_ISGID kept)", got)
	}
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop("shared_dir/child"), &vfs.MkdirOptions{Mode: 0o775}); err != nil {
		t.Fatalf("MkdirAt(shared_dir/child, 0775): %v", err)
	}
	if got := hostUnixMode(t, e.host("shared_dir/child")); got != 0o2775 {
		t.Errorf("host mode of shared_dir/child = %#o, want inherited 02775", got)
	}
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop("sticky_dir"), &vfs.MkdirOptions{Mode: 0o1775}); err != nil {
		t.Fatalf("MkdirAt(sticky_dir, 01775): %v", err)
	}
	if got := hostUnixMode(t, e.host("sticky_dir")); got != 0o1775 {
		t.Errorf("host mode of sticky_dir = %#o, want 01775", got)
	}

	// Chmod on regular files strips SUID/SGID/sticky and works through 0000.
	if err := e.setStat("group_rw", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o6750}); err != nil {
		t.Fatalf("chmod(group_rw, 06750): %v", err)
	}
	if got := hostUnixMode(t, e.host("group_rw")); got != 0o750 {
		t.Errorf("host mode after chmod(06750) = %#o, want 0750", got)
	}
	if err := e.setStat("group_rw", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o000}); err != nil {
		t.Fatalf("chmod(group_rw, 0000): %v", err)
	}
	if got := hostUnixMode(t, e.host("group_rw")); got != 0o000 {
		t.Errorf("host mode after chmod(0000) = %#o, want 0000", got)
	}
	if err := e.setStat("group_rw", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o664}); err != nil {
		t.Fatalf("chmod(group_rw, 0664 from 0000): %v", err)
	}
	if got := hostUnixMode(t, e.host("group_rw")); got != 0o664 {
		t.Errorf("host mode after restore from 0000 = %#o, want 0664", got)
	}

	// ClearPrivs on a plain 0664 file (for example truncate(2)) must not issue
	// a redundant chmodAt call that would fail with EPERM on a colleague's
	// group-writable file.
	ch.reset()
	if err := e.vfsObj.SetStatAt(e.ctx, e.creds, e.pop("group_rw"), &vfs.SetStatOptions{
		Stat:       linux.Statx{Mask: linux.STATX_SIZE, Size: 0},
		ClearPrivs: true,
	}); err != nil {
		t.Fatalf("SetStatAt(truncate + ClearPrivs): %v", err)
	}
	if got := ch.got("chmodAt"); got != 0 {
		t.Errorf("truncate with ClearPrivs on 0664 file made %d chmodAt calls, want 0", got)
	}

	// Unlinked open file fchmod updates the open handle and fstat reflects it.
	ufd, err := e.open("unlinked_fchmod", linux.O_RDWR|linux.O_CREAT|linux.O_EXCL, 0o640)
	if err != nil {
		t.Fatalf("Open(unlinked_fchmod): %v", err)
	}
	defer ufd.DecRef(e.ctx)
	if err := e.unlink("unlinked_fchmod"); err != nil {
		t.Fatalf("Unlink(unlinked_fchmod): %v", err)
	}
	if err := ufd.SetStat(e.ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o4664},
	}); err != nil {
		t.Fatalf("unlinked fchmod: %v", err)
	}
	ust, err := ufd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("unlinked fstat: %v", err)
	}
	if got := uint32(ust.Mode) & 0o7777; got != 0o664 {
		t.Errorf("unlinked fstat mode = %#o, want 0664 (S_ISUID stripped)", got)
	}

	// O_TMPFILE stays 0600 on disk while unnamed and gains sanitized mode on LinkAt.
	tfd, err := e.open(".", tmpFlags|linux.O_RDWR, 0o4664)
	if err != nil {
		t.Fatalf("O_TMPFILE: %v", err)
	}
	defer tfd.DecRef(e.ctx)
	if err := e.linkFD(tfd, "linked_tmp"); err != nil {
		t.Fatalf("LinkAt(O_TMPFILE): %v", err)
	}
	if got := hostUnixMode(t, e.host("linked_tmp")); got != 0o664 {
		t.Errorf("linked O_TMPFILE host mode = %#o, want 0664", got)
	}

	// chgrp to a group the host user belongs to succeeds; chown to root fails
	// with EPERM when running as an unprivileged host user.
	groups, gerr := os.Getgroups()
	if gerr == nil && len(groups) > 0 {
		targetGID := uint32(groups[0])
		if len(groups) > 1 {
			_, curGID, _ := hostUnixOwner(t, e.host("group_rw"))
			for _, g := range groups {
				if uint32(g) != curGID {
					targetGID = uint32(g)
					break
				}
			}
		}
		if err := e.setStat("group_rw", linux.Statx{Mask: linux.STATX_GID, GID: targetGID}); err != nil {
			t.Fatalf("chgrp(group_rw, %d): %v", targetGID, err)
		}
		if _, gotGID, ok := hostUnixOwner(t, e.host("group_rw")); ok && gotGID != targetGID {
			t.Errorf("host GID after chgrp = %d, want %d", gotGID, targetGID)
		}
	}
	if os.Geteuid() != 0 {
		err := e.setStat("group_rw", linux.Statx{Mask: linux.STATX_UID, UID: 0})
		wantErrno(t, "unprivileged chown to uid 0", err, linuxerr.EPERM)
	}

	// Verify no .gvx_meta or .gvx_meta.lock was created.
	for _, meta := range []string{MetaFileName, MetaLockFileName} {
		if _, err := os.Lstat(filepath.Join(dir, meta)); !os.IsNotExist(err) {
			t.Errorf("host metadata file %s created under PermHost (err=%v)", meta, err)
		}
	}
}

func TestPermHostSymlinksSpecialNodesAndXattrs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	e, _ := openEnvAt(t, dir, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
	})

	e.writeFile("target.txt", []byte("ok"))
	e.mustMkdir("a")
	e.mustMkdir("a/b")
	e.writeFile("a/b/target.txt", []byte("deep-ok"))
	e.mustMkdir("deep")
	e.mustMkdir("deep/sub")

	// Contained relative symlink materializes directly on host.
	if err := e.vfsObj.SymlinkAt(e.ctx, e.creds, e.pop("good_link"), "target.txt"); err != nil {
		t.Fatalf("SymlinkAt(contained): %v", err)
	}
	if got, err := os.Readlink(e.host("good_link")); err != nil || got != "target.txt" {
		t.Fatalf("host Readlink(good_link) = (%q, %v), want (target.txt, nil)", got, err)
	}
	if err := e.vfsObj.SymlinkAt(e.ctx, e.creds, e.pop("deep/sub/climb"), "../../a/b/target.txt"); err != nil {
		t.Fatalf("SymlinkAt(contained climbing): %v", err)
	}

	// Escaping or absolute symlink fails with EACCES (never falls back to .gvx_meta).
	wantErrno(t, "absolute symlink under PermHost",
		e.vfsObj.SymlinkAt(e.ctx, e.creds, e.pop("abs_link"), "/etc/passwd"), linuxerr.EACCES)
	wantErrno(t, "escaping symlink under PermHost",
		e.vfsObj.SymlinkAt(e.ctx, e.creds, e.pop("esc_link"), "../outside"), linuxerr.EACCES)

	// Moving a host symlink to a shallower depth where it would escape fails
	// with EACCES (never demotes to .gvx_meta).
	wantErrno(t, "unsafe symlink rename under PermHost",
		e.rename("deep/sub/climb", "shallow_climb"), linuxerr.EACCES)
	if _, err := os.Lstat(e.host("deep/sub/climb")); err != nil {
		t.Fatalf("original symlink missing after rejected rename: %v", err)
	}

	// Special nodes (FIFO, socket) and RENAME_WHITEOUT fail with EOPNOTSUPP
	// without leaving placeholder files on disk.
	wantErrno(t, "mknod FIFO under PermHost",
		e.vfsObj.MknodAt(e.ctx, e.creds, e.pop("pipe"), &vfs.MknodOptions{Mode: linux.S_IFIFO | 0o644}),
		linuxerr.EOPNOTSUPP)
	if _, err := os.Lstat(e.host("pipe")); !os.IsNotExist(err) {
		t.Fatalf("FIFO placeholder leaked onto host (err=%v)", err)
	}
	wantErrno(t, "RENAME_WHITEOUT under PermHost",
		e.vfsObj.RenameAt(e.ctx, e.creds, e.pop("target.txt"), e.pop("moved.txt"), &vfs.RenameOptions{Flags: linux.RENAME_WHITEOUT}),
		linuxerr.EOPNOTSUPP)
	if _, err := os.Lstat(e.host("target.txt")); err != nil {
		t.Fatalf("target.txt missing after rejected RENAME_WHITEOUT: %v", err)
	}

	// Non-native xattr namespace returns EOPNOTSUPP rather than populating .gvx_meta.
	err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.pop("target.txt"), &vfs.SetXattrOptions{
		Name:  "security.test",
		Value: "v",
	})
	if !errors.Is(err, linuxerr.EOPNOTSUPP) {
		t.Errorf("SetXattrAt(security.test) = %v, want EOPNOTSUPP", err)
	}
	if runtime.GOOS == "darwin" {
		err := e.vfsObj.SetXattrAt(e.ctx, e.creds, e.pop("target.txt"), &vfs.SetXattrOptions{
			Name:  "user.test",
			Value: "v",
		})
		if !errors.Is(err, linuxerr.EOPNOTSUPP) {
			t.Errorf("darwin SetXattrAt(user.test) = %v, want EOPNOTSUPP", err)
		}
	}
}

func TestPermHostFchmodOnHostUnlinkedAndReplacedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	e, _ := openEnvAt(t, dir, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
	})

	// Case 1: host unlinks the file while guest holds an open FD.
	fd1, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("unlinked.txt"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0o640,
	})
	if err != nil {
		t.Fatalf("OpenAt(unlinked.txt): %v", err)
	}
	defer fd1.DecRef(e.ctx)
	if err := os.Remove(e.host("unlinked.txt")); err != nil {
		t.Fatalf("host Remove(unlinked.txt): %v", err)
	}
	if err := fd1.SetStat(e.ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o604},
	}); err != nil {
		t.Fatalf("fchmod on host-unlinked FD: %v", err)
	}
	st1, err := fd1.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("Stat on host-unlinked FD: %v", err)
	}
	if got := uint32(st1.Mode) & 0o7777; got != 0o604 {
		t.Errorf("host-unlinked FD mode = %#o, want 0604", got)
	}

	// Case 2: host replaces the file with a directory while guest holds an open FD.
	fd2, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("replaced.txt"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0o640,
	})
	if err != nil {
		t.Fatalf("OpenAt(replaced.txt): %v", err)
	}
	defer fd2.DecRef(e.ctx)
	if err := os.Remove(e.host("replaced.txt")); err != nil {
		t.Fatalf("host Remove(replaced.txt): %v", err)
	}
	if err := os.Mkdir(e.host("replaced.txt"), 0o700); err != nil {
		t.Fatalf("host Mkdir(replaced.txt): %v", err)
	}
	if err := fd2.SetStat(e.ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644},
	}); err != nil {
		t.Fatalf("fchmod on host-replaced FD: %v", err)
	}
	st2, err := fd2.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("Stat on host-replaced FD: %v", err)
	}
	if got := uint32(st2.Mode) & 0o7777; got != 0o644 {
		t.Errorf("host-replaced FD mode = %#o, want 0644", got)
	}
	if got := hostUnixMode(t, e.host("replaced.txt")); got != 0o700 {
		t.Errorf("replacement directory mode = %#o, want untouched 0700", got)
	}
}

func TestPermHostTmpfileStatAndFchmodBeforeLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	e, _ := openEnvAt(t, dir, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
	})

	// Linkable O_TMPFILE: fstat reports requested mode while ~gvx~tmp.* stays 0600 on disk.
	tfd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("."), &vfs.OpenOptions{
		Flags: tmpFlags | linux.O_RDWR,
		Mode:  0o664,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_TMPFILE): %v", err)
	}
	defer tfd.DecRef(e.ctx)

	st, err := tfd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("Stat(O_TMPFILE): %v", err)
	}
	if got := uint32(st.Mode) & 0o7777; got != 0o664 {
		t.Errorf("O_TMPFILE initial fstat mode = %#o, want 0664", got)
	}
	checkTmpDiskMode := func(label string) {
		t.Helper()
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatalf("ReadDir(%s): %v", label, rerr)
		}
		found := false
		for _, ent := range entries {
			if len(ent.Name()) >= len(ephemeralTmpPrefix) && ent.Name()[:len(ephemeralTmpPrefix)] == ephemeralTmpPrefix {
				found = true
				if got := hostUnixMode(t, filepath.Join(dir, ent.Name())); got != 0o600 {
					t.Errorf("%s: staging file %s mode = %#o, want 0600", label, ent.Name(), got)
				}
			}
		}
		if !found {
			t.Fatalf("%s: expected staging %s* file on disk", label, ephemeralTmpPrefix)
		}
	}
	checkTmpDiskMode("before fchmod")

	// fchmod before LinkAt updates guest fstat while keeping staging file at 0600 on disk.
	if err := tfd.SetStat(e.ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640},
	}); err != nil {
		t.Fatalf("SetStat(O_TMPFILE, 0640): %v", err)
	}
	st, err = tfd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("Stat(O_TMPFILE after fchmod): %v", err)
	}
	if got := uint32(st.Mode) & 0o7777; got != 0o640 {
		t.Errorf("O_TMPFILE fstat after fchmod = %#o, want 0640", got)
	}
	checkTmpDiskMode("after fchmod")

	// LinkAt publishes the fchmod'd mode to the host entry.
	if err := e.linkFD(tfd, "linked_after_fchmod.txt"); err != nil {
		t.Fatalf("LinkAt(linked_after_fchmod.txt): %v", err)
	}
	if got := hostUnixMode(t, e.host("linked_after_fchmod.txt")); got != 0o640 {
		t.Errorf("host mode of linked_after_fchmod.txt = %#o, want 0640", got)
	}

	// Anonymous unlinked O_TMPFILE|O_EXCL applies sanitized mode immediately.
	exclFD, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("."), &vfs.OpenOptions{
		Flags: tmpFlags | linux.O_EXCL | linux.O_RDWR,
		Mode:  0o4644,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_TMPFILE|O_EXCL): %v", err)
	}
	defer exclFD.DecRef(e.ctx)
	exclSt, err := exclFD.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("Stat(O_TMPFILE|O_EXCL): %v", err)
	}
	if got := uint32(exclSt.Mode) & 0o7777; got != 0o644 {
		t.Errorf("O_TMPFILE|O_EXCL fstat mode = %#o, want 0644 (SUID stripped)", got)
	}

	// Restrictive mkdir mode (0111) succeeds via pinned directory FD.
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop("exec_only_dir"), &vfs.MkdirOptions{Mode: 0o111}); err != nil {
		t.Fatalf("MkdirAt(exec_only_dir, 0111): %v", err)
	}
	defer func() { _ = os.Chmod(e.host("exec_only_dir"), 0o755) }()
	if got := hostUnixMode(t, e.host("exec_only_dir")); got != 0o111 {
		t.Errorf("host mode of exec_only_dir = %#o, want 0111", got)
	}
}

func TestPermHostConcurrentFchmodAndStatAt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	e, _ := openEnvAt(t, dir, workspaceOptions{
		coalesce: defaultCoalesceWindow,
		permMode: PermHost,
	})

	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("race.txt"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0o644,
	})
	if err != nil {
		t.Fatalf("OpenAt(race.txt): %v", err)
	}
	defer fd.DecRef(e.ctx)

	const iters = 100
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range iters {
			mode := uint16(0o640)
			if i%2 == 0 {
				mode = 0o644
			}
			if err := fd.SetStat(e.ctx, vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: mode},
			}); err != nil {
				t.Errorf("SetStat(%#o): %v", mode, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range iters {
			if _, err := e.vfsObj.StatAt(e.ctx, e.creds, e.pop("race.txt"), &vfs.StatOptions{
				Mask: linux.STATX_MODE,
			}); err != nil {
				t.Errorf("StatAt(race.txt): %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range iters {
			if _, err := fd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE}); err != nil {
				t.Errorf("fd.Stat(race.txt): %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
