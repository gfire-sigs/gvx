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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestIgnoreMetaValidation(t *testing.T) {
	dir := resolvedTempDir(t)
	metaDir := resolvedTempDir(t)

	if ws, err := OpenWorkspaceWithOptions(dir, OpenOptions{ReadOnly: false, IgnoreMeta: true}); err == nil {
		_ = ws.Close()
		t.Fatal("OpenWorkspaceWithOptions(ReadOnly: false, IgnoreMeta: true) succeeded, want error")
	}
	if ws, err := OpenWorkspaceWithOptions(dir, OpenOptions{ReadOnly: true, IgnoreMeta: true, MetaDir: metaDir}); err == nil {
		_ = ws.Close()
		t.Fatal("OpenWorkspaceWithOptions(IgnoreMeta: true, MetaDir: non-empty) succeeded, want error")
	}
}

func TestIgnoreMetaSkipsHidingLockingAndPolling(t *testing.T) {
	dir := resolvedTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Plant an invalid .gvx_meta and a .gvx_meta.lock to prove IgnoreMeta never
	// parses, locks, hides, or polls metadata files.
	if err := os.WriteFile(filepath.Join(dir, MetaFileName), []byte("not-a-gvx-journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, MetaLockFileName), []byte("lock-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := OpenWorkspaceWithOptions(dir, OpenOptions{ReadOnly: true, IgnoreMeta: true})
	if err != nil {
		t.Fatalf("OpenWorkspaceWithOptions(IgnoreMeta): %v", err)
	}
	defer func() {
		if err := ws.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	if !ws.IgnoreMeta() {
		t.Fatal("ws.IgnoreMeta() = false, want true")
	}
	if ws.metaLock.Load() != nil {
		t.Fatal("ws.metaLock != nil under IgnoreMeta, want nil")
	}

	entries, err := ws.listDir(".")
	if err != nil {
		t.Fatalf("listDir(.): %v", err)
	}
	var names []string
	for _, e := range entries.entries {
		names = append(names, e.name)
	}
	for _, want := range []string{"hello.txt", MetaFileName, MetaLockFileName} {
		if !slices.Contains(names, want) {
			t.Errorf("listDir(.) = %v, want %q visible under IgnoreMeta", names, want)
		}
	}
	raw, err := ws.ReadFile(MetaFileName)
	if err != nil || string(raw) != "not-a-gvx-journal" {
		t.Fatalf("ReadFile(%s) = (%q, %v), want raw host file", MetaFileName, raw, err)
	}

	// maybeRefreshMeta must be a no-op and never open or poll .gvx_meta.lock.
	ws.maybeRefreshMeta(true)
	if ws.metaLock.Load() != nil {
		t.Fatal("maybeRefreshMeta opened .gvx_meta.lock under IgnoreMeta")
	}
}

type readDirCountingHost struct {
	hostBackend
	readDirs int
}

func (h *readDirCountingHost) readDir(rel string) ([]hostDirEntry, error) {
	h.readDirs++
	return h.hostBackend.readDir(rel)
}

func (h *readDirCountingHost) readDirAt(dir hostDirHandle) ([]hostDirEntry, error) {
	h.readDirs++
	return h.hostBackend.readDirAt(dir)
}

func TestDirLinksSkippedWhenStatxNlinkUnset(t *testing.T) {
	dir := resolvedTempDir(t)
	if err := os.Mkdir(filepath.Join(dir, "sub1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub2"), 0o755); err != nil {
		t.Fatal(err)
	}

	var counter *readDirCountingHost
	ws, err := openWorkspace(dir, true, workspaceOptions{
		coalesce:      defaultCoalesceWindow,
		countDirLinks: true,
		ignoreMeta:    true,
		wrapHost: func(h hostBackend) hostBackend {
			counter = &readDirCountingHost{hostBackend: h}
			return counter
		},
	})
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	defer func() { _ = ws.Close() }()

	e := mountEnv(t, ws, dir)
	defer e.root.DecRef(e.ctx)
	before := counter.readDirs

	// StatAt without STATX_NLINK must skip dirLinks readdir and clear STATX_NLINK.
	st, err := e.vfsObj.StatAt(e.ctx, e.creds, e.pop("."), &vfs.StatOptions{Mask: linux.STATX_MODE | linux.STATX_TYPE})
	if err != nil {
		t.Fatalf("StatAt(.): %v", err)
	}
	if counter.readDirs != before {
		t.Fatalf("StatAt without STATX_NLINK ran %d readDir calls, want 0", counter.readDirs-before)
	}
	if st.Mask&linux.STATX_NLINK != 0 {
		t.Fatalf("StatAt without STATX_NLINK kept STATX_NLINK in Mask (%#x)", st.Mask)
	}

	// Open directory FD Stat without STATX_NLINK must also skip dirLinks readdir.
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("."), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("OpenAt(.): %v", err)
	}
	defer fd.DecRef(e.ctx)

	stFD, err := fd.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("dirFD.Stat without STATX_NLINK: %v", err)
	}
	if counter.readDirs != before {
		t.Fatalf("dirFD.Stat without STATX_NLINK ran %d readDir calls, want 0", counter.readDirs-before)
	}
	if stFD.Mask&linux.STATX_NLINK != 0 {
		t.Fatalf("dirFD.Stat without STATX_NLINK kept STATX_NLINK in Mask (%#x)", stFD.Mask)
	}

	// Requesting STATX_NLINK computes 2 + 2 subdirectories = 4.
	stNlink, err := e.vfsObj.StatAt(e.ctx, e.creds, e.pop("."), &vfs.StatOptions{Mask: linux.STATX_NLINK})
	if err != nil {
		t.Fatalf("StatAt(. with STATX_NLINK): %v", err)
	}
	if stNlink.Mask&linux.STATX_NLINK == 0 || stNlink.Nlink != 4 {
		t.Fatalf("StatAt with STATX_NLINK = (mask=%#x, nlink=%d), want STATX_NLINK set and nlink=4", stNlink.Mask, stNlink.Nlink)
	}
	if counter.readDirs <= before {
		t.Fatalf("StatAt with STATX_NLINK ran 0 readDir calls, want >= 1")
	}
}
