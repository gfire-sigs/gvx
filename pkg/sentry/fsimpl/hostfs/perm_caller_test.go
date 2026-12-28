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
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestPermCallerSharesWithAnyUser uses a directory of the host user as two
// guest users do, one of them without privileges.
func TestPermCallerSharesWithAnyUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermCaller is unsupported on Windows")
	}
	dir := resolvedTempDir(t)
	e, _ := openEnvAt(t, dir, workspaceOptions{coalesce: defaultCoalesceWindow, permMode: PermCaller})
	if got := e.ws.PermMode(); got != PermCaller {
		t.Fatalf("PermMode() = %q, want %q", got, PermCaller)
	}
	if err := os.WriteFile(e.host("config"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.host("sealed"), []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	hostUID, hostGID, _ := hostUnixOwner(t, e.host("config"))

	root := e.creds
	user := auth.NewUserCredentials(65532, 65532, nil, nil, root.UserNamespace)
	for _, tc := range []struct {
		name  string
		creds *auth.Credentials
	}{{"root", root}, {"user", user}} {
		uid := uint32(tc.creds.EffectiveKUID)
		stat, err := e.vfsObj.StatAt(e.ctx, tc.creds, e.pop("config"), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil || stat.UID != uid {
			t.Errorf("%s: StatAt = uid %d, %v, want its own %d", tc.name, stat.UID, err, uid)
		}
		fd, err := e.vfsObj.OpenAt(e.ctx, tc.creds, e.pop("config"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("%s: OpenAt for writing: %v", tc.name, err)
		}
		fd.DecRef(e.ctx)
		created := "made-by-" + tc.name
		fd, err = e.vfsObj.OpenAt(e.ctx, tc.creds, e.pop(created), &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_CREAT, Mode: 0o755})
		if err != nil {
			t.Fatalf("%s: create: %v", tc.name, err)
		}
		fd.DecRef(e.ctx)
		if got := hostUnixMode(t, e.host(created)); got != 0o755 {
			t.Errorf("%s: host mode of a new file = %#o, want 0755", tc.name, got)
		}
		if err := e.vfsObj.SetStatAt(e.ctx, tc.creds, e.pop("config"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}}); err != nil {
			t.Errorf("%s: chmod: %v", tc.name, err)
		}
	}
	// The owner bits still count.
	if fd, err := e.vfsObj.OpenAt(e.ctx, user, e.pop("sealed"), &vfs.OpenOptions{Flags: linux.O_RDWR}); err == nil {
		fd.DecRef(e.ctx)
		t.Error("an unprivileged user opened a read-only file for writing")
	}
	// An entrypoint that gives its data directory away, as those of databases do.
	if err := e.vfsObj.SetStatAt(e.ctx, root, e.pop("config"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: 999, GID: 999}}); err != nil {
		t.Errorf("chown by root: %v", err)
	}
	if err := e.vfsObj.SetStatAt(e.ctx, user, e.pop("config"), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_UID, UID: 0}}); err == nil {
		t.Error("an unprivileged user gave a file to root")
	}
	if uid, gid, _ := hostUnixOwner(t, e.host("config")); uid != hostUID || gid != hostGID {
		t.Errorf("the host owner is now %d:%d, want %d:%d", uid, gid, hostUID, hostGID)
	}
	if err := e.vfsObj.UnlinkAt(e.ctx, user, e.pop("made-by-root")); err != nil {
		t.Errorf("unlink: %v", err)
	}
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 3 {
		t.Errorf("host directory = %v, %v, want 3 files and no metadata", names, err)
	}
}
