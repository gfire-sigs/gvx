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

package rpcfs

import (
	goContext "context"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// appendAfterCreateClient simulates a host writer appending immediately after
// Create succeeds and before the peer reports the Entry size.
type appendAfterCreateClient struct {
	*localRootClient
	dir        string
	hostData   string
	truncCalls atomic.Int32
}

func (c *appendAfterCreateClient) Create(ctx goContext.Context, rel string, mode, flags uint32) (Entry, error) {
	e, err := c.localRootClient.Create(ctx, rel, mode, flags)
	if err != nil {
		return e, err
	}
	if err := os.WriteFile(filepath.Join(c.dir, rel), []byte(c.hostData), 0o644); err != nil {
		return Entry{}, err
	}
	e.Size = int64(len(c.hostData))
	return e, nil
}

func (c *appendAfterCreateClient) Truncate(ctx goContext.Context, rel string, size int64) error {
	c.truncCalls.Add(1)
	return c.localRootClient.Truncate(ctx, rel, size)
}

func mountTestRPCFS(t *testing.T, cli Client, readOnly bool) (gvcontext.Context, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	ctx := gvcontext.Background()
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs, rootD, err := NewFilesystem(ctx, &vfsObj, cli, "host-dir", readOnly)
	if err != nil {
		t.Fatal(err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
	fs.DecRef(ctx)
	rootVD := vfs.MakeVirtualDentry(mnt, rootD)
	t.Cleanup(func() { rootVD.DecRef(ctx) })
	return ctx, &vfsObj, rootVD
}

// TestOpenCreateTruncSendsNoSecondTruncate verifies that OpenAt never sends a
// trailing Truncate after its own exclusive Create, preserving data written by
// a host writer after the create open.
func TestOpenCreateTruncSendsNoSecondTruncate(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &appendAfterCreateClient{localRootClient: &localRootClient{root: root}, dir: dir, hostData: "host"}
	t.Cleanup(func() { _ = client.Close() })

	ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("new.txt")}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_CREAT|O_TRUNC) = %v, want success", err)
	}
	if !fd.IsCreated() {
		t.Errorf("fd.IsCreated() = false, want true for newly created file")
	}
	fd.DecRef(ctx)
	if got := client.truncCalls.Load(); got != 0 {
		t.Fatalf("peer Truncate calls = %d, want 0", got)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "new.txt")); err != nil || string(b) != client.hostData {
		t.Fatalf("host file = (%q, %v), want %q", b, err, client.hostData)
	}
}

// racingCreateClient simulates a host creating targetPath between the guest's
// initial Stat (ENOENT) and Create call.
type racingCreateClient struct {
	*localRootClient
	raceOnce   atomic.Bool
	onRace     func() error
	statMode   map[string]uint32
	truncCalls atomic.Int32
}

func (c *racingCreateClient) Stat(ctx goContext.Context, rel string) (Entry, error) {
	e, err := c.localRootClient.Stat(ctx, rel)
	if err != nil {
		return e, err
	}
	if m, ok := c.statMode[rel]; ok {
		e.Mode = m
		e.UID = 0
		e.GID = 0
	}
	return e, nil
}

func (c *racingCreateClient) Create(ctx goContext.Context, rel string, mode, flags uint32) (Entry, error) {
	if c.raceOnce.Swap(false) && c.onRace != nil {
		if err := c.onRace(); err != nil {
			return Entry{}, err
		}
	}
	return c.localRootClient.Create(ctx, rel, mode, flags)
}

func (c *racingCreateClient) Truncate(ctx goContext.Context, rel string, size int64) error {
	c.truncCalls.Add(1)
	return c.localRootClient.Truncate(ctx, rel, size)
}

// TestOpenCreateTruncRaceEnforcesPermissionsAndSymlinkNoFollow verifies that a
// non-exclusive O_CREAT|O_TRUNC racing against a concurrent file or symlink
// creation re-runs guest permission and symlink checks before truncating.
func TestOpenCreateTruncRaceEnforcesPermissionsAndSymlinkNoFollow(t *testing.T) {
	t.Run("unwritable root file rejected without truncate", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "sub"), 0o777); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		const secret = "root-secret"
		client := &racingCreateClient{
			localRootClient: &localRootClient{root: root},
			statMode: map[string]uint32{
				"sub":        linux.S_IFDIR | 0o777,
				"sub/secret": linux.S_IFREG | 0o600,
			},
			onRace: func() error {
				return os.WriteFile(filepath.Join(dir, "sub", "secret"), []byte(secret), 0o600)
			},
		}
		client.raceOnce.Store(true)
		t.Cleanup(func() { _ = client.Close() })

		ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
		nonRoot := auth.NewUserCredentials(1000, 1000, nil, nil, auth.NewRootUserNamespace())

		fd, err := vfsObj.OpenAt(ctx, nonRoot, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("sub/secret")}, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC,
			Mode:  0o644,
		})
		if fd != nil {
			fd.DecRef(ctx)
		}
		if client.raceOnce.Load() {
			t.Fatalf("Create was never reached; directory permission check blocked early")
		}
		if !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("OpenAt racing root 0600 file = %v, want EACCES", err)
		}
		if got := client.truncCalls.Load(); got != 0 {
			t.Fatalf("Truncate calls = %d, want 0", got)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "sub", "secret")); err != nil || string(b) != secret {
			t.Fatalf("host secret = (%q, %v), want intact %q", b, err, secret)
		}
	})

	t.Run("racing symlink under O_NOFOLLOW rejected without truncating target", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privilege on Windows")
		}
		dir := t.TempDir()
		const targetBody = "keep-target"
		if err := os.WriteFile(filepath.Join(dir, "target.txt"), []byte(targetBody), 0o644); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		client := &racingCreateClient{
			localRootClient: &localRootClient{root: root},
			onRace: func() error {
				return os.Symlink("target.txt", filepath.Join(dir, "link.txt"))
			},
		}
		client.raceOnce.Store(true)
		t.Cleanup(func() { _ = client.Close() })

		ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
		creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

		fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("link.txt")}, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC | linux.O_NOFOLLOW,
			Mode:  0o644,
		})
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.ELOOP, err) {
			t.Fatalf("OpenAt racing symlink with O_NOFOLLOW = %v, want ELOOP", err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "target.txt")); err != nil || string(b) != targetBody {
			t.Fatalf("symlink target = (%q, %v), want intact %q", b, err, targetBody)
		}
	})
}

// TestOpenTruncBoundaryCases verifies O_CREAT|O_EXCL|O_TRUNC on an existing
// file and O_WRONLY|O_TRUNC without O_CREAT.
func TestOpenTruncBoundaryCases(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "existing.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &appendAfterCreateClient{localRootClient: &localRootClient{root: root}, dir: dir}
	t.Cleanup(func() { _ = client.Close() })

	ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	// O_CREAT|O_EXCL|O_TRUNC must fail with EEXIST and preserve file contents.
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("existing.txt")}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL | linux.O_TRUNC,
		Mode:  0o644,
	})
	if fd != nil {
		fd.DecRef(ctx)
	}
	if !linuxerr.Equals(linuxerr.EEXIST, err) {
		t.Fatalf("OpenAt(O_CREAT|O_EXCL|O_TRUNC) = %v, want EEXIST", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "existing.txt")); err != nil || string(b) != "payload" {
		t.Fatalf("existing.txt after EEXIST = (%q, %v), want %q", b, err, "payload")
	}

	// O_WRONLY|O_TRUNC without O_CREAT must truncate the existing file once.
	fd, err = vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("existing.txt")}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_TRUNC,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_WRONLY|O_TRUNC) = %v, want nil", err)
	}
	fd.DecRef(ctx)
	if got := client.truncCalls.Load(); got != 1 {
		t.Fatalf("Truncate calls = %d, want 1", got)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "existing.txt")); err != nil || len(b) != 0 {
		t.Fatalf("existing.txt after O_TRUNC = (%q, %v), want empty", b, err)
	}
}
