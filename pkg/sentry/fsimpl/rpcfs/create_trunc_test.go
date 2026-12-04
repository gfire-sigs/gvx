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
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// appendAfterCreateClient is a local peer on which a host writer appends to
// the file right after the truncating open of Create, before rpcfs stats it.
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

// TestOpenCreateTruncSendsNoSecondTruncate verifies the Create contract:
// Create applies O_TRUNC in its own open, so OpenAt never truncates again
// after its own Create. The peer reports a nonempty file, as when a host
// writer appends between the truncating open and the stat. Before the fix,
// rpcfs decided by size alone, sent a second Truncate, and discarded the host
// data.
func TestOpenCreateTruncSendsNoSecondTruncate(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &appendAfterCreateClient{localRootClient: &localRootClient{root: root}, dir: dir, hostData: "host"}
	t.Cleanup(func() { _ = client.Close() })

	ctx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs, rootD, err := NewFilesystem(ctx, &vfsObj, client, "host-dir", false)
	if err != nil {
		t.Fatal(err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
	fs.DecRef(ctx)
	rootVD := vfs.MakeVirtualDentry(mnt, rootD)
	t.Cleanup(func() { rootVD.DecRef(ctx) })

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("new.txt")}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_CREAT|O_TRUNC) = %v, want success", err)
	}
	fd.DecRef(ctx)
	if got := client.truncCalls.Load(); got != 0 {
		t.Fatalf("peer Truncate calls = %d, want 0 (Create applies O_TRUNC)", got)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "new.txt")); err != nil || string(b) != client.hostData {
		t.Fatalf("host file = (%q, %v), want %q", b, err, client.hostData)
	}
}
