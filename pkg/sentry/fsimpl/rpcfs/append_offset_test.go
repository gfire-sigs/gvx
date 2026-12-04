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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// noSpaceWriteClient is a local peer whose Write applies nothing and fails
// with ENOSPC.
type noSpaceWriteClient struct {
	*localRootClient
}

func (*noSpaceWriteClient) Write(goContext.Context, string, int64, []byte) (int64, error) {
	return 0, linuxerr.ENOSPC
}

// TestAppendWriteErrorKeepsFileOffset verifies that an O_APPEND write at the
// current position that fails with zero bytes keeps the file offset, as Linux
// vfs_write does. Before the fix, rpcfs moved the offset to the end of the
// file that it read for the append, although it wrote nothing.
func TestAppendWriteErrorKeepsFileOffset(t *testing.T) {
	const existing = "0123456789"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &noSpaceWriteClient{localRootClient: &localRootClient{root: root}}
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

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("f")}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	const start = 3
	if off, err := fd.Seek(ctx, start, linux.SEEK_SET); err != nil || off != start {
		t.Fatalf("Seek(%d, SEEK_SET) = (%d, %v)", start, off, err)
	}

	n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("tail")), vfs.WriteOptions{})
	if n != 0 || !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Fatalf("Write = (%d, %v), want (0, ENOSPC)", n, err)
	}
	if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != start {
		t.Fatalf("file offset after a failed O_APPEND write = (%d, %v), want (%d, nil)", off, err, start)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "f")); err != nil || string(raw) != existing {
		t.Fatalf("host file = (%q, %v), want %q", raw, err, existing)
	}
}
