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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// noSpaceWriteClient rejects every Write with ENOSPC without transferring data.
type noSpaceWriteClient struct {
	*localRootClient
	statCalls atomic.Int32
}

func (c *noSpaceWriteClient) Stat(ctx goContext.Context, rel string) (Entry, error) {
	c.statCalls.Add(1)
	return c.localRootClient.Stat(ctx, rel)
}

func (*noSpaceWriteClient) Write(goContext.Context, string, int64, []byte) (int64, error) {
	return 0, linuxerr.ENOSPC
}

// partialWriteClient writes only the first limit bytes and returns a short count.
type partialWriteClient struct {
	*localRootClient
	limit int
}

func (c *partialWriteClient) Write(ctx goContext.Context, rel string, offset int64, data []byte) (int64, error) {
	if len(data) > c.limit {
		data = data[:c.limit]
	}
	return c.localRootClient.Write(ctx, rel, offset, data)
}

// TestAppendWriteErrorKeepsFileOffset verifies that a failing O_APPEND write
// that transfers zero bytes preserves the file offset, matching Linux vfs_write.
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

	ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("f")}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	const start = 3
	if off, err := fd.Seek(ctx, start, linux.SEEK_SET); err != nil || off != start {
		t.Fatalf("Seek(%d, SEEK_SET) = (%d, %v)", start, off, err)
	}

	// Zero-byte O_APPEND write must keep the file offset and issue no Stat RPC.
	statsBefore := client.statCalls.Load()
	n, err := fd.Write(ctx, usermem.BytesIOSequence(nil), vfs.WriteOptions{})
	if n != 0 || err != nil {
		t.Fatalf("empty Write = (%d, %v), want (0, nil)", n, err)
	}
	if got := client.statCalls.Load(); got != statsBefore {
		t.Fatalf("empty O_APPEND Write issued %d Stat RPCs, want 0", got-statsBefore)
	}
	if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != start {
		t.Fatalf("file offset after empty O_APPEND write = (%d, %v), want (%d, nil)", off, err, start)
	}

	// Failing non-empty O_APPEND write must also preserve the file offset.
	n, err = fd.Write(ctx, usermem.BytesIOSequence([]byte("tail")), vfs.WriteOptions{})
	if n != 0 || !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Fatalf("Write = (%d, %v), want (0, ENOSPC)", n, err)
	}
	if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != start {
		t.Fatalf("file offset after failed O_APPEND write = (%d, %v), want (%d, nil)", off, err, start)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "f")); err != nil || string(raw) != existing {
		t.Fatalf("host file = (%q, %v), want %q", raw, err, existing)
	}
}

// TestAppendPartialWriteAdvancesOffsetToAppendedEnd verifies that a partial
// O_APPEND write advances the file offset to existingSize + n.
func TestAppendPartialWriteAdvancesOffsetToAppendedEnd(t *testing.T) {
	const existing = "0123456789"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &partialWriteClient{localRootClient: &localRootClient{root: root}, limit: 2}
	t.Cleanup(func() { _ = client.Close() })

	ctx, vfsObj, rootVD := mountTestRPCFS(t, client, false)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("f")}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	if off, err := fd.Seek(ctx, 2, linux.SEEK_SET); err != nil || off != 2 {
		t.Fatalf("Seek(2) = (%d, %v)", off, err)
	}
	n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("abcd")), vfs.WriteOptions{})
	if n != 2 || err != nil {
		t.Fatalf("partial Write = (%d, %v), want (2, nil)", n, err)
	}
	wantOff := int64(len(existing)) + 2
	if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != wantOff {
		t.Fatalf("file offset after partial O_APPEND write = (%d, %v), want (%d, nil)", off, err, wantOff)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "f")); err != nil || string(raw) != existing+"ab" {
		t.Fatalf("host file = (%q, %v), want %q", raw, err, existing+"ab")
	}
}
