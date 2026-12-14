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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestRPCFSCachedChild(t *testing.T) {
	dir, client, vfsObj, rootVD, ctx, creds := setupRPCFSMount(t, false)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	rootVFS := rootVD.Dentry()
	rootD := rootVFS.Impl().(*dentry)

	pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("/cached.txt")}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(cached.txt): %v", err)
	}
	defer fd.DecRef(ctx)

	// Create an uncached backing file directly on the host.
	if err := os.WriteFile(filepath.Join(dir, "uncached.txt"), []byte("host"), 0o644); err != nil {
		t.Fatalf("WriteFile uncached: %v", err)
	}

	// CachedChild must not issue any RPC calls.
	client.mu.Lock()
	client.beforeCall = func(_ goContext.Context, op string) error {
		t.Errorf("CachedChild issued unexpected RPC %q", op)
		return linuxerr.EIO
	}
	client.mu.Unlock()
	defer func() {
		client.mu.Lock()
		client.beforeCall = nil
		client.mu.Unlock()
	}()

	fs.mu.Lock()
	childD := rootD.children["cached.txt"]
	fs.mu.Unlock()
	if childD == nil {
		t.Fatal("cached.txt missing from root children")
	}

	// Hit returns the cached dentry and increments its reference count.
	refsBefore := childD.refs.Load()
	got := fs.CachedChild(rootVFS, "cached.txt")
	if got != &childD.vfsd {
		t.Fatalf("CachedChild(cached.txt) = %p, want %p", got, &childD.vfsd)
	}
	if refsAfter := childD.refs.Load(); refsAfter != refsBefore+1 {
		t.Fatalf("refs after CachedChild hit = %d, want %d", refsAfter, refsBefore+1)
	}
	got.DecRef(ctx)
	if refsDropped := childD.refs.Load(); refsDropped != refsBefore {
		t.Fatalf("refs after DecRef = %d, want %d", refsDropped, refsBefore)
	}

	// Misses, uncached host files, nil parent, and invalid names return nil.
	if got := fs.CachedChild(nil, "cached.txt"); got != nil {
		t.Fatalf("CachedChild(nil) = %p, want nil", got)
	}
	for _, name := range []string{"", ".", "..", "missing.txt", "uncached.txt"} {
		if got := fs.CachedChild(rootVFS, name); got != nil {
			got.DecRef(ctx)
			t.Fatalf("CachedChild(%q) = %p, want nil", name, got)
		}
	}

	// Zero-ref child must return nil without mutating the zero refcount.
	t.Run("zero_ref_child", func(t *testing.T) {
		orig := childD.refs.Swap(0)
		defer childD.refs.Store(orig)
		if got := fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			t.Fatalf("CachedChild on zero-ref child = %p, want nil", got)
		}
		if cur := childD.refs.Load(); cur != 0 {
			t.Fatalf("zero-ref child refs = %d, want 0", cur)
		}
	})

	// Dead child must return nil.
	t.Run("dead_child", func(t *testing.T) {
		fs.mu.Lock()
		fs.ancestryMu.Lock()
		childD.dead = true
		fs.ancestryMu.Unlock()
		fs.mu.Unlock()
		defer func() {
			fs.mu.Lock()
			fs.ancestryMu.Lock()
			childD.dead = false
			fs.ancestryMu.Unlock()
			fs.mu.Unlock()
		}()
		if got := fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			got.DecRef(ctx)
			t.Fatalf("CachedChild on dead child = %p, want nil", got)
		}
	})

	// Dead parent must return nil.
	t.Run("dead_parent", func(t *testing.T) {
		fs.mu.Lock()
		fs.ancestryMu.Lock()
		rootD.dead = true
		fs.ancestryMu.Unlock()
		fs.mu.Unlock()
		defer func() {
			fs.mu.Lock()
			fs.ancestryMu.Lock()
			rootD.dead = false
			fs.ancestryMu.Unlock()
			fs.mu.Unlock()
		}()
		if got := fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			got.DecRef(ctx)
			t.Fatalf("CachedChild on dead parent = %p, want nil", got)
		}
	})

	var impl vfs.FilesystemImpl = fs
	if got := impl.CachedChild(rootVFS, "cached.txt"); got == nil {
		t.Fatal("FilesystemImpl.CachedChild(cached.txt) = nil, want non-nil")
	} else {
		got.DecRef(ctx)
	}
}
