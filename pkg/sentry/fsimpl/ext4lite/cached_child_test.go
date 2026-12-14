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

package ext4lite

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestExt4liteCachedChild(t *testing.T) {
	e := newEnv(t)
	rootVFS := e.root.Dentry()
	rootD := rootVFS.Impl().(*dentry)

	e.writeFile("cached.txt", []byte("ext4lite"))
	fd := e.mustOpen("cached.txt", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)

	e.fs.mu.Lock()
	childD := rootD.children["cached.txt"]
	e.fs.mu.Unlock()
	if childD == nil {
		t.Fatal("cached.txt missing from root children")
	}

	// Hit returns the cached dentry and increments its reference count.
	refsBefore := childD.refs.Load()
	got := e.fs.CachedChild(rootVFS, "cached.txt")
	if got != &childD.vfsd {
		t.Fatalf("CachedChild(cached.txt) = %p, want %p", got, &childD.vfsd)
	}
	if refsAfter := childD.refs.Load(); refsAfter != refsBefore+1 {
		t.Fatalf("refs after CachedChild hit = %d, want %d", refsAfter, refsBefore+1)
	}
	got.DecRef(e.ctx)
	if refsDropped := childD.refs.Load(); refsDropped != refsBefore {
		t.Fatalf("refs after DecRef = %d, want %d", refsDropped, refsBefore)
	}

	// Misses, nil parent, and invalid names return nil.
	if got := e.fs.CachedChild(nil, "cached.txt"); got != nil {
		t.Fatalf("CachedChild(nil) = %p, want nil", got)
	}
	for _, name := range []string{"", ".", "..", "missing.txt"} {
		if got := e.fs.CachedChild(rootVFS, name); got != nil {
			got.DecRef(e.ctx)
			t.Fatalf("CachedChild(%q) = %p, want nil", name, got)
		}
	}

	// Zero-ref child must return nil without mutating the zero refcount.
	t.Run("zero_ref_child", func(t *testing.T) {
		orig := childD.refs.Swap(0)
		defer childD.refs.Store(orig)
		if got := e.fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			t.Fatalf("CachedChild on zero-ref child = %p, want nil", got)
		}
		if cur := childD.refs.Load(); cur != 0 {
			t.Fatalf("zero-ref child refs = %d, want 0", cur)
		}
	})

	// Dead child must return nil.
	t.Run("dead_child", func(t *testing.T) {
		e.fs.mu.Lock()
		childD.dead = true
		e.fs.mu.Unlock()
		defer func() {
			e.fs.mu.Lock()
			childD.dead = false
			e.fs.mu.Unlock()
		}()
		if got := e.fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			got.DecRef(e.ctx)
			t.Fatalf("CachedChild on dead child = %p, want nil", got)
		}
	})

	// Dead parent must return nil.
	t.Run("dead_parent", func(t *testing.T) {
		e.fs.mu.Lock()
		rootD.dead = true
		e.fs.mu.Unlock()
		defer func() {
			e.fs.mu.Lock()
			rootD.dead = false
			e.fs.mu.Unlock()
		}()
		if got := e.fs.CachedChild(rootVFS, "cached.txt"); got != nil {
			got.DecRef(e.ctx)
			t.Fatalf("CachedChild on dead parent = %p, want nil", got)
		}
	})

	var impl vfs.FilesystemImpl = e.fs
	if got := impl.CachedChild(rootVFS, "cached.txt"); got == nil {
		t.Fatal("FilesystemImpl.CachedChild(cached.txt) = nil, want non-nil")
	} else {
		got.DecRef(e.ctx)
	}
}
