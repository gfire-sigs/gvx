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

package kernel

import (
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func setupRemoveCondEnv(t *testing.T) (context.Context, *FDTable, *vfs.FileDescription, *vfs.FileDescription) {
	t.Helper()
	k := &Kernel{}
	k.MaxFDLimit.Store(MaxFdLimit)
	ctx := k.SupervisorContext()

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	fdt := k.NewFDTable()
	t.Cleanup(func() { fdt.DecRef(ctx) })

	protectedFile, err := vfsObj.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD(protected): %v", err)
	}
	t.Cleanup(func() { protectedFile.DecRef(ctx) })

	normalFile, err := vfsObj.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD(normal): %v", err)
	}
	t.Cleanup(func() { normalFile.DecRef(ctx) })
	return ctx, fdt, protectedFile, normalFile
}

func TestFDTableRemoveCond(t *testing.T) {
	ctx, fdt, protectedFile, normalFile := setupRemoveCondEnv(t)
	allowNonProtected := func(file *vfs.FileDescription) bool {
		return file != protectedFile
	}

	t.Run("MissingAndProtected", func(t *testing.T) {
		if got, ok := fdt.RemoveCond(ctx, -1, allowNonProtected); ok || got != nil {
			t.Fatalf("RemoveCond(-1) = (%v, %v), want (nil, false)", got, ok)
		}
		if got, ok := fdt.RemoveCond(ctx, 7, allowNonProtected); ok || got != nil {
			t.Fatalf("RemoveCond(missing) = (%v, %v), want (nil, false)", got, ok)
		}
		pfd, err := fdt.NewFD(ctx, 0, protectedFile, FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(protected): %v", err)
		}
		if got, ok := fdt.RemoveCond(ctx, pfd, allowNonProtected); ok || got != nil {
			t.Fatalf("RemoveCond(protected) = (%v, %v), want (nil, false)", got, ok)
		}
		stillThere, _ := fdt.Get(pfd)
		if stillThere != protectedFile {
			t.Fatalf("Get(pfd) after rejected RemoveCond = %v, want %v", stillThere, protectedFile)
		}
		stillThere.DecRef(ctx)
	})

	t.Run("AcceptedAndNilAllow", func(t *testing.T) {
		nilFD, err := fdt.NewFD(ctx, 0, normalFile, FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(nil-allow): %v", err)
		}
		got, ok := fdt.RemoveCond(ctx, nilFD, nil)
		if !ok || got != normalFile {
			t.Fatalf("RemoveCond(nil allow) = (%v, %v), want (%v, true)", got, ok, normalFile)
		}
		got.DecRef(ctx)

		nfd, err := fdt.NewFD(ctx, 0, normalFile, FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(normal): %v", err)
		}
		removed, ok := fdt.RemoveCond(ctx, nfd, allowNonProtected)
		if !ok || removed != normalFile {
			t.Fatalf("RemoveCond(normal) = (%v, %v), want (%v, true)", removed, ok, normalFile)
		}
		removed.DecRef(ctx)
		if after, _ := fdt.Get(nfd); after != nil {
			after.DecRef(ctx)
			t.Fatalf("Get(nfd) after accepted RemoveCond = %v, want nil", after)
		}
	})

	t.Run("ConcurrentSwap", func(t *testing.T) {
		const raceFD int32 = 42
		started := make(chan struct{})
		var stop atomic.Bool
		var wg sync.WaitGroup
		wg.Go(func() {
			close(started)
			for i := 0; !stop.Load(); i++ {
				f := normalFile
				if i%2 == 0 {
					f = protectedFile
				}
				if old, err := fdt.NewFDAt(ctx, raceFD, f, FDFlags{}); err == nil && old != nil {
					old.DecRef(ctx)
				}
			}
		})
		<-started
		for range 2000 {
			got, ok := fdt.RemoveCond(ctx, raceFD, allowNonProtected)
			if !ok {
				continue
			}
			got.DecRef(ctx)
			if got == protectedFile {
				stop.Store(true)
				wg.Wait()
				t.Fatal("RemoveCond removed protectedFile during concurrent NewFDAt swap")
			}
		}
		stop.Store(true)
		wg.Wait()
	})
}
