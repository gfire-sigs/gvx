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

package overlay

import (
	"bytes"
	goContext "context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
)

type testUniqueIDProvider struct {
	next atomic.Uint64
}

func (p *testUniqueIDProvider) UniqueID() uint64 {
	return p.next.Add(1)
}

func newSavableOverlayContext(t *testing.T, mf *pgalloc.MemoryFile, creds *auth.Credentials) (gvcontext.Context, goContext.Context) {
	t.Helper()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	uidProvider := &testUniqueIDProvider{}
	values := map[any]any{
		pgalloc.CtxMemoryFile:              mf,
		ktime.CtxRealtimeClock:             clock,
		auth.CtxCredentials:                creds,
		uniqueid.CtxGlobalUniqueID:         uint64(1),
		uniqueid.CtxGlobalUniqueIDProvider: uidProvider,
		uniqueid.CtxInotifyCookie:          uint32(1),
	}
	gvCtx := gvcontext.WithValues(gvcontext.Background(), values)
	goCtx := goContext.Background()
	for k, v := range values {
		goCtx = goContext.WithValue(goCtx, k, v)
	}
	return gvCtx, goCtx
}

func newSavableMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	const name = "overlay-state-test"
	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), name), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	mf.MarkSavable()
	t.Cleanup(mf.Destroy)
	return mf
}

func mountDisconnectedRoot(t *testing.T, ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, fsName string, opts *vfs.MountOptions) vfs.VirtualDentry {
	t.Helper()
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", fsName, opts)
	if err != nil {
		t.Fatalf("MountDisconnected(%s): %v", fsName, err)
	}
	vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
	vd.IncRef()
	t.Cleanup(func() { mnt.DecRef(ctx) })
	return vd
}

func TestOverlaySaveLoadPreservesDirDevAndDrainsUnusedCache(t *testing.T) {
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx, goCtx := newSavableOverlayContext(t, mf, creds)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer lowerRoot.DecRef(ctx)
	upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer upperRoot.DecRef(ctx)

	for _, dir := range []string{"dir", "dir/sub"} {
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
			Root:  lowerRoot,
			Start: lowerRoot,
			Path:  fspath.Parse(dir),
		}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			t.Fatalf("MkdirAt(%s): %v", dir, err)
		}
	}
	lowerFD, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir/sub/note.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(dir/sub/note.txt): %v", err)
	}
	lowerFD.DecRef(ctx)

	const (
		wantMajor = uint32(254)
		wantMinor = uint32(7)
	)
	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:   upperRef,
				LowerRoots:  []vfs.VirtualDentry{lowerRef},
				DirDevMajor: wantMajor,
				DirDevMinor: wantMinor,
			},
		},
	})
	if err != nil {
		lowerRef.DecRef(ctx)
		upperRef.DecRef(ctx)
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	defer ovlMnt.DecRef(ctx)

	ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
	ovlRoot.IncRef()
	defer ovlRoot.DecRef(ctx)
	ovlFS := ovlMnt.Filesystem().Impl().(*filesystem)

	// Resolve a deep path and drop the leaf reference so intermediate directories
	// and the leaf populate fs.unused.
	vd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("dir/sub/note.txt"),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir/sub/note.txt): %v", err)
	}
	vd.DecRef(ctx)

	ovlFS.unused.mu.Lock()
	cachedBefore := ovlFS.unused.len
	ovlFS.unused.mu.Unlock()
	if cachedBefore == 0 {
		t.Fatal("expected unused dentry cache to hold entries after lookup")
	}

	assertDirDev := func(v *vfs.VirtualFilesystem, root vfs.VirtualDentry, rel string) {
		t.Helper()
		st, err := v.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse(rel),
		}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("StatAt(%q): %v", rel, err)
		}
		if st.DevMajor != wantMajor || st.DevMinor != wantMinor {
			t.Errorf("StatAt(%q) st_dev = %d:%d, want %d:%d", rel, st.DevMajor, st.DevMinor, wantMajor, wantMinor)
		}
	}
	for _, p := range []string{"", "dir", "dir/sub"} {
		assertDirDev(&vfsObj, ovlRoot, p)
	}

	// PrepareSave drains zero-reference cached dentries and latches the cache
	// closed until BeforeResume so save does not re-populate fs.unused.
	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave (first): %v", err)
	}
	ovlFS.unused.mu.Lock()
	cachedAfterDrain := ovlFS.unused.len
	cacheClosed := ovlFS.unused.closed
	ovlFS.unused.mu.Unlock()
	if cachedAfterDrain != 0 || !cacheClosed {
		t.Fatalf("after PrepareSave: unused.len=%d closed=%t, want len=0 closed=true", cachedAfterDrain, cacheClosed)
	}
	// A lookup and DecRef during save must destroy the dentry instead of caching it.
	assertDirDev(&vfsObj, ovlRoot, "dir/sub")
	ovlFS.unused.mu.Lock()
	cachedDuringSave := ovlFS.unused.len
	ovlFS.unused.mu.Unlock()
	if cachedDuringSave != 0 {
		t.Fatalf("unused.len after post-PrepareSave lookup = %d, want 0 while latched closed", cachedDuringSave)
	}

	vfsObj.BeforeResume(ctx)
	ovlFS.unused.mu.Lock()
	closedAfterResume := ovlFS.unused.closed
	ovlFS.unused.mu.Unlock()
	if closedAfterResume {
		t.Fatal("expected BeforeResume to reopen unused dentry cache")
	}
	assertDirDev(&vfsObj, ovlRoot, "dir/sub")
	ovlFS.unused.mu.Lock()
	recached := ovlFS.unused.len
	ovlFS.unused.mu.Unlock()
	if recached == 0 {
		t.Fatal("expected lookup after BeforeResume to populate unused cache again")
	}

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave (second): %v", err)
	}

	var buf bytes.Buffer
	if _, err := state.Save(goCtx, &buf, &ovlMnt); err != nil {
		t.Fatalf("state.Save(ovlMnt): %v", err)
	}

	var restoredMnt *vfs.Mount
	if _, err := state.Load(goCtx, bytes.NewReader(buf.Bytes()), &restoredMnt); err != nil {
		t.Fatalf("state.Load(ovlMnt): %v", err)
	}
	restoredVFS := restoredMnt.Filesystem().VirtualFilesystem()
	if err := restoredVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	restoredRoot := vfs.MakeVirtualDentry(restoredMnt, restoredMnt.Root())
	restoredRoot.IncRef()
	defer func() {
		restoredRoot.DecRef(ctx)
		restoredMnt.DecRef(ctx)
		restoredVFS.Release(ctx)
	}()

	for _, p := range []string{"", "dir", "dir/sub"} {
		assertDirDev(restoredVFS, restoredRoot, p)
	}
	if err := restoredVFS.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  restoredRoot,
		Start: restoredRoot,
		Path:  fspath.Parse("dir/created_after_restore"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt after restore: %v", err)
	}
	assertDirDev(restoredVFS, restoredRoot, "dir/created_after_restore")
}

func TestOverlayPrepareSavePreservesZeroRefWatchedDentry(t *testing.T) {
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx, goCtx := newSavableOverlayContext(t, mf, creds)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer lowerRoot.DecRef(ctx)
	upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer upperRoot.DecRef(ctx)

	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}
	lowerFD, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir/watched.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(dir/watched.txt): %v", err)
	}
	lowerFD.DecRef(ctx)

	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upperRef,
				LowerRoots: []vfs.VirtualDentry{lowerRef},
			},
		},
	})
	if err != nil {
		lowerRef.DecRef(ctx)
		upperRef.DecRef(ctx)
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	defer ovlMnt.DecRef(ctx)

	ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
	ovlRoot.IncRef()
	defer ovlRoot.DecRef(ctx)
	ovlFS := ovlMnt.Filesystem().Impl().(*filesystem)

	// Step 1: Lookup and drop reference so dir/watched.txt enters fs.unused with refs == 0.
	vd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("dir/watched.txt"),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir/watched.txt): %v", err)
	}
	vd.DecRef(ctx)

	// Step 2: Attach an inotify watch to dir/watched.txt and drop the temporary lookup ref.
	ifd, err := vfs.NewInotifyFD(ctx, &vfsObj, linux.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	defer ifd.DecRef(ctx)
	inotifyImpl := ifd.Impl().(*vfs.Inotify)

	vd2, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("dir/watched.txt"),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir/watched.txt) for watch: %v", err)
	}
	wd, err := inotifyImpl.AddWatch(vd2.Dentry(), linux.IN_MODIFY|linux.IN_DELETE_SELF)
	if err != nil {
		t.Fatalf("AddWatch(dir/watched.txt): %v", err)
	}
	vd2.DecRef(ctx)

	ovlFS.unused.mu.Lock()
	unusedAfterWatch := ovlFS.unused.len
	ovlFS.unused.mu.Unlock()
	if unusedAfterWatch != 0 {
		t.Fatalf("unused.len after watching leaf = %d, want 0", unusedAfterWatch)
	}

	// Step 3: Run PrepareSave and verify no spurious IN_DELETE_SELF or IN_IGNORED events were queued.
	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	const readableMask = 1 // waiter.EventIn
	if got := inotifyImpl.Readiness(readableMask); got != 0 {
		t.Fatalf("inotify Readiness after PrepareSave = %v, want 0 (no spurious deletion events)", got)
	}

	// Step 4: Save and restore the mount together with the Inotify FD, then modify dir/watched.txt.
	var buf bytes.Buffer
	origGraph := &[2]any{ovlMnt, ifd}
	if _, err := state.Save(goCtx, &buf, origGraph); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	vfsObj.BeforeResume(ctx)

	var restoredGraph [2]any
	if _, err := state.Load(goCtx, bytes.NewReader(buf.Bytes()), &restoredGraph); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restoredMnt := restoredGraph[0].(*vfs.Mount)
	restoredIFD := restoredGraph[1].(*vfs.FileDescription)
	restoredInotify := restoredIFD.Impl().(*vfs.Inotify)
	restoredVFS := restoredMnt.Filesystem().VirtualFilesystem()
	if err := restoredVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	restoredRoot := vfs.MakeVirtualDentry(restoredMnt, restoredMnt.Root())
	restoredRoot.IncRef()
	defer func() {
		restoredRoot.DecRef(ctx)
		restoredIFD.DecRef(ctx)
		restoredMnt.DecRef(ctx)
		restoredVFS.Release(ctx)
	}()

	if got := restoredInotify.Readiness(readableMask); got != 0 {
		t.Fatalf("restoredInotify Readiness before modification = %v, want 0", got)
	}

	// Truncating dir/watched.txt via OpenAt(O_TRUNC) triggers InotifyWithParent(IN_MODIFY).
	wfd, err := restoredVFS.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  restoredRoot,
		Start: restoredRoot,
		Path:  fspath.Parse("dir/watched.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_TRUNC})
	if err != nil {
		t.Fatalf("OpenAt(dir/watched.txt, O_TRUNC) after restore: %v", err)
	}
	wfd.DecRef(ctx)

	if got := restoredInotify.Readiness(readableMask); got == 0 {
		t.Fatalf("restoredInotify Readiness after O_TRUNC = 0, want readable IN_MODIFY event for wd=%d", wd)
	}
}

func TestOverlaySaveLoadPreservesNoxattrState(t *testing.T) {
	tests := []struct {
		name                string
		data                string
		upperRootUID        uint32
		upperRootMode       uint16
		wantPureRenameEXDEV bool
	}{
		{
			name:                "UserXattrStickyRootInconclusive",
			data:                "userxattr",
			upperRootUID:        0,
			upperRootMode:       0o1777,
			wantPureRenameEXDEV: false,
		},
		{
			name:                "NoUserXattrNonInconclusive",
			data:                "",
			upperRootUID:        1000,
			upperRootMode:       0o755,
			wantPureRenameEXDEV: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mf := newSavableMemoryFile(t)
			rootNS := auth.NewRootUserNamespace()
			rootCreds := auth.NewRootCredentials(rootNS)
			unprivCreds := auth.NewUserCredentials(1000, 1000, nil, nil, rootNS)
			ctx, goCtx := newSavableOverlayContext(t, mf, rootCreds)

			var vfsObj vfs.VirtualFilesystem
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VirtualFilesystem.Init: %v", err)
			}
			t.Cleanup(func() { vfsObj.Release(ctx) })
			vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

			lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
			defer lowerRoot.DecRef(ctx)
			upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
			defer upperRoot.DecRef(ctx)

			if err := vfsObj.SetStatAt(ctx, rootCreds, &vfs.PathOperation{Root: lowerRoot, Start: lowerRoot}, &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
					UID:  1000,
					GID:  1000,
					Mode: 0o755,
				},
			}); err != nil {
				t.Fatalf("SetStatAt(lower root): %v", err)
			}
			for _, dir := range []string{"lower_dir", "merged_parent"} {
				if err := vfsObj.MkdirAt(ctx, rootCreds, &vfs.PathOperation{
					Root:  lowerRoot,
					Start: lowerRoot,
					Path:  fspath.Parse(dir),
				}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
					t.Fatalf("MkdirAt(%s): %v", dir, err)
				}
				if err := vfsObj.SetStatAt(ctx, rootCreds, &vfs.PathOperation{
					Root:  lowerRoot,
					Start: lowerRoot,
					Path:  fspath.Parse(dir),
				}, &vfs.SetStatOptions{
					Stat: linux.Statx{
						Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
						UID:  1000,
						GID:  1000,
						Mode: 0o755,
					},
				}); err != nil {
					t.Fatalf("SetStatAt(%s): %v", dir, err)
				}
			}

			if err := vfsObj.SetStatAt(ctx, rootCreds, &vfs.PathOperation{Root: upperRoot, Start: upperRoot}, &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
					UID:  tc.upperRootUID,
					GID:  tc.upperRootUID,
					Mode: tc.upperRootMode,
				},
			}); err != nil {
				t.Fatalf("SetStatAt(upper root): %v", err)
			}

			lowerRef := lowerRoot
			lowerRef.IncRef()
			upperRef := upperRoot
			upperRef.IncRef()
			ovlMnt, err := vfsObj.MountDisconnected(ctx, unprivCreds, "", Name, &vfs.MountOptions{
				GetFilesystemOptions: vfs.GetFilesystemOptions{
					Data: tc.data,
					InternalData: FilesystemOptions{
						UpperRoot:  upperRef,
						LowerRoots: []vfs.VirtualDentry{lowerRef},
					},
				},
			})
			if err != nil {
				lowerRef.DecRef(ctx)
				upperRef.DecRef(ctx)
				t.Fatalf("MountDisconnected(overlay, %q): %v", tc.data, err)
			}
			defer ovlMnt.DecRef(ctx)

			if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
				t.Fatalf("PrepareSave: %v", err)
			}
			var buf bytes.Buffer
			if _, err := state.Save(goCtx, &buf, &ovlMnt); err != nil {
				t.Fatalf("state.Save(ovlMnt): %v", err)
			}
			vfsObj.BeforeResume(ctx)

			var restoredMnt *vfs.Mount
			if _, err := state.Load(goCtx, bytes.NewReader(buf.Bytes()), &restoredMnt); err != nil {
				t.Fatalf("state.Load(ovlMnt): %v", err)
			}
			restoredVFS := restoredMnt.Filesystem().VirtualFilesystem()
			if err := restoredVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
				t.Fatalf("CompleteRestore: %v", err)
			}
			restoredFS := restoredMnt.Filesystem()
			restoredFS.IncRef()
			restoredRootD := restoredMnt.Root()
			restoredRootD.IncRef()
			restoredMntns := restoredVFS.NewMountNamespaceFrom(ctx, unprivCreds, restoredFS, restoredRootD, &vfs.MountOptions{}, nil, false)
			restoredCtx := vfs.WithMountNamespace(ctx, restoredMntns)
			restoredRoot := restoredMntns.Root(restoredCtx)
			defer func() {
				restoredRoot.DecRef(restoredCtx)
				restoredMntns.DecRef(restoredCtx)
				restoredMnt.DecRef(ctx)
				restoredVFS.Release(ctx)
			}()

			pop := func(p string) *vfs.PathOperation {
				return &vfs.PathOperation{Root: restoredRoot, Start: restoredRoot, Path: fspath.Parse(p)}
			}

			// Merged directory rename fails with EXDEV when noxattr persisted.
			if err := restoredVFS.RenameAt(restoredCtx, unprivCreds, pop("lower_dir"), pop("lower_dir_moved"), &vfs.RenameOptions{}); !linuxerr.Equals(linuxerr.EXDEV, err) {
				t.Fatalf("post-restore RenameAt(lower_dir) = %v, want EXDEV", err)
			}

			// Pure-upper directory rename into a merged parent probes checkSetOpaque
			// only when noxattrInconclusive persisted.
			if err := restoredVFS.MkdirAt(restoredCtx, unprivCreds, pop("pure_upper"), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("post-restore MkdirAt(pure_upper): %v", err)
			}
			gotPureErr := restoredVFS.RenameAt(restoredCtx, unprivCreds, pop("pure_upper"), pop("merged_parent/pure_upper_moved"), &vfs.RenameOptions{})
			if !tc.wantPureRenameEXDEV {
				if gotPureErr != nil {
					t.Fatalf("post-restore RenameAt(pure_upper -> merged_parent) = %v, want nil", gotPureErr)
				}
			} else if !linuxerr.Equals(linuxerr.EXDEV, gotPureErr) {
				t.Fatalf("post-restore RenameAt(pure_upper -> merged_parent) = %v, want EXDEV", gotPureErr)
			}
		})
	}
}

type atomicIDContext struct {
	gvcontext.Context
	next *atomic.Uint64
}

func (c atomicIDContext) Value(key any) any {
	if key == uniqueid.CtxGlobalUniqueID {
		return c.next.Add(1)
	}
	return c.Context.Value(key)
}

func TestOverlayUnusedCacheEvictionAndConcurrentWatchRemoval(t *testing.T) {
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	baseCtx, _ := newSavableOverlayContext(t, mf, creds)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	defer vfsObj.Release(baseCtx)
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, baseCtx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer lowerRoot.DecRef(baseCtx)
	upperRoot := mountDisconnectedRoot(t, baseCtx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer upperRoot.DecRef(baseCtx)

	if err := vfsObj.MkdirAt(baseCtx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("sub"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(lower sub): %v", err)
	}
	if err := vfsObj.MkdirAt(baseCtx, creds, &vfs.PathOperation{
		Root:  upperRoot,
		Start: upperRoot,
		Path:  fspath.Parse("sub"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(upper sub): %v", err)
	}
	const (
		totalFiles  = 64
		hotWatched  = 20
		unlinkCount = 16
	)
	for i := range totalFiles {
		name := fmt.Sprintf("sub/f%03d.txt", i)
		fd, err := vfsObj.OpenAt(baseCtx, creds, &vfs.PathOperation{
			Root:  lowerRoot,
			Start: lowerRoot,
			Path:  fspath.Parse(name),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		fd.DecRef(baseCtx)
	}
	for i := range unlinkCount {
		name := fmt.Sprintf("sub/u%02d.txt", i)
		fd, err := vfsObj.OpenAt(baseCtx, creds, &vfs.PathOperation{
			Root:  upperRoot,
			Start: upperRoot,
			Path:  fspath.Parse(name),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		fd.DecRef(baseCtx)
	}

	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upperRef,
				LowerRoots: []vfs.VirtualDentry{lowerRef},
			},
		},
	}, nil)
	if err != nil {
		lowerRef.DecRef(baseCtx)
		upperRef.DecRef(baseCtx)
		t.Fatalf("NewMountNamespace: %v", err)
	}
	ctx := atomicIDContext{
		Context: vfs.WithMountNamespace(baseCtx, mntns),
		next:    new(atomic.Uint64),
	}
	root := mntns.Root(ctx)
	ovFS := root.Mount().Filesystem().Impl().(*filesystem)
	ovFS.unused.mu.Lock()
	ovFS.unused.maxLen = 16
	ovFS.unused.mu.Unlock()

	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	var failed atomic.Bool
	reportErr := func(err error) {
		if failed.CompareAndSwap(false, true) {
			errCh <- err
		}
	}

	// 4 lookup/open workers driving tryCacheUnused, batch eviction, and revivals.
	for w := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 120 {
				idx := (id*17 + iter) % totalFiles
				name := fmt.Sprintf("sub/f%03d.txt", idx)
				if _, err := vfsObj.StatAt(ctx, creds, pop(name), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
					reportErr(fmt.Errorf("StatAt(%s): %w", name, err))
					return
				}
				fd, err := vfsObj.OpenAt(ctx, creds, pop(name), &vfs.OpenOptions{Flags: linux.O_RDONLY})
				if err != nil {
					reportErr(fmt.Errorf("OpenAt(%s): %w", name, err))
					return
				}
				fd.DecRef(ctx)
				// Also probe scratch files being unlinked concurrently.
				uName := fmt.Sprintf("sub/u%02d.txt", iter%unlinkCount)
				_, _ = vfsObj.StatAt(ctx, creds, pop(uName), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			}
		}(w)
	}

	// 4 watch workers racing GetDentryAt/AddWatch/DecRef against RmWatch and
	// Inotify.Release on the same hot files so DecRef(0) races watch removal.
	for w := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 60 {
				inFD, err := vfs.NewInotifyFD(ctx, &vfsObj, linux.O_NONBLOCK)
				if err != nil {
					reportErr(fmt.Errorf("NewInotifyFD: %w", err))
					return
				}
				ino := inFD.Impl().(*vfs.Inotify)
				idx := (id*5 + iter) % hotWatched
				name := fmt.Sprintf("sub/f%03d.txt", idx)
				vd, err := vfsObj.GetDentryAt(ctx, creds, pop(name), &vfs.GetDentryOptions{})
				if err != nil {
					inFD.DecRef(ctx)
					reportErr(fmt.Errorf("GetDentryAt(%s): %w", name, err))
					return
				}
				wd, err := ino.AddWatch(vd.Dentry(), linux.IN_ATTRIB|linux.IN_DELETE_SELF)
				if err != nil {
					vd.DecRef(ctx)
					inFD.DecRef(ctx)
					reportErr(fmt.Errorf("AddWatch(%s): %w", name, err))
					return
				}
				// Drop dentry ref while watched, then remove watch via RmWatch on
				// even iterations or Inotify.Release on odd iterations.
				vd.DecRef(ctx)
				if iter%2 == 0 {
					if err := ino.RmWatch(ctx, wd); err != nil {
						inFD.DecRef(ctx)
						reportErr(fmt.Errorf("RmWatch(%s): %w", name, err))
						return
					}
				}
				inFD.DecRef(ctx)
			}
		}(w)
	}

	// Unlink worker deleting scratch files while readers probe them.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range unlinkCount {
			name := fmt.Sprintf("sub/u%02d.txt", i)
			if err := vfsObj.UnlinkAt(ctx, creds, pop(name)); err != nil {
				reportErr(fmt.Errorf("UnlinkAt(%s): %w", name, err))
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Cache length must stay bounded after concurrent eviction.
	ovFS.unused.mu.Lock()
	cachedLen := ovFS.unused.len
	ovFS.unused.mu.Unlock()
	if cachedLen > 16 {
		t.Fatalf("fs.unused.len = %d, want <= 16", cachedLen)
	}

	// PrepareSave must drain every zero-ref unwatched dentry with zero orphans
	// left behind in parent.children.
	if err := ovFS.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	ovFS.unused.mu.Lock()
	postSaveLen := ovFS.unused.len
	ovFS.unused.mu.Unlock()
	if postSaveLen != 0 {
		t.Fatalf("fs.unused.len after PrepareSave = %d, want 0", postSaveLen)
	}

	rootD := root.Dentry().Impl().(*dentry)
	ovFS.renameMu.NestedRLock(ovFS.renameLockIndex())
	rootD.dirMu.NestedLock(rootD.dirLockIndex(dirLockD1))
	if len(rootD.children) != 0 {
		names := make([]string, 0, len(rootD.children))
		for k, child := range rootD.children {
			names = append(names, fmt.Sprintf("%s(refs=%d,watches=%d)", k, child.refs.Load(), child.watches.Size()))
		}
		rootD.dirMu.NestedUnlock(rootD.dirLockIndex(dirLockD1))
		ovFS.renameMu.NestedRUnlock(ovFS.renameLockIndex())
		t.Fatalf("orphaned dentries left under overlay root after PrepareSave: %v", names)
	}
	rootD.dirMu.NestedUnlock(rootD.dirLockIndex(dirLockD1))
	ovFS.renameMu.NestedRUnlock(ovFS.renameLockIndex())

	// Unmounting the mount namespace must drop all overlay references cleanly
	// down to root.refs == -1 (zero leaked dentries).
	root.DecRef(ctx)
	mntns.DecRef(ctx)
	if got := rootD.refs.Load(); got != -1 {
		t.Fatalf("overlay root refs after unmount = %d, want -1 (leaked dentry)", got)
	}
}

// TestOverlayConcurrentRWMutexLookupAndMutation stresses shared dirMu.RLock
// lookups (StatAt, OpenAt, AccessAt, GetDentryAt, ReadlinkAt) concurrently
// against exclusive writers (copy-up, create, unlink, rename, mkdir, rmdir)
// under both -race and -tags lockdep.
func TestOverlayConcurrentRWMutexLookupAndMutation(t *testing.T) {
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx, _ := newSavableOverlayContext(t, mf, creds)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer lowerRoot.DecRef(ctx)
	upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	defer upperRoot.DecRef(ctx)

	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir/sub"),
	}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(dir/sub): %v", err)
	}
	const fileCount = 24
	for i := range fileCount {
		name := fmt.Sprintf("dir/sub/f%02d.txt", i)
		fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root:  lowerRoot,
			Start: lowerRoot,
			Path:  fspath.Parse(name),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		fd.DecRef(ctx)
	}
	if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("dir/link"),
	}, "sub/f00.txt"); err != nil {
		t.Fatalf("SymlinkAt: %v", err)
	}

	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upperRef,
				LowerRoots: []vfs.VirtualDentry{lowerRef},
			},
		},
	}, nil)
	if err != nil {
		lowerRef.DecRef(ctx)
		upperRef.DecRef(ctx)
		t.Fatalf("NewMountNamespace(overlay): %v", err)
	}
	ctx = vfs.WithMountNamespace(ctx, mntns)
	root := mntns.Root(ctx)
	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}

	errCh := make(chan error, 32)
	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	var wg sync.WaitGroup
	// Concurrent readers exercising stepReadLocked across lower, symlink, and mutated upper paths.
	for r := range 6 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 120 {
				name := fmt.Sprintf("dir/sub/f%02d.txt", (id+iter)%fileCount)
				if _, err := vfsObj.StatAt(ctx, creds, pop(name), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
					reportErr(fmt.Errorf("StatAt(%s): %w", name, err))
					return
				}
				if err := vfsObj.AccessAt(ctx, creds, vfs.MayRead, pop(name)); err != nil {
					reportErr(fmt.Errorf("AccessAt(%s): %w", name, err))
					return
				}
				if fd, err := vfsObj.OpenAt(ctx, creds, pop(name), &vfs.OpenOptions{Flags: linux.O_RDONLY}); err != nil {
					reportErr(fmt.Errorf("OpenAt(%s): %w", name, err))
					return
				} else {
					fd.DecRef(ctx)
				}
				if vd, err := vfsObj.GetDentryAt(ctx, creds, pop(name), &vfs.GetDentryOptions{}); err != nil {
					reportErr(fmt.Errorf("GetDentryAt(%s): %w", name, err))
					return
				} else {
					vd.DecRef(ctx)
				}
				if _, err := vfsObj.ReadlinkAt(ctx, creds, pop("dir/link")); err != nil {
					reportErr(fmt.Errorf("ReadlinkAt: %w", err))
					return
				}
				followPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("dir/link"), FollowFinalSymlink: true}
				if _, err := vfsObj.StatAt(ctx, creds, followPop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
					reportErr(fmt.Errorf("StatAt(dir/link follow): %w", err))
					return
				}
				// Probe dynamic scratch files that writers create, rename, and unlink.
				dyn := fmt.Sprintf("dir/sub/dyn%d.txt", iter%4)
				if fd, err := vfsObj.OpenAt(ctx, creds, pop(dyn), &vfs.OpenOptions{Flags: linux.O_RDONLY}); err == nil {
					fd.DecRef(ctx)
				}
			}
		}(r)
	}

	// Concurrent writers taking exclusive dirMu and renameMu (create, copy-up, rename, unlink).
	for w := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 60 {
				src := fmt.Sprintf("dir/sub/dyn%d.txt", id*2)
				dst := fmt.Sprintf("dir/sub/dyn%d.txt", id*2+1)
				fd, err := vfsObj.OpenAt(ctx, creds, pop(src), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC, Mode: 0o644})
				if err != nil {
					reportErr(fmt.Errorf("OpenAt(create %s): %w", src, err))
					return
				}
				fd.DecRef(ctx)
				if err := vfsObj.RenameAt(ctx, creds, pop(src), pop(dst), &vfs.RenameOptions{}); err != nil {
					reportErr(fmt.Errorf("RenameAt(%s, %s): %w", src, dst, err))
					return
				}
				if err := vfsObj.UnlinkAt(ctx, creds, pop(dst)); err != nil {
					reportErr(fmt.Errorf("UnlinkAt(%s): %w", dst, err))
					return
				}
				subDir := fmt.Sprintf("dir/sub/d%d", id)
				if err := vfsObj.MkdirAt(ctx, creds, pop(subDir), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
					reportErr(fmt.Errorf("MkdirAt(%s): %w", subDir, err))
					return
				}
				if err := vfsObj.RmdirAt(ctx, creds, pop(subDir)); err != nil {
					reportErr(fmt.Errorf("RmdirAt(%s): %w", subDir, err))
					return
				}
				// Also trigger copy-up on a shared lower file under concurrent readers.
				cu := fmt.Sprintf("dir/sub/f%02d.txt", (id*7+iter)%fileCount)
				if fd, err := vfsObj.OpenAt(ctx, creds, pop(cu), &vfs.OpenOptions{Flags: linux.O_RDWR}); err != nil {
					reportErr(fmt.Errorf("OpenAt(copyup %s): %w", cu, err))
					return
				} else {
					fd.DecRef(ctx)
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	rootD := root.Dentry().Impl().(*dentry)
	root.DecRef(ctx)
	mntns.DecRef(ctx)
	if got := rootD.refs.Load(); got != -1 {
		t.Fatalf("overlay root refs after unmount = %d, want -1", got)
	}
}

type countingImmutableFSType struct {
	statCalls *atomic.Int64
	aclCalls  *atomic.Int64
}

func (countingImmutableFSType) Name() string { return "counting-immutable" }

func (countingImmutableFSType) Release(gvcontext.Context) {}

func (t countingImmutableFSType) GetFilesystem(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	innerFS, innerRoot, err := (tmpfs.FilesystemType{}).GetFilesystem(ctx, vfsObj, creds, source, opts)
	if err != nil {
		return nil, nil, err
	}
	wrap := &countingImmutableFS{
		FilesystemImpl: innerFS.Impl(),
		innerFS:        innerFS,
		statCalls:      t.statCalls,
		aclCalls:       t.aclCalls,
	}
	wrap.vfsfs.Init(vfsObj, t, wrap)
	return &wrap.vfsfs, innerRoot, nil
}

type countingImmutableFS struct {
	vfs.FilesystemImpl
	vfsfs     vfs.Filesystem
	innerFS   *vfs.Filesystem
	statCalls *atomic.Int64
	aclCalls  *atomic.Int64
}

func (c *countingImmutableFS) NoPosixACL() bool        { return true }
func (c *countingImmutableFS) ImmutableReadOnly() bool { return true }

func (c *countingImmutableFS) Release(ctx gvcontext.Context) {
	c.innerFS.DecRef(ctx)
}

func (c *countingImmutableFS) StatAt(ctx gvcontext.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	c.statCalls.Add(1)
	st, err := c.FilesystemImpl.StatAt(ctx, rp, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	// Match filesystems such as EROFS that do not populate STATX_BTIME unless
	// explicitly requested, so tests exercise the unmasked-bit fallback path.
	if opts.Mask&linux.STATX_BTIME == 0 {
		st.Mask &^= linux.STATX_BTIME
	}
	return st, nil
}

func (c *countingImmutableFS) GetPosixACLAt(ctx gvcontext.Context, rp *vfs.ResolvingPath, aclType vfs.ACLType) (*vfs.PosixACL, error) {
	c.aclCalls.Add(1)
	return c.FilesystemImpl.GetPosixACLAt(ctx, rp, aclType)
}

func TestOverlayImmutableLowerFastPathsAndSaveRestoreFallback(t *testing.T) {
	t.Run("skips_acl_caches_lower_stat_and_falls_back_on_unmasked_bits", func(t *testing.T) {
		mf := newSavableMemoryFile(t)
		creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
		ctx, _ := newSavableOverlayContext(t, mf, creds)

		var vfsObj vfs.VirtualFilesystem
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("VirtualFilesystem.Init: %v", err)
		}
		t.Cleanup(func() { vfsObj.Release(ctx) })

		var statCalls, aclCalls atomic.Int64
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType("counting-immutable", countingImmutableFSType{
			statCalls: &statCalls,
			aclCalls:  &aclCalls,
		}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, "counting-immutable", &vfs.MountOptions{})
		defer lowerRoot.DecRef(ctx)
		upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
		defer upperRoot.DecRef(ctx)

		// Populate one regular file on the lower tmpfs before mounting overlay.
		if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{
			Root:  lowerRoot,
			Start: lowerRoot,
			Path:  fspath.Parse("hello.txt"),
		}, &vfs.MknodOptions{Mode: linux.S_IFREG | 0o644}); err != nil {
			t.Fatalf("MknodAt lower hello.txt: %v", err)
		}

		// Mount overlay over counting-immutable lower with a tmpfs upper.
		lowerMnt := lowerRoot.Mount()
		lowerRoot.IncRef()
		upperRoot.IncRef()
		ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: FilesystemOptions{
					UpperRoot:  upperRoot,
					LowerRoots: []vfs.VirtualDentry{vfs.MakeVirtualDentry(lowerMnt, lowerRoot.Dentry())},
				},
			},
		})
		if err != nil {
			lowerRoot.DecRef(ctx)
			upperRoot.DecRef(ctx)
			t.Fatalf("MountDisconnected(overlay): %v", err)
		}
		t.Cleanup(func() { ovlMnt.DecRef(ctx) })
		ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())

		statCalls.Store(0)
		aclCalls.Store(0)
		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot, Path: fspath.Parse(p)}
		}

		// Cold StatAt triggers 1 lower StatAt (in lookupLocked) and 0 GetPosixACLAt calls.
		st1, err := vfsObj.StatAt(ctx, creds, pop("hello.txt"), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("cold StatAt: %v", err)
		}
		if got := aclCalls.Load(); got != 0 {
			t.Fatalf("GetPosixACLAt calls on NoPosixACL lower = %d, want 0", got)
		}
		if got := statCalls.Load(); got != 1 {
			t.Fatalf("lower StatAt calls after cold lookup+stat = %d, want 1", got)
		}

		// Repeated StatAt(STATX_BASIC_STATS) must hit cached lowerStat with 0 extra lower calls.
		for range 5 {
			st, err := vfsObj.StatAt(ctx, creds, pop("hello.txt"), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("warm StatAt: %v", err)
			}
			if st != st1 {
				t.Fatalf("warm StatAt mismatch: got=%+v want=%+v", st, st1)
			}
		}
		if got := statCalls.Load(); got != 1 {
			t.Fatalf("lower StatAt calls after 5 warm StatAt calls = %d, want 1", got)
		}

		// Requesting a mask bit absent from lowerStat.Mask (STATX_BTIME) must
		// fall back to calling StatAt on the lower layer.
		if _, err := vfsObj.StatAt(ctx, creds, pop("hello.txt"), &vfs.StatOptions{
			Mask: linux.STATX_BASIC_STATS | linux.STATX_BTIME,
		}); err != nil {
			t.Fatalf("StatAt(STATX_BTIME): %v", err)
		}
		if got := statCalls.Load(); got != 2 {
			t.Fatalf("lower StatAt calls after STATX_BTIME miss = %d, want 2", got)
		}
	})

	t.Run("save_restore_clears_nosave_lowerStat_and_falls_back_cleanly", func(t *testing.T) {
		mf := newSavableMemoryFile(t)
		creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
		ctx, goCtx := newSavableOverlayContext(t, mf, creds)

		var vfsObj vfs.VirtualFilesystem
		if err := vfsObj.Init(ctx); err != nil {
			t.Fatalf("VirtualFilesystem.Init: %v", err)
		}
		t.Cleanup(func() { vfsObj.Release(ctx) })
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		lowerRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
		defer lowerRoot.DecRef(ctx)
		upperRoot := mountDisconnectedRoot(t, ctx, &vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
		defer upperRoot.DecRef(ctx)

		if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{
			Root:  lowerRoot,
			Start: lowerRoot,
			Path:  fspath.Parse("kept.txt"),
		}, &vfs.MknodOptions{Mode: linux.S_IFREG | 0o640}); err != nil {
			t.Fatalf("MknodAt lower kept.txt: %v", err)
		}

		lowerRoot.IncRef()
		upperRoot.IncRef()
		ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: FilesystemOptions{
					UpperRoot:  upperRoot,
					LowerRoots: []vfs.VirtualDentry{lowerRoot},
				},
			},
		})
		if err != nil {
			lowerRoot.DecRef(ctx)
			upperRoot.DecRef(ctx)
			t.Fatalf("MountDisconnected(overlay): %v", err)
		}
		t.Cleanup(func() { ovlMnt.DecRef(ctx) })

		root := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
		root.IncRef()
		defer root.DecRef(ctx)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("kept.txt")}

		// Pin the lower dentry across save/restore and populate nosave lowerStat.
		vd, err := vfsObj.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(kept.txt): %v", err)
		}
		defer vd.DecRef(ctx)
		stBefore, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("StatAt before save: %v", err)
		}
		d := vd.Dentry().Impl().(*dentry)
		d.lowerStat = stBefore
		d.hasLowerStat = true

		// Round-trip the overlay mount while kept.txt is pinned (refs > 0 so
		// PrepareSave keeps it in root.children across save/restore).
		if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
			t.Fatalf("PrepareSave: %v", err)
		}
		var buf bytes.Buffer
		if _, err := state.Save(goCtx, &buf, &ovlMnt); err != nil {
			t.Fatalf("state.Save(ovlMnt): %v", err)
		}

		var restoredMnt *vfs.Mount
		if _, err := state.Load(goCtx, bytes.NewReader(buf.Bytes()), &restoredMnt); err != nil {
			t.Fatalf("state.Load(ovlMnt): %v", err)
		}
		restoredVFS := restoredMnt.Filesystem().VirtualFilesystem()
		if err := restoredVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
			t.Fatalf("CompleteRestore: %v", err)
		}
		t.Cleanup(func() {
			restoredMnt.DecRef(ctx)
			restoredVFS.Release(ctx)
		})

		restoredRoot := vfs.MakeVirtualDentry(restoredMnt, restoredMnt.Root())
		restoredPop := &vfs.PathOperation{Root: restoredRoot, Start: restoredRoot, Path: fspath.Parse("kept.txt")}
		restoredVD, err := restoredVFS.GetDentryAt(ctx, creds, restoredPop, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt after restore: %v", err)
		}
		defer restoredVD.DecRef(ctx)
		restoredD := restoredVD.Dentry().Impl().(*dentry)
		if restoredD.hasLowerStat {
			t.Fatal("restored dentry retained hasLowerStat=true across save/restore, want false")
		}
		stAfter, err := restoredVFS.StatAt(ctx, creds, restoredPop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("StatAt after save/restore: %v", err)
		}
		if stAfter.Mode != stBefore.Mode || stAfter.Size != stBefore.Size || stAfter.Ino != stBefore.Ino {
			t.Fatalf("StatAt after restore = %+v, want mode=%#o size=%d ino=%d",
				stAfter, stBefore.Mode, stBefore.Size, stBefore.Ino)
		}
	})
}
