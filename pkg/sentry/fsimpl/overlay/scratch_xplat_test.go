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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
)

func scratchVFSContext(ctx gvcontext.Context, creds *auth.Credentials, fileSizeLimit uint64) gvcontext.Context {
	ls := limits.NewLimitSet()
	if fileSizeLimit > 0 {
		ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: fileSizeLimit, Max: fileSizeLimit})
	}
	return gvcontext.WithValues(ctx, map[any]any{
		auth.CtxCredentials: creds,
		limits.CtxLimits:    ls,
	})
}

func setupScratchTestOverlay(t *testing.T, scratch bool) (gvcontext.Context, *vfs.VirtualFilesystem, vfs.VirtualDentry, vfs.VirtualDentry, *auth.Credentials, *auth.Credentials) {
	t.Helper()
	mf := newSavableMemoryFile(t)
	ns := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(ns)
	userCreds := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	baseCtx, _ := newSavableOverlayContext(t, mf, rootCreds)
	rootCtx := scratchVFSContext(baseCtx, rootCreds, 0)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(rootCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(rootCtx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	t.Cleanup(func() { lowerRoot.DecRef(rootCtx) })
	upperRoot := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	t.Cleanup(func() { upperRoot.DecRef(rootCtx) })

	pop := func(root vfs.VirtualDentry, rel string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(rel)}
	}
	writeLower := func(rel string, mode linux.FileMode, uid uint32, body string) {
		t.Helper()
		fd, err := vfsObj.OpenAt(rootCtx, rootCreds, pop(lowerRoot, rel), &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL,
			Mode:  mode,
		})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", rel, err)
		}
		defer fd.DecRef(rootCtx)
		if len(body) > 0 {
			if _, err := fd.Write(rootCtx, usermem.BytesIOSequence([]byte(body)), vfs.WriteOptions{}); err != nil {
				t.Fatalf("Write(%s): %v", rel, err)
			}
		}
		if err := fd.SetStat(rootCtx, vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID,
				Mode: uint16(mode),
				UID:  uid,
				GID:  uid,
			},
		}); err != nil {
			t.Fatalf("SetStat(%s): %v", rel, err)
		}
	}

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "dir"), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(dir): %v", err)
	}
	writeLower("dir/ro.txt", 0o444, 0, "hello world")
	writeLower("dir/secret.txt", 0o600, 0, "topsecret")

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "noexec"), &vfs.MkdirOptions{Mode: 0o700}); err != nil {
		t.Fatalf("MkdirAt(noexec): %v", err)
	}
	writeLower("noexec/inside.txt", 0o644, 0, "hidden")

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "sticky"), &vfs.MkdirOptions{Mode: linux.ModeSticky | 0o777}); err != nil {
		t.Fatalf("MkdirAt(sticky): %v", err)
	}
	// Ensure sticky bit is applied explicitly (MkdirAt may clear sticky in some layers).
	if err := vfsObj.SetStatAt(rootCtx, rootCreds, pop(lowerRoot, "sticky"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(linux.ModeSticky | 0o777)},
	}); err != nil {
		t.Fatalf("SetStatAt(sticky): %v", err)
	}
	writeLower("sticky/other.txt", 0o644, 2000, "victim")

	if err := vfsObj.MknodAt(rootCtx, rootCreds, pop(lowerRoot, "sock"), &vfs.MknodOptions{
		Mode: linux.ModeSocket | 0o600,
	}); err != nil {
		t.Fatalf("MknodAt(sock): %v", err)
	}

	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	mntns, err := vfsObj.NewMountNamespace(rootCtx, rootCreds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upperRef,
				LowerRoots: []vfs.VirtualDentry{lowerRef},
				Scratch:    scratch,
			},
		},
	}, nil)
	if err != nil {
		lowerRef.DecRef(rootCtx)
		upperRef.DecRef(rootCtx)
		t.Fatalf("NewMountNamespace(overlay): %v", err)
	}
	rootCtx = vfs.WithMountNamespace(rootCtx, mntns)
	t.Cleanup(func() { mntns.DecRef(rootCtx) })

	ovlRoot := mntns.Root(rootCtx)
	t.Cleanup(func() { ovlRoot.DecRef(rootCtx) })

	return rootCtx, &vfsObj, lowerRoot, ovlRoot, rootCreds, userCreds
}

func readAllVFS(t *testing.T, ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, rel string) string {
	t.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(rel),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", rel, err)
	}
	defer fd.DecRef(ctx)
	buf := make([]byte, 256)
	n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read(%s): %v", rel, err)
	}
	return string(buf[:n])
}

func TestScratchRealOverlayOperations(t *testing.T) {
	// Control check: without Scratch, unprivileged user cannot write, truncate,
	// touch, unlink in sticky dir, or set user.* xattrs on root-owned files.
	t.Run("default_denies_mutations", func(t *testing.T) {
		rootCtx, vfsObj, _, ovlRoot, _, userCreds := setupScratchTestOverlay(t, false)
		userCtx := scratchVFSContext(rootCtx, userCreds, 0)
		pop := func(rel string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot, Path: fspath.Parse(rel)}
		}
		if fd, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR}); err == nil {
			fd.DecRef(userCtx)
			t.Fatal("default overlay allowed O_RDWR on root 0444 file")
		}
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat:          linux.Statx{Mask: linux.STATX_SIZE, Size: 2},
			NeedWritePerm: true,
		}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("default truncate = %v, want EACCES", err)
		}
		if err := vfsObj.UnlinkAt(userCtx, userCreds, pop("sticky/other.txt")); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("default sticky unlink = %v, want EPERM", err)
		}
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  "user.tag",
			Value: "v",
		}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("default user.* setxattr = %v, want EACCES", err)
		}
	})

	// Scratch mode: allows writes/truncates/UTIME_NOW/create/rename/unlink/user.* xattrs
	// into the upper layer while keeping lower unchanged and preserving read, exec,
	// owner, privileged xattr, RLIMIT_FSIZE, and Unix socket connect checks.
	t.Run("scratch_allows_upper_mutations_and_keeps_boundaries", func(t *testing.T) {
		rootCtx, vfsObj, lowerRoot, ovlRoot, rootCreds, userCreds := setupScratchTestOverlay(t, true)
		userCtx := scratchVFSContext(rootCtx, userCreds, 0)
		pop := func(rel string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot, Path: fspath.Parse(rel)}
		}

		// 1. Write to root-owned 0444 lower file; lower must remain unmodified.
		fd, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("scratch OpenAt(O_RDWR) on 0444: %v", err)
		}
		if _, err := fd.Write(userCtx, usermem.BytesIOSequence([]byte("PATCH")), vfs.WriteOptions{}); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch Write on 0444: %v", err)
		}
		// 2. ftruncate and futimens(UTIME_NOW) via regularFileFD.SetStat.
		if err := fd.SetStat(userCtx, vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 5},
		}); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch ftruncate on 0444: %v", err)
		}
		if err := fd.SetStat(userCtx, vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask:  linux.STATX_ATIME | linux.STATX_MTIME,
				Atime: linux.StatxTimestamp{Nsec: linux.UTIME_NOW},
				Mtime: linux.StatxTimestamp{Nsec: linux.UTIME_NOW},
			},
		}); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch futimens(UTIME_NOW) on 0444: %v", err)
		}
		fd.DecRef(userCtx)

		if got := readAllVFS(t, userCtx, vfsObj, userCreds, ovlRoot, "dir/ro.txt"); got != "PATCH" {
			t.Fatalf("overlay dir/ro.txt = %q, want %q", got, "PATCH")
		}
		if got := readAllVFS(t, rootCtx, vfsObj, rootCreds, lowerRoot, "dir/ro.txt"); got != "hello world" {
			t.Fatalf("lower dir/ro.txt mutated to %q, want %q", got, "hello world")
		}

		// 3. Path-based truncate (NeedWritePerm=true) and utimensat(UTIME_NOW).
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat:          linux.Statx{Mask: linux.STATX_SIZE, Size: 3},
			NeedWritePerm: true,
		}); err != nil {
			t.Fatalf("scratch SetStatAt(truncate): %v", err)
		}
		if got := readAllVFS(t, userCtx, vfsObj, userCreds, ovlRoot, "dir/ro.txt"); got != "PAT" {
			t.Fatalf("after truncate dir/ro.txt = %q, want %q", got, "PAT")
		}
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask:  linux.STATX_ATIME | linux.STATX_MTIME,
				Atime: linux.StatxTimestamp{Nsec: linux.UTIME_NOW},
				Mtime: linux.StatxTimestamp{Nsec: linux.UTIME_NOW},
			},
		}); err != nil {
			t.Fatalf("scratch SetStatAt(UTIME_NOW): %v", err)
		}

		// 4. Create file inside root-owned 0755 dir; new file belongs to UID 1000.
		newFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/created.txt"), &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL,
			Mode:  0o644,
		})
		if err != nil {
			t.Fatalf("scratch create in root 0755 dir: %v", err)
		}
		newFD.DecRef(userCtx)
		st, err := vfsObj.StatAt(userCtx, userCreds, pop("dir/created.txt"), &vfs.StatOptions{Mask: linux.STATX_UID | linux.STATX_GID})
		if err != nil {
			t.Fatalf("StatAt(created.txt): %v", err)
		}
		if st.UID != 1000 || st.GID != 1000 {
			t.Fatalf("created.txt owner = %d:%d, want 1000:1000", st.UID, st.GID)
		}

		// 5. Rename and unlink another user's file in a sticky directory.
		if err := vfsObj.RenameAt(userCtx, userCreds, pop("sticky/other.txt"), pop("sticky/moved.txt"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("scratch rename in sticky dir: %v", err)
		}
		if err := vfsObj.UnlinkAt(userCtx, userCreds, pop("sticky/moved.txt")); err != nil {
			t.Fatalf("scratch unlink in sticky dir: %v", err)
		}
		// Lower sticky/other.txt must still exist.
		if got := readAllVFS(t, rootCtx, vfsObj, rootCreds, lowerRoot, "sticky/other.txt"); got != "victim" {
			t.Fatalf("lower sticky/other.txt = %q, want %q", got, "victim")
		}

		// 6. user.* xattr set, get, and remove on root-owned 0444 file.
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  "user.note",
			Value: "scratch-ok",
		}); err != nil {
			t.Fatalf("scratch SetXattrAt(user.note): %v", err)
		}
		if val, err := vfsObj.GetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.GetXattrOptions{Name: "user.note", Size: 64}); err != nil || val != "scratch-ok" {
			t.Fatalf("GetXattrAt(user.note) = (%q, %v), want (scratch-ok, nil)", val, err)
		}
		if err := vfsObj.RemoveXattrAt(userCtx, userCreds, pop("dir/ro.txt"), "user.note"); err != nil {
			t.Fatalf("scratch RemoveXattrAt(user.note): %v", err)
		}

		// 7. Read and execute checks stay enforced.
		for _, flags := range []uint32{linux.O_RDONLY, linux.O_RDWR} {
			if badFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/secret.txt"), &vfs.OpenOptions{Flags: flags}); !linuxerr.Equals(linuxerr.EACCES, err) {
				if badFD != nil {
					badFD.DecRef(userCtx)
				}
				t.Fatalf("OpenAt(dir/secret.txt, flags=%#x) = %v, want EACCES", flags, err)
			}
		}
		if _, err := vfsObj.GetXattrAt(userCtx, userCreds, pop("dir/secret.txt"), &vfs.GetXattrOptions{Name: "user.note", Size: 64}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("GetXattrAt(dir/secret.txt, user.note) = %v, want EACCES", err)
		}
		if badFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("noexec/inside.txt"), &vfs.OpenOptions{Flags: linux.O_RDONLY}); !linuxerr.Equals(linuxerr.EACCES, err) {
			if badFD != nil {
				badFD.DecRef(userCtx)
			}
			t.Fatalf("OpenAt(noexec/inside.txt) = %v, want EACCES", err)
		}

		// 8. Owner checks (chmod, chown, explicit timestamps) stay enforced.
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o666},
		}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch chmod on root file = %v, want EPERM", err)
		}
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_UID, UID: 1000},
		}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch chown on root file = %v, want EPERM", err)
		}
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask:  linux.STATX_MTIME,
				Mtime: linux.StatxTimestamp{Sec: 1234, Nsec: 5},
			},
		}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch explicit timestamp on root file = %v, want EPERM", err)
		}

		// 9. Privileged xattrs (trusted.* and security.capability) stay denied.
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  "trusted.secret",
			Value: "x",
		}); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(trusted.secret) = %v, want EACCES or EPERM", err)
		}
		capPayload := make([]byte, linux.XATTR_CAPS_SZ_2)
		capPayload[0] = 2 // VFS_CAP_REVISION_2 low byte
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  linux.XATTR_SECURITY_CAPABILITY,
			Value: string(capPayload),
		}); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(security.capability) = %v, want EACCES or EPERM", err)
		}
		if err := vfsObj.RemoveXattrAt(userCtx, userCreds, pop("dir/ro.txt"), linux.XATTR_SECURITY_CAPABILITY); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch RemoveXattrAt(security.capability) = %v, want EACCES or EPERM", err)
		}

		// 10. Unix socket BoundEndpointAt preserves real MayWrite DAC check.
		if _, err := vfsObj.BoundEndpointAt(userCtx, userCreds, pop("sock"), &vfs.BoundEndpointOptions{}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("scratch BoundEndpointAt(0600 root sock) = %v, want EACCES", err)
		}

		// 11. RLIMIT_FSIZE stays enforced on truncate.
		limitedCtx := scratchVFSContext(rootCtx, userCreds, 4)
		if err := vfsObj.SetStatAt(limitedCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat:          linux.Statx{Mask: linux.STATX_SIZE, Size: 8},
			NeedWritePerm: true,
		}); !linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
			t.Fatalf("scratch truncate past RLIMIT_FSIZE = %v, want ErrExceedsFileSizeLimit", err)
		}
	})
}

func TestScratchSaveLoadPreservesOption(t *testing.T) {
	mf := newSavableMemoryFile(t)
	ns := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(ns)
	userCreds := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	baseCtx, goCtx := newSavableOverlayContext(t, mf, rootCreds)
	rootCtx := scratchVFSContext(baseCtx, rootCreds, 0)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(rootCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(rootCtx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	defer lowerRoot.DecRef(rootCtx)
	upperRoot := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	defer upperRoot.DecRef(rootCtx)

	lowerFD, err := vfsObj.OpenAt(rootCtx, rootCreds, &vfs.PathOperation{
		Root:  lowerRoot,
		Start: lowerRoot,
		Path:  fspath.Parse("ro.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL, Mode: 0o444})
	if err != nil {
		t.Fatalf("OpenAt(ro.txt): %v", err)
	}
	lowerFD.DecRef(rootCtx)

	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	ovlMnt, err := vfsObj.MountDisconnected(rootCtx, rootCreds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upperRef,
				LowerRoots: []vfs.VirtualDentry{lowerRef},
				Scratch:    true,
			},
		},
	})
	if err != nil {
		lowerRef.DecRef(rootCtx)
		upperRef.DecRef(rootCtx)
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	defer ovlMnt.DecRef(rootCtx)

	if err := vfsObj.PrepareSave(rootCtx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	var buf bytes.Buffer
	if _, err := state.Save(goCtx, &buf, &ovlMnt); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var restoredMnt *vfs.Mount
	if _, err := state.Load(goCtx, bytes.NewReader(buf.Bytes()), &restoredMnt); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restoredVFS := restoredMnt.Filesystem().VirtualFilesystem()
	if err := restoredVFS.CompleteRestore(rootCtx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	restoredRoot := vfs.MakeVirtualDentry(restoredMnt, restoredMnt.Root())
	restoredRoot.IncRef()
	defer func() {
		restoredRoot.DecRef(rootCtx)
		restoredMnt.DecRef(rootCtx)
		restoredVFS.Release(rootCtx)
	}()

	restoredFS := restoredMnt.Filesystem().Impl().(*filesystem)
	if !restoredFS.opts.Scratch {
		t.Fatal("restored overlay FilesystemOptions.Scratch = false, want true")
	}

	userCtx := scratchVFSContext(rootCtx, userCreds, 0)
	fd, err := restoredVFS.OpenAt(userCtx, userCreds, &vfs.PathOperation{
		Root:  restoredRoot,
		Start: restoredRoot,
		Path:  fspath.Parse("ro.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("restored scratch OpenAt(O_RDWR) on 0444: %v", err)
	}
	if _, err := fd.Write(userCtx, usermem.BytesIOSequence([]byte("after-restore")), vfs.WriteOptions{}); err != nil {
		fd.DecRef(userCtx)
		t.Fatalf("restored scratch Write: %v", err)
	}
	fd.DecRef(userCtx)
}
