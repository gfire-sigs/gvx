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
	"encoding/binary"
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

func testFileCapV2Payload() string {
	var b [linux.XATTR_CAPS_SZ_2]byte
	binary.LittleEndian.PutUint32(b[0:4], linux.VFS_CAP_REVISION_2|linux.VFS_CAP_FLAGS_EFFECTIVE)
	binary.LittleEndian.PutUint32(b[4:8], 1<<linux.CAP_NET_BIND_SERVICE)
	return string(b[:])
}

func testPosixACLV2Payload() string {
	var b [4 + 3*8]byte
	binary.LittleEndian.PutUint32(b[0:4], linux.POSIX_ACL_XATTR_VERSION)
	// USER_OBJ (0644), GROUP_OBJ (0644), OTHER (0644).
	entries := []struct {
		tag  uint16
		perm uint16
	}{
		{linux.ACL_USER_OBJ, 6},
		{linux.ACL_GROUP_OBJ, 4},
		{linux.ACL_OTHER, 4},
	}
	for i, e := range entries {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(b[off:off+2], e.tag)
		binary.LittleEndian.PutUint16(b[off+2:off+4], e.perm)
		binary.LittleEndian.PutUint32(b[off+4:off+8], linux.ACL_UNDEFINED_ID)
	}
	return string(b[:])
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
			Mode:  mode & 0o777,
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
	writeLower("dir/suid_rw", linux.ModeSetUID|0o755, 0, "elf-suid-rw")
	writeLower("dir/suid_fsetid", linux.ModeSetUID|0o755, 0, "elf-suid-fsetid")
	writeLower("dir/suid_trunc", linux.ModeSetUID|0o755, 0, "elf-suid-trunc")
	writeLower("dir/sgid_rw", linux.ModeSetGID|0o755, 0, "elf-sgid-rw")
	writeLower("dir/cap_rw", 0o755, 0, "elf-cap-rw")
	writeLower("dir/cap_fsetid", 0o444, 0, "elf-cap-fsetid")
	for _, capPath := range []string{"dir/cap_rw", "dir/cap_fsetid"} {
		if err := vfsObj.SetXattrAt(rootCtx, rootCreds, pop(lowerRoot, capPath), &vfs.SetXattrOptions{
			Name:  linux.XATTR_SECURITY_CAPABILITY,
			Value: testFileCapV2Payload(),
		}); err != nil {
			t.Fatalf("SetXattrAt(%s): %v", capPath, err)
		}
	}

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "sgid_dir"), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("MkdirAt(sgid_dir): %v", err)
	}
	if err := vfsObj.SetStatAt(rootCtx, rootCreds, pop(lowerRoot, "sgid_dir"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(linux.ModeSetGID | 0o755)},
	}); err != nil {
		t.Fatalf("SetStatAt(sgid_dir): %v", err)
	}

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "noexec"), &vfs.MkdirOptions{Mode: 0o700}); err != nil {
		t.Fatalf("MkdirAt(noexec): %v", err)
	}
	writeLower("noexec/inside.txt", 0o644, 0, "hidden")

	if err := vfsObj.MkdirAt(rootCtx, rootCreds, pop(lowerRoot, "sticky"), &vfs.MkdirOptions{Mode: 0o777}); err != nil {
		t.Fatalf("MkdirAt(sticky): %v", err)
	}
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
	if err := vfsObj.MknodAt(rootCtx, rootCreds, pop(lowerRoot, "chrdev"), &vfs.MknodOptions{
		Mode:     linux.ModeCharacterDevice | 0o600,
		DevMajor: 1,
		DevMinor: 3,
	}); err != nil {
		t.Fatalf("MknodAt(chrdev): %v", err)
	}
	if err := vfsObj.MknodAt(rootCtx, rootCreds, pop(lowerRoot, "pubfifo"), &vfs.MknodOptions{
		Mode: linux.ModeNamedPipe | 0o666,
	}); err != nil {
		t.Fatalf("MknodAt(pubfifo): %v", err)
	}
	if err := vfsObj.MknodAt(rootCtx, rootCreds, pop(upperRoot, "rootfifo"), &vfs.MknodOptions{
		Mode: linux.ModeNamedPipe | 0o600,
	}); err != nil {
		t.Fatalf("MknodAt(upper rootfifo): %v", err)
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

func TestScratchRequiresUpperLayer(t *testing.T) {
	mf := newSavableMemoryFile(t)
	rootCreds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	baseCtx, _ := newSavableOverlayContext(t, mf, rootCreds)
	rootCtx := scratchVFSContext(baseCtx, rootCreds, 0)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(rootCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(rootCtx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	l1 := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	defer l1.DecRef(rootCtx)
	l2 := mountDisconnectedRoot(t, rootCtx, &vfsObj, rootCreds, tmpfs.Name, &vfs.MountOptions{})
	defer l2.DecRef(rootCtx)

	l1Ref, l2Ref := l1, l2
	l1Ref.IncRef()
	l2Ref.IncRef()
	mnt, err := vfsObj.MountDisconnected(rootCtx, rootCreds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				LowerRoots: []vfs.VirtualDentry{l1Ref, l2Ref},
				Scratch:    true,
			},
		},
	})
	if err == nil {
		mnt.DecRef(rootCtx)
		t.Fatal("MountDisconnected(Scratch=true without UpperRoot) succeeded, want EINVAL")
	}
	l1Ref.DecRef(rootCtx)
	l2Ref.DecRef(rootCtx)
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("MountDisconnected(Scratch=true without UpperRoot) = %v, want EINVAL", err)
	}
}

func TestScratchRealOverlayOperations(t *testing.T) {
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

	t.Run("scratch_allows_upper_mutations_and_keeps_boundaries", func(t *testing.T) {
		rootCtx, vfsObj, lowerRoot, ovlRoot, rootCreds, userCreds := setupScratchTestOverlay(t, true)
		userCtx := scratchVFSContext(rootCtx, userCreds, 0)
		pop := func(rel string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot, Path: fspath.Parse(rel)}
		}

		// 1. Write, ftruncate, futimens(UTIME_NOW), and FD user.* xattrs on root 0444 lower file.
		fd, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("scratch OpenAt(O_RDWR) on 0444: %v", err)
		}
		if _, err := fd.Write(userCtx, usermem.BytesIOSequence([]byte("PATCH")), vfs.WriteOptions{}); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch Write on 0444: %v", err)
		}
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
		if err := fd.SetXattr(userCtx, &vfs.SetXattrOptions{Name: "user.fdtag", Value: "fdval"}); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch fsetxattr(user.fdtag): %v", err)
		}
		if err := fd.RemoveXattr(userCtx, "user.fdtag"); err != nil {
			fd.DecRef(userCtx)
			t.Fatalf("scratch fremovexattr(user.fdtag): %v", err)
		}
		fd.DecRef(userCtx)

		if got := readAllVFS(t, userCtx, vfsObj, userCreds, ovlRoot, "dir/ro.txt"); got != "PATCH" {
			t.Fatalf("overlay dir/ro.txt = %q, want %q", got, "PATCH")
		}
		if got := readAllVFS(t, rootCtx, vfsObj, rootCreds, lowerRoot, "dir/ro.txt"); got != "hello world" {
			t.Fatalf("lower dir/ro.txt mutated to %q, want %q", got, "hello world")
		}

		// 2. Path-based truncate (NeedWritePerm=true), utimensat(UTIME_NOW), and AccessAt(MayWrite).
		if err := vfsObj.AccessAt(userCtx, userCreds, vfs.MayWrite, pop("dir/ro.txt")); err != nil {
			t.Fatalf("scratch AccessAt(MayWrite) on 0444: %v", err)
		}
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

		// 3. Hard-link safe readable lower file; reject unreadable, SUID, and FIFO targets.
		if err := vfsObj.LinkAt(userCtx, userCreds, pop("dir/ro.txt"), pop("dir/ro_link.txt")); err != nil {
			t.Fatalf("scratch LinkAt(dir/ro.txt): %v", err)
		}
		if got := readAllVFS(t, userCtx, vfsObj, userCreds, ovlRoot, "dir/ro_link.txt"); got != "PAT" {
			t.Fatalf("hard-linked dir/ro_link.txt = %q, want %q", got, "PAT")
		}
		for _, target := range []string{"dir/secret.txt", "dir/suid_rw", "dir/sgid_rw", "pubfifo"} {
			if err := vfsObj.LinkAt(userCtx, userCreds, pop(target), pop("dir/bad_link")); !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Fatalf("scratch LinkAt(%s) = %v, want EPERM", target, err)
			}
		}

		// 4. SUID, SGID, and security.capability clearing on write/O_TRUNC opens and O_CREAT in SGID dir.
		for _, tc := range []struct {
			path  string
			flags uint32
		}{
			{"dir/suid_rw", linux.O_RDWR},
			{"dir/suid_trunc", linux.O_WRONLY | linux.O_TRUNC},
			{"dir/sgid_rw", linux.O_RDWR},
		} {
			wfd, err := vfsObj.OpenAt(userCtx, userCreds, pop(tc.path), &vfs.OpenOptions{Flags: tc.flags})
			if err != nil {
				t.Fatalf("scratch OpenAt(%s, %#x): %v", tc.path, tc.flags, err)
			}
			wfd.DecRef(userCtx)
			st, err := vfsObj.StatAt(userCtx, userCreds, pop(tc.path), &vfs.StatOptions{Mask: linux.STATX_MODE})
			if err != nil {
				t.Fatalf("StatAt(%s): %v", tc.path, err)
			}
			if st.Mode&(linux.ModeSetUID|linux.ModeSetGID) != 0 {
				t.Fatalf("%s retained setid bits after write open: mode=%#o", tc.path, st.Mode)
			}
		}
		capFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/cap_rw"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("scratch OpenAt(dir/cap_rw, O_RDWR): %v", err)
		}
		capFD.DecRef(userCtx)
		if _, err := vfsObj.GetXattrAt(rootCtx, rootCreds, pop("dir/cap_rw"), &vfs.GetXattrOptions{
			Name: linux.XATTR_SECURITY_CAPABILITY,
			Size: linux.XATTR_CAPS_SZ_3,
		}); !linuxerr.Equals(linuxerr.ENODATA, err) {
			t.Fatalf("dir/cap_rw GetXattr(security.capability) after write open = %v, want ENODATA", err)
		}

		// Caller holding only CAP_FSETID still loses S_ISUID (when Scratch
		// bypassed missing DAC write permission) and always loses security.capability.
		fsetidUser := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{
			EffectiveCaps: auth.CapabilitySetOf(linux.CAP_FSETID),
			PermittedCaps: auth.CapabilitySetOf(linux.CAP_FSETID),
		}, rootCreds.UserNamespace)
		fsetidUserCtx := scratchVFSContext(rootCtx, fsetidUser, 0)
		fsetidFD, err := vfsObj.OpenAt(fsetidUserCtx, fsetidUser, pop("dir/suid_fsetid"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("scratch OpenAt(dir/suid_fsetid) as CAP_FSETID user: %v", err)
		}
		fsetidFD.DecRef(fsetidUserCtx)
		fsetidSt, err := vfsObj.StatAt(rootCtx, rootCreds, pop("dir/suid_fsetid"), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			t.Fatalf("StatAt(dir/suid_fsetid): %v", err)
		}
		if fsetidSt.Mode&linux.ModeSetUID != 0 {
			t.Fatalf("dir/suid_fsetid retained S_ISUID under CAP_FSETID-only Scratch bypass: mode=%#o", fsetidSt.Mode)
		}
		fsetidRoot := auth.NewUserCredentials(0, 0, nil, &auth.TaskCapabilities{
			EffectiveCaps: auth.CapabilitySetOf(linux.CAP_FSETID),
			PermittedCaps: auth.CapabilitySetOf(linux.CAP_FSETID),
		}, rootCreds.UserNamespace)
		fsetidRootCtx := scratchVFSContext(rootCtx, fsetidRoot, 0)
		capFsetidFD, err := vfsObj.OpenAt(fsetidRootCtx, fsetidRoot, pop("dir/cap_fsetid"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("scratch OpenAt(dir/cap_fsetid) as CAP_FSETID root: %v", err)
		}
		capFsetidFD.DecRef(fsetidRootCtx)
		if _, err := vfsObj.GetXattrAt(rootCtx, rootCreds, pop("dir/cap_fsetid"), &vfs.GetXattrOptions{
			Name: linux.XATTR_SECURITY_CAPABILITY,
			Size: linux.XATTR_CAPS_SZ_3,
		}); !linuxerr.Equals(linuxerr.ENODATA, err) {
			t.Fatalf("dir/cap_fsetid GetXattr(security.capability) after CAP_FSETID write open = %v, want ENODATA", err)
		}

		// O_CREAT and MknodAt with mode 02755 inside root-owned 02755 SGID dir strip S_ISGID (CVE-2018-13405).
		sgidNewFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("sgid_dir/pwn"), &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL,
			Mode:  linux.ModeSetGID | 0o755,
		})
		if err != nil {
			t.Fatalf("scratch O_CREAT in sgid_dir: %v", err)
		}
		sgidNewFD.DecRef(userCtx)
		if err := vfsObj.MknodAt(userCtx, userCreds, pop("sgid_dir/pwn_mknod"), &vfs.MknodOptions{
			Mode: linux.ModeRegular | linux.ModeSetGID | 0o755,
		}); err != nil {
			t.Fatalf("scratch MknodAt(S_IFREG|02755) in sgid_dir: %v", err)
		}
		mknodSt, err := vfsObj.StatAt(userCtx, userCreds, pop("sgid_dir/pwn_mknod"), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			t.Fatalf("StatAt(sgid_dir/pwn_mknod): %v", err)
		}
		if mknodSt.Mode&linux.ModeSetGID != 0 {
			t.Fatalf("sgid_dir/pwn_mknod kept S_ISGID on mknod: mode=%#o", mknodSt.Mode)
		}
		sgidSt, err := vfsObj.StatAt(userCtx, userCreds, pop("sgid_dir/pwn"), &vfs.StatOptions{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID})
		if err != nil {
			t.Fatalf("StatAt(sgid_dir/pwn): %v", err)
		}
		if sgidSt.Mode&linux.ModeSetGID != 0 {
			t.Fatalf("sgid_dir/pwn kept S_ISGID on create: mode=%#o", sgidSt.Mode)
		}
		if sgidSt.UID != 1000 || sgidSt.GID != 0 {
			t.Fatalf("sgid_dir/pwn owner = %d:%d, want 1000:0", sgidSt.UID, sgidSt.GID)
		}
		// Owner chmod(02755) on file with GID 0 clears S_ISGID via ShouldClearSGID.
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("sgid_dir/pwn"), &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(linux.ModeSetGID | 0o755)},
		}); err != nil {
			t.Fatalf("owner chmod on sgid_dir/pwn: %v", err)
		}
		sgidSt, err = vfsObj.StatAt(userCtx, userCreds, pop("sgid_dir/pwn"), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			t.Fatalf("StatAt after owner chmod: %v", err)
		}
		if sgidSt.Mode&linux.ModeSetGID != 0 {
			t.Fatalf("owner chmod retained S_ISGID for non-member group 0: mode=%#o", sgidSt.Mode)
		}

		// 5. Create file inside root-owned 0755 dir; new file belongs to UID 1000.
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

		// 6. Rename and unlink another user's file in a sticky directory.
		if err := vfsObj.RenameAt(userCtx, userCreds, pop("sticky/other.txt"), pop("sticky/moved.txt"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("scratch rename in sticky dir: %v", err)
		}
		if err := vfsObj.UnlinkAt(userCtx, userCreds, pop("sticky/moved.txt")); err != nil {
			t.Fatalf("scratch unlink in sticky dir: %v", err)
		}
		if got := readAllVFS(t, rootCtx, vfsObj, rootCreds, lowerRoot, "sticky/other.txt"); got != "victim" {
			t.Fatalf("lower sticky/other.txt = %q, want %q", got, "victim")
		}

		// 7. user.* xattr set, get, and remove on root-owned 0444 file; sticky dir & ACL denied.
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
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("sticky"), &vfs.SetXattrOptions{
			Name:  "user.sticky",
			Value: "no",
		}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(sticky, user.*) = %v, want EPERM", err)
		}
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  linux.XATTR_NAME_POSIX_ACL_ACCESS,
			Value: testPosixACLV2Payload(),
		}); !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(system.posix_acl_access) = %v, want EPERM", err)
		}

		// 8. Read and execute checks stay enforced.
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

		// 9. Owner checks (chmod, chown, explicit timestamps) stay enforced.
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

		// 10. Privileged xattrs (trusted.* and security.capability) stay denied.
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  "trusted.secret",
			Value: "x",
		}); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(trusted.secret) = %v, want EACCES or EPERM", err)
		}
		if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetXattrOptions{
			Name:  linux.XATTR_SECURITY_CAPABILITY,
			Value: testFileCapV2Payload(),
		}); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch SetXattrAt(security.capability) = %v, want EACCES or EPERM", err)
		}
		if err := vfsObj.RemoveXattrAt(userCtx, userCreds, pop("dir/ro.txt"), linux.XATTR_SECURITY_CAPABILITY); !linuxerr.Equals(linuxerr.EACCES, err) && !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Fatalf("scratch RemoveXattrAt(security.capability) = %v, want EACCES or EPERM", err)
		}

		// 11. Special files (Unix socket, upper FIFO, lower char device) keep real DAC checks.
		if _, err := vfsObj.BoundEndpointAt(userCtx, userCreds, pop("sock"), &vfs.BoundEndpointOptions{}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("scratch BoundEndpointAt(0600 root sock) = %v, want EACCES", err)
		}
		for _, special := range []string{"sock", "rootfifo", "chrdev"} {
			if err := vfsObj.AccessAt(userCtx, userCreds, vfs.MayWrite, pop(special)); !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Fatalf("scratch AccessAt(MayWrite, %s) = %v, want EACCES", special, err)
			}
			if err := vfsObj.SetStatAt(userCtx, userCreds, pop(special), &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask:  linux.STATX_MTIME,
					Mtime: linux.StatxTimestamp{Nsec: linux.UTIME_NOW},
				},
			}); !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Fatalf("scratch SetStatAt(UTIME_NOW, %s) = %v, want EACCES", special, err)
			}
		}
		if badFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("rootfifo"), &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_NONBLOCK}); !linuxerr.Equals(linuxerr.EACCES, err) {
			if badFD != nil {
				badFD.DecRef(userCtx)
			}
			t.Fatalf("scratch OpenAt(upper 0600 rootfifo, O_WRONLY|O_NONBLOCK) = %v, want EACCES", err)
		}
		if badFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("chrdev"), &vfs.OpenOptions{Flags: linux.O_WRONLY}); !linuxerr.Equals(linuxerr.EACCES, err) {
			if badFD != nil {
				badFD.DecRef(userCtx)
			}
			t.Fatalf("scratch OpenAt(lower 0600 chrdev, O_WRONLY) = %v, want EACCES", err)
		}

		// 12. RLIMIT_FSIZE and ETXTBSY stay enforced on truncate.
		limitedCtx := scratchVFSContext(rootCtx, userCreds, 4)
		if err := vfsObj.SetStatAt(limitedCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat:          linux.Statx{Mask: linux.STATX_SIZE, Size: 8},
			NeedWritePerm: true,
		}); !linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
			t.Fatalf("scratch truncate past RLIMIT_FSIZE = %v, want ErrExceedsFileSizeLimit", err)
		}
		execFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(dir/ro.txt) for ETXTBSY: %v", err)
		}
		execFD.DenyWriteAccess()
		if err := vfsObj.SetStatAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.SetStatOptions{
			Stat:          linux.Statx{Mask: linux.STATX_SIZE, Size: 1},
			NeedWritePerm: true,
		}); !linuxerr.Equals(linuxerr.ETXTBSY, err) {
			execFD.AllowWriteAccess()
			execFD.DecRef(userCtx)
			t.Fatalf("scratch truncate on executing file = %v, want ETXTBSY", err)
		}
		execFD.AllowWriteAccess()
		execFD.DecRef(userCtx)

		// 13. Read-only remount returns EROFS even when Scratch is enabled.
		if err := vfsObj.SetMountReadOnly(ovlRoot.Mount(), true); err != nil {
			t.Fatalf("SetMountReadOnly(true): %v", err)
		}
		defer vfsObj.SetMountReadOnly(ovlRoot.Mount(), false)
		if err := vfsObj.AccessAt(userCtx, userCreds, vfs.MayWrite, pop("dir/ro.txt")); !linuxerr.Equals(linuxerr.EROFS, err) {
			t.Fatalf("scratch AccessAt(MayWrite) after RO remount = %v, want EROFS", err)
		}
		if badFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("dir/ro.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR}); !linuxerr.Equals(linuxerr.EROFS, err) {
			if badFD != nil {
				badFD.DecRef(userCtx)
			}
			t.Fatalf("scratch OpenAt(O_RDWR) after RO remount = %v, want EROFS", err)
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
