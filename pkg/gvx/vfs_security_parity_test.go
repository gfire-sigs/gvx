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

package gvx

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestCustomVFSSecurityParityWithTmpfs checks that custom gvx filesystems
// (hostfs and ext4lite) match upstream tmpfs on security-sensitive VFS options:
// RawCapability in GetXattrOptions, trusted.* xattr namespace isolation,
// ClearPrivs SUID/SGID stripping, and read-only mount write rejection.
func TestCustomVFSSecurityParityWithTmpfs(t *testing.T) {
	t.Parallel()

	type fsHarness struct {
		vfsObj     *vfs.VirtualFilesystem
		mntns      *vfs.MountNamespace
		root       vfs.VirtualDentry
		rootCreds  *auth.Credentials
		userCreds  *auth.Credentials
		childCreds *auth.Credentials
		sctx       gvcontext.Context
		cleanup    func()
	}

	newHarness := func(t *testing.T, kind string, readOnly bool) *fsHarness {
		t.Helper()
		mf := newTestMemoryFile(t, "vfs-parity-"+kind)
		clock := &ktime.SyntheticClock{}
		clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
		rootNS := auth.NewRootUserNamespace()
		rootCreds := auth.NewRootCredentials(rootNS)
		userCreds := auth.NewUserCredentials(1000, 1000, nil, nil, rootNS)
		sctx := newTestSentryContext(t, mf, clock, rootCreds)

		childNS, err := rootCreds.NewChildUserNamespace()
		if err != nil {
			t.Fatalf("NewChildUserNamespace: %v", err)
		}
		if err := childNS.SetUIDMap(sctx, []auth.IDMapEntry{
			{FirstID: 0, FirstParentID: 1000, Length: 100},
		}); err != nil {
			t.Fatalf("SetUIDMap: %v", err)
		}
		childCreds := auth.NewRootCredentials(childNS)

		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(sctx); err != nil {
			t.Fatalf("vfs.Init: %v", err)
		}

		mopts := &vfs.MountOptions{ReadOnly: readOnly}
		var closeExtra func()
		var fsName string
		switch kind {
		case "tmpfs":
			fsName = tmpfs.Name
			vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		case "hostfs":
			fsName = hostfs.Name
			ws, err := hostfs.OpenWorkspace(t.TempDir(), false)
			if err != nil {
				vfsObj.Release(sctx)
				t.Fatalf("OpenWorkspace: %v", err)
			}
			closeExtra = func() { _ = ws.Close() }
			vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			mopts.GetFilesystemOptions.InternalData = hostfs.InternalFilesystemOptions{Workspace: ws}
		case "ext4lite":
			fsName = ext4lite.Name
			imgPath := filepath.Join(t.TempDir(), "parity.ext4")
			f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				vfsObj.Release(sctx)
				t.Fatalf("OpenFile(%s): %v", imgPath, err)
			}
			vol, err := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{})
			if err != nil {
				_ = f.Close()
				vfsObj.Release(sctx)
				t.Fatalf("OpenVolume: %v", err)
			}
			closeExtra = func() { _ = vol.Close() }
			vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			mopts.GetFilesystemOptions.InternalData = ext4lite.InternalFilesystemOptions{Volume: vol}
		default:
			t.Fatalf("unknown kind %q", kind)
		}

		mntns, err := vfsObj.NewMountNamespace(sctx, rootCreds, "", fsName, mopts, nil)
		if err != nil {
			if closeExtra != nil {
				closeExtra()
			}
			vfsObj.Release(sctx)
			t.Fatalf("NewMountNamespace(%s): %v", kind, err)
		}
		root := mntns.Root(sctx)
		return &fsHarness{
			vfsObj:     vfsObj,
			mntns:      mntns,
			root:       root,
			rootCreds:  rootCreds,
			userCreds:  userCreds,
			childCreds: childCreds,
			sctx:       sctx,
			cleanup: func() {
				root.DecRef(sctx)
				mntns.DecRef(sctx)
				vfsObj.Release(sctx)
				if closeExtra != nil {
					closeExtra()
				}
			},
		}
	}

	type parityOutcome struct {
		rawCapFalseErr error
		rawCapTrueVal  string
		rootList       []string
		userList       []string
		userGetTrusted error
		userSetTrusted error
		modeAfterClear uint16
		roCreateErr    error
	}

	runContract := func(t *testing.T, kind string) parityOutcome {
		t.Helper()
		h := newHarness(t, kind, false)
		defer h.cleanup()

		// Create target file owned by uid/gid 1000 with SUID|SGID|0755.
		pop := &vfs.PathOperation{
			Root:  h.root,
			Start: h.root,
			Path:  fspath.Parse("probe"),
		}
		fd, err := h.vfsObj.OpenAt(h.sctx, h.rootCreds, pop, &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			Mode:  0o755,
		})
		if err != nil {
			t.Fatalf("%s: create probe: %v", kind, err)
		}
		fd.DecRef(h.sctx)

		if err := h.vfsObj.SetStatAt(h.sctx, h.rootCreds, pop, &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
				UID:  1000,
				GID:  1000,
				Mode: linux.S_ISUID | linux.S_ISGID | 0o755,
			},
		}); err != nil {
			t.Fatalf("%s: chown/chmod probe: %v", kind, err)
		}

		// Store user.*, trusted.*, and a v3 security.capability with RootID 5000.
		if err := h.vfsObj.SetXattrAt(h.sctx, h.rootCreds, pop, &vfs.SetXattrOptions{
			Name:  "user.public",
			Value: "hello",
		}); err != nil {
			t.Fatalf("%s: set user.public: %v", kind, err)
		}
		if err := h.vfsObj.SetXattrAt(h.sctx, h.rootCreds, pop, &vfs.SetXattrOptions{
			Name:  "trusted.secret",
			Value: "hidden",
		}); err != nil {
			t.Fatalf("%s: set trusted.secret: %v", kind, err)
		}

		capData := linux.VfsNsCapData{
			VfsCapData: linux.VfsCapData{
				MagicEtc:    linux.VFS_CAP_REVISION_3 | linux.VFS_CAP_FLAGS_EFFECTIVE,
				PermittedLo: 1 << linux.CAP_NET_BIND_SERVICE,
			},
			RootID: 5000,
		}
		rawCap := capData.ToString()
		if err := h.vfsObj.SetXattrAt(h.sctx, h.rootCreds, pop, &vfs.SetXattrOptions{
			Name:  linux.XATTR_SECURITY_CAPABILITY,
			Value: rawCap,
		}); err != nil {
			t.Fatalf("%s: set security.capability: %v", kind, err)
		}

		var out parityOutcome
		_, out.rawCapFalseErr = h.vfsObj.GetXattrAt(h.sctx, h.childCreds, pop, &vfs.GetXattrOptions{
			Name: linux.XATTR_SECURITY_CAPABILITY,
		})
		out.rawCapTrueVal, err = h.vfsObj.GetXattrAt(h.sctx, h.childCreds, pop, &vfs.GetXattrOptions{
			Name:          linux.XATTR_SECURITY_CAPABILITY,
			RawCapability: true,
		})
		if err != nil {
			t.Fatalf("%s: GetXattrAt(RawCapability=true): %v", kind, err)
		}
		if out.rawCapTrueVal != rawCap {
			t.Fatalf("%s: GetXattrAt(RawCapability=true) = %x, want %x", kind, out.rawCapTrueVal, rawCap)
		}

		out.rootList, err = h.vfsObj.ListXattrAt(h.sctx, h.rootCreds, pop, 0)
		if err != nil {
			t.Fatalf("%s: root ListXattrAt: %v", kind, err)
		}
		slices.Sort(out.rootList)

		out.userList, err = h.vfsObj.ListXattrAt(h.sctx, h.userCreds, pop, 0)
		if err != nil {
			t.Fatalf("%s: user ListXattrAt: %v", kind, err)
		}
		slices.Sort(out.userList)

		_, out.userGetTrusted = h.vfsObj.GetXattrAt(h.sctx, h.userCreds, pop, &vfs.GetXattrOptions{
			Name: "trusted.secret",
		})
		out.userSetTrusted = h.vfsObj.SetXattrAt(h.sctx, h.userCreds, pop, &vfs.SetXattrOptions{
			Name:  "trusted.other",
			Value: "x",
		})

		// ClearPrivs via SetStatAt as unprivileged owner must clear SUID and SGID.
		if err := h.vfsObj.SetStatAt(h.sctx, h.userCreds, pop, &vfs.SetStatOptions{
			Stat:       linux.Statx{Mask: linux.STATX_SIZE, Size: 0},
			ClearPrivs: true,
		}); err != nil {
			t.Fatalf("%s: SetStatAt(ClearPrivs=true): %v", kind, err)
		}
		st, err := h.vfsObj.StatAt(h.sctx, h.rootCreds, pop, &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			t.Fatalf("%s: StatAt: %v", kind, err)
		}
		out.modeAfterClear = st.Mode & 0o7777

		// Read-only mount rejects file creation with EROFS.
		ro := newHarness(t, kind, true)
		defer ro.cleanup()
		roPop := &vfs.PathOperation{
			Root:  ro.root,
			Start: ro.root,
			Path:  fspath.Parse("denied"),
		}
		roFD, roErr := ro.vfsObj.OpenAt(ro.sctx, ro.rootCreds, roPop, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT,
			Mode:  0o644,
		})
		if roFD != nil {
			roFD.DecRef(ro.sctx)
		}
		out.roCreateErr = roErr
		return out
	}

	oracle := runContract(t, "tmpfs")
	if !linuxerr.Equals(linuxerr.EOVERFLOW, oracle.rawCapFalseErr) {
		t.Fatalf("tmpfs oracle RawCapability=false = %v, want EOVERFLOW", oracle.rawCapFalseErr)
	}
	if oracle.modeAfterClear != 0o755 {
		t.Fatalf("tmpfs oracle modeAfterClear = %#o, want 0755", oracle.modeAfterClear)
	}
	if !linuxerr.Equals(linuxerr.EROFS, oracle.roCreateErr) {
		t.Fatalf("tmpfs oracle read-only create = %v, want EROFS", oracle.roCreateErr)
	}

	for _, kind := range []string{"hostfs", "ext4lite"} {
		t.Run(kind, func(t *testing.T) {
			got := runContract(t, kind)
			if !errors.Is(got.rawCapFalseErr, oracle.rawCapFalseErr) {
				t.Errorf("RawCapability=false err = %v, tmpfs oracle = %v", got.rawCapFalseErr, oracle.rawCapFalseErr)
			}
			if got.rawCapTrueVal != oracle.rawCapTrueVal {
				t.Errorf("RawCapability=true payload mismatch with tmpfs oracle")
			}
			if !slices.Equal(got.rootList, oracle.rootList) {
				t.Errorf("root ListXattrAt = %v, tmpfs oracle = %v", got.rootList, oracle.rootList)
			}
			if !slices.Equal(got.userList, oracle.userList) {
				t.Errorf("user ListXattrAt = %v, tmpfs oracle = %v", got.userList, oracle.userList)
			}
			if !errors.Is(got.userGetTrusted, oracle.userGetTrusted) {
				t.Errorf("user GetXattrAt(trusted.*) = %v, tmpfs oracle = %v", got.userGetTrusted, oracle.userGetTrusted)
			}
			if !errors.Is(got.userSetTrusted, oracle.userSetTrusted) {
				t.Errorf("user SetXattrAt(trusted.*) = %v, tmpfs oracle = %v", got.userSetTrusted, oracle.userSetTrusted)
			}
			if got.modeAfterClear != oracle.modeAfterClear {
				t.Errorf("ClearPrivs mode = %#o, tmpfs oracle = %#o", got.modeAfterClear, oracle.modeAfterClear)
			}
			if !errors.Is(got.roCreateErr, oracle.roCreateErr) {
				t.Errorf("read-only create err = %v, tmpfs oracle = %v", got.roCreateErr, oracle.roCreateErr)
			}
		})
	}
}

// TestCustomVFSLandlockParityWithTmpfs verifies that hostfs and ext4lite match
// upstream tmpfs on Landlock object identity, ancestor walks across renames,
// and hard-link slot sharing.
func TestCustomVFSLandlockParityWithTmpfs(t *testing.T) {
	t.Parallel()

	type landlockOutcome struct {
		allowedReadErr         error
		ungrantedWriteErr      error
		outsideReadErr         error
		movedOutReadErr        error
		renamedDirStayErr      error
		hardLinkTargetReadOk   error
		exchangedInReadErr     error
		exchangedOutReadErr    error
		tmpLinkedReadErr       error
		unlinkedDeadAncReadErr error
	}

	runContract := func(t *testing.T, kind string) landlockOutcome {
		t.Helper()
		mf := newTestMemoryFile(t, "vfs-landlock-"+kind)
		clock := &ktime.SyntheticClock{}
		clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
		rootNS := auth.NewRootUserNamespace()
		rootCreds := auth.NewRootCredentials(rootNS)
		baseCtx := newTestSentryContext(t, mf, clock, rootCreds)

		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(baseCtx); err != nil {
			t.Fatalf("vfs.Init: %v", err)
		}
		defer vfsObj.Release(baseCtx)

		mopts := &vfs.MountOptions{}
		var fsName string
		switch kind {
		case "tmpfs":
			fsName = tmpfs.Name
			vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		case "hostfs":
			fsName = hostfs.Name
			ws, err := hostfs.OpenWorkspace(t.TempDir(), false)
			if err != nil {
				t.Fatalf("OpenWorkspace: %v", err)
			}
			defer func() { _ = ws.Close() }()
			vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			mopts.GetFilesystemOptions.InternalData = hostfs.InternalFilesystemOptions{Workspace: ws}
		case "ext4lite":
			fsName = ext4lite.Name
			imgPath := filepath.Join(t.TempDir(), "landlock.ext4")
			f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatalf("OpenFile(%s): %v", imgPath, err)
			}
			vol, err := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{})
			if err != nil {
				_ = f.Close()
				t.Fatalf("OpenVolume: %v", err)
			}
			defer func() { _ = vol.Close() }()
			vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			mopts.GetFilesystemOptions.InternalData = ext4lite.InternalFilesystemOptions{Volume: vol}
		default:
			t.Fatalf("unknown kind %q", kind)
		}

		mntns, err := vfsObj.NewMountNamespace(baseCtx, rootCreds, "", fsName, mopts, nil)
		if err != nil {
			t.Fatalf("NewMountNamespace(%s): %v", kind, err)
		}
		defer mntns.DecRef(baseCtx)
		sctx := vfs.WithMountNamespace(gvcontext.WithValue(baseCtx, uniqueid.CtxInotifyCookie, uint32(1)), mntns)
		root := mntns.Root(sctx)
		defer root.DecRef(sctx)

		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
		}
		mustMkdir := func(p string) {
			t.Helper()
			if err := vfsObj.MkdirAt(sctx, rootCreds, pop(p), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("%s: MkdirAt(%s): %v", kind, p, err)
			}
		}
		mustCreate := func(p string) {
			t.Helper()
			fd, err := vfsObj.OpenAt(sctx, rootCreds, pop(p), &vfs.OpenOptions{
				Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
				Mode:  0o644,
			})
			if err != nil {
				t.Fatalf("%s: OpenAt(%s): %v", kind, p, err)
			}
			fd.DecRef(sctx)
		}
		mustDentry := func(p string) vfs.VirtualDentry {
			t.Helper()
			vd, err := vfsObj.GetDentryAt(sctx, rootCreds, pop(p), &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("%s: GetDentryAt(%s): %v", kind, p, err)
			}
			return vd
		}

		mustMkdir("allowed")
		mustMkdir("allowed/sub")
		mustCreate("allowed/sub/file")
		mustCreate("allowed/stay")
		mustMkdir("denied")
		mustCreate("denied/file")
		mustCreate("link_src")
		if err := vfsObj.LinkAt(sctx, rootCreds, pop("link_src"), pop("link_dst")); err != nil {
			t.Fatalf("%s: LinkAt: %v", kind, err)
		}

		allowedVD := mustDentry("allowed")
		defer allowedVD.DecRef(sctx)
		subFileVD := mustDentry("allowed/sub/file")
		defer subFileVD.DecRef(sctx)
		stayFileVD := mustDentry("allowed/stay")
		defer stayFileVD.DecRef(sctx)
		deniedFileVD := mustDentry("denied/file")
		defer deniedFileVD.DecRef(sctx)
		linkSrcVD := mustDentry("link_src")
		defer linkSrcVD.DecRef(sctx)
		linkDstVD := mustDentry("link_dst")
		defer linkDstVD.DecRef(sctx)

		ruleset := vfsObj.NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_READ_FILE | linux.LANDLOCK_ACCESS_FS_WRITE_FILE)
		defer ruleset.Release(sctx)

		allowedObj, err := allowedVD.Mount().Filesystem().LandlockObject(allowedVD.Dentry())
		if err != nil {
			t.Fatalf("%s: LandlockObject(allowed): %v", kind, err)
		}
		ruleset.AddRule(sctx, allowedObj, linux.LANDLOCK_ACCESS_FS_READ_FILE)

		linkObj, err := linkSrcVD.Mount().Filesystem().LandlockObject(linkSrcVD.Dentry())
		if err != nil {
			t.Fatalf("%s: LandlockObject(link_src): %v", kind, err)
		}
		ruleset.AddRule(sctx, linkObj, linux.LANDLOCK_ACCESS_FS_READ_FILE)

		dom, err := vfs.StackLandlockDomain(nil, ruleset)
		if err != nil {
			t.Fatalf("%s: StackLandlockDomain: %v", kind, err)
		}
		defer dom.DecRef(sctx)

		var out landlockOutcome
		out.allowedReadErr = dom.CheckAccessFS(sctx, subFileVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		out.ungrantedWriteErr = dom.CheckAccessFS(sctx, subFileVD, linux.LANDLOCK_ACCESS_FS_WRITE_FILE, nil)
		out.outsideReadErr = dom.CheckAccessFS(sctx, deniedFileVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		out.hardLinkTargetReadOk = dom.CheckAccessFS(sctx, linkDstVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)

		if err := vfsObj.RenameAt(sctx, rootCreds, pop("allowed/sub"), pop("moved_sub"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("%s: RenameAt(allowed/sub -> moved_sub): %v", kind, err)
		}
		if err := vfsObj.RenameAt(sctx, rootCreds, pop("allowed"), pop("renamed_allowed"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("%s: RenameAt(allowed -> renamed_allowed): %v", kind, err)
		}

		out.movedOutReadErr = dom.CheckAccessFS(sctx, subFileVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		out.renamedDirStayErr = dom.CheckAccessFS(sctx, stayFileVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)

		// RENAME_EXCHANGE swaps a file inside renamed_allowed with one outside it.
		mustCreate("renamed_allowed/ex_a")
		mustCreate("denied/ex_b")
		exAVD := mustDentry("renamed_allowed/ex_a")
		defer exAVD.DecRef(sctx)
		exBVD := mustDentry("denied/ex_b")
		defer exBVD.DecRef(sctx)
		if err := vfsObj.RenameAt(sctx, rootCreds, pop("renamed_allowed/ex_a"), pop("denied/ex_b"), &vfs.RenameOptions{Flags: linux.RENAME_EXCHANGE}); err != nil {
			t.Fatalf("%s: RENAME_EXCHANGE: %v", kind, err)
		}
		out.exchangedInReadErr = dom.CheckAccessFS(sctx, exBVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		out.exchangedOutReadErr = dom.CheckAccessFS(sctx, exAVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)

		// O_TMPFILE linked into renamed_allowed inherits ancestor grant on
		// filesystems that implement O_TMPFILE (hostfs and ext4lite; upstream
		// tmpfs returns EOPNOTSUPP).
		if kind != "tmpfs" {
			tmpFD, err := vfsObj.OpenAt(sctx, rootCreds, pop("."), &vfs.OpenOptions{
				Flags: linux.O_RDWR | linux.O_TMPFILE | linux.O_DIRECTORY,
				Mode:  0o644,
			})
			if err != nil {
				t.Fatalf("%s: OpenAt(O_TMPFILE): %v", kind, err)
			}
			defer tmpFD.DecRef(sctx)
			tmpOld := &vfs.PathOperation{Root: root, Start: tmpFD.VirtualDentry(), Path: fspath.Path{}}
			if err := vfsObj.LinkAt(sctx, rootCreds, tmpOld, pop("renamed_allowed/linked_tmp")); err != nil {
				t.Fatalf("%s: LinkAt(O_TMPFILE): %v", kind, err)
			}
			tmpLinkedVD := mustDentry("renamed_allowed/linked_tmp")
			defer tmpLinkedVD.DecRef(sctx)
			out.tmpLinkedReadErr = dom.CheckAccessFS(sctx, tmpLinkedVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		}

		// Unlinking a file keeps WalkAncestors working on an existing dentry reference.
		if err := vfsObj.UnlinkAt(sctx, rootCreds, pop("renamed_allowed/stay")); err != nil {
			t.Fatalf("%s: UnlinkAt(renamed_allowed/stay): %v", kind, err)
		}
		out.unlinkedDeadAncReadErr = dom.CheckAccessFS(sctx, stayFileVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
		return out
	}

	oracle := runContract(t, "tmpfs")
	if oracle.allowedReadErr != nil {
		t.Fatalf("tmpfs oracle allowedReadErr = %v, want nil", oracle.allowedReadErr)
	}
	if !linuxerr.Equals(linuxerr.EACCES, oracle.ungrantedWriteErr) {
		t.Fatalf("tmpfs oracle ungrantedWriteErr = %v, want EACCES", oracle.ungrantedWriteErr)
	}
	if !linuxerr.Equals(linuxerr.EACCES, oracle.outsideReadErr) {
		t.Fatalf("tmpfs oracle outsideReadErr = %v, want EACCES", oracle.outsideReadErr)
	}
	if !linuxerr.Equals(linuxerr.EACCES, oracle.movedOutReadErr) {
		t.Fatalf("tmpfs oracle movedOutReadErr = %v, want EACCES", oracle.movedOutReadErr)
	}
	if oracle.renamedDirStayErr != nil {
		t.Fatalf("tmpfs oracle renamedDirStayErr = %v, want nil", oracle.renamedDirStayErr)
	}
	if oracle.hardLinkTargetReadOk != nil {
		t.Fatalf("tmpfs oracle hardLinkTargetReadOk = %v, want nil", oracle.hardLinkTargetReadOk)
	}
	if oracle.exchangedInReadErr != nil {
		t.Fatalf("tmpfs oracle exchangedInReadErr = %v, want nil", oracle.exchangedInReadErr)
	}
	if !linuxerr.Equals(linuxerr.EACCES, oracle.exchangedOutReadErr) {
		t.Fatalf("tmpfs oracle exchangedOutReadErr = %v, want EACCES", oracle.exchangedOutReadErr)
	}
	if oracle.tmpLinkedReadErr != nil {
		t.Fatalf("tmpfs oracle tmpLinkedReadErr = %v, want nil", oracle.tmpLinkedReadErr)
	}
	if oracle.unlinkedDeadAncReadErr != nil {
		t.Fatalf("tmpfs oracle unlinkedDeadAncReadErr = %v, want nil", oracle.unlinkedDeadAncReadErr)
	}

	for _, kind := range []string{"hostfs", "ext4lite"} {
		t.Run(kind, func(t *testing.T) {
			got := runContract(t, kind)
			if !errors.Is(got.allowedReadErr, oracle.allowedReadErr) {
				t.Errorf("allowedReadErr = %v, tmpfs oracle = %v", got.allowedReadErr, oracle.allowedReadErr)
			}
			if !errors.Is(got.ungrantedWriteErr, oracle.ungrantedWriteErr) {
				t.Errorf("ungrantedWriteErr = %v, tmpfs oracle = %v", got.ungrantedWriteErr, oracle.ungrantedWriteErr)
			}
			if !errors.Is(got.outsideReadErr, oracle.outsideReadErr) {
				t.Errorf("outsideReadErr = %v, tmpfs oracle = %v", got.outsideReadErr, oracle.outsideReadErr)
			}
			if !errors.Is(got.movedOutReadErr, oracle.movedOutReadErr) {
				t.Errorf("movedOutReadErr = %v, tmpfs oracle = %v", got.movedOutReadErr, oracle.movedOutReadErr)
			}
			if !errors.Is(got.renamedDirStayErr, oracle.renamedDirStayErr) {
				t.Errorf("renamedDirStayErr = %v, tmpfs oracle = %v", got.renamedDirStayErr, oracle.renamedDirStayErr)
			}
			if !errors.Is(got.hardLinkTargetReadOk, oracle.hardLinkTargetReadOk) {
				t.Errorf("hardLinkTargetReadOk = %v, tmpfs oracle = %v", got.hardLinkTargetReadOk, oracle.hardLinkTargetReadOk)
			}
			if !errors.Is(got.exchangedInReadErr, oracle.exchangedInReadErr) {
				t.Errorf("exchangedInReadErr = %v, tmpfs oracle = %v", got.exchangedInReadErr, oracle.exchangedInReadErr)
			}
			if !errors.Is(got.exchangedOutReadErr, oracle.exchangedOutReadErr) {
				t.Errorf("exchangedOutReadErr = %v, tmpfs oracle = %v", got.exchangedOutReadErr, oracle.exchangedOutReadErr)
			}
			if !errors.Is(got.tmpLinkedReadErr, oracle.tmpLinkedReadErr) {
				t.Errorf("tmpLinkedReadErr = %v, tmpfs oracle = %v", got.tmpLinkedReadErr, oracle.tmpLinkedReadErr)
			}
			if !errors.Is(got.unlinkedDeadAncReadErr, oracle.unlinkedDeadAncReadErr) {
				t.Errorf("unlinkedDeadAncReadErr = %v, tmpfs oracle = %v", got.unlinkedDeadAncReadErr, oracle.unlinkedDeadAncReadErr)
			}
		})
	}
}

// TestOverlayLandlockHardLinksOnCustomUpperFS verifies that overlay identifies
// ext4lite ("ext4") and hostfs upper layers by inode so hard links share one
// LandlockObject, matching upstream tmpfs upper layers.
func TestOverlayLandlockHardLinksOnCustomUpperFS(t *testing.T) {
	t.Parallel()

	runCase := func(t *testing.T, upperKind string) error {
		t.Helper()
		mf := newTestMemoryFile(t, "ovl-landlock-"+upperKind)
		clock := &ktime.SyntheticClock{}
		clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
		creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
		baseCtx := newTestSentryContext(t, mf, clock, creds)

		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(baseCtx); err != nil {
			t.Fatalf("vfs.Init: %v", err)
		}
		defer vfsObj.Release(baseCtx)
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		lowerFS, lowerRootD, err := tmpfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			t.Fatalf("lower tmpfs: %v", err)
		}
		lowerMnt := vfsObj.NewDisconnectedMount(lowerFS, lowerRootD, &vfs.MountOptions{ReadOnly: true})
		lowerFS.DecRef(baseCtx)
		lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerRootD)
		defer lowerVD.DecRef(baseCtx)

		var upperFS *vfs.Filesystem
		var upperRootD *vfs.Dentry
		switch upperKind {
		case "tmpfs":
			upperFS, upperRootD, err = tmpfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		case "hostfs":
			ws, werr := hostfs.OpenWorkspace(t.TempDir(), false)
			if werr != nil {
				t.Fatalf("OpenWorkspace: %v", werr)
			}
			defer func() { _ = ws.Close() }()
			vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			upperFS, upperRootD, err = hostfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, creds, "", vfs.GetFilesystemOptions{
				InternalData: hostfs.InternalFilesystemOptions{Workspace: ws},
			})
		case "ext4lite":
			imgPath := filepath.Join(t.TempDir(), "ovl-upper.ext4")
			f, ferr := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE, 0o600)
			if ferr != nil {
				t.Fatalf("OpenFile: %v", ferr)
			}
			vol, verr := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{})
			if verr != nil {
				_ = f.Close()
				t.Fatalf("OpenVolume: %v", verr)
			}
			defer func() { _ = vol.Close() }()
			vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			upperFS, upperRootD, err = ext4lite.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, creds, "", vfs.GetFilesystemOptions{
				InternalData: ext4lite.InternalFilesystemOptions{Volume: vol},
			})
		default:
			t.Fatalf("unknown upperKind %q", upperKind)
		}
		if err != nil {
			t.Fatalf("upper %s: %v", upperKind, err)
		}
		upperMnt := vfsObj.NewDisconnectedMount(upperFS, upperRootD, &vfs.MountOptions{})
		upperFS.DecRef(baseCtx)
		upperVD := vfs.MakeVirtualDentry(upperMnt, upperRootD)
		defer upperVD.DecRef(baseCtx)

		mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", overlay.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: overlay.FilesystemOptions{
					UpperRoot:  upperVD,
					LowerRoots: []vfs.VirtualDentry{lowerVD},
				},
			},
		}, nil)
		if err != nil {
			t.Fatalf("overlay NewMountNamespace(%s): %v", upperKind, err)
		}
		defer mntns.DecRef(baseCtx)
		sctx := vfs.WithMountNamespace(baseCtx, mntns)
		root := mntns.Root(sctx)
		defer root.DecRef(sctx)

		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
		}
		fd, err := vfsObj.OpenAt(sctx, creds, pop("orig"), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			Mode:  0o644,
		})
		if err != nil {
			t.Fatalf("OpenAt(orig): %v", err)
		}
		fd.DecRef(sctx)

		origVD, err := vfsObj.GetDentryAt(sctx, creds, pop("orig"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(orig): %v", err)
		}
		defer origVD.DecRef(sctx)

		ruleset := vfsObj.NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_READ_FILE)
		defer ruleset.Release(sctx)
		obj, err := origVD.Mount().Filesystem().LandlockObject(origVD.Dentry())
		if err != nil {
			t.Fatalf("LandlockObject(orig): %v", err)
		}
		ruleset.AddRule(sctx, obj, linux.LANDLOCK_ACCESS_FS_READ_FILE)

		dom, err := vfs.StackLandlockDomain(nil, ruleset)
		if err != nil {
			t.Fatalf("StackLandlockDomain: %v", err)
		}
		defer dom.DecRef(sctx)

		if err := vfsObj.LinkAt(sctx, creds, pop("orig"), pop("alias")); err != nil {
			t.Fatalf("LinkAt(orig -> alias): %v", err)
		}
		aliasVD, err := vfsObj.GetDentryAt(sctx, creds, pop("alias"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(alias): %v", err)
		}
		defer aliasVD.DecRef(sctx)

		return dom.CheckAccessFS(sctx, aliasVD, linux.LANDLOCK_ACCESS_FS_READ_FILE, nil)
	}

	if err := runCase(t, "tmpfs"); err != nil {
		t.Fatalf("tmpfs upper oracle alias CheckAccessFS = %v, want nil", err)
	}
	for _, kind := range []string{"hostfs", "ext4lite"} {
		t.Run(kind, func(t *testing.T) {
			if err := runCase(t, kind); err != nil {
				t.Errorf("%s upper overlay alias CheckAccessFS = %v, want nil", kind, err)
			}
		})
	}
}

// TestStdioMountIsInternalForLandlock verifies that openStdioFDs places stdin,
// stdout, and stderr on an internal mount so Landlock rules cannot name them
// and restricting domains do not block stdio reopens.
func TestStdioMountIsInternalForLandlock(t *testing.T) {
	t.Parallel()

	mf := newTestMemoryFile(t, "stdio-landlock")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(sctx)

	var outBuf, errBuf bytes.Buffer
	fds, err := openStdioFDs(sctx, vfsObj, creds, bytes.NewReader(nil), &outBuf, &errBuf, nil, nil)
	if err != nil {
		t.Fatalf("openStdioFDs: %v", err)
	}
	defer func() {
		for _, fd := range fds {
			if fd != nil {
				fd.DecRef(sctx)
			}
		}
	}()

	ruleset := vfsObj.NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_V1)
	defer ruleset.Release(sctx)
	dom, err := vfs.StackLandlockDomain(nil, ruleset)
	if err != nil {
		t.Fatalf("StackLandlockDomain: %v", err)
	}
	defer dom.DecRef(sctx)

	for i, fd := range fds {
		mnt := fd.Mount()
		if !mnt.IsInternal() {
			t.Errorf("stdio fd %d mount IsInternal() = false, want true", i)
		}
		if mnt.LandlockNameable() {
			t.Errorf("stdio fd %d mount LandlockNameable() = true, want false", i)
		}
		if err := dom.CheckAccessFS(sctx, fd.VirtualDentry(), linux.LANDLOCK_ACCESS_FS_READ_FILE|linux.LANDLOCK_ACCESS_FS_WRITE_FILE, nil); err != nil {
			t.Errorf("stdio fd %d CheckAccessFS under empty V1 domain = %v, want nil", i, err)
		}
	}
}

// TestOverlayNoxattrAndRenameParityAcrossCustomUpperFS verifies upstream
// overlay xattr probing (#14073) across tmpfs, hostfs, and ext4lite upper
// layers: root mounts clean up the probe attribute and rename merged
// directories, pre-existing opaque markers survive mount, unprivileged mounts
// without userxattr return EXDEV instead of panicking, unprivileged userxattr
// mounts rename merged directories, and sticky upper roots owned by another
// user preserve noxattrInconclusive parity for pure-upper directory renames.
func TestOverlayNoxattrAndRenameParityAcrossCustomUpperFS(t *testing.T) {
	t.Parallel()

	type upperMount struct {
		vd      vfs.VirtualDentry
		cleanup func()
	}

	openUpper := func(t *testing.T, baseCtx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, rootCreds *auth.Credentials, kind string) upperMount {
		t.Helper()
		var (
			fs      *vfs.Filesystem
			rootD   *vfs.Dentry
			err     error
			closeFn func()
		)
		switch kind {
		case "tmpfs":
			fs, rootD, err = tmpfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, rootCreds, "", vfs.GetFilesystemOptions{})
		case "hostfs":
			ws, werr := hostfs.OpenWorkspace(t.TempDir(), false)
			if werr != nil {
				t.Fatalf("OpenWorkspace: %v", werr)
			}
			closeFn = func() { _ = ws.Close() }
			vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			fs, rootD, err = hostfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, rootCreds, "", vfs.GetFilesystemOptions{
				InternalData: hostfs.InternalFilesystemOptions{Workspace: ws},
			})
		case "ext4lite":
			imgPath := filepath.Join(t.TempDir(), "ovl-noxattr.ext4")
			f, ferr := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE, 0o600)
			if ferr != nil {
				t.Fatalf("OpenFile: %v", ferr)
			}
			vol, verr := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{})
			if verr != nil {
				_ = f.Close()
				t.Fatalf("OpenVolume: %v", verr)
			}
			closeFn = func() { _ = vol.Close() }
			vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			fs, rootD, err = ext4lite.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, rootCreds, "", vfs.GetFilesystemOptions{
				InternalData: ext4lite.InternalFilesystemOptions{Volume: vol},
			})
		default:
			t.Fatalf("unknown upperKind %q", kind)
		}
		if err != nil {
			if closeFn != nil {
				closeFn()
			}
			t.Fatalf("open upper %s: %v", kind, err)
		}
		mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
		fs.DecRef(baseCtx)
		vd := vfs.MakeVirtualDentry(mnt, rootD)
		return upperMount{
			vd: vd,
			cleanup: func() {
				vd.DecRef(baseCtx)
				if closeFn != nil {
					closeFn()
				}
			},
		}
	}

	type scenarioOpts struct {
		mountCreds    *auth.Credentials
		data          string
		preSetOpaque  bool
		lowerUID      *uint32
		upperUID      *uint32
		upperMode     uint16
		checkPureMove bool
	}

	runScenario := func(t *testing.T, upperKind string, opts scenarioOpts) (renameErr, pureMoveErr error, upperOpaqueAfter string, upperOpaqueErr error) {
		t.Helper()
		mf := newTestMemoryFile(t, "ovl-noxattr-"+upperKind)
		clock := &ktime.SyntheticClock{}
		clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
		rootCreds := auth.NewRootCredentials(auth.NewRootUserNamespace())
		baseCtx := newTestSentryContext(t, mf, clock, rootCreds)

		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(baseCtx); err != nil {
			t.Fatalf("vfs.Init: %v", err)
		}
		defer vfsObj.Release(baseCtx)
		vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		lowerFS, lowerRootD, err := tmpfs.FilesystemType{}.GetFilesystem(baseCtx, vfsObj, rootCreds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			t.Fatalf("lower tmpfs: %v", err)
		}
		lowerMnt := vfsObj.NewDisconnectedMount(lowerFS, lowerRootD, &vfs.MountOptions{})
		lowerFS.DecRef(baseCtx)
		lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerRootD)
		defer lowerVD.DecRef(baseCtx)

		for _, dir := range []string{"merged", "merged_parent"} {
			if err := vfsObj.MkdirAt(baseCtx, rootCreds, &vfs.PathOperation{
				Root:  lowerVD,
				Start: lowerVD,
				Path:  fspath.Parse(dir),
			}, &vfs.MkdirOptions{Mode: 0o777}); err != nil {
				t.Fatalf("lower MkdirAt(%s): %v", dir, err)
			}
		}
		if opts.lowerUID != nil {
			for _, p := range []string{"", "merged", "merged_parent"} {
				pop := &vfs.PathOperation{Root: lowerVD, Start: lowerVD}
				if p != "" {
					pop.Path = fspath.Parse(p)
				}
				if err := vfsObj.SetStatAt(baseCtx, rootCreds, pop, &vfs.SetStatOptions{
					Stat: linux.Statx{
						Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
						UID:  *opts.lowerUID,
						GID:  *opts.lowerUID,
						Mode: 0o755,
					},
				}); err != nil {
					t.Fatalf("lower SetStatAt(%q): %v", p, err)
				}
			}
		}

		upper := openUpper(t, baseCtx, vfsObj, rootCreds, upperKind)
		defer upper.cleanup()

		upperRootPop := &vfs.PathOperation{Root: upper.vd, Start: upper.vd}
		if opts.upperUID != nil {
			mode := opts.upperMode
			if mode == 0 {
				mode = 0o755
			}
			if err := vfsObj.SetStatAt(baseCtx, rootCreds, upperRootPop, &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE,
					UID:  *opts.upperUID,
					GID:  *opts.upperUID,
					Mode: mode,
				},
			}); err != nil {
				t.Fatalf("%s upper SetStatAt: %v", upperKind, err)
			}
		}

		opaqueName := linux.XATTR_TRUSTED_PREFIX + "overlay.opaque"
		if opts.data == "userxattr" {
			opaqueName = linux.XATTR_USER_PREFIX + "overlay.opaque"
		}
		if opts.preSetOpaque {
			if err := vfsObj.SetXattrAt(baseCtx, rootCreds, upperRootPop, &vfs.SetXattrOptions{
				Name:  opaqueName,
				Value: "y",
			}); err != nil {
				t.Fatalf("%s pre-set %s: %v", upperKind, opaqueName, err)
			}
		}

		mntns, err := vfsObj.NewMountNamespace(baseCtx, opts.mountCreds, "", overlay.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				Data: opts.data,
				InternalData: overlay.FilesystemOptions{
					UpperRoot:  upper.vd,
					LowerRoots: []vfs.VirtualDentry{lowerVD},
				},
			},
		}, nil)
		if err != nil {
			t.Fatalf("overlay NewMountNamespace(%s, data=%q): %v", upperKind, opts.data, err)
		}
		defer mntns.DecRef(baseCtx)

		upperOpaqueAfter, upperOpaqueErr = vfsObj.GetXattrAt(baseCtx, rootCreds, upperRootPop, &vfs.GetXattrOptions{
			Name: opaqueName,
		})

		sctx := vfs.WithMountNamespace(gvcontext.WithValue(baseCtx, uniqueid.CtxInotifyCookie, uint32(1)), mntns)
		root := mntns.Root(sctx)
		defer root.DecRef(sctx)

		oldPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("merged")}
		newPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("merged_renamed")}
		renameErr = vfsObj.RenameAt(sctx, opts.mountCreds, oldPop, newPop, &vfs.RenameOptions{})
		if opts.checkPureMove {
			purePop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("pure_upper")}
			if err := vfsObj.MkdirAt(sctx, opts.mountCreds, purePop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("%s MkdirAt(pure_upper): %v", upperKind, err)
			}
			dstPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("merged_parent/pure_upper_moved")}
			pureMoveErr = vfsObj.RenameAt(sctx, opts.mountCreds, purePop, dstPop, &vfs.RenameOptions{})
		}
		return renameErr, pureMoveErr, upperOpaqueAfter, upperOpaqueErr
	}

	rootNS := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(rootNS)
	rootUID := uint32(0)
	unprivUID := uint32(1000)
	unprivCreds := auth.NewUserCredentials(auth.KUID(unprivUID), auth.KGID(unprivUID), nil, nil, rootNS)

	for _, kind := range []string{"tmpfs", "hostfs", "ext4lite"} {
		t.Run(kind+"/root_probe_cleanup_and_rename", func(t *testing.T) {
			renameErr, _, _, opaqueErr := runScenario(t, kind, scenarioOpts{mountCreds: rootCreds})
			if !linuxerr.Equals(linuxerr.ENODATA, opaqueErr) {
				t.Errorf("upper root trusted.overlay.opaque after mount err = %v, want ENODATA", opaqueErr)
			}
			if renameErr != nil {
				t.Errorf("merged directory RenameAt = %v, want nil", renameErr)
			}
		})

		t.Run(kind+"/preserves_preexisting_opaque", func(t *testing.T) {
			_, _, val, opaqueErr := runScenario(t, kind, scenarioOpts{mountCreds: rootCreds, preSetOpaque: true})
			if opaqueErr != nil || val != "y" {
				t.Errorf("pre-existing trusted.overlay.opaque = (%q, %v), want (%q, nil)", val, opaqueErr, "y")
			}
		})

		t.Run(kind+"/unpriv_without_userxattr_returns_EXDEV", func(t *testing.T) {
			renameErr, pureMoveErr, _, opaqueErr := runScenario(t, kind, scenarioOpts{
				mountCreds:    unprivCreds,
				lowerUID:      &unprivUID,
				upperUID:      &unprivUID,
				checkPureMove: true,
			})
			if !linuxerr.Equals(linuxerr.ENODATA, opaqueErr) {
				t.Errorf("upper root trusted.overlay.opaque err = %v, want ENODATA", opaqueErr)
			}
			if !linuxerr.Equals(linuxerr.EXDEV, renameErr) {
				t.Errorf("merged directory RenameAt without CAP_SYS_ADMIN = %v, want EXDEV", renameErr)
			}
			if !linuxerr.Equals(linuxerr.EXDEV, pureMoveErr) {
				t.Errorf("pure-upper directory RenameAt into merged parent without userxattr = %v, want EXDEV", pureMoveErr)
			}
		})

		t.Run(kind+"/unpriv_with_userxattr_renames", func(t *testing.T) {
			renameErr, _, _, opaqueErr := runScenario(t, kind, scenarioOpts{
				mountCreds: unprivCreds,
				data:       "userxattr",
				lowerUID:   &unprivUID,
				upperUID:   &unprivUID,
			})
			if !linuxerr.Equals(linuxerr.ENODATA, opaqueErr) {
				t.Errorf("upper root user.overlay.opaque after mount err = %v, want ENODATA", opaqueErr)
			}
			if renameErr != nil {
				t.Errorf("merged directory RenameAt with userxattr = %v, want nil", renameErr)
			}
		})

		t.Run(kind+"/unpriv_userxattr_sticky_root_inconclusive", func(t *testing.T) {
			renameErr, pureMoveErr, _, opaqueErr := runScenario(t, kind, scenarioOpts{
				mountCreds:    unprivCreds,
				data:          "userxattr",
				lowerUID:      &unprivUID,
				upperUID:      &rootUID,
				upperMode:     0o1777,
				checkPureMove: true,
			})
			if !linuxerr.Equals(linuxerr.ENODATA, opaqueErr) {
				t.Errorf("upper root user.overlay.opaque err = %v, want ENODATA", opaqueErr)
			}
			if !linuxerr.Equals(linuxerr.EXDEV, renameErr) {
				t.Errorf("merged directory RenameAt on inconclusive sticky root = %v, want EXDEV", renameErr)
			}
			if pureMoveErr != nil {
				t.Errorf("pure-upper directory RenameAt into merged parent on inconclusive sticky root = %v, want nil", pureMoveErr)
			}
		})
	}
}
