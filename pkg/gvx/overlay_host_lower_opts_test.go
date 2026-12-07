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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestOverlayHostLowerParsesSymlinksAndPerms(t *testing.T) {
	lower := t.TempDir()
	m, err := ParseMount("type=overlay,src=" + lower + ",dst=/w,driver=hostfs,symlinks=contained,perms=host")
	if err != nil {
		t.Fatalf("ParseMount: %v", err)
	}
	if m.HostPath != lower || m.SymlinkMode != SymlinkContained || m.PermMode != HostPermHost {
		t.Fatalf("ParseMount = %+v, want HostPath %q, symlinks contained, perms host", m, lower)
	}
	for _, spec := range []string{
		"type=overlay,src=base,dst=/w,symlinks=contained",
		"type=overlay,src=base,dst=/w,perms=host",
		"type=overlay,src=" + lower + ",dst=/w,driver=hostfs,meta-dir=/m",
		"type=overlay,src=" + lower + ",dst=/w,driver=hostfs,perms=host,symlinks=virtual",
	} {
		if _, err := ParseMount(spec); err == nil {
			t.Errorf("ParseMount(%q) succeeded, want an error", spec)
		}
	}
	cfg := Config{OCICacheDir: t.TempDir(), Mounts: []Mount{{Kind: MountOverlay, VolumeName: "base", SymlinkMode: SymlinkContained, GuestPath: "/w"}}}
	if err := cfg.validateMounts(); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("validateMounts(volume lower with SymlinkMode) = %v, want ErrInvalidConfig", err)
	}
	if runtime.GOOS == "windows" {
		winCfg := Config{OCICacheDir: t.TempDir(), Mounts: []Mount{{Kind: MountOverlay, HostPath: lower, PermMode: HostPermHost, GuestPath: "/w"}}}
		if err := winCfg.validateMounts(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Windows validateMounts(host lower with PermHost) = %v, want ErrInvalidConfig", err)
		}
	}
}

func TestOverlayHostLowerOpensWithModes(t *testing.T) {
	lower := t.TempDir()
	if err := os.WriteFile(filepath.Join(lower, "f"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		m          Mount
		perm       hostfs.PermMode
		sym        hostfs.SymlinkMode
		ignoreMeta bool
		unixOnly   bool
		linuxOnly  bool
	}{
		{"default", Mount{}, hostfs.PermVirtual, hostfs.SymlinkVirtual, true, false, false},
		{"symlinks contained", Mount{SymlinkMode: SymlinkContained}, hostfs.PermVirtual, hostfs.SymlinkContained, true, false, false},
		{"perms host", Mount{PermMode: HostPermHost}, hostfs.PermHost, hostfs.SymlinkContained, true, true, false},
		{"symlinks host", Mount{SymlinkMode: SymlinkHost}, hostfs.PermVirtual, hostfs.SymlinkHost, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unixOnly && runtime.GOOS == "windows" {
				t.Skip("PermHost is unsupported on Windows")
			}
			if tc.linuxOnly && runtime.GOOS != "linux" {
				t.Skip("SymlinkHost is supported on Linux only")
			}
			m := tc.m
			m.Kind, m.HostPath, m.GuestPath = MountOverlay, lower, "/w"
			cfg := Config{OCICacheDir: t.TempDir(), Mounts: []Mount{m}}
			if err := cfg.validateMounts(); err != nil {
				t.Fatalf("validateMounts: %v", err)
			}
			s := &Sandbox{cfg: cfg}
			if err := s.openMounts(); err != nil {
				t.Fatalf("openMounts: %v", err)
			}
			defer s.closeMounts()
			if len(s.mounts) != 1 || s.mounts[0].workspace == nil {
				t.Fatalf("mounts = %+v, want one with a workspace", s.mounts)
			}
			ws := s.mounts[0].workspace
			if !ws.ReadOnly() || ws.PermMode() != tc.perm || ws.SymlinkMode() != tc.sym || ws.IgnoreMeta() != tc.ignoreMeta {
				t.Errorf("workspace ReadOnly=%v PermMode=%q SymlinkMode=%q IgnoreMeta=%v, want true %q %q %v",
					ws.ReadOnly(), ws.PermMode(), ws.SymlinkMode(), ws.IgnoreMeta(), tc.perm, tc.sym, tc.ignoreMeta)
			}
			if _, err := os.Stat(filepath.Join(lower, hostfs.MetaFileName)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("lower gained %s: %v", hostfs.MetaFileName, err)
			}
		})
	}
}

func TestOverlayHostLowerWorkspaceSharingByMode(t *testing.T) {
	lower := t.TempDir()
	mounts := []Mount{
		{Kind: MountOverlay, HostPath: lower, GuestPath: "/a", SymlinkMode: SymlinkVirtual},
		{Kind: MountOverlay, HostPath: lower, GuestPath: "/b", SymlinkMode: SymlinkContained},
		{Kind: MountOverlay, HostPath: lower, GuestPath: "/c", SymlinkMode: SymlinkContained},
	}
	if runtime.GOOS != "windows" {
		mounts = append(mounts,
			Mount{Kind: MountOverlay, HostPath: lower, GuestPath: "/d", PermMode: HostPermHost},
			Mount{Kind: MountOverlay, HostPath: lower, GuestPath: "/e", PermMode: HostPermHost, SymlinkMode: SymlinkContained},
		)
	}
	cfg := Config{OCICacheDir: t.TempDir(), Mounts: mounts}
	if err := cfg.validateMounts(); err != nil {
		t.Fatalf("validateMounts: %v", err)
	}
	s := &Sandbox{cfg: cfg}
	if err := s.openMounts(); err != nil {
		t.Fatalf("openMounts: %v", err)
	}
	defer s.closeMounts()
	if s.mounts[0].workspace == s.mounts[1].workspace {
		t.Fatal("overlays with distinct SymlinkMode reused the same workspace")
	}
	if s.mounts[1].workspace != s.mounts[2].workspace {
		t.Fatal("overlays with identical lower path and modes did not share a workspace")
	}
	if s.mounts[0].workspace.SymlinkMode() != hostfs.SymlinkVirtual || s.mounts[1].workspace.SymlinkMode() != hostfs.SymlinkContained {
		t.Fatalf("workspace modes = (%q, %q), want (virtual, contained)",
			s.mounts[0].workspace.SymlinkMode(), s.mounts[1].workspace.SymlinkMode())
	}
	if runtime.GOOS != "windows" {
		if s.mounts[1].workspace == s.mounts[3].workspace {
			t.Fatal("overlays with distinct PermMode reused the same workspace")
		}
		if s.mounts[3].workspace != s.mounts[4].workspace {
			t.Fatal("PermHost overlays with default vs explicit SymlinkContained did not share a workspace")
		}
	}
}

func TestOverlayParsesScratch(t *testing.T) {
	lower := t.TempDir()
	m, err := ParseMount("type=overlay,src=" + lower + ",dst=/w,driver=hostfs,perms=host,scratch")
	if err != nil {
		t.Fatalf("ParseMount: %v", err)
	}
	if !m.Scratch {
		t.Fatalf("ParseMount = %+v, want Scratch", m)
	}
	for _, spec := range []string{
		"type=bind,src=" + lower + ",dst=/w,scratch",
		"type=overlay,src=" + lower + ",dst=/w,driver=hostfs,scratch=1",
		"type=overlay,src=" + lower + ",dst=/w,driver=hostfs,scratch,scratch",
		"type=overlay,src=" + lower + ",dst=/w,driver=hostfs,readonly,scratch",
	} {
		if _, err := ParseMount(spec); err == nil {
			t.Errorf("ParseMount(%q) succeeded, want an error", spec)
		}
	}
	if err := (Mount{Kind: MountBind, HostPath: lower, GuestPath: "/w", Scratch: true}).validate(); err == nil {
		t.Error("validate(bind with Scratch) = nil, want an error")
	}
	if err := (Mount{Kind: MountOverlay, HostPath: lower, GuestPath: "/w", ReadOnly: true, Scratch: true}).validate(); err == nil {
		t.Error("validate(readonly overlay with Scratch) = nil, want an error")
	}
}

func mountTestOverlaySandboxVFS(t *testing.T, m Mount) (gvcontext.Context, *vfs.VirtualFilesystem, vfs.VirtualDentry, *auth.Credentials, *auth.Credentials) {
	t.Helper()
	cfg := Config{OCICacheDir: t.TempDir(), VolumeDir: t.TempDir(), Mounts: []Mount{m}}
	if err := cfg.validateMounts(); err != nil {
		t.Fatalf("validateMounts: %v", err)
	}
	s := &Sandbox{cfg: cfg}
	if err := s.openMounts(); err != nil {
		t.Fatalf("openMounts: %v", err)
	}
	t.Cleanup(func() { _ = s.closeMounts() })

	memFD, err := memutil.CreateMemFD("gvx-overlay-scratch-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "gvx-overlay-scratch-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	ns := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(ns)
	userCreds := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	rootCtx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		pgalloc.CtxMemoryFile:      mf,
		ktime.CtxRealtimeClock:     clock,
		auth.CtxCredentials:        rootCreds,
		limits.CtxLimits:           limits.NewLimitSet(),
		uniqueid.CtxGlobalUniqueID: uint64(1),
		uniqueid.CtxInotifyCookie:  uint32(1),
	})

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(rootCtx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(rootCtx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4lite.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	var mntns *vfs.MountNamespace
	mountSubfs := func(target, fsName string, opts *vfs.MountOptions) error {
		var mErr error
		mntns, mErr = vfsObj.NewMountNamespace(rootCtx, rootCreds, "", fsName, opts, nil)
		return mErr
	}
	if err := s.mountOverlayUserMount(rootCtx, &vfsObj, rootCreds, s.mounts[0], mountSubfs, map[*ext4lite.Volume]sharedExt4FS{}); err != nil {
		t.Fatalf("mountOverlayUserMount: %v", err)
	}
	rootCtx = vfs.WithMountNamespace(rootCtx, mntns)
	t.Cleanup(func() { mntns.DecRef(rootCtx) })

	ovlRoot := mntns.Root(rootCtx)
	t.Cleanup(func() { ovlRoot.DecRef(rootCtx) })

	return rootCtx, &vfsObj, ovlRoot, rootCreds, userCreds
}

func TestOverlayHostLowerScratchMountVFS(t *testing.T) {
	lower := t.TempDir()
	hostFile := filepath.Join(lower, "readonly.txt")
	if err := os.WriteFile(hostFile, []byte("original-host"), 0o444); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(lower, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(hostFile, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(hostFile, 0o644) })

	for _, tc := range []struct {
		name     string
		ext4Uppr bool
	}{
		{"tmpfs_upper", false},
		{"ext4lite_upper", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Mount{
				Kind:      MountOverlay,
				HostPath:  lower,
				GuestPath: "/work",
				Scratch:   true,
			}
			if tc.ext4Uppr {
				m.UpperImagePath = filepath.Join(t.TempDir(), "upper.ext4")
			}
			if runtime.GOOS != "windows" {
				m.PermMode = HostPermHost
			}
			rootCtx, vfsObj, ovlRoot, _, userCreds := mountTestOverlaySandboxVFS(t, m)
			userCtx := gvcontext.WithValues(rootCtx, map[any]any{auth.CtxCredentials: userCreds})
			pop := func(rel string) *vfs.PathOperation {
				return &vfs.PathOperation{Root: ovlRoot, Start: ovlRoot, Path: fspath.Parse(rel)}
			}

			// Write, read back, set/remove user.* xattr, truncate, and hard-link as UID 1000.
			fd, err := vfsObj.OpenAt(userCtx, userCreds, pop("readonly.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_TRUNC})
			if err != nil {
				t.Fatalf("OpenAt(O_RDWR|O_TRUNC) as UID 1000: %v", err)
			}
			if _, err := fd.Write(userCtx, usermem.BytesIOSequence([]byte("guest-upper")), vfs.WriteOptions{}); err != nil {
				fd.DecRef(userCtx)
				t.Fatalf("Write as UID 1000: %v", err)
			}
			fd.DecRef(userCtx)

			rfd, err := vfsObj.OpenAt(userCtx, userCreds, pop("readonly.txt"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				t.Fatalf("OpenAt(O_RDONLY): %v", err)
			}
			buf := make([]byte, 64)
			n, err := rfd.Read(userCtx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			rfd.DecRef(userCtx)
			if err != nil || string(buf[:n]) != "guest-upper" {
				t.Fatalf("Read overlay readonly.txt = (%q, %v), want (guest-upper, nil)", string(buf[:n]), err)
			}

			if err := vfsObj.SetXattrAt(userCtx, userCreds, pop("readonly.txt"), &vfs.SetXattrOptions{Name: "user.tag", Value: "ext4-ok"}); err != nil {
				t.Fatalf("SetXattrAt(user.tag): %v", err)
			}
			if val, err := vfsObj.GetXattrAt(userCtx, userCreds, pop("readonly.txt"), &vfs.GetXattrOptions{Name: "user.tag", Size: 64}); err != nil || val != "ext4-ok" {
				t.Fatalf("GetXattrAt(user.tag) = (%q, %v), want (ext4-ok, nil)", val, err)
			}
			if err := vfsObj.RemoveXattrAt(userCtx, userCreds, pop("readonly.txt"), "user.tag"); err != nil {
				t.Fatalf("RemoveXattrAt(user.tag): %v", err)
			}
			if err := vfsObj.LinkAt(userCtx, userCreds, pop("readonly.txt"), pop("linked.txt")); err != nil {
				t.Fatalf("LinkAt(readonly.txt -> linked.txt): %v", err)
			}

			newFD, err := vfsObj.OpenAt(userCtx, userCreds, pop("created.txt"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL, Mode: 0o644})
			if err != nil {
				t.Fatalf("create file in host-lower scratch overlay: %v", err)
			}
			newFD.DecRef(userCtx)

			// Host directory lower must stay unmodified and receive no .gvx_meta file.
			gotHost, err := os.ReadFile(hostFile)
			if err != nil {
				t.Fatalf("ReadFile(hostFile): %v", err)
			}
			if string(gotHost) != "original-host" {
				t.Fatalf("host lower file changed to %q, want %q", string(gotHost), "original-host")
			}
			if _, err := os.Stat(filepath.Join(lower, "created.txt")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("host lower gained created.txt: %v", err)
			}
			if _, err := os.Stat(filepath.Join(lower, hostfs.MetaFileName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("host lower gained %s: %v", hostfs.MetaFileName, err)
			}
		})
	}
}

func TestCheckpointManifestOverlayScratchAndModes(t *testing.T) {
	lower := t.TempDir()
	ws, err := hostfs.OpenWorkspaceWithOptions(lower, hostfs.OpenOptions{ReadOnly: true, IgnoreMeta: true})
	if err != nil {
		t.Fatalf("OpenWorkspaceWithOptions: %v", err)
	}
	defer ws.Close()

	makeSB := func(scratch bool, perm HostPermMode, sym SymlinkMode, upperVol *ext4lite.Volume) *Sandbox {
		return &Sandbox{
			mounts: []sandboxMount{{
				Mount: Mount{
					Kind:        MountOverlay,
					HostPath:    lower,
					GuestPath:   "/work",
					Scratch:     scratch,
					PermMode:    perm,
					SymlinkMode: sym,
				},
				workspace:   ws,
				upperVolume: upperVol,
			}},
		}
	}

	sbFull := makeSB(true, HostPermHost, SymlinkHost, nil)
	raw, err := json.Marshal(sandboxManifestMounts(sbFull.mounts))
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var bundle []ManifestMount
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(bundle) != 1 || bundle[0].Kind != "overlay:hostfs:tmpfs" || !bundle[0].Scratch || bundle[0].PermMode != HostPermHost || bundle[0].SymlinkMode != SymlinkHost {
		t.Fatalf("round-tripped manifest = %+v, want overlay:hostfs:tmpfs scratch=true perm=host symlink=host", bundle)
	}

	if err := sbFull.validateManifestMounts(bundle); err != nil {
		t.Fatalf("matching overlay manifest rejected: %v", err)
	}
	if err := makeSB(false, HostPermHost, SymlinkHost, nil).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("Scratch mismatch = %v, want ErrCheckpointManifest", err)
	}
	if err := makeSB(true, HostPermVirtual, SymlinkHost, nil).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("PermMode mismatch = %v, want ErrCheckpointManifest", err)
	}
	if err := makeSB(true, HostPermHost, SymlinkContained, nil).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("SymlinkMode mismatch = %v, want ErrCheckpointManifest", err)
	}

	// Persistent ext4lite upper records overlay:hostfs:ext4lite kind alongside Scratch/modes.
	ext4Bundle := sandboxManifestMounts(makeSB(true, HostPermHost, SymlinkContained, &ext4lite.Volume{}).mounts)
	if len(ext4Bundle) != 1 || ext4Bundle[0].Kind != "overlay:hostfs:ext4lite" || !ext4Bundle[0].Scratch || ext4Bundle[0].PermMode != HostPermHost {
		t.Fatalf("ext4lite upper manifest = %+v, want overlay:hostfs:ext4lite scratch=true perm=host", ext4Bundle)
	}

	// Explicit legacy JSON without scratch, perm_mode, or symlink_mode keys restores as defaults.
	var legacyBundle []ManifestMount
	if err := json.Unmarshal([]byte(`[{"type":"overlay","guest_path":"/work","read_only":false,"kind":"overlay:hostfs:tmpfs"}]`), &legacyBundle); err != nil {
		t.Fatalf("json.Unmarshal legacy: %v", err)
	}
	sbDefault := makeSB(false, HostPermVirtual, SymlinkVirtual, nil)
	if err := sbDefault.validateManifestMounts(legacyBundle); err != nil {
		t.Fatalf("legacy bundle into default overlay config rejected: %v", err)
	}
	if err := makeSB(true, HostPermVirtual, SymlinkVirtual, nil).validateManifestMounts(legacyBundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("legacy bundle into Scratch=true config = %v, want ErrCheckpointManifest", err)
	}

	// Runtime remount --ro on a writable Scratch overlay stays restorable via BackingReadOnly=false.
	sbRemounted := makeSB(true, HostPermVirtual, SymlinkVirtual, nil)
	sbRemounted.mounts[0].ReadOnly = true
	sbRemounted.mounts[0].backingReadOnly = false
	remountManifest := CheckpointManifest{Mounts: sandboxManifestMounts(sbRemounted.mounts)}
	if len(remountManifest.Mounts) != 1 || !remountManifest.Mounts[0].ReadOnly || remountManifest.Mounts[0].BackingReadOnly == nil || *remountManifest.Mounts[0].BackingReadOnly {
		t.Fatalf("remounted scratch manifest = %+v, want ReadOnly=true BackingReadOnly=&false", remountManifest.Mounts)
	}
	restoreCfg := Config{
		OCICacheDir: t.TempDir(),
		Mounts:      []Mount{{Kind: MountOverlay, HostPath: lower, GuestPath: "/work", Scratch: true}},
	}
	if err := restoreCfg.validateMounts(); err != nil {
		t.Fatalf("restoreCfg.validateMounts: %v", err)
	}
	backingRO, err := prepareRestoreConfigMounts(&restoreCfg, remountManifest)
	if err != nil {
		t.Fatalf("prepareRestoreConfigMounts: %v", err)
	}
	if bro, ok := backingRO["/work"]; !ok || bro || !restoreCfg.Mounts[0].ReadOnly {
		t.Fatalf("after prepareRestoreConfigMounts: backingRO=%v mount.ReadOnly=%v, want false and true", backingRO, restoreCfg.Mounts[0].ReadOnly)
	}
	restoredSB := &Sandbox{cfg: restoreCfg, restoreBackingRO: backingRO}
	if err := restoredSB.openMountsWithMode(true); err != nil {
		t.Fatalf("restoredSB.openMountsWithMode: %v", err)
	}
	defer restoredSB.closeMounts()
	if err := restoredSB.validateManifestMounts(remountManifest.Mounts); err != nil {
		t.Fatalf("restoredSB.validateManifestMounts: %v", err)
	}
	if restoredSB.mounts[0].backingReadOnly {
		t.Fatal("restoredSB preserved backingReadOnly=true, want false for subsequent checkpoints")
	}
}
