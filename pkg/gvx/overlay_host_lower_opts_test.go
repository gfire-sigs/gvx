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
}

func TestOverlayHostLowerOpensWithModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PermHost is unsupported on Windows")
	}
	lower := t.TempDir()
	if err := os.WriteFile(filepath.Join(lower, "f"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		m          Mount
		perm       hostfs.PermMode
		sym        hostfs.SymlinkMode
		ignoreMeta bool
	}{
		{"default", Mount{}, hostfs.PermVirtual, hostfs.SymlinkVirtual, true},
		{"perms host", Mount{PermMode: HostPermHost}, hostfs.PermHost, hostfs.SymlinkContained, true},
		{"symlinks contained", Mount{SymlinkMode: SymlinkContained}, hostfs.PermVirtual, hostfs.SymlinkContained, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
	cfg := Config{
		OCICacheDir: t.TempDir(),
		Mounts: []Mount{
			{Kind: MountOverlay, HostPath: lower, GuestPath: "/a", SymlinkMode: SymlinkVirtual},
			{Kind: MountOverlay, HostPath: lower, GuestPath: "/b", SymlinkMode: SymlinkContained},
			{Kind: MountOverlay, HostPath: lower, GuestPath: "/c", SymlinkMode: SymlinkContained},
		},
	}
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

func TestOverlayHostLowerScratchMountVFS(t *testing.T) {
	lower := t.TempDir()
	hostFile := filepath.Join(lower, "readonly.txt")
	if err := os.WriteFile(hostFile, []byte("original-host"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hostFile, 0o644) })

	m := Mount{
		Kind:      MountOverlay,
		HostPath:  lower,
		GuestPath: "/work",
		Scratch:   true,
	}
	if runtime.GOOS != "windows" {
		m.PermMode = HostPermHost
	}
	cfg := Config{OCICacheDir: t.TempDir(), Mounts: []Mount{m}}
	if err := cfg.validateMounts(); err != nil {
		t.Fatalf("validateMounts: %v", err)
	}
	s := &Sandbox{cfg: cfg}
	if err := s.openMounts(); err != nil {
		t.Fatalf("openMounts: %v", err)
	}
	defer s.closeMounts()

	memFD, err := memutil.CreateMemFD("gvx-overlay-scratch-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "gvx-overlay-scratch-test"), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	defer mf.Destroy()

	ns := auth.NewRootUserNamespace()
	rootCreds := auth.NewRootCredentials(ns)
	userCreds := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	baseValues := map[any]any{
		pgalloc.CtxMemoryFile:      mf,
		ktime.CtxRealtimeClock:     clock,
		auth.CtxCredentials:        rootCreds,
		limits.CtxLimits:           limits.NewLimitSet(),
		uniqueid.CtxGlobalUniqueID: uint64(1),
		uniqueid.CtxInotifyCookie:  uint32(1),
	}
	rootCtx := gvcontext.WithValues(gvcontext.Background(), baseValues)

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(rootCtx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(rootCtx)
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	var ovlMnt *vfs.Mount
	mountSubfs := func(target, fsName string, opts *vfs.MountOptions) error {
		var mErr error
		ovlMnt, mErr = vfsObj.MountDisconnected(rootCtx, rootCreds, "", fsName, opts)
		return mErr
	}
	if err := s.mountOverlayUserMount(rootCtx, &vfsObj, rootCreds, s.mounts[0], mountSubfs, map[*ext4lite.Volume]sharedExt4FS{}); err != nil {
		t.Fatalf("mountOverlayUserMount: %v", err)
	}
	defer ovlMnt.DecRef(rootCtx)

	ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
	ovlRoot.IncRef()
	defer ovlRoot.DecRef(rootCtx)

	userCtx := gvcontext.WithValues(rootCtx, map[any]any{auth.CtxCredentials: userCreds})
	fd, err := vfsObj.OpenAt(userCtx, userCreds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("readonly.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_TRUNC})
	if err != nil {
		t.Fatalf("OpenAt(O_RDWR|O_TRUNC) as UID 1000: %v", err)
	}
	if _, err := fd.Write(userCtx, usermem.BytesIOSequence([]byte("guest-upper")), vfs.WriteOptions{}); err != nil {
		fd.DecRef(userCtx)
		t.Fatalf("Write as UID 1000: %v", err)
	}
	fd.DecRef(userCtx)

	newFD, err := vfsObj.OpenAt(userCtx, userCreds, &vfs.PathOperation{
		Root:  ovlRoot,
		Start: ovlRoot,
		Path:  fspath.Parse("created.txt"),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_EXCL, Mode: 0o644})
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
}

func TestCheckpointManifestOverlayScratchAndModes(t *testing.T) {
	lower := t.TempDir()
	ws, err := hostfs.OpenWorkspaceWithOptions(lower, hostfs.OpenOptions{ReadOnly: true, IgnoreMeta: true})
	if err != nil {
		t.Fatalf("OpenWorkspaceWithOptions: %v", err)
	}
	defer ws.Close()

	makeSB := func(scratch bool, perm HostPermMode, sym SymlinkMode) *Sandbox {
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
				workspace: ws,
			}},
		}
	}

	sbFull := makeSB(true, HostPermHost, SymlinkHost)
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
	if err := makeSB(false, HostPermHost, SymlinkHost).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("Scratch mismatch = %v, want ErrCheckpointManifest", err)
	}
	if err := makeSB(true, HostPermVirtual, SymlinkHost).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("PermMode mismatch = %v, want ErrCheckpointManifest", err)
	}
	if err := makeSB(true, HostPermHost, SymlinkContained).validateManifestMounts(bundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("SymlinkMode mismatch = %v, want ErrCheckpointManifest", err)
	}

	// Omitted scratch in legacy bundle matches Scratch=false, rejects Scratch=true.
	sbDefault := makeSB(false, HostPermVirtual, SymlinkVirtual)
	defaultBundle := sandboxManifestMounts(sbDefault.mounts)
	if len(defaultBundle) != 1 || defaultBundle[0].Scratch {
		t.Fatalf("default bundle = %+v, want Scratch=false", defaultBundle)
	}
	if err := sbDefault.validateManifestMounts(defaultBundle); err != nil {
		t.Fatalf("matching default overlay manifest rejected: %v", err)
	}
	if err := makeSB(true, HostPermVirtual, SymlinkVirtual).validateManifestMounts(defaultBundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("default bundle into Scratch=true config = %v, want ErrCheckpointManifest", err)
	}
}
