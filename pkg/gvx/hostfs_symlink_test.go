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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

const (
	symlinkLockdownChildEnv     = "GVX_TEST_SYMLINK_LOCKDOWN_CHILD"
	symlinkLockdownWSEnv        = "GVX_TEST_SYMLINK_LOCKDOWN_WS"
	symlinkHostLockdownChildEnv = "GVX_TEST_SYMLINK_HOST_LOCKDOWN_CHILD"
	symlinkHostPermWSEnv        = "GVX_TEST_SYMLINK_HOST_PERM_WS"
)

func TestMountSymlinkModeConfigValidation(t *testing.T) {
	t.Setenv(VolumeDirEnv, t.TempDir())
	wsDir := t.TempDir()
	filePath := filepath.Join(t.TempDir(), "single.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	invalidConfigs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "WorkspaceSymlinkMode without WorkspacePath",
			cfg:  Config{WorkspaceSymlinkMode: SymlinkContained},
		},
		{
			name: "invalid WorkspaceSymlinkMode",
			cfg:  Config{WorkspacePath: wsDir, WorkspaceSymlinkMode: "invalid"},
		},
		{
			name: "invalid Mount.SymlinkMode",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", SymlinkMode: "invalid"}}},
		},
		{
			name: "SymlinkMode on tmpfs",
			cfg:  Config{Mounts: []Mount{{Kind: MountTmpfs, GuestPath: "/t", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on overlay",
			cfg:  Config{Mounts: []Mount{{Kind: MountOverlay, VolumeName: "base", GuestPath: "/ov", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on explicit ext4lite volume",
			cfg:  Config{Mounts: []Mount{{Kind: MountVolume, VolumeName: "vol", Driver: DriverExt4lite, GuestPath: "/v", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on default ext4lite volume",
			cfg:  Config{Mounts: []Mount{{Kind: MountVolume, VolumeName: "vol", GuestPath: "/v", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on ephemeral volume",
			cfg:  Config{Mounts: []Mount{{Kind: MountVolume, Ephemeral: true, GuestPath: "/v", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on image path volume",
			cfg:  Config{Mounts: []Mount{{Kind: MountVolume, ImagePath: filepath.Join(t.TempDir(), "v.ext4"), GuestPath: "/v", SymlinkMode: SymlinkContained}}},
		},
		{
			name: "SymlinkMode on single-file bind mount",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: filePath, GuestPath: "/f", SymlinkMode: SymlinkContained}}},
		},
	}

	hostConfigs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "SymlinkHost bind mount",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", SymlinkMode: SymlinkHost}}},
		},
		{
			name: "SymlinkHost workspace",
			cfg:  Config{WorkspacePath: wsDir, WorkspaceSymlinkMode: SymlinkHost},
		},
		{
			name: "PermHost with SymlinkHost bind mount",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", PermMode: HostPermHost, SymlinkMode: SymlinkHost}}},
		},
		{
			name: "PermHost with SymlinkHost workspace",
			cfg:  Config{WorkspacePath: wsDir, WorkspacePermMode: HostPermHost, WorkspaceSymlinkMode: SymlinkHost},
		},
	}
	if runtime.GOOS != "linux" {
		invalidConfigs = append(invalidConfigs, hostConfigs...)
	}

	for _, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			err := cfg.normalize()
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
		})
	}
	if runtime.GOOS == "linux" {
		for _, tc := range hostConfigs {
			t.Run(tc.name, func(t *testing.T) {
				cfg := tc.cfg
				if err := cfg.normalize(); err != nil {
					t.Fatalf("normalize() = %v, want nil", err)
				}
			})
		}
	}
}

func TestOpenMountsSymlinkModeConflictValidation(t *testing.T) {
	wsDir := t.TempDir()

	cfg := Config{Mounts: []Mount{
		{Kind: MountBind, HostPath: wsDir, GuestPath: "/a", SymlinkMode: SymlinkContained},
		{Kind: MountBind, HostPath: wsDir, GuestPath: "/b", SymlinkMode: SymlinkVirtual},
	}}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	sb := &Sandbox{cfg: cfg}
	t.Cleanup(func() { _ = sb.closeMounts() })
	if err := sb.openMounts(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("openMounts(conflicting SymlinkMode) = %v, want ErrInvalidConfig", err)
	}

	// Matching SymlinkMode across RO and RW mounts of one host directory succeeds.
	cfgOK := Config{Mounts: []Mount{
		{Kind: MountBind, HostPath: wsDir, GuestPath: "/ro", ReadOnly: true, SymlinkMode: SymlinkContained},
		{Kind: MountBind, HostPath: wsDir, GuestPath: "/rw", ReadOnly: false, SymlinkMode: SymlinkContained},
	}}
	if err := cfgOK.normalize(); err != nil {
		t.Fatalf("normalize(matching): %v", err)
	}
	sbOK := &Sandbox{cfg: cfgOK}
	t.Cleanup(func() { _ = sbOK.closeMounts() })
	if err := sbOK.openMounts(); err != nil {
		t.Fatalf("openMounts(matching): %v", err)
	}
	for _, ws := range sbOK.workspaces {
		if ws.SymlinkMode() != hostfs.SymlinkContained {
			t.Errorf("workspace SymlinkMode() = %q, want %q", ws.SymlinkMode(), hostfs.SymlinkContained)
		}
	}

	t.Run("SymlinkHost conflict", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("SymlinkHost is Linux only")
		}
		cfg := Config{Mounts: []Mount{
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/a", SymlinkMode: SymlinkHost},
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/b", SymlinkMode: SymlinkContained},
		}}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		sb := &Sandbox{cfg: cfg}
		t.Cleanup(func() { _ = sb.closeMounts() })
		if err := sb.openMounts(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("openMounts(conflicting SymlinkMode) = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("SymlinkHost matching", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("SymlinkHost is Linux only")
		}
		hostDir := t.TempDir()
		cfg := Config{Mounts: []Mount{
			{Kind: MountBind, HostPath: hostDir, GuestPath: "/ro", ReadOnly: true, SymlinkMode: SymlinkHost},
			{Kind: MountBind, HostPath: hostDir, GuestPath: "/rw", SymlinkMode: SymlinkHost},
		}}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		sb := &Sandbox{cfg: cfg}
		t.Cleanup(func() { _ = sb.closeMounts() })
		if err := sb.openMounts(); err != nil {
			t.Fatalf("openMounts: %v", err)
		}
		for _, ws := range sb.workspaces {
			if ws.SymlinkMode() != hostfs.SymlinkHost {
				t.Errorf("workspace SymlinkMode() = %q, want %q", ws.SymlinkMode(), hostfs.SymlinkHost)
			}
		}
	})
}

func TestParseMountSymlinksOption(t *testing.T) {
	wsDir := t.TempDir()
	m, err := ParseMount("type=bind,src=" + wsDir + ",dst=/work,symlinks=contained")
	if err != nil {
		t.Fatalf("ParseMount(bind contained): %v", err)
	}
	if m.SymlinkMode != SymlinkContained {
		t.Errorf("SymlinkMode = %q, want %q", m.SymlinkMode, SymlinkContained)
	}

	mVol, err := ParseMount("type=volume,src=myvol,dst=/vol,driver=hostfs,symlinks=virtual")
	if err != nil {
		t.Fatalf("ParseMount(hostfs volume virtual): %v", err)
	}
	if mVol.SymlinkMode != SymlinkVirtual {
		t.Errorf("SymlinkMode = %q, want %q", mVol.SymlinkMode, SymlinkVirtual)
	}

	for _, spec := range []string{
		"type=bind,src=" + wsDir + ",dst=/work,readonly,symlinks=host",
		"type=bind,src=" + wsDir + ",dst=/work,readonly,symlinks=HOST",
	} {
		mHost, err := ParseMount(spec)
		if runtime.GOOS != "linux" {
			if err == nil {
				t.Errorf("ParseMount(%q) succeeded off Linux, want error", spec)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseMount(%q): %v", spec, err)
		} else if mHost.SymlinkMode != SymlinkHost {
			t.Errorf("ParseMount(%q).SymlinkMode = %q, want %q", spec, mHost.SymlinkMode, SymlinkHost)
		}
	}

	badSpecs := []string{
		"type=volume,src=v,dst=/v,driver=ext4lite,symlinks=host",
		"type=bind,src=" + wsDir + ",dst=/work,symlinks=",
		"type=bind,src=" + wsDir + ",dst=/work,symlinks",
		"type=bind,src=" + wsDir + ",dst=/work,symlinks=bogus",
		"type=bind,src=" + wsDir + ",dst=/work,symlinks=contained,symlinks=virtual",
		"type=tmpfs,dst=/tmp,symlinks=contained",
		"type=overlay,src=base,dst=/ov,symlinks=contained",
		"type=volume,src=v,dst=/v,driver=ext4lite,symlinks=contained",
		"type=volume,ephemeral,dst=/v,symlinks=contained",
		"type=volume,src=/tmp/v.ext4,dst=/v,symlinks=contained",
	}
	for _, spec := range badSpecs {
		if _, err := ParseMount(spec); err == nil {
			t.Errorf("ParseMount(%q) succeeded, want error", spec)
		}
	}
}

func TestSymlinkContainedWorksUnderHostLockdown(t *testing.T) {
	if os.Getenv(symlinkLockdownChildEnv) == "1" {
		wsDir := os.Getenv(symlinkLockdownWSEnv)
		cfg := Config{
			NetworkMode:          NetModeNone,
			WorkspacePath:        wsDir,
			WorkspaceSymlinkMode: SymlinkContained,
		}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		sb := &Sandbox{cfg: cfg}
		if err := sb.openMounts(); err != nil {
			t.Fatalf("openMounts: %v", err)
		}
		defer func() {
			if err := sb.closeMounts(); err != nil {
				t.Fatalf("closeMounts: %v", err)
			}
		}()

		st, err := applyHostfsTestLockdownOpts(sb.lockdownOptions())
		if err != nil {
			t.Fatalf("applyHostfsTestLockdownOpts: %v", err)
		}
		installHostLockdownBridges()
		if !st.Applied || !st.SubprocessBlocked {
			t.Fatalf("lockdown status = %+v, want Applied && SubprocessBlocked", st)
		}
		if runtime.GOOS != "android" && !st.UnboundFileOpenBlocked {
			t.Fatalf("lockdown status = %+v, want UnboundFileOpenBlocked", st)
		}

		if err := sb.workspace.WriteFile("README", []byte("hi"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := sb.workspace.MkdirAll("sub/bin", 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := sb.workspace.Symlink("README", "link"); err != nil {
			t.Fatalf("Symlink(link) under lockdown: %v", err)
		}
		if err := sb.workspace.Symlink("../../sub/bin/tool", "sub/bin/nested"); err != nil {
			t.Fatalf("Symlink(nested) under lockdown: %v", err)
		}
		if err := sb.workspace.Symlink("/etc/passwd", "abs"); err != nil {
			t.Fatalf("Symlink(abs) under lockdown: %v", err)
		}
		if err := sb.workspace.Rename("sub/bin/nested", "demoted"); err != nil {
			t.Fatalf("Rename(demoted) under lockdown: %v", err)
		}
		if err := sb.workspace.Sync(); err != nil {
			t.Fatalf("Sync under lockdown: %v", err)
		}
		return
	}

	wsDir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.run=^TestSymlinkContainedWorksUnderHostLockdown$")
	cmd.Env = append(os.Environ(),
		symlinkLockdownChildEnv+"=1",
		symlinkLockdownWSEnv+"="+wsDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("locked child failed: %v\n%s", err, out)
	}

	if runtime.GOOS != "windows" {
		got, err := os.Readlink(filepath.Join(wsDir, "link"))
		if err != nil || got != "README" {
			t.Fatalf("host Readlink(link) = (%q, %v), want (README, nil)", got, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(wsDir, "abs")); !os.IsNotExist(err) {
		t.Errorf("absolute symlink abs materialized on host: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, "demoted")); !os.IsNotExist(err) {
		t.Errorf("demoted symlink exists on host: %v", err)
	}
	vlinks, err := hostfs.VirtualSymlinksAt(filepath.Join(wsDir, hostfs.MetaFileName), wsDir)
	if err != nil {
		t.Fatalf("VirtualSymlinksAt: %v", err)
	}
	wantPaths := map[string]string{"abs": "/etc/passwd", "demoted": "../../sub/bin/tool"}
	if runtime.GOOS == "windows" {
		wantPaths["link"] = "README"
	}
	if len(vlinks) != len(wantPaths) {
		t.Fatalf("VirtualSymlinksAt = %+v, want %v", vlinks, wantPaths)
	}
	for _, vl := range vlinks {
		if wantPaths[vl.Path] != vl.Target {
			t.Errorf("VirtualSymlinksAt entry %+v mismatch", vl)
		}
	}
}

func TestWorkspaceKeySeparatesSymlinkModes(t *testing.T) {
	dir := t.TempDir()
	kVirt := newWorkspaceKey(dir, false, false, false, HostPermVirtual, SymlinkVirtual)
	kCont := newWorkspaceKey(dir, false, false, false, HostPermVirtual, SymlinkContained)
	kHost := newWorkspaceKey(dir, false, false, false, HostPermVirtual, SymlinkHost)
	if kVirt == kCont || kVirt == kHost || kCont == kHost {
		t.Fatalf("workspace keys must differ by symlinkMode: %+v %+v %+v", kVirt, kCont, kHost)
	}

	// Behavioral check: a read-only bind mount with SymlinkContained (or
	// SymlinkHost on Linux) co-mounted alongside an overlay sharing the same
	// host directory lower must get distinct Workspace instances.
	bindSym := SymlinkContained
	wantBindSym := hostfs.SymlinkContained
	if runtime.GOOS == "linux" {
		bindSym = SymlinkHost
		wantBindSym = hostfs.SymlinkHost
	}
	cfg := Config{Mounts: []Mount{
		{Kind: MountBind, HostPath: dir, GuestPath: "/ro", ReadOnly: true, SymlinkMode: bindSym},
		{Kind: MountOverlay, HostPath: dir, GuestPath: "/ov"},
	}}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	sb := &Sandbox{cfg: cfg}
	t.Cleanup(func() { _ = sb.closeMounts() })
	if err := sb.openMounts(); err != nil {
		t.Fatalf("openMounts: %v", err)
	}
	if len(sb.mounts) != 2 {
		t.Fatalf("len(mounts) = %d, want 2", len(sb.mounts))
	}
	var bindWS, ovWS *hostfs.Workspace
	for _, sm := range sb.mounts {
		switch sm.GuestPath {
		case "/ro":
			bindWS = sm.workspace
		case "/ov":
			ovWS = sm.workspace
		}
	}
	if bindWS == nil || ovWS == nil || bindWS == ovWS {
		t.Fatalf("bind and overlay mounts must hold distinct workspaces: bind=%p overlay=%p", bindWS, ovWS)
	}
	if bindWS.SymlinkMode() != wantBindSym || ovWS.SymlinkMode() != hostfs.SymlinkVirtual {
		t.Fatalf("modes = (bind=%q, overlay=%q), want (%q, %q)", bindWS.SymlinkMode(), ovWS.SymlinkMode(), wantBindSym, hostfs.SymlinkVirtual)
	}
}

func TestCheckpointManifestSymlinkModeValidation(t *testing.T) {
	sbHost := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:        MountBind,
				HostPath:    t.TempDir(),
				GuestPath:   "/shared",
				SymlinkMode: SymlinkHost,
			},
		}},
	}
	sbContained := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:        MountBind,
				HostPath:    t.TempDir(),
				GuestPath:   "/shared",
				SymlinkMode: SymlinkContained,
			},
		}},
	}
	sbDefault := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:      MountBind,
				HostPath:  t.TempDir(),
				GuestPath: "/shared",
			},
		}},
	}

	hostManifest := sandboxManifestMounts(sbHost.mounts)
	if len(hostManifest) != 1 || hostManifest[0].SymlinkMode != SymlinkHost {
		t.Fatalf("host manifest = %+v, want SymlinkMode=host", hostManifest)
	}
	containedManifest := sandboxManifestMounts(sbContained.mounts)
	if len(containedManifest) != 1 || containedManifest[0].SymlinkMode != "" {
		t.Fatalf("contained manifest = %+v, want omitted SymlinkMode", containedManifest)
	}
	defaultManifest := sandboxManifestMounts(sbDefault.mounts)
	if len(defaultManifest) != 1 || defaultManifest[0].SymlinkMode != "" {
		t.Fatalf("default manifest = %+v, want omitted SymlinkMode", defaultManifest)
	}

	if err := sbHost.validateManifestMounts(hostManifest); err != nil {
		t.Fatalf("matching SymlinkHost manifest rejected: %v", err)
	}
	if err := sbDefault.validateManifestMounts(defaultManifest); err != nil {
		t.Fatalf("matching default manifest rejected: %v", err)
	}
	if err := sbContained.validateManifestMounts(defaultManifest); err != nil {
		t.Fatalf("default manifest into contained config rejected: %v", err)
	}
	if err := sbHost.validateManifestMounts(defaultManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("default bundle into SymlinkHost config = %v, want ErrCheckpointManifest", err)
	}
	if err := sbDefault.validateManifestMounts(hostManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("SymlinkHost bundle into default config = %v, want ErrCheckpointManifest", err)
	}
	if err := sbContained.validateManifestMounts(hostManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("SymlinkHost bundle into contained config = %v, want ErrCheckpointManifest", err)
	}

	// Hostfs named volumes also record and enforce SymlinkHost in manifests.
	sbVolHost := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:        MountVolume,
				VolumeName:  "links",
				Driver:      DriverHostfs,
				GuestPath:   "/vol",
				PermMode:    HostPermHost,
				SymlinkMode: SymlinkHost,
			},
		}},
	}
	sbVolNoHost := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:        MountVolume,
				VolumeName:  "links",
				Driver:      DriverHostfs,
				GuestPath:   "/vol",
				PermMode:    HostPermHost,
				SymlinkMode: SymlinkContained,
			},
		}},
	}
	volHostManifest := sandboxManifestMounts(sbVolHost.mounts)
	if len(volHostManifest) != 1 || volHostManifest[0].SymlinkMode != SymlinkHost || volHostManifest[0].PermMode != HostPermHost {
		t.Fatalf("hostfs volume manifest = %+v, want PermMode=host and SymlinkMode=host", volHostManifest)
	}
	if err := sbVolHost.validateManifestMounts(volHostManifest); err != nil {
		t.Fatalf("matching hostfs volume manifest rejected: %v", err)
	}
	if err := sbVolNoHost.validateManifestMounts(volHostManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("SymlinkHost hostfs volume into contained config = %v, want ErrCheckpointManifest", err)
	}

	// Unrecognized symlink_mode values in an untrusted manifest must fail closed.
	bogusManifest := append([]ManifestMount(nil), defaultManifest...)
	bogusManifest[0].SymlinkMode = SymlinkMode("bogus")
	if err := sbDefault.validateManifestMounts(bogusManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("bogus manifest into default config = %v, want ErrCheckpointManifest", err)
	}
	if err := sbHost.validateManifestMounts(bogusManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("bogus manifest into SymlinkHost config = %v, want ErrCheckpointManifest", err)
	}

	// Legacy JSON manifest omitting "symlink_mode" restores into default or
	// contained configs and fails into SymlinkHost.
	legacyJSON, err := json.Marshal(defaultManifest)
	if err != nil {
		t.Fatalf("marshal default manifest: %v", err)
	}
	if strings.Contains(string(legacyJSON), "symlink_mode") {
		t.Fatalf("default manifest JSON unexpectedly includes symlink_mode: %s", legacyJSON)
	}
	var legacyMounts []ManifestMount
	if err := json.Unmarshal(legacyJSON, &legacyMounts); err != nil {
		t.Fatalf("unmarshal legacy manifest: %v", err)
	}
	if err := sbDefault.validateManifestMounts(legacyMounts); err != nil {
		t.Fatalf("legacy manifest into default config: %v", err)
	}
	if err := sbContained.validateManifestMounts(legacyMounts); err != nil {
		t.Fatalf("legacy manifest into contained config: %v", err)
	}
	if err := sbHost.validateManifestMounts(legacyMounts); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("legacy manifest into SymlinkHost config = %v, want ErrCheckpointManifest", err)
	}
}

func TestSymlinkHostWorksUnderHostLockdown(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SymlinkHost is Linux only")
	}
	if os.Getenv(symlinkHostLockdownChildEnv) == "1" {
		wsDir := os.Getenv(symlinkLockdownWSEnv)
		permDir := os.Getenv(symlinkHostPermWSEnv)
		cfg := Config{
			NetworkMode:          NetModeNone,
			WorkspacePath:        wsDir,
			WorkspaceSymlinkMode: SymlinkHost,
			Mounts: []Mount{{
				Kind:        MountBind,
				HostPath:    permDir,
				GuestPath:   "/permhost",
				PermMode:    HostPermHost,
				SymlinkMode: SymlinkHost,
			}},
		}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		sb := &Sandbox{cfg: cfg}
		if err := sb.openMounts(); err != nil {
			t.Fatalf("openMounts: %v", err)
		}
		defer func() {
			if err := sb.closeMounts(); err != nil {
				t.Fatalf("closeMounts: %v", err)
			}
		}()

		st, err := applyHostfsTestLockdownOpts(sb.lockdownOptions())
		if err != nil {
			t.Fatalf("applyHostfsTestLockdownOpts: %v", err)
		}
		installHostLockdownBridges()
		if !st.Applied || !st.SubprocessBlocked || !st.UnboundFileOpenBlocked {
			t.Fatalf("lockdown status = %+v, want Applied && SubprocessBlocked && UnboundFileOpenBlocked", st)
		}

		target, err := sb.workspace.Readlink("abs_link")
		if err != nil || target != "/projects/shots" {
			t.Fatalf("Readlink(abs_link) under lockdown = (%q, %v), want (/projects/shots, nil)", target, err)
		}
		if err := sb.workspace.Rename("abs_link", "abs_moved"); err != nil {
			t.Fatalf("Rename(abs_link) under lockdown: %v", err)
		}
		if err := sb.workspace.Rename("up_link", "up_demoted"); err != nil {
			t.Fatalf("Rename(up_link) under lockdown: %v", err)
		}
		if err := sb.workspace.Sync(); err != nil {
			t.Fatalf("Sync under lockdown: %v", err)
		}

		// Verify PermHost + SymlinkHost verbatim creation and rename under lockdown.
		var permWS *hostfs.Workspace
		for _, sm := range sb.mounts {
			if sm.GuestPath == "/permhost" {
				permWS = sm.workspace
			}
		}
		if permWS == nil {
			t.Fatal("missing /permhost workspace")
		}
		if err := permWS.Symlink("/projects/raw", "raw_abs"); err != nil {
			t.Fatalf("PermHost Symlink(raw_abs) under lockdown: %v", err)
		}
		if err := permWS.Rename("raw_abs", "raw_moved"); err != nil {
			t.Fatalf("PermHost Rename(raw_abs) under lockdown: %v", err)
		}
		return
	}

	wsDir := t.TempDir()
	permDir := t.TempDir()
	if err := os.Symlink("/projects/shots", filepath.Join(wsDir, "abs_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside", filepath.Join(wsDir, "up_link")); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.run=^TestSymlinkHostWorksUnderHostLockdown$")
	cmd.Env = append(os.Environ(),
		symlinkHostLockdownChildEnv+"=1",
		symlinkLockdownWSEnv+"="+wsDir,
		symlinkHostPermWSEnv+"="+permDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("locked child failed: %v\n%s", err, out)
	}
	if got, err := os.Readlink(filepath.Join(wsDir, "abs_moved")); err != nil || got != "/projects/shots" {
		t.Fatalf("host Readlink(abs_moved) = (%q, %v), want (/projects/shots, nil)", got, err)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, "up_demoted")); !os.IsNotExist(err) {
		t.Fatalf("demoted escaping link exists on host: %v", err)
	}
	vlinks, err := hostfs.VirtualSymlinksAt(filepath.Join(wsDir, hostfs.MetaFileName), wsDir)
	if err != nil {
		t.Fatalf("VirtualSymlinksAt: %v", err)
	}
	if len(vlinks) != 1 || vlinks[0].Path != "up_demoted" || vlinks[0].Target != "../../outside" {
		t.Fatalf("VirtualSymlinksAt = %+v, want [{Path:up_demoted Target:../../outside}]", vlinks)
	}
	if got, err := os.Readlink(filepath.Join(permDir, "raw_moved")); err != nil || got != "/projects/raw" {
		t.Fatalf("host Readlink(permDir/raw_moved) = (%q, %v), want (/projects/raw, nil)", got, err)
	}
}
