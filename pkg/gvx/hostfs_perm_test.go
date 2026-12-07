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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

func TestParseMountPermsAndMetaDir(t *testing.T) {
	m, err := ParseMount("type=bind,src=/tmp/proj,dst=/proj,perms=host")
	if err != nil {
		t.Fatalf("ParseMount(perms=host): %v", err)
	}
	if m.PermMode != HostPermHost || m.HostPath != "/tmp/proj" || m.GuestPath != "/proj" {
		t.Fatalf("ParseMount(perms=host) = %+v", m)
	}

	mMeta, err := ParseMount("type=bind,src=/tmp/proj,dst=/proj,meta-dir=/tmp/meta,symlinks=contained")
	if err != nil {
		t.Fatalf("ParseMount(meta-dir): %v", err)
	}
	if mMeta.MetaDir != "/tmp/meta" || mMeta.SymlinkMode != SymlinkContained {
		t.Fatalf("ParseMount(meta-dir) = %+v", mMeta)
	}

	mVol, err := ParseMount("type=volume,src=shared,dst=/shared,driver=hostfs,perms=host")
	if err != nil {
		t.Fatalf("ParseMount(hostfs volume perms=host): %v", err)
	}
	if mVol.PermMode != HostPermHost || mVol.Driver != DriverHostfs {
		t.Fatalf("ParseMount(hostfs volume) = %+v", mVol)
	}

	for _, bad := range []string{
		"type=bind,src=/tmp/a,dst=/a,perms=",
		"type=bind,src=/tmp/a,dst=/a,perms=bogus",
		"type=bind,src=/tmp/a,dst=/a,perms=host,perms=virtual",
		"type=bind,src=/tmp/a,dst=/a,meta-dir=",
		"type=bind,src=/tmp/a,dst=/a,meta-dir=/tmp/m1,meta-dir=/tmp/m2",
		"type=bind,src=/tmp/a,dst=/a,perms=host,meta-dir=/tmp/m",
		"type=bind,src=/tmp/a,dst=/a,perms=host,symlinks=virtual",
		"type=tmpfs,dst=/t,perms=host",
		"type=tmpfs,dst=/t,meta-dir=/tmp/m",
		"type=overlay,src=base,dst=/ov,perms=host",
		"type=overlay,src=/tmp/a/,dst=/ov,meta-dir=/tmp/m",
		"type=volume,src=v,dst=/v,driver=ext4lite,perms=host",
		"type=volume,src=v,dst=/v,driver=ext4lite,meta-dir=/tmp/m",
		"type=volume,dst=/v,ephemeral,perms=host",
		"type=volume,src=/tmp/v.ext4,dst=/v,perms=host",
		"type=volume,src=/tmp/v.ext4,dst=/v,meta-dir=/tmp/m",
	} {
		if _, err := ParseMount(bad); err == nil {
			t.Errorf("ParseMount(%q) succeeded, want error", bad)
		}
	}
}

func TestParseUmask(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint32
	}{
		{"0", 0o000},
		{"0000", 0o000},
		{"0002", 0o002},
		{"022", 0o022},
		{"0022", 0o022},
		{"077", 0o077},
		{"0777", 0o777},
		{" 0007 ", 0o007},
	} {
		got, err := ParseUmask(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseUmask(%q) = (%#o, %v), want (%#o, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", " ", "0888", "8", "1000", "-022", "+022", "0x22", "host", "abc"} {
		if got, err := ParseUmask(bad); err == nil {
			t.Errorf("ParseUmask(%q) = %#o, want error", bad, got)
		}
	}
}

func TestMountPermModeAndUmaskConfigValidation(t *testing.T) {
	wsDir := t.TempDir()
	metaDir := t.TempDir()
	filePath := filepath.Join(t.TempDir(), "single.txt")
	if err := os.WriteFile(filePath, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	badUmask := uint32(0o1000)

	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "WorkspacePermMode without WorkspacePath",
			cfg:  Config{WorkspacePermMode: HostPermHost},
		},
		{
			name: "invalid WorkspacePermMode",
			cfg:  Config{WorkspacePath: wsDir, WorkspacePermMode: "invalid"},
		},
		{
			name: "WorkspacePermMode host with WorkspaceMetaDir",
			cfg:  Config{WorkspacePath: wsDir, WorkspacePermMode: HostPermHost, WorkspaceMetaDir: metaDir},
		},
		{
			name: "WorkspacePermMode host with SymlinkVirtual",
			cfg:  Config{WorkspacePath: wsDir, WorkspacePermMode: HostPermHost, WorkspaceSymlinkMode: SymlinkVirtual},
		},
		{
			name: "invalid Mount.PermMode",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", PermMode: "invalid"}}},
		},
		{
			name: "PermMode host with MetaDir",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", PermMode: HostPermHost, MetaDir: metaDir}}},
		},
		{
			name: "PermMode host with SymlinkVirtual",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", PermMode: HostPermHost, SymlinkMode: SymlinkVirtual}}},
		},
		{
			name: "PermMode on single-file bind mount",
			cfg:  Config{Mounts: []Mount{{Kind: MountBind, HostPath: filePath, GuestPath: "/f", PermMode: HostPermHost}}},
		},
		{
			name: "PermMode on tmpfs",
			cfg:  Config{Mounts: []Mount{{Kind: MountTmpfs, GuestPath: "/t", PermMode: HostPermHost}}},
		},
		{
			name: "PermMode on overlay volume lower",
			cfg:  Config{Mounts: []Mount{{Kind: MountOverlay, VolumeName: "base", GuestPath: "/ov", PermMode: HostPermHost}}},
		},
		{
			name: "PermMode on ext4lite volume",
			cfg:  Config{Mounts: []Mount{{Kind: MountVolume, VolumeName: "v", Driver: DriverExt4lite, GuestPath: "/v", PermMode: HostPermHost}}},
		},
		{
			name: "Umask out of range",
			cfg:  Config{Umask: &badUmask},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.OCICacheDir = t.TempDir()
			err := cfg.normalize()
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
		})
	}

	if runtime.GOOS == "windows" {
		cfg := Config{
			OCICacheDir: t.TempDir(),
			Mounts:      []Mount{{Kind: MountBind, HostPath: wsDir, GuestPath: "/w", PermMode: HostPermHost}},
		}
		if err := cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Windows normalize(PermHost) = %v, want ErrInvalidConfig", err)
		}
	}
}

func TestOpenMountsPermHostAndConflictValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HostPermHost is unsupported on Windows")
	}
	wsDir := t.TempDir()

	// Conflicting PermMode on two bind mounts of the same host directory must fail.
	sbConflict := &Sandbox{cfg: Config{
		OCICacheDir: t.TempDir(),
		Mounts: []Mount{
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/a", PermMode: HostPermHost},
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/b", PermMode: HostPermVirtual},
		},
	}}
	err := sbConflict.openMounts()
	_ = sbConflict.closeMounts()
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("openMounts(conflicting PermMode) = %v, want ErrInvalidConfig", err)
	}

	// Matching HostPermHost across RO and RW mounts of one directory succeeds and
	// opens PermHost workspaces with SymlinkContained and IgnoreMeta.
	sbOK := &Sandbox{cfg: Config{
		OCICacheDir: t.TempDir(),
		Mounts: []Mount{
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/ro", ReadOnly: true, PermMode: HostPermHost},
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/rw", ReadOnly: false, PermMode: HostPermHost},
		},
	}}
	if err := sbOK.openMounts(); err != nil {
		t.Fatalf("openMounts(matching HostPermHost): %v", err)
	}
	defer func() { _ = sbOK.closeMounts() }()
	if len(sbOK.workspaces) != 2 {
		t.Fatalf("len(workspaces) = %d, want 2 (RO and RW)", len(sbOK.workspaces))
	}
	for _, ws := range sbOK.workspaces {
		if ws.PermMode() != hostfs.PermHost || ws.SymlinkMode() != hostfs.SymlinkContained || !ws.IgnoreMeta() {
			t.Errorf("workspace = (perm=%q, sym=%q, ignoreMeta=%v), want (host, contained, true)",
				ws.PermMode(), ws.SymlinkMode(), ws.IgnoreMeta())
		}
	}

	// Co-mounting a read-only overlay host lower alongside a HostPermHost bind
	// mount of the same directory succeeds with segregated workspaces.
	sbCo := &Sandbox{cfg: Config{
		OCICacheDir: t.TempDir(),
		Mounts: []Mount{
			{Kind: MountBind, HostPath: wsDir, GuestPath: "/bind", ReadOnly: true, PermMode: HostPermHost},
			{Kind: MountOverlay, HostPath: wsDir, GuestPath: "/ov"},
		},
	}}
	if err := sbCo.openMounts(); err != nil {
		t.Fatalf("openMounts(HostPermHost + overlay host lower): %v", err)
	}
	defer func() { _ = sbCo.closeMounts() }()
	if len(sbCo.workspaces) != 2 {
		t.Fatalf("len(workspaces) = %d, want 2 (segregated PermHost vs overlay lower)", len(sbCo.workspaces))
	}
}

func TestConfigUmaskClonedOnNormalize(t *testing.T) {
	u := uint32(0o002)
	cfg := Config{
		NetworkMode: NetModeNone,
		OCICacheDir: t.TempDir(),
		Umask:       &u,
	}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	u = 0o777
	if cfg.Umask == nil || *cfg.Umask != 0o002 {
		t.Fatalf("normalized Config.Umask = %v, want cloned 0002", cfg.Umask)
	}
}

func TestCheckpointManifestPermModeValidation(t *testing.T) {
	sbHost := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:      MountBind,
				HostPath:  t.TempDir(),
				GuestPath: "/shared",
				PermMode:  HostPermHost,
			},
		}},
	}
	sbVirtual := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:      MountBind,
				HostPath:  t.TempDir(),
				GuestPath: "/shared",
			},
		}},
	}
	hostManifest := sandboxManifestMounts(sbHost.mounts)
	if len(hostManifest) != 1 || hostManifest[0].PermMode != HostPermHost {
		t.Fatalf("host manifest = %+v, want PermMode=host", hostManifest)
	}
	virtualManifest := sandboxManifestMounts(sbVirtual.mounts)
	if len(virtualManifest) != 1 || virtualManifest[0].PermMode != "" {
		t.Fatalf("virtual manifest = %+v, want omitted PermMode", virtualManifest)
	}
	if err := sbHost.validateManifestMounts(hostManifest); err != nil {
		t.Fatalf("matching PermHost manifest rejected: %v", err)
	}
	if err := sbVirtual.validateManifestMounts(virtualManifest); err != nil {
		t.Fatalf("matching virtual manifest rejected: %v", err)
	}
	if err := sbHost.validateManifestMounts(virtualManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("virtual bundle into PermHost config = %v, want ErrCheckpointManifest", err)
	}
	if err := sbVirtual.validateManifestMounts(hostManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("PermHost bundle into virtual config = %v, want ErrCheckpointManifest", err)
	}

	// Hostfs named volumes also record and enforce PermMode in manifests.
	sbVolHost := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:       MountVolume,
				VolumeName: "shared",
				Driver:     DriverHostfs,
				GuestPath:  "/vol",
				PermMode:   HostPermHost,
			},
		}},
	}
	sbVolVirtual := &Sandbox{
		mounts: []sandboxMount{{
			Mount: Mount{
				Kind:       MountVolume,
				VolumeName: "shared",
				Driver:     DriverHostfs,
				GuestPath:  "/vol",
			},
		}},
	}
	volHostManifest := sandboxManifestMounts(sbVolHost.mounts)
	if len(volHostManifest) != 1 || volHostManifest[0].PermMode != HostPermHost {
		t.Fatalf("hostfs volume host manifest = %+v, want PermMode=host", volHostManifest)
	}
	volVirtualManifest := sandboxManifestMounts(sbVolVirtual.mounts)
	if len(volVirtualManifest) != 1 || volVirtualManifest[0].PermMode != "" {
		t.Fatalf("hostfs volume virtual manifest = %+v, want omitted PermMode", volVirtualManifest)
	}
	if err := sbVolHost.validateManifestMounts(volHostManifest); err != nil {
		t.Fatalf("matching hostfs volume PermHost manifest rejected: %v", err)
	}
	if err := sbVolHost.validateManifestMounts(volVirtualManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("virtual hostfs volume into PermHost config = %v, want ErrCheckpointManifest", err)
	}
	if err := sbVolVirtual.validateManifestMounts(volHostManifest); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("PermHost hostfs volume into virtual config = %v, want ErrCheckpointManifest", err)
	}
}
