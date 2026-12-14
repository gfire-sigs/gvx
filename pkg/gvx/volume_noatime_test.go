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
	"path/filepath"
	"strings"
	"testing"
)

func TestMountValidationNoAtime(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "cache")
	if _, err := CreateVolume(cacheDir, "legacy-dir", DriverHostfs); err != nil {
		t.Fatalf("CreateVolume(hostfs): %v", err)
	}
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume(ext4lite): %v", err)
	}
	imgPath := filepath.Join(t.TempDir(), "direct.ext4")
	metaDir := t.TempDir()

	for _, tc := range []struct {
		name    string
		mount   Mount
		wantErr string
	}{
		{"ext4lite volume", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true}, ""},
		{"image path volume", Mount{Kind: MountVolume, ImagePath: imgPath, GuestPath: "/v", NoAtime: true}, ""},
		{"read-only ext4lite volume", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", ReadOnly: true, NoAtime: true}, ""},
		{"ephemeral volume", Mount{Kind: MountVolume, GuestPath: "/v", Ephemeral: true, NoAtime: true}, ""},
		{"volume that exists as a hostfs directory", Mount{Kind: MountVolume, VolumeName: "legacy-dir", GuestPath: "/v", NoAtime: true}, "does not support noatime"},
		{"hostfs driver", Mount{Kind: MountVolume, VolumeName: "other", Driver: DriverHostfs, GuestPath: "/v", NoAtime: true}, "NoAtime requires the ext4lite volume driver"},
		{"image path with hostfs driver", Mount{Kind: MountVolume, ImagePath: imgPath, Driver: DriverHostfs, GuestPath: "/v", NoAtime: true}, "NoAtime requires the ext4lite volume driver"},
		{"ephemeral with bogus driver", Mount{Kind: MountVolume, GuestPath: "/v", Ephemeral: true, NoAtime: true, Driver: MountDriver("bogus")}, "NoAtime requires the ext4lite volume driver"},
		{"noatime with MetaDir", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true, MetaDir: metaDir}, "MetaDir applies to directory bind mounts and hostfs volumes only"},
		{"noatime with SymlinkMode", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true, SymlinkMode: SymlinkContained}, "SymlinkMode applies to directory bind mounts and hostfs volumes only"},
		{"noatime with PermMode", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true, PermMode: HostPermVirtual}, "PermMode applies to directory bind mounts and hostfs volumes only"},
		{"bind mount", Mount{Kind: MountBind, HostPath: t.TempDir(), GuestPath: "/v", NoAtime: true}, "NoAtime applies to volume mounts only"},
		{"tmpfs mount", Mount{Kind: MountTmpfs, GuestPath: "/v", NoAtime: true}, "NoAtime applies to volume mounts only"},
		{"overlay mount", Mount{Kind: MountOverlay, VolumeName: "data", GuestPath: "/v", NoAtime: true}, "NoAtime applies to volume mounts only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{OCICacheDir: cacheDir, Mounts: []Mount{tc.mount}}
			err := cfg.normalize()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("normalize() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("normalize() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestOpenMountsNoAtimeSharedROAndHostfsRejection(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "cache")
	if _, err := CreateVolume(cacheDir, "shared", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume(ext4lite): %v", err)
	}
	if _, err := CreateVolume(cacheDir, "legacy-dir", DriverHostfs); err != nil {
		t.Fatalf("CreateVolume(hostfs): %v", err)
	}

	// Mount the same read-only ext4lite volume twice with mixed NoAtime flags.
	cfg := Config{
		OCICacheDir: cacheDir,
		Mounts: []Mount{
			{Kind: MountVolume, VolumeName: "shared", GuestPath: "/ro-plain", ReadOnly: true, NoAtime: false},
			{Kind: MountVolume, VolumeName: "shared", GuestPath: "/ro-quiet", ReadOnly: true, NoAtime: true},
		},
	}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	sb := NewSandboxForMountTest(cfg)
	t.Cleanup(func() {
		if err := CloseMountsForTest(sb); err != nil {
			t.Errorf("closeMounts: %v", err)
		}
	})
	if err := OpenMountsForTest(sb); err != nil {
		t.Fatalf("OpenMountsForTest: %v", err)
	}
	if got := OpenVolumeCountForTest(sb); got != 1 {
		t.Fatalf("OpenVolumeCountForTest = %d, want 1 shared read-only volume", got)
	}
	gotByPath := make(map[string]bool)
	for _, m := range PreparedMountsForTest(sb) {
		gotByPath[m.GuestPath] = m.NoAtime
	}
	if gotByPath["/ro-plain"] || !gotByPath["/ro-quiet"] {
		t.Fatalf("prepared NoAtime flags = %v, want /ro-plain=false and /ro-quiet=true", gotByPath)
	}

	// OpenMountsForTest rejects a hostfs volume with NoAtime even without normalize.
	badSB := NewSandboxForMountTest(Config{
		OCICacheDir: cacheDir,
		Mounts: []Mount{
			{Kind: MountVolume, VolumeName: "legacy-dir", GuestPath: "/bad", NoAtime: true},
		},
	})
	err := OpenMountsForTest(badSB)
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "does not support noatime") {
		t.Fatalf("OpenMountsForTest(hostfs+noatime) = %v, want ErrInvalidConfig with 'does not support noatime'", err)
	}
}

func TestManifestNoAtimeValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mount ManifestMount
	}{
		{"bind with noatime", ManifestMount{Type: MountBind, GuestPath: "/b", Kind: "hostfs", NoAtime: true}},
		{"tmpfs with noatime", ManifestMount{Type: MountTmpfs, GuestPath: "/t", Kind: "tmpfs", NoAtime: true}},
		{"overlay with noatime", ManifestMount{Type: MountOverlay, GuestPath: "/o", Kind: "overlay:tmpfs", NoAtime: true}},
		{"hostfs volume with noatime", ManifestMount{Type: MountVolume, GuestPath: "/v", Kind: "hostfs", NoAtime: true}},
	} {
		t.Run("preflight/"+tc.name, func(t *testing.T) {
			m := CheckpointManifest{
				Version: CheckpointManifestVersion,
				Mounts:  []ManifestMount{tc.mount},
			}
			err := validateManifestMountsPreflight(m)
			if !errors.Is(err, ErrCheckpointManifest) || !strings.Contains(err.Error(), "manifest noatime") {
				t.Fatalf("validateManifestMountsPreflight = %v, want ErrCheckpointManifest naming manifest noatime", err)
			}
		})
	}

	cacheDir := filepath.Join(t.TempDir(), "cache")
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	openSB := func(t *testing.T, noAtime bool) *Sandbox {
		t.Helper()
		cfg := Config{
			OCICacheDir: cacheDir,
			Mounts:      []Mount{{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", ReadOnly: true, NoAtime: noAtime}},
		}
		if err := cfg.normalize(); err != nil {
			t.Fatalf("normalize: %v", err)
		}
		sb := NewSandboxForMountTest(cfg)
		if err := OpenMountsForTest(sb); err != nil {
			t.Fatalf("openMounts: %v", err)
		}
		t.Cleanup(func() { _ = CloseMountsForTest(sb) })
		return sb
	}

	sbQuiet := openSB(t, true)
	sbPlain := openSB(t, false)
	quietBundle := sandboxManifestMounts(sbQuiet.mounts)
	plainBundle := sandboxManifestMounts(sbPlain.mounts)
	if len(quietBundle) != 1 || !quietBundle[0].NoAtime {
		t.Fatalf("quietBundle = %+v, want NoAtime=true", quietBundle)
	}
	if len(plainBundle) != 1 || plainBundle[0].NoAtime {
		t.Fatalf("plainBundle = %+v, want NoAtime=false", plainBundle)
	}
	if err := sbQuiet.validateManifestMounts(quietBundle); err != nil {
		t.Fatalf("matching quiet manifest rejected: %v", err)
	}
	if err := sbPlain.validateManifestMounts(plainBundle); err != nil {
		t.Fatalf("matching plain manifest rejected: %v", err)
	}
	if err := sbPlain.validateManifestMounts(quietBundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("plain config against quiet manifest = %v, want ErrCheckpointManifest", err)
	}
	if err := sbQuiet.validateManifestMounts(plainBundle); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("quiet config against plain manifest = %v, want ErrCheckpointManifest", err)
	}
}
