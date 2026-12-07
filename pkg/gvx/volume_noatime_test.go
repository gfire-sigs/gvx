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
	"testing"
)

func TestParseMountNoAtime(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want Mount
	}{
		{
			"type=volume,src=data,dst=/v,noatime",
			Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true},
		},
		{
			"src=data,dst=/v,noatime,readonly,driver=ext4lite",
			Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", Driver: DriverExt4lite, ReadOnly: true, NoAtime: true},
		},
		{
			"type=volume,dst=/scratch,ephemeral,noatime",
			Mount{Kind: MountVolume, GuestPath: "/scratch", Ephemeral: true, NoAtime: true},
		},
		{
			"type=volume,src=data,dst=/v",
			Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v"},
		},
	} {
		t.Run(tc.spec, func(t *testing.T) {
			got, err := ParseMount(tc.spec)
			if err != nil {
				t.Fatalf("ParseMount(%q) failed: %v", tc.spec, err)
			}
			if got != tc.want {
				t.Fatalf("ParseMount(%q) = %+v, want %+v", tc.spec, got, tc.want)
			}
		})
	}

	for _, spec := range []string{
		"type=volume,src=data,dst=/v,noatime,noatime",
		"type=volume,src=data,dst=/v,noatime=true",
		"type=volume,src=data,dst=/v,noatime=",
		"type=volume,src=data,dst=/v,driver=hostfs,noatime",
		"type=bind,src=/h,dst=/g,noatime",
		"type=tmpfs,dst=/t,noatime",
		"type=overlay,src=base,dst=/o,noatime",
	} {
		if m, err := ParseMount(spec); err == nil {
			t.Errorf("ParseMount(%q) = %+v, want error", spec, m)
		}
	}
}

func TestMountValidationNoAtime(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "cache")
	if _, err := CreateVolume(cacheDir, "legacy-dir", DriverHostfs); err != nil {
		t.Fatalf("CreateVolume(hostfs): %v", err)
	}
	if _, err := CreateVolume(cacheDir, "data", DriverExt4lite); err != nil {
		t.Fatalf("CreateVolume(ext4lite): %v", err)
	}
	for _, tc := range []struct {
		name  string
		mount Mount
		ok    bool
	}{
		{"ext4lite volume", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", NoAtime: true}, true},
		{"read-only ext4lite volume", Mount{Kind: MountVolume, VolumeName: "data", GuestPath: "/v", ReadOnly: true, NoAtime: true}, true},
		{"ephemeral volume", Mount{Kind: MountVolume, GuestPath: "/v", Ephemeral: true, NoAtime: true}, true},
		{"volume that exists as a hostfs directory", Mount{Kind: MountVolume, VolumeName: "legacy-dir", GuestPath: "/v", NoAtime: true}, false},
		{"hostfs driver", Mount{Kind: MountVolume, VolumeName: "other", Driver: DriverHostfs, GuestPath: "/v", NoAtime: true}, false},
		{"bind mount", Mount{Kind: MountBind, HostPath: t.TempDir(), GuestPath: "/v", NoAtime: true}, false},
		{"tmpfs mount", Mount{Kind: MountTmpfs, GuestPath: "/v", NoAtime: true}, false},
		{"overlay mount", Mount{Kind: MountOverlay, VolumeName: "data", GuestPath: "/v", NoAtime: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{OCICacheDir: cacheDir, Mounts: []Mount{tc.mount}}
			err := cfg.normalize()
			if tc.ok && err != nil {
				t.Fatalf("normalize() = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("normalize() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
