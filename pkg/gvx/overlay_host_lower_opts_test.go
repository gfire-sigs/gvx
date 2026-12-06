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
	} {
		if _, err := ParseMount(spec); err == nil {
			t.Errorf("ParseMount(%q) succeeded, want an error", spec)
		}
	}
	if err := (Mount{Kind: MountBind, HostPath: lower, GuestPath: "/w", Scratch: true}).validate(); err == nil {
		t.Error("validate(bind with Scratch) = nil, want an error")
	}
}
