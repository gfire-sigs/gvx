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

package rungvx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

func TestOSModeToLinuxModeWindowsExecutable(t *testing.T) {
	tests := []struct {
		name string
		goos string
		mode os.FileMode
		want uint32
	}{
		{
			name: "windows writable regular file",
			goos: "windows",
			mode: 0o666,
			want: control.LinuxSIFREG | 0o755,
		},
		{
			name: "windows read-only regular file",
			goos: "windows",
			mode: 0o444,
			want: control.LinuxSIFREG | 0o555,
		},
		{
			name: "windows writable directory",
			goos: "windows",
			mode: os.ModeDir | 0o777,
			want: control.LinuxSIFDIR | 0o755,
		},
		{
			name: "windows read-only directory",
			goos: "windows",
			mode: os.ModeDir | 0o555,
			want: control.LinuxSIFDIR | 0o555,
		},
		{
			name: "unix non-executable regular file preserved",
			goos: "linux",
			mode: 0o644,
			want: control.LinuxSIFREG | 0o644,
		},
		{
			name: "unix executable regular file preserved",
			goos: "darwin",
			mode: 0o755,
			want: control.LinuxSIFREG | 0o755,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := osModeToLinuxModeForOS(tc.goos, tc.mode); got != tc.want {
				t.Fatalf("osModeToLinuxModeForOS(%q, %#o) = %#o, want %#o", tc.goos, tc.mode, got, tc.want)
			}
		})
	}
}

func TestRPCFSOwner(t *testing.T) {
	mask := func(m uint32) *uint32 { return &m }
	for _, tc := range []struct {
		name  string
		umask *uint32
		mode  uint32
		want  uint32
	}{
		{"no mask", nil, control.LinuxSIFREG | 0o4644, control.LinuxSIFREG | 0o4644},
		{"file", mask(0o007), control.LinuxSIFREG | 0o600, control.LinuxSIFREG | 0o770},
		{"set-user-ID file", mask(0), control.LinuxSIFREG | 0o4700, control.LinuxSIFREG | 0o777},
		{"directory", mask(0o027), control.LinuxSIFDIR | 0o700, control.LinuxSIFDIR | 0o750},
		{"read-only file", mask(0o002), control.LinuxSIFREG | 0o444, control.LinuxSIFREG | 0o555},
		{"symbolic link", mask(0o077), control.LinuxSIFLNK | 0o777, control.LinuxSIFLNK | 0o777},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := control.RPCFSEntry{Mode: tc.mode}
			rpcfsOwner{uid: 1000, gid: 1023, umask: tc.umask}.apply(&e)
			if e.Mode != tc.want || e.UID != 1000 || e.GID != 1023 {
				t.Errorf("entry = %d:%d %#o, want 1000:1023 %#o", e.UID, e.GID, e.Mode, tc.want)
			}
		})
	}
}

// TestServeRPCFSReadOnlyFolder verifies the mode of a folder that is read-only on the host. On Windows, this
// attribute does not stop new files in the folder, and the Explorer sets it on folders such as Downloads.
func TestServeRPCFSReadOnlyFolder(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	cfg := rpcfsServeConfig{root: root, owner: rpcfsOwner{umask: new(uint32)}}
	want := uint32(control.LinuxSIFDIR | 0o555)
	if runtime.GOOS == "windows" {
		want = control.LinuxSIFDIR | 0o777
		if errno := serveRPCFSRequestWithConfig(cfg, control.RPCFSRequest{Op: "create", Path: "/file", Mode: 0o600}).Errno; errno != 0 {
			t.Errorf("a new file in the folder gives the errno %d", errno)
		}
	}
	resp := serveRPCFSRequestWithConfig(cfg, control.RPCFSRequest{Op: "stat", Path: "/"})
	if resp.Errno != 0 || resp.Entry == nil || resp.Entry.Mode != want {
		t.Errorf("the folder is %+v with the errno %d, want the mode %#o", resp.Entry, resp.Errno, want)
	}
}

// TestMountServeSeparatePaths verifies that a host path can have a colon, and a space at its end.
func TestMountServeSeparatePaths(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "2024:05 ")
	var out, errs bytes.Buffer
	code := executeCLI(t.Context(), []string{"mount", "serve", folder, "/mnt"}, nil, &out, &errs)
	host, err := filepath.Abs(folder) // on Windows, without the space
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("open host path %q", host); code == 0 || !strings.Contains(errs.String(), want) {
		t.Errorf("the command gives (%d, %q), want %q", code, errs.String(), want)
	}
}

// TestMountServeRejectsEmptyPaths verifies that an empty host path does not serve the current folder.
func TestMountServeRejectsEmptyPaths(t *testing.T) {
	for _, paths := range [][]string{{"", "/mnt"}, {t.TempDir(), ""}, {":/mnt"}, {""}, {}, {"a", "/b", "c"}} {
		var out, errs bytes.Buffer
		code := executeCLI(t.Context(), append([]string{"mount", "serve"}, paths...), nil, &out, &errs)
		if code != 2 || !strings.Contains(errs.String(), "HOST_PATH") {
			t.Errorf("the paths %q give (%d, %q), want an error for the usage", paths, code, errs.String())
		}
	}
}

func TestMountServeRejectsWrongOwner(t *testing.T) {
	for _, args := range [][]string{
		{"-uid", "4294967295"}, {"-uid", "root"}, {"-gid", "-1"}, {"-umask", "1000"}, {"-umask", "8"}, {"-umask", ""},
	} {
		var out, errs bytes.Buffer
		code := executeCLI(t.Context(), append(append([]string{"mount", "serve"}, args...), t.TempDir()+":/mnt"), nil, &out, &errs)
		if code == 0 || !strings.Contains(errs.String(), "want a number from 0 to") {
			t.Errorf("%q gives (%d, %q), want an error for the number", args, code, errs.String())
		}
	}
}
