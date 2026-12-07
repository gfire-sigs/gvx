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

//go:build darwin || windows

package gvx

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/hvtest"
	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
)

// TestSandboxVolumeNoAtimeInGuest runs a guest that prints /proc/mounts. Only
// the volume mounts that set NoAtime show the noatime flag. The run needs the
// hardware backend or the systrap engine of the host.
func TestSandboxVolumeNoAtimeInGuest(t *testing.T) {
	if !hvtest.Available() {
		systraptest.Require(t)
	}
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	cfg := hostTestConfig(t)
	cfg.OCILayerTars = [][]byte{layer}
	images := t.TempDir()
	cfg.Mounts = []Mount{
		{Kind: MountVolume, ImagePath: filepath.Join(images, "plain.ext4"), GuestPath: "/plain"},
		{Kind: MountVolume, ImagePath: filepath.Join(images, "quiet.ext4"), GuestPath: "/quiet", NoAtime: true},
		{Kind: MountVolume, ImagePath: filepath.Join(images, "shared.ext4"), GuestPath: "/shared", ReadOnly: true, NoAtime: true},
	}
	// A read-only mount never creates its image.
	seed := hostTestConfig(t)
	seed.OCILayerTars = [][]byte{layer}
	seed.Mounts = []Mount{{Kind: MountVolume, ImagePath: filepath.Join(images, "shared.ext4"), GuestPath: "/shared"}}
	seed.Argv = []string{"/bin/cat", "/proc/mounts"}
	if code, stdout, stderr := runConfig(t, seed); code != 0 {
		t.Fatalf("guest exit code = %d while it created the shared image, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
	}

	cfg.Argv = []string{"/bin/cat", "/proc/mounts"}
	code, stdout, stderr := runConfig(t, cfg)
	if code != 0 {
		t.Fatalf("guest exit code = %d, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	table := parseProcMounts(t, stdout)
	for target, want := range map[string]bool{"/plain": false, "/quiet": true, "/shared": true} {
		options, ok := table.options[target]
		if !ok {
			t.Errorf("mount %s is not in /proc/mounts:\n%s", target, stdout)
			continue
		}
		if got := slices.Contains(strings.Split(options, ","), "noatime"); got != want {
			t.Errorf("mount %s has noatime = %v, want %v (options %q)", target, got, want, options)
		}
	}
	if !table.readOnly["/shared"] {
		t.Errorf("mount /shared is writable, want read-only (options %q)", table.options["/shared"])
	}
}
