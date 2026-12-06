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

//go:build darwin || windows || linux

package e2e

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

// TestE2EOverlayHostDirLower mounts a host directory as the read-only lower
// layer of --mount type=overlay under full host lockdown, verifies guest
// copy-on-write isolation (ephemeral tmpfs upper, read-only overlay mode, and
// persistent ext4lite upper), and confirms the host directory stays completely
// untouched with no .gvx_meta files created.
func TestE2EOverlayHostDirLower(t *testing.T) {
	rungvxBin := toolPath(t, rungvxPkg)

	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	writeELF, err := testelf.BuildGuestWriteFileELF64(runtime.GOARCH, "/work/hello.txt", "guest-overlay-write\n")
	if err != nil {
		t.Fatalf("BuildGuestWriteFileELF64: %v", err)
	}

	binDir := t.TempDir()
	catBin := filepath.Join(binDir, "cat.elf")
	writeBin := filepath.Join(binDir, "write.elf")
	for p, data := range map[string][]byte{catBin: catELF, writeBin: writeELF} {
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	hostLower := t.TempDir()
	const initialContent = "host-lower-original\n"
	if err := os.WriteFile(filepath.Join(hostLower, "hello.txt"), []byte(initialContent), 0o644); err != nil {
		t.Fatal(err)
	}

	assertHostUntouched := func(t *testing.T) {
		t.Helper()
		entries, err := os.ReadDir(hostLower)
		if err != nil {
			t.Fatalf("ReadDir(hostLower): %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "hello.txt" {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("hostLower entries = %v, want only [hello.txt] (no %s or %s)",
				names, hostfs.MetaFileName, hostfs.MetaLockFileName)
		}
		got, err := os.ReadFile(filepath.Join(hostLower, "hello.txt"))
		if err != nil {
			t.Fatalf("ReadFile(hostLower/hello.txt): %v", err)
		}
		if string(got) != initialContent {
			t.Fatalf("hostLower/hello.txt = %q, want untouched %q", got, initialContent)
		}
	}

	cacheDir := t.TempDir()

	// 1. Read from host-dir lower through type=overlay under host lockdown.
	stdout, stderr, code := runTool(t, rungvxBin,
		"run", "-net=none", "-cache-dir="+cacheDir, "-bin="+catBin,
		"-mount=type=overlay,src="+hostLower+",dst=/work,tmpfs-size=4m",
		"--", "/work/hello.txt")
	if code != 0 || stdout != initialContent {
		t.Fatalf("overlay read exit=%d stdout=%q stderr=%q, want exit=0 stdout=%q", code, stdout, stderr, initialContent)
	}
	assertHostUntouched(t)

	// 2. Copy-up write to /work/hello.txt into ephemeral tmpfs upper leaves host untouched.
	_, stderr, code = runTool(t, rungvxBin,
		"run", "-net=none", "-cache-dir="+cacheDir, "-bin="+writeBin,
		"-mount=type=overlay,src="+hostLower+",dst=/work,tmpfs-size=4m")
	if code != 0 {
		t.Fatalf("overlay tmpfs write exit=%d stderr=%q, want 0", code, stderr)
	}
	assertHostUntouched(t)

	// 3. Read-only overlay mount rejects guest writes.
	_, _, code = runTool(t, rungvxBin,
		"run", "-net=none", "-cache-dir="+cacheDir, "-bin="+writeBin,
		"-mount=type=overlay,src="+hostLower+",dst=/work,driver=hostfs,ro")
	if code == 0 {
		t.Fatal("write into read-only host-lower overlay exited 0, want non-zero EROFS")
	}
	assertHostUntouched(t)

	// 4. Persistent ext4lite upper (upper=branch-e2e) persists writes across runs
	// while keeping the host lower untouched.
	mountPersist := "-mount=type=overlay,src=" + hostLower + ",dst=/work,driver=hostfs,upper=branch-e2e"
	_, stderr, code = runTool(t, rungvxBin,
		"run", "-net=none", "-cache-dir="+cacheDir, "-bin="+writeBin, mountPersist)
	if code != 0 {
		t.Fatalf("overlay ext4lite upper write exit=%d stderr=%q, want 0", code, stderr)
	}
	assertHostUntouched(t)

	stdout, stderr, code = runTool(t, rungvxBin,
		"run", "-net=none", "-cache-dir="+cacheDir, "-bin="+catBin, mountPersist,
		"--", "/work/hello.txt")
	if code != 0 || stdout != "guest-overlay-write\n" {
		t.Fatalf("overlay ext4lite upper read-back exit=%d stdout=%q stderr=%q, want guest-overlay-write", code, stdout, stderr)
	}
	assertHostUntouched(t)
}
