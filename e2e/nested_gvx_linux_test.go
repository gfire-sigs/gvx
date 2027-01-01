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

//go:build linux

package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/pkg/gvx"
)

// staticRungvx builds a rungvx binary without cgo. A guest has no dynamic
// loader for the host libc, so only a static binary runs in it.
func staticRungvx(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv("GVX_PREBUILT_DIR"); dir != "" {
		for _, name := range []string{"rungvx-static", "rungvx"} {
			cand := filepath.Join(dir, name)
			if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
				return cand
			}
		}
		t.Fatalf("GVX_PREBUILT_DIR=%s has no rungvx-static or rungvx binary", dir)
	}
	out := filepath.Join(t.TempDir(), "rungvx-static")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, rungvxPkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", rungvxPkg, err, combined)
	}
	return out
}

// TestE2ENestedRungvxInRungvx runs rungvx with systrap inside a guest of rungvx
// with systrap. The inner Sentry needs ptrace, seccomp, shared memory, the
// futex calls, and the signal frame of the architecture from the guest
// kernel. docs/cli.md section 11 lists the limits.
func TestE2ENestedRungvxInRungvx(t *testing.T) {
	systraptest.Require(t)
	inner := staticRungvx(t)
	elfData, err := testelf.BuildDynamicGuestELF64(runtime.GOARCH, 0, "nested-ok\n")
	if err != nil {
		t.Fatalf("BuildDynamicGuestELF64 failed: %v", err)
	}
	smoke := filepath.Join(t.TempDir(), "smoke")
	if err := os.WriteFile(smoke, elfData, 0o755); err != nil {
		t.Fatalf("write the guest binary: %v", err)
	}

	outer := toolPath(t, rungvxPkg)
	stdout, stderr, code := runTool(t, outer,
		"run", "-platform=systrap", "-v", smoke+":/smoke:ro", "-bin", inner,
		"--", "run", "-platform=systrap", "-bin", "/smoke")
	if code != 0 || !strings.Contains(stdout, "nested-ok") {
		t.Fatalf("nested run = (%d, %q), want (0, output with nested-ok)\nstderr=%s", code, stdout, stderr)
	}
}

// TestE2ENestedRungvxPatchableSyscall runs a guest binary that repeatedly
// invokes a patchable 5-byte amd64 syscall (0xb8 <sysno>; syscall) and unmaps
// a low anonymous page inside nested systrap. Without disabling usertrap and
// skipping host-sealed pages in subprocess.Unmap, the inner Sentry collides
// with the outer sealed [usertrap] table in [0x60000, 0x70000) or panics on
// lowest-PMA munmap.
func TestE2ENestedRungvxPatchableSyscall(t *testing.T) {
	systraptest.Require(t)
	inner := staticRungvx(t)

	probeData, err := testelf.BuildPatchableSyscallProbeELF64(runtime.GOARCH, "patch-ok\n")
	if err != nil {
		t.Fatalf("BuildPatchableSyscallProbeELF64 failed: %v", err)
	}
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, probeData, 0o755); err != nil {
		t.Fatalf("write probe binary: %v", err)
	}

	outer := toolPath(t, rungvxPkg)
	// On amd64, each nested run randomizes both the outer sealed [usertrap]
	// placement and inner address space; 8 runs reduce an accidental
	// non-overlap to (42/121)^8 ~= 0.02% without needing a Go toolchain in
	// prebuilt environments such as Android.
	runs := 1
	if runtime.GOARCH == "amd64" {
		runs = 8
	}
	for i := range runs {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, outer,
			"run", "-platform=systrap", "-v", probe+":/probe:ro", "-bin", inner,
			"--", "run", "-platform=systrap", "-bin", "/probe")
		// A hard kill hides where the outer Sentry stalled. Ask for its Go
		// stacks first and bound the wait even if a child holds a pipe open.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGQUIT) }
		cmd.WaitDelay = 10 * time.Second
		var stderr strings.Builder
		cmd.Stderr = &stderr
		stdout, err := cmd.Output()
		deadlineErr := ctx.Err()
		cancel()
		if err != nil || deadlineErr != nil || !strings.Contains(string(stdout), "patch-ok") {
			t.Fatalf("nested patchable syscall run %d/%d: %v (context: %v), stdout=%q, want patch-ok\nstderr=%s",
				i+1, runs, err, deadlineErr, stdout, stderr.String())
		}
	}
}

// TestE2ENestedRungvxInKVMPatchableSyscall runs inner systrap with a patchable
// syscall probe inside an outer KVM sandbox (which advertises a gVisor kernel
// without host-sealed [usertrap] pages in [0x60000, 0x70000)) and verifies the
// explicit GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING=1 override on bare metal.
func TestE2ENestedRungvxInKVMPatchableSyscall(t *testing.T) {
	systraptest.Require(t)
	probeData, err := testelf.BuildPatchableSyscallProbeELF64(runtime.GOARCH, "patch-ok\n")
	if err != nil {
		t.Fatalf("BuildPatchableSyscallProbeELF64 failed: %v", err)
	}
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, probeData, 0o755); err != nil {
		t.Fatalf("write probe binary: %v", err)
	}

	outer := toolPath(t, rungvxPkg)
	t.Run("env_disable_override", func(t *testing.T) {
		stdout, stderr, code := runToolWithEnv(t,
			[]string{"GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING=1"},
			outer, "run", "-platform=systrap", "-net=none", "-bin", probe)
		if code != 0 || !strings.Contains(stdout, "patch-ok") {
			t.Fatalf("env override run = (%d, %q), want (0, output with patch-ok)\nstderr=%s", code, stdout, stderr)
		}
	})

	t.Run("outer_kvm", func(t *testing.T) {
		info, err := gvx.ProbeSystemInfoWithOptions(gvx.SystemInfoOptions{CacheDir: t.TempDir(), VolumeDir: t.TempDir()})
		if err != nil {
			t.Fatalf("ProbeSystemInfoWithOptions: %v", err)
		}
		if !slices.Contains(info.AvailableBackends, string(gvx.PlatformKVM)) {
			if os.Getenv(e2eRequireKVMEnv) == "1" {
				t.Fatalf("kvm backend unavailable although %s=1 (%s)", e2eRequireKVMEnv, info.BackendDetails[string(gvx.PlatformKVM)])
			}
			t.Skipf("kvm backend unavailable on this host (%s)", info.BackendDetails[string(gvx.PlatformKVM)])
		}
		inner := staticRungvx(t)
		stdout, stderr, code := runTool(t, outer,
			"run", "-platform=kvm", "-net=none", "-v", probe+":/probe:ro", "-bin", inner,
			"--", "run", "-platform=systrap", "-net=none", "-bin", "/probe")
		if code != 0 || !strings.Contains(stdout, "patch-ok") {
			t.Fatalf("nested KVM patchable syscall run = (%d, %q), want (0, output with patch-ok)\nstderr=%s", code, stdout, stderr)
		}
	})
}
