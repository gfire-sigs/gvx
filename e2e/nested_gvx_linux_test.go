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
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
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
// a low anonymous page across 16 fresh execve address spaces inside nested
// systrap. Without disabling usertrap and skipping host-sealed pages in
// subprocess.Unmap, the inner Sentry collides with the outer sealed [usertrap]
// table in [0x60000, 0x70000) or panics on lowest-PMA munmap.
func TestE2ENestedRungvxPatchableSyscall(t *testing.T) {
	systraptest.Require(t)
	inner := staticRungvx(t)

	probeData, err := testelf.BuildPatchableSyscallProbeELF64(runtime.GOARCH, "patch-ok\n")
	if err != nil {
		t.Fatalf("BuildPatchableSyscallProbeELF64 failed: %v", err)
	}
	tmp := t.TempDir()
	probe := filepath.Join(tmp, "probe")
	if err := os.WriteFile(probe, probeData, 0o755); err != nil {
		t.Fatalf("write probe binary: %v", err)
	}

	driverSrc := filepath.Join(tmp, "driver.go")
	const driverCode = `package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	for i := range 16 {
		out, err := exec.Command("/probe").CombinedOutput()
		if err != nil || string(out) != "patch-ok\n" {
			fmt.Fprintf(os.Stderr, "iter %d failed: err=%v out=%q\n", i, err, string(out))
			os.Exit(1)
		}
	}
	fmt.Println("all-16-ok")
}
`
	if err := os.WriteFile(driverSrc, []byte(driverCode), 0o644); err != nil {
		t.Fatalf("write driver source: %v", err)
	}
	driver := filepath.Join(tmp, "driver")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", driver, driverSrc)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build driver failed: %v\n%s", err, combined)
	}

	outer := toolPath(t, rungvxPkg)
	stdout, stderr, code := runTool(t, outer,
		"run", "-platform=systrap",
		"-v", probe+":/probe:ro",
		"-v", driver+":/driver:ro",
		"-bin", inner,
		"--", "run", "-platform=systrap",
		"--allow-bind-attach",
		"-v", "/probe:/probe:ro",
		"-bin", "/driver")
	if code != 0 || !strings.Contains(stdout, "all-16-ok") {
		t.Fatalf("nested patchable syscall run = (%d, %q), want (0, output with all-16-ok)\nstderr=%s", code, stdout, stderr)
	}
}
