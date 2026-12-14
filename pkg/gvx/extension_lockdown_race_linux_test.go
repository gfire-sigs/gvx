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

package gvx

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

type narrowHelperSeccompPlatform struct {
	platform.Platform
}

func (narrowHelperSeccompPlatform) SeccompInfo() platform.SeccompInfo {
	// Mirror systrap's narrow SYS_WAITID rule without SYS_WAIT4: MatchAll so
	// allLiveHelperPIDs must supply helperChildSeccompRules to avoid SIGSYS.
	return platform.StaticSeccompInfo{
		PlatformName: "concurrent-helper-seccomp-test",
		Filters: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_WAITID: seccomp.PerArg{
				seccomp.EqualTo(unix.P_PID),
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.WEXITED | unix.WNOHANG | unix.WNOWAIT),
			},
		}),
	}
}

func TestExtensionConcurrentHelperCleanupLinuxSeccomp(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestExtensionConcurrentHelperCleanupLinuxSeccompHelper$", "-test.v")
	cmd.Env = append(
		os.Environ(),
		"GVX_EXT_HELPER_SECCOMP_CLEANUP_HELPER=1",
		"GORACE=atexit_sleep_ms=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child Linux seccomp helper cleanup failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestExtensionConcurrentHelperCleanupLinuxSeccompHelper")) {
		t.Fatalf("child Linux seccomp helper cleanup did not report PASS:\n%s", out)
	}
}

// TestExtensionConcurrentHelperCleanupLinuxSeccompHelper installs the strict
// Linux seccomp program through Sandbox A while Sandbox B holds a live helper.
// It then verifies that Sandbox B fails closed and reaps its helper without
// triggering SIGSYS.
func TestExtensionConcurrentHelperCleanupLinuxSeccompHelper(t *testing.T) {
	if os.Getenv("GVX_EXT_HELPER_SECCOMP_CLEANUP_HELPER") != "1" {
		return
	}
	spawningExt := &conformanceExtension{
		name:             "prelockdown-helper",
		needsHelperSpawn: true,
		spawnRealHelper:  true,
	}
	sbB := &Sandbox{
		cfg:      Config{Extensions: []Extension{spawningExt}},
		platName: "systrap",
	}
	if err := sbB.openExtensions(context.Background()); err != nil {
		t.Fatalf("sbB.openExtensions: %v", err)
	}

	// Sandbox A owns no extensions or helpers. Its seccomp program must still
	// include the live helper PID of Sandbox B so cleanup reaps it safely.
	sbA := &Sandbox{
		plat: narrowHelperSeccompPlatform{},
	}
	if _, err := sbA.applyHostLockdown(); err != nil {
		_ = sbB.Close()
		t.Fatalf("sbA.applyHostLockdown: %v", err)
	}
	if _, err := sbB.applyHostLockdown(); !errors.Is(err, ErrLockdownActive) {
		_ = sbB.Close()
		t.Fatalf("sbB.applyHostLockdown err = %v, want ErrLockdownActive", err)
	}
	if err := sbB.Close(); err != nil {
		t.Fatalf("sbB.Close after ErrLockdownActive: %v", err)
	}
}
