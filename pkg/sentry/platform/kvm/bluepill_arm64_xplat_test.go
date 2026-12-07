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

//go:build linux && arm64

package kvm

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

const arm64SigillFallbackChildEnv = "GVX_TEST_KVM_ARM64_SIGILL_FALLBACK"

// TestBluepillArm64SigillFallbackPreservesSigreturn installs the KVM arm64
// SIGILL handler and delivers a non-bluepill SIGILL caught via signal.Notify,
// proving the NOFRAME fallback path forwards cleanly to Go's runtime.sigtramp
// without corrupting RSP for sys_rt_sigreturn.
func TestBluepillArm64SigillFallbackPreservesSigreturn(t *testing.T) {
	if os.Getenv(arm64SigillFallbackChildEnv) == "1" {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGILL)
		defer signal.Stop(ch)

		if err := installBluepillHandler(); err != nil {
			t.Fatalf("installBluepillHandler: %v", err)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGILL); err != nil {
			t.Fatalf("kill(SIGILL): %v", err)
		}
		select {
		case got := <-ch:
			if got != syscall.SIGILL {
				t.Fatalf("signal = %v, want SIGILL", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for forwarded SIGILL")
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.run=^TestBluepillArm64SigillFallbackPreservesSigreturn$")
	cmd.Env = append(os.Environ(), arm64SigillFallbackChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("arm64 SIGILL fallback child failed: %v\n%s", err, out)
	}
}
