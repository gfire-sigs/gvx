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
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

const (
	e2eKVMDeferredChildModeEnv = "GVX_E2E_KVM_DEFERRED_MODE"
	e2eKVMDeferredCkptDirEnv   = "GVX_E2E_KVM_DEFERRED_CKPT_DIR"
	e2eKVMDeferredWSEnv        = "GVX_E2E_KVM_DEFERRED_WS"
	e2eKVMDeferredCacheEnv     = "GVX_E2E_KVM_DEFERRED_CACHE"
	e2eKVMDeferredProbeEnv     = "GVX_E2E_KVM_DEFERRED_PROBE"
)

func runKVMDeferredChildIfRequested(t *testing.T, elfData []byte) bool {
	mode := os.Getenv(e2eKVMDeferredChildModeEnv)
	if mode == "" {
		return false
	}
	switch mode {
	case "failed_then_unconfined":
		runKVMFailedThenUnconfinedChild(t, elfData)
	case "ckpt_save":
		runKVMCkptSaveChild(t)
	case "ckpt_restore":
		runKVMCkptRestoreChild(t)
	default:
		t.Fatalf("unknown %s=%q", e2eKVMDeferredChildModeEnv, mode)
	}
	return true
}

func runKVMFailedThenUnconfinedChild(t *testing.T, elfData []byte) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Fail after openPlatform(kvm) creates deferred KVM, before hostlockdown.Apply.
	missingWS := filepath.Join(t.TempDir(), "does-not-exist")
	sbFail, err := gvx.New(ctx, gvx.Config{
		Platform:      gvx.PlatformKVM,
		NetworkMode:   gvx.NetModeNone,
		OCICacheDir:   t.TempDir(),
		WorkspacePath: missingWS,
		ELFBytes:      elfData,
	})
	if err == nil {
		_ = sbFail.Close()
		t.Fatal("gvx.New with missing workspace unexpectedly succeeded")
	}

	// Failed pre-lockdown New must never poison child processes with SIGSYS.
	if out, err := exec.CommandContext(ctx, exe, "-test.run=^$").CombinedOutput(); err != nil {
		t.Fatalf("child exec after failed locked KVM New failed (possible SIGSYS): %v (%s)", err, out)
	}

	// Reuse the cached deferred KVM for an unconfined sandbox: it must upgrade
	// to full mapping and keep child exec working afterwards.
	var out, errBuf bytes.Buffer
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            gvx.PlatformKVM,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         t.TempDir(),
		ELFBytes:            elfData,
		Stdout:              &out,
		Stderr:              &errBuf,
		DisableHostLockdown: true,
	})
	if err != nil {
		t.Fatalf("unconfined gvx.New(kvm) after failed locked New: %v", err)
	}
	defer func() { _ = sb.Close() }()

	code, err := sb.Run(ctx)
	if err != nil || code != 0 || out.String() != "kvm-ok\n" {
		t.Fatalf("unconfined sb.Run = (code=%d out=%q err=%v stderr=%q), want (0, %q, nil)", code, out.String(), err, errBuf.String(), "kvm-ok\n")
	}
	if execOut, err := exec.CommandContext(ctx, exe, "-test.run=^$").CombinedOutput(); err != nil {
		t.Fatalf("child exec after upgraded unconfined KVM failed: %v (%s)", err, execOut)
	}
}

func runKVMCkptSaveChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	stdout := newCheckpointNotifyBuffer()
	stderr := newCheckpointNotifyBuffer()

	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            gvx.PlatformKVM,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         os.Getenv(e2eKVMDeferredCacheEnv),
		WorkspacePath:       os.Getenv(e2eKVMDeferredWSEnv),
		BinaryPath:          os.Getenv(e2eKVMDeferredProbeEnv),
		Argv:                []string{"-mode=hostfs", "-workspace=/workspace"},
		Stdin:               stdinR,
		Stdout:              stdout,
		Stderr:              stderr,
		CheckpointDir:       os.Getenv(e2eKVMDeferredCkptDirEnv),
		DisableHostLockdown: true,
	})
	if err != nil {
		t.Fatalf("gvx.New(kvm checkpoint save): %v", err)
	}
	defer func() { _ = sb.Close() }()

	runErrCh := make(chan error, 1)
	go func() {
		_, rErr := sb.Run(ctx)
		runErrCh <- rErr
	}()
	stdout.waitForSubstring(t, "READY:hostfs\n", 30*time.Second, stderr)

	if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("sb.Checkpoint(kvm): %v", err)
	}
	if rErr := <-runErrCh; rErr != nil {
		t.Fatalf("pre-checkpoint Run(kvm): %v", rErr)
	}
}

func runKVMCkptRestoreChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var stdout, stderr bytes.Buffer
	wsDir := os.Getenv(e2eKVMDeferredWSEnv)

	// Pass PlatformAuto to verify that restore inherits PlatformKVM from the
	// checkpoint manifest even when Linux --backend=auto defaults to systrap.
	sb, err := gvx.Restore(ctx, gvx.Config{
		Platform:      gvx.PlatformAuto,
		NetworkMode:   gvx.NetModeNone,
		OCICacheDir:   os.Getenv(e2eKVMDeferredCacheEnv),
		WorkspacePath: wsDir,
		Stdin:         strings.NewReader("RESUME\n"),
		Stdout:        &stdout,
		Stderr:        &stderr,
	}, gvx.RestoreOptions{
		Dir: os.Getenv(e2eKVMDeferredCkptDirEnv),
	})
	if err != nil {
		t.Fatalf("gvx.Restore(kvm, lockdown): %v", err)
	}
	defer func() { _ = sb.Close() }()

	if sb.PlatformName() != string(gvx.PlatformKVM) {
		t.Fatalf("sb.PlatformName() = %q, want %q", sb.PlatformName(), gvx.PlatformKVM)
	}
	posture := sb.SecurityPosture()
	if posture.Platform != string(gvx.PlatformKVM) {
		t.Fatalf("posture.Platform = %q, want %q", posture.Platform, gvx.PlatformKVM)
	}
	if !posture.Lockdown.Applied || !posture.Lockdown.SubprocessBlocked || !posture.Lockdown.UnboundFileOpenBlocked {
		t.Fatalf("restored KVM posture = %+v, want Applied, SubprocessBlocked, and UnboundFileOpenBlocked", posture.Lockdown)
	}

	code, err := sb.Run(ctx)
	if err != nil || code != 0 || !strings.Contains(stdout.String(), "VERIFIED:hostfs\n") {
		t.Fatalf("restored KVM Run = (code=%d err=%v stdout=%q stderr=%q), want VERIFIED:hostfs", code, err, stdout.String(), stderr.String())
	}
}

func runKVMDeferredSubtests(t *testing.T, _ []byte) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	runChild := func(t *testing.T, mode string, extraEnv ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestE2EKVMBackend$")
		cmd.Env = append(os.Environ(), append([]string{e2eKVMDeferredChildModeEnv + "=" + mode}, extraEnv...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("KVM deferred child %q failed: %v\n%s", mode, err, out)
		}
	}

	t.Run("failed_lockdown_then_unconfined_upgrade", func(t *testing.T) {
		runChild(t, "failed_then_unconfined")
	})

	t.Run("checkpoint_restore_lockdown", func(t *testing.T) {
		probePath := acceptprog.BuildCheckpointProbe(t, runtime.GOARCH)
		ckptDir := filepath.Join(t.TempDir(), "bundle")
		wsDir := t.TempDir()
		cacheDir := t.TempDir()
		env := []string{
			e2eKVMDeferredCkptDirEnv + "=" + ckptDir,
			e2eKVMDeferredWSEnv + "=" + wsDir,
			e2eKVMDeferredCacheEnv + "=" + cacheDir,
			e2eKVMDeferredProbeEnv + "=" + probePath,
		}
		runChild(t, "ckpt_save", env...)
		verifyCheckpointBundleFiles(t, ckptDir)
		runChild(t, "ckpt_restore", env...)
		verifyHostfsWorkspaceArtifacts(t, wsDir)
	})
}
