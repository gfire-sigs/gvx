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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
)

func buildTestCatLayer(t *testing.T) []byte {
	t.Helper()
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	return layer
}

func TestCheckpointManifestIOUringValidation(t *testing.T) {
	// Version 4 marshals io_uring=true and explicit nat_policy_required.
	m4 := CheckpointManifest{
		Version: checkpointManifestIOUringVersion,
		NetMode: NetModeNone,
		IOUring: true,
	}
	raw, err := json.Marshal(m4)
	if err != nil {
		t.Fatalf("Marshal v4: %v", err)
	}
	if !strings.Contains(string(raw), `"io_uring":true`) {
		t.Fatalf("v4 JSON missing io_uring=true: %s", raw)
	}
	if !strings.Contains(string(raw), `"nat_policy_required":false`) {
		t.Fatalf("v4 JSON missing explicit nat_policy_required: %s", raw)
	}

	// Version 1 omits io_uring and nat_policy_required.
	m1 := CheckpointManifest{
		Version: CheckpointManifestVersion,
		NetMode: NetModeNone,
		IOUring: true, // stripped by MarshalJSON for < v3
	}
	raw1, err := json.Marshal(m1)
	if err != nil {
		t.Fatalf("Marshal v1: %v", err)
	}
	if strings.Contains(string(raw1), `"io_uring"`) {
		t.Fatalf("v1 JSON unexpectedly contains io_uring: %s", raw1)
	}

	// Validation matrix.
	if err := validateManifestNATPolicy(m4, false); err != nil {
		t.Fatalf("validateManifestNATPolicy(v4, no nat policy) = %v, want nil", err)
	}
	if err := validateManifestMountsPreflight(m4); err != nil {
		t.Fatalf("validateManifestMountsPreflight(v4, no capped mounts) = %v, want nil", err)
	}
	if err := validateManifestIOUring(m4, true); err != nil {
		t.Fatalf("validateManifestIOUring(v4, true) = %v, want nil", err)
	}
	if err := validateManifestIOUring(m4, false); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateManifestIOUring(v4, false) = %v, want ErrInvalidConfig", err)
	}

	corruptV4 := CheckpointManifest{Version: checkpointManifestIOUringVersion, IOUring: false}
	if err := validateManifestIOUring(corruptV4, false); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("validateManifestIOUring(v4 io_uring=false) = %v, want ErrCheckpointManifest", err)
	}
	corruptV3 := CheckpointManifest{Version: checkpointManifestVolumeLimitVersion, IOUring: true}
	if err := validateManifestIOUring(corruptV3, true); !errors.Is(err, ErrCheckpointManifest) {
		t.Fatalf("validateManifestIOUring(v3 io_uring=true) = %v, want ErrCheckpointManifest", err)
	}
	v1Off := CheckpointManifest{Version: CheckpointManifestVersion, IOUring: false}
	if err := validateManifestIOUring(v1Off, false); err != nil {
		t.Fatalf("validateManifestIOUring(v1, false) = %v, want nil", err)
	}
	if err := validateManifestIOUring(v1Off, true); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateManifestIOUring(v1, true) = %v, want ErrInvalidConfig", err)
	}
}

type failingStateWriter struct {
	err error
}

func (w failingStateWriter) Write([]byte) (int, error) {
	return 0, w.err
}

// TestCheckpointIOUringRollbackAndSecondCheckpointSucceeds covers Required Test 7
// for both Kernel.SaveTo failure and post-save failure rollback: each injected
// failure restores pause counts to zero and leaves io_uring running cleanly so
// the guest continues and a subsequent checkpoint succeeds and restores.
func TestCheckpointIOUringRollbackAndSecondCheckpointSucceeds(t *testing.T) {
	layer := buildTestCatLayer(t)
	cacheDir := t.TempDir()
	ckptDir := filepath.Join(t.TempDir(), "bundle")

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.NetworkMode = NetModeNone
	cfg.OCILayerTars = [][]byte{layer}
	cfg.CheckpointDir = ckptDir
	cfg.IOUring = IOUringConfig{Enabled: true}
	cfg.Argv = []string{"/bin/cat", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()

	type runResult struct {
		code int
		err  error
	}
	runCh := make(chan runResult, 1)
	go func() {
		code, rErr := sb.Run(context.Background())
		runCh <- runResult{code, rErr}
	}()

	go func() {
		_, _ = io.WriteString(stdinW, "before-fail\n")
	}()
	stdout.waitForSubstring(t, "before-fail\n", 15*time.Second)

	injectIOUringCheckpointFailures(t, sb, stdinW, stdout)

	// 3. Subsequent checkpoint must succeed and write manifest version 4.
	if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: true}); err != nil {
		t.Fatalf("second Checkpoint after rollback failed: %v", err)
	}
	manifest, err := readAndParseManifest(ckptDir)
	if err != nil {
		t.Fatalf("readAndParseManifest: %v", err)
	}
	if manifest.Version != checkpointManifestIOUringVersion || !manifest.IOUring {
		t.Fatalf("manifest = (v=%d io_uring=%v), want (v=4 io_uring=true)", manifest.Version, manifest.IOUring)
	}

	// Original sandbox still runs to exit cleanly.
	go func() {
		_, _ = io.WriteString(stdinW, "after-second\n")
		_ = stdinW.Close()
	}()
	select {
	case res := <-runCh:
		if res.err != nil || res.code != 0 {
			t.Fatalf("Run = (%d, %v); stderr=%q", res.code, res.err, stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("guest hung after second checkpoint")
	}
	// Release the original VM before Restore opens another one. Windows WHPX
	// allows one partition per process.
	if err := sb.Close(); err != nil {
		t.Fatalf("Close original sandbox: %v", err)
	}

	verifyIOUringBundleRestores(t, cacheDir, ckptDir)
}

// TestRestoreV1BundleIOUringDisabled covers Required Test 9 and C-7: a v1
// bundle saved by this build with io_uring disabled restores cleanly with
// io_uring disabled and fails preflight when restored with io_uring enabled.
func TestRestoreV1BundleIOUringDisabled(t *testing.T) {
	layer := buildTestCatLayer(t)
	cacheDir := t.TempDir()
	ckptDir := filepath.Join(t.TempDir(), "bundle-v1")

	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()

	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.NetworkMode = NetModeNone
	cfg.OCILayerTars = [][]byte{layer}
	cfg.CheckpointDir = ckptDir
	cfg.IOUring = IOUringConfig{Enabled: false}
	cfg.Argv = []string{"/bin/cat", "/proc/self/fd/0"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()

	runDone := make(chan error, 1)
	go func() {
		_, rErr := sb.Run(context.Background())
		runDone <- rErr
	}()
	go func() {
		_, _ = io.WriteString(stdinW, "v1-live\n")
	}()
	stdout.waitForSubstring(t, "v1-live\n", 15*time.Second)

	if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint(v1): %v", err)
	}
	<-runDone
	// Release the original VM before Restore opens another one. Windows WHPX
	// allows one partition per process.
	if err := sb.Close(); err != nil {
		t.Fatalf("Close original sandbox: %v", err)
	}

	manifest, err := readAndParseManifest(ckptDir)
	if err != nil {
		t.Fatalf("readAndParseManifest: %v", err)
	}
	if manifest.Version != CheckpointManifestVersion || manifest.IOUring {
		t.Fatalf("manifest = (v=%d io_uring=%v), want (v=1 io_uring=false)", manifest.Version, manifest.IOUring)
	}

	// Restoring with IOUring enabled must be rejected preflight.
	badCfg := newCheckpointTestConfig(t, cacheDir)
	badCfg.NetworkMode = NetModeNone
	badCfg.IOUring = IOUringConfig{Enabled: true}
	if badSB, err := Restore(context.Background(), badCfg, RestoreOptions{Dir: ckptDir}); !errors.Is(err, ErrInvalidConfig) {
		if badSB != nil {
			_ = badSB.Close()
		}
		t.Fatalf("Restore(IOUring=true on v1 bundle) = %v, want ErrInvalidConfig", err)
	}

	// Restoring with IOUring disabled succeeds cleanly.
	rStdinR, rStdinW := net.Pipe()
	defer rStdinR.Close()
	defer rStdinW.Close()
	rStdout := newNotifyBuffer()

	rCfg := newCheckpointTestConfig(t, cacheDir)
	rCfg.NetworkMode = NetModeNone
	rCfg.IOUring = IOUringConfig{Enabled: false}
	rCfg.Stdin = rStdinR
	rCfg.Stdout = rStdout

	rsb, err := Restore(context.Background(), rCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore(IOUring=false on v1 bundle): %v", err)
	}
	defer rsb.Close()

	rDone := make(chan error, 1)
	go func() {
		_, rErr := rsb.Run(context.Background())
		rDone <- rErr
	}()
	go func() {
		_, _ = io.WriteString(rStdinW, "v1-restored\n")
		_ = rStdinW.Close()
	}()
	if err := <-rDone; err != nil {
		t.Fatalf("restored v1 Run: %v", err)
	}
	if got := rStdout.String(); got != "v1-restored\n" {
		t.Fatalf("restored v1 stdout = %q, want %q", got, "v1-restored\n")
	}
}

// TestRejectPreM13CommittedFixtureBundle verifies D-4 / C-7: a real v1 bundle
// generated at pre-M13 commit 7ffda0ee with io_uring disabled cannot be
// restored by this build and is rejected cleanly by manifest preflight or
// pkg/state's schema fingerprint check.
func TestRejectPreM13CommittedFixtureBundle(t *testing.T) {
	fixtureDir := filepath.Join("testdata", "prem13_v1_arm64")
	manifest, err := readAndParseManifest(fixtureDir)
	if err != nil {
		t.Fatalf("readAndParseManifest(pre-M13 fixture): %v", err)
	}
	if manifest.Version != CheckpointManifestVersion || manifest.IOUring {
		t.Fatalf("pre-M13 fixture manifest = (v=%d io_uring=%v), want (v=1 io_uring=false)", manifest.Version, manifest.IOUring)
	}

	// Preflight rejection with IOUring=true must hold on every host OS/arch.
	if err := validateManifestIOUring(manifest, true); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("validateManifestIOUring(pre-M13 fixture, enabled=true) = %v, want ErrInvalidConfig", err)
	}
	if err := validateManifestIOUring(manifest, false); err != nil {
		t.Fatalf("validateManifestIOUring(pre-M13 fixture, enabled=false) = %v, want nil", err)
	}

	// Full live sandbox restore of the darwin/arm64 hvf bundle runs on darwin/arm64.
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return
	}

	// Populate cacheDir with the deterministic guest cat layer matching the
	// digest recorded in the pre-M13 manifest.
	layer := buildTestCatLayer(t)
	cacheDir := t.TempDir()
	primeCfg := newCheckpointTestConfig(t, cacheDir)
	primeCfg.NetworkMode = NetModeNone
	primeCfg.OCILayerTars = [][]byte{layer}
	primeCfg.IOUring = IOUringConfig{Enabled: false}
	primeCfg.Argv = []string{"/bin/cat", "/proc/self/fd/0"}
	primeSB, err := New(context.Background(), primeCfg)
	if err != nil {
		t.Fatalf("prime cache New: %v", err)
	}
	_ = primeSB.Close()

	// Restore with IOUring enabled must fail preflight with ErrInvalidConfig.
	badCfg := newCheckpointTestConfig(t, cacheDir)
	badCfg.NetworkMode = NetModeNone
	badCfg.IOUring = IOUringConfig{Enabled: true}
	if badSB, err := Restore(context.Background(), badCfg, RestoreOptions{Dir: fixtureDir}); !errors.Is(err, ErrInvalidConfig) {
		if badSB != nil {
			_ = badSB.Close()
		}
		t.Fatalf("Restore(pre-M13 fixture, IOUring=true) = %v, want ErrInvalidConfig", err)
	}

	// Restore with IOUring disabled passes manifest preflight (v1, io_uring=false)
	// and fails cleanly inside pkg/state with an explicit schemaFingerprint
	// mismatch error because M13 registered new savable io_uring types in the
	// binary.
	rStdinR, rStdinW := net.Pipe()
	defer rStdinR.Close()
	defer rStdinW.Close()
	rStdout := newNotifyBuffer()

	rCfg := newCheckpointTestConfig(t, cacheDir)
	rCfg.NetworkMode = NetModeNone
	rCfg.IOUring = IOUringConfig{Enabled: false}
	rCfg.Stdin = rStdinR
	rCfg.Stdout = rStdout

	rsb, err := Restore(context.Background(), rCfg, RestoreOptions{Dir: fixtureDir})
	if rsb != nil {
		_ = rsb.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "saved by a binary with different types (fingerprint ") {
		t.Fatalf("Restore(pre-M13 7ffda0ee fixture, IOUring=false) = %v, want explicit schemaFingerprint mismatch error", err)
	}
}

// injectIOUringCheckpointFailures fails one checkpoint in Kernel.SaveTo and
// one after the save. It verifies that each failure rolls back and leaves the
// guest running.
func injectIOUringCheckpointFailures(t *testing.T, sb *Sandbox, stdinW io.Writer, stdout *notifyBuffer) {
	t.Helper()
	// 1. Inject a Kernel.SaveTo serialization failure and verify pause counts
	// return to zero (guest stays live) and io_uring rolls back cleanly.
	saveToInjected := errors.New("injected io_uring SaveTo failure")
	sb.ckptFiles.stateWriterOverride = failingStateWriter{err: saveToInjected}
	if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: true}); !errors.Is(err, saveToInjected) || !strings.Contains(err.Error(), "save kernel state") {
		t.Fatalf("SaveTo-failure Checkpoint error = %v, want SaveTo error wrapping %v", err, saveToInjected)
	}
	sb.ckptFiles.stateWriterOverride = nil
	if sb.userPaused {
		t.Fatalf("sandbox remained userPaused after SaveTo rollback")
	}
	go func() {
		_, _ = io.WriteString(stdinW, "after-saveto-fail\n")
	}()
	stdout.waitForSubstring(t, "after-saveto-fail\n", 15*time.Second)

	// 2. Inject a post-save failure and verify clean rollback.
	injected := errors.New("injected io_uring post-save failure")
	sb.ckptFiles.afterSave = func() error { return injected }
	if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: true}); !errors.Is(err, injected) {
		t.Fatalf("post-save Checkpoint error = %v, want %v", err, injected)
	}
	sb.ckptFiles.afterSave = nil
}

// verifyIOUringBundleRestores verifies that the io_uring bundle in ckptDir
// refuses a restore with io_uring disabled and restores with it enabled.
func verifyIOUringBundleRestores(t *testing.T, cacheDir, ckptDir string) {
	t.Helper()
	type runResult struct {
		code int
		err  error
	}
	// Restoring with IOUring disabled must fail preflight with ErrInvalidConfig.
	badCfg := newCheckpointTestConfig(t, cacheDir)
	badCfg.NetworkMode = NetModeNone
	badCfg.IOUring = IOUringConfig{Enabled: false}
	if badSB, err := Restore(context.Background(), badCfg, RestoreOptions{Dir: ckptDir}); !errors.Is(err, ErrInvalidConfig) {
		if badSB != nil {
			_ = badSB.Close()
		}
		t.Fatalf("Restore(IOUring=false on v4 bundle) = %v, want ErrInvalidConfig", err)
	}

	// Restoring with IOUring enabled must succeed and finish cleanly.
	rStdinR, rStdinW := net.Pipe()
	defer rStdinR.Close()
	defer rStdinW.Close()
	rStdout := newNotifyBuffer()
	var rStderr syncBuffer

	rCfg := newCheckpointTestConfig(t, cacheDir)
	rCfg.NetworkMode = NetModeNone
	rCfg.IOUring = IOUringConfig{Enabled: true}
	rCfg.Stdin = rStdinR
	rCfg.Stdout = rStdout
	rCfg.Stderr = &rStderr

	rsb, err := Restore(context.Background(), rCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore(IOUring=true): %v", err)
	}
	defer rsb.Close()

	rCh := make(chan runResult, 1)
	go func() {
		code, rErr := rsb.Run(context.Background())
		rCh <- runResult{code, rErr}
	}()
	go func() {
		_, _ = io.WriteString(rStdinW, "restored-ok\n")
		_ = rStdinW.Close()
	}()
	select {
	case res := <-rCh:
		if res.err != nil || res.code != 0 {
			t.Fatalf("restored Run = (%d, %v); stderr=%q", res.code, res.err, rStderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("restored guest hung")
	}
	if got := rStdout.String(); got != "restored-ok\n" {
		t.Fatalf("restored stdout = %q, want %q", got, "restored-ok\n")
	}
}
