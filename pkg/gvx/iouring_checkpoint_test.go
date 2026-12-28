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

	verifyIOUringBundleRestores(t, cacheDir, ckptDir, true)
}

// TestRestoreV1BundleIOUringDisabled exercises a v1 manifest with this
// binary's state schema. Older binaries' schemas are rejected separately.
func TestRestoreV1BundleIOUringDisabled(t *testing.T) {
	cacheDir := t.TempDir()
	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.OCILayerTars = [][]byte{buildTestCatLayer(t)}
	cfg.CheckpointDir = filepath.Join(t.TempDir(), "bundle-v1")
	cfg.Argv = []string{"/bin/cat", "/proc/self/fd/0"}
	stdin, writer := net.Pipe()
	defer stdin.Close()
	defer writer.Close()
	stdout := newNotifyBuffer()
	cfg.Stdin, cfg.Stdout = stdin, stdout
	sb, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	done := make(chan error, 1)
	go func() {
		_, err := sb.Run(t.Context())
		done <- err
	}()
	go func() { _, _ = io.WriteString(writer, "v1-live\n") }()
	stdout.waitForSubstring(t, "v1-live\n", 15*time.Second)
	if err := sb.Checkpoint(t.Context(), CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stop original sandbox: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("original sandbox did not stop after checkpoint")
	}
	if err := sb.Close(); err != nil {
		t.Fatal(err)
	}
	manifest, err := readAndParseManifest(cfg.CheckpointDir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != CheckpointManifestVersion || manifest.IOUring {
		t.Fatalf("manifest version=%d io_uring=%t, want v1 with io_uring disabled", manifest.Version, manifest.IOUring)
	}
	verifyIOUringBundleRestores(t, cacheDir, cfg.CheckpointDir, false)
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

// verifyIOUringBundleRestores checks that the restore configuration must
// match the saved io_uring setting and that the restored guest still runs.
func verifyIOUringBundleRestores(t *testing.T, cacheDir, ckptDir string, enabled bool) {
	t.Helper()
	type runResult struct {
		code int
		err  error
	}
	badCfg := newCheckpointTestConfig(t, cacheDir)
	badCfg.IOUring.Enabled = !enabled
	if badSB, err := Restore(context.Background(), badCfg, RestoreOptions{Dir: ckptDir}); !errors.Is(err, ErrInvalidConfig) {
		if badSB != nil {
			_ = badSB.Close()
		}
		t.Fatalf("Restore(IOUring=%t) = %v, want ErrInvalidConfig", !enabled, err)
	}

	rStdinR, rStdinW := net.Pipe()
	defer rStdinR.Close()
	defer rStdinW.Close()
	rStdout := newNotifyBuffer()
	var rStderr syncBuffer

	rCfg := newCheckpointTestConfig(t, cacheDir)
	rCfg.IOUring.Enabled = enabled
	rCfg.Stdin = rStdinR
	rCfg.Stdout = rStdout
	rCfg.Stderr = &rStderr

	rsb, err := Restore(context.Background(), rCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore(IOUring=%t): %v", enabled, err)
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
