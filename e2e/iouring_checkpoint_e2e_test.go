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
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"os/exec"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

func readBundleManifestVersion(t *testing.T, dir string) (int, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var m struct {
		Version int  `json:"version"`
		IOUring bool `json:"io_uring"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode manifest.json: %v", err)
	}
	return m.Version, m.IOUring
}

// ioUringCheckpointScenario names one iouringprobe checkpoint mode and the
// markers that it prints before the checkpoint and after the restore.
type ioUringCheckpointScenario struct {
	mode         string
	readyMarker  string
	verifyMarker string
	// alsoCheckLeaveRunning takes a LeaveRunning checkpoint first.
	alsoCheckLeaveRunning bool
	// restoreLimits configures the restored sandbox.
	restoreLimits gvx.IOUringLimits
}

// runIOUringCheckpointRestoreScenario boots iouringprobe with sc.mode, waits
// for sc.readyMarker, performs Checkpoint (with optional LeaveRunning check
// first), restores into a new Sandbox with sc.restoreLimits, sends CONTINUE,
// and asserts sc.verifyMarker + DONE.
func runIOUringCheckpointRestoreScenario(t *testing.T, b gateBackend, bin string, sc ioUringCheckpointScenario) {
	t.Helper()
	mode, readyMarker, verifyMarker := sc.mode, sc.readyMarker, sc.verifyMarker
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cacheDir := t.TempDir()
	ckptDir := filepath.Join(t.TempDir(), "bundle")
	stdinR1, stdinW1 := io.Pipe()
	defer stdinW1.Close()
	stdout1 := newCheckpointNotifyBuffer()
	stderr1 := newCheckpointNotifyBuffer()

	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            b.plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         cacheDir,
		BinaryPath:          bin,
		Argv:                []string{"/bin/app", mode},
		IOUring:             gvx.IOUringConfig{Enabled: true},
		Stdin:               stdinR1,
		Stdout:              stdout1,
		Stderr:              stderr1,
		CheckpointDir:       ckptDir,
		DisableHostLockdown: true,
	})
	skipWhenFixedAddressRefused(t, "create "+mode+" sandbox", err)

	runErr1 := make(chan error, 1)
	run1Done := false
	go func() {
		_, rErr := sb.Run(ctx)
		runErr1 <- rErr
	}()
	defer func() {
		cancel()
		_ = stdinW1.Close()
		if !run1Done {
			<-runErr1
		}
		_ = sb.Close()
	}()

	stdout1.waitForSubstring(t, readyMarker+"\n", 30*time.Second, stderr1)

	if sc.alsoCheckLeaveRunning {
		if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: true}); err != nil {
			t.Fatalf("%s Checkpoint(LeaveRunning=true): %v", mode, err)
		}
		if v, iou := readBundleManifestVersion(t, ckptDir); v != 4 || !iou {
			t.Fatalf("%s manifest = (v=%d io_uring=%v), want (4, true)", mode, v, iou)
		}
	}

	if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("%s Checkpoint(LeaveRunning=false): %v", mode, err)
	}
	if v, iou := readBundleManifestVersion(t, ckptDir); v != 4 || !iou {
		t.Fatalf("%s manifest = (v=%d io_uring=%v), want (4, true)", mode, v, iou)
	}
	rErr := <-runErr1
	run1Done = true
	if rErr != nil {
		t.Fatalf("%s pre-checkpoint Run: %v (stdout=%q stderr=%q)", mode, rErr, stdout1.String(), stderr1.String())
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("%s Close pre-checkpoint sandbox: %v", mode, err)
	}

	// Restore into a new Sandbox.
	stdinR2, stdinW2 := io.Pipe()
	defer stdinW2.Close()
	stdout2 := newCheckpointNotifyBuffer()
	stderr2 := newCheckpointNotifyBuffer()

	rsb, err := gvx.Restore(ctx, gvx.Config{
		Platform:            b.plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         cacheDir,
		IOUring:             gvx.IOUringConfig{Enabled: true, Limits: sc.restoreLimits},
		Stdin:               stdinR2,
		Stdout:              stdout2,
		Stderr:              stderr2,
		DisableHostLockdown: true,
	}, gvx.RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("%s Restore: %v", mode, err)
	}

	type runRes struct {
		code int
		err  error
	}
	runRes2 := make(chan runRes, 1)
	run2Done := false
	go func() {
		code, rErr := rsb.Run(ctx)
		runRes2 <- runRes{code, rErr}
	}()
	defer func() {
		cancel()
		_ = stdinW2.Close()
		if !run2Done {
			<-runRes2
		}
		_ = rsb.Close()
	}()

	go func() {
		_, _ = io.WriteString(stdinW2, "CONTINUE\n")
		_ = stdinW2.Close()
	}()

	res := <-runRes2
	run2Done = true
	if res.err != nil || res.code != 0 {
		t.Fatalf("%s restored Run = (code=%d, err=%v)\nstdout:\n%s\nstderr:\n%s",
			mode, res.code, res.err, stdout2.String(), stderr2.String())
	}
	if !strings.Contains(stdout2.String(), verifyMarker+"\n") || !strings.Contains(stdout2.String(), "DONE\n") {
		t.Fatalf("%s restored output missing %s/DONE:\n%s\nstderr:\n%s",
			mode, verifyMarker, stdout2.String(), stderr2.String())
	}
}

func TestE2EIOUringCheckpointDeferTaskrunPendingLocalWork(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:         "checkpoint-defer-taskrun",
				readyMarker:  "READY:defer-taskrun",
				verifyMarker: "VERIFIED:defer-taskrun",
			})
		})
	}
}

func TestE2EIOUringCheckpointDeadSQPoll(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:         "checkpoint-dead-sqpoll",
				readyMarker:  "READY:dead-sqpoll",
				verifyMarker: "VERIFIED:dead-sqpoll",
			})
		})
	}
}

func TestE2EIOUringCheckpointTighterRestoreLimits(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:          "checkpoint-two-rings",
				readyMarker:   "READY:two-rings",
				verifyMarker:  "VERIFIED:two-rings",
				restoreLimits: gvx.IOUringLimits{MaxRings: 1},
			})
		})
	}
}

// TestE2EIOUringCheckpointFreshProcessSQPoll covers Required Test 4 and M-6:
// saves a sandbox holding armed requests and a live SQPOLL ring, then restores
// it inside a fresh child host process with immediate guest activity and a
// task-bound SQPOLL operation.
func TestE2EIOUringCheckpointFreshProcessSQPoll(t *testing.T) {
	if os.Getenv(ioUringFreshRestoreHelperEnv) == "1" {
		runIOUringFreshRestoreHelper(t)
		return
	}

	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			cacheDir := t.TempDir()
			ckptDir := filepath.Join(t.TempDir(), "bundle")
			stdinR, stdinW := io.Pipe()
			defer stdinW.Close()
			stdout := newCheckpointNotifyBuffer()
			stderr := newCheckpointNotifyBuffer()

			sb, err := gvx.New(ctx, gvx.Config{
				Platform:            b.plat,
				NetworkMode:         gvx.NetModeNone,
				OCICacheDir:         cacheDir,
				BinaryPath:          bin,
				Argv:                []string{"/bin/app", "checkpoint-sqpoll-fresh"},
				IOUring:             gvx.IOUringConfig{Enabled: true},
				Stdin:               stdinR,
				Stdout:              stdout,
				Stderr:              stderr,
				CheckpointDir:       ckptDir,
				DisableHostLockdown: true,
			})
			skipWhenFixedAddressRefused(t, "create sqpoll-fresh sandbox", err)

			runErr := make(chan error, 1)
			runDone := false
			go func() {
				_, rErr := sb.Run(ctx)
				runErr <- rErr
			}()
			defer func() {
				cancel()
				_ = stdinW.Close()
				if !runDone {
					<-runErr
				}
				_ = sb.Close()
			}()
			stdout.waitForSubstring(t, "READY:sqpoll-fresh\n", 30*time.Second)

			if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: false}); err != nil {
				t.Fatalf("Checkpoint(sqpoll-fresh): %v", err)
			}
			rErr := <-runErr
			runDone = true
			if rErr != nil {
				t.Fatalf("pre-checkpoint Run: %v (stderr=%q)", rErr, stderr.String())
			}
			if err := sb.Close(); err != nil {
				t.Fatalf("Close pre-checkpoint sandbox: %v", err)
			}

			selfExe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			cmd := exec.CommandContext(ctx, selfExe, "-test.run=^TestE2EIOUringCheckpointFreshProcessSQPoll$")
			cmd.Env = append(os.Environ(),
				ioUringFreshRestoreHelperEnv+"=1",
				ioUringFreshRestoreDirEnv+"="+ckptDir,
				ioUringFreshRestoreCacheEnv+"="+cacheDir,
				ioUringFreshRestorePlatEnv+"="+string(b.plat),
			)
			outBytes, cmdErr := cmd.CombinedOutput()
			outStr := string(outBytes)
			if cmdErr != nil || !strings.Contains(outStr, "FRESH_RESTORE_OK") {
				t.Fatalf("fresh-process restore helper failed (err=%v):\n%s", cmdErr, outStr)
			}
		})
	}
}

func runIOUringFreshRestoreHelper(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	ckptDir := os.Getenv(ioUringFreshRestoreDirEnv)
	cacheDir := os.Getenv(ioUringFreshRestoreCacheEnv)
	plat := gvx.PlatformType(os.Getenv(ioUringFreshRestorePlatEnv))

	// Pre-buffer CONTINUE so guest resumes immediately upon Run with zero delay.
	stdin := strings.NewReader("CONTINUE\n")
	stdout := newCheckpointNotifyBuffer()
	stderr := newCheckpointNotifyBuffer()

	rsb, err := gvx.Restore(ctx, gvx.Config{
		Platform:            plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         cacheDir,
		IOUring:             gvx.IOUringConfig{Enabled: true},
		Stdin:               stdin,
		Stdout:              stdout,
		Stderr:              stderr,
		DisableHostLockdown: true,
	}, gvx.RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("fresh-process Restore: %v", err)
	}
	defer func() { _ = rsb.Close() }()

	code, err := rsb.Run(ctx)
	if err != nil || code != 0 {
		t.Fatalf("fresh-process Run = (code=%d, err=%v)\nstdout:\n%s\nstderr:\n%s",
			code, err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "VERIFIED:sqpoll-fresh\n") || !strings.Contains(stdout.String(), "DONE\n") {
		t.Fatalf("fresh-process output missing VERIFIED:sqpoll-fresh/DONE:\n%s", stdout.String())
	}
	t.Log("FRESH_RESTORE_OK")
	_, _ = os.Stdout.WriteString("FRESH_RESTORE_OK\n")
}

const (
	ioUringFreshRestoreHelperEnv = "GVX_E2E_IOURING_FRESH_RESTORE_HELPER"
	ioUringFreshRestoreDirEnv    = "GVX_E2E_IOURING_FRESH_RESTORE_DIR"
	ioUringFreshRestoreCacheEnv  = "GVX_E2E_IOURING_FRESH_RESTORE_CACHE"
	ioUringFreshRestorePlatEnv   = "GVX_E2E_IOURING_FRESH_RESTORE_PLAT"
)

func TestE2EIOUringCheckpointRestoreArmedAllClasses(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:                  "checkpoint-armed",
				readyMarker:           "READY:armed",
				verifyMarker:          "VERIFIED:armed",
				alsoCheckLeaveRunning: true,
			})
		})
	}
}

func TestE2EIOUringCheckpointFIFOWorkerRequeue(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:                  "checkpoint-fifo-worker",
				readyMarker:           "READY:fifo-worker",
				verifyMarker:          "VERIFIED:fifo-worker",
				alsoCheckLeaveRunning: true,
			})
		})
	}
}

// TestE2EIOUringCheckpointFIFOCreateWorker verifies that a guest
// OPENAT(O_WRONLY|O_CREAT|O_TRUNC) blocked on a FIFO without a reader no longer
// vetoes checkpoint: both the LeaveRunning and the final checkpoint succeed.
// READY proves only the submission, so after restore the guest opens a reader
// and accepts one CQE with EINTR or a descriptor. No other file is truncated,
// and no writer is left on the FIFO. The rename and name reuse case requires
// EINTR and runs in pkg/gvx, where the test waits for the FIFO wait
// (TestIOUringCheckpointFIFOCreateOpenCompletesEINTR).
func TestE2EIOUringCheckpointFIFOCreateWorker(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:                  "checkpoint-fifo-create-worker",
				readyMarker:           "READY:fifo-create-worker",
				verifyMarker:          "VERIFIED:fifo-create-worker",
				alsoCheckLeaveRunning: true,
			})
		})
	}
}

// TestE2EIOUringCheckpointConcurrentSandboxes covers Required Test 10: two
// sandboxes in one host process where one checkpoints and restores while the
// other runs continuous io_uring load without cross-sandbox interference.
func TestE2EIOUringCheckpointConcurrentSandboxes(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			if b.plat == gvx.PlatformWHPX {
				t.Skip("WHPX allows one partition per host process")
			}
			requireFixedAddressBackend(t, b)
			var wg sync.WaitGroup
			errCh := make(chan error, 2)

			// Sandbox A: checkpoint (LeaveRunning + stop + restore) armed workload.
			wg.Add(1)
			go func() {
				defer wg.Done()
				runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
					mode:                  "checkpoint-armed",
					readyMarker:           "READY:armed",
					verifyMarker:          "VERIFIED:armed",
					alsoCheckLeaveRunning: true,
				})
			}()

			// Sandbox B: continuous io_uring core + sqpoll load in the same process.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for _, area := range []string{"core", "sqpoll"} {
					code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, area)
					if code != 0 || !strings.Contains(out, "DONE\n") {
						errCh <- &concurrentLoadError{area: area, code: code, out: out}
						return
					}
				}
			}()

			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatal(err)
			}
		})
	}
}

type concurrentLoadError struct {
	area string
	code int
	out  string
}

func (e *concurrentLoadError) Error() string {
	return "concurrent sandbox " + e.area + " failed:\n" + e.out
}
