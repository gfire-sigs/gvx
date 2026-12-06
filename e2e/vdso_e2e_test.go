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
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

type vvarParsed struct {
	seq       uint64
	monoReady uint64
	realReady uint64
	monoFreq  uint64
	realFreq  uint64
}

func parseVVARLine(out, prefix string) (vvarParsed, bool) {
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix+" ") {
			continue
		}
		var v vvarParsed
		n, err := fmt.Sscanf(line, prefix+" seq=%d mono_ready=%d real_ready=%d mono_freq=%d real_freq=%d",
			&v.seq, &v.monoReady, &v.realReady, &v.monoFreq, &v.realFreq)
		if err == nil && n == 5 {
			return v, true
		}
	}
	return vvarParsed{}, false
}

func assertVDSOSpanOutput(t *testing.T, backendName, out string) {
	t.Helper()
	if !strings.Contains(out, "PASS vdso-nanosleep-advance") || !strings.Contains(out, "PASS vdso-advance") || !strings.Contains(out, "PASS vdso-monotonic") {
		t.Fatalf("vdso probe missing PASS lines:\n%s", out)
	}

	boot, ok := parseVVARLine(out, "VVAR_BOOT")
	if !ok {
		t.Fatalf("missing VVAR_BOOT line:\n%s", out)
	}
	after, ok := parseVVARLine(out, "VVAR_AFTER")
	if !ok {
		t.Fatalf("missing VVAR_AFTER line:\n%s", out)
	}

	t.Logf("%s VDSO: boot=%+v after=%+v", backendName, boot, after)
	if backendName == "whpx" && boot.monoReady == 0 && after.monoReady == 0 && boot.realReady == 0 && after.realReady == 0 {
		// WHPX fails closed when the host scales the guest counter frequency or
		// exposes unsynchronized per-vCPU offsets.
		return
	}

	if runtime.GOARCH == "arm64" {
		if boot.monoReady != 1 || boot.realReady != 1 || boot.monoFreq == 0 || boot.realFreq == 0 {
			t.Errorf("arm64 VDSO not primed immediately: %+v\n%s", boot, out)
		}
	}
	if after.monoReady != 1 || after.realReady != 1 || after.monoFreq == 0 || after.realFreq == 0 {
		t.Errorf("VDSO not ready after calibration window: %+v\n%s", after, out)
	}
	if after.seq <= boot.seq {
		t.Errorf("VDSO sequence counter did not advance across calibration window: boot=%d after=%d\n%s",
			boot.seq, after.seq, out)
	}
}

// TestE2EVDSOClockGettime verifies that guest [vvar] receives live calibrated
// parameters on backends with synchronized guest counters (hvf, systrap, and
// calibrated whpx), stays strictly monotonic and agrees with raw
// SYS_CLOCK_GETTIME across the 1 s calibration transition, and fails closed
// safely when whpx counter calibration cannot verify a 1:1 counter domain.
func TestE2EVDSOClockGettime(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runParityProbe(t, b, bin, false, "vdso", "span")
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("parityprobe vdso span exited %d\n%s", code, out)
			}
			assertVDSOSpanOutput(t, b.name, out)
		})
	}
}

// TestE2EVDSOConcurrentSandboxes verifies that two sandboxes sharing one host
// process each receive independent, live VDSO parameter pages.
func TestE2EVDSOConcurrentSandboxes(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			if b.plat == gvx.PlatformWHPX {
				t.Skip("WHPX allows one partition per host process")
			}
			requireFixedAddressBackend(t, b)

			for idx := range 2 {
				t.Run(fmt.Sprintf("sandbox_%d", idx), func(t *testing.T) {
					t.Parallel()
					code, out := runParityProbe(t, b, bin, false, "vdso")
					if code != 0 || !strings.Contains(out, "PASS vdso-nanosleep-advance") || !strings.Contains(out, "PASS vdso-advance") {
						t.Fatalf("sandbox %d exited %d:\n%s", idx, code, out)
					}
					if runtime.GOARCH == "arm64" {
						boot, ok := parseVVARLine(out, "VVAR_BOOT")
						if !ok || boot.monoReady != 1 || boot.realReady != 1 || boot.monoFreq == 0 || boot.realFreq == 0 {
							t.Fatalf("sandbox %d arm64 VDSO not ready at boot: %+v\n%s", idx, boot, out)
						}
					}
				})
			}
		})
	}
}

// TestE2EVDSOCheckpointRestore verifies that restoring a checkpointed sandbox
// keeps VDSO parameters primed and accurate across Timekeeper.Resume()'s
// back-to-back updates and across the subsequent 1 s calibration tick.
func TestE2EVDSOCheckpointRestore(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)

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
				Argv:                []string{"vdso-cr"},
				Stdin:               stdinR1,
				Stdout:              stdout1,
				Stderr:              stderr1,
				CheckpointDir:       ckptDir,
				DisableHostLockdown: true,
			})
			skipWhenFixedAddressRefused(t, "create vdso checkpoint sandbox", err)
			defer func() { _ = sb.Close() }()

			runErrCh := make(chan error, 1)
			runCodeCh := make(chan int, 1)
			go func() {
				code, rErr := sb.Run(ctx)
				runCodeCh <- code
				runErrCh <- rErr
			}()

			stdout1.waitForSubstring(t, "READY:vdso-cr\n", 30*time.Second)

			if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: false}); err != nil {
				t.Fatalf("Checkpoint(vdso-cr) failed: %v (stderr=%q)", err, stderr1.String())
			}
			if rErr := <-runErrCh; rErr != nil {
				t.Fatalf("pre-checkpoint Run returned error: %v (stderr=%q)", rErr, stderr1.String())
			}
			if code := <-runCodeCh; code != 0 {
				t.Fatalf("pre-checkpoint exit code = %d, want 0 (stderr=%q)", code, stderr1.String())
			}
			if err := sb.Close(); err != nil {
				t.Fatalf("Close pre-checkpoint sandbox: %v", err)
			}

			var stdout2, stderr2 bytes.Buffer
			restoredSB, err := gvx.Restore(ctx, gvx.Config{
				Platform:            b.plat,
				NetworkMode:         gvx.NetModeNone,
				OCICacheDir:         cacheDir,
				Stdin:               strings.NewReader("RESUME\n"),
				Stdout:              &stdout2,
				Stderr:              &stderr2,
				DisableHostLockdown: true,
			}, gvx.RestoreOptions{Dir: ckptDir})
			if err != nil {
				t.Fatalf("Restore(vdso-cr) failed: %v", err)
			}
			defer func() { _ = restoredSB.Close() }()

			code, err := restoredSB.Run(ctx)
			if err != nil || code != 0 || !strings.Contains(stdout2.String(), "DONE") {
				t.Fatalf("restored Run(vdso-cr) = (code %d, err %v)\nstdout:\n%s\nstderr:\n%s",
					code, err, stdout2.String(), stderr2.String())
			}
			assertVDSOSpanOutput(t, b.name, stdout2.String())
		})
	}
}
