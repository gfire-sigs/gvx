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

package e2e

import (
	"context"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

// TestE2EIOUringPauseHoldsTimersUntilUnpause pauses a sandbox while an
// io_uring TIMEOUT is armed with a hard-linked WRITE to stdout. Neither the
// pause nor a LeaveRunning checkpoint of the paused sandbox may let the timer
// fire. The write runs only after Unpause.
func TestE2EIOUringPauseHoldsTimersUntilUnpause(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			stdinR, stdinW := io.Pipe()
			defer stdinW.Close()
			stdout := newCheckpointNotifyBuffer()
			stderr := newCheckpointNotifyBuffer()
			sb, err := gvx.New(ctx, gvx.Config{
				Platform:            b.plat,
				NetworkMode:         gvx.NetModeNone,
				OCICacheDir:         t.TempDir(),
				BinaryPath:          bin,
				Argv:                []string{"/bin/app", "pause-linked-write"},
				IOUring:             gvx.IOUringConfig{Enabled: true},
				Stdin:               stdinR,
				Stdout:              stdout,
				Stderr:              stderr,
				CheckpointDir:       filepath.Join(t.TempDir(), "bundle"),
				DisableHostLockdown: true,
			})
			skipWhenFixedAddressRefused(t, "create pause sandbox", err)
			defer sb.Close()

			type runResult struct {
				code int
				err  error
			}
			runCh := make(chan runResult, 1)
			go func() {
				code, rErr := sb.Run(ctx)
				runCh <- runResult{code, rErr}
			}()

			stdout.waitForSubstring(t, "READY:pause-write\n", 30*time.Second, stderr)
			if err := sb.Pause(ctx, true); err != nil {
				t.Fatalf("Pause: %v", err)
			}
			// The armed timeout is 1 s. Hold the pause past it.
			time.Sleep(2 * time.Second)
			if strings.Contains(stdout.String(), "FIRED") {
				t.Fatalf("io_uring timer fired while paused: stdout=%q", stdout.String())
			}
			if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: true}); err != nil {
				t.Fatalf("Checkpoint(LeaveRunning) of the paused sandbox: %v", err)
			}
			time.Sleep(1500 * time.Millisecond)
			if strings.Contains(stdout.String(), "FIRED") {
				t.Fatalf("io_uring timer fired after a checkpoint of the paused sandbox: stdout=%q", stdout.String())
			}

			if err := sb.Unpause(ctx); err != nil {
				t.Fatalf("Unpause: %v", err)
			}
			stdout.waitForSubstring(t, "FIRED\n", 30*time.Second, stderr)
			stdout.waitForSubstring(t, "DONE\n", 30*time.Second, stderr)
			select {
			case res := <-runCh:
				if res.err != nil || res.code != 0 {
					t.Fatalf("Run = (%d, %v); stdout=%q stderr=%q", res.code, res.err, stdout.String(), stderr.String())
				}
			case <-ctx.Done():
				t.Fatalf("sandbox did not exit: stdout=%q", stdout.String())
			}
		})
	}
}
