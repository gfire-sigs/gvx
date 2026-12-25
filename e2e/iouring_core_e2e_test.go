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
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

func runIOUringProbe(t *testing.T, b gateBackend, bin string, ioCfg gvx.IOUringConfig, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var out, errOut bytes.Buffer
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            b.plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         t.TempDir(),
		BinaryPath:          bin,
		Argv:                append([]string{"/bin/app"}, args...),
		IOUring:             ioCfg,
		Stdout:              &out,
		Stderr:              &errOut,
		DisableHostLockdown: true,
	})
	skipWhenFixedAddressRefused(t, "New(iouringprobe)", err)
	defer func() {
		if err := sb.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	code, err := sb.Run(ctx)
	skipWhenFixedAddressRefused(t, "Run(iouringprobe)", err)
	if errOut.Len() > 0 {
		t.Logf("guest stderr:\n%s", errOut.String())
	}
	return code, out.String()
}

func TestE2EIOUringDisabledReturnsENOSYS(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{"disabled-setup", "disabled-enter", "disabled-register"}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{}, "disabled")
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe disabled exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass\n%s", name, out)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("failed subtests:\n%s", out)
			}
		})
	}
}

func TestE2EIOUringCore(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"setup-params",
		"single-mmap",
		"nop",
		"probe-exact",
		"cq-overflow-nodrop",
		"enter-timeout-etime",
		"enter-sigmask-eintr",
		"submit-under-signal-storm",
		"eventfd",
		"eventfd-disabled",
		"no-sqarray",
		"sq-dropped",
		"r-disabled-ebadfd",
		"scm-rights-einval",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, "core")
			t.Logf("iouringprobe core output:\n%s", out)
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe core exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass\n%s", name, out)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("failed subtests:\n%s", out)
			}
		})
	}
}

func TestE2EIOUringLimitsArePerSandbox(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			if b.plat == gvx.PlatformWHPX {
				t.Skip("WHPX allows one partition per host process")
			}
			requireFixedAddressBackend(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			type runResult struct {
				code   int
				out    string
				errOut string
				err    error
			}
			runOne := func(ioCfg gvx.IOUringConfig, arg string) runResult {
				var out, errOut bytes.Buffer
				sb, err := gvx.New(ctx, gvx.Config{
					Platform:            b.plat,
					NetworkMode:         gvx.NetModeNone,
					OCICacheDir:         t.TempDir(),
					BinaryPath:          bin,
					Argv:                []string{"/bin/app", "max-rings", arg},
					IOUring:             ioCfg,
					Stdout:              &out,
					Stderr:              &errOut,
					DisableHostLockdown: true,
				})
				if err != nil {
					return runResult{err: err}
				}
				defer func() { _ = sb.Close() }()
				code, err := sb.Run(ctx)
				return runResult{code: code, out: out.String(), errOut: errOut.String(), err: err}
			}

			// Run both sandboxes concurrently in the same host process.
			var (
				resCapped  runResult
				resDefault runResult
				wg         sync.WaitGroup
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				resCapped = runOne(gvx.IOUringConfig{
					Enabled: true,
					Limits:  gvx.IOUringLimits{MaxRings: 1},
				}, "enomem")
			}()
			go func() {
				defer wg.Done()
				resDefault = runOne(gvx.IOUringConfig{Enabled: true}, "ok")
			}()
			wg.Wait()

			skipWhenFixedAddressRefused(t, "capped sandbox", resCapped.err)
			skipWhenFixedAddressRefused(t, "default sandbox", resDefault.err)

			if resCapped.code != 0 || !strings.Contains(resCapped.out, "PASS max-rings-enomem\n") {
				t.Errorf("capped sandbox = (code=%d)\nstdout=%s\nstderr=%s", resCapped.code, resCapped.out, resCapped.errOut)
			}
			if resDefault.code != 0 || !strings.Contains(resDefault.out, "PASS max-rings-ok\n") {
				t.Errorf("default sandbox = (code=%d)\nstdout=%s\nstderr=%s", resDefault.code, resDefault.out, resDefault.errOut)
			}
		})
	}
}

func TestE2EIOUringCheckpointOpenRingLeaveRunning(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()

			ckptDir := filepath.Join(t.TempDir(), "bundle")
			stdinR, stdinW := io.Pipe()
			defer stdinW.Close()

			stdout := newCheckpointNotifyBuffer()
			stderr := newCheckpointNotifyBuffer()

			sb, err := gvx.New(ctx, gvx.Config{
				Platform:            b.plat,
				NetworkMode:         gvx.NetModeNone,
				OCICacheDir:         t.TempDir(),
				BinaryPath:          bin,
				Argv:                []string{"/bin/app", "hold-ring"},
				IOUring:             gvx.IOUringConfig{Enabled: true},
				Stdin:               stdinR,
				Stdout:              stdout,
				Stderr:              stderr,
				CheckpointDir:       ckptDir,
				DisableHostLockdown: true,
			})
			skipWhenFixedAddressRefused(t, "create hold-ring sandbox", err)
			defer func() { _ = sb.Close() }()

			runErrCh := make(chan error, 1)
			runCodeCh := make(chan int, 1)
			go func() {
				code, rErr := sb.Run(ctx)
				runCodeCh <- code
				runErrCh <- rErr
			}()

			stdout.waitForSubstring(t, "READY:ring\n", 30*time.Second, stderr)

			if err := sb.Checkpoint(ctx, gvx.CheckpointOptions{LeaveRunning: true}); err != nil {
				t.Fatalf("Checkpoint(LeaveRunning=true) with open ring failed: %v", err)
			}

			// Resume the guest protocol and confirm the open ring still works.
			if _, err := io.WriteString(stdinW, "CONTINUE\n"); err != nil {
				t.Fatalf("write CONTINUE: %v", err)
			}
			_ = stdinW.Close()

			if rErr := <-runErrCh; rErr != nil {
				t.Fatalf("Run after LeaveRunning checkpoint failed: %v (stderr=%q)", rErr, stderr.String())
			}
			if code := <-runCodeCh; code != 0 {
				t.Fatalf("exit code = %d, want 0\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stdout.String(), "VERIFIED:ring\n") || !strings.Contains(stdout.String(), "DONE\n") {
				t.Fatalf("guest output missing VERIFIED:ring/DONE:\n%s", stdout.String())
			}
		})
	}
}
