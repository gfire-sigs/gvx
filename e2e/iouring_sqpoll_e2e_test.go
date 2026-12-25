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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

func TestE2EIOUringSQPollLimitsArePerSandbox(t *testing.T) {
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
					Argv:                []string{"/bin/app", "max-sqpoll", arg},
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
					Limits:  gvx.IOUringLimits{MaxSQPollRings: 1},
				}, "eperm")
			}()
			go func() {
				defer wg.Done()
				resDefault = runOne(gvx.IOUringConfig{Enabled: true}, "ok")
			}()
			wg.Wait()

			skipWhenFixedAddressRefused(t, "capped SQPOLL sandbox", resCapped.err)
			skipWhenFixedAddressRefused(t, "default SQPOLL sandbox", resDefault.err)

			if resCapped.code != 0 || !strings.Contains(resCapped.out, "PASS max-sqpoll-eperm\n") {
				t.Errorf("capped sandbox = (code=%d)\nstdout=%s\nstderr=%s", resCapped.code, resCapped.out, resCapped.errOut)
			}
			if resDefault.code != 0 || !strings.Contains(resDefault.out, "PASS max-sqpoll-ok\n") {
				t.Errorf("default sandbox = (code=%d)\nstdout=%s\nstderr=%s", resDefault.code, resDefault.out, resDefault.errOut)
			}
		})
	}
}

func TestE2EIOUringSQPollKillTerminatesBounded(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			for _, mode := range []string{"idle", "busy"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()

					stdout := newCheckpointNotifyBuffer()
					stderr := newCheckpointNotifyBuffer()
					sb, err := gvx.New(ctx, gvx.Config{
						Platform:            b.plat,
						NetworkMode:         gvx.NetModeNone,
						OCICacheDir:         t.TempDir(),
						BinaryPath:          bin,
						Argv:                []string{"/bin/app", "sqpoll-hold", mode},
						IOUring:             gvx.IOUringConfig{Enabled: true},
						Stdout:              stdout,
						Stderr:              stderr,
						DisableHostLockdown: true,
					})
					skipWhenFixedAddressRefused(t, "New(sqpoll-hold)", err)

					runDone := make(chan error, 1)
					runDrained := false
					sbClosed := false
					go func() {
						_, rErr := sb.Run(ctx)
						runDone <- rErr
					}()
					defer func() {
						cancel()
						if !runDrained {
							drainTimer := time.NewTimer(10 * time.Second)
							defer drainTimer.Stop()
							select {
							case <-runDone:
							case <-drainTimer.C:
							}
						}
						if !sbClosed {
							_ = sb.Close()
						}
					}()

					stdout.waitForSubstring(t, "READY:sqpoll-"+mode+"\n", 30*time.Second, stderr)

					killStart := time.Now()
					cancel()
					killDeadline := time.NewTimer(10 * time.Second)
					defer killDeadline.Stop()
					select {
					case <-runDone:
						runDrained = true
					case <-killDeadline.C:
						runDrained = true
						t.Fatalf("sb.Run(%s) did not terminate within 10s after kill", mode)
					}
					sbClosed = true
					if err := sb.Close(); err != nil {
						t.Fatalf("sb.Close(%s): %v", mode, err)
					}
					if elapsed := time.Since(killStart); elapsed > 10*time.Second {
						t.Fatalf("kill + close(%s) took %v, want <= 10s", mode, elapsed)
					}
				})
			}
		})
	}
}

func TestE2EIOUringSQPoll(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"submit-without-enter",
		"need-wakeup",
		"sq-wait",
		"nonfixed-file",
		"socket-op",
		"task-bound-op",
		"attach-wq",
		"sq-aff",
		"limit-eperm",
		"close-stops-poller",
		"exit-stops-poller",
		"creator-thread-exit-transfer",
		"exec-eownerdead",
		"idle-transition-stress",
		"setup-flag-combinations",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, "sqpoll")
			t.Logf("iouringprobe sqpoll output:\n%s", out)
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe sqpoll exited with %d\n%s", code, out)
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
