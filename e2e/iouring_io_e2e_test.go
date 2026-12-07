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

func TestE2EIOUringIO(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"read-regular",
		"write-regular",
		"read-pipe-armed",
		"readv-cur-pos",
		"write-socket",
		"fsync",
		"submit-stable-iovec",
		"cross-thread-completion",
		"coop-taskrun",
		"taskrun-flag",
		"defer-taskrun",
		"single-issuer-eexist",
		"async-flag",
		"waiter-thread-lockosthread",
		"defer-coop-epoll-eventfd",
		"nonblock-and-rwf-nowait",
		"batch-issue-error-and-errnos",
		"exit-cancels-armed-read",
		"exit-keeps-other-owner",
		"exit-process-inherited-ring",
		"exec-cancels-armed-read",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, "io")
			t.Logf("iouringprobe io output:\n%s", out)
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe io exited with %d\n%s", code, out)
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

func TestE2EIOUringWorkerAndInflightPerSandbox(t *testing.T) {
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
				code int
				out  string
				err  error
			}
			runOne := func(ioCfg gvx.IOUringConfig, arg string) runResult {
				var out, errOut bytes.Buffer
				sb, err := gvx.New(ctx, gvx.Config{
					Platform:            b.plat,
					NetworkMode:         gvx.NetModeNone,
					OCICacheDir:         t.TempDir(),
					BinaryPath:          bin,
					Argv:                []string{"/bin/app", "worker-inflight", arg},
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
				return runResult{code: code, out: out.String(), err: err}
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
					Limits:  gvx.IOUringLimits{MaxInflight: 1, MaxWorkers: 1},
				}, "capped")
			}()
			go func() {
				defer wg.Done()
				resDefault = runOne(gvx.IOUringConfig{Enabled: true}, "ok")
			}()
			wg.Wait()

			skipWhenFixedAddressRefused(t, "capped sandbox", resCapped.err)
			skipWhenFixedAddressRefused(t, "default sandbox", resDefault.err)

			if resCapped.code != 0 || !strings.Contains(resCapped.out, "PASS worker-inflight-capped\n") {
				t.Errorf("capped sandbox = (code=%d)\n%s", resCapped.code, resCapped.out)
			}
			if resDefault.code != 0 || !strings.Contains(resDefault.out, "PASS worker-inflight-ok\n") {
				t.Errorf("default sandbox = (code=%d)\n%s", resDefault.code, resDefault.out)
			}
		})
	}
}
