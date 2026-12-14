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
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/exttest"
)

// browserBenchEnv turns the browser benchmark on when it is "1". The
// benchmark also needs GVX_E2E_BROWSER=1.
const browserBenchEnv = "GVX_E2E_BROWSER_BENCH"

// browserBenchWebGL lists the webgl-load.html variants of the benchmark: a
// page paced by requestAnimationFrame with many small triangles, the same
// page without pacing, and a page whose fragment shader dominates.
const browserBenchWebGL = "n=20000&size=0.05&iters=16;sync=1&n=20000&size=0.05&iters=16;sync=1&n=200&size=1.0&iters=64"

// TestE2EBrowserBench records the Phase 0 baseline of docs/moonshots.md: the
// launch time of the browser, the time of a new tab, and the share of
// SwiftShader in the CPU time of a WebGL page and of an automation script.
// It logs one line for each result and asserts only that the script ran.
func TestE2EBrowserBench(t *testing.T) {
	if os.Getenv(browserBenchEnv) != "1" {
		t.Skipf("set %s=1 and %s=1 to run the browser benchmark", browserGateEnv, browserBenchEnv)
	}
	requireBrowserOptIn(t)
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			requireRegistry(t)
			pwcore := exttest.FetchPlaywrightCore(t)
			spec := browserSpec(b, browserWorkspace(t), "node", "/workspace/browser-bench.js")
			spec.mounts = []gvx.Mount{readOnlyBind(pwcore, playwrightCoreGuestPath)}
			spec.envv = []string{"GVX_BENCH_WEBGL=" + browserBenchWebGL}
			deadline, hasDeadline := t.Deadline()
			// End the guest one minute before go test panics at its
			// deadline, so a cut-off run reports the guest output.
			timeout, err := boundGuestTimeout(30*time.Minute, time.Minute, deadline, hasDeadline, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			spec.timeout = timeout
			out := mustRunGuest(t, spec)
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "GVX-BENCH ") {
					t.Logf("BROWSERBENCH backend=%s %s", b.name, strings.TrimPrefix(line, "GVX-BENCH "))
				}
			}
			requireContains(t, "benchmark output", out, "GVX-BENCH done\n")
		})
	}
}

// boundGuestTimeout caps base to stay margin before deadline when hasDeadline
// is true. It returns an error when deadline leaves no positive time after
// margin, preventing zero (default fallback) or negative timeouts.
func boundGuestTimeout(base, margin time.Duration, deadline time.Time, hasDeadline bool, now time.Time) (time.Duration, error) {
	if !hasDeadline {
		return base, nil
	}
	until := deadline.Sub(now)
	rem := until - margin
	if rem <= 0 {
		return 0, fmt.Errorf("test deadline in %s leaves no time after the %s shutdown margin", until.Round(time.Second), margin)
	}
	return min(base, rem), nil
}

func TestBoundGuestTimeout(t *testing.T) {
	const (
		base   = 30 * time.Minute
		margin = time.Minute
	)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name        string
		hasDeadline bool
		until       time.Duration
		want        time.Duration
		wantErr     bool
	}{
		{name: "no_deadline", hasDeadline: false, want: base},
		{name: "deadline_above_base_plus_margin", hasDeadline: true, until: 40 * time.Minute, want: base},
		{name: "deadline_equal_base_plus_margin", hasDeadline: true, until: 31 * time.Minute, want: base},
		{name: "deadline_within_base", hasDeadline: true, until: 10 * time.Minute, want: 9 * time.Minute},
		{name: "deadline_equal_margin", hasDeadline: true, until: margin, wantErr: true},
		{name: "deadline_below_margin", hasDeadline: true, until: 30 * time.Second, wantErr: true},
		{name: "deadline_expired", hasDeadline: true, until: -5 * time.Second, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := boundGuestTimeout(base, margin, now.Add(tc.until), tc.hasDeadline, now)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("boundGuestTimeout = (%s, nil), want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("boundGuestTimeout returned unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("boundGuestTimeout = %s, want %s", got, tc.want)
			}
		})
	}
}
