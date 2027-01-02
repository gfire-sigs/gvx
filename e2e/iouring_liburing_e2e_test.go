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
	"cmp"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

const (
	// defaultLiburingVersion pins the upstream liburing release matching the
	// Linux v6.18 UAPI contract implemented by pkg/sentry/iouring.
	defaultLiburingVersion = "2.9"

	liburingArchiveURLFmt = "https://github.com/axboe/liburing/archive/refs/tags/liburing-%s.tar.gz"
	liburingGuestImage    = "alpine:3.20"
	liburingBuildTimeout  = 20 * time.Minute
	// liburingTestTimeout leaves room for a busy host: poll takes up to a
	// minute, and poll-mshot-update has passed one.
	liburingTestTimeout = 180 * time.Second
	// liburingHangTimeout ends a program that the profile expects to hang.
	liburingHangTimeout   = 60 * time.Second
	liburingCloseWatchdog = 15 * time.Second
	liburingExitSkip      = 77 // T_EXIT_SKIP in liburing test/helpers.h.
	liburingSkipMarker    = "gvx-skip:"
	// liburingVariantSuffix marks a patch that builds a second, required
	// variant of an expected-fail test from a copy of its source.
	liburingVariantSuffix = "-gvx-sub"
	// liburingBuildLogTail bounds the build log excerpt in a fatal report.
	liburingBuildLogTail = 80
)

// Android and the 16 KB kernel run the e2e binary without the source tree,
// so the binary embeds the release profiles.
//
//go:embed testdata/liburing
var liburingTestdataEmbed embed.FS

// liburingTestdata returns the release profiles, one directory for each.
func liburingTestdata() fs.FS {
	sub, err := fs.Sub(liburingTestdataEmbed, "testdata/liburing")
	if err != nil {
		panic(fmt.Sprintf("liburing testdata: %v", err))
	}
	return sub
}

// liburingGuestScript runs $1 in /tmp. sqpoll-exec and timeout look for
// exec-target.t in the working directory and open it for writing. When $2
// names a start marker, a child observes the shell's PID across exec and
// writes the marker only after the kernel installs the test executable.
const liburingGuestScript = `cd /tmp && cp /workspace/bin/exec-target.t . || exit $?
if [ -n "$2" ]; then
  parent=$$
  (
    while [ -d "/proc/$parent" ]; do
      if [ "$(readlink "/proc/$parent/exe" 2>/dev/null)" = "$1" ]; then
        printf '\n%s\n' "$2" >&2
        exit
      fi
      sleep 0.05
    done
  ) &
fi
exec "$1"`

// runLiburingTest runs one test program from buildDir in its own sandbox.
func runLiburingTest(t *testing.T, plat gvx.PlatformType, prof liburingProfile, buildDir, name string) liburingRun {
	t.Helper()
	start := time.Now()
	run := liburingRun{name: name}
	ctx, cancel := context.WithTimeout(t.Context(), prof.timeout(name))
	defer cancel()

	startMarker := ""
	if prof.expect[name].end == liburingEndHang {
		startMarker = liburingStartMarker
	}
	var outBuf, errBuf bytes.Buffer
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            plat,
		NetworkMode:         gvx.NetModeNone,
		OCIImage:            liburingGuestImage,
		OCICacheDir:         sharedCacheDir(t),
		WorkspacePath:       buildDir,
		Argv:                []string{"/bin/sh", "-c", liburingGuestScript, "sh", "/workspace/bin/" + name + ".t", startMarker},
		Envv:                []string{"PATH=/workspace/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LD_LIBRARY_PATH=/workspace/lib", "TMPDIR=/tmp", "HOME=/tmp"},
		IOUring:             gvx.IOUringConfig{Enabled: true, Limits: liburingLimitOverrides[name]},
		Stdout:              &outBuf,
		Stderr:              &errBuf,
		DisableHostLockdown: true,
	})
	if err != nil {
		// A timeout here is a sandbox failure, not a hang of the program.
		run.err, run.duration = fmt.Errorf("create sandbox: %w", err), time.Since(start)
		return run
	}

	run.exitCode, run.err = sb.Run(ctx)
	run.duration = time.Since(start)
	if errors.Is(run.err, context.DeadlineExceeded) {
		run.timedOut, run.err = true, nil
	}

	closed := make(chan error, 1)
	go func() { closed <- sb.Close() }()
	select {
	case closeErr := <-closed:
		if closeErr != nil {
			run.err = errors.Join(run.err, fmt.Errorf("close sandbox: %w", closeErr))
		}
	case <-time.After(liburingCloseWatchdog):
		// The sandbox may still write to the buffers, so leave them alone.
		run.err = errors.Join(run.err, fmt.Errorf("sandbox close hung for more than %s", liburingCloseWatchdog))
		return run
	}
	run.captureOutput(outBuf.String(), errBuf.String())
	return run
}

func truncateOutput(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

// reportLiburingResult logs r and fails t for an unexpected outcome.
func reportLiburingResult(t *testing.T, r liburingResult) {
	t.Helper()
	label := map[liburingOutcome]string{
		liburingPass:         "PASS",
		liburingSkip:         "SKIP",
		liburingExpectedFail: "XFAIL",
		liburingUnexpected:   "UNEXPECTED",
	}[r.outcome]
	msg := fmt.Sprintf("%s %s (exit %d, %s)", label, r.name, r.exitCode, r.duration.Round(time.Millisecond))
	if r.reason != "" {
		msg += ": " + r.reason
	}
	for _, line := range r.outputLines() {
		msg += "\n  " + truncateOutput(line, 300)
	}
	msg = truncateOutput(msg, 4000)
	if r.outcome == liburingUnexpected {
		t.Error(msg)
		return
	}
	t.Log(msg)
}

func TestE2ELiburingConformance(t *testing.T) {
	if os.Getenv("GVX_E2E_LIBURING") != "1" {
		t.Skip("liburing conformance gate is opt-in (set GVX_E2E_LIBURING=1)")
	}
	filter, err := parseLiburingTestFilter(os.Getenv("GVX_E2E_LIBURING_TESTS"))
	if err != nil {
		t.Fatal(err)
	}
	version := cmp.Or(strings.TrimSpace(os.Getenv("GVX_E2E_LIBURING_VERSION")), defaultLiburingVersion)
	prof, err := loadLiburingProfile(liburingTestdata(), version, hostArch(), strings.TrimSpace(os.Getenv("GVX_E2E_LIBURING_SHA256")))
	if err != nil {
		t.Fatal(err)
	}
	if prof.tests != nil {
		if err := validateLiburingTestFilter(prof.tests, filter); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("liburing %s: %d patches, %d tests, %d expectations", version, len(prof.patches), len(prof.tests), len(prof.expect))

	// An explicit request must not end in a skip.
	ready := false
	t.Run("prerequisites", func(t *testing.T) {
		requireRegistry(t)
		requireAutoPlatform(t)
		ready = true
	})
	if !ready {
		t.Fatal("GVX_E2E_LIBURING=1 needs a reachable registry and a working backend; the prerequisites subtest names the missing one")
	}

	plat := autoPlatform()
	buildDir, built := buildLiburingTests(t, plat, prof, liburingCacheDir(t, version))
	selected, err := selectLiburingTests(built, filter)
	if err != nil {
		t.Fatal(err)
	}
	count := make(map[liburingOutcome]int)
	for _, name := range selected {
		res := prof.classify(runLiburingTest(t, plat, prof, buildDir, name))
		reportLiburingResult(t, res)
		count[res.outcome]++
	}
	t.Logf("liburing %s summary: total=%d pass=%d skip=%d expected-fail=%d unexpected=%d", version, len(selected),
		count[liburingPass], count[liburingSkip], count[liburingExpectedFail], count[liburingUnexpected])
}
