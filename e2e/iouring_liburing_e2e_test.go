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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

const (
	// defaultLiburingVersion pins the upstream liburing release matching the
	// Linux v6.12 UAPI contract implemented by pkg/sentry/iouring.
	defaultLiburingVersion = "2.9"

	liburingTarballURLFmt     = "https://github.com/axboe/liburing/archive/refs/tags/liburing-%s.tar.gz"
	liburingGuestImage        = "alpine:3.20"
	liburingBuildTimeout      = 20 * time.Minute
	liburingTestTimeout       = 60 * time.Second
	liburingCloseWatchdog     = 15 * time.Second
	liburingExitSkip          = 77 // T_EXIT_SKIP in liburing test/helpers.h.
	liburingKnownFailuresFile = "testdata/liburing-known-failures.txt"
	liburingPatchesDir        = "testdata/liburing-patches"
	liburingSkipMarker        = "gvx-skip:"
)

// liburingLimitOverrides raises sandbox io_uring limits for single tests
// whose upstream source exceeds a documented gvx policy limit without
// exercising a refused feature.
//
// sq-poll-dup: test(fd, 0, 0) dups rings[0].ring_fd and never closes the
// original descriptor, so one SQPOLL ring stays live while test(fd, 0, 1)
// and test(fd, 1, 0) create four more. Linux shares one SQPOLL thread
// through IORING_SETUP_ATTACH_WQ, but gvx runs one goroutine per ring and
// caps them with Limits.MaxSQPollRings (default 4, Section 7). A limit of 8
// runs the unmodified source, including the leaked live ring.
//
// poll: test_self_poll keeps 32 * 2048 POLL_ADD requests on the ring's own
// descriptor pending and then submits a NOP. The 65,537th request exceeds
// Limits.MaxInflight (default 65,536, Section 10.3) and returns EBUSY, while
// Linux bounds pending requests only by memory.
var liburingLimitOverrides = map[string]gvx.IOUringLimits{
	"sq-poll-dup": {MaxSQPollRings: 8},
	"poll":        {MaxInflight: 131072},
}

// liburingPatch is one unified diff applied to the liburing source tree
// before the test binaries are built.
type liburingPatch struct {
	name string // File name, "<test>.patch".
	data []byte
}

// loadLiburingPatches reads testdata/liburing-patches/<version>/*.patch in
// name order. A missing version directory yields no patches.
func loadLiburingPatches(version string) ([]liburingPatch, error) {
	dir := filepath.Join(liburingPatchesDir, version)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var patches []liburingPatch
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".patch") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		patches = append(patches, liburingPatch{name: e.Name(), data: data})
	}
	slices.SortFunc(patches, func(a, b liburingPatch) int { return strings.Compare(a.name, b.name) })
	return patches, nil
}

// liburingBuildStamp identifies one cached build by version and patch set.
func liburingBuildStamp(version string, patches []liburingPatch) string {
	h := sha256.New()
	for _, p := range patches {
		fmt.Fprintf(h, "%s\x00%d\x00", p.name, len(p.data))
		h.Write(p.data)
	}
	return fmt.Sprintf("version=%s patches=%s\n", version, hex.EncodeToString(h.Sum(nil)))
}

// liburingSkipLines returns the "gvx-skip:" lines that a patched test prints
// for each refused-feature subcase it skipped.
func liburingSkipLines(stdout string) []string {
	var lines []string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, liburingSkipMarker) {
			lines = append(lines, line)
		}
	}
	return lines
}

type liburingOutcomeKind uint8

const (
	liburingPass liburingOutcomeKind = iota
	liburingSkip
	liburingExpectedFail
	liburingUnexpectedFail
	liburingTimeout
	liburingStaleExpectedFail
)

type liburingTestResult struct {
	name     string
	kind     liburingOutcomeKind
	exitCode int
	duration time.Duration
	reason   string
	stdout   string
	stderr   string
	err      error
}

type liburingSummary struct {
	pass           []liburingTestResult
	skip           []liburingTestResult
	expectedFail   []liburingTestResult
	unexpectedFail []liburingTestResult
	timeout        []liburingTestResult
	stale          []liburingTestResult
	missingKnown   []string
}

func (s liburingSummary) failed() bool {
	return len(s.unexpectedFail) > 0 || len(s.timeout) > 0 || len(s.stale) > 0 || len(s.missingKnown) > 0
}

// normalizeLiburingTestName strips any trailing ".t" suffix so expectation
// entries and subset selectors match both "nop" and "nop.t".
func normalizeLiburingTestName(name string) string {
	name = strings.TrimSpace(name)
	return strings.TrimSuffix(name, ".t")
}

// parseLiburingKnownFailures parses an expectation file with one
// "<test-name> <reason>" entry per non-comment line.
func parseLiburingKnownFailures(r io.Reader) (map[string]string, error) {
	entries := make(map[string]string)
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexAny(line, " \t")
		if idx < 0 {
			return nil, fmt.Errorf("line %d: missing reason for %q", lineNo, line)
		}
		name := normalizeLiburingTestName(line[:idx])
		reason := strings.TrimSpace(line[idx+1:])
		if name == "" || reason == "" {
			return nil, fmt.Errorf("line %d: empty test name or reason", lineNo)
		}
		if _, dup := entries[name]; dup {
			return nil, fmt.Errorf("line %d: duplicate entry %q", lineNo, name)
		}
		entries[name] = reason
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadLiburingKnownFailures(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseLiburingKnownFailures(f)
}

func classifyLiburingResult(name string, exitCode int, timedOut bool, runErr error, stdout, stderr string, dur time.Duration, known map[string]string) liburingTestResult {
	res := liburingTestResult{
		name:     name,
		exitCode: exitCode,
		duration: dur,
		stdout:   stdout,
		stderr:   stderr,
		err:      runErr,
	}
	reason, isKnown := known[name]
	if timedOut {
		res.kind = liburingTimeout
		res.reason = reason
		return res
	}
	if runErr == nil && exitCode == 0 {
		if isKnown {
			res.kind = liburingStaleExpectedFail
			res.reason = reason
			return res
		}
		res.kind = liburingPass
		return res
	}
	if runErr == nil && exitCode == liburingExitSkip {
		if isKnown {
			res.kind = liburingStaleExpectedFail
			res.reason = reason
			return res
		}
		res.kind = liburingSkip
		return res
	}
	if isKnown {
		res.kind = liburingExpectedFail
		res.reason = reason
		return res
	}
	res.kind = liburingUnexpectedFail
	return res
}

func summarizeLiburingResults(results []liburingTestResult, known map[string]string, checkMissing bool) liburingSummary {
	var sum liburingSummary
	seen := make(map[string]bool, len(results))
	for _, r := range results {
		seen[r.name] = true
		switch r.kind {
		case liburingPass:
			sum.pass = append(sum.pass, r)
		case liburingSkip:
			sum.skip = append(sum.skip, r)
		case liburingExpectedFail:
			sum.expectedFail = append(sum.expectedFail, r)
		case liburingUnexpectedFail:
			sum.unexpectedFail = append(sum.unexpectedFail, r)
		case liburingTimeout:
			sum.timeout = append(sum.timeout, r)
		case liburingStaleExpectedFail:
			sum.stale = append(sum.stale, r)
		}
	}
	if checkMissing {
		for name := range known {
			if !seen[name] {
				sum.missingKnown = append(sum.missingKnown, name)
			}
		}
		slices.Sort(sum.missingKnown)
	}
	return sum
}

// parseLiburingTestFilter parses a comma-separated GVX_E2E_LIBURING_TESTS value.
func parseLiburingTestFilter(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	filter := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		name := normalizeLiburingTestName(part)
		if name != "" {
			filter[name] = true
		}
	}
	if len(filter) == 0 {
		return nil
	}
	return filter
}

func liburingCacheDir(t *testing.T, version string) string {
	t.Helper()
	if override := strings.TrimSpace(os.Getenv("GVX_E2E_LIBURING_CACHE_DIR")); override != "" {
		return filepath.Join(override, fmt.Sprintf("%s-%s", version, hostArch()))
	}
	return filepath.Join(sharedCacheDir(t), "liburing", fmt.Sprintf("%s-%s", version, hostArch()))
}

// buildLiburingTests builds the upstream liburing library and test binaries
// inside an alpine:3.20 guest and caches the binaries under cacheDir. It
// applies every patch with GNU patch and zero fuzz; a patch that does not
// apply fails the build.
func buildLiburingTests(t *testing.T, plat gvx.PlatformType, version, cacheDir string, patches []liburingPatch) (binDir string, libDir string, built []string) {
	t.Helper()
	binDir = filepath.Join(cacheDir, "bin")
	libDir = filepath.Join(cacheDir, "lib")
	stampPath := filepath.Join(cacheDir, ".built")
	stamp := liburingBuildStamp(version, patches)
	if got, err := os.ReadFile(stampPath); err == nil && string(got) == stamp {
		tests, err := listLiburingBinaries(binDir)
		if err == nil && len(tests) > 0 {
			return binDir, libDir, tests
		}
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("create liburing cache dir: %v", err)
	}
	_ = os.Remove(stampPath)
	for _, dir := range []string{"bin", "lib", "patches"} {
		if err := os.RemoveAll(filepath.Join(cacheDir, dir)); err != nil {
			t.Fatalf("clear liburing cache %s: %v", dir, err)
		}
	}
	patchDir := filepath.Join(cacheDir, "patches")
	if err := os.MkdirAll(patchDir, 0o755); err != nil {
		t.Fatalf("create liburing patch dir: %v", err)
	}
	for _, p := range patches {
		if err := os.WriteFile(filepath.Join(patchDir, p.name), p.data, 0o644); err != nil {
			t.Fatalf("stage liburing patch %s: %v", p.name, err)
		}
	}
	tarballURL := fmt.Sprintf(liburingTarballURLFmt, version)
	// Build in /tmp (guest tmpfs) for speed, then copy binaries and shared libs
	// into /workspace for reuse across per-test sandboxes.
	buildScript := fmt.Sprintf(`set -eu
apk add --no-cache build-base linux-headers bash ca-certificates wget patch >/dev/null
rm -rf /tmp/liburing-build
mkdir -p /tmp/liburing-build /workspace/bin /workspace/lib
cd /tmp/liburing-build
wget -q -O liburing.tar.gz %q
tar -xzf liburing.tar.gz
cd liburing-*
patched=0
for p in /workspace/patches/*.patch; do
  [ -e "$p" ] || continue
  if ! patch -p1 --forward --batch --fuzz=0 -i "$p"; then
    echo "liburing patch does not apply: $p" >&2
    exit 1
  fi
  patched=$((patched + 1))
done
echo "patched_tests=$patched"
./configure --use-libc
make -j"$(nproc)" -C src
set +e
make -j"$(nproc)" -k -C test >/workspace/build-test.log 2>&1
make_rc=$?
set -e
echo "make -k -C test exit=$make_rc" >>/workspace/build-test.log
cp -a src/liburing.so* /workspace/lib/ 2>/dev/null || true
cp -a test/runtests.sh /workspace/runtests.sh 2>/dev/null || true
cp -a test/Makefile /workspace/test-Makefile 2>/dev/null || true
count=0
for f in test/*.t; do
  if [ -x "$f" ]; then
    cp -a "$f" /workspace/bin/
    count=$((count + 1))
  fi
done
echo "built_tests=$count"
if [ "$count" -eq 0 ]; then
  tail -n 80 /workspace/build-test.log >&2
  exit 1
fi
`, tarballURL)

	code, stdout, stderr, err := runGuestQuiet(guestSpec{
		plat:      plat,
		image:     liburingGuestImage,
		argv:      []string{"/bin/sh", "-c", buildScript},
		workspace: cacheDir,
		net:       gvx.NetModeNAT,
		timeout:   liburingBuildTimeout,
	}, sharedCacheDir(t))
	if err != nil || code != 0 {
		t.Fatalf("build liburing %s in guest failed (code=%d err=%v)\nstdout:\n%s\nstderr:\n%s",
			version, code, err, stdout, stderr)
	}
	if err := os.WriteFile(stampPath, []byte(stamp), 0o644); err != nil {
		t.Fatalf("write build stamp: %v", err)
	}
	tests, err := listLiburingBinaries(binDir)
	if err != nil || len(tests) == 0 {
		t.Fatalf("list built liburing binaries in %s: count=%d err=%v", binDir, len(tests), err)
	}
	t.Logf("built liburing %s (%s): %d test binaries (%s)", version, hostArch(), len(tests), strings.TrimSpace(stdout))
	return binDir, libDir, tests
}

func listLiburingBinaries(binDir string) ([]string, error) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".t") {
			continue
		}
		names = append(names, normalizeLiburingTestName(e.Name()))
	}
	slices.Sort(names)
	return names, nil
}

func runSingleLiburingTest(plat gvx.PlatformType, ociCache, workspaceDir, name string) (exitCode int, timedOut bool, stdout, stderr string, dur time.Duration, err error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), liburingTestTimeout)
	defer cancel()

	var outBuf, errBuf bytes.Buffer
	cfg := gvx.Config{
		Platform:            plat,
		NetworkMode:         gvx.NetModeNone,
		OCIImage:            liburingGuestImage,
		OCICacheDir:         ociCache,
		WorkspacePath:       workspaceDir,
		Argv:                []string{"/bin/sh", "-c", `cd /tmp && exec "$1"`, "sh", "/workspace/bin/" + name + ".t"},
		Envv:                []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LD_LIBRARY_PATH=/workspace/lib", "TMPDIR=/tmp", "HOME=/tmp"},
		IOUring:             gvx.IOUringConfig{Enabled: true, Limits: liburingLimitOverrides[name]},
		Stdout:              &outBuf,
		Stderr:              &errBuf,
		DisableHostLockdown: true,
	}

	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		return 0, errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil, "", "", time.Since(start), err
	}

	code, runErr := sb.Run(ctx)
	dur = time.Since(start)
	timedOut = errors.Is(runErr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- sb.Close()
	}()
	select {
	case closeErr := <-closeDone:
		if runErr == nil && closeErr != nil {
			runErr = fmt.Errorf("sandbox close: %w", closeErr)
		}
	case <-time.After(liburingCloseWatchdog):
		runErr = fmt.Errorf("sandbox close hung for >%s after test %s (prior err: %v)", liburingCloseWatchdog, name, runErr)
		timedOut = true
	}

	return code, timedOut, outBuf.String(), errBuf.String(), dur, runErr
}

func truncateOutput(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}

func TestE2ELiburingConformance(t *testing.T) {
	if os.Getenv("GVX_E2E_LIBURING") != "1" {
		t.Skip("liburing conformance gate is opt-in (set GVX_E2E_LIBURING=1)")
	}
	requireRegistry(t)
	requireAutoPlatform(t)

	version := strings.TrimSpace(os.Getenv("GVX_E2E_LIBURING_VERSION"))
	if version == "" {
		version = defaultLiburingVersion
	}
	filter := parseLiburingTestFilter(os.Getenv("GVX_E2E_LIBURING_TESTS"))

	known, err := loadLiburingKnownFailures(liburingKnownFailuresFile)
	if err != nil {
		t.Fatalf("load %s: %v", liburingKnownFailuresFile, err)
	}

	patches, err := loadLiburingPatches(version)
	if err != nil {
		t.Fatalf("load liburing %s patches: %v", version, err)
	}

	plat := autoPlatform()
	cacheDir := liburingCacheDir(t, version)
	_, _, built := buildLiburingTests(t, plat, version, cacheDir, patches)

	var selected []string
	if filter == nil {
		selected = built
	} else {
		builtSet := make(map[string]bool, len(built))
		for _, name := range built {
			builtSet[name] = true
			if filter[name] {
				selected = append(selected, name)
			}
		}
		var unknown []string
		for name := range filter {
			if !builtSet[name] {
				unknown = append(unknown, name)
			}
		}
		if len(unknown) > 0 {
			slices.Sort(unknown)
			t.Fatalf("GVX_E2E_LIBURING_TESTS requested tests not built in liburing %s: %v", version, unknown)
		}
	}

	ociCache := sharedCacheDir(t)
	results := make([]liburingTestResult, 0, len(selected))
	for _, name := range selected {
		code, timedOut, stdout, stderr, dur, runErr := runSingleLiburingTest(plat, ociCache, cacheDir, name)
		res := classifyLiburingResult(name, code, timedOut, runErr, stdout, stderr, dur, known)
		results = append(results, res)

		switch res.kind {
		case liburingPass:
			t.Logf("PASS %s (%s)", name, dur.Round(time.Millisecond))
			for _, line := range liburingSkipLines(stdout) {
				t.Logf("  %s %s", name, line)
			}
		case liburingSkip:
			t.Logf("SKIP %s (exit %d, %s) out=%q err=%q", name, code, dur.Round(time.Millisecond), truncateOutput(stdout, 200), truncateOutput(stderr, 200))
		case liburingExpectedFail:
			t.Logf("XFAIL %s (exit %d, %s): %s", name, code, dur.Round(time.Millisecond), res.reason)
		case liburingUnexpectedFail:
			t.Logf("FAIL %s (exit %d, err=%v, %s)\n  stdout: %s\n  stderr: %s",
				name, code, runErr, dur.Round(time.Millisecond), truncateOutput(stdout, 500), truncateOutput(stderr, 500))
		case liburingTimeout:
			t.Logf("TIMEOUT %s (%s, err=%v)\n  stdout: %s\n  stderr: %s",
				name, dur.Round(time.Millisecond), runErr, truncateOutput(stdout, 500), truncateOutput(stderr, 500))
		case liburingStaleExpectedFail:
			t.Logf("STALE-XFAIL %s (exit %d, %s): listed as expected-fail (%s) but did not fail",
				name, code, dur.Round(time.Millisecond), res.reason)
		}
	}

	checkMissing := filter == nil && version == defaultLiburingVersion
	sum := summarizeLiburingResults(results, known, checkMissing)

	t.Logf("liburing %s summary: total=%d pass=%d skip=%d expected-fail=%d unexpected-fail=%d timeout=%d stale=%d missing-known=%d",
		version, len(results), len(sum.pass), len(sum.skip), len(sum.expectedFail), len(sum.unexpectedFail), len(sum.timeout), len(sum.stale), len(sum.missingKnown))

	for _, r := range sum.unexpectedFail {
		t.Errorf("UNEXPECTED FAIL %s (exit=%d err=%v): stdout=%q stderr=%q",
			r.name, r.exitCode, r.err, truncateOutput(r.stdout, 300), truncateOutput(r.stderr, 300))
	}
	for _, r := range sum.timeout {
		t.Errorf("TIMEOUT %s (%s err=%v): stdout=%q stderr=%q",
			r.name, r.duration.Round(time.Millisecond), r.err, truncateOutput(r.stdout, 300), truncateOutput(r.stderr, 300))
	}
	for _, r := range sum.stale {
		t.Errorf("STALE EXPECTED-FAIL %s (exit=%d): remove from %s (reason was: %s)",
			r.name, r.exitCode, liburingKnownFailuresFile, r.reason)
	}
	for _, name := range sum.missingKnown {
		t.Errorf("STALE EXPECTED-FAIL %s: not present in liburing %s test binaries", name, version)
	}
}

func TestLiburingKnownFailuresFileValid(t *testing.T) {
	known, err := loadLiburingKnownFailures(liburingKnownFailuresFile)
	if err != nil {
		t.Fatalf("load %s: %v", liburingKnownFailuresFile, err)
	}
	for name, reason := range known {
		if strings.HasSuffix(name, ".t") {
			t.Errorf("entry %q should omit the .t suffix", name)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("entry %q has an empty reason", name)
		}
	}
}

// TestLiburingPatchesValid verifies that every liburing source patch names
// its refused feature and Section 11.7 row, touches only its own test
// source, and prints the gvx-skip marker for each skipped subcase.
func TestLiburingPatchesValid(t *testing.T) {
	versions, err := os.ReadDir(liburingPatchesDir)
	if err != nil {
		t.Fatalf("read %s: %v", liburingPatchesDir, err)
	}
	for _, v := range versions {
		if !v.IsDir() {
			t.Errorf("unexpected file %s in %s", v.Name(), liburingPatchesDir)
			continue
		}
		patches, err := loadLiburingPatches(v.Name())
		if err != nil {
			t.Fatalf("load %s patches: %v", v.Name(), err)
		}
		for _, p := range patches {
			test := strings.TrimSuffix(p.name, ".patch")
			text := string(p.data)
			hunks := strings.Index(text, "\n--- ")
			if hunks < 0 {
				t.Errorf("%s/%s: no unified diff", v.Name(), p.name)
				continue
			}
			header := text[:hunks]
			if !strings.Contains(header, "Refused feature:") || !strings.Contains(header, "Section 11.7") {
				t.Errorf("%s/%s: header must name the refused feature and its Section 11.7 row", v.Name(), p.name)
			}
			for _, line := range strings.Split(text[hunks+1:], "\n") {
				switch {
				case strings.HasPrefix(line, "--- "):
					if line != "--- a/test/"+test+".c" {
						t.Errorf("%s/%s: diff source %q, want a/test/%s.c", v.Name(), p.name, line, test)
					}
				case strings.HasPrefix(line, "+++ "):
					if line != "+++ b/test/"+test+".c" {
						t.Errorf("%s/%s: diff target %q, want b/test/%s.c", v.Name(), p.name, line, test)
					}
				}
			}
			if !strings.Contains(text, "+\t\tprintf(\""+liburingSkipMarker) {
				t.Errorf("%s/%s: no added %q line", v.Name(), p.name, liburingSkipMarker)
			}
		}
	}
}

func TestLiburingBuildStampTracksPatches(t *testing.T) {
	base := liburingBuildStamp("2.9", nil)
	one := liburingBuildStamp("2.9", []liburingPatch{{name: "link.patch", data: []byte("a")}})
	edited := liburingBuildStamp("2.9", []liburingPatch{{name: "link.patch", data: []byte("b")}})
	if base == one || one == edited || base == liburingBuildStamp("2.5", nil) {
		t.Errorf("stamps do not distinguish version or patch content: %q %q %q", base, one, edited)
	}
	got := liburingSkipLines("ring ok\n gvx-skip: IORING_SETUP_IOPOLL refused (Section 11.7): x\nnext\n")
	if len(got) != 1 || got[0] != "gvx-skip: IORING_SETUP_IOPOLL refused (Section 11.7): x" {
		t.Errorf("liburingSkipLines = %q", got)
	}
}

func TestLiburingGateClassification(t *testing.T) {
	known, err := parseLiburingKnownFailures(strings.NewReader(`
# comment line
iopoll.t   Section 11.7 refused feature: IORING_SETUP_IOPOLL
napi       Section 11.7 refused feature: IORING_REGISTER_NAPI
`))
	if err != nil {
		t.Fatalf("parseLiburingKnownFailures: %v", err)
	}
	if len(known) != 2 || known["iopoll"] == "" || known["napi"] == "" {
		t.Fatalf("parsed entries = %v, want iopoll and napi", known)
	}

	results := []liburingTestResult{
		classifyLiburingResult("nop", 0, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("skip-case", liburingExitSkip, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("iopoll", 1, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("napi", 0, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("broken", 1, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("hung", 0, true, context.DeadlineExceeded, "", "", liburingTestTimeout, known),
	}
	sum := summarizeLiburingResults(results, known, true)
	if len(sum.pass) != 1 || sum.pass[0].name != "nop" {
		t.Errorf("pass = %v, want [nop]", sum.pass)
	}
	if len(sum.skip) != 1 || sum.skip[0].name != "skip-case" {
		t.Errorf("skip = %v, want [skip-case]", sum.skip)
	}
	if len(sum.expectedFail) != 1 || sum.expectedFail[0].name != "iopoll" {
		t.Errorf("expectedFail = %v, want [iopoll]", sum.expectedFail)
	}
	if len(sum.stale) != 1 || sum.stale[0].name != "napi" {
		t.Errorf("stale = %v, want [napi]", sum.stale)
	}
	if len(sum.unexpectedFail) != 1 || sum.unexpectedFail[0].name != "broken" {
		t.Errorf("unexpectedFail = %v, want [broken]", sum.unexpectedFail)
	}
	if len(sum.timeout) != 1 || sum.timeout[0].name != "hung" {
		t.Errorf("timeout = %v, want [hung]", sum.timeout)
	}
	if !sum.failed() {
		t.Errorf("sum.failed() = false, want true")
	}

	// Matching expected failures and skips without unexpected failures or stale entries pass.
	passingResults := []liburingTestResult{
		classifyLiburingResult("nop", 0, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("skip-case", liburingExitSkip, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("iopoll", 1, false, nil, "", "", time.Millisecond, known),
		classifyLiburingResult("napi", 1, false, nil, "", "", time.Millisecond, known),
	}
	passSum := summarizeLiburingResults(passingResults, known, true)
	if passSum.failed() {
		t.Errorf("passSum.failed() = true, want false: %+v", passSum)
	}
}
