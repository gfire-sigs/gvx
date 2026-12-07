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
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

const (
	// defaultLiburingVersion pins the upstream liburing release matching the
	// Linux v6.12 UAPI contract implemented by pkg/sentry/iouring.
	defaultLiburingVersion = "2.9"

	liburingTarballURLFmt = "https://github.com/axboe/liburing/archive/refs/tags/liburing-%s.tar.gz"
	liburingGuestImage    = "alpine:3.20"
	liburingBuildTimeout  = 20 * time.Minute
	liburingTestTimeout   = 60 * time.Second
	liburingCloseWatchdog = 15 * time.Second
	liburingExitSkip      = 77 // T_EXIT_SKIP in liburing test/helpers.h.
	liburingSkipMarker    = "gvx-skip:"

	// liburingTestdataDir holds the expectation files and patch sets. The
	// test binary embeds it, so a run outside the source tree finds it.
	liburingTestdataDir = "testdata"
	// liburingKnownFailuresFile lists expected failures of unpatched
	// releases, relative to liburingTestdataDir.
	liburingKnownFailuresFile = "liburing-known-failures.txt"
	// liburingPatchesDir holds one patch set per release, relative to
	// liburingTestdataDir.
	liburingPatchesDir = "liburing-patches"
	// liburingPatchSetKnownFailures lists expected failures of a patched
	// release inside its patch set directory.
	liburingPatchSetKnownFailures = "known-failures.txt"
	// liburingPatchSetTests lists every test binary that a patched release
	// must build, inside its patch set directory.
	liburingPatchSetTests = "tests.txt"
	// liburingVariantSuffix marks a patch that builds a second, required
	// variant of an expected-fail test from a copy of its source.
	liburingVariantSuffix = "-gvx-sub"
	// liburingBuildLogTail bounds the build log excerpt in a fatal report.
	liburingBuildLogTail = 80
)

//go:embed testdata/liburing-known-failures.txt testdata/liburing-patches
var liburingTestdataEmbed embed.FS

// liburingTestdata returns the embedded expectation files and patch sets.
// Android and the 16 KB kernel run the e2e binary without the source tree.
func liburingTestdata() fs.FS {
	sub, err := fs.Sub(liburingTestdataEmbed, liburingTestdataDir)
	if err != nil {
		panic(fmt.Sprintf("liburing testdata: %v", err))
	}
	return sub
}

// liburingLimitOverrides raises sandbox io_uring limits for single tests of
// one patched release. Each test exceeds a documented gvx policy limit
// without exercising a refused feature.
//
// sq-poll-dup: test(fd, 0, 0) dups rings[0].ring_fd and never closes the
// original descriptor, so one SQPOLL ring stays live while test(fd, 0, 1)
// and test(fd, 1, 0) create four more. Linux shares one SQPOLL thread
// through IORING_SETUP_ATTACH_WQ, but gvx runs one goroutine per ring and
// caps them with Limits.MaxSQPollRings (default 4, Section 7). A limit of 5
// runs the unmodified source, including the leaked live ring.
//
// poll-gvx-sub: test_self_poll keeps 32 * 2048 POLL_ADD requests on the
// ring's own descriptor pending and then submits a NOP. The 65,537th
// request exceeds Limits.MaxInflight (default 65,536, Section 10.3) and
// returns EBUSY, while Linux bounds pending requests only by memory.
var liburingLimitOverrides = map[string]map[string]gvx.IOUringLimits{
	"2.9": {
		"sq-poll-dup":  {MaxSQPollRings: 5},
		"poll-gvx-sub": {MaxInflight: 131072},
	},
}

// liburingTimeoutOverrides replaces liburingTestTimeout for single tests of
// one patched release. send-zerocopy-gvx-sub runs every remaining
// test_inet_send case over IPv4 loopback; it takes about 31 seconds on an
// idle darwin/arm64 host and exceeded 60 seconds once while other guest
// builds ran.
var liburingTimeoutOverrides = map[string]map[string]time.Duration{
	"2.9": {
		"send-zerocopy-gvx-sub": 180 * time.Second,
	},
}

// liburingVersionPattern accepts a release selector only as one dotted
// decimal tag component, before it reaches a cache path or the tarball URL.
var liburingVersionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// liburingPatch is one unified diff applied to the liburing source tree
// before the test binaries are built.
type liburingPatch struct {
	name string // File name, "<test>.patch".
	data []byte // Patch text with LF line endings.
}

// test returns the liburing test that the patch builds.
func (p liburingPatch) test() string {
	return strings.TrimSuffix(p.name, ".patch")
}

// variantBase returns the expected-fail test that a variant patch copies,
// or "" for a patch that edits its own test in place.
func (p liburingPatch) variantBase() string {
	test := p.test()
	if !strings.HasSuffix(test, liburingVariantSuffix) {
		return ""
	}
	return strings.TrimSuffix(test, liburingVariantSuffix)
}

// liburingProfile selects the patch set, expectations, and limit overrides
// for one liburing release. A release without a patch set uses the
// unpatched expectation file and no overrides, so a reduced expectation
// list never applies to unpatched sources.
type liburingProfile struct {
	version   string
	patches   []liburingPatch
	knownPath string
	known     map[string]string
	limits    map[string]gvx.IOUringLimits
	tests     []string // Expected binaries of a patched release, sorted.
	// mustPass names the tests that must exit 0: every patched test, every
	// variant, every limit-override test, and every expected failure of the
	// unpatched list that the patch set unmasks.
	mustPass map[string]bool
	// timeouts replaces liburingTestTimeout for single tests.
	timeouts map[string]time.Duration
}

// timeout returns the per-test run timeout of name.
func (p liburingProfile) timeout(name string) time.Duration {
	if d, ok := p.timeouts[name]; ok {
		return d
	}
	return liburingTestTimeout
}

// classify classifies one run of name against the profile expectations.
func (p liburingProfile) classify(name string, exitCode int, timedOut bool, runErr error, stdout, stderr string, dur time.Duration) liburingTestResult {
	return classifyLiburingResult(name, exitCode, timedOut, runErr, stdout, stderr, dur, p.known, p.mustPass)
}

// loadLiburingProfile reads the profile of version from fsys. A patch set
// directory must hold at least one patch, its own expectation file, and a
// test list that names every patched, variant, overridden, and expected-fail
// test. Limit overrides require a patch set.
func loadLiburingProfile(fsys fs.FS, version string, overrides map[string]map[string]gvx.IOUringLimits) (liburingProfile, error) {
	prof := liburingProfile{version: version, limits: overrides[version], timeouts: liburingTimeoutOverrides[version]}
	if !liburingVersionPattern.MatchString(version) {
		return prof, fmt.Errorf("liburing release %q is not a dotted decimal version such as 2.9", version)
	}
	patches, err := loadLiburingPatches(fsys, version)
	if err != nil {
		return prof, err
	}
	prof.patches = patches
	if len(patches) == 0 {
		if len(prof.limits) > 0 || len(prof.timeouts) > 0 {
			return prof, fmt.Errorf("liburing %s has limit or timeout overrides but no patch set in %s", version, path.Join(liburingPatchesDir, version))
		}
		prof.knownPath = liburingKnownFailuresFile
	} else {
		prof.knownPath = path.Join(liburingPatchesDir, version, liburingPatchSetKnownFailures)
	}
	prof.known, err = loadLiburingKnownFailures(fsys, prof.knownPath)
	if err != nil {
		return prof, fmt.Errorf("liburing %s expectations: %w", version, err)
	}
	if len(patches) == 0 {
		return prof, nil
	}
	testsPath := path.Join(liburingPatchesDir, version, liburingPatchSetTests)
	prof.tests, err = loadLiburingTestList(fsys, testsPath)
	if err != nil {
		return prof, fmt.Errorf("liburing %s test list: %w", version, err)
	}
	if unlisted := missingLiburingTests(prof.tests, prof.namedTests()); len(unlisted) > 0 {
		return prof, fmt.Errorf("%s lacks named tests %v", testsPath, unlisted)
	}
	unpatchedKnown, err := loadLiburingKnownFailures(fsys, liburingKnownFailuresFile)
	if err != nil {
		return prof, fmt.Errorf("liburing unpatched expectations: %w", err)
	}
	prof.mustPass = make(map[string]bool)
	for _, pa := range patches {
		prof.mustPass[pa.test()] = true
	}
	for name := range prof.limits {
		prof.mustPass[name] = true
	}
	for name := range unpatchedKnown {
		if _, still := prof.known[name]; !still {
			prof.mustPass[name] = true
		}
	}
	for name := range prof.mustPass {
		if _, isKnown := prof.known[name]; isKnown {
			return prof, fmt.Errorf("liburing %s: must-pass test %s is an expected failure", version, name)
		}
		if !slices.Contains(prof.tests, name) {
			return prof, fmt.Errorf("liburing %s: must-pass test %s is not in %s", version, name, testsPath)
		}
	}
	return prof, nil
}

// loadLiburingTestList reads one test name per non-comment line.
func loadLiburingTestList(fsys fs.FS, name string) ([]string, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		names = append(names, normalizeLiburingTestName(line))
	}
	slices.Sort(names)
	if len(names) == 0 || len(slices.Compact(slices.Clone(names))) != len(names) {
		return nil, fmt.Errorf("%s: empty list or duplicate names", name)
	}
	return names, nil
}

// namedTests returns every patched or variant test, every test with a limit
// override, and, for a patched release, every expected-fail test.
func (p liburingProfile) namedTests() []string {
	set := make(map[string]bool)
	for _, pa := range p.patches {
		set[pa.test()] = true
	}
	for name := range p.limits {
		set[name] = true
	}
	for name := range p.timeouts {
		set[name] = true
	}
	if len(p.patches) > 0 {
		for name := range p.known {
			set[name] = true
		}
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// buildMismatch compares the built binaries with the profile. A patched
// release must build exactly its test list; any release must build every
// named test. A missing binary would otherwise drop a test from the gate
// without a failure.
func (p liburingProfile) buildMismatch(built []string) (missing, extra []string) {
	if len(p.tests) == 0 {
		return missingLiburingTests(built, p.namedTests()), nil
	}
	return missingLiburingTests(built, p.tests), missingLiburingTests(p.tests, built)
}

// missingLiburingTests returns the names in required that built lacks.
func missingLiburingTests(built, required []string) []string {
	have := make(map[string]bool, len(built))
	for _, name := range built {
		have[name] = true
	}
	var missing []string
	for _, name := range required {
		if !have[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// loadLiburingPatches reads liburing-patches/<version>/*.patch of fsys in
// name order and converts CRLF line endings to LF, so a Windows checkout
// stages the same bytes. A missing version directory yields no patches; an
// existing directory without a patch is an error.
func loadLiburingPatches(fsys fs.FS, version string) ([]liburingPatch, error) {
	dir := path.Join(liburingPatchesDir, version)
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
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
		data, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		patches = append(patches, liburingPatch{name: e.Name(), data: data})
	}
	if len(patches) == 0 {
		return nil, fmt.Errorf("liburing patch set %s holds no .patch file", dir)
	}
	slices.SortFunc(patches, func(a, b liburingPatch) int { return strings.Compare(a.name, b.name) })
	return patches, nil
}

// validateLiburingPatch verifies that p names its cause in the header and
// edits only its own test source. A refused-feature patch names a Section
// 11.7 row and its test must pass; a variant names a non-io_uring cause, its
// base must be an expected failure, and the variant itself must pass. The
// header declares "Skip paths: N", and the patch must add exactly N lines
// that print the gvx-skip marker, at any indentation. The validator cannot
// prove that each marker sits on its own skip path; review confirms that.
// Lines may end in CR.
func validateLiburingPatch(p liburingPatch, known map[string]string) []error {
	var errs []error
	test := p.test()
	text := strings.ReplaceAll(string(p.data), "\r\n", "\n")
	hunks := strings.Index(text, "\n--- ")
	if hunks < 0 {
		return []error{fmt.Errorf("%s: no unified diff", p.name)}
	}
	header := text[:hunks]
	if base := p.variantBase(); base != "" {
		if !strings.Contains(header, "Non-io_uring cause:") {
			errs = append(errs, fmt.Errorf("%s: variant header must name its non-io_uring cause", p.name))
		}
		if _, ok := known[base]; !ok {
			errs = append(errs, fmt.Errorf("%s: base test %s is not an expected failure", p.name, base))
		}
	} else if !strings.Contains(header, "Refused feature:") || !strings.Contains(header, "Section 11.7") {
		errs = append(errs, fmt.Errorf("%s: header must name the refused feature and its Section 11.7 row", p.name))
	}
	if _, ok := known[test]; ok {
		errs = append(errs, fmt.Errorf("%s: patched test %s must pass, not be an expected failure", p.name, test))
	}
	declared := -1
	for _, line := range strings.Split(header, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Skip paths:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSuffix(fields[0], ".")); err == nil && n > 0 {
			declared = n
		}
	}
	if declared < 0 {
		errs = append(errs, fmt.Errorf("%s: header must declare \"Skip paths: N\" with N > 0", p.name))
	}
	markers := 0
	for _, line := range strings.Split(text[hunks+1:], "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "--- "):
			if line != "--- a/test/"+test+".c" {
				errs = append(errs, fmt.Errorf("%s: diff source %q, want a/test/%s.c", p.name, line, test))
			}
		case strings.HasPrefix(line, "+++ "):
			if line != "+++ b/test/"+test+".c" {
				errs = append(errs, fmt.Errorf("%s: diff target %q, want b/test/%s.c", p.name, line, test))
			}
		case strings.HasPrefix(line, "+") && strings.Contains(line, `"`+liburingSkipMarker):
			markers++
		}
	}
	if declared >= 0 && markers != declared {
		errs = append(errs, fmt.Errorf("%s: adds %d %q lines, header declares %d skip paths", p.name, markers, liburingSkipMarker, declared))
	}
	return errs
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
// for each subcase it skipped.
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

// liburingBuildLog returns the compiler error lines and the last lines of
// the guest test build log.
func liburingBuildLog(cacheDir string) string {
	data, err := os.ReadFile(filepath.Join(cacheDir, "build-test.log"))
	if err != nil {
		return fmt.Sprintf("(read build-test.log: %v)", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	var errs []string
	for _, line := range lines {
		if strings.Contains(line, "error:") && len(errs) < liburingBuildLogTail {
			errs = append(errs, line)
		}
	}
	if len(lines) > liburingBuildLogTail {
		lines = lines[len(lines)-liburingBuildLogTail:]
	}
	return strings.Join(append(errs, lines...), "\n")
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

func loadLiburingKnownFailures(fsys fs.FS, name string) (map[string]string, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseLiburingKnownFailures(f)
}

// liburingMustPassSkipReason marks a whole-program skip of a must-pass test.
const liburingMustPassSkipReason = "must-pass test exited with T_EXIT_SKIP (77)"

// classifyLiburingResult classifies one test run. known maps expected
// failures to their reasons. A test in mustPass must exit 0: a
// whole-program skip (exit 77) of such a test is an unexpected failure,
// because the gate would otherwise report it as a harmless skip.
func classifyLiburingResult(name string, exitCode int, timedOut bool, runErr error, stdout, stderr string, dur time.Duration, known map[string]string, mustPass map[string]bool) liburingTestResult {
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
		if mustPass[name] {
			res.kind = liburingUnexpectedFail
			res.reason = liburingMustPassSkipReason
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

// liburingBuildKey names the published build directory of one stamp.
func liburingBuildKey(stamp string) string {
	sum := sha256.Sum256([]byte(stamp))
	return hex.EncodeToString(sum[:8])
}

// liburingPublishedBuild reports the binaries of a complete published build
// in dir, or false when dir holds no build that matches stamp and prof.
func liburingPublishedBuild(dir, stamp string, prof liburingProfile) ([]string, bool) {
	got, err := os.ReadFile(filepath.Join(dir, ".built"))
	if err != nil || string(got) != stamp {
		return nil, false
	}
	tests, err := listLiburingBinaries(filepath.Join(dir, "bin"))
	if err != nil || len(tests) == 0 {
		return nil, false
	}
	if missing, extra := prof.buildMismatch(tests); len(missing) > 0 || len(extra) > 0 {
		return nil, false
	}
	return tests, true
}

// publishLiburingBuild publishes the complete build in staging to the absent
// key directory buildDir with one rename. When another gate published a
// matching build first, it returns that build. When buildDir holds a build
// that does not match, it leaves buildDir alone and returns staging with
// private set, so the caller runs from its own tree. It never moves or
// removes buildDir.
func publishLiburingBuild(staging, buildDir, stamp string, prof liburingProfile, tests []string) (dir string, built []string, private bool) {
	if err := os.Rename(staging, buildDir); err == nil {
		return buildDir, tests, false
	}
	if published, ok := liburingPublishedBuild(buildDir, stamp, prof); ok {
		return buildDir, published, false
	}
	return staging, tests, true
}

// buildLiburingTests builds the upstream liburing library and test binaries
// inside an alpine:3.20 guest and returns the published build directory
// below base. It copies the base source of each variant patch, applies every
// patch with GNU patch and zero fuzz, and fails when a patch does not apply
// or the binaries differ from the release profile.
//
// The guest builds into a private staging directory. A complete build is
// published with one rename into an absent <base>/<key>, where key digests
// the version and patch set, so a gate that shares the cache never sees a
// partly replaced tree. The function never moves or removes a directory
// that another process may use: when <base>/<key> holds a build that does
// not match the profile, this run uses its own staging tree, removes it at
// test cleanup, and leaves the key alone.
func buildLiburingTests(t *testing.T, plat gvx.PlatformType, prof liburingProfile, base string) (buildDir string, built []string) {
	t.Helper()
	version, patches := prof.version, prof.patches
	stamp := liburingBuildStamp(version, patches)
	buildDir = filepath.Join(base, liburingBuildKey(stamp))
	if tests, ok := liburingPublishedBuild(buildDir, stamp, prof); ok {
		return buildDir, tests
	}
	if _, err := os.Stat(buildDir); err == nil {
		t.Logf("published liburing %s build %s does not match its profile; building a private copy (remove the directory to republish)", version, buildDir)
	}

	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatalf("create liburing cache dir: %v", err)
	}
	staging, err := os.MkdirTemp(base, ".staging-")
	if err != nil {
		t.Fatalf("create liburing staging dir: %v", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(staging)
		}
	}()
	patchDir := filepath.Join(staging, "patches")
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
for p in /workspace/patches/*%[2]s.patch; do
  [ -e "$p" ] || continue
  v=$(basename "$p" .patch)
  cp "test/${v%%%[2]s}.c" "test/$v.c"
done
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
for p in /workspace/patches/*%[2]s.patch; do
  [ -e "$p" ] || continue
  v=$(basename "$p" .patch)
  set +e
  make -C test "$v.t" >>/workspace/build-test.log 2>&1
  echo "make -C test $v.t exit=$?" >>/workspace/build-test.log
  set -e
done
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
`, tarballURL, liburingVariantSuffix)

	code, stdout, stderr, err := runGuestQuiet(guestSpec{
		plat:      plat,
		image:     liburingGuestImage,
		argv:      []string{"/bin/sh", "-c", buildScript},
		workspace: staging,
		net:       gvx.NetModeNAT,
		timeout:   liburingBuildTimeout,
	}, sharedCacheDir(t))
	if err != nil || code != 0 {
		t.Fatalf("build liburing %s in guest failed (code=%d err=%v)\nstdout:\n%s\nstderr:\n%s",
			version, code, err, stdout, stderr)
	}
	tests, err := listLiburingBinaries(filepath.Join(staging, "bin"))
	if err != nil || len(tests) == 0 {
		t.Fatalf("list built liburing binaries in %s: count=%d err=%v", staging, len(tests), err)
	}
	if missing, extra := prof.buildMismatch(tests); len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("liburing %s build differs from its profile: missing %v, unlisted %v; build-test.log excerpt:\n%s",
			version, missing, extra, liburingBuildLog(staging))
	}
	if err := os.WriteFile(filepath.Join(staging, ".built"), []byte(stamp), 0o644); err != nil {
		t.Fatalf("write build stamp: %v", err)
	}
	dir, tests, private := publishLiburingBuild(staging, buildDir, stamp, prof, tests)
	if private {
		keep = true
		t.Cleanup(func() { _ = os.RemoveAll(staging) })
		t.Logf("could not publish liburing %s build to %s; using private build %s", version, buildDir, staging)
		return staging, tests
	}
	buildDir = dir
	t.Logf("built liburing %s (%s): %d test binaries in %s (%s)", version, hostArch(), len(tests), buildDir, strings.TrimSpace(stdout))
	return buildDir, tests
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

func runSingleLiburingTest(plat gvx.PlatformType, ociCache, workspaceDir, name string, limits gvx.IOUringLimits, timeout time.Duration) (exitCode int, timedOut bool, stdout, stderr string, dur time.Duration, err error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
		IOUring:             gvx.IOUringConfig{Enabled: true, Limits: limits},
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

	prof, err := loadLiburingProfile(liburingTestdata(), version, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load liburing %s profile: %v", version, err)
	}
	known := prof.known
	t.Logf("liburing %s: %d patches, expectations from %s, %d limit overrides",
		version, len(prof.patches), prof.knownPath, len(prof.limits))

	plat := autoPlatform()
	cacheDir, built := buildLiburingTests(t, plat, prof, liburingCacheDir(t, version))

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
		code, timedOut, stdout, stderr, dur, runErr := runSingleLiburingTest(plat, ociCache, cacheDir, name, prof.limits[name], prof.timeout(name))
		res := prof.classify(name, code, timedOut, runErr, stdout, stderr, dur)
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
			t.Logf("FAIL %s (exit %d, err=%v, %s) %s\n  stdout: %s\n  stderr: %s",
				name, code, runErr, dur.Round(time.Millisecond), res.reason, truncateOutput(stdout, 500), truncateOutput(stderr, 500))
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
		t.Errorf("UNEXPECTED FAIL %s (exit=%d err=%v) %s: stdout=%q stderr=%q",
			r.name, r.exitCode, r.err, r.reason, truncateOutput(r.stdout, 300), truncateOutput(r.stderr, 300))
	}
	for _, r := range sum.timeout {
		t.Errorf("TIMEOUT %s (%s err=%v): stdout=%q stderr=%q",
			r.name, r.duration.Round(time.Millisecond), r.err, truncateOutput(r.stdout, 300), truncateOutput(r.stderr, 300))
	}
	for _, r := range sum.stale {
		t.Errorf("STALE EXPECTED-FAIL %s (exit=%d): remove from %s (reason was: %s)",
			r.name, r.exitCode, prof.knownPath, r.reason)
	}
	for _, name := range sum.missingKnown {
		t.Errorf("STALE EXPECTED-FAIL %s: not present in liburing %s test binaries", name, version)
	}
}

// liburingProfileVersions returns every release with a patch set plus an
// unpatched release, so the tests cover both expectation files.
func liburingProfileVersions(t *testing.T) []string {
	t.Helper()
	entries, err := fs.ReadDir(liburingTestdata(), liburingPatchesDir)
	if err != nil {
		t.Fatalf("read patch sets: %v", err)
	}
	versions := []string{"2.5"}
	for _, e := range entries {
		if !e.IsDir() {
			t.Errorf("unexpected file %s in %s", e.Name(), liburingPatchesDir)
			continue
		}
		versions = append(versions, e.Name())
	}
	return versions
}

func TestLiburingKnownFailuresFileValid(t *testing.T) {
	for _, version := range liburingProfileVersions(t) {
		prof, err := loadLiburingProfile(liburingTestdata(), version, liburingLimitOverrides)
		if err != nil {
			t.Fatalf("load liburing %s profile: %v", version, err)
		}
		for name, reason := range prof.known {
			if strings.HasSuffix(name, ".t") {
				t.Errorf("%s: entry %q should omit the .t suffix", prof.knownPath, name)
			}
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s: entry %q has an empty reason", prof.knownPath, name)
			}
		}
	}
}

// TestLiburingPatchesValid verifies every patch of every patch set with
// validateLiburingPatch against the expectations of its own release.
func TestLiburingPatchesValid(t *testing.T) {
	for _, version := range liburingProfileVersions(t) {
		prof, err := loadLiburingProfile(liburingTestdata(), version, liburingLimitOverrides)
		if err != nil {
			t.Fatalf("load liburing %s profile: %v", version, err)
		}
		for _, p := range prof.patches {
			for _, err := range validateLiburingPatch(p, prof.known) {
				t.Errorf("%s: %v", version, err)
			}
		}
	}
}

// TestLiburingPatchesValidWithCRLF checks that a CRLF checkout of a patch
// loads as LF and that validation tolerates CR line endings.
func TestLiburingPatchesValidWithCRLF(t *testing.T) {
	src, err := loadLiburingProfile(liburingTestdata(), defaultLiburingVersion, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load liburing %s profile: %v", defaultLiburingVersion, err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, liburingPatchesDir, defaultLiburingVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	crlf := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) }
	knownData, err := fs.ReadFile(liburingTestdata(), src.knownPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, liburingPatchSetKnownFailures), crlf(knownData), 0o644); err != nil {
		t.Fatal(err)
	}
	testsData, err := fs.ReadFile(liburingTestdata(), path.Join(liburingPatchesDir, defaultLiburingVersion, liburingPatchSetTests))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, liburingPatchSetTests), crlf(testsData), 0o644); err != nil {
		t.Fatal(err)
	}
	unpatchedData, err := fs.ReadFile(liburingTestdata(), liburingKnownFailuresFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, liburingKnownFailuresFile), crlf(unpatchedData), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range src.patches {
		if err := os.WriteFile(filepath.Join(dir, p.name), crlf(p.data), 0o644); err != nil {
			t.Fatal(err)
		}
		if errs := validateLiburingPatch(liburingPatch{name: p.name, data: crlf(p.data)}, src.known); len(errs) > 0 {
			t.Errorf("validate CRLF %s: %v", p.name, errs)
		}
	}
	got, err := loadLiburingProfile(os.DirFS(root), defaultLiburingVersion, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load CRLF profile: %v", err)
	}
	if !slices.Equal(got.tests, src.tests) {
		t.Errorf("CRLF test list differs from the LF list")
	}
	if !maps.Equal(got.mustPass, src.mustPass) {
		t.Errorf("CRLF must-pass set %v differs from the LF set %v", got.mustPass, src.mustPass)
	}
	if len(got.patches) != len(src.patches) || len(got.known) != len(src.known) {
		t.Fatalf("CRLF profile has %d patches and %d entries, want %d and %d", len(got.patches), len(got.known), len(src.patches), len(src.known))
	}
	for i, p := range got.patches {
		if !bytes.Equal(p.data, src.patches[i].data) {
			t.Errorf("CRLF %s does not load as the LF patch", p.name)
		}
	}
	if liburingBuildStamp(defaultLiburingVersion, got.patches) != liburingBuildStamp(defaultLiburingVersion, src.patches) {
		t.Errorf("CRLF checkout changes the build stamp")
	}
}

// TestLiburingProfileSelection checks that only a release with a patch set
// uses its reduced expectations and limit overrides.
func TestLiburingProfileSelection(t *testing.T) {
	patched, err := loadLiburingProfile(liburingTestdata(), defaultLiburingVersion, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load %s: %v", defaultLiburingVersion, err)
	}
	unpatched, err := loadLiburingProfile(liburingTestdata(), "2.5", liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load 2.5: %v", err)
	}
	if len(patched.patches) == 0 || len(patched.limits) == 0 {
		t.Errorf("%s: %d patches and %d overrides, want both", defaultLiburingVersion, len(patched.patches), len(patched.limits))
	}
	if len(unpatched.patches) != 0 || len(unpatched.limits) != 0 {
		t.Errorf("2.5: %d patches and %d overrides, want none", len(unpatched.patches), len(unpatched.limits))
	}
	if patched.knownPath == unpatched.knownPath {
		t.Errorf("both releases use %s", patched.knownPath)
	}
	if got := patched.timeout("send-zerocopy-gvx-sub"); got != 180*time.Second {
		t.Errorf("%s send-zerocopy-gvx-sub timeout = %v, want 180s", defaultLiburingVersion, got)
	}
	for _, c := range []struct {
		prof liburingProfile
		name string
	}{{patched, "nop"}, {unpatched, "send-zerocopy"}, {unpatched, "nop"}} {
		if got := c.prof.timeout(c.name); got != liburingTestTimeout {
			t.Errorf("%s %s timeout = %v, want %v", c.prof.version, c.name, got, liburingTestTimeout)
		}
	}
	// Every test that a patch unmasks stays an expected failure of an
	// unpatched release.
	for _, p := range patched.patches {
		if p.variantBase() != "" {
			continue
		}
		if _, ok := unpatched.known[p.test()]; !ok {
			t.Errorf("unpatched expectations lack %s, which needs its patch to pass", p.test())
		}
	}
	if _, ok := unpatched.known["sq-poll-dup"]; !ok {
		t.Errorf("unpatched expectations lack sq-poll-dup, which needs its limit override to pass")
	}

	root := t.TempDir()
	dir := filepath.Join(root, liburingPatchesDir, "9.9")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiburingProfile(os.DirFS(root), "9.9", nil); err == nil {
		t.Errorf("empty patch set loaded without error")
	}
	if err := os.WriteFile(filepath.Join(dir, "link.patch"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiburingProfile(os.DirFS(root), "9.9", nil); err == nil {
		t.Errorf("patch set without %s loaded without error", liburingPatchSetKnownFailures)
	}
	overrides := map[string]map[string]gvx.IOUringLimits{"9.8": {"poll": {MaxInflight: 1}}}
	if err := os.WriteFile(filepath.Join(root, liburingKnownFailuresFile), []byte("poll reason\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiburingProfile(os.DirFS(root), "9.8", overrides); err == nil {
		t.Errorf("overrides without a patch set loaded without error")
	}
}

func TestLiburingPatchValidationRejects(t *testing.T) {
	known := map[string]string{"poll": "r", "iopoll": "r"}
	const refused = "Refused feature: IORING_SETUP_IOPOLL, Section 11.7.\nSkip paths: 1.\n\n"
	const variant = "Non-io_uring cause: z.\nSkip paths: 1.\n\n"
	diff := func(test string, marker bool) string {
		added := "+y\n"
		if marker {
			// Any indentation is valid.
			added = "+\t\t\t\tprintf(\"gvx-skip: y\\n\");\n"
		}
		return "--- a/test/" + test + ".c\n+++ b/test/" + test + ".c\n@@ -1 +1,2 @@\n x\n" + added
	}
	bad := []struct {
		why, name, data string
	}{
		{"header lacks the refused feature", "link.patch", "no cause\n\n" + diff("link", true)},
		{"diff edits another test", "link.patch", refused + diff("defer", true)},
		{"no gvx-skip marker", "link.patch", refused + diff("link", false)},
		{"fewer markers than skip paths", "defer.patch", strings.Replace(refused, "Skip paths: 1", "Skip paths: 2", 1) + diff("defer", true)},
		{"no skip path count", "link.patch", "Refused feature: IORING_SETUP_IOPOLL, Section 11.7.\n\n" + diff("link", true)},
		{"empty skip path count", "link.patch", "Refused feature: IORING_SETUP_IOPOLL, Section 11.7.\nSkip paths: \n\n" + diff("link", true)},
		{"zero skip paths", "link.patch", "Refused feature: IORING_SETUP_IOPOLL, Section 11.7.\nSkip paths: 0.\n\n" + diff("link", false)},
		{"patched test is an expected failure", "iopoll.patch", refused + diff("iopoll", true)},
		{"variant base is not an expected failure", "link-gvx-sub.patch", variant + diff("link-gvx-sub", true)},
		{"variant header lacks its cause", "poll-gvx-sub.patch", refused + diff("poll-gvx-sub", true)},
	}
	for _, c := range bad {
		if errs := validateLiburingPatch(liburingPatch{name: c.name, data: []byte(c.data)}, known); len(errs) == 0 {
			t.Errorf("%s: validation passed, want an error", c.why)
		}
	}
	good := []liburingPatch{
		{name: "link.patch", data: []byte(refused + diff("link", true))},
		{name: "poll-gvx-sub.patch", data: []byte(variant + diff("poll-gvx-sub", true))},
	}
	for _, p := range good {
		if errs := validateLiburingPatch(p, known); len(errs) > 0 {
			t.Errorf("%s: valid patch rejected: %v", p.name, errs)
		}
	}
}

// TestLiburingMustPassSkipIsUnexpected classifies runs through the real
// release profiles. A whole-program skip of a patched test, a variant, a
// limit-override test, or an unmasked expected failure must fail the gate;
// an ordinary upstream skip stays a skip.
func TestLiburingMustPassSkipIsUnexpected(t *testing.T) {
	prof, err := loadLiburingProfile(liburingTestdata(), defaultLiburingVersion, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load %s: %v", defaultLiburingVersion, err)
	}
	unpatched, err := loadLiburingProfile(liburingTestdata(), "2.5", liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load 2.5: %v", err)
	}
	wantMustPass := []string{
		"bind-listen", "connect-rep-gvx-sub", "cq-overflow", "defer", "link", "msg-ring",
		"msg-ring-overflow", "poll-gvx-sub", "read-before-exit", "rsrc_tags",
		"send-zerocopy-gvx-sub", "sq-poll-dup",
	}
	var got []string
	for name := range prof.mustPass {
		got = append(got, name)
	}
	slices.Sort(got)
	if !slices.Equal(got, wantMustPass) {
		t.Errorf("mustPass = %v, want %v", got, wantMustPass)
	}
	if len(unpatched.mustPass) != 0 {
		t.Errorf("unpatched mustPass = %v, want none", unpatched.mustPass)
	}

	run := func(p liburingProfile, name string, exit int) liburingOutcomeKind {
		return p.classify(name, exit, false, nil, "", "", time.Millisecond).kind
	}
	for _, name := range wantMustPass {
		if kind := run(prof, name, liburingExitSkip); kind != liburingUnexpectedFail {
			t.Errorf("%s exit 77: kind %d, want unexpected failure", name, kind)
		}
		if kind := run(prof, name, 0); kind != liburingPass {
			t.Errorf("%s exit 0: kind %d, want pass", name, kind)
		}
	}
	if r := prof.classify("connect-rep-gvx-sub", liburingExitSkip, false, nil, "", "", time.Millisecond); r.reason != liburingMustPassSkipReason {
		t.Errorf("must-pass skip reason = %q", r.reason)
	}
	// Ordinary upstream skips and expected failures keep their outcome.
	if kind := run(prof, "nop", liburingExitSkip); kind != liburingSkip {
		t.Errorf("nop exit 77: kind %d, want skip", kind)
	}
	if kind := run(prof, "iopoll", 1); kind != liburingExpectedFail {
		t.Errorf("iopoll exit 1: kind %d, want expected failure", kind)
	}
	if kind := run(unpatched, "nop", liburingExitSkip); kind != liburingSkip {
		t.Errorf("2.5 nop exit 77: kind %d, want skip", kind)
	}
	if kind := run(unpatched, "link", 1); kind != liburingExpectedFail {
		t.Errorf("2.5 link exit 1: kind %d, want expected failure", kind)
	}
}

// TestLiburingPublishBuild checks that publication never replaces a build
// another gate may use.
func TestLiburingPublishBuild(t *testing.T) {
	prof := liburingProfile{
		patches: []liburingPatch{{name: "link.patch"}},
		tests:   []string{"link", "nop"},
	}
	const stamp = "version=9.9 patches=x\n"
	makeBuild := func(t *testing.T, dir, stamp string, names ...string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(dir, "bin", n+".t"), []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, ".built"), []byte(stamp), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// An absent key is published by rename.
	base := t.TempDir()
	staging, key := filepath.Join(base, ".staging-a"), filepath.Join(base, "key")
	makeBuild(t, staging, stamp, "link", "nop")
	if dir, _, private := publishLiburingBuild(staging, key, stamp, prof, prof.tests); dir != key || private {
		t.Fatalf("absent key: dir=%s private=%v, want %s published", dir, private, key)
	}
	if _, ok := liburingPublishedBuild(key, stamp, prof); !ok {
		t.Fatalf("published build at %s does not validate", key)
	}

	// A matching build published first by another gate is reused.
	staging = filepath.Join(base, ".staging-b")
	makeBuild(t, staging, stamp, "link", "nop")
	if dir, _, private := publishLiburingBuild(staging, key, stamp, prof, prof.tests); dir != key || private {
		t.Errorf("matching key: dir=%s private=%v, want reuse of %s", dir, private, key)
	}

	// A stale build stays in place; this run uses its private tree.
	base = t.TempDir()
	staging, key = filepath.Join(base, ".staging-c"), filepath.Join(base, "key")
	makeBuild(t, key, "version=9.9 patches=old\n", "link")
	makeBuild(t, staging, stamp, "link", "nop")
	dir, _, private := publishLiburingBuild(staging, key, stamp, prof, prof.tests)
	if dir != staging || !private {
		t.Errorf("stale key: dir=%s private=%v, want private %s", dir, private, staging)
	}
	if got, err := os.ReadFile(filepath.Join(key, ".built")); err != nil || string(got) != "version=9.9 patches=old\n" {
		t.Errorf("stale key changed: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(staging, "bin", "nop.t")); err != nil {
		t.Errorf("private build missing: %v", err)
	}
}

func TestLiburingVersionValidation(t *testing.T) {
	for _, v := range []string{"2.9", "2.10", "2", "2.9.1"} {
		if !liburingVersionPattern.MatchString(v) {
			t.Errorf("version %q rejected", v)
		}
	}
	for _, v := range []string{"", "..", "../2.9", "2.9/..", "2.9/../../x", "/tmp", `2.9\x`, "v2.9", "2..9", "2.9 ", ".2", "2."} {
		if liburingVersionPattern.MatchString(v) {
			t.Errorf("version %q accepted", v)
		}
		if _, err := loadLiburingProfile(liburingTestdata(), v, liburingLimitOverrides); err == nil {
			t.Errorf("loadLiburingProfile(%q) succeeded", v)
		}
	}
}

func TestLiburingRequiredTests(t *testing.T) {
	prof := liburingProfile{
		patches: []liburingPatch{{name: "link.patch"}, {name: "poll-gvx-sub.patch"}},
		known:   map[string]string{"iopoll": "r", "poll": "r"},
		limits:  map[string]gvx.IOUringLimits{"sq-poll-dup": {MaxSQPollRings: 8}},
	}
	want := []string{"iopoll", "link", "poll", "poll-gvx-sub", "sq-poll-dup"}
	if got := prof.namedTests(); !slices.Equal(got, want) {
		t.Errorf("namedTests = %v, want %v", got, want)
	}
	unpatched := liburingProfile{known: map[string]string{"iopoll": "r"}}
	if got := unpatched.namedTests(); len(got) != 0 {
		t.Errorf("unpatched namedTests = %v, want none", got)
	}
	// A patched test that failed to compile leaves its binary out.
	built := []string{"iopoll", "poll", "poll-gvx-sub", "sq-poll-dup", "nop"}
	if missing, _ := prof.buildMismatch(built); !slices.Equal(missing, []string{"link"}) {
		t.Errorf("buildMismatch missing = %v, want [link]", missing)
	}
	if missing, extra := prof.buildMismatch(append(built, "link")); len(missing) != 0 || len(extra) != 0 {
		t.Errorf("buildMismatch = %v %v, want none", missing, extra)
	}
}

// TestLiburingWithheldBinaries simulates a stamped 2.9 build from which all
// binaries except the seven expected failures and nop were withheld. The
// gate must reject it rather than report an eight-test pass.
func TestLiburingWithheldBinaries(t *testing.T) {
	prof, err := loadLiburingProfile(liburingTestdata(), defaultLiburingVersion, liburingLimitOverrides)
	if err != nil {
		t.Fatalf("load %s: %v", defaultLiburingVersion, err)
	}
	if len(prof.tests) != 203 {
		t.Fatalf("%s lists %d tests, want 203 (200 upstream plus 3 variants)", liburingPatchSetTests, len(prof.tests))
	}
	built := []string{"nop"}
	for name := range prof.known {
		built = append(built, name)
	}
	missing, extra := prof.buildMismatch(built)
	if len(missing) != len(prof.tests)-len(built) || len(extra) != 0 {
		t.Fatalf("buildMismatch = %d missing, %v unlisted; want %d missing", len(missing), extra, len(prof.tests)-len(built))
	}
	for _, name := range prof.namedTests() {
		if _, isKnown := prof.known[name]; !isKnown && !slices.Contains(missing, name) {
			t.Errorf("withheld named test %s not reported missing", name)
		}
	}
	if _, extra := prof.buildMismatch(append(slices.Clone(prof.tests), "surprise")); !slices.Equal(extra, []string{"surprise"}) {
		t.Errorf("unlisted binary = %v, want [surprise]", extra)
	}

	root := t.TempDir()
	dir := filepath.Join(root, liburingPatchesDir, defaultLiburingVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range prof.patches {
		if err := os.WriteFile(filepath.Join(dir, p.name), p.data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	knownData, err := fs.ReadFile(liburingTestdata(), prof.knownPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, liburingPatchSetKnownFailures), knownData, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiburingProfile(os.DirFS(root), defaultLiburingVersion, liburingLimitOverrides); err == nil {
		t.Errorf("patch set without %s loaded without error", liburingPatchSetTests)
	}
	if err := os.WriteFile(filepath.Join(dir, liburingPatchSetTests), []byte("nop\nlink\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLiburingProfile(os.DirFS(root), defaultLiburingVersion, liburingLimitOverrides); err == nil {
		t.Errorf("test list without the named tests loaded without error")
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
		classifyLiburingResult("nop", 0, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("skip-case", liburingExitSkip, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("iopoll", 1, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("napi", 0, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("broken", 1, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("hung", 0, true, context.DeadlineExceeded, "", "", liburingTestTimeout, known, nil),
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
		classifyLiburingResult("nop", 0, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("skip-case", liburingExitSkip, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("iopoll", 1, false, nil, "", "", time.Millisecond, known, nil),
		classifyLiburingResult("napi", 1, false, nil, "", "", time.Millisecond, known, nil),
	}
	passSum := summarizeLiburingResults(passingResults, known, true)
	if passSum.failed() {
		t.Errorf("passSum.failed() = true, want false: %+v", passSum)
	}
}
