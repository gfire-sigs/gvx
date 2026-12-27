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
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

// liburingLimitOverrides raises sandbox limits for programs that exceed a
// documented gvx policy limit without a refused feature.
//
// sq-poll-dup: the test creates three groups of four SQPOLL rings in a row,
// and test(fd, 0, 0) leaks one of them. gvx runs one goroutine per ring and
// caps them with Limits.MaxSQPollRings (default 4, Section 7). A closed ring
// returns its slot only after its goroutine exits, so rings of an earlier
// group can still hold slots. A limit of 12 covers every ring of the test.
// Linux shares one SQPOLL thread through IORING_SETUP_ATTACH_WQ.
//
// poll: test_self_poll keeps 32 * 2048 POLL_ADD requests on the ring's own
// descriptor pending and then submits a NOP. The 65,537th request exceeds
// Limits.MaxInflight (default 65,536, Section 10.3), while Linux bounds
// pending requests only by memory.
var liburingLimitOverrides = map[string]gvx.IOUringLimits{
	"poll":        {MaxInflight: 131072},
	"sq-poll-dup": {MaxSQPollRings: 12},
}

// Patterns of a release selector, checked before it reaches a cache path or
// the archive URL, and of an archive digest.
var (
	liburingVersionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	liburingDigestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// liburingProfile holds what the gate knows about one liburing release. A
// test program without an entry in expect must exit 0.
type liburingProfile struct {
	version string
	sha256  string // Digest of the source archive.
	patches []liburingPatch
	expect  map[string]liburingExpectation
	notes   map[string][]string // Output that a passing test must print.
	tests   []string            // Exact set of binaries, sorted; nil when unlisted.
}

// liburingExpectation is the pinned outcome of a program that does not pass.
type liburingExpectation struct {
	end      liburingEnd
	exitCode int    // For liburingEndFail.
	output   string // Substring of stdout or stderr, for liburingEndFail.
	reason   string
}

// timeout returns the run timeout of name.
func (p liburingProfile) timeout(name string) time.Duration {
	if p.expect[name].end == liburingEndHang {
		return liburingHangTimeout
	}
	return liburingTestTimeout
}

// patch returns the patch that builds name, or false.
func (p liburingProfile) patch(name string) (liburingPatch, bool) {
	i := slices.IndexFunc(p.patches, func(pa liburingPatch) bool { return pa.test() == name })
	if i < 0 {
		return liburingPatch{}, false
	}
	return p.patches[i], true
}

// loadLiburingProfile reads the profile of version from fsys for a host
// architecture. A release without a profile directory needs its archive
// digest in unlistedSHA256. It then runs without expectations, so every
// program must exit 0.
func loadLiburingProfile(fsys fs.FS, version, arch, unlistedSHA256 string) (liburingProfile, error) {
	prof := liburingProfile{version: version}
	if !liburingVersionPattern.MatchString(version) {
		return prof, fmt.Errorf("liburing release %q is not a dotted decimal version such as 2.9", version)
	}
	archive, err := fs.ReadFile(fsys, path.Join(version, "archive.sha256"))
	switch {
	case errors.Is(err, fs.ErrNotExist) && unlistedSHA256 == "":
		return prof, fmt.Errorf("liburing %s has no profile in e2e/testdata/liburing; set GVX_E2E_LIBURING_SHA256 to its archive digest to run it without expectations", version)
	case errors.Is(err, fs.ErrNotExist):
		prof.sha256 = unlistedSHA256
	case err != nil:
		return prof, err
	case unlistedSHA256 != "":
		return prof, fmt.Errorf("GVX_E2E_LIBURING_SHA256 is only for a release without a profile, and liburing %s has one", version)
	default:
		prof.sha256, _, _ = strings.Cut(strings.TrimSpace(string(archive)), " ")
	}
	if !liburingDigestPattern.MatchString(prof.sha256) {
		return prof, fmt.Errorf("liburing %s: archive digest %q is not a lowercase SHA-256", version, prof.sha256)
	}
	if unlistedSHA256 != "" {
		return prof, nil
	}
	if prof.patches, err = loadLiburingPatches(fsys, version); err != nil {
		return prof, err
	}
	if prof.tests, err = loadLiburingTestList(fsys, path.Join(version, "tests.txt")); err != nil {
		return prof, err
	}
	if err := prof.loadExpectations(fsys, path.Join(version, "expectations.txt"), arch); err != nil {
		return prof, err
	}
	return prof, prof.validate()
}

// validate verifies that each patched and each overridden test is built and
// must pass.
func (p liburingProfile) validate() error {
	names := make([]string, 0, len(p.patches)+len(liburingLimitOverrides))
	for _, pa := range p.patches {
		names = append(names, pa.test())
	}
	for name := range liburingLimitOverrides {
		names = append(names, name)
	}
	slices.Sort(names)
	if missing := missingLiburingTests(p.tests, names); len(missing) > 0 {
		return fmt.Errorf("liburing %s: tests.txt lacks %v", p.version, missing)
	}
	for _, name := range names {
		if _, ok := p.expect[name]; ok {
			return fmt.Errorf("liburing %s: %s has a patch or an override, so it must pass", p.version, name)
		}
	}
	return nil
}

// loadLiburingTestList reads one test name per non-comment line.
func loadLiburingTestList(fsys fs.FS, name string) ([]string, error) {
	lines, err := readLiburingLines(fsys, name)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(lines))
	for _, l := range lines {
		names = append(names, l.text)
	}
	slices.Sort(names)
	if len(names) == 0 || len(slices.Compact(slices.Clone(names))) != len(names) {
		return nil, fmt.Errorf("%s: empty list or duplicate names", name)
	}
	return names, nil
}

type liburingLine struct {
	number int
	text   string
}

// readLiburingLines returns the lines of name without comments, blank lines,
// and surrounding space such as a CR.
func readLiburingLines(fsys fs.FS, name string) ([]liburingLine, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var lines []liburingLine
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		if text := strings.TrimSpace(sc.Text()); text != "" && !strings.HasPrefix(text, "#") {
			lines = append(lines, liburingLine{number: n, text: text})
		}
	}
	return lines, sc.Err()
}

// loadExpectations parses an expectation file. Each line has one form:
//
//	fail <test> <exit code> "<output>" <reason>
//	hang <test> <reason>
//	skip <test> <reason>
//	note <test> "<output>" <reason>
//
// A test name can end in "@<arch>" to apply only to that host architecture.
func (p *liburingProfile) loadExpectations(fsys fs.FS, name, arch string) error {
	lines, err := readLiburingLines(fsys, name)
	if err != nil {
		return err
	}
	p.expect = make(map[string]liburingExpectation)
	p.notes = make(map[string][]string)
	for _, l := range lines {
		if err := p.addExpectation(l.text, arch); err != nil {
			return fmt.Errorf("%s:%d: %w", name, l.number, err)
		}
	}
	return nil
}

func (p *liburingProfile) addExpectation(line, arch string) error {
	verb, rest, _ := strings.Cut(line, " ")
	target, rest, _ := strings.Cut(strings.TrimSpace(rest), " ")
	name, onlyArch, _ := strings.Cut(target, "@")
	if !slices.Contains(p.tests, name) {
		return fmt.Errorf("%q is not in tests.txt", name)
	}
	exp := liburingExpectation{reason: strings.TrimSpace(rest)}
	var err error
	switch verb {
	case "fail":
		exp.end = liburingEndFail
		code, output, _ := strings.Cut(exp.reason, " ")
		if exp.exitCode, err = strconv.Atoi(code); err != nil || exp.exitCode == 0 || exp.exitCode == liburingExitSkip {
			return fmt.Errorf("fail needs an exit code other than 0 and %d, not %q", liburingExitSkip, code)
		}
		exp.output, exp.reason, err = cutLiburingQuoted(output)
	case "note":
		exp.output, exp.reason, err = cutLiburingQuoted(exp.reason)
	case "hang":
		exp.end = liburingEndHang
	case "skip":
		exp.end = liburingEndSkip
	default:
		return fmt.Errorf("unknown form %q", verb)
	}
	if err != nil {
		return err
	}
	if exp.reason == "" {
		return errors.New("missing reason")
	}
	if onlyArch != "" && onlyArch != arch {
		return nil
	}
	if verb == "note" {
		p.notes[name] = append(p.notes[name], exp.output)
		return nil
	}
	if _, dup := p.expect[name]; dup {
		return fmt.Errorf("second expectation for %s", name)
	}
	p.expect[name] = exp
	return nil
}

// cutLiburingQuoted splits a Go string literal from the text behind it.
func cutLiburingQuoted(s string) (quoted, rest string, err error) {
	prefix, err := strconv.QuotedPrefix(s)
	if err != nil {
		return "", "", fmt.Errorf("want a quoted output, not %q", s)
	}
	quoted, err = strconv.Unquote(prefix)
	if err == nil && strings.TrimSpace(quoted) == "" {
		err = errors.New("empty output")
	}
	return quoted, strings.TrimSpace(s[len(prefix):]), err
}

// buildMismatch compares the built binaries with the test list. A missing
// binary would otherwise drop a test from the gate without a failure.
func (p liburingProfile) buildMismatch(built []string) (missing, extra []string) {
	if p.tests == nil {
		return nil, nil
	}
	return missingLiburingTests(built, p.tests), missingLiburingTests(p.tests, built)
}

// missingLiburingTests returns the names in required that built lacks.
func missingLiburingTests(built, required []string) []string {
	return slices.DeleteFunc(slices.Clone(required), func(name string) bool { return slices.Contains(built, name) })
}
