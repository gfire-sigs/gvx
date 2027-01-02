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
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
)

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

// liburingMarkerPattern matches an added line that prints a skip marker.
var liburingMarkerPattern = regexp.MustCompile(`(?m)^\+\s*printf\("(` + liburingSkipMarker + ` [^"\\%]+)\\n"\);$`)

// markers returns the skip lines that the patched test prints.
func (p liburingPatch) markers() []string {
	var lines []string
	for _, m := range liburingMarkerPattern.FindAllSubmatch(p.data, -1) {
		lines = append(lines, string(m[1]))
	}
	return lines
}

// loadLiburingPatches reads <version>/*.patch of fsys in name order. It
// converts CRLF line endings to LF, so a Windows checkout stages the same
// bytes.
func loadLiburingPatches(fsys fs.FS, version string) ([]liburingPatch, error) {
	names, err := fs.Glob(fsys, path.Join(version, "*.patch"))
	if err != nil {
		return nil, err
	}
	var patches []liburingPatch
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		patches = append(patches, liburingPatch{name: path.Base(name), data: data})
	}
	return patches, nil
}

// liburingUpstreamFixPattern matches the header line of a backport.
var liburingUpstreamFixPattern = regexp.MustCompile(`(?m)^Upstream fix: liburing commit [0-9a-f]{40}$`)

// validateLiburingPatch verifies that p names its cause and the license in the
// header and edits only its own test source. Every patched test must pass.
// Four kinds exist:
//
//   - A refused-feature patch names a Section 11.7 row.
//   - A variant names a non-io_uring cause, and its base must be an expected
//     failure.
//   - A backport names the liburing commit that corrected the test. It skips
//     nothing.
//   - A visible-skip patch only turns a "return T_EXIT_PASS;" behind a silent
//     skip into "return T_EXIT_SKIP;", so that skip fails the gate.
//
// The header of the first two kinds declares "Skip paths: N", and the patch
// must add exactly N lines that print a literal skip marker. The validator
// cannot prove that each marker sits on its own skip path; review confirms
// that.
func validateLiburingPatch(p liburingPatch, expect map[string]liburingExpectation) []error {
	text := string(p.data)
	hunks := strings.Index(text, "\n--- ")
	if hunks < 0 {
		return []error{fmt.Errorf("%s: no unified diff", p.name)}
	}
	header, diff := text[:hunks], text[hunks+1:]
	var errs []error
	if !strings.Contains(header, "\nSPDX-License-Identifier: MIT\n") || !strings.Contains(header, "\nCopyright ") {
		errs = append(errs, fmt.Errorf("%s: header must name the copyright and the MIT license of liburing", p.name))
	}
	errs = append(errs, validateLiburingPatchDiff(p, diff)...)

	needsSkipPaths := false
	switch base := p.variantBase(); {
	case base != "":
		needsSkipPaths = true
		if !strings.Contains(header, "Non-io_uring cause:") {
			errs = append(errs, fmt.Errorf("%s: variant header must name its non-io_uring cause", p.name))
		}
		if exp, ok := expect[base]; !ok || exp.end != liburingEndFail {
			errs = append(errs, fmt.Errorf("%s: base test %s is not an expected failure", p.name, base))
		}
	case liburingUpstreamFixPattern.MatchString(header):
	case strings.Contains(header, "\nSilent skip:"):
		errs = append(errs, validateLiburingVisibleSkip(p, diff)...)
	case strings.Contains(header, "Refused feature:") && strings.Contains(header, "Section 11.7"):
		needsSkipPaths = true
	default:
		errs = append(errs, fmt.Errorf("%s: header must name the refused feature and its Section 11.7 row, the upstream fix, or the silent skip", p.name))
	}

	if err := validateLiburingSkipPaths(p, header, needsSkipPaths); err != nil {
		errs = append(errs, err)
	}
	return errs
}

func validateLiburingSkipPaths(p liburingPatch, header string, required bool) error {
	count, declared := liburingPatchSkipPaths(header)
	markers := len(p.markers())
	switch {
	case !required && (declared || markers != 0):
		return fmt.Errorf("%s: this patch may not declare skip paths or add %q lines", p.name, liburingSkipMarker)
	case required && count == 0:
		return fmt.Errorf("%s: header must declare \"Skip paths: N\" with N > 0", p.name)
	case markers != count:
		return fmt.Errorf("%s: adds %d %q lines, header declares %d skip paths", p.name, markers, liburingSkipMarker, count)
	}
	return nil
}

// validateLiburingVisibleSkip verifies that diff changes nothing except the
// exit code of silent skips.
func validateLiburingVisibleSkip(p liburingPatch, diff string) []error {
	var removed, added int
	for line := range strings.SplitSeq(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "--- "), strings.HasPrefix(line, "+++ "):
		case strings.HasPrefix(line, "-") && strings.TrimSpace(line[1:]) == "return T_EXIT_PASS;":
			removed++
		case strings.HasPrefix(line, "+") && strings.TrimSpace(line[1:]) == "return T_EXIT_SKIP;":
			added++
		case strings.HasPrefix(line, "-"), strings.HasPrefix(line, "+"):
			return []error{fmt.Errorf("%s: a visible-skip patch cannot change %q", p.name, line)}
		}
	}
	if added == 0 || added != removed {
		return []error{fmt.Errorf("%s: a visible-skip patch must turn T_EXIT_PASS into T_EXIT_SKIP, not %d into %d", p.name, removed, added)}
	}
	return nil
}

// liburingPatchSkipPaths returns the positive N of a "Skip paths: N" header
// line, or 0 if none is valid, and reports whether any such line exists.
func liburingPatchSkipPaths(header string) (count int, declared bool) {
	for line := range strings.SplitSeq(header, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Skip paths:")
		if !ok {
			continue
		}
		declared = true
		value, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
		if n, err := strconv.Atoi(strings.TrimSuffix(value, ".")); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, declared
}

// validateLiburingPatchDiff verifies that diff edits only the source of the
// patched test.
func validateLiburingPatchDiff(p liburingPatch, diff string) []error {
	var errs []error
	source := "--- a/test/" + p.test() + ".c"
	target := "+++ b/test/" + p.test() + ".c"
	for line := range strings.SplitSeq(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "--- ") && line != source:
			errs = append(errs, fmt.Errorf("%s: diff source %q, want %q", p.name, line, source))
		case strings.HasPrefix(line, "+++ ") && line != target:
			errs = append(errs, fmt.Errorf("%s: diff target %q, want %q", p.name, line, target))
		}
	}
	return errs
}
