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
	"regexp"
	"slices"
	"strings"
	"time"
)

type liburingOutcome uint8

const (
	liburingPass liburingOutcome = iota
	liburingSkip
	liburingExpectedFail
	liburingUnexpected
)

// liburingEnd names how a test program ended.
type liburingEnd string

const (
	liburingEndPass liburingEnd = "pass"
	liburingEndFail liburingEnd = "failure"
	liburingEndHang liburingEnd = "hang"
	liburingEndSkip liburingEnd = "skip"
)

const liburingStartMarker = "gvx-liburing-started"

// liburingRun is the raw outcome of one test program in its own sandbox.
type liburingRun struct {
	name     string
	exitCode int
	timedOut bool  // The sandbox run reached its deadline.
	started  bool  // The guest launcher observed exec of the test binary.
	err      error // Sandbox failure; a nonzero guest exit is not an error.
	stdout   string
	stderr   string
	duration time.Duration
}

// captureOutput removes the launcher's start marker from the test's output.
func (r *liburingRun) captureOutput(stdout, stderr string) {
	r.stdout, r.stderr = stdout, stderr
	if before, after, ok := strings.Cut(stderr, "\n"+liburingStartMarker+"\n"); ok {
		r.started = true
		r.stderr = before + after
	}
}

// end returns how the program ended.
func (r liburingRun) end() liburingEnd {
	switch {
	case r.timedOut:
		return liburingEndHang
	case r.exitCode == liburingExitSkip:
		return liburingEndSkip
	case r.exitCode != 0:
		return liburingEndFail
	}
	return liburingEndPass
}

// outputLines returns the nonempty lines of stdout and stderr.
func (r liburingRun) outputLines() []string {
	var lines []string
	for line := range strings.SplitSeq(r.stdout+"\n"+r.stderr, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// liburingResult is a run classified against the release profile.
type liburingResult struct {
	liburingRun
	outcome liburingOutcome
	reason  string // Why the outcome is not a pass.
}

// classify compares one run with the profile. Every outcome that the profile
// does not list is unexpected, including a listed one that no longer occurs.
func (p liburingProfile) classify(run liburingRun) liburingResult {
	outcome, reason := p.judge(run)
	return liburingResult{liburingRun: run, outcome: outcome, reason: reason}
}

func (p liburingProfile) judge(run liburingRun) (liburingOutcome, string) {
	if run.err != nil {
		return liburingUnexpected, fmt.Sprintf("the sandbox failed, so the exit code proves nothing: %v", run.err)
	}
	observed := run.end()
	exp, listed := p.expect[run.name]
	if observed == liburingEndHang && exp.end == liburingEndHang && !run.started {
		return liburingUnexpected, "the sandbox reached its deadline without evidence that the test started"
	}
	switch {
	case !listed && observed == liburingEndPass:
		return p.judgePass(run)
	case !listed:
		return liburingUnexpected, fmt.Sprintf("unlisted %s", observed)
	case observed != exp.end:
		return liburingUnexpected, fmt.Sprintf("stale expectation: want a %s, but the program ends with a %s", exp.end, observed)
	case observed == liburingEndSkip:
		return liburingSkip, exp.reason
	case observed == liburingEndFail && !exp.matchesFailure(run):
		return liburingUnexpected, fmt.Sprintf("different failure: the expectation is exit %d with %q", exp.exitCode, exp.output)
	}
	return liburingExpectedFail, exp.reason
}

// matchesFailure reports whether run shows the pinned exit code and output.
func (e liburingExpectation) matchesFailure(run liburingRun) bool {
	return run.exitCode == e.exitCode && strings.Contains(run.stdout+run.stderr, e.output)
}

// judgePass checks the output of a program that exits 0. A program can exit
// 0 although it left something out, so each output line needs a note in the
// profile or a marker in the patch of the program. Each note and each marker
// must also occur, so a stale one is unexpected.
func (p liburingProfile) judgePass(run liburingRun) (liburingOutcome, string) {
	var markers []string
	if pa, ok := p.patch(run.name); ok {
		markers = pa.markers()
	}
	notes := p.notes[run.name]
	lines := run.outputLines()
	for _, line := range lines {
		noted := slices.ContainsFunc(notes, func(note string) bool { return strings.Contains(line, note) })
		if !noted && !slices.Contains(markers, line) {
			return liburingUnexpected, fmt.Sprintf("the program passes, but no note lists its output %q", line)
		}
	}
	for _, marker := range markers {
		if !slices.Contains(lines, marker) {
			return liburingUnexpected, fmt.Sprintf("stale patch: the program does not print %q", marker)
		}
	}
	for _, note := range notes {
		if !slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, note) }) {
			return liburingUnexpected, fmt.Sprintf("stale note: the program does not print %q", note)
		}
	}
	return liburingPass, ""
}

var liburingTestNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

// parseLiburingTestFilter parses a comma-separated GVX_E2E_LIBURING_TESTS
// value. It accepts "nop" and "nop.t"; a blank value selects all tests.
func parseLiburingTestFilter(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var names []string
	for part := range strings.SplitSeq(raw, ",") {
		name := strings.TrimSuffix(strings.TrimSpace(part), ".t")
		if !liburingTestNamePattern.MatchString(name) {
			return nil, fmt.Errorf("GVX_E2E_LIBURING_TESTS has an invalid test name %q", strings.TrimSpace(part))
		}
		names = append(names, name)
	}
	return names, nil
}

func validateLiburingTestFilter(available, filter []string) error {
	if unknown := missingLiburingTests(available, filter); len(unknown) > 0 {
		return fmt.Errorf("GVX_E2E_LIBURING_TESTS names tests that this release does not build: %v", unknown)
	}
	return nil
}

// selectLiburingTests returns the built tests that filter names, or every
// built test for an empty filter.
func selectLiburingTests(built, filter []string) ([]string, error) {
	if len(filter) == 0 {
		return built, nil
	}
	if err := validateLiburingTestFilter(built, filter); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(built), func(name string) bool { return !slices.Contains(filter, name) }), nil
}
