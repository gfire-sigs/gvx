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

package main

import (
	"path/filepath"
	"testing"
)

func TestProtectMaskExcludesUpstreamIncludesOwned(t *testing.T) {
	mask, err := loadProtectMask("../upstream/file_mask.txt")
	if err != nil {
		t.Fatalf("loadProtectMask: %v", err)
	}

	cases := []struct {
		path string
		want bool
	}{
		{"pkg/sentry/iouring/ring.go", true},
		{"pkg/sentry/mm/pinned_xplat.go", true},
		{"pkg/sync/mutex_darwin.go", true},
		{"pkg/errors/linuxerr/errno_xplat.go", true},
		{"tools/upstream/boundaries.go", true},
		{"tools/difflint/main.go", true},
		{"scripts/linux16k/init.go", true},
		// Tier 3 upstream gVisor files must NEVER be treated as owned.
		{"pkg/sentry/kernel/task.go", false},
		{"pkg/sentry/socket/control/control.go", false},
		{"pkg/sentry/fsimpl/eventfd/eventfd.go", false},
		{"pkg/sentry/mm/mm.go", false},
	}
	for _, tc := range cases {
		if got := mask.isProtected(tc.path); got != tc.want {
			t.Errorf("isProtected(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestParseAddedLinesIgnoresHunkBodySpoof(t *testing.T) {
	diff := `diff --git a/pkg/sentry/iouring/sample.go b/pkg/sentry/iouring/sample.go
--- a/pkg/sentry/iouring/sample.go
+++ b/pkg/sentry/iouring/sample.go
@@ -5,0 +6,2 @@
+++ b/pkg/sentry/iouring/spoof.go
+	_ = 1
`
	added := parseAddedLines(diff)
	if _, spoofed := added["pkg/sentry/iouring/spoof.go"]; spoofed {
		t.Fatalf("hunk body spoof hijacked curFile: %+v", added)
	}
	lines := added["pkg/sentry/iouring/sample.go"]
	if !lines[6] || !lines[7] || lines[8] {
		t.Fatalf("unexpected added lines: %+v", lines)
	}
}

func TestSignatureEditNotClassifiedAsNewlyAddedFunc(t *testing.T) {
	baseSrc := []byte(`package iouring

func existing(x int) int {
	if x > 0 {
		return x
	}
	return 0
}
`)
	newSrc := []byte(`package iouring

func existing(x, y int) int {
	if x > 0 {
		return x + y
	}
	return 0
}

func brandNew(z int) int {
	return z * 2
}
`)
	addedLines := map[int]bool{
		3:  true, // edited signature line of pre-existing func
		5:  true, // edited body line of pre-existing func
		10: true, // newly added func
		11: true,
		12: true,
	}
	funcLines := computeAddedGoFuncLines("pkg/sentry/iouring/sample.go", baseSrc, newSrc, addedLines)
	if funcLines[3] || funcLines[5] {
		t.Fatalf("signature edit on pre-existing func was misclassified as newly added: %+v", funcLines)
	}
	if !funcLines[10] || !funcLines[12] {
		t.Fatalf("newly added func lines missing from addedFuncLines: %+v", funcLines)
	}
}

func TestParseNulNameStatusAndAbsPathNormalization(t *testing.T) {
	raw := []byte("A\x00pkg/sentry/iouring/new file.go\x00M\x00pkg/sentry/iouring/ring.go\x00")
	entries := parseNulNameStatus(raw)
	if len(entries) != 2 || entries[0].status != "A" || entries[0].path != "pkg/sentry/iouring/new file.go" {
		t.Fatalf("parseNulNameStatus = %+v", entries)
	}

	cwd := t.TempDir()
	abs := filepath.Join(cwd, "pkg", "sentry", "iouring", "ring.go")
	if got := normalizeRelPath(cwd, abs); got != "pkg/sentry/iouring/ring.go" {
		t.Fatalf("normalizeRelPath(%q) = %q, want pkg/sentry/iouring/ring.go", abs, got)
	}
	slashAbs := filepath.ToSlash(abs)
	if got := normalizeRelPath(cwd, slashAbs); got != "pkg/sentry/iouring/ring.go" {
		t.Fatalf("normalizeRelPath(%q) = %q, want pkg/sentry/iouring/ring.go", slashAbs, got)
	}
}

func TestKeepGGAndSlopFindingScoping(t *testing.T) {
	cwd := t.TempDir()
	scopes := map[string]*fileScope{
		"pkg/sentry/iouring/existing.go": {
			relPath:        "pkg/sentry/iouring/existing.go",
			isNew:          false,
			addedLines:     map[int]bool{10: true, 25: true, 26: true},
			addedFuncLines: map[int]bool{25: true, 26: true, 27: true},
		},
		"pkg/sentry/iouring/newfile.go": {
			relPath: "pkg/sentry/iouring/newfile.go",
			isNew:   true,
		},
	}

	// Upstream file not in scopes -> suppressed.
	if keepGGFinding(cwd, ggFinding{Rule: "staticcheck", Path: "pkg/sentry/kernel/task.go", Line: 10}, scopes) {
		t.Fatal("upstream file finding was not suppressed")
	}
	// Complexity on pre-existing modified function (line 10) -> suppressed.
	if keepGGFinding(cwd, ggFinding{Rule: "complexity", Path: "pkg/sentry/iouring/existing.go", Line: 10}, scopes) {
		t.Fatal("complexity on pre-existing function was not suppressed")
	}
	// Line-level finding on added line 10 inside pre-existing function -> kept.
	if !keepGGFinding(cwd, ggFinding{Rule: "timeafter", Path: filepath.Join(cwd, "pkg/sentry/iouring/existing.go"), Line: 10}, scopes) {
		t.Fatal("line-level finding on added line was unexpectedly suppressed")
	}
	// Complexity on newly added function (line 25) -> kept.
	if !keepGGFinding(cwd, ggFinding{Rule: "complexity", Path: "pkg/sentry/iouring/existing.go", Line: 25}, scopes) {
		t.Fatal("complexity on newly added function was unexpectedly suppressed")
	}
	// New file -> kept.
	if !keepGGFinding(cwd, ggFinding{Rule: "complexity", Path: "pkg/sentry/iouring/newfile.go", Line: 1}, scopes) {
		t.Fatal("finding in newly added file was unexpectedly suppressed")
	}

	// sloplint severity & scoping checks.
	majorRank := severityRank("major")
	if keepSlopFinding(cwd, slopFinding{Rule: "complexity/cognitive-depth", Severity: "minor", Path: "pkg/sentry/iouring/existing.go", Line: 25}, scopes, majorRank) {
		t.Fatal("minor sloplint finding was not suppressed below major")
	}
	if keepSlopFinding(cwd, slopFinding{Rule: "complexity/cognitive-depth", Severity: "major", Path: "pkg/sentry/iouring/existing.go", Line: 10}, scopes, majorRank) {
		t.Fatal("major complexity sloplint finding on pre-existing function was not suppressed")
	}
	if !keepSlopFinding(cwd, slopFinding{Rule: "complexity/cognitive-depth", Severity: "major", Path: "pkg/sentry/iouring/existing.go", Line: 25}, scopes, majorRank) {
		t.Fatal("major complexity sloplint finding on newly added function was unexpectedly suppressed")
	}
	if keepSlopFinding(cwd, slopFinding{Rule: "agent/file-size", Severity: "major", Path: "pkg/sentry/iouring/existing.go", Line: 1}, scopes, majorRank) {
		t.Fatal("file-size sloplint finding on pre-existing file was not suppressed")
	}
	if !keepSlopFinding(cwd, slopFinding{Rule: "agent/file-size", Severity: "major", Path: "pkg/sentry/iouring/newfile.go", Line: 1}, scopes, majorRank) {
		t.Fatal("file-size sloplint finding on newly added file was unexpectedly suppressed")
	}
}
