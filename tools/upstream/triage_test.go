package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func setupTriageFixture(t *testing.T, oldFiles, newFiles map[string]string, localOverrides map[string]string, allowlist string) (root, cacheDir, oldSHA, newSHA string) {
	t.Helper()
	oldSHA = strings.Repeat("1", 40)
	newSHA = strings.Repeat("2", 40)
	cacheDir = t.TempDir()
	writeCachedArchiveSHA(t, cacheDir, oldSHA, oldFiles)
	writeCachedArchiveSHA(t, cacheDir, newSHA, newFiles)

	root = t.TempDir()
	maskText := "EXCLUDE **/BUILD\nPROTECT **/*_xplat*\nINCLUDE go.mod\nINCLUDE go.sum\nINCLUDE pkg/**\nINCLUDE runsc/**\n"
	mask, err := ParseFileMaskReader(strings.NewReader(maskText))
	if err != nil {
		t.Fatalf("ParseFileMaskReader: %v", err)
	}
	patches, err := ParsePatchSet(strings.NewReader(allowlist))
	if err != nil {
		t.Fatalf("ParsePatchSet: %v", err)
	}
	if _, err := ExtractMasked(&UpstreamTree{SHA: oldSHA, Files: toBytesMap(oldFiles)}, root, mask); err != nil {
		t.Fatalf("ExtractMasked: %v", err)
	}
	if _, err := RetagFiles(root, patches); err != nil {
		t.Fatalf("RetagFiles: %v", err)
	}
	for rel, body := range localOverrides {
		writeTestFile(t, root, rel, body)
	}
	writeTestFile(t, root, "UPSTREAM_COMMIT", oldSHA+"\n")
	writeTestFile(t, root, "tools/upstream/sync_manifest.json", `{"go_branch_sha":"`+oldSHA+`","release_tag":"release-20261224.0"}`+"\n")
	writeTestFile(t, root, "tools/upstream/buildtag_allowlist.txt", allowlist)
	writeTestFile(t, root, "tools/upstream/file_mask.txt", maskText)
	return root, cacheDir, oldSHA, newSHA
}

func toBytesMap(m map[string]string) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = []byte(v)
	}
	return out
}

func staticReachable(pkgs ...string) ReachablePackagesFunc {
	return func(context.Context, string) (map[string]bool, error) {
		m := make(map[string]bool, len(pkgs))
		for _, p := range pkgs {
			m[p] = true
		}
		return m, nil
	}
}

func loadFixtureRules(t *testing.T, root string) (*FileMask, *PatchSet) {
	t.Helper()
	mask, err := LoadFileMask(filepath.Join(root, "tools/upstream/file_mask.txt"))
	if err != nil {
		t.Fatalf("LoadFileMask: %v", err)
	}
	patches, err := LoadPatchSet(filepath.Join(root, "tools/upstream/buildtag_allowlist.txt"))
	if err != nil {
		t.Fatalf("LoadPatchSet: %v", err)
	}
	return mask, patches
}

type triageRingCase struct {
	name           string
	newFiles       map[string]string
	localOverrides map[string]string
	allowlist      string
	wantRing       string
	wantLinked     []string
	wantSeam       []string
	wantWatchDom   []string
	wantConflicts  []string
	wantStale      []string
}

func assertTriageCaseResult(t *testing.T, report TriageReport, tc triageRingCase, newSHA string) {
	t.Helper()
	if report.Ring != tc.wantRing {
		t.Errorf("Ring = %q, want %q (report=%+v)", report.Ring, tc.wantRing, report)
	}
	if !slices.Equal(report.LinkedFiles, nonNilSlice(tc.wantLinked)) {
		t.Errorf("LinkedFiles = %v, want %v", report.LinkedFiles, tc.wantLinked)
	}
	if !slices.Equal(report.SeamFiles, nonNilSlice(tc.wantSeam)) {
		t.Errorf("SeamFiles = %v, want %v", report.SeamFiles, tc.wantSeam)
	}
	var gotDoms []string
	for _, h := range report.WatchlistHits {
		gotDoms = append(gotDoms, h.Domain)
	}
	if !slices.Equal(gotDoms, tc.wantWatchDom) {
		t.Errorf("Watchlist domains = %v, want %v", gotDoms, tc.wantWatchDom)
	}
	if !slices.Equal(report.Conflicts, nonNilSlice(tc.wantConflicts)) {
		t.Errorf("Conflicts = %v, want %v", report.Conflicts, tc.wantConflicts)
	}
	if !slices.Equal(report.StaleRules, nonNilSlice(tc.wantStale)) {
		t.Errorf("StaleRules = %v, want %v", report.StaleRules, tc.wantStale)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"go_branch_sha":"`+newSHA+`"`) {
		t.Errorf("JSON missing go_branch_sha: %s", raw)
	}
	if strings.Contains(string(raw), `:null`) {
		t.Errorf("JSON contains null array field: %s", raw)
	}
	if strings.ContainsAny(report.MarkdownSummary, "\u2014\u2192") {
		t.Errorf("MarkdownSummary contains banned punctuation:\n%s", report.MarkdownSummary)
	}
}

func TestRunTriageClassifiesAllRingsAndStaysReadOnly(t *testing.T) {
	t.Parallel()

	base := map[string]string{
		"go.mod":                "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"runsc/cmd/tar.go":      "package cmd\n\nfunc Tar() int { return 1 }\n",
		"pkg/linked/a.go":       "package linked\n\nfunc A() int { return 1 }\n",
		"pkg/linked/a_test.go":  "package linked\n",
		"pkg/seam/s.go":         "package seam\n\nfunc Top() int {\n\treturn 1\n}\n\nfunc Bottom() int {\n\treturn 10\n}\n",
		"pkg/sentry/vfs/vfs.go": "package vfs\n\nfunc V() int { return 1 }\n",
		"pkg/sentry/vfs/BUILD":  "load()\n",
		"pkg/obsolete/gone.go":  "package obsolete\n",
	}
	allow := "linux-only runsc/**\nseam pkg/seam/s.go\n"

	tests := []triageRingCase{
		{
			name:     "ring-0 unlinked runsc and excluded BUILD and test-only change",
			newFiles: with(base, "runsc/cmd/tar.go", "package cmd\n\nfunc Tar() int { return 2 }\n", "pkg/sentry/vfs/BUILD", "load(2)\n", "pkg/linked/a_test.go", "package linked\n// updated\n"),
			wantRing: Ring0Unlinked,
		},
		{
			name:       "ring-1 clean linked package change",
			newFiles:   with(base, "pkg/linked/a.go", "package linked\n\nfunc A() int { return 2 }\n"),
			wantRing:   Ring1Clean,
			wantLinked: []string{"pkg/linked/a.go"},
		},
		{
			name:     "ring-2 seam file change without conflict",
			newFiles: with(base, "pkg/seam/s.go", "package seam\n\nfunc Top() int {\n\treturn 2\n}\n\nfunc Bottom() int {\n\treturn 10\n}\n"),
			localOverrides: map[string]string{
				"pkg/seam/s.go": "package seam\n\nfunc Top() int {\n\treturn 1\n}\n\nfunc Bottom() int {\n\treturn 99\n}\n",
			},
			wantRing:   Ring2Audit,
			wantLinked: []string{"pkg/seam/s.go"},
			wantSeam:   []string{"pkg/seam/s.go"},
		},
		{
			name:         "ring-2 watchlist hit without seam",
			newFiles:     with(base, "pkg/sentry/vfs/vfs.go", "package vfs\n\nfunc V() int { return 2 }\n"),
			wantRing:     Ring2Audit,
			wantLinked:   []string{"pkg/sentry/vfs/vfs.go"},
			wantWatchDom: []string{"vfs-security"},
		},
		{
			name:     "ring-3 modified merge conflict",
			newFiles: with(base, "pkg/seam/s.go", "package seam\n\nfunc Top() int {\n\treturn 2\n}\n\nfunc Bottom() int {\n\treturn 20\n}\n"),
			localOverrides: map[string]string{
				"pkg/seam/s.go": "package seam\n\nfunc Top() int {\n\treturn 1\n}\n\nfunc Bottom() int {\n\treturn 99\n}\n",
			},
			wantRing:      Ring3Conflict,
			wantLinked:    []string{"pkg/seam/s.go"},
			wantSeam:      []string{"pkg/seam/s.go"},
			wantConflicts: []string{"pkg/seam/s.go"},
		},
		{
			name:     "ring-3 added file conflicts with existing local file",
			newFiles: with(base, "pkg/linked/new.go", "package linked\n\nvar X = 2\n"),
			localOverrides: map[string]string{
				"pkg/linked/new.go": "package linked\n\nvar X = 99\n",
			},
			wantRing:      Ring3Conflict,
			wantLinked:    []string{"pkg/linked/new.go"},
			wantConflicts: []string{"pkg/linked/new.go"},
		},
		{
			name: "ring-3 deleted upstream file with local edit conflicts and preserves local file",
			newFiles: func() map[string]string {
				m := with(base)
				delete(m, "pkg/obsolete/gone.go")
				return m
			}(),
			localOverrides: map[string]string{
				"pkg/obsolete/gone.go": "package obsolete\n\nvar LocalEdit = 1\n",
			},
			wantRing:      Ring3Conflict,
			wantConflicts: []string{"pkg/obsolete/gone.go"},
		},
		{
			name: "ring-3 deleted directory with allowlist dir rule produces stale rule",
			newFiles: func() map[string]string {
				m := with(base)
				delete(m, "pkg/obsolete/gone.go")
				return m
			}(),
			allowlist: allow + "linux-only pkg/obsolete/\n",
			wantRing:  Ring3Conflict,
			wantStale: []string{"pkg/obsolete/"},
		},
		{
			name: "ring-3 deleted file with explicit allowlist rule produces stale rule",
			newFiles: func() map[string]string {
				m := with(base)
				delete(m, "pkg/obsolete/gone.go")
				return m
			}(),
			allowlist: allow + "pkg/obsolete/gone.go\n",
			wantRing:  Ring3Conflict,
			wantStale: []string{"pkg/obsolete/gone.go"},
		},
		{
			name:     "ring-3 go.mod missing x/arch error recorded as conflict",
			newFiles: with(base, "go.mod", "module gvisor.dev/gvisor\n\ngo 1.27.4\n"),
			localOverrides: map[string]string{
				"go.mod": "module z.gfire.dev/gvx\n\ngo 1.27.4\n",
			},
			wantRing:      Ring3Conflict,
			wantLinked:    []string{"go.mod"},
			wantConflicts: []string{"go.mod"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			al := tc.allowlist
			if al == "" {
				al = allow
			}
			root, cacheDir, _, newSHA := setupTriageFixture(t, base, tc.newFiles, tc.localOverrides, al)
			beforeTar := readTestFile(t, root, "runsc/cmd/tar.go")
			beforeSeam := readTestFile(t, root, "pkg/seam/s.go")
			beforeGone := readTestFile(t, root, "pkg/obsolete/gone.go")

			mask, patches := loadFixtureRules(t, root)
			report, err := RunTriage(t.Context(), TriageConfig{
				RootDir:           root,
				TargetRef:         newSHA,
				Mask:              mask,
				Patches:           patches,
				Source:            ArchiveSource{CacheDir: cacheDir, Offline: true},
				ReachablePackages: staticReachable("pkg/linked", "pkg/seam", "pkg/sentry/vfs"),
			})
			if err != nil {
				t.Fatalf("RunTriage: %v", err)
			}

			assertTriageCaseResult(t, report, tc, newSHA)

			if got := readTestFile(t, root, "runsc/cmd/tar.go"); got != beforeTar {
				t.Fatalf("triage mutated runsc/cmd/tar.go")
			}
			if got := readTestFile(t, root, "pkg/seam/s.go"); got != beforeSeam {
				t.Fatalf("triage mutated pkg/seam/s.go")
			}
			if got := readTestFile(t, root, "pkg/obsolete/gone.go"); got != beforeGone {
				t.Fatalf("triage mutated or removed pkg/obsolete/gone.go")
			}
		})
	}
}

func TestRunTriageSameCommitAndMarkdownFormatting(t *testing.T) {
	t.Parallel()

	base := map[string]string{
		"go.mod":     "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"pkg/a/a.go": "package a\n",
	}
	root, cacheDir, oldSHA, _ := setupTriageFixture(t, base, base, nil, "")
	mask, patches := loadFixtureRules(t, root)

	report, err := RunTriage(t.Context(), TriageConfig{
		RootDir:           root,
		TargetRef:         oldSHA,
		Mask:              mask,
		Patches:           patches,
		Source:            ArchiveSource{CacheDir: cacheDir, Offline: true},
		ReachablePackages: staticReachable("pkg/a"),
	})
	if err != nil {
		t.Fatalf("RunTriage(same sha): %v", err)
	}
	if report.Ring != Ring0Unlinked || len(report.AddedFiles) != 0 || len(report.ModifiedFiles) != 0 || len(report.DeletedFiles) != 0 {
		t.Fatalf("unexpected same-sha report: %+v", report)
	}

	// Verify Markdown truncation past maxMarkdownListItems and clean rendering when ReleaseTagSHA is empty.
	many := make([]string, maxMarkdownListItems+5)
	for i := range many {
		many[i] = "runsc/cmd/file_" + string(rune('a'+i%26)) + ".go"
	}
	md := renderTriageMarkdown(TriageReport{
		Ring:           Ring0Unlinked,
		OldSHA:         oldSHA,
		GoBranchSHA:    oldSHA,
		ResolutionMode: ResolutionGoTip,
		UnlinkedFiles:  many,
	})
	if !strings.Contains(md, "... 5 more") {
		t.Fatalf("MarkdownSummary did not truncate list:\n%s", md)
	}
	if strings.Contains(md, "(``)") {
		t.Fatalf("MarkdownSummary emitted empty backticks for empty ReleaseTagSHA:\n%s", md)
	}
}

func TestRunTriageCLITextAndJSONWithResolvedFile(t *testing.T) {
	t.Parallel()

	oldFiles := map[string]string{
		"go.mod":           "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"runsc/cmd/tar.go": "package cmd\n\nfunc Tar() int { return 1 }\n",
	}
	newFiles := with(oldFiles, "runsc/cmd/tar.go", "package cmd\n\nfunc Tar() int { return 2 }\n")
	root, cacheDir, _, newSHA := setupTriageFixture(t, oldFiles, newFiles, nil, "linux-only runsc/**\n")
	writeTestFile(t, root, "cmd/rungvx/main.go", "package main\n\nfunc main() {}\n")
	writeTestFile(t, root, "pkg/gvx/gvx.go", "package gvx\n")

	resolvedPath := filepath.Join(t.TempDir(), "resolve.json")
	resolvedJSON := `{"go_branch_sha":"` + newSHA + `","release_tag":"release-20261225.0","release_tag_sha":"` + newSHA + `","resolution_mode":"exact"}`
	if err := os.WriteFile(resolvedPath, []byte(resolvedJSON), 0o600); err != nil {
		t.Fatalf("write resolve.json: %v", err)
	}

	stdout, stderr, err := runTool(t, "-mode=triage", "-root", root, "-resolved", resolvedPath, "-cache-dir", cacheDir, "-offline", "-json")
	if err != nil {
		t.Fatalf("run triage -json: %v\nstderr: %s", err, stderr)
	}
	var report TriageReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal triage json: %v\n%s", err, stdout)
	}
	if report.Ring != Ring0Unlinked || report.ReleaseTag != "release-20261225.0" || !slices.Equal(report.UnlinkedFiles, []string{"runsc/cmd/tar.go"}) {
		t.Fatalf("unexpected CLI triage report: %+v", report)
	}

	textOut, stderr, err := runTool(t, "-mode=triage", "-root", root, "-resolved", resolvedPath, "-cache-dir", cacheDir, "-offline")
	if err != nil {
		t.Fatalf("run triage text: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(textOut, "ring=ring-0") || !strings.Contains(textOut, "release=release-20261225.0") {
		t.Fatalf("unexpected text output:\n%s", textOut)
	}
}

func TestComputeReachablePackagesSyntheticModule(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/synth\n\ngo 1.27.4\n")
	writeTestFile(t, root, "cmd/app/main.go", "package main\n\nimport _ \"example.com/synth/pkg/used\"\n\nfunc main() {}\n")
	writeTestFile(t, root, "pkg/used/used.go", "package used\n")
	writeTestFile(t, root, "pkg/unused/unused.go", "package unused\n")

	got, err := computeReachablePackagesForPatterns(t.Context(), root, []string{"./cmd/app"})
	if err != nil {
		t.Fatalf("computeReachablePackagesForPatterns: %v", err)
	}
	if !got["cmd/app"] || !got["pkg/used"] {
		t.Fatalf("reachable = %v, want cmd/app and pkg/used", got)
	}
	if got["pkg/unused"] {
		t.Fatalf("reachable unexpectedly includes pkg/unused: %v", got)
	}

	// Broken imports must fail closed rather than returning an empty reachable map.
	writeTestFile(t, root, "pkg/used/used.go", "package used\n\nimport _ \"missing/pkg/nope\"\n")
	if _, err := computeReachablePackagesForPatterns(t.Context(), root, []string{"./cmd/app"}); err == nil {
		t.Fatalf("expected fail-closed error on missing import, got nil")
	}

	// Broken package header syntax must also fail closed.
	writeTestFile(t, root, "pkg/used/used.go", "not valid go header\n")
	if _, err := computeReachablePackagesForPatterns(t.Context(), root, []string{"./cmd/app"}); err == nil {
		t.Fatalf("expected fail-closed error on invalid package header, got nil")
	}
}

func TestSyncIncrementalFastPathSkipsUnchangedFiles(t *testing.T) {
	t.Parallel()

	oldFiles := map[string]string{
		"go.mod":          "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"go.sum":          "example.com/a v1.0.0 h1:abc\n",
		"pkg/same/a.go":   "package same\n\nfunc A() {}\n",
		"pkg/change/b.go": "package change\n\nfunc B() int { return 1 }\n",
	}
	newFiles := with(oldFiles, "pkg/change/b.go", "package change\n\nfunc B() int { return 2 }\n")

	root, cacheDir, _, newSHA := setupTriageFixture(t, oldFiles, newFiles, nil, "")

	samePath := filepath.Join(root, "pkg/same/a.go")
	past := time.Date(2020, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(samePath, past, past); err != nil {
		t.Fatalf("chtimes same.go: %v", err)
	}
	sameInfoBefore, err := os.Stat(samePath)
	if err != nil {
		t.Fatalf("stat same.go before: %v", err)
	}
	// Remove a file that is unchanged upstream to verify missing local files are still restored.
	missingPath := filepath.Join(root, "go.sum")
	if err := os.Remove(missingPath); err != nil {
		t.Fatalf("remove go.sum: %v", err)
	}

	mask, patches := loadFixtureRules(t, root)
	manifest, err := SyncUpstream(t.Context(), SyncConfig{
		RootDir:   root,
		TargetRef: newSHA,
		Mask:      mask,
		Patches:   patches,
		Source:    ArchiveSource{CacheDir: cacheDir, Offline: true},
	})
	if err != nil {
		t.Fatalf("SyncUpstream: %v", err)
	}
	// go.mod and pkg/same/a.go were unchanged and existed on disk; go.sum was missing so extracted; pkg/change/b.go changed so extracted.
	if manifest.UnchangedFiles != 2 {
		t.Fatalf("UnchangedFiles = %d, want 2 (manifest=%+v)", manifest.UnchangedFiles, manifest)
	}
	if manifest.ExtractedFiles != 2 {
		t.Fatalf("ExtractedFiles = %d, want 2 (manifest=%+v)", manifest.ExtractedFiles, manifest)
	}
	sameInfoAfter, err := os.Stat(samePath)
	if err != nil {
		t.Fatalf("stat same.go after: %v", err)
	}
	if !sameInfoAfter.ModTime().Equal(sameInfoBefore.ModTime()) {
		t.Fatalf("unchanged file mtime changed: before=%v after=%v", sameInfoBefore.ModTime(), sameInfoAfter.ModTime())
	}
	if _, err := os.Stat(missingPath); err != nil {
		t.Fatalf("missing unchanged file go.sum was not restored: %v", err)
	}
	if got := readTestFile(t, root, "pkg/change/b.go"); !strings.Contains(got, "return 2") {
		t.Fatalf("changed file was not updated: %q", got)
	}
}

func TestRunTriageAdvisorySignalsPreserveRingClassification(t *testing.T) {
	t.Parallel()

	base := map[string]string{
		"go.mod":                        "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"runsc/boot/network.go":         "package boot\n\nfunc Net() int { return 1 }\n",
		"pkg/linked/a.go":               "package linked\n\nfunc A() int { return 1 }\n",
		"pkg/linked/a_state_autogen.go": "package linked\n\n// autogen v1\n",
		"pkg/sentry/fsimpl/sys/sys.go":  "package sys\n\nfunc S() int { return 1 }\n",
	}
	allow := "linux-only runsc/**\n"

	cases := []struct {
		name           string
		changedFile    string
		changedBody    string
		wantRing       string
		wantRunsc      []string
		wantStateFiles []string
		wantE2EImages  bool
		wantMarkdown   []string
	}{
		{
			name:         "unlinked runsc policy stays ring-0",
			changedFile:  "runsc/boot/network.go",
			changedBody:  "package boot\n\nfunc Net() int { return 2 }\n",
			wantRing:     Ring0Unlinked,
			wantRunsc:    []string{"runsc/boot/network.go"},
			wantMarkdown: []string{"Upstream Sandbox Default Changes (Advisory)"},
		},
		{
			name:           "clean linked stateify autogen stays ring-1",
			changedFile:    "pkg/linked/a_state_autogen.go",
			changedBody:    "package linked\n\n// autogen v2\n",
			wantRing:       Ring1Clean,
			wantStateFiles: []string{"pkg/linked/a_state_autogen.go"},
			wantMarkdown:   []string{"Checkpoint Compatibility Notice", "`pkg/linked`"},
		},
		{
			name:          "sysfs change triggers e2e-images hint",
			changedFile:   "pkg/sentry/fsimpl/sys/sys.go",
			changedBody:   "package sys\n\nfunc S() int { return 2 }\n",
			wantRing:      Ring2Audit,
			wantE2EImages: true,
			wantMarkdown:  []string{"Dispatch `e2e-images.yml`"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, cacheDir, _, newSHA := setupTriageFixture(t, base, with(base, tc.changedFile, tc.changedBody), nil, allow)
			mask, patches := loadFixtureRules(t, root)
			rep, err := RunTriage(t.Context(), TriageConfig{
				RootDir:           root,
				TargetRef:         newSHA,
				Mask:              mask,
				Patches:           patches,
				Source:            ArchiveSource{CacheDir: cacheDir, Offline: true},
				ReachablePackages: staticReachable("pkg/linked", "pkg/sentry/fsimpl/sys"),
			})
			if err != nil {
				t.Fatalf("RunTriage: %v", err)
			}
			if rep.Ring != tc.wantRing {
				t.Fatalf("Ring = %q, want %q", rep.Ring, tc.wantRing)
			}
			if !slices.Equal(rep.RunscPolicyFiles, nonNilSlice(tc.wantRunsc)) {
				t.Errorf("RunscPolicyFiles = %v, want %v", rep.RunscPolicyFiles, tc.wantRunsc)
			}
			if !slices.Equal(rep.StateSchemaFiles, nonNilSlice(tc.wantStateFiles)) {
				t.Errorf("StateSchemaFiles = %v, want %v", rep.StateSchemaFiles, tc.wantStateFiles)
			}
			if rep.SuggestE2EImages != tc.wantE2EImages {
				t.Errorf("SuggestE2EImages = %v, want %v", rep.SuggestE2EImages, tc.wantE2EImages)
			}
			for _, needle := range tc.wantMarkdown {
				if !strings.Contains(rep.MarkdownSummary, needle) {
					t.Errorf("MarkdownSummary missing %q:\n%s", needle, rep.MarkdownSummary)
				}
			}
		})
	}
}

func TestRunTriageDetectsStaleGostateifyPackagesInDryRun(t *testing.T) {
	t.Parallel()

	base := map[string]string{
		"go.mod":                      "module gvisor.dev/gvisor\n\ngo 1.27.4\n\nrequire golang.org/x/arch v0.32.0\n",
		"pkg/gone/a.go":               "package gone\n",
		"pkg/gone/a_state_autogen.go": "package gone\n",
		"pkg/testonly/b.go":           "package testonly\n",
		"pkg/testonly/b_test.go":      "package testonly\n",
		"pkg/kept/c.go":               "package kept\n",
	}
	newFiles := map[string]string{
		"go.mod":                 base["go.mod"],
		"pkg/testonly/b_test.go": base["pkg/testonly/b_test.go"],
	}
	localOverrides := map[string]string{
		"pkg/kept/c_xplat.go": "package kept\n",
	}
	root, cacheDir, _, newSHA := setupTriageFixture(t, base, newFiles, localOverrides, "")
	pkgFile := filepath.Join(root, "tools/gostateify/packages.txt")
	writeTestFile(t, root, "tools/gostateify/packages.txt", "pkg/gone\npkg/testonly\npkg/kept tier2\npkg/tier1only tier1\n")

	mask, patches := loadFixtureRules(t, root)
	report, err := RunTriage(t.Context(), TriageConfig{
		RootDir:              root,
		TargetRef:            newSHA,
		StateifyPackagesFile: pkgFile,
		Mask:                 mask,
		Patches:              patches,
		Source:               ArchiveSource{CacheDir: cacheDir, Offline: true},
		ReachablePackages:    staticReachable("pkg/gone", "pkg/testonly", "pkg/kept"),
	})
	if err != nil {
		t.Fatalf("RunTriage stale stateify: %v", err)
	}
	if report.Ring != Ring3Conflict {
		t.Fatalf("Ring = %q, want %q", report.Ring, Ring3Conflict)
	}
	wantStale := []string{"gostateify:pkg/gone", "gostateify:pkg/testonly"}
	if !slices.Equal(report.StaleRules, wantStale) {
		t.Fatalf("StaleRules = %v, want %v", report.StaleRules, wantStale)
	}
	// Dry-run invariant: deleted upstream files must still exist on disk.
	if _, err := os.Stat(filepath.Join(root, "pkg/gone/a.go")); err != nil {
		t.Fatalf("dry-run triage removed pkg/gone/a.go: %v", err)
	}
}
