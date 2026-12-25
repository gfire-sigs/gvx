package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// buildUpstreamGoTopology creates a local git repo mirroring google/gvisor's
// master + automated two-parent merge go branch.
func buildUpstreamGoTopology(t *testing.T) (repo string, shas map[string]string) {
	t.Helper()
	isolateGit(t)
	shas = make(map[string]string)

	repo = newGitRepo(t, map[string]string{"pkg/a.go": "package a\n// m1\n"})
	runGit(t, repo, "branch", "-m", "master")
	m1 := gitCommitAll(t, repo, "m1")
	shas["m1"] = m1
	runGit(t, repo, "tag", "-a", "release-20261223.0", "-m", "release-20261223.0", m1)

	// Start go branch at a distinct root commit so merges are real two-parent merges.
	runGit(t, repo, "checkout", "--orphan", "go")
	runGit(t, repo, "rm", "-rf", ".")
	writeTestFile(t, repo, "go.mod", "module gvisor.dev/gvisor\n")
	g0 := gitCommitAll(t, repo, "go root")
	shas["g0"] = g0

	// Merge m1 into go -> g1 (exact P2 = m1).
	runGit(t, repo, "merge", "--allow-unrelated-histories", "--no-ff", "-m", "Merge m1 (automated)", m1)
	shas["g1"] = runGit(t, repo, "rev-parse", "HEAD")

	// Advance master: m2 (tagged release-20261224.0) and m3 (batched after m2).
	runGit(t, repo, "checkout", "master")
	writeTestFile(t, repo, "pkg/a.go", "package a\n// m2\n")
	m2 := gitCommitAll(t, repo, "m2")
	shas["m2"] = m2
	runGit(t, repo, "tag", "-a", "release-20261224.0", "-m", "release-20261224.0", m2)

	writeTestFile(t, repo, "pkg/a.go", "package a\n// m3\n")
	m3 := gitCommitAll(t, repo, "m3")
	shas["m3"] = m3

	// Batch-merge m3 into go -> g2 (P2 = m3, m2 is an ancestor of g2).
	runGit(t, repo, "checkout", "go")
	runGit(t, repo, "merge", "--no-ff", "-m", "Merge m3 (automated)", m3)
	shas["g2"] = runGit(t, repo, "rev-parse", "HEAD")

	// Advance master: m4 (tagged release-20261225.0), merged into go -> g3 (exact P2 = m4).
	runGit(t, repo, "checkout", "master")
	writeTestFile(t, repo, "pkg/a.go", "package a\n// m4\n")
	m4 := gitCommitAll(t, repo, "m4")
	shas["m4"] = m4
	runGit(t, repo, "tag", "-a", "release-20261225.0", "-m", "release-20261225.0", m4)

	runGit(t, repo, "checkout", "go")
	runGit(t, repo, "merge", "--no-ff", "-m", "Merge m4 (automated)", m4)
	shas["g3"] = runGit(t, repo, "rev-parse", "HEAD")

	// Advance go by one more commit after release-20261225.0.
	runGit(t, repo, "checkout", "master")
	writeTestFile(t, repo, "pkg/a.go", "package a\n// m5\n")
	m5 := gitCommitAll(t, repo, "m5")
	shas["m5"] = m5
	runGit(t, repo, "checkout", "go")
	runGit(t, repo, "merge", "--no-ff", "-m", "Merge m5 (automated)", m5)
	shas["g4"] = runGit(t, repo, "rev-parse", "HEAD")

	return repo, shas
}

func TestResolveTargetExactAndBatchedMerge(t *testing.T) {
	repo, shas := buildUpstreamGoTopology(t)

	// Latest release (release-20261225.0) must resolve to g3, NOT floating go tip g4.
	gotLatest, err := ResolveTarget(t.Context(), repo, "", "latest")
	if err != nil {
		t.Fatalf("ResolveTarget(latest): %v", err)
	}
	if gotLatest.GoBranchSHA != shas["g3"] || gotLatest.ReleaseTag != "release-20261225.0" || gotLatest.ReleaseTagSHA != shas["m4"] {
		t.Fatalf("latest = %+v, want go=%s tag=release-20261225.0 (%s)", gotLatest, shas["g3"], shas["m4"])
	}
	if gotLatest.ResolutionMode != ResolutionExact {
		t.Fatalf("latest mode = %q, want %q", gotLatest.ResolutionMode, ResolutionExact)
	}
	if len(gotLatest.PendingTags) != 0 {
		t.Fatalf("latest pending = %v, want empty", gotLatest.PendingTags)
	}

	// Batched release-20261224.0 (m2 merged via m3 at g2) must resolve to g2 with ResolutionFirstContaining.
	gotBatched, err := ResolveTarget(t.Context(), repo, "", "release-20261224.0")
	if err != nil {
		t.Fatalf("ResolveTarget(20261224.0): %v", err)
	}
	if gotBatched.GoBranchSHA != shas["g2"] || gotBatched.ResolutionMode != ResolutionFirstContaining {
		t.Fatalf("batched = %+v, want go=%s mode=%q", gotBatched, shas["g2"], ResolutionFirstContaining)
	}

	// Older exact release-20261223.0 resolves to g1.
	gotOlder, err := ResolveTarget(t.Context(), repo, "", "release-20261223.0")
	if err != nil {
		t.Fatalf("ResolveTarget(20261223.0): %v", err)
	}
	if gotOlder.GoBranchSHA != shas["g1"] || gotOlder.ResolutionMode != ResolutionExact {
		t.Fatalf("older = %+v, want go=%s mode=%q", gotOlder, shas["g1"], ResolutionExact)
	}
}

func TestResolveSingleTagWidensPastShallowWindowBoundary(t *testing.T) {
	repo, shas := buildUpstreamGoTopology(t)
	bareDir, cleanup, err := initTempBareRepo(t.Context())
	if err != nil {
		t.Fatalf("initTempBareRepo: %v", err)
	}
	defer func() {
		if cErr := cleanup(); cErr != nil {
			t.Errorf("cleanup: %v", cErr)
		}
	}()

	// With window=2 (g4, g3) over file:// (real shallow grafts), m2 (release-20261224.0)
	// was merged at g2 before the window boundary. Window boundary detection must widen to
	// window=8 and return g2 rather than the arbitrary boundary commit g3.
	target := remoteTag{name: "release-20261224.0", sha: shas["m2"], peeled: true}
	repoSlash := filepath.ToSlash(repo)
	if !strings.HasPrefix(repoSlash, "/") {
		repoSlash = "/" + repoSlash
	}
	got, err := resolveSingleTagInWindows(t.Context(), bareDir, "file://"+repoSlash, target, []int{2, 8})
	if err != nil {
		t.Fatalf("resolveSingleTagInWindows: %v", err)
	}
	if got.GoBranchSHA != shas["g2"] || got.ResolutionMode != ResolutionFirstContaining {
		t.Fatalf("got = %+v, want g2 (%s) with %q", got, shas["g2"], ResolutionFirstContaining)
	}
}

func TestResolveTargetPendingAndPointReleases(t *testing.T) {
	repo, shas := buildUpstreamGoTopology(t)

	// Add a brand-new unmerged .0 tag on master (m6) and an off-go .1 point-release branch tag.
	runGit(t, repo, "checkout", "master")
	writeTestFile(t, repo, "pkg/a.go", "package a\n// m6 unmerged\n")
	m6 := gitCommitAll(t, repo, "m6 unmerged")
	runGit(t, repo, "tag", "-a", "release-20261226.0", "-m", "release-20261226.0", m6)

	runGit(t, repo, "checkout", "-b", "release/20261225", shas["m4"])
	writeTestFile(t, repo, "pkg/a.go", "package a\n// cherry-pick\n")
	cp := gitCommitAll(t, repo, "cherry-pick")
	runGit(t, repo, "tag", "-a", "release-20261225.1", "-m", "release-20261225.1", cp)
	runGit(t, repo, "checkout", "go")

	// Latest must fall back deterministically to release-20261225.0 (g3) and list both newer tags as pending.
	got, err := ResolveTarget(t.Context(), repo, "", "")
	if err != nil {
		t.Fatalf("ResolveTarget(latest): %v", err)
	}
	if got.GoBranchSHA != shas["g3"] || got.ReleaseTag != "release-20261225.0" {
		t.Fatalf("latest = %+v, want go=%s tag=release-20261225.0", got, shas["g3"])
	}
	wantPending := []string{"release-20261226.0", "release-20261225.1"}
	if !slices.Equal(got.PendingTags, wantPending) {
		t.Fatalf("PendingTags = %v, want %v", got.PendingTags, wantPending)
	}

	// Explicitly requesting either unmerged tag must fail closed with errReleaseNotOnGoBranch.
	for _, tag := range wantPending {
		if _, err := ResolveTarget(t.Context(), repo, "", tag); !errors.Is(err, errReleaseNotOnGoBranch) {
			t.Fatalf("ResolveTarget(%s) err = %v, want %v", tag, err, errReleaseNotOnGoBranch)
		}
	}
}

func TestResolveTargetEdgeCasesAndValidation(t *testing.T) {
	isolateGit(t)

	// Pinned ref requires no remote access.
	pinned, err := ResolveTarget(t.Context(), "", testSHA, "")
	if err != nil {
		t.Fatalf("ResolveTarget(pinned): %v", err)
	}
	if pinned.GoBranchSHA != testSHA || pinned.ReleaseTag != "pinned" || pinned.ResolutionMode != ResolutionPinned {
		t.Fatalf("pinned = %+v", pinned)
	}

	// Malformed release specs fail before touching git.
	for _, bad := range []string{"release-20261207.01", "release-20261207.100", "release-99999999.0", "v1.0.0"} {
		if _, err := ResolveTarget(t.Context(), "/nonexistent", "", bad); !errors.Is(err, errInvalidReleaseSpec) {
			t.Fatalf("ResolveTarget(%q) err = %v, want %v", bad, err, errInvalidReleaseSpec)
		}
	}

	// parseLsRemoteRefs ignores malformed SHAs and malformed release tags.
	raw := "not-a-sha\trefs/tags/release-20261225.0\n" +
		testSHA + "\trefs/heads/go\n" +
		testSHA + "\trefs/tags/release-20261225.00\n" +
		testSHA + "\trefs/tags/release-20261225.0\n"
	parsed := parseLsRemoteRefs(raw)
	if parsed.goTipSHA != testSHA || len(parsed.tags) != 1 || parsed.tags[0].name != "release-20261225.0" {
		t.Fatalf("parseLsRemoteRefs = %+v", parsed)
	}

	// Remote with refs/heads/go and zero release-* tags.
	noTagsRepo := newGitRepo(t, map[string]string{"go.mod": "module gvisor.dev/gvisor\n"})
	runGit(t, noTagsRepo, "branch", "-m", "go")
	tip := gitCommitAll(t, noTagsRepo, "tip")

	gotTip, err := ResolveTarget(t.Context(), noTagsRepo, "", "latest")
	if err != nil {
		t.Fatalf("ResolveTarget(no tags, latest): %v", err)
	}
	if gotTip.GoBranchSHA != tip || gotTip.ReleaseTag != "" || gotTip.ResolutionMode != ResolutionGoTip {
		t.Fatalf("gotTip = %+v, want go=%s mode=%q", gotTip, tip, ResolutionGoTip)
	}
	if _, err := ResolveTarget(t.Context(), noTagsRepo, "", "release-20261225.0"); !errors.Is(err, errReleaseTagNotFound) {
		t.Fatalf("ResolveTarget(missing tag) err = %v, want %v", err, errReleaseTagNotFound)
	}

	// Remote lacking refs/heads/go returns errUpstreamRefNotFound.
	noGoRepo := newGitRepo(t, map[string]string{"README.md": "hi\n"})
	runGit(t, noGoRepo, "branch", "-m", "main")
	gitCommitAll(t, noGoRepo, "main")
	if _, err := ResolveTarget(t.Context(), noGoRepo, "", "latest"); !errors.Is(err, errUpstreamRefNotFound) {
		t.Fatalf("ResolveTarget(no go branch) err = %v, want %v", err, errUpstreamRefNotFound)
	}
}

func TestLoadResolvedRefsAndResolveFlagValidation(t *testing.T) {
	repo, shas := buildUpstreamGoTopology(t)

	// -mode=resolve works even when -root has no buildtag_allowlist.txt.
	emptyDir := t.TempDir()
	stdout, stderr, err := runTool(t, "-mode=resolve", "-root", emptyDir, "-repo", repo, "-release=latest", "-json")
	if err != nil {
		t.Fatalf("run resolve -json: %v\nstderr: %s", err, stderr)
	}
	var refs UpstreamRefInfo
	if err := json.Unmarshal([]byte(stdout), &refs); err != nil {
		t.Fatalf("unmarshal resolve json: %v\nraw:\n%s", err, stdout)
	}
	if refs.GoBranchSHA != shas["g3"] || refs.ReleaseTag != "release-20261225.0" || refs.ResolutionMode != ResolutionExact {
		t.Fatalf("refs = %+v", refs)
	}

	// LoadResolvedRefs round-trips valid JSON and rejects malformed SHA or tag.
	resolvedFile := filepath.Join(emptyDir, "resolve.json")
	writeTestFile(t, emptyDir, "resolve.json", stdout)
	loaded, err := LoadResolvedRefs(resolvedFile)
	if err != nil {
		t.Fatalf("LoadResolvedRefs: %v", err)
	}
	if loaded.GoBranchSHA != refs.GoBranchSHA || loaded.ReleaseTag != refs.ReleaseTag {
		t.Fatalf("loaded = %+v, want %+v", loaded, refs)
	}
	writeTestFile(t, emptyDir, "bad.json", `{"go_branch_sha":"bad"}`)
	if _, err := LoadResolvedRefs(filepath.Join(emptyDir, "bad.json")); !errors.Is(err, errInvalidResolvedFile) {
		t.Fatalf("LoadResolvedRefs(bad) err = %v, want %v", err, errInvalidResolvedFile)
	}

	// Flag matrix rejections.
	badInvocations := [][]string{
		{"-mode=audit", "-release=latest"},
		{"-mode=resolve", "-release=latest", "-ref=" + testSHA},
		{"-mode=sync", "-json"},
		{"-mode=audit", "-json"},
		{"-mode=audit", "-resolved=" + resolvedFile},
		{"-mode=triage", "-resolved=" + resolvedFile, "-ref=" + testSHA},
		{"-mode=sync", "-resolved=" + resolvedFile, "-release=latest"},
	}
	for _, args := range badInvocations {
		if _, _, err := runTool(t, args...); err == nil {
			t.Errorf("runTool(%v) = nil, want flag validation error", args)
		}
	}
}
