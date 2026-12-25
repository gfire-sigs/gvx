package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// Resolution mode names recorded in UpstreamRefInfo and TriageReport.
const (
	ResolutionExact           = "exact"
	ResolutionFirstContaining = "first-containing"
	ResolutionGoTip           = "go-tip"
	ResolutionPinned          = "pinned"
)

var (
	errInvalidReleaseSpec   = errors.New("invalid release tag specification")
	errReleaseTagNotFound   = errors.New("upstream release tag not found")
	errReleaseNotOnGoBranch = errors.New("release is not yet merged onto upstream go branch")
	errInvalidResolvedFile  = errors.New("invalid pre-resolved upstream reference file")
)

var goHistoryWindows = []int{64, 256, 1024}

var scrubbedGitEnvKeys = map[string]bool{
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
	"GIT_INDEX_FILE":                   true,
	"GIT_COMMON_DIR":                   true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
}

type remoteTag struct {
	name   string
	sha    string
	peeled bool
}

type lsRemoteRefs struct {
	goTipSHA string
	tags     []remoteTag
}

type goHistoryCommit struct {
	sha     string
	parents []string
}

// ResolveTarget resolves an upstream commit SHA and optional release tag from either
// an explicit commit SHA (targetRef) or a release selector (releaseSpec: "", "latest",
// or "release-YYYYMMDD.N").
func ResolveTarget(ctx context.Context, repoURL, targetRef, releaseSpec string) (UpstreamRefInfo, error) {
	if targetRef != "" {
		sha, err := ValidateCommitSHA(targetRef)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		return UpstreamRefInfo{
			GoBranchSHA:    sha,
			ReleaseTag:     "pinned",
			ReleaseTagSHA:  sha,
			ResolutionMode: ResolutionPinned,
		}, nil
	}
	return ResolveReleaseRefs(ctx, repoURL, releaseSpec)
}

// LoadResolvedRefs reads and validates an UpstreamRefInfo JSON file produced by
// -mode=resolve -json so subsequent triage and sync steps avoid redundant network fetches.
func LoadResolvedRefs(path string) (UpstreamRefInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return UpstreamRefInfo{}, fmt.Errorf("read resolved refs %s: %w", path, err)
	}
	var refs UpstreamRefInfo
	if err := json.Unmarshal(raw, &refs); err != nil {
		return UpstreamRefInfo{}, fmt.Errorf("%w: %s: %w", errInvalidResolvedFile, path, err)
	}
	goSHA, err := ValidateCommitSHA(refs.GoBranchSHA)
	if err != nil {
		return UpstreamRefInfo{}, fmt.Errorf("%w: go_branch_sha: %w", errInvalidResolvedFile, err)
	}
	refs.GoBranchSHA = goSHA
	if refs.ReleaseTagSHA != "" {
		tagSHA, err := ValidateCommitSHA(refs.ReleaseTagSHA)
		if err != nil {
			return UpstreamRefInfo{}, fmt.Errorf("%w: release_tag_sha: %w", errInvalidResolvedFile, err)
		}
		refs.ReleaseTagSHA = tagSHA
	}
	if refs.ReleaseTag != "" && refs.ReleaseTag != "pinned" {
		if _, _, err := parseUpstreamReleaseTag(refs.ReleaseTag); err != nil {
			return UpstreamRefInfo{}, fmt.Errorf("%w: release_tag %q: %w", errInvalidResolvedFile, refs.ReleaseTag, err)
		}
	}
	return refs, nil
}

// ResolveReleaseRefs resolves a gVisor release tag to its matching commit on refs/heads/go.
//
// When releaseSpec is "" or "latest", it returns the newest valid release-* tag already
// present on refs/heads/go and records any newer unmerged or off-go tags in PendingTags.
// When releaseSpec names a specific release-YYYYMMDD.N tag, it requires that exact tag to
// be present on refs/heads/go.
func ResolveReleaseRefs(ctx context.Context, repoURL, releaseSpec string) (UpstreamRefInfo, error) {
	repoURL = cmp.Or(repoURL, DefaultUpstreamRepoURL)
	wantLatest := releaseSpec == "" || releaseSpec == "latest"
	if !wantLatest {
		if _, _, err := parseUpstreamReleaseTag(releaseSpec); err != nil {
			return UpstreamRefInfo{}, fmt.Errorf("%w: %q", errInvalidReleaseSpec, releaseSpec)
		}
	}

	raw, err := runHardenedGit(ctx, "", "ls-remote", "--", repoURL, "refs/heads/go", "refs/tags/release-*")
	if err != nil {
		return UpstreamRefInfo{}, fmt.Errorf("git ls-remote %s: %w", repoURL, err)
	}
	remote := parseLsRemoteRefs(raw)
	if remote.goTipSHA == "" {
		return UpstreamRefInfo{}, errUpstreamRefNotFound
	}
	if len(remote.tags) == 0 {
		if wantLatest {
			return UpstreamRefInfo{
				GoBranchSHA:    remote.goTipSHA,
				ResolutionMode: ResolutionGoTip,
			}, nil
		}
		return UpstreamRefInfo{}, fmt.Errorf("%w: %s", errReleaseTagNotFound, releaseSpec)
	}

	if !wantLatest {
		target, found := findRemoteTag(remote.tags, releaseSpec)
		if !found {
			return UpstreamRefInfo{}, fmt.Errorf("%w: %s", errReleaseTagNotFound, releaseSpec)
		}
		return resolveSingleTagOnGo(ctx, repoURL, target)
	}
	return resolveLatestTagOnGo(ctx, repoURL, remote.tags)
}

func parseLsRemoteRefs(raw string) lsRemoteRefs {
	var res lsRemoteRefs
	byName := make(map[string]remoteTag)
	for line := range strings.Lines(raw) {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sha, err := ValidateCommitSHA(fields[0])
		if err != nil {
			continue
		}
		ref := fields[1]
		if ref == "refs/heads/go" {
			res.goTipSHA = sha
			continue
		}
		tagName, ok := strings.CutPrefix(ref, "refs/tags/")
		if !ok || !strings.HasPrefix(tagName, "release-") {
			continue
		}
		tagName, peeled := strings.CutSuffix(tagName, "^{}")
		if _, _, err := parseUpstreamReleaseTag(tagName); err != nil {
			continue
		}
		prev, exists := byName[tagName]
		if !exists || (peeled && !prev.peeled) {
			byName[tagName] = remoteTag{name: tagName, sha: sha, peeled: peeled}
		}
	}
	res.tags = make([]remoteTag, 0, len(byName))
	for _, entry := range byName {
		res.tags = append(res.tags, entry)
	}
	slices.SortFunc(res.tags, func(a, b remoteTag) int {
		return compareReleaseTags(a.name, b.name)
	})
	return res
}

func findRemoteTag(tags []remoteTag, name string) (remoteTag, bool) {
	for _, t := range tags {
		if t.name == name {
			return t, true
		}
	}
	return remoteTag{}, false
}

func resolveSingleTagOnGo(ctx context.Context, repoURL string, target remoteTag) (_ UpstreamRefInfo, err error) {
	bareDir, cleanup, err := initTempBareRepo(ctx)
	if err != nil {
		return UpstreamRefInfo{}, err
	}
	defer func() {
		err = errors.Join(err, cleanup())
	}()

	return resolveSingleTagInWindows(ctx, bareDir, repoURL, target, goHistoryWindows)
}

func resolveSingleTagInWindows(ctx context.Context, bareDir, repoURL string, target remoteTag, windows []int) (UpstreamRefInfo, error) {
	var lastWindow int
	var truncated bool
	for _, window := range windows {
		commits, err := fetchGoHistory(ctx, bareDir, repoURL, window)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		lastWindow = window
		truncated = len(commits) == window
		reachable, err := reachableCommits(ctx, bareDir)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		goSHA, mode, matched, err := matchTagOnGo(ctx, bareDir, commits, target.sha, reachable)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		if matched {
			return UpstreamRefInfo{
				GoBranchSHA:    goSHA,
				ReleaseTag:     target.name,
				ReleaseTagSHA:  target.sha,
				ResolutionMode: mode,
			}, nil
		}
		if !truncated {
			break
		}
	}
	if truncated {
		return UpstreamRefInfo{}, fmt.Errorf("%w: %s (%s) not found within last %d go commits", errReleaseNotOnGoBranch, target.name, target.sha, lastWindow)
	}
	return UpstreamRefInfo{}, fmt.Errorf("%w: %s (%s)", errReleaseNotOnGoBranch, target.name, target.sha)
}

func resolveLatestTagOnGo(ctx context.Context, repoURL string, tags []remoteTag) (_ UpstreamRefInfo, err error) {
	bareDir, cleanup, err := initTempBareRepo(ctx)
	if err != nil {
		return UpstreamRefInfo{}, err
	}
	defer func() {
		err = errors.Join(err, cleanup())
	}()

	return resolveLatestTagInWindows(ctx, bareDir, repoURL, tags, goHistoryWindows)
}

func resolveLatestTagInWindows(ctx context.Context, bareDir, repoURL string, tags []remoteTag, windows []int) (UpstreamRefInfo, error) {
	var fallbackMatch *UpstreamRefInfo
	for wIdx, window := range windows {
		commits, err := fetchGoHistory(ctx, bareDir, repoURL, window)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		reachable, err := reachableCommits(ctx, bareDir)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		matchedRef, err := matchLatestInWindow(ctx, bareDir, commits, tags, reachable)
		if err != nil {
			return UpstreamRefInfo{}, err
		}
		hasLargerWindow := wIdx+1 < len(windows) && len(commits) == window
		if matchedRef != nil {
			if len(matchedRef.PendingTags) == 0 || !hasLargerWindow {
				return *matchedRef, nil
			}
			// A newer batched tag may have been truncated by this window; widen before finalizing PendingTags.
			fallbackMatch = matchedRef
			continue
		}
		if !hasLargerWindow {
			break
		}
	}
	if fallbackMatch != nil {
		return *fallbackMatch, nil
	}
	newest := tags[len(tags)-1]
	return UpstreamRefInfo{}, fmt.Errorf("%w: %s (%s)", errReleaseNotOnGoBranch, newest.name, newest.sha)
}

func matchLatestInWindow(ctx context.Context, bareDir string, commits []goHistoryCommit, tags []remoteTag, reachable map[string]bool) (*UpstreamRefInfo, error) {
	var pending []string
	for _, tag := range slices.Backward(tags) {
		goSHA, mode, matched, err := matchTagOnGo(ctx, bareDir, commits, tag.sha, reachable)
		if err != nil {
			return nil, err
		}
		if matched {
			return &UpstreamRefInfo{
				GoBranchSHA:    goSHA,
				ReleaseTag:     tag.name,
				ReleaseTagSHA:  tag.sha,
				ResolutionMode: mode,
				PendingTags:    pending,
			}, nil
		}
		pending = append(pending, tag.name)
	}
	return nil, nil
}

func initTempBareRepo(ctx context.Context) (string, func() error, error) {
	bareDir, err := os.MkdirTemp("", "gvx-upstream-resolve-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp bare repo: %w", err)
	}
	cleanup := func() error {
		return removeWritableTree(bareDir)
	}
	if _, err := runHardenedGit(ctx, bareDir, "init", "--bare", "--quiet"); err != nil {
		return "", nil, errors.Join(fmt.Errorf("init temp bare repo: %w", err), cleanup())
	}
	return bareDir, cleanup, nil
}

// removeWritableTree clears read-only bits on packfiles via a root-scoped handle
// before removing dir so cleanup succeeds on Windows without symlink traversal.
func removeWritableTree(dir string) error {
	if root, err := os.OpenRoot(dir); err == nil {
		_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			mode := fs.FileMode(0o600)
			if d.IsDir() {
				mode = 0o700
			}
			_ = root.Chmod(rel, mode)
			return nil
		})
		_ = root.Close()
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove temp bare repo %s: %w", dir, err)
	}
	return nil
}

func fetchGoHistory(ctx context.Context, bareDir, repoURL string, window int) ([]goHistoryCommit, error) {
	depthArg := "--depth=" + strconv.Itoa(window+1)
	filterAttempts := [][]string{
		{"--filter=tree:0"},
		nil,
	}
	var lastErr error
	for _, filterArgs := range filterAttempts {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("fetch upstream go history from %s: %w", repoURL, err)
		}
		args := []string{"fetch", "--quiet", "--no-tags", depthArg}
		args = append(args, filterArgs...)
		args = append(args, "--", repoURL, "refs/heads/go")
		_, err := runHardenedGit(ctx, bareDir, args...)
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("fetch upstream go history from %s: %w", repoURL, lastErr)
	}

	out, err := runHardenedGit(ctx, bareDir, "rev-list", "--first-parent", "--parents", "-n", strconv.Itoa(window), "FETCH_HEAD")
	if err != nil {
		return nil, fmt.Errorf("inspect upstream go history: %w", err)
	}
	return parseGoHistory(out), nil
}

func parseGoHistory(raw string) []goHistoryCommit {
	var commits []goHistoryCommit
	for line := range strings.Lines(raw) {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		sha, err := ValidateCommitSHA(fields[0])
		if err != nil {
			continue
		}
		parents := make([]string, 0, len(fields)-1)
		for _, p := range fields[1:] {
			if validParent, pErr := ValidateCommitSHA(p); pErr == nil {
				parents = append(parents, validParent)
			}
		}
		commits = append(commits, goHistoryCommit{
			sha:     sha,
			parents: parents,
		})
	}
	return commits
}

// reachableCommits returns all commit SHAs reachable from FETCH_HEAD in bareDir.
// Walking FETCH_HEAD avoids git cat-file lookups on missing commits, which would
// otherwise trigger lazy promisor fetches against partial-clone remotes.
func reachableCommits(ctx context.Context, bareDir string) (map[string]bool, error) {
	out, err := runHardenedGit(ctx, bareDir, "rev-list", "FETCH_HEAD")
	if err != nil {
		return nil, fmt.Errorf("list reachable commits: %w", err)
	}
	reachable := make(map[string]bool)
	for line := range strings.Lines(out) {
		if sha, vErr := ValidateCommitSHA(line); vErr == nil {
			reachable[sha] = true
		}
	}
	return reachable, nil
}

func matchTagOnGo(ctx context.Context, bareDir string, commits []goHistoryCommit, tagSHA string, reachable map[string]bool) (goSHA, mode string, matched bool, err error) {
	for _, c := range commits {
		if c.sha == tagSHA || (len(c.parents) > 1 && slices.Contains(c.parents[1:], tagSHA)) {
			return c.sha, ResolutionExact, true, nil
		}
	}
	if !reachable[tagSHA] {
		return "", "", false, nil
	}
	// Walk oldest to newest to find the earliest first-parent go commit containing tagSHA.
	for i, c := range slices.Backward(commits) {
		ok, err := gitIsAncestor(ctx, bareDir, tagSHA, c.sha)
		if err != nil {
			return "", "", false, err
		}
		if !ok {
			continue
		}
		// At the oldest commit of a truncated window, the first parent is a shallow graft on
		// remote fetches, so widen to the next window instead of trusting an ambiguous boundary hit.
		if i == len(commits)-1 && len(c.parents) > 0 {
			return "", "", false, nil
		}
		return c.sha, ResolutionFirstContaining, true, nil
	}
	return "", "", false, nil
}

func gitIsAncestor(ctx context.Context, dir, ancestor, descendant string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var stderr bytes.Buffer
	cmd := hardenedGitCmd(ctx, dir, "merge-base", "--is-ancestor", ancestor, descendant)
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("git merge-base --is-ancestor %s %s: %w: %s", ancestor, descendant, err, strings.TrimSpace(stderr.String()))
}

func hardenedGitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+4)
	if dir != "" {
		fullArgs = append(fullArgs, "-C", dir)
	}
	fullArgs = append(fullArgs, "-c", "protocol.ext.allow=never")
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if scrubbedGitEnvKeys[key] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	cmd.Env = env
	return cmd
}

func runHardenedGit(ctx context.Context, dir string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := hardenedGitCmd(ctx, dir, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return strings.TrimSpace(stdout.String()), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}
