// Command upstream audits, retags, and synchronizes the gvx fork of google/gvisor.
//
// The modes follow SPEC section 2.3 where they touch upstream files: audit, retag, restore,
// resolve, and sync. The modes index, doccheck, and versioncheck tie documentation and
// release tags to the work tree.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	errUnknownMode            = errors.New("unsupported mode: must be audit, retag, restore, resolve, triage, sync, index, doccheck, or versioncheck")
	errUnknownStrategy        = errors.New("unsupported strategy: must be auto, git, or archive")
	errConflictingTargetFlags = errors.New("-release and -ref cannot be used together")
	errConflictingResolved    = errors.New("-resolved cannot be combined with -ref or -release")
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "upstream tool failed: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	mode                 string
	maxRatio             float64
	countFences          bool
	rootDir              string
	allowlist            string
	mask                 string
	destSubdir           string
	repoURL              string
	targetRef            string
	release              string
	resolvedPath         string
	archivePath          string
	cacheDir             string
	offline              bool
	strategy             string
	regenStateify        bool
	stateifyPackagesFile string
	timeout              time.Duration
	maxFindings          int
	check                bool
	tag                  string
	jsonOut              bool
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("upstream", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.mode, "mode", "audit", "operation mode: audit, retag, restore, resolve, triage, sync, index, doccheck, or versioncheck")
	fs.Float64Var(&o.maxRatio, "max-ratio", 0.05, "maximum allowed ratio of modified upstream code lines (0.05 is 5.0%)")
	fs.BoolVar(&o.countFences, "count-fences", false, "charge Linux-only build fences against the budget (strictest reading of SPEC 2.2)")
	fs.StringVar(&o.rootDir, "root", ".", "repository root directory")
	fs.StringVar(&o.allowlist, "allowlist", "tools/upstream/buildtag_allowlist.txt", "path to the build-tag allowlist")
	fs.StringVar(&o.mask, "mask", "tools/upstream/file_mask.txt", "path to the upstream file mask")
	fs.StringVar(&o.destSubdir, "dest", ".", "destination directory relative to root for archive sync")
	fs.StringVar(&o.repoURL, "repo", DefaultUpstreamRepoURL, "upstream gVisor Git repository URL")
	fs.StringVar(&o.targetRef, "ref", "", "40-character upstream commit SHA; audit compares against it, sync/triage/resolve target it")
	fs.StringVar(&o.release, "release", "", "upstream release tag (latest or release-YYYYMMDD.N) for resolve, triage, and sync")
	fs.StringVar(&o.resolvedPath, "resolved", "", "path to JSON output from -mode=resolve -json; avoids re-fetching refs in triage and sync")
	fs.StringVar(&o.archivePath, "archive", "", "path to a cached upstream tar.gz; overrides the cache directory")
	fs.StringVar(&o.cacheDir, "cache-dir", "", "directory for <sha>.tar.gz archives (default: per-user cache)")
	fs.BoolVar(&o.offline, "offline", false, "use cached archives only and fail when one is missing")
	fs.StringVar(&o.strategy, "strategy", "auto", "sync strategy: auto, git (SPEC 2.3 merge), or archive (overlay fallback)")
	fs.BoolVar(&o.regenStateify, "regen-stateify", true, "regenerate gostateify packages after sync")
	fs.StringVar(&o.stateifyPackagesFile, "stateify-packages", DefaultStateifyPackagesFile, "path to the gostateify package list")
	fs.DurationVar(&o.timeout, "timeout", 2*time.Minute, "network timeout for download, resolve, triage, and sync modes")
	fs.IntVar(&o.maxFindings, "max-findings", 60, "audit findings to print; 0 prints all (the exit status still counts all)")
	fs.BoolVar(&o.check, "check", false, "with -mode=index, fail when the generated index differs from the work tree instead of writing it")
	fs.StringVar(&o.tag, "tag", "", "with -mode=versioncheck, release tag to validate (empty checks history and dry-run next tags)")
	fs.BoolVar(&o.jsonOut, "json", false, "with -mode=resolve or -mode=triage, emit JSON on stdout")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	if err := validateOptionFlags(o); err != nil {
		return err
	}
	switch o.mode {
	case "index":
		return indexMode(o.rootDir, o.check, stdout)
	case "doccheck":
		return docCheckMode(o.rootDir, stderr)
	case "versioncheck":
		ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
		defer cancel()
		return versionCheckMode(ctx, o.rootDir, o.tag, stdout)
	case "resolve":
		ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
		defer cancel()
		return resolveMode(ctx, o, stdout)
	}

	// The remaining modes rewrite, triage, or audit upstream files, so they need the allowlist.
	patches, err := LoadPatchSet(resolvePath(o.rootDir, o.allowlist))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()

	switch o.mode {
	case "retag":
		report, err := RetagFiles(o.rootDir, patches)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "retag complete: module_path=%d build_patches=%d formatted_generated=%d\n",
			report.ModulePath, report.Patched, report.Formatted)
		return nil
	case "audit":
		mask, err := LoadFileMask(resolvePath(o.rootDir, o.mask))
		if err != nil {
			return err
		}
		return auditMode(ctx, o, patches, mask, stdout, stderr)
	case "restore":
		mask, err := LoadFileMask(resolvePath(o.rootDir, o.mask))
		if err != nil {
			return err
		}
		return restoreMode(ctx, o, patches, mask, stdout)
	case "triage":
		mask, err := LoadFileMask(resolvePath(o.rootDir, o.mask))
		if err != nil {
			return err
		}
		return triageMode(ctx, o, patches, mask, stdout)
	case "sync":
		mask, err := LoadFileMask(resolvePath(o.rootDir, o.mask))
		if err != nil {
			return err
		}
		return syncMode(ctx, o, patches, mask, stdout, stderr)
	default:
		return fmt.Errorf("%w: %q", errUnknownMode, o.mode)
	}
}

func validateOptionFlags(o options) error {
	if o.check && o.mode != "index" {
		return fmt.Errorf("-check applies to -mode=index only, not to -mode=%s", o.mode)
	}
	if o.tag != "" && o.mode != "versioncheck" {
		return fmt.Errorf("-tag applies to -mode=versioncheck only, not to -mode=%s", o.mode)
	}
	if o.jsonOut && o.mode != "resolve" && o.mode != "triage" {
		return fmt.Errorf("-json applies to resolve and triage only, not to -mode=%s", o.mode)
	}
	return validateTargetFlags(o)
}

func validateTargetFlags(o options) error {
	if o.release != "" {
		if o.mode != "resolve" && o.mode != "triage" && o.mode != "sync" {
			return fmt.Errorf("-release applies to resolve, triage, and sync only, not to -mode=%s", o.mode)
		}
		if o.targetRef != "" {
			return errConflictingTargetFlags
		}
	}
	if o.resolvedPath != "" {
		if o.mode != "triage" && o.mode != "sync" {
			return fmt.Errorf("-resolved applies to triage and sync only, not to -mode=%s", o.mode)
		}
		if o.targetRef != "" || o.release != "" {
			return errConflictingResolved
		}
	}
	return nil
}

func resolveMode(ctx context.Context, o options, stdout io.Writer) error {
	refs, err := ResolveTarget(ctx, o.repoURL, o.targetRef, o.release)
	if err != nil {
		return err
	}
	if o.jsonOut {
		return writeJSON(stdout, refs)
	}
	pendingSuffix := ""
	if len(refs.PendingTags) > 0 {
		pendingSuffix = " pending=" + strings.Join(refs.PendingTags, ",")
	}
	_, err = fmt.Fprintf(stdout, "go_branch=%s latest_release=%s (%s) mode=%s%s\n",
		refs.GoBranchSHA, refs.ReleaseTag, refs.ReleaseTagSHA, refs.ResolutionMode, pendingSuffix)
	return err
}

func triageMode(ctx context.Context, o options, patches *PatchSet, mask *FileMask, stdout io.Writer) error {
	var preResolved *UpstreamRefInfo
	if o.resolvedPath != "" {
		refs, err := LoadResolvedRefs(o.resolvedPath)
		if err != nil {
			return err
		}
		preResolved = &refs
	}
	gitDir := ""
	fork, err := IsGitFork(ctx, o.rootDir)
	if err != nil {
		return err
	}
	if fork {
		gitDir = o.rootDir
	}
	report, err := RunTriage(ctx, TriageConfig{
		RootDir:              o.rootDir,
		RepoURL:              o.repoURL,
		TargetRef:            o.targetRef,
		Release:              o.release,
		PreResolved:          preResolved,
		StateifyPackagesFile: resolvePath(o.rootDir, o.stateifyPackagesFile),
		Mask:                 mask,
		Patches:              patches,
		Source:               o.archiveSource(gitDir),
	})
	if err != nil {
		return err
	}
	if o.jsonOut {
		return writeJSON(stdout, report)
	}
	printTriageSummary(stdout, report)
	return nil
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	_, err = fmt.Fprintf(w, "%s\n", data)
	return err
}

func (o options) archiveSource(gitDir string) ArchiveSource {
	return ArchiveSource{ArchivePath: o.archivePath, CacheDir: o.cacheDir, GitDir: gitDir, Offline: o.offline}
}

// loadAuditConfig resolves the upstream commit from -ref or UPSTREAM_COMMIT and loads its tree.
func loadAuditConfig(ctx context.Context, o options, patches *PatchSet, mask *FileMask) (AuditConfig, error) {
	sha := o.targetRef
	if sha == "" {
		commit, err := ReadUpstreamCommit(o.rootDir)
		if err != nil {
			return AuditConfig{}, err
		}
		if err := ValidateManifest(o.rootDir, commit); err != nil {
			return AuditConfig{}, err
		}
		sha = commit
	}
	sha, err := ValidateCommitSHA(sha)
	if err != nil {
		return AuditConfig{}, err
	}

	gitDir := ""
	if fork, err := IsGitFork(ctx, o.rootDir); err != nil {
		return AuditConfig{}, err
	} else if fork {
		gitDir = o.rootDir
	}
	tree, err := o.archiveSource(gitDir).Load(ctx, sha)
	if err != nil {
		return AuditConfig{}, err
	}
	return AuditConfig{
		RootDir:     o.rootDir,
		Patches:     patches,
		Mask:        mask,
		Upstream:    tree,
		MaxRatio:    o.maxRatio,
		CountFences: o.countFences,
	}, nil
}

// auditMode compares the work tree with the upstream commit from -ref or UPSTREAM_COMMIT.
func auditMode(ctx context.Context, o options, patches *PatchSet, mask *FileMask, stdout, stderr io.Writer) error {
	cfg, err := loadAuditConfig(ctx, o, patches, mask)
	if err != nil {
		return err
	}
	report, err := RunAudit(cfg)
	printReport(stdout, report, o.maxRatio)
	if err != nil {
		printViolations(stderr, err, o.maxFindings)
		return fmt.Errorf("audit failed with %d finding(s)", countErrors(err))
	}
	fmt.Fprintln(stdout, "audit passed")
	return nil
}

// restoreMode undoes build-constraint and formatting edits that the allowlist does not require,
// then re-applies the edits that it does require.
func restoreMode(ctx context.Context, o options, patches *PatchSet, mask *FileMask, stdout io.Writer) error {
	cfg, err := loadAuditConfig(ctx, o, patches, mask)
	if err != nil {
		return err
	}
	restored, err := RestoreUnrequiredEdits(cfg)
	if err != nil {
		return err
	}
	report, err := RetagFiles(o.rootDir, patches)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "restore complete: restored=%d retagged=%d formatted_generated=%d\n", restored, report.Patched, report.Formatted)
	return nil
}

const (
	diffBudgetWarnNum = 4
	diffBudgetWarnDen = 5
)

func printReport(w io.Writer, r AuditReport, maxRatio float64) {
	commit := r.UpstreamCommit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	fmt.Fprintf(w, "upstream commit=%s baseline=%d go/asm files, %d lines (mask-excluded=%d)\n", commit, r.UpstreamBaseline, r.UpstreamBaselineLines, r.MaskExcluded)
	fmt.Fprintf(w, "tier1 (additive):  files=%d pkgs=%d\n", r.Tier1Count, r.Tier1PackageCount)
	fmt.Fprintf(w, "tier2 (siblings):  files=%d pkgs=%d upstream-shadows=%d shadow-edits=%d\n", r.Tier2Count, r.Tier2PackageCount, r.Tier2Shadows, r.Shadow)
	fmt.Fprintf(w, "tier2 (xplat):     files=%d loc=%d shared-pkgs=%d\n", r.Tier2XplatCount, r.Tier2XplatLOC, r.Tier2SharedPkgCount)
	fmt.Fprintf(w, "tier3 (upstream):  files=%d pristine=%d format-only=%d build-expand=%d seams=%d added=%d tests-added=%d\n",
		r.Tier3Count, r.Pristine, r.Format, r.Expand, r.Seam, r.Added, r.TestsAdded)
	fmt.Fprintf(w, "tier3 linux fences=%d (machine-derived, SPEC 2.3 retag)\n", r.Fence)
	fmt.Fprintf(w, "non-go (c/h/S/proto): pristine=%d protected=%d added=%d missing=%d (outside the budget)\n",
		r.NonGoPristine, r.NonGoProtected, r.NonGoAdded, r.NonGoMissing)
	fmt.Fprintf(w, "budget: modified=%d/%d lines (%.2f%% of limit %.2f%%; +%d/-%d); strict with fences=%d/%d (%.2f%%)\n",
		r.BudgetedLines, r.UpstreamBaselineLines, r.BudgetedRatio*100, maxRatio*100,
		r.BudgetedAddedLines, r.BudgetedDeletedLines,
		r.StrictLines, r.UpstreamBaselineLines, r.StrictRatio*100)
	if maxRatio > 0 && r.BudgetedRatio*diffBudgetWarnDen >= maxRatio*diffBudgetWarnNum && r.BudgetedRatio < maxRatio {
		fmt.Fprintf(w, "budget warning: %.2f%% reached >=80%% of limit %.2f%%\n", r.BudgetedRatio*100, maxRatio*100)
	}
	fmt.Fprintf(w, "touched files: %d/%d (%.2f%%); strict with fences=%.2f%%\n",
		r.Budgeted, r.UpstreamBaseline, r.FileBudgetedRatio*100, r.FileStrictRatio*100)
	for i, f := range r.AddedFiles {
		if i == 20 {
			fmt.Fprintf(w, "  ... %d more added files\n", len(r.AddedFiles)-i)
			break
		}
		fmt.Fprintf(w, "  added: %s\n", f)
	}
}

func flattenErrors(err error) []error {
	if err == nil {
		return nil
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		var out []error
		for _, e := range multi.Unwrap() {
			out = append(out, flattenErrors(e)...)
		}
		return out
	}
	return []error{err}
}

func countErrors(err error) int { return len(flattenErrors(err)) }

func printViolations(w io.Writer, err error, limit int) {
	all := flattenErrors(err)
	for i, e := range all {
		if limit > 0 && i == limit {
			fmt.Fprintf(w, "  ... %d more findings\n", len(all)-i)
			return
		}
		fmt.Fprintf(w, "  violation: %v\n", e)
	}
}

// syncMode implements SPEC 2.3. A git fork with shared history takes the merge path.
// Every other repository takes the archive overlay and receives an explicit notice.
func syncMode(ctx context.Context, o options, patches *PatchSet, mask *FileMask, stdout, stderr io.Writer) error {
	switch o.strategy {
	case "auto", "git", "archive":
	default:
		return fmt.Errorf("%w: %q", errUnknownStrategy, o.strategy)
	}

	var preResolved *UpstreamRefInfo
	if o.resolvedPath != "" {
		refs, err := LoadResolvedRefs(o.resolvedPath)
		if err != nil {
			return err
		}
		preResolved = &refs
	}

	gitDir := ""
	if o.strategy != "archive" {
		fork, err := IsGitFork(ctx, o.rootDir)
		if err != nil {
			return err
		}
		switch {
		case fork:
			gitDir = o.rootDir
			gitTargetRef := o.targetRef
			var resolvedTag, resolvedTagSHA string
			if preResolved != nil {
				gitTargetRef = preResolved.GoBranchSHA
				resolvedTag = preResolved.ReleaseTag
				resolvedTagSHA = preResolved.ReleaseTagSHA
			} else if o.targetRef == "" && o.release != "" {
				refs, resErr := ResolveTarget(ctx, o.repoURL, "", o.release)
				if resErr != nil {
					return resErr
				}
				preResolved = &refs
				gitTargetRef = refs.GoBranchSHA
				resolvedTag = refs.ReleaseTag
				resolvedTagSHA = refs.ReleaseTagSHA
			}
			manifest, err := GitSync(ctx, GitSyncConfig{
				RootDir:               o.rootDir,
				RemoteURL:             o.repoURL,
				TargetRef:             gitTargetRef,
				ResolvedReleaseTag:    resolvedTag,
				ResolvedReleaseTagSHA: resolvedTagSHA,
				MaxRatio:              o.maxRatio,
				Mask:                  mask,
				Patches:               patches,
				RegenStateify:         o.regenStateify,
				StateifyPackagesFile:  o.stateifyPackagesFile,
				Source:                o.archiveSource(""),
				Log:                   func(format string, args ...any) { fmt.Fprintf(stdout, format+"\n", args...) },
			})
			if err == nil {
				fmt.Fprintf(stdout, "sync complete (git merge, uncommitted): commit=%s\n", manifest.GoBranchSHA)
				printWatchlistNotice(stdout, manifest.WatchlistHits)
				return nil
			}
			if o.strategy == "git" || !errors.Is(err, errNoSharedHistory) {
				return err
			}
			fmt.Fprintf(stderr, "note: %v\nnote: falling back to the archive overlay; a literal `git merge upstream/go` cannot work here\n", err)
		case o.strategy == "git":
			return errNotGitFork
		default:
			fmt.Fprintln(stderr, "note: repository root is not a git work tree; using the archive overlay")
		}
	}

	inPlace := filepath.Clean(cmp.Or(o.destSubdir, ".")) == "."
	var auditReport AuditReport
	var rawAuditErr error
	var auditRan bool
	manifest, err := SyncUpstream(ctx, SyncConfig{
		RootDir:              o.rootDir,
		DestSubdir:           o.destSubdir,
		RepoURL:              o.repoURL,
		TargetRef:            o.targetRef,
		Release:              o.release,
		PreResolved:          preResolved,
		MaxRatio:             o.maxRatio,
		CountFences:          o.countFences,
		Audit:                inPlace,
		Mask:                 mask,
		Patches:              patches,
		RegenStateify:        o.regenStateify,
		StateifyPackagesFile: o.stateifyPackagesFile,
		Source:               o.archiveSource(gitDir),
		OnAudit: func(r AuditReport, auditErr error) {
			auditReport = r
			rawAuditErr = auditErr
			auditRan = true
		},
	})
	if rawAuditErr != nil {
		printReport(stdout, auditReport, o.maxRatio)
		printViolations(stderr, rawAuditErr, o.maxFindings)
		return fmt.Errorf("audit failed with %d finding(s): %w", countErrors(rawAuditErr), rawAuditErr)
	}
	if err != nil {
		printWatchlistNotice(stdout, manifest.WatchlistHits)
		return err
	}
	unchangedPart := ""
	if manifest.UnchangedFiles > 0 {
		unchangedPart = fmt.Sprintf(" unchanged=%d", manifest.UnchangedFiles)
	}
	fmt.Fprintf(stdout,
		"sync complete (archive overlay): commit=%s release=%s extracted=%d%s merged=%d deleted=%d protected_skipped=%d excluded_skipped=%d dest=%s\n",
		manifest.GoBranchSHA[:12], manifest.ReleaseTag, manifest.ExtractedFiles, unchangedPart, manifest.MergedFiles, manifest.DeletedFiles, manifest.ProtectedSkips, manifest.ExcludedSkips, manifest.DestDir,
	)
	printWatchlistNotice(stdout, manifest.WatchlistHits)
	if !inPlace {
		fmt.Fprintln(stdout, "run `go mod tidy`, then -mode=audit, then the five-target builds")
		return nil
	}
	if auditRan {
		printReport(stdout, auditReport, o.maxRatio)
		fmt.Fprintln(stdout, "audit passed")
	}
	fmt.Fprintln(stdout, "run `go mod tidy`, then the five-target builds")
	return nil
}

func resolvePath(rootDir, relOrAbs string) string {
	if filepath.IsAbs(relOrAbs) {
		return relOrAbs
	}
	return filepath.Join(rootDir, relOrAbs)
}
