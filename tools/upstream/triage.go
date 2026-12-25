package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"z.gfire.dev/gvx/tools/gostateify/stateify"
)

// Triage ring names returned in TriageReport.Ring.
const (
	Ring0Unlinked = "ring-0"
	Ring1Clean    = "ring-1"
	Ring2Audit    = "ring-2"
	Ring3Conflict = "ring-3"

	maxMarkdownListItems = 25
	reachabilityWorkers  = 4
)

// ReachablePackagesFunc resolves the set of repo-relative package directories
// linked by gvx deliverables across supported targets.
type ReachablePackagesFunc func(ctx context.Context, rootDir string) (map[string]bool, error)

// TriageConfig configures a read-only upstream release triage run.
type TriageConfig struct {
	RootDir              string
	RepoURL              string
	TargetRef            string
	Release              string
	PreResolved          *UpstreamRefInfo
	StateifyPackagesFile string
	Mask                 *FileMask
	Patches              *PatchSet
	Source               ArchiveSource
	ReachablePackages    ReachablePackagesFunc
}

// TriageReport classifies the delta between UPSTREAM_COMMIT and a target upstream release.
type TriageReport struct {
	Ring             string               `json:"ring"`
	OldSHA           string               `json:"old_sha"`
	GoBranchSHA      string               `json:"go_branch_sha"`
	ReleaseTag       string               `json:"release_tag"`
	ReleaseTagSHA    string               `json:"release_tag_sha"`
	ResolutionMode   string               `json:"resolution_mode,omitempty"`
	PendingTags      []string             `json:"pending_tags,omitempty"`
	AddedFiles       []string             `json:"added_files"`
	ModifiedFiles    []string             `json:"modified_files"`
	DeletedFiles     []string             `json:"deleted_files"`
	LinkedFiles      []string             `json:"linked_files"`
	UnlinkedFiles    []string             `json:"unlinked_files"`
	SeamFiles        []string             `json:"seam_files"`
	WatchlistHits    []WatchlistDomainHit `json:"watchlist_hits"`
	StateSchemaFiles []string             `json:"state_schema_files"`
	RunscPolicyFiles []string             `json:"runsc_policy_files"`
	SuggestE2EImages bool                 `json:"suggest_e2e_images,omitempty"`
	Conflicts        []string             `json:"conflicts"`
	StaleRules       []string             `json:"stale_rules"`
	MarkdownSummary  string               `json:"markdown_summary"`
}

// RunTriage performs a strictly read-only analysis of the upstream delta and classifies it into Ring 0..3.
func RunTriage(ctx context.Context, cfg TriageConfig) (TriageReport, error) {
	cfg.RootDir = cmp.Or(cfg.RootDir, ".")

	oldSHA, err := ReadUpstreamCommit(cfg.RootDir)
	if err != nil {
		return TriageReport{}, err
	}
	if err := ValidateManifest(cfg.RootDir, oldSHA); err != nil {
		return TriageReport{}, err
	}

	var refs UpstreamRefInfo
	if cfg.PreResolved != nil {
		refs = *cfg.PreResolved
	} else {
		refs, err = ResolveTarget(ctx, cfg.RepoURL, cfg.TargetRef, cfg.Release)
		if err != nil {
			return TriageReport{}, err
		}
	}

	newTree, err := cfg.Source.Load(ctx, refs.GoBranchSHA)
	if err != nil {
		return TriageReport{}, err
	}

	oldTree := newTree
	if oldSHA != refs.GoBranchSHA {
		baseSource := cfg.Source
		baseSource.ArchivePath = ""
		oldTree, err = baseSource.Load(ctx, oldSHA)
		if err != nil {
			return TriageReport{}, fmt.Errorf("load base upstream commit %s: %w", oldSHA, err)
		}
	}

	manifest, delta, err := mergeMaskedTreeWithOptions(ctx, mergeRequest{
		oldTree:  oldTree,
		newTree:  newTree,
		destRoot: cfg.RootDir,
		mask:     cfg.Mask,
		patches:  cfg.Patches,
		opts:     mergeOptions{dryRun: true},
	})
	if err != nil {
		return TriageReport{}, err
	}

	reachableFn := cfg.ReachablePackages
	if reachableFn == nil {
		reachableFn = ComputeReachablePackages
	}
	reachable, err := reachableFn(ctx, cfg.RootDir)
	if err != nil {
		return TriageReport{}, fmt.Errorf("compute reachable packages: %w", err)
	}

	var stateifyPkgs []string
	if cfg.StateifyPackagesFile != "" {
		pkgFile := resolvePath(cfg.RootDir, cfg.StateifyPackagesFile)
		stateifyPkgs, err = stateify.ReadPackageDirs(pkgFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return TriageReport{}, fmt.Errorf("read stateify packages: %w", err)
		}
	}

	report := buildTriageReport(triageBuildInput{
		rootDir:      cfg.RootDir,
		oldSHA:       oldSHA,
		refs:         refs,
		delta:        delta,
		conflicts:    manifest.Conflicts,
		newTree:      newTree,
		mask:         cfg.Mask,
		patches:      cfg.Patches,
		stateifyPkgs: stateifyPkgs,
		reachable:    reachable,
	})
	return report, nil
}

type triageBuildInput struct {
	rootDir      string
	oldSHA       string
	refs         UpstreamRefInfo
	delta        mergeDelta
	conflicts    []string
	newTree      *UpstreamTree
	mask         *FileMask
	patches      *PatchSet
	stateifyPkgs []string
	reachable    map[string]bool
}

func buildTriageReport(in triageBuildInput) TriageReport {
	allChanged := make([]string, 0, len(in.delta.added)+len(in.delta.modified)+len(in.delta.deleted))
	allChanged = append(allChanged, in.delta.added...)
	allChanged = append(allChanged, in.delta.modified...)
	allChanged = append(allChanged, in.delta.deleted...)
	slices.Sort(allChanged)
	allChanged = slices.Compact(allChanged)

	linked := make([]string, 0)
	unlinked := make([]string, 0)
	seams := make([]string, 0)

	for _, rel := range allChanged {
		if isLinkedFile(rel, in.reachable) {
			linked = append(linked, rel)
		} else {
			unlinked = append(unlinked, rel)
		}
		if in.patches != nil {
			if rule, ok := in.patches.Lookup(rel); ok && rule.Kind == PatchSeam {
				seams = append(seams, rel)
			}
		}
	}

	conflicts := nonNilSlice(in.conflicts)
	staleRules := findStaleRulesForDeleted(in.delta.deleted, in.newTree, in.mask, in.patches)
	staleStateify := findStaleStateifyPackages(in, conflicts)
	if len(staleStateify) > 0 {
		staleRules = append(staleRules, staleStateify...)
		slices.Sort(staleRules)
		staleRules = slices.Compact(staleRules)
	}

	nonTestChanged := collectNonTestChanged(in.delta)
	watchlistHits := GroupWatchlistHits(nonTestChanged)
	stateSchemaFiles := collectStateSchemaFiles(linked)
	runscPolicyFiles := FilterRunscPolicyPaths(nonTestChanged)
	suggestE2EImages := HasE2EImagesTrigger(nonTestChanged)

	ring := classifyTriageRing(linked, seams, watchlistHits, conflicts, staleRules)
	report := TriageReport{
		Ring:             ring,
		OldSHA:           in.oldSHA,
		GoBranchSHA:      in.refs.GoBranchSHA,
		ReleaseTag:       in.refs.ReleaseTag,
		ReleaseTagSHA:    in.refs.ReleaseTagSHA,
		ResolutionMode:   in.refs.ResolutionMode,
		PendingTags:      in.refs.PendingTags,
		AddedFiles:       nonNilSlice(in.delta.added),
		ModifiedFiles:    nonNilSlice(in.delta.modified),
		DeletedFiles:     nonNilSlice(in.delta.deleted),
		LinkedFiles:      linked,
		UnlinkedFiles:    unlinked,
		SeamFiles:        seams,
		WatchlistHits:    watchlistHits,
		StateSchemaFiles: stateSchemaFiles,
		RunscPolicyFiles: runscPolicyFiles,
		SuggestE2EImages: suggestE2EImages,
		Conflicts:        conflicts,
		StaleRules:       staleRules,
	}
	report.MarkdownSummary = renderTriageMarkdown(report)
	return report
}

func collectStateSchemaFiles(linked []string) []string {
	out := make([]string, 0)
	for _, rel := range linked {
		if strings.HasSuffix(path.Base(rel), "_state_autogen.go") {
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func isStateifySourceFile(name string) bool {
	return strings.HasSuffix(name, ".go") &&
		!strings.HasSuffix(name, "_test.go") &&
		!strings.HasSuffix(name, "_state_autogen.go")
}

func findStaleStateifyPackages(in triageBuildInput, conflicts []string) []string {
	if len(in.stateifyPkgs) == 0 || len(in.delta.deleted) == 0 {
		return nil
	}
	deletedNonConflict, candidates := collectDeletedStateifyCandidates(in.delta.deleted, conflicts, in.stateifyPkgs)
	if len(candidates) == 0 {
		return nil
	}
	pruneLiveStateifyCandidates(in.newTree, in.mask, candidates)

	var stale []string
	for pkgDir := range candidates {
		if hasSurvivingLocalStateifySource(in.rootDir, pkgDir, deletedNonConflict) {
			continue
		}
		stale = append(stale, "gostateify:"+pkgDir)
	}
	slices.Sort(stale)
	return stale
}

func collectDeletedStateifyCandidates(deleted, conflicts, stateifyPkgs []string) (deletedNonConflict, candidates map[string]bool) {
	conflictSet := make(map[string]bool, len(conflicts))
	for _, c := range conflicts {
		conflictSet[c] = true
	}
	deletedNonConflict = make(map[string]bool, len(deleted))
	deletedDirs := make(map[string]bool)
	for _, rel := range deleted {
		if conflictSet[rel] {
			continue
		}
		deletedNonConflict[rel] = true
		if isStateifySourceFile(path.Base(rel)) {
			deletedDirs[path.Dir(rel)] = true
		}
	}
	candidates = make(map[string]bool)
	for _, pkgDir := range stateifyPkgs {
		if deletedDirs[pkgDir] {
			candidates[pkgDir] = true
		}
	}
	return deletedNonConflict, candidates
}

func pruneLiveStateifyCandidates(newTree *UpstreamTree, mask *FileMask, candidates map[string]bool) {
	if newTree == nil {
		return
	}
	for rel := range newTree.Files {
		pkgDir := path.Dir(rel)
		if !candidates[pkgDir] || !isStateifySourceFile(path.Base(rel)) {
			continue
		}
		if mask != nil && mask.Decide(rel) != MaskInclude {
			continue
		}
		delete(candidates, pkgDir)
	}
}

func hasSurvivingLocalStateifySource(rootDir, pkgDir string, deletedNonConflict map[string]bool) bool {
	if rootDir == "" {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(rootDir, filepath.FromSlash(pkgDir)))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || !isStateifySourceFile(entry.Name()) {
			continue
		}
		if !deletedNonConflict[path.Join(pkgDir, entry.Name())] {
			return true
		}
	}
	return false
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return make([]string, 0)
	}
	return s
}

func isLinkedFile(rel string, reachable map[string]bool) bool {
	if rel == "go.mod" || rel == "go.sum" {
		return true
	}
	if isTestFile(rel) {
		return false
	}
	return reachable[path.Dir(rel)]
}

func findStaleRulesForDeleted(deleted []string, newTree *UpstreamTree, mask *FileMask, patches *PatchSet) []string {
	stale := make([]string, 0)
	if patches == nil || len(deleted) == 0 {
		return stale
	}
	fileStale, candidateDirs, candidateTrees := collectDeletedRuleCandidates(deleted, patches)
	stale = append(stale, fileStale...)
	if newTree != nil && (len(candidateDirs) > 0 || len(candidateTrees) > 0) {
		pruneLiveDirTreeRules(newTree, mask, candidateDirs, candidateTrees)
		for _, rule := range candidateDirs {
			stale = append(stale, rule.Path)
		}
		for _, rule := range candidateTrees {
			stale = append(stale, rule.Path)
		}
	}
	slices.Sort(stale)
	return slices.Compact(stale)
}

func collectDeletedRuleCandidates(deleted []string, patches *PatchSet) (fileStale []string, dirs, trees map[string]Patch) {
	dirs = make(map[string]Patch)
	trees = make(map[string]Patch)
	for _, rel := range deleted {
		if _, ok := patches.files[rel]; ok {
			fileStale = append(fileStale, rel)
			continue
		}
		dirKey := path.Dir(rel) + "/"
		if rule, ok := patches.dirs[dirKey]; ok {
			dirs[dirKey] = rule
		}
		for dir := path.Dir(rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
			treeKey := dir + "/"
			if rule, ok := patches.trees[treeKey]; ok {
				trees[treeKey] = rule
			}
		}
	}
	return fileStale, dirs, trees
}

func pruneLiveDirTreeRules(newTree *UpstreamTree, mask *FileMask, dirs, trees map[string]Patch) {
	for rel := range newTree.Files {
		if !isGoSource(rel) || ClassifyFile(rel) != Tier3Upstream {
			continue
		}
		if mask != nil && mask.Decide(rel) != MaskInclude {
			continue
		}
		delete(dirs, path.Dir(rel)+"/")
		for dir := path.Dir(rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
			delete(trees, dir+"/")
		}
	}
}

func classifyTriageRing(linked, seams []string, watchlist []WatchlistDomainHit, conflicts, staleRules []string) string {
	switch {
	case len(conflicts) > 0 || len(staleRules) > 0:
		return Ring3Conflict
	case len(seams) > 0 || len(watchlist) > 0:
		return Ring2Audit
	case len(linked) > 0:
		return Ring1Clean
	default:
		return Ring0Unlinked
	}
}

type goListQuery struct {
	dir      string
	goos     string
	goarch   string
	tags     string
	gowork   string
	patterns []string
}

type goListPackage struct {
	Dir        string `json:"Dir"`
	ImportPath string `json:"ImportPath"`
	Error      *struct {
		Err string `json:"Err"`
	} `json:"Error"`
	DepsErrors []struct {
		Err string `json:"Err"`
	} `json:"DepsErrors"`
}

// ComputeReachablePackages queries go list across supported production targets
// (including nvproxy and ext/ when present) and returns the repo-relative package
// directories linked by gvx deliverables.
func ComputeReachablePackages(ctx context.Context, rootDir string) (map[string]bool, error) {
	return computeReachablePackagesForPatterns(ctx, rootDir, []string{"./cmd/rungvx", "./pkg/gvx/..."})
}

func computeReachablePackagesForPatterns(ctx context.Context, rootDir string, rootPatterns []string) (map[string]bool, error) {
	absRoot, err := canonicalPath(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve root %s: %w", rootDir, err)
	}

	queries := buildReachabilityQueries(absRoot, rootPatterns)
	type queryResult struct {
		dirs []string
		err  error
	}
	results := make([]queryResult, len(queries))

	sem := make(chan struct{}, reachabilityWorkers)
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		go func(idx int, query goListQuery) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dirs, qErr := runGoListQuery(ctx, absRoot, query)
			results[idx] = queryResult{dirs: dirs, err: qErr}
		}(i, q)
	}
	wg.Wait()

	reachable := make(map[string]bool)
	var errs []error
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		for _, relDir := range r.dirs {
			reachable[relDir] = true
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return reachable, nil
}

func buildReachabilityQueries(absRoot string, rootPatterns []string) []goListQuery {
	targets := []buildTarget{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "arm64"},
		{"windows", "amd64"},
		{"windows", "arm64"},
		{"android", "arm64"},
	}
	queries := make([]goListQuery, 0, len(targets)*2+4)
	for _, t := range targets {
		queries = append(queries, goListQuery{
			dir:      absRoot,
			goos:     t.goos,
			goarch:   t.goarch,
			gowork:   "off",
			patterns: rootPatterns,
		})
	}
	if dirExists(filepath.Join(absRoot, "pkg", "sentry", "devices", "nvproxy")) {
		for _, t := range linuxTargets {
			queries = append(queries, goListQuery{
				dir:      absRoot,
				goos:     t.goos,
				goarch:   t.goarch,
				tags:     "nvproxy",
				gowork:   "off",
				patterns: []string{"./pkg/gvx/...", "./pkg/sentry/devices/nvproxy/..."},
			})
		}
	}

	extDir := filepath.Join(absRoot, "ext")
	if fileExists(filepath.Join(extDir, "go.mod")) {
		gowork := "off"
		if fileExists(filepath.Join(extDir, "go.work")) {
			gowork = filepath.Join(extDir, "go.work")
		}
		extPatterns := []string{"./cmd/rungvx", "./extensions/..."}
		for _, t := range targets {
			queries = append(queries, goListQuery{
				dir:      extDir,
				goos:     t.goos,
				goarch:   t.goarch,
				tags:     "ext_all",
				gowork:   gowork,
				patterns: extPatterns,
			})
		}
		for _, t := range linuxTargets {
			queries = append(queries, goListQuery{
				dir:      extDir,
				goos:     t.goos,
				goarch:   t.goarch,
				tags:     "ext_all,nvproxy",
				gowork:   gowork,
				patterns: extPatterns,
			})
		}
	}
	return queries
}

func runGoListQuery(ctx context.Context, absRoot string, q goListQuery) ([]string, error) {
	args := []string{"list", "-e", "-json=Dir,ImportPath,Error,DepsErrors", "-deps"}
	if q.tags != "" {
		args = append(args, "-tags", q.tags)
	}
	args = append(args, q.patterns...)

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = q.dir
	cmd.Env = append(os.Environ(),
		"GOOS="+q.goos,
		"GOARCH="+q.goarch,
		"CGO_ENABLED=0",
		"GOWORK="+q.gowork,
	)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list (%s/%s tags=%q dir=%s): %w: %s", q.goos, q.goarch, q.tags, q.dir, err, strings.TrimSpace(stderr.String()))
	}
	return decodeGoListPackages(&stdout, absRoot, q)
}

func decodeGoListPackages(r io.Reader, absRoot string, q goListQuery) ([]string, error) {
	dec := json.NewDecoder(r)
	var relDirs []string
	for {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			if errors.Is(err, io.EOF) {
				return relDirs, nil
			}
			return nil, fmt.Errorf("decode go list JSON (%s/%s): %w", q.goos, q.goarch, err)
		}
		if err := checkGoListPackageErrors(pkg, q); err != nil {
			return nil, err
		}
		if relSlash, ok := packageRelDir(absRoot, pkg.Dir); ok {
			relDirs = append(relDirs, relSlash)
		}
	}
}

func checkGoListPackageErrors(pkg goListPackage, q goListQuery) error {
	if pkg.Error != nil && !isBenignGoListError(pkg.Error.Err) {
		return fmt.Errorf("go list package error (%s/%s %s): %s", q.goos, q.goarch, pkg.ImportPath, pkg.Error.Err)
	}
	for _, depErr := range pkg.DepsErrors {
		if !isBenignGoListError(depErr.Err) {
			return fmt.Errorf("go list dep error (%s/%s %s): %s", q.goos, q.goarch, pkg.ImportPath, depErr.Err)
		}
	}
	return nil
}

func packageRelDir(absRoot, dir string) (string, bool) {
	if dir == "" {
		return "", false
	}
	pkgDir, err := canonicalPath(dir)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, pkgDir)
	if err != nil {
		return "", false
	}
	relSlash := filepath.ToSlash(rel)
	if relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", false
	}
	return relSlash, true
}

func isBenignGoListError(msg string) bool {
	return strings.Contains(msg, "build constraints exclude all Go files") ||
		strings.Contains(msg, "no Go files in") ||
		strings.Contains(msg, "matched no packages")
}

func canonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func renderTriageMarkdown(r TriageReport) string {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "## Upstream Sync Triage (`%s`)\n\n", r.Ring)
	fmt.Fprintf(&buf, "| Field | Value |\n")
	fmt.Fprintf(&buf, "| :--- | :--- |\n")
	fmt.Fprintf(&buf, "| Classification | `%s` |\n", r.Ring)
	if r.ReleaseTagSHA != "" {
		fmt.Fprintf(&buf, "| Release tag | `%s` (`%s`) |\n", cmp.Or(r.ReleaseTag, "none"), shortSHA(r.ReleaseTagSHA))
	} else {
		fmt.Fprintf(&buf, "| Release tag | `%s` |\n", cmp.Or(r.ReleaseTag, "none"))
	}
	fmt.Fprintf(&buf, "| Upstream commit | `%s` to `%s` |\n", shortSHA(r.OldSHA), shortSHA(r.GoBranchSHA))
	if r.ResolutionMode != "" {
		fmt.Fprintf(&buf, "| Resolution mode | `%s` |\n", r.ResolutionMode)
	}
	fmt.Fprintf(&buf, "| Masked delta | +%d added, ~%d modified, -%d deleted |\n", len(r.AddedFiles), len(r.ModifiedFiles), len(r.DeletedFiles))
	fmt.Fprintf(&buf, "| Reachability | %d linked, %d unlinked |\n", len(r.LinkedFiles), len(r.UnlinkedFiles))
	fmt.Fprintf(&buf, "| Audit triggers | %d seam(s), %d watchlist domain(s), %d conflict(s), %d stale rule(s) |\n",
		len(r.SeamFiles), len(r.WatchlistHits), len(r.Conflicts), len(r.StaleRules))

	if len(r.PendingTags) > 0 {
		fmt.Fprintf(&buf, "\nPending upstream tags not present on `refs/heads/go`: %s\n", formatCodeList(r.PendingTags))
	}
	writeMarkdownSection(&buf, "Predicted Conflicts", r.Conflicts)
	writeMarkdownSection(&buf, "Stale Allowlist and Stateify Rules", r.StaleRules)
	writeMarkdownSection(&buf, "Touched Tier 3 Seams", r.SeamFiles)
	if len(r.WatchlistHits) > 0 {
		buf.WriteString("\n### Semantic Watchlist Hits\n\n")
		for _, hit := range r.WatchlistHits {
			fmt.Fprintf(&buf, "- `%s` (audit: %s)\n", hit.Domain, hit.AuditTargets)
			writeMarkdownList(&buf, "  ", hit.Files)
		}
	}
	writeTriageAdvisoryMarkdown(&buf, r)
	writeMarkdownSection(&buf, "Linked Changed Files", r.LinkedFiles)
	writeMarkdownSection(&buf, "Unlinked Changed Files", r.UnlinkedFiles)
	return buf.String()
}

func writeTriageAdvisoryMarkdown(buf *bytes.Buffer, r TriageReport) {
	if len(r.StateSchemaFiles) > 0 {
		pkgs := make([]string, 0, len(r.StateSchemaFiles))
		for _, f := range r.StateSchemaFiles {
			pkgs = append(pkgs, path.Dir(f))
		}
		slices.Sort(pkgs)
		pkgs = slices.Compact(pkgs)
		buf.WriteString("\n### Checkpoint Compatibility Notice\n\n")
		fmt.Fprintf(buf, "Linked upstream stateify files changed in %d package(s). Verify checkpoint load compatibility and note any schema break in `CHANGELOG.md`:\n\n", len(pkgs))
		writeMarkdownList(buf, "", pkgs)
	}
	if len(r.RunscPolicyFiles) > 0 {
		buf.WriteString("\n### Upstream Sandbox Default Changes (Advisory)\n\n")
		buf.WriteString("Unlinked `runsc/boot` policy files changed. Evaluate whether sandbox defaults should be ported to `pkg/netbackend` or `pkg/gvx`:\n\n")
		writeMarkdownList(buf, "", r.RunscPolicyFiles)
	}
	if r.SuggestE2EImages {
		buf.WriteString("\n### Recommended Extended Verification\n\n")
		buf.WriteString("- Dispatch `e2e-images.yml` before merge because `sys`, `cgroup2fs`, `netfilter`, or `netlink` files changed.\n")
	}
}

func writeMarkdownSection(buf *bytes.Buffer, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(buf, "\n### %s (%d)\n\n", title, len(items))
	writeMarkdownList(buf, "", items)
}

func writeMarkdownList(buf *bytes.Buffer, indent string, items []string) {
	for i, item := range items {
		if i == maxMarkdownListItems {
			fmt.Fprintf(buf, "%s- ... %d more\n", indent, len(items)-i)
			break
		}
		fmt.Fprintf(buf, "%s- `%s`\n", indent, item)
	}
}

func formatCodeList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = "`" + item + "`"
	}
	return strings.Join(quoted, ", ")
}

func printTriageSummary(w io.Writer, r TriageReport) {
	fmt.Fprintf(w, "triage: ring=%s release=%s commit=%s->%s mode=%s delta=+%d/~%d/-%d linked=%d unlinked=%d seams=%d watchlist_domains=%d state_schema=%d conflicts=%d stale_rules=%d\n",
		r.Ring, cmp.Or(r.ReleaseTag, "none"), shortSHA(r.OldSHA), shortSHA(r.GoBranchSHA),
		cmp.Or(r.ResolutionMode, "unknown"),
		len(r.AddedFiles), len(r.ModifiedFiles), len(r.DeletedFiles),
		len(r.LinkedFiles), len(r.UnlinkedFiles),
		len(r.SeamFiles), len(r.WatchlistHits), len(r.StateSchemaFiles), len(r.Conflicts), len(r.StaleRules))
	if len(r.PendingTags) > 0 {
		fmt.Fprintf(w, "  pending tags: %s\n", strings.Join(r.PendingTags, ", "))
	}
	for _, c := range r.Conflicts {
		fmt.Fprintf(w, "  conflict: %s\n", c)
	}
	for _, s := range r.StaleRules {
		fmt.Fprintf(w, "  stale-rule: %s\n", s)
	}
	for _, s := range r.SeamFiles {
		fmt.Fprintf(w, "  seam: %s\n", s)
	}
	for _, h := range r.WatchlistHits {
		fmt.Fprintf(w, "  watchlist[%s] (%d): audit %s\n", h.Domain, len(h.Files), h.AuditTargets)
	}
	for _, f := range r.RunscPolicyFiles {
		fmt.Fprintf(w, "  advisory runsc-policy: %s\n", f)
	}
	if r.SuggestE2EImages {
		fmt.Fprintln(w, "  advisory: suggest_e2e_images=true (dispatch e2e-images.yml)")
	}
}
