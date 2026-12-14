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

// Command difflint runs external linters (gglint, sloplint) strictly scoped to
// gvx-owned files (PROTECT rules in tools/upstream/file_mask.txt), filtering
// findings down to added lines and newly added functions while suppressing
// upstream gVisor code, generated files, and pre-existing functions.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/build"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

type config struct {
	baseRev        string
	headRev        string
	maskPath       string
	gglintBin      string
	sloplintBin    string
	sloplintFailOn string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.baseRev, "base", "", "base git revision for diff scoping")
	flag.StringVar(&cfg.headRev, "head", "HEAD", "head git revision for diff scoping")
	flag.StringVar(&cfg.maskPath, "mask", "tools/upstream/file_mask.txt", "path to upstream file_mask.txt")
	flag.StringVar(&cfg.gglintBin, "gglint", "", "path to gglint binary")
	flag.StringVar(&cfg.sloplintBin, "sloplint", "", "path to sloplint binary")
	flag.StringVar(&cfg.sloplintFailOn, "sloplint-fail-on", "major", "minimum sloplint severity to fail on")
	flag.Parse()

	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "difflint: %v\n", err)
		os.Exit(1)
	}
}

func run(cfg config) error {
	if cfg.baseRev == "" {
		return errors.New("-base is required")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getwd: %w", err)
	}
	mask, err := loadProtectMask(cfg.maskPath)
	if err != nil {
		return fmt.Errorf("load mask %s: %w", cfg.maskPath, err)
	}
	mergeBase, err := resolveMergeBase(cfg.baseRev, cfg.headRev)
	if err != nil {
		return err
	}
	scopes, err := collectOwnedScopes(cwd, mergeBase, cfg.headRev, mask)
	if err != nil {
		return err
	}
	if len(scopes) == 0 {
		_, _ = fmt.Println("difflint: no changed gvx-owned source files; skipping external linters")
		return nil
	}

	// Pin an isolated empty TOML config outside the checkout so untrusted PRs
	// cannot inject repo-local gglint.toml or sloplint.toml overrides.
	emptyCfg, cleanup, err := createEmptyConfigFile()
	if err != nil {
		return err
	}
	defer cleanup()

	ggFailed, err := runGGPhase(cwd, cfg, mergeBase, emptyCfg, scopes)
	if err != nil {
		return err
	}
	slopFailed, err := runSlopPhase(cwd, cfg, emptyCfg, scopes)
	if err != nil {
		return err
	}
	if ggFailed || slopFailed {
		return errors.New("external diff-scoped lint failed")
	}
	return nil
}

func createEmptyConfigFile() (string, func(), error) {
	dir, err := os.MkdirTemp("", "difflint-cfg-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp config dir: %w", err)
	}
	cfgPath := filepath.Join(dir, "empty.toml")
	if err := os.WriteFile(cfgPath, nil, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, fmt.Errorf("write empty config: %w", err)
	}
	return cfgPath, func() { _ = os.RemoveAll(dir) }, nil
}

func runGGPhase(cwd string, cfg config, mergeBase, emptyCfg string, scopes map[string]*fileScope) (bool, error) {
	if cfg.gglintBin == "" {
		return false, nil
	}
	kept, suppressed, err := runGGLint(cwd, cfg.gglintBin, mergeBase, emptyCfg, scopes)
	if err != nil {
		return false, err
	}
	for _, f := range kept {
		fmt.Printf("[gglint] %s:%d:%d: %s [%s]\n", f.Path, f.Line, f.Column, f.Message, f.Rule)
	}
	_, _ = fmt.Printf("difflint(gglint): %d finding(s) on added lines/functions (%d suppressed)\n", len(kept), suppressed)
	return len(kept) > 0, nil
}

func runSlopPhase(cwd string, cfg config, emptyCfg string, scopes map[string]*fileScope) (bool, error) {
	if cfg.sloplintBin == "" {
		return false, nil
	}
	minRank := severityRank(cfg.sloplintFailOn)
	if minRank == 0 {
		return false, fmt.Errorf("invalid -sloplint-fail-on value %q", cfg.sloplintFailOn)
	}
	kept, suppressed, err := runSloplint(cwd, cfg.sloplintBin, emptyCfg, minRank, scopes)
	if err != nil {
		return false, err
	}
	for _, f := range kept {
		fmt.Printf("[sloplint] %s:%d:%d: %s/%s: %s [%s]\n", f.Path, f.Line, f.Column, f.Severity, f.Confidence, f.Message, f.Rule)
		if f.Fix != "" {
			fmt.Printf("  fix: %s\n", f.Fix)
		}
	}
	_, _ = fmt.Printf("difflint(sloplint): %d finding(s) at %s+ on added lines/functions (%d suppressed)\n",
		len(kept), cfg.sloplintFailOn, suppressed)
	return len(kept) > 0, nil
}

func resolveMergeBase(baseRev, headRev string) (string, error) {
	if strings.HasPrefix(baseRev, "-") || strings.HasPrefix(headRev, "-") {
		return "", errors.New("git revisions must not start with '-'")
	}
	out, err := gitBytes("merge-base", baseRev, headRev)
	if err != nil {
		return "", fmt.Errorf("git merge-base %s %s: %w", baseRev, headRev, err)
	}
	mb := strings.TrimSpace(string(out))
	if mb == "" {
		return "", fmt.Errorf("empty merge-base for %s and %s", baseRev, headRev)
	}
	return mb, nil
}

func collectOwnedScopes(cwd, mergeBase, headRev string, mask *protectMask) (map[string]*fileScope, error) {
	revRange := mergeBase + ".." + headRev
	statusRaw, err := gitBytes("-c", "core.quotepath=false", "-c", "diff.noprefix=false",
		"diff", "--name-status", "-z", "--no-renames", revRange)
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status: %w", err)
	}
	addedByFile, err := gitAddedLines(revRange)
	if err != nil {
		return nil, err
	}

	scopes := make(map[string]*fileScope)
	for _, entry := range parseNulNameStatus(statusRaw) {
		if sc := buildOwnedFileScope(cwd, mergeBase, entry, mask, addedByFile); sc != nil {
			scopes[sc.relPath] = sc
		}
	}
	return scopes, nil
}

func buildOwnedFileScope(cwd, mergeBase string, entry statusEntry, mask *protectMask, addedByFile map[string]map[int]bool) *fileScope {
	if strings.HasPrefix(entry.status, "D") {
		return nil
	}
	rel := normalizeRelPath(cwd, entry.path)
	if !mask.isProtected(rel) || isGeneratedPath(rel) {
		return nil
	}
	info, statErr := os.Stat(rel)
	if statErr != nil || info.IsDir() {
		return nil
	}
	if strings.HasSuffix(rel, ".go") && hasGeneratedHeader(rel) {
		return nil
	}
	added := addedByFile[rel]
	if added == nil {
		added = make(map[int]bool)
	}
	sc := &fileScope{
		relPath:        rel,
		isNew:          entry.status == "A",
		addedLines:     added,
		addedFuncLines: make(map[int]bool),
	}
	if strings.HasSuffix(rel, ".go") && !sc.isNew {
		if newSrc, readErr := os.ReadFile(rel); readErr == nil {
			baseSrc, _ := gitBytes("show", mergeBase+":"+rel)
			sc.addedFuncLines = computeAddedGoFuncLines(rel, baseSrc, newSrc, sc.addedLines)
		}
	}
	return sc
}

func gitAddedLines(revRange string) (map[string]map[int]bool, error) {
	diffRaw, err := gitBytes("-c", "core.quotepath=false", "-c", "diff.noprefix=false",
		"diff", "-U0", "--no-renames", revRange)
	if err != nil {
		return nil, fmt.Errorf("git diff -U0: %w", err)
	}
	return parseAddedLines(string(diffRaw)), nil
}

func gitBytes(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func hasBuildableGoFiles(dir string) bool {
	pkg, err := build.Default.ImportDir(dir, 0)
	if err != nil {
		return false
	}
	return len(pkg.GoFiles)+len(pkg.CgoFiles)+len(pkg.TestGoFiles)+len(pkg.XTestGoFiles) > 0
}

// findModuleDir returns the nearest ancestor directory (slash-separated, "." for
// repo root) containing a go.mod file so nested modules run gglint inside their
// own module root.
func findModuleDir(relDir string) string {
	cur := path.Clean(relDir)
	for {
		modFile := "go.mod"
		if cur != "." {
			modFile = filepath.Join(filepath.FromSlash(cur), "go.mod")
		}
		if info, err := os.Stat(modFile); err == nil && !info.IsDir() {
			return cur
		}
		if cur == "." || cur == "/" {
			return "."
		}
		cur = path.Dir(cur)
	}
}

func groupPackagesByModule(scopes map[string]*fileScope) map[string][]string {
	byMod := make(map[string]map[string]struct{})
	for rel := range scopes {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		dir := path.Dir(rel)
		if !hasBuildableGoFiles(dir) {
			continue
		}
		modDir := findModuleDir(dir)
		pkgRel := "."
		if modDir == "." {
			if dir != "." {
				pkgRel = "./" + dir
			}
		} else if dir != modDir {
			pkgRel = "./" + strings.TrimPrefix(dir, modDir+"/")
		}
		if byMod[modDir] == nil {
			byMod[modDir] = make(map[string]struct{})
		}
		byMod[modDir][pkgRel] = struct{}{}
	}
	out := make(map[string][]string, len(byMod))
	for modDir, set := range byMod {
		pkgs := make([]string, 0, len(set))
		for p := range set {
			pkgs = append(pkgs, p)
		}
		slices.Sort(pkgs)
		out[modDir] = pkgs
	}
	return out
}

func runGGLint(cwd, bin, mergeBase, emptyCfg string, scopes map[string]*fileScope) ([]ggFinding, int, error) {
	byMod := groupPackagesByModule(scopes)
	if len(byMod) == 0 {
		return nil, 0, nil
	}
	modDirs := make([]string, 0, len(byMod))
	for m := range byMod {
		modDirs = append(modDirs, m)
	}
	slices.Sort(modDirs)

	var kept []ggFinding
	suppressed := 0
	for _, modDir := range modDirs {
		args := append([]string{"run", "-config", emptyCfg, "-format", "json", "-new-from-rev", mergeBase}, byMod[modDir]...)
		stdout, stderr, exitCode, err := runLinterCmd(modDir, bin, args)
		if err != nil {
			return nil, 0, fmt.Errorf("gglint exec (%s): %w", modDir, err)
		}
		if exitCode != 0 && exitCode != 1 {
			return nil, 0, fmt.Errorf("gglint exited %d (%s): %s", exitCode, modDir, strings.TrimSpace(stderr))
		}
		var rep ggReport
		if err := json.Unmarshal(stdout, &rep); err != nil {
			return nil, 0, fmt.Errorf("parse gglint json (%s): %w (stderr=%s)", modDir, err, strings.TrimSpace(stderr))
		}
		for _, f := range rep.Findings {
			f.Path = remapModulePath(cwd, modDir, f.Path)
			if keepGGFinding(cwd, f, scopes) {
				kept = append(kept, f)
			} else {
				suppressed++
			}
		}
	}
	return kept, suppressed, nil
}

func remapModulePath(cwd, modDir, findingPath string) string {
	norm := normalizeRelPath(cwd, findingPath)
	if modDir == "." || filepath.IsAbs(findingPath) {
		return norm
	}
	if strings.HasPrefix(norm, modDir+"/") || norm == modDir {
		return norm
	}
	return path.Join(modDir, norm)
}

func runSloplint(cwd, bin, emptyCfg string, minRank int, scopes map[string]*fileScope) ([]slopFinding, int, error) {
	files := make([]string, 0, len(scopes))
	for rel := range scopes {
		if !isSloplintSourceFile(rel) {
			continue
		}
		// Prefix with "./" alongside "--" so filenames starting with "-" cannot
		// be parsed as CLI flags.
		files = append(files, "./"+rel)
	}
	slices.Sort(files)
	if len(files) == 0 {
		return nil, 0, nil
	}

	args := append([]string{
		"check",
		"--config", emptyCfg,
		"--format", "json",
		"--root", ".",
		"--strictness", "standard",
		"--fail-on", "never",
		"--no-cache",
		"--",
	}, files...)
	stdout, stderr, exitCode, err := runLinterCmd(".", bin, args)
	if err != nil {
		return nil, 0, fmt.Errorf("sloplint exec: %w", err)
	}
	if exitCode != 0 && exitCode != 1 {
		return nil, 0, fmt.Errorf("sloplint exited %d: %s", exitCode, strings.TrimSpace(stderr))
	}
	var rep slopReport
	if err := json.Unmarshal(stdout, &rep); err != nil {
		return nil, 0, fmt.Errorf("parse sloplint json: %w (stderr=%s)", err, strings.TrimSpace(stderr))
	}

	var kept []slopFinding
	suppressed := 0
	for _, f := range rep.Findings {
		if keepSlopFinding(cwd, f, scopes, minRank) {
			kept = append(kept, f)
		} else {
			suppressed++
		}
	}
	return kept, suppressed, nil
}

func runLinterCmd(dir, bin string, args []string) ([]byte, string, int, error) {
	cmd := exec.Command(bin, args...)
	if dir != "" && dir != "." {
		cmd.Dir = filepath.FromSlash(dir)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), stderr.String(), 0, nil
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return stdout.Bytes(), stderr.String(), exitErr.ExitCode(), nil
	}
	return nil, stderr.String(), -1, err
}
