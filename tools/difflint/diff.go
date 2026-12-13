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
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// fileScope records the exact added lines and newly added functions of one
// changed, gvx-owned source file.
type fileScope struct {
	relPath        string
	isNew          bool
	addedLines     map[int]bool
	addedFuncLines map[int]bool
}

type statusEntry struct {
	status string
	path   string
}

// parseNulNameStatus parses "git diff --name-status -z --no-renames" output.
func parseNulNameStatus(raw []byte) []statusEntry {
	var out []statusEntry
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		st := string(parts[i])
		p := string(parts[i+1])
		if st == "" || p == "" {
			continue
		}
		out = append(out, statusEntry{status: st, path: p})
	}
	return out
}

// parseAddedLines parses "git -c core.quotepath=false -c diff.noprefix=false diff -U0 --no-renames"
// output into a per-file set of 1-based added line numbers in the post-image.
// It tracks file-header state so added source lines beginning with "++ b/"
// inside a hunk body cannot spoof the active file path.
func parseAddedLines(diffText string) map[string]map[int]bool {
	out := make(map[string]map[int]bool)
	var curFile string
	expectPlusHeader := false
	inHunk := false

	for line := range strings.SplitSeq(diffText, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			curFile = ""
			expectPlusHeader = false
			inHunk = false
		case !inHunk && strings.HasPrefix(line, "--- "):
			expectPlusHeader = true
		case !inHunk && expectPlusHeader && strings.HasPrefix(line, "+++ "):
			expectPlusHeader = false
			if rest, ok := strings.CutPrefix(line, "+++ b/"); ok {
				curFile = path.Clean(rest)
				if _, exists := out[curFile]; !exists {
					out[curFile] = make(map[int]bool)
				}
			} else {
				curFile = ""
			}
		case curFile != "" && strings.HasPrefix(line, "@@ "):
			expectPlusHeader = false
			inHunk = true
			recordHunkAddedLines(line, out[curFile])
		}
	}
	return out
}

func recordHunkAddedLines(header string, dst map[int]bool) {
	start, count, ok := parseHunkNewRange(header)
	if !ok || count == 0 {
		return
	}
	for i := range count {
		dst[start+i] = true
	}
}

// parseHunkNewRange extracts (+start,+count) from a unified diff hunk header
// like "@@ -10,0 +11,5 @@" or "@@ -4 +4 @@".
func parseHunkNewRange(header string) (int, int, bool) {
	_, afterPlus, ok := strings.Cut(header, "+")
	if !ok {
		return 0, 0, false
	}
	tokenPart, _, _ := strings.Cut(afterPlus, " ")
	startStr, countStr, hasComma := strings.Cut(tokenPart, ",")
	start, err := strconv.Atoi(startStr)
	if err != nil {
		return 0, 0, false
	}
	if !hasComma {
		return start, 1, true
	}
	count, err := strconv.Atoi(countStr)
	if err != nil {
		return 0, 0, false
	}
	return start, count, true
}

// funcKey identifies a Go top-level function or method by receiver base type
// and name so editing the signature of a pre-existing function does not
// misclassify it as newly added.
type funcKey struct {
	recv string
	name string
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	case *ast.Ident:
		return t.Name
	default:
		return ""
	}
}

func declFuncKey(fn *ast.FuncDecl) funcKey {
	var recv string
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recv = receiverTypeName(fn.Recv.List[0].Type)
	}
	return funcKey{recv: recv, name: fn.Name.Name}
}

func parseGoFuncKeys(filename string, src []byte) map[funcKey]int {
	keys := make(map[funcKey]int)
	if len(src) == 0 {
		return keys
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return keys
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		keys[declFuncKey(fn)]++
	}
	return keys
}

// computeAddedGoFuncLines returns every 1-based line belonging to a FuncDecl
// that did not exist in baseSrc (or an init function whose full body is newly
// added) and whose declaration line appears in addedLines.
func computeAddedGoFuncLines(filename string, baseSrc, newSrc []byte, addedLines map[int]bool) map[int]bool {
	result := make(map[int]bool)
	if len(addedLines) == 0 {
		return result
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, newSrc, 0)
	if err != nil {
		return result
	}
	baseKeys := parseGoFuncKeys(filename, baseSrc)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if !isNewlyAddedFunc(fset, fn, baseKeys, addedLines) {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		for ln := startLine; ln <= endLine; ln++ {
			result[ln] = true
		}
	}
	return result
}

func isNewlyAddedFunc(fset *token.FileSet, fn *ast.FuncDecl, baseKeys map[funcKey]int, addedLines map[int]bool) bool {
	funcLine := fset.Position(fn.Type.Func).Line
	nameLine := fset.Position(fn.Name.Pos()).Line
	if !addedLines[funcLine] && !addedLines[nameLine] {
		return false
	}
	key := declFuncKey(fn)
	if key.recv == "" && key.name == "init" {
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		for ln := startLine; ln <= endLine; ln++ {
			if !addedLines[ln] {
				return false
			}
		}
		return true
	}
	return baseKeys[key] == 0
}

type ggFinding struct {
	Rule    string `json:"rule"`
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

type ggReport struct {
	Mode     string      `json:"mode"`
	Findings []ggFinding `json:"findings"`
}

type slopFinding struct {
	Rule       string `json:"rule"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	Message    string `json:"message"`
	Fix        string `json:"fix"`
}

type slopReport struct {
	Version  int           `json:"version"`
	Findings []slopFinding `json:"findings"`
}

func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "info":
		return 1
	case "minor":
		return 2
	case "major":
		return 3
	case "critical":
		return 4
	case "blocker":
		return 5
	default:
		return 0
	}
}

func normalizeRelPath(cwd, p string) string {
	if p == "" {
		return ""
	}
	osPath := filepath.FromSlash(p)
	if filepath.IsAbs(osPath) && cwd != "" {
		if rel, err := filepath.Rel(cwd, osPath); err == nil {
			p = rel
		}
	}
	return strings.TrimPrefix(path.Clean(strings.ReplaceAll(p, "\\", "/")), "./")
}

// keepGGFinding reports whether a gglint finding falls within the diff's
// newly added owned files, newly added functions (for complexity), or added
// lines (for line-level rules).
func keepGGFinding(cwd string, f ggFinding, scopes map[string]*fileScope) bool {
	sc, ok := scopes[normalizeRelPath(cwd, f.Path)]
	if !ok {
		return false
	}
	if sc.isNew {
		return true
	}
	switch f.Rule {
	case "gofumpt":
		// Whole-file formatting on pre-existing modified files is suppressed;
		// ci.yml already checks gofmt on owned packages.
		return false
	case "complexity":
		// Keep complexity findings only for newly added functions.
		return sc.addedFuncLines[f.Line]
	default:
		return sc.addedLines[f.Line]
	}
}

func isFileLevelSlopRule(rule string) bool {
	switch rule {
	case "agent/file-size", "agent/colocated-tests", "slop/barrel-file":
		return true
	default:
		return false
	}
}

func isFuncLevelSlopRule(rule string) bool {
	return strings.HasPrefix(rule, "complexity/") ||
		rule == "grep/generic-name" ||
		rule == "slop/pass-through-wrapper"
}

// keepSlopFinding reports whether a sloplint finding meets minRank and falls
// within the diff's newly added owned files, newly added functions, or added
// lines.
func keepSlopFinding(cwd string, f slopFinding, scopes map[string]*fileScope, minRank int) bool {
	if severityRank(f.Severity) < minRank {
		return false
	}
	sc, ok := scopes[normalizeRelPath(cwd, f.Path)]
	if !ok {
		return false
	}
	if sc.isNew {
		return true
	}
	if isFileLevelSlopRule(f.Rule) {
		return false
	}
	if strings.HasSuffix(sc.relPath, ".go") && isFuncLevelSlopRule(f.Rule) {
		return sc.addedFuncLines[f.Line]
	}
	return sc.addedLines[f.Line]
}
