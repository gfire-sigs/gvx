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
	"bufio"
	"os"
	"path"
	"strings"
)

// protectMask holds PROTECT globs parsed from tools/upstream/file_mask.txt so
// difflint inspects only gvx-owned Tier 1 and Tier 2 files and skips upstream
// gVisor Tier 3 sources.
type protectMask struct {
	patterns []string
}

func loadProtectMask(maskPath string) (*protectMask, error) {
	f, err := os.Open(maskPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "PROTECT" {
			patterns = append(patterns, path.Clean(fields[1]))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return &protectMask{patterns: patterns}, nil
}

// isProtected reports whether slash-separated relPath matches any PROTECT rule.
func (m *protectMask) isProtected(relPath string) bool {
	if m == nil {
		return false
	}
	clean := strings.TrimPrefix(path.Clean(relPath), "./")
	for _, pat := range m.patterns {
		if matchMaskPattern(pat, clean) {
			return true
		}
	}
	return false
}

// matchMaskPattern matches tools/upstream/file_mask.txt patterns supporting
// exact paths, "dir/**", "**/glob", and single-segment path.Match globs.
func matchMaskPattern(pattern, target string) bool {
	if pattern == target {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "/**"); ok {
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok {
		if ok, _ := path.Match(rest, path.Base(target)); ok {
			return true
		}
		if ok, _ := path.Match(rest, target); ok {
			return true
		}
		return false
	}
	ok, err := path.Match(pattern, target)
	return err == nil && ok
}

// isGeneratedPath reports whether relPath is a known generated Go artifact.
func isGeneratedPath(relPath string) bool {
	base := path.Base(relPath)
	return strings.HasSuffix(base, "_state_autogen.go") ||
		strings.HasSuffix(base, "_abi_autogen_unsafe.go") ||
		strings.HasSuffix(base, "_autogen.go") ||
		strings.HasSuffix(base, ".pb.go")
}

// isSloplintSourceFile restricts sloplint invocations to source code files
// rather than markdown docs, licenses, or binary assets.
func isSloplintSourceFile(relPath string) bool {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".go", ".sh", ".bash", ".py", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp",
		".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".kts", ".ps1", ".swift", ".zig":
		return true
	default:
		return false
	}
}

// hasGeneratedHeader inspects the leading lines of filePath for the standard Go
// generated-file marker.
func hasGeneratedHeader(filePath string) bool {
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for i := 0; i < 40 && sc.Scan(); i++ {
		line := sc.Text()
		if strings.HasPrefix(line, "// Code generated ") && strings.Contains(line, "DO NOT EDIT.") {
			return true
		}
		if strings.HasPrefix(line, "package ") {
			break
		}
	}
	if sc.Err() != nil {
		return false
	}
	return false
}
