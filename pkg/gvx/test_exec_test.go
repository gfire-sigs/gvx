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

package gvx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var (
	testArg0Abs      = resolveArg0Abs(os.Args)
	errEmptyTestArg0 = errors.New("resolve fallback test binary: os.Args[0] is empty")
)

func resolveArg0Abs(args []string) string {
	if len(args) == 0 || args[0] == "" {
		return ""
	}
	arg0 := args[0]
	if !strings.ContainsRune(arg0, filepath.Separator) {
		if lookedUp, err := exec.LookPath(arg0); err == nil {
			arg0 = lookedUp
		}
	}
	abs, err := filepath.Abs(arg0)
	if err != nil {
		return ""
	}
	return abs
}

func envKey(entry string, caseInsensitive bool) string {
	key, _, _ := strings.Cut(entry, "=")
	if caseInsensitive {
		return strings.ToUpper(key)
	}
	return key
}

func mergeTestHelperEnv(baseEnv []string, stripHVF bool, extraEnv ...string) []string {
	return mergeTestHelperEnvForCase(baseEnv, stripHVF, runtime.GOOS == "windows", extraEnv...)
}

func mergeTestHelperEnvForCase(baseEnv []string, stripHVF, caseInsensitive bool, extraEnv ...string) []string {
	drop := make(map[string]struct{}, len(extraEnv)+2)
	if stripHVF {
		drop[envKey("GVX_HVF_SIGNED", caseInsensitive)] = struct{}{}
		drop[envKey("GVX_HVF_TEMP_DIR", caseInsensitive)] = struct{}{}
	}
	for _, entry := range extraEnv {
		drop[envKey(entry, caseInsensitive)] = struct{}{}
	}
	out := make([]string, 0, len(baseEnv)+len(extraEnv))
	for _, entry := range baseEnv {
		if _, skip := drop[envKey(entry, caseInsensitive)]; skip {
			continue
		}
		out = append(out, entry)
	}
	return append(out, extraEnv...)
}

// resolveTestHelperBinary returns the executable path and environment for a
// helper subprocess. On macOS, HVF self-signing deletes its temporary copy
// during init and leaves GVX_HVF_SIGNED or GVX_HVF_TEMP_DIR set. When
// os.Executable is missing, resolveTestHelperBinary falls back to os.Args[0]
// and clears those markers. The child binary can then sign itself when
// starting a sandbox.
func resolveTestHelperBinary(extraEnv ...string) (string, []string, error) {
	baseEnv := os.Environ()
	if exe, err := os.Executable(); err == nil {
		if _, statErr := os.Stat(exe); statErr == nil {
			return exe, mergeTestHelperEnv(baseEnv, false, extraEnv...), nil
		}
	}
	abs := testArg0Abs
	if abs == "" {
		abs = resolveArg0Abs(os.Args)
	}
	if abs == "" {
		return "", nil, errEmptyTestArg0
	}
	if _, err := os.Stat(abs); err != nil {
		return "", nil, fmt.Errorf("stat fallback test binary %q: %w", abs, err)
	}
	return abs, mergeTestHelperEnv(baseEnv, true, extraEnv...), nil
}

func testHelperBinary(t testing.TB, extraEnv ...string) (string, []string) {
	t.Helper()
	exe, env, err := resolveTestHelperBinary(extraEnv...)
	if err != nil {
		t.Fatalf("resolveTestHelperBinary: %v", err)
	}
	return exe, env
}

func TestMergeTestHelperEnvDeduplicatesAndStripsHVFOnFallback(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"GVX_HVF_SIGNED=1",
		"GVX_HVF_TEMP_DIR=/tmp/gvx-hvf-123",
		"GVX_EXT_TEST_HELPER=old",
	}

	direct := mergeTestHelperEnv(base, false, "GVX_EXT_TEST_HELPER=1")
	if !slices.Contains(direct, "GVX_HVF_SIGNED=1") {
		t.Fatalf("direct env dropped GVX_HVF_SIGNED: %v", direct)
	}
	if slices.Contains(direct, "GVX_EXT_TEST_HELPER=old") {
		t.Fatalf("direct env kept shadowed key: %v", direct)
	}
	if !slices.Contains(direct, "GVX_EXT_TEST_HELPER=1") {
		t.Fatalf("direct env missing override: %v", direct)
	}

	fallback := mergeTestHelperEnv(base, true, "GVX_EXT_TEST_HELPER=1")
	if slices.Contains(fallback, "GVX_HVF_SIGNED=1") || slices.Contains(fallback, "GVX_HVF_TEMP_DIR=/tmp/gvx-hvf-123") {
		t.Fatalf("fallback env retained HVF markers: %v", fallback)
	}
	if slices.Contains(fallback, "GVX_EXT_TEST_HELPER=old") {
		t.Fatalf("fallback env kept shadowed key: %v", fallback)
	}
	if !slices.Contains(fallback, "GVX_EXT_TEST_HELPER=1") {
		t.Fatalf("fallback env missing override: %v", fallback)
	}

	winBase := []string{
		"=C:=C:\\work",
		"Path=C:\\Windows",
		"gvx_hvf_signed=1",
		"Gvx_Ext_Test_Helper=old",
	}
	winMerged := mergeTestHelperEnvForCase(winBase, true, true, "GVX_EXT_TEST_HELPER=1")
	if !slices.Contains(winMerged, "=C:=C:\\work") {
		t.Fatalf("case-insensitive env dropped Windows drive-relative entry: %v", winMerged)
	}
	if slices.Contains(winMerged, "gvx_hvf_signed=1") || slices.Contains(winMerged, "Gvx_Ext_Test_Helper=old") {
		t.Fatalf("case-insensitive env retained mixed-case shadowed keys: %v", winMerged)
	}
	if !slices.Contains(winMerged, "GVX_EXT_TEST_HELPER=1") {
		t.Fatalf("case-insensitive env missing override: %v", winMerged)
	}

	posixMerged := mergeTestHelperEnvForCase(winBase, false, false, "GVX_EXT_TEST_HELPER=1")
	if !slices.Contains(posixMerged, "Gvx_Ext_Test_Helper=old") {
		t.Fatalf("case-sensitive env dropped distinct-case key: %v", posixMerged)
	}
}
