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

//go:build darwin || windows || linux

package e2e

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// loadTestLiburingProfile loads the checked-in profile of version.
func loadTestLiburingProfile(t *testing.T, version string) liburingProfile {
	t.Helper()
	prof, err := loadLiburingProfile(liburingTestdata(), version, hostArch(), "")
	if err != nil {
		t.Fatalf("load liburing %s profile: %v", version, err)
	}
	return prof
}

// liburingProfileVersions returns every release with a profile.
func liburingProfileVersions(t *testing.T) []string {
	t.Helper()
	entries, err := fs.ReadDir(liburingTestdata(), ".")
	if err != nil {
		t.Fatalf("read liburing profiles: %v", err)
	}
	var versions []string
	for _, e := range entries {
		versions = append(versions, e.Name())
	}
	return versions
}

// copyLiburingTestdata copies the profiles to a new directory and passes
// each file through edit.
func copyLiburingTestdata(t *testing.T, edit func([]byte) []byte) string {
	t.Helper()
	root := t.TempDir()
	err := fs.WalkDir(liburingTestdata(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fs.ReadFile(liburingTestdata(), name)
		if err != nil {
			return err
		}
		return os.WriteFile(target, edit(data), 0o644)
	})
	if err != nil {
		t.Fatalf("copy liburing testdata: %v", err)
	}
	return root
}

// TestLiburingProfilesValid loads the profile of every release for both
// architectures and validates each patch against it.
func TestLiburingProfilesValid(t *testing.T) {
	versions := liburingProfileVersions(t)
	if !slices.Contains(versions, defaultLiburingVersion) {
		t.Errorf("profiles %v lack the default release %s", versions, defaultLiburingVersion)
	}
	for _, version := range versions {
		for _, arch := range []string{"amd64", "arm64"} {
			prof, err := loadLiburingProfile(liburingTestdata(), version, arch, "")
			if err != nil {
				t.Errorf("%s: %v", arch, err)
				continue
			}
			for _, p := range prof.patches {
				for _, err := range validateLiburingPatch(p, prof.expect) {
					t.Errorf("%s: %v", version, err)
				}
			}
		}
	}
}

// TestLiburingProfileWithCRLF checks that a Windows checkout with CRLF line
// endings loads as the same profile and names the same cached build.
func TestLiburingProfileWithCRLF(t *testing.T) {
	toCRLF := func(b []byte) []byte {
		lf := bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		return bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
	}
	root := os.DirFS(copyLiburingTestdata(t, toCRLF))
	for _, version := range liburingProfileVersions(t) {
		want := loadTestLiburingProfile(t, version)
		got, err := loadLiburingProfile(root, version, hostArch(), "")
		if err != nil {
			t.Errorf("load CRLF profile: %v", err)
			continue
		}
		if !slices.Equal(got.tests, want.tests) || !maps.Equal(got.expect, want.expect) ||
			!maps.EqualFunc(got.notes, want.notes, slices.Equal) {
			t.Errorf("%s: the CRLF test list, expectations, or notes differ", version)
		}
		if liburingBuildStamp(got) != liburingBuildStamp(want) {
			t.Errorf("%s: the CRLF checkout changes the build stamp", version)
		}
	}
}

// TestLiburingMustPassTests pins the tests whose failure or skip once hid an
// engine defect or a missing subcase. An expectation for one of them would
// hide it again.
func TestLiburingMustPassTests(t *testing.T) {
	for version, names := range map[string][]string{
		"2.5": {"poll", "self", "sq-poll-dup"},
		"2.9": {
			"bind-listen", "connect-rep-gvx-sub", "cq-overflow", "defer", "link", "msg-ring",
			"msg-ring-overflow", "poll", "poll-race-mshot", "read-before-exit", "regbuf-clone", "rsrc_tags", "self",
			"send-zerocopy-gvx-sub", "sq-poll-dup", "sq-poll-kthread", "sqpoll-exec", "timeout", "waitid",
		},
	} {
		prof := loadTestLiburingProfile(t, version)
		for _, name := range names {
			if exp, ok := prof.expect[name]; ok {
				t.Errorf("liburing %s: %s must pass, but the profile expects %+v", version, name, exp)
			}
			if notes := prof.notes[name]; len(notes) > 0 {
				t.Errorf("liburing %s: %s must run every subcase, but the profile notes %q", version, name, notes)
			}
			if !slices.Contains(prof.tests, name) {
				t.Errorf("liburing %s: tests.txt lacks %s", version, name)
			}
		}
	}
}

// TestLiburingProfileRejects breaks one part of a valid profile at a time.
func TestLiburingProfileRejects(t *testing.T) {
	const version = defaultLiburingVersion
	digest := strings.Repeat("a", 64)
	appendTo := func(name, text string) func(dir string) error {
		return func(dir string) error {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, name), append(data, text+"\n"...), 0o644)
		}
	}
	remove := func(name string) func(dir string) error {
		return func(dir string) error { return os.Remove(filepath.Join(dir, name)) }
	}
	for why, edit := range map[string]func(dir string) error{
		"no test list":      remove("tests.txt"),
		"no expectations":   remove("expectations.txt"),
		"no archive digest": remove("archive.sha256"),
		"short archive digest": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "archive.sha256"), []byte("abc"), 0o644)
		},
		"duplicate test":            appendTo("tests.txt", "nop"),
		"test list without a patch": func(dir string) error { return os.WriteFile(filepath.Join(dir, "tests.txt"), []byte("nop\n"), 0o644) },
		"unlisted test":             appendTo("expectations.txt", "skip typo reason"),
		"unknown form":              appendTo("expectations.txt", "xfail nop reason"),
		"no reason":                 appendTo("expectations.txt", "skip nop"),
		"failure without a code":    appendTo("expectations.txt", `fail nop "output" reason`),
		"failure with a skip code":  appendTo("expectations.txt", `fail nop 77 "output" reason`),
		"failure with code 0":       appendTo("expectations.txt", `fail nop 0 "output" reason`),
		"failure without output":    appendTo("expectations.txt", "fail nop 1 reason"),
		"failure with empty output": appendTo("expectations.txt", `fail nop 1 "" reason`),
		"second expectation":        appendTo("expectations.txt", "skip nop reason\nhang nop reason"),
		"patched test may skip":     appendTo("expectations.txt", "skip link reason"),
		"overridden test may fail":  appendTo("expectations.txt", `fail poll 1 "output" reason`),
	} {
		root := copyLiburingTestdata(t, bytes.Clone)
		if err := edit(filepath.Join(root, version)); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
		if _, err := loadLiburingProfile(os.DirFS(root), version, hostArch(), ""); err == nil {
			t.Errorf("%s: the profile loaded without an error", why)
		}
	}
	if _, err := loadLiburingProfile(liburingTestdata(), version, hostArch(), digest); err == nil {
		t.Error("a caller replaced the pinned archive digest")
	}
}

// TestLiburingUnlistedRelease checks that a release without a profile needs
// an explicit archive digest and then has no expectations.
func TestLiburingUnlistedRelease(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, bad := range []string{"", "abc", strings.ToUpper(digest)} {
		if _, err := loadLiburingProfile(liburingTestdata(), "2.10", hostArch(), bad); err == nil {
			t.Errorf("release 2.10 loaded with digest %q", bad)
		}
	}
	prof, err := loadLiburingProfile(liburingTestdata(), "2.10", hostArch(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if prof.sha256 != digest || len(prof.expect) != 0 || len(prof.patches) != 0 {
		t.Errorf("profile = %+v, want only the digest", prof)
	}
	if missing, extra := prof.buildMismatch([]string{"nop"}); len(missing)+len(extra) != 0 {
		t.Errorf("buildMismatch = %v %v, want none without a test list", missing, extra)
	}
	for _, v := range []string{"", "..", "../2.9", "2.9/..", "2.9/../../x", "/tmp", `2.9\x`, "v2.9", "2..9", "2.9 ", ".2", "2."} {
		if _, err := loadLiburingProfile(liburingTestdata(), v, hostArch(), digest); err == nil {
			t.Errorf("loadLiburingProfile(%q) succeeded", v)
		}
	}
}

func TestLiburingClassification(t *testing.T) {
	const marker = "gvx-skip: IOPOLL refused"
	prof := liburingProfile{
		tests: []string{"iopoll", "link", "napi", "nop", "race", "reg-wait"},
		patches: []liburingPatch{{
			name: "link.patch",
			data: []byte("+\tprintf(\"" + marker + "\\n\");\n"),
		}},
		expect: map[string]liburingExpectation{
			"iopoll": {end: liburingEndFail, exitCode: 1, output: "ring create failed", reason: "refused"},
			"race":   {end: liburingEndHang, reason: "hangs"},
			"napi":   {end: liburingEndSkip, reason: "no napi"},
		},
		notes: map[string][]string{"reg-wait": {"regions are not supported"}},
	}
	sandboxErr := errors.New("sandbox failed")
	for _, c := range []struct {
		why  string
		run  liburingRun
		want liburingOutcome
	}{
		{"pass", liburingRun{name: "nop", stdout: "\n"}, liburingPass},
		{"pass with other output", liburingRun{name: "nop", stdout: "ring ok\n"}, liburingUnexpected},
		{"unlisted skip", liburingRun{name: "nop", exitCode: liburingExitSkip}, liburingUnexpected},
		{"failure", liburingRun{name: "nop", exitCode: 1}, liburingUnexpected},
		{"sandbox failure", liburingRun{name: "nop", err: sandboxErr}, liburingUnexpected},
		{"timeout", liburingRun{name: "nop", timedOut: true}, liburingUnexpected},
		{"pass that skips", liburingRun{name: "nop", stdout: "openat2 not supported, skipping\n"}, liburingUnexpected},
		{"pass without a tool", liburingRun{name: "nop", stderr: "Can't find exec-target\n"}, liburingUnexpected},

		{"patched test with its marker", liburingRun{name: "link", stdout: marker + "\n"}, liburingPass},
		{"patched test with another skip", liburingRun{name: "link", stdout: marker + "\nskipped more\n"}, liburingUnexpected},
		{"patched test without its marker", liburingRun{name: "link"}, liburingUnexpected},
		{"patched test skips", liburingRun{name: "link", exitCode: liburingExitSkip}, liburingUnexpected},

		{"noted output", liburingRun{name: "reg-wait", stderr: "regions are not supported, skip\n"}, liburingPass},
		{"stale note", liburingRun{name: "reg-wait"}, liburingUnexpected},

		{"expected failure", liburingRun{name: "iopoll", exitCode: 1, stderr: "ring create failed: -22\n"}, liburingExpectedFail},
		{"other exit code", liburingRun{name: "iopoll", exitCode: 134, stderr: "ring create failed: -22\n"}, liburingUnexpected},
		{"other output", liburingRun{name: "iopoll", exitCode: 1, stderr: "earlier failure\n"}, liburingUnexpected},
		{"broken binary", liburingRun{name: "iopoll", exitCode: 127, stderr: "not found\n"}, liburingUnexpected},
		{"expected failure passes", liburingRun{name: "iopoll"}, liburingUnexpected},
		{"expected failure skips", liburingRun{name: "iopoll", exitCode: liburingExitSkip}, liburingUnexpected},
		{"expected failure hangs", liburingRun{name: "iopoll", timedOut: true}, liburingUnexpected},
		{"expected failure without a sandbox", liburingRun{name: "iopoll", err: sandboxErr}, liburingUnexpected},

		{"expected hang", liburingRun{name: "race", timedOut: true, started: true}, liburingExpectedFail},
		{"expected hang with only a startup timeout", liburingRun{name: "race", timedOut: true}, liburingUnexpected},
		{"expected hang without a sandbox", liburingRun{name: "race", err: sandboxErr}, liburingUnexpected},
		{"expected hang with a close failure", liburingRun{name: "race", timedOut: true, started: true, err: sandboxErr}, liburingUnexpected},
		{"expected hang passes", liburingRun{name: "race"}, liburingUnexpected},
		{"expected hang fails", liburingRun{name: "race", exitCode: 1}, liburingUnexpected},

		{"expected skip", liburingRun{name: "napi", exitCode: liburingExitSkip}, liburingSkip},
		{"expected skip passes", liburingRun{name: "napi"}, liburingUnexpected},
		{"expected skip fails", liburingRun{name: "napi", exitCode: 1}, liburingUnexpected},
		{"expected skip hangs", liburingRun{name: "napi", timedOut: true}, liburingUnexpected},
	} {
		got := prof.classify(c.run)
		if got.outcome != c.want {
			t.Errorf("%s: outcome %d (%s), want %d", c.why, got.outcome, got.reason, c.want)
		}
		if (got.reason == "") != (got.outcome == liburingPass) {
			t.Errorf("%s: outcome %d has reason %q", c.why, got.outcome, got.reason)
		}
	}
}

func TestLiburingHangStartEvidence(t *testing.T) {
	prof := liburingProfile{expect: map[string]liburingExpectation{
		"race": {end: liburingEndHang, reason: "hangs"},
	}}
	const guestOutput = "guest diagnostic: " + liburingStartMarker + "\n"
	for _, tc := range []struct {
		stderr string
		want   liburingOutcome
	}{
		{guestOutput, liburingUnexpected},
		{"\n" + liburingStartMarker, liburingUnexpected},
		{guestOutput + "\n" + liburingStartMarker + "\n", liburingExpectedFail},
	} {
		run := liburingRun{name: "race", timedOut: true}
		run.captureOutput(guestOutput, tc.stderr)
		got := prof.classify(run)
		if got.outcome != tc.want {
			t.Errorf("stderr %q: outcome %d (%s), want %d", tc.stderr, got.outcome, got.reason, tc.want)
		}
		if tc.want == liburingExpectedFail && got.stderr != guestOutput {
			t.Errorf("stderr after removing the start marker = %q, want %q", got.stderr, guestOutput)
		}
	}
}

// TestLiburingTimeout checks that only an expected hang ends early.
func TestLiburingTimeout(t *testing.T) {
	prof := loadTestLiburingProfile(t, "2.5")
	if got := prof.timeout("poll-race-mshot"); got != liburingHangTimeout {
		t.Errorf("timeout of an expected hang = %v, want %v", got, liburingHangTimeout)
	}
	for _, name := range []string{"nop", "iopoll", "fsnotify"} {
		if got := prof.timeout(name); got != liburingTestTimeout {
			t.Errorf("timeout of %s = %v, want %v", name, got, liburingTestTimeout)
		}
	}
}

func TestLiburingTestSelection(t *testing.T) {
	built := []string{"link", "nop", "poll"}
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"", built},
		{" \t\n", built},
		{"poll.t, link, link.t", []string{"link", "poll"}},
		{"link,typo", nil},
	} {
		filter, err := parseLiburingTestFilter(tc.raw)
		if err != nil {
			t.Fatalf("parseLiburingTestFilter(%q): %v", tc.raw, err)
		}
		got, err := selectLiburingTests(built, filter)
		if tc.want == nil {
			if err == nil {
				t.Errorf("filter %q selects %v, want an unknown-name error", tc.raw, got)
			}
		} else if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("filter %q selects %v, %v; want %v", tc.raw, got, err, tc.want)
		}
	}
}

func TestLiburingMalformedTestFilter(t *testing.T) {
	for _, raw := range []string{".t", ",", " , , ", ",nop", "nop,", "nop,,link", "nop,.t", "../nop", `bin\nop.t`, "no p", "nop*"} {
		if got, err := parseLiburingTestFilter(raw); err == nil {
			t.Errorf("parseLiburingTestFilter(%q) = %v, want an error", raw, got)
		}
	}
}

// TestLiburingBuildMismatch withholds one binary of each release and adds an
// unlisted one.
func TestLiburingBuildMismatch(t *testing.T) {
	for _, version := range liburingProfileVersions(t) {
		prof := loadTestLiburingProfile(t, version)
		built := slices.DeleteFunc(slices.Clone(prof.tests), func(name string) bool { return name == "waitid" || name == "nop" })
		missing, extra := prof.buildMismatch(append(built, "surprise"))
		if !slices.Contains(missing, "nop") || !slices.Equal(extra, []string{"surprise"}) {
			t.Errorf("%s: buildMismatch = %v %v, want nop missing and surprise unlisted", version, missing, extra)
		}
		if missing, extra := prof.buildMismatch(prof.tests); len(missing)+len(extra) != 0 {
			t.Errorf("%s: buildMismatch = %v %v for the full list", version, missing, extra)
		}
	}
}

// writeLiburingBuild writes a build directory with the named test binaries.
func writeLiburingBuild(t *testing.T, dir string, names ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, "bin", n+".t"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLiburingPublishBuild checks that publication never replaces a build
// another gate may use.
func TestLiburingPublishBuild(t *testing.T) {
	prof := liburingProfile{patches: []liburingPatch{{name: "link.patch"}}, tests: []string{"link", "nop"}}
	const stamp, oldStamp = "version=9.9 inputs=x\n", "version=9.9 inputs=old\n"
	base := t.TempDir()
	key := filepath.Join(base, "key")

	// The first build is published by rename. The second gate reuses it.
	for _, name := range []string{".staging-a", ".staging-b"} {
		staging := filepath.Join(base, name)
		writeLiburingBuild(t, staging, prof.tests...)
		if dir, _, private := publishLiburingBuild(t, staging, key, stamp, prof, prof.tests); dir != key || private {
			t.Fatalf("%s: dir=%s private=%v, want %s published", name, dir, private, key)
		}
		if _, ok := liburingPublishedBuild(key, stamp, prof); !ok {
			t.Fatalf("%s: published build does not validate", name)
		}
	}

	// A stale build stays in place; this run uses its private tree.
	stale, staging := filepath.Join(base, "stale"), filepath.Join(base, ".staging-c")
	writeLiburingBuild(t, stale, prof.tests...)
	if err := os.WriteFile(filepath.Join(stale, ".built"), []byte(liburingBuildRecord(oldStamp, prof.tests)), 0o644); err != nil {
		t.Fatal(err)
	}
	writeLiburingBuild(t, staging, prof.tests...)
	if dir, _, private := publishLiburingBuild(t, staging, stale, stamp, prof, prof.tests); dir != staging || !private {
		t.Errorf("stale key: dir=%s private=%v, want private %s", dir, private, staging)
	}
	if got, err := os.ReadFile(filepath.Join(stale, ".built")); err != nil || string(got) != liburingBuildRecord(oldStamp, prof.tests) {
		t.Errorf("stale key changed: %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(staging, "bin", "nop.t")); err != nil {
		t.Errorf("private build missing: %v", err)
	}
}

func TestLiburingPublishedUnlistedBuildInventory(t *testing.T) {
	prof := liburingProfile{version: "99.0"}
	stamp := liburingBuildStamp(prof)
	tests := []string{"link", "nop"}
	base := t.TempDir()
	staging, key := filepath.Join(base, ".staging-a"), filepath.Join(base, "key")
	writeLiburingBuild(t, staging, tests...)
	if dir, _, private := publishLiburingBuild(t, staging, key, stamp, prof, tests); dir != key || private {
		t.Fatalf("dir=%s private=%v, want %s published", dir, private, key)
	}

	restored := filepath.Join(base, "restored")
	if err := os.CopyFS(restored, os.DirFS(key)); err != nil {
		t.Fatal(err)
	}
	if got, ok := liburingPublishedBuild(restored, stamp, prof); !ok || !slices.Equal(got, tests) {
		t.Fatalf("restored build = %v, %v; want %v", got, ok, tests)
	}

	// A missing binary and a replacement with the same total count must
	// both invalidate the cache, even though this release has no profile list.
	link := filepath.Join(restored, "bin", "link.t")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if got, ok := liburingPublishedBuild(restored, stamp, prof); ok {
		t.Errorf("restored build with one missing binary was accepted: %v", got)
	}
	writeLiburingBuild(t, restored, "poll")
	if got, ok := liburingPublishedBuild(restored, stamp, prof); ok {
		t.Errorf("restored build with a replaced binary was accepted: %v", got)
	}
}

// TestLiburingPortableBuild checks that the host files of a build carry the
// modes themselves and that no metadata of other inodes survives a copy.
func TestLiburingPortableBuild(t *testing.T) {
	for _, name := range []string{"build", "build[cache]", "build["} {
		t.Run(name, func(t *testing.T) {
			testLiburingPortableBuild(t, filepath.Join(t.TempDir(), name))
		})
	}
}

func testLiburingPortableBuild(t *testing.T, build string) {
	t.Helper()
	writeLiburingBuild(t, build, "nop")
	for _, name := range []string{"lib/liburing.so.2", "tools/ps", ".gvx_meta", ".gvx_meta.lock", "build-test.log"} {
		name = filepath.Join(build, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(build, "bin", "nop.t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makeLiburingBuildPortable(build); err != nil {
		t.Fatal(err)
	}
	checkModes := func(dir string, want fs.FileMode) {
		t.Helper()
		if runtime.GOOS == "windows" {
			return // Windows has no mode bits, and hostfs shows such files as 0755.
		}
		for _, name := range []string{"bin", "bin/nop.t", "lib/liburing.so.2", "tools/ps"} {
			info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got&want != want {
				t.Errorf("mode of %s in %s = %v, want the bits %v", name, filepath.Base(dir), got, want)
			}
		}
	}
	checkModes(build, 0o755)
	restored := filepath.Join(t.TempDir(), "restored")
	if err := os.CopyFS(restored, os.DirFS(build)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".gvx_meta", ".gvx_meta.lock"} {
		if _, err := os.Stat(filepath.Join(restored, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("metadata %s in the copy: want not-exist, got %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(restored, "build-test.log")); err != nil {
		t.Errorf("build log was not preserved: %v", err)
	}
	// The umask of the host can clear the group and other bits of the copy.
	checkModes(restored, 0o700)
}

// TestLiburingFailedMakes checks that the gate finds a failed make in the
// build log of a release without a test list.
func TestLiburingFailedMakes(t *testing.T) {
	const log = "     CC nop.t\nmake: *** [Makefile:9: a.t] Error 1\nmake -k -C test exit=2\nmake -C test b-gvx-sub.t exit=0\n"
	if got, want := failedLiburingMakes(log), []string{"make -k -C test exit=2"}; !slices.Equal(got, want) {
		t.Errorf("failedLiburingMakes = %q, want %q", got, want)
	}
}

// TestLiburingRemoveStaleStaging checks that cleanup removes only an old
// private build. A recent one can belong to a gate that still runs.
func TestLiburingRemoveStaleStaging(t *testing.T) {
	base, now := t.TempDir(), time.Now()
	old := now.Add(-liburingStagingAge - time.Hour)
	for name, modTime := range map[string]time.Time{".staging-old": old, ".staging-new": now, "published": old} {
		dir := filepath.Join(base, name)
		writeLiburingBuild(t, dir, "nop")
		if err := os.Chtimes(dir, modTime, modTime); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeStaleLiburingStaging(base, now); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{".staging-new", "published"}; !slices.Equal(left, want) {
		t.Errorf("cleanup leaves %v, want %v", left, want)
	}
	if err := removeStaleLiburingStaging(filepath.Join(base, "absent"), now); err != nil {
		t.Errorf("cleanup of an absent cache: %v", err)
	}
}

func TestLiburingPatchValidationRejects(t *testing.T) {
	expect := map[string]liburingExpectation{
		"poll":   {end: liburingEndFail, exitCode: 1, output: "x", reason: "r"},
		"iopoll": {end: liburingEndSkip, reason: "r"},
	}
	const license = "patch\nSPDX-License-Identifier: MIT\nCopyright 2020 Jens Axboe\n"
	const refused = license + "Refused feature: IORING_SETUP_IOPOLL, Section 11.7.\nSkip paths: 1.\n\n"
	const variant = license + "Non-io_uring cause: z.\nSkip paths: 1.\n\n"
	const commit = "e755a5f8614add34f44f0e89d1d1c1b2d21f1384"
	const silent = license + "Silent skip: test_offsets.\n\n"
	const visible = "--- a/test/link.c\n+++ b/test/link.c\n@@ -1,2 +1,2 @@\n x\n-\treturn T_EXIT_PASS;\n+\treturn T_EXIT_SKIP;\n"
	const backport = license + "Upstream fix: liburing commit " + commit + "\n\n"
	diff := func(test string, marker bool) string {
		added := "+y\n"
		if marker {
			// Any indentation is valid.
			added = "+\t\t\t\tprintf(\"gvx-skip: y\\n\");\n"
		}
		return "--- a/test/" + test + ".c\n+++ b/test/" + test + ".c\n@@ -1 +1,2 @@\n x\n" + added
	}
	for _, c := range []struct {
		why, name, data string
	}{
		{"no diff", "link.patch", refused},
		{"no license", "link.patch", strings.Replace(refused, "SPDX-License-Identifier: MIT\n", "", 1) + diff("link", true)},
		{"no copyright", "link.patch", strings.Replace(refused, "Copyright 2020 Jens Axboe\n", "", 1) + diff("link", true)},
		{"header lacks the refused feature", "link.patch", strings.Replace(refused, "Refused feature", "Feature", 1) + diff("link", true)},
		{"diff edits another test", "link.patch", refused + diff("defer", true)},
		{"no marker", "link.patch", refused + diff("link", false)},
		{"marker with a format verb", "link.patch", refused + strings.Replace(diff("link", true), "y\\n", "%d\\n", 1)},
		{"fewer markers than skip paths", "defer.patch", strings.Replace(refused, "Skip paths: 1", "Skip paths: 2", 1) + diff("defer", true)},
		{"no skip path count", "link.patch", strings.Replace(refused, "Skip paths: 1.\n", "", 1) + diff("link", true)},
		{"empty skip path count", "link.patch", strings.Replace(refused, "Skip paths: 1.", "Skip paths: ", 1) + diff("link", true)},
		{"zero skip paths", "link.patch", strings.Replace(refused, "Skip paths: 1.", "Skip paths: 0.", 1) + diff("link", false)},
		{"variant base passes", "link-gvx-sub.patch", variant + diff("link-gvx-sub", true)},
		{"variant base skips", "iopoll-gvx-sub.patch", variant + diff("iopoll-gvx-sub", true)},
		{"backport of a variant", "poll-gvx-sub.patch", backport + diff("poll-gvx-sub", false)},
		{"backport skips a subcase", "link.patch", backport + diff("link", true)},
		{"backport declares and marks a skip", "link.patch", backport + "Skip paths: 1.\n\n" + diff("link", true)},
		{"backport declares zero skips", "link.patch", backport + "Skip paths: 0.\n\n" + diff("link", false)},
		{"backport names a short commit", "link.patch", strings.Replace(backport, commit, commit[:12], 1) + diff("link", false)},
		{"visible skip changes other code", "link.patch", silent + diff("link", false)},
		{"visible skip hides a skip", "link.patch", silent + strings.NewReplacer("PASS", "SKIP", "SKIP", "PASS").Replace(visible)},
		{"visible skip only adds a line", "link.patch", silent + strings.Replace(visible, "-\treturn T_EXIT_PASS;\n", "", 1)},
		{"visible skip prints a marker", "link.patch", silent + diff("link", true)},
		{"visible skip declares skip paths", "link.patch", strings.Replace(silent, "\n\n", "\nSkip paths: 1.\n\n", 1) + visible},
		{"variant header lacks its cause", "poll-gvx-sub.patch", refused + diff("poll-gvx-sub", true)},
	} {
		if errs := validateLiburingPatch(liburingPatch{name: c.name, data: []byte(c.data)}, expect); len(errs) == 0 {
			t.Errorf("%s: validation passed, want an error", c.why)
		}
	}
	for _, p := range []liburingPatch{
		{name: "link.patch", data: []byte(refused + diff("link", true))},
		{name: "poll-gvx-sub.patch", data: []byte(variant + diff("poll-gvx-sub", true))},
		{name: "link.patch", data: []byte(silent + visible)},
		{name: "defer.patch", data: []byte(backport + diff("defer", false))},
	} {
		if errs := validateLiburingPatch(p, expect); len(errs) > 0 {
			t.Errorf("%s: valid patch rejected: %v", p.name, errs)
		}
	}
}

func TestLiburingBuildStamp(t *testing.T) {
	link := func(data string) []liburingPatch { return []liburingPatch{{name: "link.patch", data: []byte(data)}} }
	seen := make(map[string]int)
	for i, prof := range []liburingProfile{
		{version: "2.9", sha256: "x"},
		{version: "2.5", sha256: "x"},
		{version: "2.9", sha256: "y"},
		{version: "2.9", sha256: "x", patches: link("a")},
		{version: "2.9", sha256: "x", patches: link("b")},
	} {
		stamp := liburingBuildStamp(prof)
		if first, dup := seen[stamp]; dup {
			t.Errorf("profiles %d and %d share the build stamp %q", first, i, stamp)
		}
		seen[stamp] = i
	}
}
