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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

// liburingBuildScript builds the library and the test programs in the guest.
// $1 is the archive URL, $2 its SHA-256, and $3 the file name suffix of a
// variant patch. It builds in /tmp (guest tmpfs) for speed, then copies the
// binaries, the shared libraries, and ps into /workspace for the per-test
// sandboxes. sq-poll-kthread needs ps --ppid, which BusyBox lacks.
const liburingBuildScript = `set -eu
url=$1
sha256=$2
suffix=$3
apk add --no-cache build-base linux-headers bash ca-certificates wget patch procps-ng >/dev/null
rm -rf /tmp/liburing-build
mkdir -p /tmp/liburing-build /workspace/bin /workspace/lib /workspace/tools
cd /tmp/liburing-build
wget -q -O liburing.tar.gz "$url"
got=$(sha256sum liburing.tar.gz | cut -d' ' -f1)
if [ "$got" != "$sha256" ]; then
  echo "SHA-256 of $url is $got, but the profile pins $sha256" >&2
  exit 1
fi
tar -xzf liburing.tar.gz
cd liburing-*
for p in /workspace/patches/*"$suffix".patch; do
  [ -e "$p" ] || continue
  v=$(basename "$p" .patch)
  cp "test/${v%"$suffix"}.c" "test/$v.c"
done
patched=0
for p in /workspace/patches/*.patch; do
  [ -e "$p" ] || continue
  if ! patch -p1 --forward --batch --fuzz=0 -i "$p"; then
    echo "liburing patch does not apply: $p" >&2
    exit 1
  fi
  patched=$((patched + 1))
done
echo "patched_tests=$patched"
export MAKEFLAGS=-j2
./configure --use-libc
make -C src
log=/workspace/build-test.log
rc=0
make -k -C test >"$log" 2>&1 || rc=$?
echo "make -k -C test exit=$rc" >>"$log"
for p in /workspace/patches/*"$suffix".patch; do
  [ -e "$p" ] || continue
  v=$(basename "$p" .patch)
  rc=0
  make -C test "$v.t" >>"$log" 2>&1 || rc=$?
  echo "make -C test $v.t exit=$rc" >>"$log"
done
for lib in src/liburing.so*; do
  cp -L "$lib" /workspace/lib/
done
ps=$(command -v ps)
cp -L "$ps" /workspace/tools/ps
ldd "$ps" | awk '$2 == "=>" && $1 !~ /musl/ {print $3}' | while read -r lib; do
  cp -L "$lib" /workspace/lib/
done
count=0
for f in test/*.t; do
  if [ -x "$f" ]; then
    cp -a "$f" /workspace/bin/
    count=$((count + 1))
  fi
done
echo "built_tests=$count"
if [ "$count" -eq 0 ]; then
  tail -n 80 "$log" >&2
  exit 1
fi
`

// liburingBuildStamp identifies one cached build by version, archive digest,
// build script, and patch set.
func liburingBuildStamp(prof liburingProfile) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00%s", prof.sha256, len(liburingBuildScript), liburingBuildScript)
	for _, p := range prof.patches {
		fmt.Fprintf(h, "%s\x00%d\x00", p.name, len(p.data))
		h.Write(p.data)
	}
	return fmt.Sprintf("version=%s inputs=%s\n", prof.version, hex.EncodeToString(h.Sum(nil)))
}

// liburingStagingPrefix names a private build directory. liburingStagingAge
// is far above the duration of a gate run, so an older directory belongs to
// a gate that was killed.
const (
	liburingStagingPrefix = ".staging-"
	liburingStagingAge    = 48 * time.Hour
)

// removeStaleLiburingStaging removes the private build directories that
// killed gates left in base.
func removeStaleLiburingStaging(base string, now time.Time) error {
	entries, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), liburingStagingPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > liburingStagingAge {
			errs = append(errs, os.RemoveAll(filepath.Join(base, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// liburingCacheDir returns the directory of the published builds of version.
// Without GVX_E2E_LIBURING_CACHE_DIR, it lasts only for this test run.
func liburingCacheDir(t *testing.T, version string) string {
	t.Helper()
	if override := strings.TrimSpace(os.Getenv("GVX_E2E_LIBURING_CACHE_DIR")); override != "" {
		return filepath.Join(override, fmt.Sprintf("%s-%s", version, hostArch()))
	}
	return filepath.Join(sharedCacheDir(t), "liburing", fmt.Sprintf("%s-%s", version, hostArch()))
}

// liburingBuildKey names the published build directory of one stamp.
func liburingBuildKey(stamp string) string {
	sum := sha256.Sum256([]byte(stamp))
	return hex.EncodeToString(sum[:8])
}

// liburingBuildRecord binds the build stamp to the sorted inventory from
// the successful build. NUL separates fields without ambiguity in filenames.
func liburingBuildRecord(stamp string, tests []string) string {
	return stamp + "\x00" + strings.Join(tests, "\x00")
}

// liburingPublishedBuild reports the binaries of a complete published build
// in dir, or false when dir holds no build that matches stamp and prof.
func liburingPublishedBuild(dir, stamp string, prof liburingProfile) ([]string, bool) {
	got, err := os.ReadFile(filepath.Join(dir, ".built"))
	if err != nil {
		return nil, false
	}
	tests, err := listLiburingBinaries(filepath.Join(dir, "bin"))
	if err != nil || len(tests) == 0 || string(got) != liburingBuildRecord(stamp, tests) {
		return nil, false
	}
	if missing, extra := prof.buildMismatch(tests); len(missing) > 0 || len(extra) > 0 {
		return nil, false
	}
	return tests, true
}

// publishLiburingBuild publishes the complete build in staging to the absent
// key directory buildDir with one rename. When another gate published a
// matching build first, it returns that build. When buildDir holds a build
// that does not match, it leaves buildDir alone and returns staging with
// private set, so the caller runs from its own tree. It never moves or
// removes buildDir.
func publishLiburingBuild(t *testing.T, staging, buildDir, stamp string, prof liburingProfile, tests []string) (dir string, built []string, private bool) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(staging, ".built"), []byte(liburingBuildRecord(stamp, tests)), 0o644); err != nil {
		t.Fatalf("record liburing build inventory: %v", err)
	}
	if err := os.Rename(staging, buildDir); err == nil {
		return buildDir, tests, false
	}
	if published, ok := liburingPublishedBuild(buildDir, stamp, prof); ok {
		return buildDir, published, false
	}
	return staging, tests, true
}

// buildLiburingTests builds the upstream liburing library and test binaries
// inside an alpine:3.20 guest and returns the published build directory
// below base. It copies the base source of each variant patch, applies every
// patch with GNU patch and zero fuzz, and fails when a patch does not apply
// or the binaries differ from the release profile.
//
// The guest builds into a private staging directory. A complete build is
// published with one rename into an absent <base>/<key>, where key digests
// the version, archive, build script, and patch set. A gate that shares the
// cache therefore never sees a partly replaced tree. The function never
// moves or removes a published directory: when <base>/<key> holds a build
// that does not match the profile, this run uses its own staging tree,
// removes it at test cleanup, and leaves the key alone.
func buildLiburingTests(t *testing.T, plat gvx.PlatformType, prof liburingProfile, base string) (buildDir string, built []string) {
	t.Helper()
	stamp := liburingBuildStamp(prof)
	buildDir = filepath.Join(base, liburingBuildKey(stamp))
	if tests, ok := liburingPublishedBuild(buildDir, stamp, prof); ok {
		return buildDir, tests
	}
	if _, err := os.Stat(buildDir); err == nil {
		t.Logf("published liburing %s build %s does not match its profile; building a private copy (remove the directory to republish)", prof.version, buildDir)
	}

	if err := removeStaleLiburingStaging(base, time.Now()); err != nil {
		t.Logf("remove stale liburing builds: %v", err)
	}
	staging := stageLiburingBuild(t, base, prof.patches)
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(staging)
		}
	}()
	tests := runLiburingBuild(t, plat, prof, staging)
	if err := makeLiburingBuildPortable(staging); err != nil {
		t.Fatalf("prepare liburing build for publication: %v", err)
	}
	dir, tests, private := publishLiburingBuild(t, staging, buildDir, stamp, prof, tests)
	if private {
		keep = true
		t.Cleanup(func() { _ = os.RemoveAll(staging) })
		t.Logf("could not publish liburing %s build to %s; using private build %s", prof.version, buildDir, staging)
	}
	return dir, tests
}

// makeLiburingBuildPortable keeps a build usable after a copy, such as a
// restored CI cache. hostfs stores guest modes in .gvx_meta by inode, and a
// copy has new inodes. The function therefore sets the modes on the host
// files and removes the metadata. The build holds no symbolic links, which
// hostfs also stores there.
func makeLiburingBuildPortable(dir string) error {
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	for _, sub := range []string{"bin", "lib", "tools"} {
		err := filepath.WalkDir(filepath.Join(dir, sub), func(name string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			return os.Chmod(name, 0o755)
		})
		if err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), hostfs.MetaFileName) {
			errs = append(errs, os.Remove(filepath.Join(dir, entry.Name())))
		}
	}
	return errors.Join(errs...)
}

// stageLiburingBuild creates a private build directory below base that holds
// the patch set.
func stageLiburingBuild(t *testing.T, base string, patches []liburingPatch) string {
	t.Helper()
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatalf("create liburing cache dir: %v", err)
	}
	staging, err := os.MkdirTemp(base, liburingStagingPrefix)
	if err != nil {
		t.Fatalf("create liburing staging dir: %v", err)
	}
	patchDir := filepath.Join(staging, "patches")
	if err := os.MkdirAll(patchDir, 0o755); err != nil {
		t.Fatalf("create liburing patch dir: %v", err)
	}
	for _, p := range patches {
		if err := os.WriteFile(filepath.Join(patchDir, p.name), p.data, 0o644); err != nil {
			t.Fatalf("stage liburing patch %s: %v", p.name, err)
		}
	}
	return staging
}

// runLiburingBuild runs the build script in a guest whose workspace is
// staging, and returns the built tests after a comparison with the profile.
func runLiburingBuild(t *testing.T, plat gvx.PlatformType, prof liburingProfile, staging string) []string {
	t.Helper()
	url := fmt.Sprintf(liburingArchiveURLFmt, prof.version)
	code, stdout, stderr, err := runGuestQuiet(guestSpec{
		plat:      plat,
		image:     liburingGuestImage,
		argv:      []string{"/bin/sh", "-c", liburingBuildScript, "sh", url, prof.sha256, liburingVariantSuffix},
		workspace: staging,
		net:       gvx.NetModeNAT,
		timeout:   liburingBuildTimeout,
	}, sharedCacheDir(t))
	if err != nil || code != 0 {
		t.Fatalf("build liburing %s in guest failed (code=%d err=%v)\nstdout:\n%s\nstderr:\n%s",
			prof.version, code, err, stdout, stderr)
	}
	tests, err := listLiburingBinaries(filepath.Join(staging, "bin"))
	if err != nil || len(tests) == 0 {
		t.Fatalf("list built liburing binaries in %s: count=%d err=%v", staging, len(tests), err)
	}
	if missing, extra := prof.buildMismatch(tests); len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("liburing %s build differs from its profile: missing %v, unlisted %v; build-test.log excerpt:\n%s",
			prof.version, missing, extra, liburingBuildLog(staging))
	}
	if prof.tests == nil {
		// Without a test list, only the exit code of make shows that a
		// program is missing.
		log, err := os.ReadFile(filepath.Join(staging, "build-test.log"))
		if err != nil {
			t.Fatalf("read the build log of liburing %s: %v", prof.version, err)
		}
		if failed := failedLiburingMakes(string(log)); len(failed) > 0 {
			t.Fatalf("liburing %s has no test list, and its build is incomplete: %q; build-test.log excerpt:\n%s",
				prof.version, failed, liburingBuildLog(staging))
		}
	}
	t.Logf("built liburing %s (%s): %d test binaries", prof.version, hostArch(), len(tests))
	return tests
}

// failedLiburingMakes returns the lines of the build log in which
// liburingBuildScript recorded a failed make.
func failedLiburingMakes(log string) []string {
	var failed []string
	for line := range strings.Lines(log) {
		line = strings.TrimSpace(line)
		if _, code, ok := strings.Cut(line, " exit="); ok && strings.HasPrefix(line, "make ") && code != "0" {
			failed = append(failed, line)
		}
	}
	return failed
}

// liburingBuildLog returns the compiler error lines and the last lines of
// the guest test build log.
func liburingBuildLog(cacheDir string) string {
	data, err := os.ReadFile(filepath.Join(cacheDir, "build-test.log"))
	if err != nil {
		return fmt.Sprintf("(read build-test.log: %v)", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	var errs []string
	for _, line := range lines {
		if strings.Contains(line, "error:") && len(errs) < liburingBuildLogTail {
			errs = append(errs, line)
		}
	}
	if len(lines) > liburingBuildLogTail {
		lines = lines[len(lines)-liburingBuildLogTail:]
	}
	return strings.Join(append(errs, lines...), "\n")
}

func listLiburingBinaries(binDir string) ([]string, error) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".t") {
			continue
		}
		names = append(names, strings.TrimSuffix(e.Name(), ".t"))
	}
	slices.Sort(names)
	return names, nil
}
