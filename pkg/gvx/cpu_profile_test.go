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
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// profileOfOtherArch names a CPU profile that the host architecture does not
// define.
func profileOfOtherArch() CPUProfile {
	if runtime.GOARCH == "amd64" {
		return CPUProfileARMv80
	}
	return CPUProfileX8664V2
}

func TestParseCPUProfile(t *testing.T) {
	portable := CPUProfileX8664V2
	if runtime.GOARCH == "arm64" {
		portable = CPUProfileARMv80
	}
	for _, tc := range []struct {
		in   string
		want CPUProfile
	}{
		{"", CPUProfileHost},
		{"host", CPUProfileHost},
		{" Portable ", CPUProfilePortable},
		{strings.ToUpper(string(portable)), portable},
	} {
		got, err := ParseCPUProfile(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseCPUProfile(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"pentium", "x86-64-v4", "armv9.0", string(profileOfOtherArch())} {
		if got, err := ParseCPUProfile(in); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ParseCPUProfile(%q) = (%q, %v), want ErrInvalidConfig", in, got, err)
		}
	}
}

func TestConfigNormalizeValidatesTheCPUProfile(t *testing.T) {
	cfg := Config{}
	if err := cfg.normalize(); err != nil || cfg.CPUProfile != CPUProfileHost {
		t.Fatalf("normalize() of an empty profile = (%q, %v), want the host profile", cfg.CPUProfile, err)
	}
	cfg = Config{CPUProfile: " PORTABLE "}
	if err := cfg.normalize(); err != nil || cfg.CPUProfile != CPUProfilePortable {
		t.Fatalf("normalize() = (%q, %v), want the portable profile", cfg.CPUProfile, err)
	}
	cfg = Config{CPUProfile: profileOfOtherArch()}
	if err := cfg.normalize(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("normalize() with the profile %q of another architecture = %v, want ErrInvalidConfig", cfg.CPUProfile, err)
	}
}

func TestRestrictToCPUProfileRejectsFeaturesBelowTheProfile(t *testing.T) {
	_, err := restrictToCPUProfile(featureSetWithoutFeatures(), CPUProfilePortable)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("restrictToCPUProfile error = %v, want ErrInvalidConfig", err)
	}
	var perr *cpuid.ProfileError
	if !errors.As(err, &perr) || len(perr.Missing) == 0 {
		t.Fatalf("restrictToCPUProfile error = %v, want a *cpuid.ProfileError that names the absent features", err)
	}
}

type hidingFeaturePlatform struct {
	platform.Platform
	fs cpuid.FeatureSet
}

func (p *hidingFeaturePlatform) GuestFeatureSet(cpuid.FeatureSet) cpuid.FeatureSet {
	return p.fs
}

func TestRestrictToCPUProfileRespectsPlatformGuestFeatureSet(t *testing.T) {
	cpuid.Initialize()
	plat := &hidingFeaturePlatform{fs: featureSetWithoutFeatures()}
	_, err := restrictToCPUProfile(guestFeatureSet(plat), CPUProfilePortable)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("restrictToCPUProfile(guestFeatureSet(hidingPlat), portable) = %v, want ErrInvalidConfig", err)
	}
}

func TestRestoreRejectsACPUProfile(t *testing.T) {
	_, err := Restore(context.Background(), Config{CPUProfile: CPUProfilePortable}, RestoreOptions{Dir: t.TempDir()})
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "CPUProfile") {
		t.Fatalf("Restore error = %v, want ErrInvalidConfig that names CPUProfile", err)
	}
}

// cpuinfoFeatures returns the feature names that the first processor entry of
// a guest /proc/cpuinfo lists.
func cpuinfoFeatures(t *testing.T, cpuinfo string) []string {
	t.Helper()
	key := "flags"
	if runtime.GOARCH == "arm64" {
		key = "Features"
	}
	for line := range strings.SplitSeq(cpuinfo, "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == key {
			return strings.Fields(value)
		}
	}
	t.Fatalf("the guest /proc/cpuinfo has no %s line:\n%s", key, cpuinfo)
	return nil
}

// requirePortableFeatures fails unless features is the portable baseline of
// the host architecture.
func requirePortableFeatures(t *testing.T, features []string) {
	t.Helper()
	if runtime.GOARCH == "arm64" {
		if want := []string{"fp", "asimd", "aes", "pmull", "sha1", "sha2", "crc32"}; !slices.Equal(features, want) {
			t.Fatalf("guest CPU features = %v, want %v", features, want)
		}
		return
	}
	for _, name := range []string{"sse2", "ssse3", "sse4_2", "popcnt", "cx16", "lahf_lm", "aes", "pclmulqdq", "rdtscp"} {
		if !slices.Contains(features, name) {
			t.Errorf("guest CPU features lack %q of x86-64-v2: %v", name, features)
		}
	}
	for _, name := range []string{"xsave", "avx", "avx2", "avx512f", "rdrand", "hypervisor"} {
		if slices.Contains(features, name) {
			t.Errorf("guest CPU features hold %q, which is outside x86-64-v2: %v", name, features)
		}
	}
}

// catLayer returns an image layer that holds the cat probe at /bin/cat.
func catLayer(t *testing.T) []byte {
	t.Helper()
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	return layer
}

// catInGuest runs the cat probe on guestPath in a sandbox with profile and
// returns its standard output.
func catInGuest(t *testing.T, profile CPUProfile, guestPath string) []byte {
	t.Helper()
	out, _ := catInGuestWithPlatformFeatures(t, profile, guestPath)
	return out
}

// catInGuestWithPlatformFeatures runs the cat probe on guestPath in a sandbox
// with profile and returns its standard output alongside the backend's
// unrestricted guest feature set.
func catInGuestWithPlatformFeatures(t *testing.T, profile CPUProfile, guestPath string) ([]byte, cpuid.FeatureSet) {
	t.Helper()
	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{catLayer(t)}
	cfg.CPUProfile = profile
	cfg.Argv = []string{"/bin/cat", guestPath}
	var stdout, stderr bytes.Buffer
	cfg.Stdout = &stdout
	cfg.Stderr = &stderr
	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	platFS := guestFeatureSet(sb.plat)
	code, runErr := sb.Run(context.Background())
	closeErr := sb.Close()
	if runErr != nil || closeErr != nil || code != 0 {
		t.Fatalf("cat %s: Run = (%d, %v), Close = %v, stderr = %q", guestPath, code, runErr, closeErr, stderr.String())
	}
	return stdout.Bytes(), platFS
}

func TestPortableCPUProfileHidesHostFeaturesInGuestCPUInfo(t *testing.T) {
	requirePortableFeatures(t, cpuinfoFeatures(t, string(catInGuest(t, CPUProfilePortable, "/proc/cpuinfo"))))
}

func TestCheckpointAndRestoreKeepPortableCPUProfile(t *testing.T) {
	cacheDir := t.TempDir()
	layer := catLayer(t)
	ckptDir := filepath.Join(t.TempDir(), "bundle")
	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()

	stdout1 := newNotifyBuffer()
	var stderr1 syncBuffer
	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.OCILayerTars = [][]byte{layer}
	cfg.CheckpointDir = ckptDir
	cfg.CPUProfile = CPUProfilePortable
	// One guest CPU keeps /proc/cpuinfo to one entry, which ends at the first
	// empty line.
	cfg.Resources.CPUMillis = 1000
	cfg.Argv = []string{"/bin/cat", "/proc/cpuinfo", "/proc/self/fd/0", "/proc/cpuinfo"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout1
	cfg.Stderr = &stderr1

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()
	type runResult struct {
		code int
		err  error
	}
	runCh := make(chan runResult, 1)
	go func() {
		code, rErr := sb.Run(context.Background())
		runCh <- runResult{code: code, err: rErr}
	}()
	stdout1.waitForSubstring(t, "\n\n", 15*time.Second)
	saved := cpuinfoFeatures(t, stdout1.String())
	requirePortableFeatures(t, saved)

	if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	if res := <-runCh; res.err != nil || res.code != 0 {
		t.Fatalf("stopped sandbox Run = (%d, %v), want (0, nil); stderr=%q", res.code, res.err, stderr1.String())
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("stopped sandbox Close: %v", err)
	}

	var stdout2, stderr2 bytes.Buffer
	restoreCfg := newCheckpointTestConfig(t, cacheDir)
	restoreCfg.OCILayerTars = [][]byte{layer}
	restoreCfg.Resources.CPUMillis = 1000
	restoreCfg.Stdin = strings.NewReader("resumed-from-stdin\n")
	restoreCfg.Stdout = &stdout2
	restoreCfg.Stderr = &stderr2
	restored, err := Restore(context.Background(), restoreCfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	defer func() {
		if cErr := restored.Close(); cErr != nil {
			t.Errorf("restored sandbox Close: %v", cErr)
		}
	}()
	if code, err := restored.Run(context.Background()); err != nil || code != 0 {
		t.Fatalf("restored sandbox Run = (%d, %v), want (0, nil); stderr=%q", code, err, stderr2.String())
	}
	cpuinfo, ok := strings.CutPrefix(stdout2.String(), "resumed-from-stdin\n")
	if !ok {
		t.Fatalf("restored stdout = %q, want it to start with the resumed standard input", stdout2.String())
	}
	if got := cpuinfoFeatures(t, cpuinfo); !slices.Equal(got, saved) {
		t.Errorf("guest CPU features after the restore = %v, want the saved profile %v", got, saved)
	}
}
