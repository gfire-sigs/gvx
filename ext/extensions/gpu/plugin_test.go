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

package gpu

import (
	"context"
	"errors"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/exttest"
	"z.gfire.dev/gvx/pkg/rungvx"
)

func TestCLIPluginFlagsAndValidation(t *testing.T) {
	var _ rungvx.CLIPlugin = (*CLIPlugin)(nil)

	p := NewCLIPlugin()
	if p.Name() != "gpu" || p.BuildSummary() != "modes=venus,virgl" {
		t.Fatalf("metadata = (%q, %q), want (gpu, modes=venus,virgl)", p.Name(), p.BuildSummary())
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	p.RegisterFlags(fs)
	if err := fs.Parse([]string{"-gpu=venus", "-gpu-memory-limit=512m"}); err != nil {
		t.Fatalf("fs.Parse: %v", err)
	}
	var cfg gvx.Config
	if err := p.ApplyConfig(&cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if len(cfg.Extensions) != 1 || cfg.Extensions[0].Name() != "gpu" {
		t.Fatalf("cfg.Extensions = %v, want 1 gpu extension", cfg.Extensions)
	}
	ext := cfg.Extensions[0].(*Extension)
	ext.macOSVersion = func() string { return "26.0" }
	ext.hostGOOS = func() string { return "darwin" }
	if ext.Options().Mode != ModeVenus || ext.Options().MemoryLimitBytes != 512<<20 {
		t.Fatalf("options = %+v, want venus / 512MiB", ext.Options())
	}

	// Valid darwin/arm64 macOS 26+ hvf environment passes validation.
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "darwin", GOARCH: "arm64", Platform: gvx.PlatformHVF}); err != nil {
		t.Fatalf("Validate(darwin/arm64 hvf) err = %v, want nil", err)
	}
	// Checkpoint and restore fail closed with ErrCheckpointExtensionUnsupported.
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "darwin", GOARCH: "arm64", HasCheckpoint: true}); !errors.Is(err, gvx.ErrCheckpointExtensionUnsupported) {
		t.Fatalf("Validate(HasCheckpoint) err = %v, want ErrCheckpointExtensionUnsupported", err)
	}
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "darwin", GOARCH: "arm64", IsRestore: true}); !errors.Is(err, gvx.ErrCheckpointExtensionUnsupported) {
		t.Fatalf("Validate(IsRestore) err = %v, want ErrCheckpointExtensionUnsupported", err)
	}
	// Non-darwin/arm64 or non-hvf platform returns ErrPlatformUnavailable.
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "linux", GOARCH: "amd64"}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("Validate(linux/amd64) err = %v, want ErrPlatformUnavailable", err)
	}
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "darwin", GOARCH: "arm64", Platform: gvx.PlatformSystrap}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("Validate(systrap) err = %v, want ErrPlatformUnavailable", err)
	}
	// macOS below 26 returns ErrPlatformUnavailable.
	ext.macOSVersion = func() string { return "15.4" }
	if err := ext.Validate(gvx.ValidationEnv{GOOS: "darwin", GOARCH: "arm64", Platform: gvx.PlatformHVF}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("Validate(macOS 15.4) err = %v, want ErrPlatformUnavailable", err)
	}

	// OpenPreLockdown rejects non-hvf platforms and missing renderers explicitly
	// on the simulated darwin host.
	if _, err := ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: "systrap"}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("OpenPreLockdown(systrap) err = %v, want ErrPlatformUnavailable", err)
	}
	extMissing := NewExtension(Options{Mode: ModeVenus, RendererPath: "/nonexistent/gvx-gpu-renderer"})
	extMissing.hostGOOS = func() string { return "darwin" }
	if _, err := extMissing.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: "hvf"}); !errors.Is(err, ErrRendererUnavailable) {
		t.Fatalf("OpenPreLockdown(missing renderer) err = %v, want ErrRendererUnavailable", err)
	}
}

func TestCLIPluginRejectsInvalidReservedAndOrphanFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-gpu=metal"},
		{"-gpu=auto"},
		{"-gpu-memory-limit=512m"},
		{"-gpu-renderer=/tmp/renderer"},
		{"-gpu=venus", "-gpu-memory-limit=bogus"},
	} {
		p := NewCLIPlugin()
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		p.RegisterFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("fs.Parse(%v): %v", args, err)
		}
		var cfg gvx.Config
		if err := p.ApplyConfig(&cfg); !errors.Is(err, gvx.ErrInvalidConfig) {
			t.Fatalf("ApplyConfig(%v) err = %v, want ErrInvalidConfig", args, err)
		}
	}
}

func TestEffectiveMemoryLimitCapsAtFourGiBOrQuarterRAM(t *testing.T) {
	if got := effectiveMemoryLimit(512<<20, 64<<30); got != 512<<20 {
		t.Fatalf("explicit limit = %d, want 512MiB", got)
	}
	if got := effectiveMemoryLimit(0, 64<<30); got != defaultMemoryLimit {
		t.Fatalf("64GiB host = %d, want 4GiB", got)
	}
	if got := effectiveMemoryLimit(0, 8<<30); got != 2<<30 {
		t.Fatalf("8GiB host = %d, want 2GiB", got)
	}
	if got := effectiveMemoryLimit(0, 0); got != defaultMemoryLimit {
		t.Fatalf("unknown RAM = %d, want 4GiB", got)
	}
}

func TestExtTestHarnessRunsGuestInsideExtModule(t *testing.T) {
	exttest.RequireGuestBackend(t)

	probeELF := exttest.BuildGuestGoELF(t, `package main
import "fmt"
func main() { fmt.Println("EXTTEST_OK") }
`)
	layer := exttest.BuildLayerTar(t, exttest.GuestFile{
		Name: "bin/probe",
		Data: probeELF,
		Mode: 0o755,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := exttest.RunSandbox(t, ctx, gvx.Config{
		OCILayerTars: [][]byte{layer},
		Argv:         []string{"/bin/probe"},
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "EXTTEST_OK") {
		t.Fatalf("RunSandbox = (%+v, %v), want exit 0 with EXTTEST_OK", res, err)
	}
}

func TestDocsNameEveryGPUFlag(t *testing.T) {
	p := NewCLIPlugin()
	fs := flag.NewFlagSet("rungvx-gpu-docs", flag.ContinueOnError)
	p.RegisterFlags(fs)

	registered := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		registered[f.Name] = true
	})

	docPath := filepath.Join("..", "..", "..", "docs", "components", "rungvx.md")
	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}
	documented := map[string]bool{}
	inFlags := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### 4.3 `rungvx run` Flags" {
			inFlags = true
			continue
		}
		if inFlags && (strings.HasPrefix(trimmed, "## ") || strings.HasPrefix(trimmed, "### ")) {
			break
		}
		if !inFlags || !strings.HasPrefix(trimmed, "|") || !strings.Contains(trimmed, "`ext/extensions/gpu/plugin.go`") {
			continue
		}
		// Extract the first cell between unescaped `|` delimiters.
		var firstCell string
		if len(trimmed) > 1 {
			rest := trimmed[1:]
			for i := 0; i < len(rest); i++ {
				if rest[i] == '|' && (i == 0 || rest[i-1] != '\\') {
					firstCell = rest[:i]
					break
				}
			}
		}
		cell := firstCell
		for {
			start := strings.IndexByte(cell, '`')
			if start < 0 {
				break
			}
			rest := cell[start+1:]
			end := strings.IndexByte(rest, '`')
			if end < 0 {
				break
			}
			tok := rest[:end]
			cell = rest[end+1:]
			fields := strings.Fields(tok)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				documented[strings.TrimLeft(fields[0], "-")] = true
			}
		}
	}

	for _, name := range slices.Sorted(maps.Keys(registered)) {
		if !documented[name] {
			t.Errorf("GPU CLIPlugin flag -%s missing from %s (ext/extensions/gpu/plugin.go row)", name, docPath)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(documented)) {
		if !registered[name] {
			t.Errorf("documented GPU flag -%s in %s is not registered by CLIPlugin.RegisterFlags", name, docPath)
		}
	}
}

// winEnv returns the validation environment of a Windows host with the
// platform platform.
func winEnv(arch string, platform gvx.PlatformType) gvx.ValidationEnv {
	return gvx.ValidationEnv{GOOS: "windows", GOARCH: arch, Platform: platform}
}

func TestValidateWindowsAcceptsWHPXWithVirgl(t *testing.T) {
	ext := NewExtension(Options{Mode: ModeVirgl})
	for _, arch := range []string{"amd64", "arm64"} {
		for _, platform := range []gvx.PlatformType{gvx.PlatformWHPX, gvx.PlatformAuto, ""} {
			if err := ext.Validate(winEnv(arch, platform)); err != nil {
				t.Errorf("Validate(windows/%s, platform %q, virgl) err = %v, want nil", arch, platform, err)
			}
		}
	}
}

func TestValidateWindowsRefusalsGiveTheDocumentedErrors(t *testing.T) {
	virgl := NewExtension(Options{Mode: ModeVirgl})
	venus := NewExtension(Options{Mode: ModeVenus})
	off := NewExtension(Options{Mode: ModeOff})
	checkpoint := winEnv("amd64", gvx.PlatformWHPX)
	checkpoint.HasCheckpoint = true
	restore := winEnv("amd64", gvx.PlatformWHPX)
	restore.IsRestore = true

	for _, tc := range []struct {
		name string
		ext  *Extension
		env  gvx.ValidationEnv
		want error
	}{
		{"venus with whpx", venus, winEnv("amd64", gvx.PlatformWHPX), gvx.ErrPlatformUnavailable},
		{"venus with auto", venus, winEnv("arm64", gvx.PlatformAuto), gvx.ErrPlatformUnavailable},
		{"virgl with systrap", virgl, winEnv("amd64", gvx.PlatformSystrap), gvx.ErrPlatformUnavailable},
		{"virgl with hvf", virgl, winEnv("amd64", gvx.PlatformHVF), gvx.ErrPlatformUnavailable},
		{"virgl on windows/386", virgl, winEnv("386", gvx.PlatformWHPX), gvx.ErrPlatformUnavailable},
		{"virgl with a checkpoint", virgl, checkpoint, gvx.ErrCheckpointExtensionUnsupported},
		{"virgl with a restore", virgl, restore, gvx.ErrCheckpointExtensionUnsupported},
		{"mode off", off, winEnv("amd64", gvx.PlatformWHPX), gvx.ErrInvalidConfig},
	} {
		if err := tc.ext.Validate(tc.env); !errors.Is(err, tc.want) {
			t.Errorf("%s: Validate err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// linuxEnv returns the validation environment of a Linux host with the
// platform platform.
func linuxEnv(arch string, platform gvx.PlatformType) gvx.ValidationEnv {
	return gvx.ValidationEnv{GOOS: "linux", GOARCH: arch, Platform: platform}
}

func TestValidateLinuxAcceptsKVMAndSystrapWithVirgl(t *testing.T) {
	ext := NewExtension(Options{Mode: ModeVirgl})
	for _, arch := range []string{"amd64", "arm64"} {
		for _, platform := range []gvx.PlatformType{gvx.PlatformKVM, gvx.PlatformSystrap, gvx.PlatformAuto, ""} {
			if err := ext.Validate(linuxEnv(arch, platform)); err != nil {
				t.Errorf("Validate(linux/%s, platform %q, virgl) err = %v, want nil", arch, platform, err)
			}
		}
	}
}

func TestValidateLinuxRefusalsGiveTheDocumentedErrors(t *testing.T) {
	virgl := NewExtension(Options{Mode: ModeVirgl})
	venus := NewExtension(Options{Mode: ModeVenus})
	off := NewExtension(Options{Mode: ModeOff})
	checkpoint := linuxEnv("amd64", gvx.PlatformKVM)
	checkpoint.HasCheckpoint = true
	restore := linuxEnv("amd64", gvx.PlatformSystrap)
	restore.IsRestore = true

	for _, tc := range []struct {
		name string
		ext  *Extension
		env  gvx.ValidationEnv
		want error
	}{
		{"venus with kvm", venus, linuxEnv("amd64", gvx.PlatformKVM), gvx.ErrPlatformUnavailable},
		{"venus with systrap", venus, linuxEnv("arm64", gvx.PlatformSystrap), gvx.ErrPlatformUnavailable},
		{"venus with auto", venus, linuxEnv("amd64", gvx.PlatformAuto), gvx.ErrPlatformUnavailable},
		{"virgl with hvf backend", virgl, linuxEnv("amd64", gvx.PlatformHVF), gvx.ErrPlatformUnavailable},
		{"virgl with whpx backend", virgl, linuxEnv("arm64", gvx.PlatformWHPX), gvx.ErrPlatformUnavailable},
		{"virgl on linux/386", virgl, linuxEnv("386", gvx.PlatformKVM), gvx.ErrPlatformUnavailable},
		{"virgl on linux/riscv64", virgl, linuxEnv("riscv64", gvx.PlatformSystrap), gvx.ErrPlatformUnavailable},
		{"virgl with a checkpoint", virgl, checkpoint, gvx.ErrCheckpointExtensionUnsupported},
		{"virgl with a restore", virgl, restore, gvx.ErrCheckpointExtensionUnsupported},
		{"mode off", off, linuxEnv("amd64", gvx.PlatformKVM), gvx.ErrInvalidConfig},
	} {
		if err := tc.ext.Validate(tc.env); !errors.Is(err, tc.want) {
			t.Errorf("%s: Validate err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestValidateDarwinKeepsItsRulesWithWindowsSupport(t *testing.T) {
	darwin := func(arch string, platform gvx.PlatformType) gvx.ValidationEnv {
		return gvx.ValidationEnv{GOOS: "darwin", GOARCH: arch, Platform: platform}
	}
	for _, mode := range []Mode{ModeVenus, ModeVirgl} {
		ext := NewExtension(Options{Mode: mode})
		ext.macOSVersion = func() string { return "26.0" }
		for _, platform := range []gvx.PlatformType{gvx.PlatformHVF, gvx.PlatformAuto, ""} {
			if err := ext.Validate(darwin("arm64", platform)); err != nil {
				t.Errorf("Validate(darwin/arm64, platform %q, %s) err = %v, want nil", platform, mode, err)
			}
		}
		for name, env := range map[string]gvx.ValidationEnv{
			"darwin/amd64":     darwin("amd64", gvx.PlatformHVF),
			"darwin with whpx": darwin("arm64", gvx.PlatformWHPX),
		} {
			if err := ext.Validate(env); !errors.Is(err, gvx.ErrPlatformUnavailable) {
				t.Errorf("Validate(%s, %s) err = %v, want ErrPlatformUnavailable", name, mode, err)
			}
		}
		ext.macOSVersion = func() string { return "15.4" }
		if err := ext.Validate(darwin("arm64", gvx.PlatformHVF)); !errors.Is(err, gvx.ErrPlatformUnavailable) {
			t.Errorf("Validate(macOS 15.4, %s) err = %v, want ErrPlatformUnavailable", mode, err)
		}
	}
}

func TestOpenPreLockdownUsesRuntimeHostByDefault(t *testing.T) {
	const missing = "/nonexistent/gvx-gpu-renderer"
	platform := "systrap"
	switch runtime.GOOS {
	case "darwin":
		platform = "hvf"
	case "windows":
		platform = "whpx"
	}
	ext := NewExtension(Options{Mode: ModeVirgl, RendererPath: missing})
	_, err := ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: platform})
	want := ErrRendererUnavailable
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		want = gvx.ErrPlatformUnavailable
	}
	if !errors.Is(err, want) {
		t.Fatalf("OpenPreLockdown on runtime host %s with %s err = %v, want %v", runtime.GOOS, platform, err, want)
	}
}

func TestOpenPreLockdownPlatformRulesByHost(t *testing.T) {
	const missing = "/nonexistent/gvx-gpu-renderer"
	for _, tc := range []struct {
		name     string
		host     string
		mode     Mode
		platform string
		want     error
	}{
		// Each supported host and mode reaches the renderer lookup.
		{"darwin venus on hvf", "darwin", ModeVenus, "hvf", ErrRendererUnavailable},
		{"darwin virgl on hvf", "darwin", ModeVirgl, "hvf", ErrRendererUnavailable},
		{"windows virgl on whpx", "windows", ModeVirgl, "whpx", ErrRendererUnavailable},
		{"linux virgl on kvm", "linux", ModeVirgl, "kvm", ErrRendererUnavailable},
		{"linux virgl on systrap", "linux", ModeVirgl, "systrap", ErrRendererUnavailable},
		// Wrong host backends and modes fail before the renderer lookup.
		{"darwin venus on systrap", "darwin", ModeVenus, "systrap", gvx.ErrPlatformUnavailable},
		{"darwin virgl on whpx", "darwin", ModeVirgl, "whpx", gvx.ErrPlatformUnavailable},
		{"darwin virgl on kvm", "darwin", ModeVirgl, "kvm", gvx.ErrPlatformUnavailable},
		{"windows venus on whpx", "windows", ModeVenus, "whpx", gvx.ErrPlatformUnavailable},
		{"windows virgl on systrap", "windows", ModeVirgl, "systrap", gvx.ErrPlatformUnavailable},
		{"windows virgl on kvm", "windows", ModeVirgl, "kvm", gvx.ErrPlatformUnavailable},
		{"windows virgl on hvf", "windows", ModeVirgl, "hvf", gvx.ErrPlatformUnavailable},
		{"linux venus on kvm", "linux", ModeVenus, "kvm", gvx.ErrPlatformUnavailable},
		{"linux venus on systrap", "linux", ModeVenus, "systrap", gvx.ErrPlatformUnavailable},
		{"linux virgl on whpx", "linux", ModeVirgl, "whpx", gvx.ErrPlatformUnavailable},
		{"linux virgl on hvf", "linux", ModeVirgl, "hvf", gvx.ErrPlatformUnavailable},
		{"virgl with no platform", "linux", ModeVirgl, "", gvx.ErrPlatformUnavailable},
		{"android virgl on systrap", "android", ModeVirgl, "systrap", gvx.ErrPlatformUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ext := NewExtension(Options{Mode: tc.mode, RendererPath: missing})
			ext.hostGOOS = func() string { return tc.host }
			_, err := ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: tc.platform})
			if !errors.Is(err, tc.want) {
				t.Fatalf("OpenPreLockdown err = %v, want %v", err, tc.want)
			}
			if tc.want == gvx.ErrPlatformUnavailable && errors.Is(err, ErrRendererUnavailable) {
				t.Fatalf("platform rejection happened after renderer lookup: err wraps ErrRendererUnavailable: %v", err)
			}
		})
	}
}

func TestOpenPreLockdownWindowsSystrapFallbackStopsBeforeRendererLookup(t *testing.T) {
	rendererPath := filepath.Join(t.TempDir(), "gvx-gpu-renderer")
	if err := os.WriteFile(rendererPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake renderer: %v", err)
	}
	spawnErr := errors.New("renderer spawn attempted")
	spawned := false
	ext := NewExtension(Options{Mode: ModeVirgl, RendererPath: rendererPath})
	ext.hostGOOS = func() string { return "windows" }
	_, err := ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{
		PlatformName: "systrap",
		SpawnHelper: func(context.Context, gvx.HelperSpec) (*gvx.HelperProcess, error) {
			spawned = true
			return nil, spawnErr
		},
	})
	if !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("OpenPreLockdown err = %v, want ErrPlatformUnavailable for resolved systrap on windows", err)
	}
	if errors.Is(err, ErrRendererUnavailable) || errors.Is(err, spawnErr) {
		t.Fatalf("windows systrap rejection reached renderer lookup or spawn: %v", err)
	}
	if spawned {
		t.Fatal("OpenPreLockdown called SpawnHelper for resolved systrap on windows")
	}
}
