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

	// OpenPreLockdown rejects non-hvf platforms and missing renderers explicitly.
	if _, err := ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: "systrap"}); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("OpenPreLockdown(systrap) err = %v, want ErrPlatformUnavailable", err)
	}
	extMissing := NewExtension(Options{Mode: ModeVenus, RendererPath: "/nonexistent/gvx-gpu-renderer"})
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
			"linux/amd64":      {GOOS: "linux", GOARCH: "amd64"},
			"linux/arm64":      {GOOS: "linux", GOARCH: "arm64", Platform: gvx.PlatformHVF},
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

func TestOpenPreLockdownPlatformRulesByMode(t *testing.T) {
	const missing = "/nonexistent/gvx-gpu-renderer"
	virgl := NewExtension(Options{Mode: ModeVirgl, RendererPath: missing})
	venus := NewExtension(Options{Mode: ModeVenus, RendererPath: missing})
	for _, tc := range []struct {
		name     string
		ext      *Extension
		platform string
		want     error
	}{
		// A platform that the rules accept reaches the lookup of the renderer.
		{"virgl on whpx", virgl, "whpx", ErrRendererUnavailable},
		{"virgl on hvf", virgl, "hvf", ErrRendererUnavailable},
		{"venus on hvf", venus, "hvf", ErrRendererUnavailable},
		{"venus on whpx", venus, "whpx", gvx.ErrPlatformUnavailable},
		{"virgl on systrap", virgl, "systrap", gvx.ErrPlatformUnavailable},
		{"venus on systrap", venus, "systrap", gvx.ErrPlatformUnavailable},
		{"virgl with no platform", virgl, "", gvx.ErrPlatformUnavailable},
	} {
		_, err := tc.ext.OpenPreLockdown(context.Background(), gvx.PreLockdownEnv{PlatformName: tc.platform})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: OpenPreLockdown err = %v, want %v", tc.name, err, tc.want)
		}
	}
}
