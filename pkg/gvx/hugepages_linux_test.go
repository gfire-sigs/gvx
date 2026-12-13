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

//go:build linux

package gvx

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testimage"
)

// hpGuestSource fills memory with a per-page pattern and checks it.
//
//	hpguest fill <MiB>   fill, print FILLED, wait for a stdin line, check
//	hpguest touch <MiB>  fill, check, then hold for <hold> seconds
const hpGuestSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"time"
)

const page = 4096

var mem []byte

func fill() {
	for i := 0; i < len(mem); i += page {
		mem[i] = byte(i/page%251 + 1)
	}
}

func check() int {
	bad := 0
	for i := 0; i < len(mem); i += page {
		if mem[i] != byte(i/page%251+1) {
			bad++
		}
	}
	return bad
}

func report() {
	if bad := check(); bad != 0 {
		fmt.Printf("BAD %d\n", bad)
		os.Exit(1)
	}
	fmt.Println("OK")
}

func main() {
	mb, _ := strconv.Atoi(os.Args[2])
	mem = make([]byte, mb<<20)
	fill()
	switch os.Args[1] {
	case "fill":
		fmt.Println("FILLED")
		bufio.NewReader(os.Stdin).ReadString('\n')
		report()
	case "touch":
		report()
		hold, _ := strconv.Atoi(os.Args[3])
		time.Sleep(time.Duration(hold) * time.Second)
	}
}
`

func buildHugepageGuestELF(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module hpguest\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(hpGuestSource), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "hpguest")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hpguest ELF: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// forceHugepages makes new memory files take the huge page path as on a host
// with shmem_enabled=advise and defrag=defer. On hosts that do not allow shmem
// huge pages the kernel ignores the advice, but the Sentry still allocates
// and saves memory in huge page units, which is what these tests check.
func forceHugepages(t *testing.T) {
	t.Helper()
	t.Setenv(HugepagesEnv, "auto")
	old := hostTHPSource
	hostTHPSource = func() hostTHP { return hostTHP{ShmemEnabled: "advise", Defrag: "defer"} }
	t.Cleanup(func() { hostTHPSource = old })
	thp := readHostTHP()
	t.Logf("host shmem_enabled=%q defrag=%q (real huge pages only with advise or better)", thp.ShmemEnabled, thp.Defrag)
}

// hugepagePlatforms returns the Linux backends usable on this host.
func hugepagePlatforms(t *testing.T) []PlatformType {
	t.Helper()
	var ps []PlatformType
	if systraptest.Available(t) {
		ps = append(ps, PlatformSystrap)
	}
	if f, err := os.OpenFile(kvmDevice, os.O_RDWR, 0); err == nil && !raceDetectorEnabled {
		f.Close()
		ps = append(ps, PlatformKVM)
	}
	if len(ps) == 0 {
		t.Skip("no systrap or kvm backend on this host")
	}
	return ps
}

func newHugepageConfig(t *testing.T, cacheDir string, p PlatformType, layer []byte) Config {
	t.Helper()
	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.Platform = p
	cfg.OCILayerTars = [][]byte{layer}
	return cfg
}

func hugepageLayer(t *testing.T) []byte {
	t.Helper()
	layer, err := testimage.Tar(testimage.File{Name: "bin/hpguest", Data: buildHugepageGuestELF(t), Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	return layer
}

// TestHugepagesGuestMemoryIntact fills and checks guest memory on each backend
// with the huge page options set, covering the systrap shared section.
func TestHugepagesGuestMemoryIntact(t *testing.T) {
	forceHugepages(t)
	layer := hugepageLayer(t)
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cfg := newHugepageConfig(t, t.TempDir(), p, layer)
			cfg.Argv = []string{"/bin/hpguest", "touch", "256", "0"}
			cfg.Stdout, cfg.Stderr = &stdout, &stderr
			sb, err := New(context.Background(), cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer sb.Close()
			code, err := sb.Run(context.Background())
			if err != nil || code != 0 || stdout.String() != "OK\n" {
				t.Fatalf("Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout.String(), stderr.String())
			}
		})
	}
}

// TestHugepagesMemoryLimit checks that --memory still allows a guest below the
// limit and kills one above it when the memory file uses huge pages.
func TestHugepagesMemoryLimit(t *testing.T) {
	forceHugepages(t)
	layer := hugepageLayer(t)
	const limit = 192 << 20
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			for _, tc := range []struct {
				mb       string
				wantKill bool
			}{
				{"64", false},
				{"384", true},
			} {
				t.Run(tc.mb+"MiB", func(t *testing.T) {
					var stdout, stderr bytes.Buffer
					cfg := newHugepageConfig(t, t.TempDir(), p, layer)
					cfg.Resources.MemoryBytes = limit
					// The guest holds its memory so the guard has time to see it.
					cfg.Argv = []string{"/bin/hpguest", "touch", tc.mb, "3"}
					cfg.Stdout, cfg.Stderr = &stdout, &stderr
					sb, err := New(context.Background(), cfg)
					if err != nil {
						t.Fatalf("New: %v", err)
					}
					defer sb.Close()
					ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
					defer cancel()
					code, err := sb.Run(ctx)
					killed := errors.Is(err, ErrMemoryLimit)
					if killed != tc.wantKill {
						t.Fatalf("%s MiB under a %d MiB limit: Run = (%d, %v), killed=%v, want killed=%v; stdout=%q stderr=%q",
							tc.mb, limit>>20, code, err, killed, tc.wantKill, stdout.String(), stderr.String())
					}
					if !tc.wantKill && (code != 0 || stdout.String() != "OK\n") {
						t.Fatalf("Run = (%d, %v), stdout %q, want (0, nil) and OK", code, err, stdout.String())
					}
				})
			}
		})
	}
}

// TestHugepagesCheckpointRestore saves a guest that filled 256 MiB from a
// huge page memory file, restores it into a new one, and checks the memory.
func TestHugepagesCheckpointRestore(t *testing.T) {
	forceHugepages(t)
	layer := hugepageLayer(t)
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			cacheDir := t.TempDir()
			ckptDir := filepath.Join(t.TempDir(), "bundle")
			stdinR, stdinW := net.Pipe()
			defer stdinR.Close()
			defer stdinW.Close()
			stdout1 := newNotifyBuffer()
			var stderr1 syncBuffer

			cfg := newHugepageConfig(t, cacheDir, p, layer)
			cfg.CheckpointDir = ckptDir
			cfg.Argv = []string{"/bin/hpguest", "fill", "256"}
			cfg.Stdin, cfg.Stdout, cfg.Stderr = stdinR, stdout1, &stderr1
			sb, err := New(context.Background(), cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer sb.Close()
			runCh := make(chan error, 1)
			go func() {
				code, rErr := sb.Run(context.Background())
				if rErr == nil && code != 0 {
					rErr = errors.New("nonzero exit")
				}
				runCh <- rErr
			}()
			stdout1.waitForSubstring(t, "FILLED\n", 60*time.Second)
			if err := sb.Checkpoint(context.Background(), CheckpointOptions{LeaveRunning: false}); err != nil {
				t.Fatalf("Checkpoint: %v", err)
			}
			if err := <-runCh; err != nil {
				t.Fatalf("stopped sandbox Run: %v; stderr=%q", err, stderr1.String())
			}
			if err := sb.Close(); err != nil {
				t.Fatalf("stopped sandbox Close: %v", err)
			}

			var stdout2, stderr2 bytes.Buffer
			rcfg := newHugepageConfig(t, cacheDir, p, layer)
			rcfg.Stdin = strings.NewReader("check\n")
			rcfg.Stdout, rcfg.Stderr = &stdout2, &stderr2
			rsb, err := Restore(context.Background(), rcfg, RestoreOptions{Dir: ckptDir})
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			defer rsb.Close()
			code, err := rsb.Run(context.Background())
			if err != nil || code != 0 || stdout2.String() != "OK\n" {
				t.Fatalf("restored Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout2.String(), stderr2.String())
			}
		})
	}
}
