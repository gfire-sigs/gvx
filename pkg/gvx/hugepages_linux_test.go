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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostlockdown"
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

var (
	hpGuestLayerOnce sync.Once
	hpGuestLayerData []byte
	hpGuestLayerErr  error
)

func buildHugepageGuestELF() ([]byte, error) {
	dir, err := os.MkdirTemp("", "gvx-hpguest-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module hpguest\n\ngo 1.24\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(hpGuestSource), 0o600); err != nil {
		return nil, err
	}
	outPath := filepath.Join(dir, "hpguest")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, errors.New("build hpguest ELF: " + err.Error() + "\n" + string(out))
	}
	return os.ReadFile(outPath)
}

func hugepageLayer(t *testing.T) []byte {
	t.Helper()
	hpGuestLayerOnce.Do(func() {
		elf, err := buildHugepageGuestELF()
		if err != nil {
			hpGuestLayerErr = err
			return
		}
		hpGuestLayerData, hpGuestLayerErr = testimage.Tar(testimage.File{
			Name: "bin/hpguest",
			Data: elf,
			Mode: 0o755,
		})
	})
	if hpGuestLayerErr != nil {
		t.Fatalf("build hugepage layer: %v", hpGuestLayerErr)
	}
	return hpGuestLayerData
}

// forceHugepages enables the huge page path for thp in new memory files. Hosts
// without shmem huge pages ignore the advice, while the Sentry still allocates
// and saves in huge page units.
func forceHugepages(t *testing.T, thp hostTHP) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("huge page memory file policy applies to Linux hosts only")
	}
	if hostPageSize := os.Getpagesize(); hostPageSize != int(hostarch.PageSize) {
		t.Skipf("huge pages are disabled when host page size %d differs from guest page size %d", hostPageSize, hostarch.PageSize)
	}
	if hostarch.HugePageSize > maxHugePageBytes {
		t.Skipf("huge pages are disabled when huge page size %d exceeds %d", hostarch.HugePageSize, maxHugePageBytes)
	}
	t.Setenv(HugepagesEnv, "auto")
	fn := func() hostTHP { return thp }
	old := hostTHPOverride.Swap(&fn)
	t.Cleanup(func() { hostTHPOverride.Store(old) })
	realTHP := readHostTHP()
	t.Logf("host shmem_enabled=%q defrag=%q (real huge pages only with advise or better)", realTHP.ShmemEnabled, realTHP.Defrag)
}

// hugepagePlatforms returns the Linux backends usable on this host.
func hugepagePlatforms(t *testing.T) []PlatformType {
	t.Helper()
	var ps []PlatformType
	if systraptest.Available(t) {
		ps = append(ps, PlatformSystrap)
	}
	if !raceDetectorEnabled {
		if avail, _ := probeKVMInfo(); avail {
			ps = append(ps, PlatformKVM)
		}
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

// TestHugepagesGuestMemoryIntact fills and checks guest memory on each backend
// with the huge page options set.
func TestHugepagesGuestMemoryIntact(t *testing.T) {
	forceHugepages(t, hostTHP{ShmemEnabled: "advise", Defrag: "defer"})
	layer := hugepageLayer(t)
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			var stdout, stderr bytes.Buffer
			cfg := newHugepageConfig(t, t.TempDir(), p, layer)
			cfg.Argv = []string{"/bin/hpguest", "touch", "32", "0"}
			cfg.Stdout, cfg.Stderr = &stdout, &stderr
			sb, err := New(ctx, cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer sb.Close()
			if !sb.memFile.HugepagesEnabled() {
				t.Fatal("memFile.HugepagesEnabled() = false, want true")
			}
			code, err := sb.Run(ctx)
			if err != nil || code != 0 || stdout.String() != "OK\n" {
				t.Fatalf("Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout.String(), stderr.String())
			}
		})
	}
}

// TestHugepagesMemoryLimit checks that --memory still allows a guest below the
// limit and kills one above it when the memory file uses huge pages.
func TestHugepagesMemoryLimit(t *testing.T) {
	forceHugepages(t, hostTHP{ShmemEnabled: "advise", Defrag: "defer"})
	layer := hugepageLayer(t)
	const limit = 128 << 20
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			for _, tc := range []struct {
				mb       string
				hold     string
				wantKill bool
			}{
				{"32", "1", false},
				{"256", "60", true},
			} {
				t.Run(tc.mb+"MiB", func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
					defer cancel()
					var stdout, stderr bytes.Buffer
					cfg := newHugepageConfig(t, t.TempDir(), p, layer)
					cfg.Resources.MemoryBytes = limit
					// The over-limit guest holds until the guard kills it.
					cfg.Argv = []string{"/bin/hpguest", "touch", tc.mb, tc.hold}
					cfg.Stdout, cfg.Stderr = &stdout, &stderr
					sb, err := New(ctx, cfg)
					if err != nil {
						t.Fatalf("New: %v", err)
					}
					defer sb.Close()
					if !sb.memFile.HugepagesEnabled() {
						t.Fatal("memFile.HugepagesEnabled() = false, want true")
					}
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

// TestHugepagesCheckpointRestore saves and restores a guest using huge page
// memory files under a 192 MiB limit, verifying guest memory stays intact.
func TestHugepagesCheckpointRestore(t *testing.T) {
	forceHugepages(t, hostTHP{ShmemEnabled: "advise", Defrag: "defer"})
	layer := hugepageLayer(t)
	for _, p := range hugepagePlatforms(t) {
		t.Run(string(p), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cacheDir := t.TempDir()
			ckptDir := filepath.Join(t.TempDir(), "bundle")
			stdinR, stdinW := net.Pipe()
			defer stdinR.Close()
			defer stdinW.Close()
			stdout1 := newNotifyBuffer()
			var stderr1 syncBuffer

			cfg := newHugepageConfig(t, cacheDir, p, layer)
			cfg.CheckpointDir = ckptDir
			// Stay below 512 MiB so restore exercises a 2-chunk (small + huge)
			// backing file against restoreFileLimit.
			cfg.Resources.MemoryBytes = 192 << 20
			cfg.Argv = []string{"/bin/hpguest", "fill", "32"}
			cfg.Stdin, cfg.Stdout, cfg.Stderr = stdinR, stdout1, &stderr1
			sb, err := New(ctx, cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer sb.Close()
			if !sb.memFile.HugepagesEnabled() {
				t.Fatal("memFile.HugepagesEnabled() = false, want true")
			}
			runDone := make(chan struct{})
			runCh := make(chan error, 1)
			go func() {
				defer close(runDone)
				code, rErr := sb.Run(ctx)
				if rErr == nil && code != 0 {
					rErr = errors.New("nonzero exit")
				}
				runCh <- rErr
			}()
			matched, exited := stdout1.waitForSubstringResult("FILLED\n", 60*time.Second, runDone)
			if !matched {
				if exited {
					t.Fatalf("guest exited before FILLED: err=%v stdout=%q stderr=%q", <-runCh, stdout1.String(), stderr1.String())
				}
				t.Fatalf("timed out waiting for FILLED: stdout=%q stderr=%q", stdout1.String(), stderr1.String())
			}
			if err := sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
				t.Fatalf("Checkpoint: %v", err)
			}
			select {
			case err := <-runCh:
				if err != nil {
					t.Fatalf("stopped sandbox Run: %v; stderr=%q", err, stderr1.String())
				}
			case <-ctx.Done():
				t.Fatalf("timed out waiting for stopped sandbox Run: %v; stderr=%q", ctx.Err(), stderr1.String())
			}
			if err := sb.Close(); err != nil {
				t.Fatalf("stopped sandbox Close: %v", err)
			}

			var stdout2, stderr2 bytes.Buffer
			rcfg := newHugepageConfig(t, cacheDir, p, layer)
			rcfg.Resources.MemoryBytes = 192 << 20
			rcfg.Stdin = strings.NewReader("check\n")
			rcfg.Stdout, rcfg.Stderr = &stdout2, &stderr2
			rsb, err := Restore(ctx, rcfg, RestoreOptions{Dir: ckptDir})
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}
			defer rsb.Close()
			if !rsb.memFile.HugepagesEnabled() {
				t.Fatal("restored memFile.HugepagesEnabled() = false, want true")
			}
			code, err := rsb.Run(ctx)
			if err != nil || code != 0 || stdout2.String() != "OK\n" {
				t.Fatalf("restored Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout2.String(), stderr2.String())
			}
		})
	}
}

const (
	hpLockdownChildShmemEnv = "GVX_TEST_HP_LOCKDOWN_SHMEM"
	hpLockdownChildPlatEnv  = "GVX_TEST_HP_LOCKDOWN_PLATFORM"
	hpLockdownChildLayerEnv = "GVX_TEST_HP_LOCKDOWN_LAYER"
	hpLockdownChildCacheEnv = "GVX_TEST_HP_LOCKDOWN_CACHE"
)

// TestHugepagesUnderHostLockdown runs a locked-down sandbox in a child process
// for both AdviseHugepage (shmem_enabled=advise) and AdviseNoHugepage
// (shmem_enabled=always) to verify seccomp permits the madvise paths.
func TestHugepagesUnderHostLockdown(t *testing.T) {
	if shmem := os.Getenv(hpLockdownChildShmemEnv); shmem != "" {
		forceHugepages(t, hostTHP{ShmemEnabled: shmem, Defrag: "defer"})
		layer, err := os.ReadFile(os.Getenv(hpLockdownChildLayerEnv))
		if err != nil {
			t.Fatalf("read layer: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var stdout, stderr bytes.Buffer
		sb, err := New(ctx, Config{
			Platform:     PlatformType(os.Getenv(hpLockdownChildPlatEnv)),
			NetworkMode:  NetModeNone,
			OCICacheDir:  os.Getenv(hpLockdownChildCacheEnv),
			OCILayerTars: [][]byte{layer},
			Argv:         []string{"/bin/hpguest", "touch", "32", "0"},
			Stdout:       &stdout,
			Stderr:       &stderr,
		})
		if err != nil {
			t.Fatalf("New(lockdown, shmem=%s): %v", shmem, err)
		}
		defer sb.Close()
		if !hostlockdown.IsLockedDown() {
			t.Fatal("hostlockdown.IsLockedDown() = false, want true")
		}
		if !sb.memFile.HugepagesEnabled() {
			t.Fatal("memFile.HugepagesEnabled() = false, want true")
		}
		code, err := sb.Run(ctx)
		if err != nil || code != 0 || stdout.String() != "OK\n" {
			t.Fatalf("Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout.String(), stderr.String())
		}
		return
	}

	if runtime.GOOS != "linux" {
		t.Skip("huge page memory file policy applies to Linux hosts only")
	}
	if hostPageSize := os.Getpagesize(); hostPageSize != int(hostarch.PageSize) {
		t.Skipf("huge pages are disabled when host page size %d differs from guest page size %d", hostPageSize, hostarch.PageSize)
	}
	if hostarch.HugePageSize > maxHugePageBytes {
		t.Skipf("huge pages are disabled when huge page size %d exceeds %d", hostarch.HugePageSize, maxHugePageBytes)
	}
	platforms := hugepagePlatforms(t)
	layerPath := filepath.Join(t.TempDir(), "hpguest.tar")
	if err := os.WriteFile(layerPath, hugepageLayer(t), 0o600); err != nil {
		t.Fatalf("write layer: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	for _, p := range platforms {
		for _, shmem := range []string{"advise", "always"} {
			t.Run(string(p)+"/"+shmem, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestHugepagesUnderHostLockdown$")
				cmd.Env = append(os.Environ(),
					hpLockdownChildShmemEnv+"="+shmem,
					hpLockdownChildPlatEnv+"="+string(p),
					hpLockdownChildLayerEnv+"="+layerPath,
					hpLockdownChildCacheEnv+"="+t.TempDir(),
				)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("locked-down hugepage child (%s, shmem=%s) failed: %v\n%s", p, shmem, err, out)
				}
			})
		}
	}
}

func TestReadTHPOptionRejectsSymlinkAndDirectory(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "shmem_enabled")
	if err := os.WriteFile(reg, []byte("always [advise] never\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTHPOption(reg); got != "advise" {
		t.Fatalf("readTHPOption(regular) = %q, want advise", got)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	if got := readTHPOption(link); got != "" {
		t.Fatalf("readTHPOption(symlink) = %q, want empty", got)
	}
	if got := readTHPOption(dir); got != "" {
		t.Fatalf("readTHPOption(dir) = %q, want empty", got)
	}
	oversized := filepath.Join(dir, "oversized")
	pad := "[advise] " + strings.Repeat("a ", maxTHPOptionBytes) + "\n"
	if err := os.WriteFile(oversized, []byte(pad), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTHPOption(oversized); got != "" {
		t.Fatalf("readTHPOption(oversized) = %q, want empty", got)
	}
}
