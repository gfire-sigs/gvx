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
	"z.gfire.dev/gvx/pkg/hostlockdown"
)

const dmGuestSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"syscall"
)

func main() {
	path := os.Args[2]
	switch os.Args[1] {
	case "lockdown":
		// 1. Read-only shared mmap of 2 pages (file initially 1 page).
		f, err := os.Open(path)
		if err != nil {
			panic(err)
		}
		ro, err := syscall.Mmap(int(f.Fd()), 0, 8192, syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			panic(err)
		}
		if string(ro[:4]) != "INIT" {
			panic("unexpected initial bytes: " + string(ro[:4]))
		}
		// 2. Private COW mapping on an O_RDWR descriptor.
		rwf, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			panic(err)
		}
		priv, err := syscall.Mmap(int(rwf.Fd()), 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
		if err != nil {
			panic(err)
		}
		copy(priv[:4], "PRIV")
		if string(ro[:4]) != "INIT" {
			panic("private COW leaked into shared mapping")
		}
		fmt.Println("READY")
		r := bufio.NewReader(os.Stdin)
		if _, err := r.ReadString('\n'); err != nil {
			panic(err)
		}
		// 3. Verify host overwrite and host file growth are visible without inotify.
		if string(ro[:4]) != "HOST" {
			panic("missed host overwrite: " + string(ro[:4]))
		}
		if string(ro[4096:4100]) != "GROW" {
			panic("missed host growth: " + string(ro[4096:4100]))
		}
		// 4. Transition to writable shared mapping and write back to host.
		rw, err := syscall.Mmap(int(rwf.Fd()), 0, 8192, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
		if err != nil {
			panic(err)
		}
		copy(rw[16:21], "GUEST")
		_ = syscall.Munmap(rw)
		_ = syscall.Munmap(priv)
		_ = syscall.Munmap(ro)
		_ = rwf.Close()
		_ = f.Close()
		fmt.Println("OK")
	case "ckpt":
		f, err := os.Open(path)
		if err != nil {
			panic(err)
		}
		ro, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			panic(err)
		}
		if string(ro[:4]) != "CKPT" {
			panic("unexpected initial bytes: " + string(ro[:4]))
		}
		fmt.Println("MAPPED")
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			panic(err)
		}
		if string(ro[:4]) != "CKPT" {
			panic("corrupted bytes after restore: " + string(ro[:4]))
		}
		_ = syscall.Munmap(ro)
		_ = f.Close()
		fmt.Println("OK")
	}
}
`

var (
	dmGuestLayerOnce sync.Once
	dmGuestLayerData []byte
	dmGuestLayerErr  error
)

func directMmapLayer(t *testing.T) []byte {
	t.Helper()
	dmGuestLayerOnce.Do(func() {
		dir, err := os.MkdirTemp("", "gvx-dmguest-*")
		if err != nil {
			dmGuestLayerErr = err
			return
		}
		defer os.RemoveAll(dir)
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module dmguest\n\ngo 1.24\n"), 0o600); err != nil {
			dmGuestLayerErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(dmGuestSource), 0o600); err != nil {
			dmGuestLayerErr = err
			return
		}
		outPath := filepath.Join(dir, "dmguest")
		cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := cmd.CombinedOutput(); err != nil {
			dmGuestLayerErr = errors.New("build dmguest ELF: " + err.Error() + "\n" + string(out))
			return
		}
		elf, err := os.ReadFile(outPath)
		if err != nil {
			dmGuestLayerErr = err
			return
		}
		dmGuestLayerData, dmGuestLayerErr = testimage.Tar(testimage.File{
			Name: "bin/dmguest",
			Data: elf,
			Mode: 0o755,
		})
	})
	if dmGuestLayerErr != nil {
		t.Fatalf("build dmguest layer: %v", dmGuestLayerErr)
	}
	return dmGuestLayerData
}

const (
	dmLockdownChildLayerEnv = "GVX_TEST_DM_LOCKDOWN_LAYER"
	dmLockdownChildWSEnv    = "GVX_TEST_DM_LOCKDOWN_WS"
	dmLockdownChildCacheEnv = "GVX_TEST_DM_LOCKDOWN_CACHE"
)

func startSandboxAsync(ctx context.Context, sb *Sandbox) (<-chan struct{}, <-chan error) {
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		defer close(done)
		code, err := sb.Run(ctx)
		if err == nil && code != 0 {
			err = errors.New("nonzero exit")
		}
		errCh <- err
	}()
	return done, errCh
}

func waitGuestMarker(t *testing.T, stdout *notifyBuffer, stderr *syncBuffer, marker string, runDone <-chan struct{}, runCh <-chan error) {
	t.Helper()
	matched, exited := stdout.waitForSubstringResult(marker, 30*time.Second, runDone)
	if matched {
		return
	}
	if exited {
		t.Fatalf("guest exited before %q: err=%v stdout=%q stderr=%q", marker, <-runCh, stdout.String(), stderr.String())
	}
	t.Fatalf("timed out waiting for %q: stdout=%q stderr=%q", marker, stdout.String(), stderr.String())
}

func waitSandboxExit(t *testing.T, ctx context.Context, runCh <-chan error, stdout *notifyBuffer, stderr *syncBuffer) {
	t.Helper()
	select {
	case err := <-runCh:
		if err != nil {
			t.Fatalf("Run: %v; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for guest exit: %v; stdout=%q stderr=%q", ctx.Err(), stdout.String(), stderr.String())
	}
}

func runHostfsDirectMmapLockdownChild(t *testing.T, layerPath string) {
	t.Helper()
	layer, err := os.ReadFile(layerPath)
	if err != nil {
		t.Fatalf("read layer: %v", err)
	}
	wsDir := os.Getenv(dmLockdownChildWSEnv)
	hostMut, err := os.OpenFile(filepath.Join(wsDir, "data.bin"), os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open host target before lockdown: %v", err)
	}
	defer hostMut.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	sb, err := New(ctx, Config{
		Platform:      PlatformSystrap,
		NetworkMode:   NetModeNone,
		OCICacheDir:   os.Getenv(dmLockdownChildCacheEnv),
		OCILayerTars:  [][]byte{layer},
		WorkspacePath: wsDir,
		Argv:          []string{"/bin/dmguest", "lockdown", "/workspace/data.bin"},
		Stdin:         stdinR,
		Stdout:        stdout,
		Stderr:        &stderr,
	})
	if err != nil {
		t.Fatalf("New(lockdown): %v", err)
	}
	defer sb.Close()
	if !hostlockdown.IsLockedDown() {
		t.Fatal("hostlockdown.IsLockedDown() = false, want true")
	}
	if len(sb.workspaces) == 0 || !sb.workspaces[0].DirectMmap() {
		t.Fatal("workspace DirectMmap() = false on 4 KiB Linux systrap, want true")
	}

	runDone, runCh := startSandboxAsync(ctx, sb)
	waitGuestMarker(t, stdout, &stderr, "READY\n", runDone, runCh)
	if _, err := hostMut.WriteAt([]byte("HOST"), 0); err != nil {
		t.Fatalf("host overwrite: %v", err)
	}
	if _, err := hostMut.WriteAt([]byte("GROW"), 4096); err != nil {
		t.Fatalf("host grow: %v", err)
	}
	if _, err := stdinW.Write([]byte("go\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	waitSandboxExit(t, ctx, runCh, stdout, &stderr)
	if !strings.Contains(stdout.String(), "OK\n") {
		t.Fatalf("stdout = %q, want OK", stdout.String())
	}
	var verify [5]byte
	if _, err := hostMut.ReadAt(verify[:], 16); err != nil {
		t.Fatalf("read back guest write: %v", err)
	}
	if string(verify[:]) != "GUEST" {
		t.Fatalf("host bytes at 16 = %q, want GUEST", string(verify[:]))
	}
}

// TestHostfsDirectMmapUnderHostLockdown exercises hostfs direct mmap inside a
// locked-down Linux systrap sandbox, verifying F_DUPFD_CLOEXEC and mmap under
// seccomp, MAP_PRIVATE COW, host overwrite and growth visibility, and writable
// shared upgrade.
func TestHostfsDirectMmapUnderHostLockdown(t *testing.T) {
	if layerPath := os.Getenv(dmLockdownChildLayerEnv); layerPath != "" {
		runHostfsDirectMmapLockdownChild(t, layerPath)
		return
	}
	if !systraptest.Available(t) {
		t.Skip("systrap unavailable")
	}
	if !(&Sandbox{platName: string(PlatformSystrap)}).directMmapEnabled() {
		t.Skip("direct mmap is disabled on this host or environment")
	}
	wsDir := t.TempDir()
	initData := bytes.Repeat([]byte("."), 4096)
	copy(initData[:4], "INIT")
	if err := os.WriteFile(filepath.Join(wsDir, "data.bin"), initData, 0o600); err != nil {
		t.Fatal(err)
	}
	layerPath := filepath.Join(t.TempDir(), "dmguest.tar")
	if err := os.WriteFile(layerPath, directMmapLayer(t), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestHostfsDirectMmapUnderHostLockdown$")
	cmd.Env = append(os.Environ(),
		dmLockdownChildLayerEnv+"="+layerPath,
		dmLockdownChildWSEnv+"="+wsDir,
		dmLockdownChildCacheEnv+"="+t.TempDir(),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("locked-down direct mmap child failed: %v\n%s", err, out)
	}
}

func saveHostfsDirectMmapCheckpoint(t *testing.T, ctx context.Context, cacheDir, wsDir, ckptDir string, layer []byte) {
	t.Helper()
	stdinR, stdinW := net.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, cacheDir)
	cfg.Platform = PlatformSystrap
	cfg.OCILayerTars = [][]byte{layer}
	cfg.WorkspacePath = wsDir
	cfg.CheckpointDir = ckptDir
	cfg.Argv = []string{"/bin/dmguest", "ckpt", "/workspace/ro.bin"}
	cfg.Stdin, cfg.Stdout, cfg.Stderr = stdinR, stdout, &stderr

	sb, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()
	if len(sb.workspaces) == 0 || !sb.workspaces[0].DirectMmap() {
		t.Fatal("workspace DirectMmap() = false, want true")
	}
	runDone, runCh := startSandboxAsync(ctx, sb)
	waitGuestMarker(t, stdout, &stderr, "MAPPED\n", runDone, runCh)
	if err := sb.Checkpoint(ctx, CheckpointOptions{LeaveRunning: false}); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	waitSandboxExit(t, ctx, runCh, stdout, &stderr)
	if err := sb.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestHostfsDirectMmapCheckpointRestore verifies that a read-only direct-mapped
// hostfs file survives checkpoint and restore on Linux systrap.
func TestHostfsDirectMmapCheckpointRestore(t *testing.T) {
	if !systraptest.Available(t) {
		t.Skip("systrap unavailable")
	}
	if !(&Sandbox{platName: string(PlatformSystrap)}).directMmapEnabled() {
		t.Skip("direct mmap is disabled on this host or environment")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cacheDir := t.TempDir()
	wsDir := t.TempDir()
	ckptDir := filepath.Join(t.TempDir(), "bundle")
	initData := bytes.Repeat([]byte("."), 4096)
	copy(initData[:4], "CKPT")
	if err := os.WriteFile(filepath.Join(wsDir, "ro.bin"), initData, 0o600); err != nil {
		t.Fatal(err)
	}
	layer := directMmapLayer(t)
	saveHostfsDirectMmapCheckpoint(t, ctx, cacheDir, wsDir, ckptDir, layer)

	var stdout, stderr bytes.Buffer
	rcfg := newCheckpointTestConfig(t, cacheDir)
	rcfg.Platform = PlatformSystrap
	rcfg.OCILayerTars = [][]byte{layer}
	rcfg.WorkspacePath = wsDir
	rcfg.Stdin = strings.NewReader("go\n")
	rcfg.Stdout, rcfg.Stderr = &stdout, &stderr
	rsb, err := Restore(ctx, rcfg, RestoreOptions{Dir: ckptDir})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	defer rsb.Close()
	if len(rsb.workspaces) == 0 || !rsb.workspaces[0].DirectMmap() {
		t.Fatal("restored workspace DirectMmap() = false, want true")
	}
	code, err := rsb.Run(ctx)
	if err != nil || code != 0 || stdout.String() != "OK\n" {
		t.Fatalf("restored Run = (%d, %v), stdout %q, want (0, nil) and OK; stderr=%q", code, err, stdout.String(), stderr.String())
	}
}
