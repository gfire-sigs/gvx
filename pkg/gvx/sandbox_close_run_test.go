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
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
)

// fifoOpenProbeSource is a guest that blocks one task in the kernel: it opens
// a FIFO that has no writer for reading, which blocks until a writer appears.
// It prints "ready" first.
const fifoOpenProbeSource = `package main

import (
	"fmt"
	"os"
	"syscall"
)

const fifoPath = "/tmp/gvx-close-fifo"

func main() {
	_ = os.MkdirAll("/tmp", 0o777)
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "mkfifo: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ready")
	f, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open fifo: %v\n", err)
		os.Exit(1)
	}
	f.Close()
}
`

func buildGuestFIFOOpenProbeELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fifoprobe\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(fifoOpenProbeSource), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "fifoprobe")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest fifoprobe: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read fifoprobe: %v", err)
	}
	return data
}

// TestSandboxCloseDuringRunTeardownWaitsForRun cancels Run while a guest task
// is blocked in a FIFO open, and calls Close concurrently with the Run
// teardown. Close must not destroy the backing MemoryFile, the platform, or
// the mounts until Run returns.
func TestSandboxCloseDuringRunTeardownWaitsForRun(t *testing.T) {
	probe := buildGuestFIFOOpenProbeELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/fifoprobe", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()
	stdout := newNotifyBuffer()
	var stderr syncBuffer

	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/fifoprobe"}
	cfg.Stdin = stdinR
	cfg.Stdout = stdout
	cfg.Stderr = &stderr

	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runCh := make(chan error, 1)
	go func() {
		_, rErr := sb.Run(runCtx)
		runCh <- rErr
	}()
	stdout.waitForSubstring(t, "ready\n", 30*time.Second)

	// Let the guest enter the blocking FIFO open.
	time.Sleep(200 * time.Millisecond)

	// Start the Run teardown and close the sandbox concurrently.
	cancelRun()
	closeErr := make(chan error, 1)
	go func() { closeErr <- sb.Close() }()
	select {
	case err := <-closeErr:
		select {
		case <-sb.runDone:
		default:
			t.Fatal("Close returned before Run finished its teardown, so it destroyed the MemoryFile under the running kernel")
		}
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Close did not return")
	}
	select {
	case <-runCh:
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after Close")
	}
}
