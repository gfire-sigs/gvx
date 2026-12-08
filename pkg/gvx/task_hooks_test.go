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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// execSelfSource is a guest that re-executes itself once through execve and
// then exits with status 0.
const execSelfSource = `package main

import (
	"fmt"
	"os"
	"syscall"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Println("child")
		return
	}
	fmt.Println("parent")
	if err := syscall.Exec("/bin/execself", []string{"/bin/execself", "child"}, nil); err != nil {
		fmt.Fprintf(os.Stderr, "execve: %v\n", err)
		os.Exit(1)
	}
}
`

func buildGuestExecSelfELF(t *testing.T) []byte {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module execself\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(execSelfSource), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	outPath := filepath.Join(srcDir, "execself")
	cmd := exec.Command("go", "build", "-ldflags=-linkmode=internal", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest execself: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read execself: %v", err)
	}
	return data
}

// TestTaskHooksFireOnGuestExecveAndExit runs a guest that re-executes itself
// once. For the tasks of that sandbox, the pre-exec and exec hooks must fire
// once each, on the same task, and every task that exits must run its exit
// hooks exactly once.
func TestTaskHooksFireOnGuestExecveAndExit(t *testing.T) {
	probe := buildGuestExecSelfELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/execself", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}

	var (
		mu      sync.Mutex
		target  *kernel.Kernel
		preExec = map[*kernel.Task]int{}
		execd   = map[*kernel.Task]int{}
		exited  = map[*kernel.Task]int{}
	)
	record := func(m map[*kernel.Task]int) kernel.TaskHook {
		return func(task *kernel.Task) {
			mu.Lock()
			defer mu.Unlock()
			if target != nil && task.Kernel() == target {
				m[task]++
			}
		}
	}
	// Package init functions normally register hooks. This test appends its
	// own before the sandbox starts and only counts tasks of its kernel.
	kernel.RegisterTaskPreExecHook(record(preExec))
	kernel.RegisterTaskExecHook(record(execd))
	kernel.RegisterTaskExitHook(record(exited))

	stdout := newNotifyBuffer()
	var stderr syncBuffer
	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/execself"}
	cfg.Stdout = stdout
	cfg.Stderr = &stderr
	sb, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()

	runCh := make(chan error, 1)
	go func() {
		code, rErr := sb.Run(context.Background())
		if rErr == nil && code != 0 {
			rErr = os.ErrInvalid
		}
		runCh <- rErr
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		sb.mu.Lock()
		k := sb.runningKernel
		sb.mu.Unlock()
		if k != nil {
			mu.Lock()
			target = k
			mu.Unlock()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("kernel did not start")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-runCh:
		if err != nil {
			t.Fatalf("Run: %v; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatal("guest did not exit")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(preExec) != 1 || len(execd) != 1 {
		t.Fatalf("pre-exec hooks on %d task(s), exec hooks on %d task(s), want 1 each", len(preExec), len(execd))
	}
	for task, n := range execd {
		if n != 1 || preExec[task] != 1 {
			t.Fatalf("exec task ran exec hooks %d time(s) and pre-exec hooks %d time(s), want 1 each", n, preExec[task])
		}
		if exited[task] != 1 {
			t.Fatalf("exec task ran exit hooks %d time(s), want 1", exited[task])
		}
	}
	for task, n := range exited {
		if n != 1 {
			t.Fatalf("task %p ran exit hooks %d time(s), want 1", task, n)
		}
	}
}
