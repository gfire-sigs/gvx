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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// execSelfSource is a guest that waits for stdin to close before re-executing
// itself once through execve and exiting with status 0. The stdin gate lets
// the test capture the running kernel before execve begins.
const execSelfSource = `package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Println("child")
		return
	}
	fmt.Println("parent")
	if _, err := io.ReadAll(os.Stdin); err != nil {
		fmt.Fprintf(os.Stderr, "stdin: %v\n", err)
		os.Exit(2)
	}
	if err := syscall.Exec("/bin/execself", []string{"/bin/execself", "child"}, nil); err != nil {
		fmt.Fprintf(os.Stderr, "execve: %v\n", err)
		os.Exit(1)
	}
}
`

func buildGuestExecSelfELF(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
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

func runExecSelfSandboxAndVerifyHooks(baseCfg Config, layer []byte, onKernelReady func()) error {
	var (
		mu     sync.Mutex
		target *kernel.Kernel
		events = map[*kernel.Task][]string{}
	)
	record := func(kind string) kernel.TaskHook {
		return func(task *kernel.Task) {
			mu.Lock()
			defer mu.Unlock()
			if target != nil && task.Kernel() == target {
				events[task] = append(events[task], kind)
			}
		}
	}
	unregPre := kernel.RegisterTaskPreExecHook(record("pre-exec"))
	defer unregPre()
	unregExec := kernel.RegisterTaskExecHook(record("exec"))
	defer unregExec()
	unregExit := kernel.RegisterTaskExitHook(record("exit"))
	defer unregExit()

	stdinR, stdinW := io.Pipe()
	defer stdinR.Close()
	defer stdinW.Close()

	var stdout, stderr syncBuffer
	cfg := baseCfg
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/execself"}
	cfg.Stdin = stdinR
	cfg.Stdout = &stdout
	cfg.Stderr = &stderr
	sb, err := New(context.Background(), cfg)
	if err != nil {
		return fmt.Errorf("New: %w", err)
	}
	defer sb.Close()

	runCtx, cancelRun := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	runDone := false
	defer func() {
		_ = stdinW.Close()
		cancelRun()
		if !runDone {
			select {
			case <-runCh:
			case <-time.After(10 * time.Second):
			}
		}
	}()
	go func() {
		code, rErr := sb.Run(runCtx)
		if rErr == nil && code != 0 {
			rErr = fmt.Errorf("guest exited with code %d", code)
		}
		runCh <- rErr
	}()

	select {
	case <-sb.kernelReady:
		sb.mu.Lock()
		k := sb.runningKernel
		sb.mu.Unlock()
		if k == nil {
			return fmt.Errorf("runningKernel is nil after kernelReady closed")
		}
		mu.Lock()
		target = k
		mu.Unlock()
	case err := <-runCh:
		runDone = true
		return fmt.Errorf("Run exited before kernelReady: %w; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	case <-time.After(30 * time.Second):
		return fmt.Errorf("kernel did not start")
	}

	if onKernelReady != nil {
		onKernelReady()
	}

	// Release the guest to invoke syscall.Exec and exit.
	if err := stdinW.Close(); err != nil {
		return fmt.Errorf("close stdin gate: %w", err)
	}

	select {
	case err := <-runCh:
		runDone = true
		if err != nil {
			return fmt.Errorf("Run: %w; stdout=%q stderr=%q", err, stdout.String(), stderr.String())
		}
	case <-time.After(60 * time.Second):
		return fmt.Errorf("guest did not exit")
	}

	if got := stdout.String(); got != "parent\nchild\n" {
		return fmt.Errorf("stdout = %q, want %q; stderr=%q", got, "parent\nchild\n", stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 {
		return fmt.Errorf("no task hook events recorded for sandbox kernel")
	}
	wantExecSeq := []string{"pre-exec", "exec", "exit"}
	wantExitSeq := []string{"exit"}
	execTasks := 0
	for task, seq := range events {
		switch {
		case reflect.DeepEqual(seq, wantExecSeq):
			execTasks++
		case reflect.DeepEqual(seq, wantExitSeq):
			// Non-execing Go runtime sibling thread.
		default:
			return fmt.Errorf("task %p recorded unexpected hook sequence %v, want %v or %v", task, seq, wantExecSeq, wantExitSeq)
		}
	}
	if execTasks != 1 {
		return fmt.Errorf("observed %d exec task(s) with sequence %v, want 1 (all events: %v)", execTasks, wantExecSeq, events)
	}
	return nil
}

// TestTaskHooksFireOnGuestExecveAndExit runs a guest that re-executes itself
// once. For the tasks of that sandbox, the execing task must observe pre-exec,
// exec, and exit in order, and every other exiting task must observe exit once.
func TestTaskHooksFireOnGuestExecveAndExit(t *testing.T) {
	requireCheckpointGuestBackend(t)
	probe := buildGuestExecSelfELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/execself", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	cfg := newCheckpointTestConfig(t, t.TempDir())
	if err := runExecSelfSandboxAndVerifyHooks(cfg, layer, nil); err != nil {
		t.Fatal(err)
	}
}

// TestTaskHooksIsolateTwoConcurrentSandboxes verifies that concurrent sandboxes
// in one host process dispatch pre-exec, exec, and exit hooks cleanly without
// cross-sandbox interference or data races.
func TestTaskHooksIsolateTwoConcurrentSandboxes(t *testing.T) {
	requireCheckpointGuestBackend(t)
	probe := buildGuestExecSelfELF(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/execself", Data: probe, Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}

	const numSandboxes = 2
	cfgs := make([]Config, numSandboxes)
	for i := range cfgs {
		cfgs[i] = newCheckpointTestConfig(t, t.TempDir())
	}

	var readyWG sync.WaitGroup
	readyWG.Add(numSandboxes)
	var doneWG sync.WaitGroup
	errs := make(chan error, numSandboxes)

	for i := range numSandboxes {
		doneWG.Add(1)
		go func(idx int) {
			defer doneWG.Done()
			var readyOnce sync.Once
			markReady := func() {
				readyOnce.Do(readyWG.Done)
			}
			defer markReady()
			err := runExecSelfSandboxAndVerifyHooks(cfgs[idx], layer, func() {
				markReady()
				readyWG.Wait()
			})
			if err != nil {
				errs <- fmt.Errorf("sandbox-%d: %w", idx, err)
			}
		}(i)
	}
	doneWG.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
