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
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
)

const raceLockdownChildEnv = "GVX_TEST_RACE_LOCKDOWN_CHILD"

// raceLockdownHeap keeps the child's heap growth reachable.
var raceLockdownHeap [][]byte

// TestLockdownSandboxUnderRaceDetector runs New with the default host lockdown
// in a race-instrumented child process. The child then grows its heap, which
// makes the race runtime map shadow memory, and runs a guest. Before the fix,
// the runsc race rules allowed clone with any flags, so the clone probe of
// hostlockdown failed New. The test runs only in a -race build.
func TestLockdownSandboxUnderRaceDetector(t *testing.T) {
	if !raceDetectorEnabled {
		t.Skip("needs a -race build")
	}
	if os.Getenv(raceLockdownChildEnv) == "1" {
		runRaceLockdownChild(t)
		return
	}
	systraptest.Require(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockdownSandboxUnderRaceDetector$", "-test.v")
	cmd.Env = append(os.Environ(), raceLockdownChildEnv+"=1", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestLockdownSandboxUnderRaceDetector")) {
		t.Fatalf("locked-down child under -race = %v, want a pass:\n%s", err, out)
	}
}

// runRaceLockdownChild runs in the child process. It must not register
// cleanups that touch host paths, because the lockdown stays on until exit.
func runRaceLockdownChild(t *testing.T) {
	elf, err := testelf.BuildGuestELF64(runtime.GOARCH, 0, "race-lockdown-ok\n")
	if err != nil {
		t.Fatalf("BuildGuestELF64: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	sb, err := New(ctx, Config{
		Platform:    PlatformSystrap,
		NetworkMode: NetModeNone,
		ELFBytes:    elf,
		Stdout:      &stdout,
		Stderr:      &stderr,
	})
	if err != nil {
		t.Fatalf("New with host lockdown under -race: %v", err)
	}
	defer func() { _ = sb.Close() }()
	if lockdown := sb.SecurityPosture().Lockdown; !lockdown.SubprocessBlocked {
		t.Fatalf("Lockdown = %+v, want SubprocessBlocked", lockdown)
	}
	// Each allocation takes a new 64 MiB heap arena. The race runtime maps
	// shadow memory for every new arena.
	for range 8 {
		raceLockdownHeap = append(raceLockdownHeap, make([]byte, 64<<20))
	}
	code, err := sb.Run(ctx)
	if err != nil || code != 0 || stdout.String() != "race-lockdown-ok\n" {
		t.Fatalf("Run = (%d, %v, stdout %q, stderr %q), want (0, nil, %q)", code, err, stdout.String(), stderr.String(), "race-lockdown-ok\n")
	}
}
