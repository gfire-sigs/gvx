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
	"math"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/systraptest"
	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

const raceLockdownChildEnv = "GVX_TEST_RACE_LOCKDOWN_CHILD"

// raceLockdownHeap keeps the child's heap growth reachable.
var raceLockdownHeap [][]byte

// TestLockdownSandboxUnderRaceDetector runs New with the default host lockdown
// in a race-instrumented child process. The child then grows its heap, which
// makes the race runtime map shadow memory, and runs a guest. Without
// OmitInstrumentation, the runsc race rules allow clone with any flags, so the
// clone probe of hostlockdown fails New. The test runs only in a -race build.
func TestLockdownSandboxUnderRaceDetector(t *testing.T) {
	if !raceDetectorEnabled {
		t.Skip("needs a -race build")
	}
	if os.Getenv(raceLockdownChildEnv) == "1" {
		runRaceLockdownChild(t)
		return
	}
	systraptest.Require(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLockdownSandboxUnderRaceDetector$", "-test.v")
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
	lockdown := sb.SecurityPosture().Lockdown
	if !lockdown.Applied || !lockdown.SubprocessBlocked || !lockdown.UnboundFileOpenBlocked || !lockdown.NetworkOutboundBlocked {
		t.Fatalf("Lockdown = %+v, want Applied, SubprocessBlocked, UnboundFileOpenBlocked, and NetworkOutboundBlocked", lockdown)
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

// TestRaceSeccompFilterEnforcesOmitInstrumentation compiles and executes the
// production seccomp filter on Linux to verify OmitInstrumentation and
// raceRuntimeRules directly, independent of Landlock.
func TestRaceSeccompFilterEnforcesOmitInstrumentation(t *testing.T) {
	opt := config.Options{
		Platform:            platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()},
		HostFS:              config.HostFSNone,
		ControllerFD:        math.MaxUint32,
		ProcSelfFD:          math.MaxUint32,
		CgoEnabled:          cgoBuild,
		OmitInstrumentation: true,
		NoMadvFree:          true,
	}
	rules, denyRules := config.Rules(opt)
	rules.Merge(raceRuntimeRules())
	rules.Merge(embedderRules(Config{NetworkMode: NetModeNone}, false, false))
	if cgoBuild {
		rules.Remove(unix.SYS_CLONE3)
	}
	prog := buildSyscallFilterProgram(rules, denyRules, seccomp.RuleSet{}, config.SeccompOptions(opt))
	insns, _, err := prog.Build()
	if err != nil {
		t.Fatalf("seccomp Program.Build: %v", err)
	}
	compiled, err := bpf.Compile(insns, true)
	if err != nil {
		t.Fatalf("bpf.Compile: %v", err)
	}
	arch := testAuditArch(t)
	execCall := func(t *testing.T, nr int32, args [6]uint64) linux.BPFAction {
		t.Helper()
		data := linux.SeccompData{Nr: nr, Arch: arch, Args: args}
		buf := make([]byte, data.SizeBytes())
		data.MarshalUnsafe(buf)
		ret, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
		if err != nil {
			t.Fatalf("bpf.Exec(nr=%d): %v", nr, err)
		}
		return linux.BPFAction(ret)
	}

	wantEPERM := linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(unix.EPERM))
	wantKill := linux.SECCOMP_RET_KILL_PROCESS
	if seccompLogOnly {
		wantKill = linux.SECCOMP_RET_LOG
	}
	wantShadowMmap := wantKill
	if raceDetectorEnabled {
		wantShadowMmap = linux.SECCOMP_RET_ALLOW
	}
	const (
		atFDCWD         = ^uint64(0) - 99
		rwProt          = uint64(unix.PROT_READ | unix.PROT_WRITE)
		rwxProt         = uint64(unix.PROT_READ | unix.PROT_WRITE | unix.PROT_EXEC)
		shadowMmapFlags = uint64(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED | unix.MAP_NORESERVE)
		sharedMmapFlags = uint64(unix.MAP_SHARED | unix.MAP_ANONYMOUS | unix.MAP_FIXED | unix.MAP_NORESERVE)
		fileMmapFlags   = uint64(unix.MAP_PRIVATE | unix.MAP_FIXED | unix.MAP_NORESERVE)
		amd64SysOpen    = 2
	)

	cases := []struct {
		name string
		nr   int32
		args [6]uint64
		want linux.BPFAction
	}{
		{
			name: "openat_at_fdcwd_returns_eperm",
			nr:   unix.SYS_OPENAT,
			args: [6]uint64{atFDCWD, 0x1000, unix.O_RDONLY, 0},
			want: wantEPERM,
		},
		{
			name: "non_thread_clone_returns_eperm",
			nr:   unix.SYS_CLONE,
			args: [6]uint64{uint64(unix.SIGCHLD)},
			want: wantEPERM,
		},
		{
			name: "race_shadow_mmap",
			nr:   unix.SYS_MMAP,
			args: [6]uint64{0x200000, 4096, rwProt, shadowMmapFlags, ^uint64(0), 0},
			want: wantShadowMmap,
		},
		{
			name: "exec_shadow_mmap_killed",
			nr:   unix.SYS_MMAP,
			args: [6]uint64{0x200000, 4096, rwxProt, shadowMmapFlags, ^uint64(0), 0},
			want: wantKill,
		},
		{
			name: "shared_shadow_mmap_killed",
			nr:   unix.SYS_MMAP,
			args: [6]uint64{0x200000, 4096, rwProt, sharedMmapFlags, ^uint64(0), 0},
			want: wantKill,
		},
		{
			name: "file_backed_fixed_noreserve_mmap_killed",
			nr:   unix.SYS_MMAP,
			args: [6]uint64{0x200000, 4096, rwProt, fileMmapFlags, 3, 0},
			want: wantKill,
		},
	}
	if runtime.GOARCH == "amd64" {
		cases = append(cases, struct {
			name string
			nr   int32
			args [6]uint64
			want linux.BPFAction
		}{
			name: "amd64_open_killed",
			nr:   amd64SysOpen,
			args: [6]uint64{0x1000, unix.O_RDONLY, 0},
			want: wantKill,
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := execCall(t, tc.nr, tc.args); got != tc.want {
				t.Errorf("BPF action = %#x, want %#x", got, tc.want)
			}
		})
	}
}
