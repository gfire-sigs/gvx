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

//go:build linux && !android

package gvx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm/mmapfilter"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

const (
	kvmLockdownChildEnv     = "GVX_TEST_KVM_LOCKDOWN_CHILD"
	kvmDeferredTrapChildEnv = "GVX_TEST_KVM_DEFERRED_TRAP_CHILD"
	kvmDeferredTrapCacheEnv = "GVX_TEST_KVM_DEFERRED_TRAP_CACHE"
	kvmRequireEnv           = "GVX_E2E_REQUIRE_KVM"
)

func TestKVMStateCacheTransitions(t *testing.T) {
	sharedKVMState.mu.Lock()
	savedState := sharedKVMState.state
	savedPlat := sharedKVMState.plat
	savedErr := sharedKVMState.err
	sharedKVMState.mu.Unlock()
	t.Cleanup(func() {
		sharedKVMState.mu.Lock()
		sharedKVMState.state = savedState
		sharedKVMState.plat = savedPlat
		sharedKVMState.err = savedErr
		sharedKVMState.mu.Unlock()
	})

	// Failed KVM init must never poison probeKVMInfo to report available.
	wantErr := errors.New("synthetic open /dev/kvm: no such file")
	sharedKVMState.mu.Lock()
	sharedKVMState.state = kvmStateFailed
	sharedKVMState.plat = nil
	sharedKVMState.err = wantErr
	sharedKVMState.mu.Unlock()

	if avail, detail := probeKVMInfo(); avail || !strings.Contains(detail, "synthetic") {
		t.Fatalf("probeKVMInfo(failed) = (%v, %q), want (false, synthetic)", avail, detail)
	}
	if _, _, err := openKVM(true); !errors.Is(err, wantErr) {
		t.Fatalf("openKVM(failed) = %v, want cached error", err)
	}

	// Ready KVM init reuses cached state without touching host files.
	sharedKVMState.mu.Lock()
	sharedKVMState.state = kvmStateReady
	sharedKVMState.plat = nil
	sharedKVMState.err = nil
	sharedKVMState.mu.Unlock()

	if avail, detail := probeKVMInfo(); !avail || detail != "available" {
		t.Fatalf("probeKVMInfo(ready) = (%v, %q), want (true, \"available\")", avail, detail)
	}
	if _, name, err := openKVM(true); err != nil || name != string(PlatformKVM) {
		t.Fatalf("openKVM(ready) = (%q, %v), want (kvm, nil)", name, err)
	}
}

// TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown verifies that openKVM and
// probeKVMInfo never open /dev/kvm or trigger SIGSYS after hostlockdown.Apply.
// It verifies both uninitialized and cached KVM state.
func TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown(t *testing.T) {
	if os.Getenv(kvmLockdownChildEnv) == "1" {
		st, err := applyHostfsTestLockdownOpts(hostlockdown.Options{})
		if err != nil {
			t.Fatalf("applyHostfsTestLockdownOpts: %v", err)
		}
		if !st.Applied || !st.SubprocessBlocked {
			t.Fatalf("lockdown status = %+v, want Applied && SubprocessBlocked", st)
		}

		// Uninitialized under lockdown: zero host opens, fail closed cleanly.
		if _, _, err := openKVM(true); !errors.Is(err, ErrPlatformUnavailable) {
			t.Fatalf("openKVM(true) under lockdown = %v, want ErrPlatformUnavailable", err)
		}
		if _, _, err := openKVM(false); !errors.Is(err, ErrPlatformUnavailable) {
			t.Fatalf("openKVM(false) under lockdown = %v, want ErrPlatformUnavailable", err)
		}
		if avail, _ := probeKVMInfo(); avail {
			t.Fatalf("probeKVMInfo under lockdown = true, want false")
		}

		// Cached ready state under lockdown: zero host opens, reuses cached state.
		sharedKVMState.mu.Lock()
		sharedKVMState.state = kvmStateReady
		sharedKVMState.mu.Unlock()
		if _, name, err := openKVM(true); err != nil || name != string(PlatformKVM) {
			t.Fatalf("openKVM(cached ready under lockdown) = (%q, %v), want (kvm, nil)", name, err)
		}
		if avail, _ := probeKVMInfo(); !avail {
			t.Fatalf("probeKVMInfo(cached ready under lockdown) = false, want true")
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown$")
	cmd.Env = append(os.Environ(), kvmLockdownChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("locked child failed (possible SIGSYS): %v\n%s", err, out)
	}
}

func TestProbeSystemInfoLinuxDefaultsToSystrapAndReportsKVMDetail(t *testing.T) {
	info, err := ProbeSystemInfoWithOptions(SystemInfoOptions{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("ProbeSystemInfoWithOptions: %v", err)
	}
	if _, ok := info.BackendDetails[string(PlatformKVM)]; !ok {
		t.Fatalf("BackendDetails missing %q: %+v", PlatformKVM, info.BackendDetails)
	}
	if info.DefaultBackend == string(PlatformKVM) {
		t.Fatalf("DefaultBackend = %q on Linux, want systrap (or unavailable when systrap fails)", info.DefaultBackend)
	}
	if slices.Contains(info.AvailableBackends, string(PlatformSystrap)) && info.DefaultBackend != string(PlatformSystrap) {
		t.Fatalf("DefaultBackend = %q when systrap is available, want %q", info.DefaultBackend, PlatformSystrap)
	}
}

// TestKVMDeferredMmapSeccompRuleOrder executes the merged BPF filter for KVM
// host lockdown to verify rule precedence. PROT_EXEC stays denied even with
// MAP_DENYWRITE, untrapped non-exec mmap traps, and MAP_DENYWRITE passes.
func TestKVMDeferredMmapSeccompRuleOrder(t *testing.T) {
	compileKVMFilter := func(t *testing.T, trapRule seccomp.RuleSet) (bpf.Program, linux.BPFAction) {
		t.Helper()
		opt := config.Options{
			Platform:     (*kvm.KVM)(nil).SeccompInfo(),
			HostFS:       config.HostFSNone,
			ControllerFD: math.MaxUint32,
			ProcSelfFD:   math.MaxUint32,
			CgoEnabled:   cgoBuild,
		}
		rules, denyRules := config.Rules(opt)
		rules.Merge(embedderRules(Config{}, false, false))
		prog := buildSyscallFilterProgram(rules, denyRules, trapRule, config.SeccompOptions(opt))
		insns, _, err := prog.Build()
		if err != nil {
			t.Fatalf("seccomp Program.Build: %v", err)
		}
		compiled, err := bpf.Compile(insns, true)
		if err != nil {
			t.Fatalf("bpf.Compile: %v", err)
		}
		wantDeny := linux.SECCOMP_RET_KILL_PROCESS
		if seccompLogOnly {
			wantDeny = linux.SECCOMP_RET_LOG
		}
		return compiled, wantDeny
	}

	execMmap := func(t *testing.T, compiled bpf.Program, prot, flags uint64) linux.BPFAction {
		t.Helper()
		data := linux.SeccompData{
			Nr:   unix.SYS_MMAP,
			Arch: testAuditArch(t),
			Args: [6]uint64{0, 4096, prot, flags, ^uint64(0), 0},
		}
		buf := make([]byte, data.SizeBytes())
		data.MarshalUnsafe(buf)
		ret, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
		if err != nil {
			t.Fatalf("bpf.Exec(SYS_MMAP): %v", err)
		}
		return linux.BPFAction(ret)
	}

	t.Run("with_mmap_trap", func(t *testing.T) {
		trapRule := mmapfilter.Program(nil).RuleSets[0]
		compiled, wantDeny := compileKVMFilter(t, trapRule)
		cases := []struct {
			name  string
			prot  uint64
			flags uint64
			want  linux.BPFAction
		}{
			{"rw anon traps", unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, linux.SECCOMP_RET_TRAP},
			{"prot_none noreserve traps", unix.PROT_NONE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_NORESERVE, linux.SECCOMP_RET_TRAP},
			{"rw anon with MAP_DENYWRITE allows", unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_DENYWRITE, linux.SECCOMP_RET_ALLOW},
			{"prot_exec denied", unix.PROT_READ | unix.PROT_EXEC, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, wantDeny},
			{"prot_exec with MAP_DENYWRITE still denied", unix.PROT_READ | unix.PROT_EXEC, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_DENYWRITE, wantDeny},
		}
		for _, tc := range cases {
			if got := execMmap(t, compiled, tc.prot, tc.flags); got != tc.want {
				t.Errorf("%s: BPF action = %#x, want %#x", tc.name, got, tc.want)
			}
		}
	})

	t.Run("without_mmap_trap", func(t *testing.T) {
		compiled, wantDeny := compileKVMFilter(t, seccomp.RuleSet{})
		if got := execMmap(t, compiled, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS); got != linux.SECCOMP_RET_ALLOW {
			t.Errorf("rw anon without trap = %#x, want SECCOMP_RET_ALLOW", got)
		}
		if got := execMmap(t, compiled, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS); got != wantDeny {
			t.Errorf("prot_exec without trap = %#x, want %#x", got, wantDeny)
		}
	})
}

type kvmPreLockdownProbeExtension struct {
	helperExe string
}

func (*kvmPreLockdownProbeExtension) Name() string                 { return "kvm-prelockdown-probe" }
func (*kvmPreLockdownProbeExtension) Validate(ValidationEnv) error { return nil }

func (e *kvmPreLockdownProbeExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	if env.PlatformName != string(PlatformKVM) {
		return nil, fmt.Errorf("unexpected platform %q, want kvm", env.PlatformName)
	}
	hp, err := env.SpawnHelper(ctx, HelperSpec{
		Name: "kvm-probe-helper",
		Path: e.helperExe,
		Args: []string{"-test.run=^$"},
	})
	if err != nil {
		return nil, fmt.Errorf("SpawnHelper after openPlatform(kvm): %w", err)
	}
	if err := hp.Wait(); err != nil {
		return nil, fmt.Errorf("pre-lockdown helper failed (possible SIGSYS): %w", err)
	}
	// Allocate a host VMA between openPlatform and hostlockdown.Apply so
	// SealWithMmapTrap must sync it via the pre-opened /proc/self/maps FD.
	mapping, err := unix.Mmap(-1, 0, 64<<10, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("pre-lockdown gap mmap: %w", err)
	}
	mapping[0] = 0x5a
	return &kvmPreLockdownProbeBound{mapping: mapping}, nil
}

type kvmPreLockdownProbeBound struct {
	mapping []byte
}

func (*kvmPreLockdownProbeBound) NeedsHelperSpawn() bool                         { return true }
func (*kvmPreLockdownProbeBound) LockdownRequirements() ExtensionLockdown        { return ExtensionLockdown{} }
func (*kvmPreLockdownProbeBound) CheckpointPolicy() CheckpointPolicy             { return CheckpointUnsupported }
func (*kvmPreLockdownProbeBound) SysfsTopologies() []sys.TopologyAddition        { return nil }
func (*kvmPreLockdownProbeBound) AttachKernel(context.Context, *KernelEnv) error { return nil }
func (*kvmPreLockdownProbeBound) AbortPending()                                  {}
func (*kvmPreLockdownProbeBound) Inspect() (json.RawMessage, error)              { return nil, nil }
func (*kvmPreLockdownProbeBound) Stats() (json.RawMessage, error)                { return nil, nil }

func (b *kvmPreLockdownProbeBound) Close(bool) error {
	if b.mapping != nil {
		err := unix.Munmap(b.mapping)
		b.mapping = nil
		return err
	}
	return nil
}

// TestKVMDeferredMmapHelperAndTrap runs a locked-down KVM sandbox in a child
// process. It verifies pre-lockdown helper spawning without SIGSYS, VMA
// mapping across lockdown, and guest ELF execution. It also verifies that host
// mmap traps fire on amd64 !cgo and stay disabled on cgo and arm64.
func TestKVMDeferredMmapHelperAndTrap(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("extra_filters_race.go widens SYS_CLONE under -race, which fails hostlockdown.Apply's clone probe")
	}
	if os.Getenv(kvmDeferredTrapChildEnv) == "1" {
		elfData, err := testelf.BuildGuestELF64(runtime.GOARCH, 0, "kvm-trap-ok\n")
		if err != nil {
			t.Fatalf("BuildGuestELF64: %v", err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		var out, errBuf bytes.Buffer
		sb, err := New(ctx, Config{
			Platform:    PlatformKVM,
			NetworkMode: NetModeNone,
			OCICacheDir: os.Getenv(kvmDeferredTrapCacheEnv),
			ELFBytes:    elfData,
			Stdout:      &out,
			Stderr:      &errBuf,
			Extensions:  []Extension{&kvmPreLockdownProbeExtension{helperExe: exe}},
		})
		if err != nil {
			t.Fatalf("gvx.New(kvm, lockdown, pre-lockdown helper): %v", err)
		}
		defer func() { _ = sb.Close() }()

		before := kvm.MmapTrapCalls()
		postMap, err := unix.Mmap(-1, 0, 64<<10, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			t.Fatalf("post-lockdown mmap: %v", err)
		}
		postMap[0] = 0xa5
		if err := unix.Munmap(postMap); err != nil {
			t.Fatalf("post-lockdown munmap: %v", err)
		}
		after := kvm.MmapTrapCalls()

		expectTrap := runtime.GOARCH == "amd64" && !cgoBuild
		if expectTrap && after <= before {
			t.Fatalf("KVM mmap trap did not fire post-lockdown: before=%d after=%d", before, after)
		}
		if !expectTrap && after != before {
			t.Fatalf("KVM mmap trap unexpectedly fired on arch=%s cgo=%v: before=%d after=%d", runtime.GOARCH, cgoBuild, before, after)
		}

		code, err := sb.Run(ctx)
		if err != nil || code != 0 || out.String() != "kvm-trap-ok\n" {
			t.Fatalf("sb.Run = (code=%d out=%q err=%v stderr=%q), want (0, %q, nil)", code, out.String(), err, errBuf.String(), "kvm-trap-ok\n")
		}
		return
	}

	avail, detail := probeKVMInfo()
	if !avail {
		if os.Getenv(kvmRequireEnv) == "1" {
			t.Fatalf("kvm unavailable although %s=1 (%s)", kvmRequireEnv, detail)
		}
		t.Skipf("kvm unavailable: %s", detail)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cacheDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestKVMDeferredMmapHelperAndTrap$")
	cmd.Env = append(os.Environ(), kvmDeferredTrapChildEnv+"=1", kvmDeferredTrapCacheEnv+"="+cacheDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("deferred KVM trap child failed: %v\n%s", err, out)
	}
}
