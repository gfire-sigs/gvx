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

package systrap

import (
	"errors"
	"runtime"
	"slices"
	"sync"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/usertrap"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestSubtractRanges(t *testing.T) {
	holes := []mapsRegion{{0x60000, 0x65000}, {0x90000, 0x91000}}
	for _, tc := range []struct {
		name string
		r    mapsRegion
		want []mapsRegion
	}{
		{"no hole in the range", mapsRegion{0x100000, 0x200000}, []mapsRegion{{0x100000, 0x200000}}},
		{"range below the holes", mapsRegion{0, 0x60000}, []mapsRegion{{0, 0x60000}}},
		{"range around both holes", mapsRegion{0, 0x100000}, []mapsRegion{{0, 0x60000}, {0x65000, 0x90000}, {0x91000, 0x100000}}},
		{"range starts inside a hole", mapsRegion{0x62000, 0x70000}, []mapsRegion{{0x65000, 0x70000}}},
		{"range ends inside a hole", mapsRegion{0x50000, 0x62000}, []mapsRegion{{0x50000, 0x60000}}},
		{"range inside a hole", mapsRegion{0x61000, 0x64000}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := subtractRanges(tc.r, holes); !slices.Equal(got, tc.want) {
				t.Errorf("subtractRanges(%#x) = %#x, want %#x", tc.r, got, tc.want)
			}
		})
	}
}

func TestAddRangeJoinsTouchingPages(t *testing.T) {
	var ranges []mapsRegion
	for _, page := range []uintptr{0x62000, 0x60000, 0x61000, 0x90000, 0x63000, 0x61000} {
		ranges = addRange(ranges, mapsRegion{page, page + 0x1000})
	}
	want := []mapsRegion{{0x60000, 0x64000}, {0x90000, 0x91000}}
	if !slices.Equal(ranges, want) {
		t.Errorf("addRange result = %#x, want %#x", ranges, want)
	}
}

func TestUnmapSegmentWith16KBHostPages(t *testing.T) {
	const unit = uintptr(0x4000) // 16 KB host page size
	sealed := mapsRegion{start: 0x24000, end: 0x28000}

	for _, r := range []mapsRegion{
		{start: 0, end: 0x40000},       // power-of-two 16 KB pages
		{start: 0, end: 0x3c000},       // odd count of 16 KB pages (15 * 16 KB)
		{start: 0x24000, end: 0x28000}, // single sealed 16 KB page
		{start: 0x20000, end: 0x2c000}, // 3 * 16 KB pages
	} {
		var holes []mapsRegion
		if err := unmapSegmentWith(
			r,
			unit,
			func(start, length uintptr) error {
				if start%unit != 0 || length == 0 || length%unit != 0 {
					t.Fatalf("unaligned munmap(%#x, %#x) for 16 KB unit", start, length)
					return unix.EINVAL
				}
				if start < sealed.end && start+length > sealed.start {
					return unix.EPERM
				}
				return nil
			},
			func(hole mapsRegion) {
				holes = addRange(holes, hole)
			},
		); err != nil {
			t.Errorf("range %#x: unmapSegmentWith returned %v, want nil", r, err)
		}
		if want := []mapsRegion{sealed}; !slices.Equal(holes, want) {
			t.Errorf("range %#x: holes = %#x, want %#x", r, holes, want)
		}
	}
}

func TestIsForkStubSealedSweep(t *testing.T) {
	origROMapEnd, origMaxUser := stubROMapEnd, maximumUserAddress
	t.Cleanup(func() {
		stubROMapEnd, maximumUserAddress = origROMapEnd, origMaxUser
	})
	stubROMapEnd = 0x10000
	maximumUserAddress = 0x8000000000

	sweepArgs := []arch.SyscallArgument{
		{Value: stubROMapEnd},
		{Value: maximumUserAddress - stubROMapEnd},
	}
	if !isForkStubSealedSweep(sweepArgs, unix.EPERM) {
		t.Fatal("isForkStubSealedSweep(sweepArgs, EPERM) = false, want true")
	}
	if isForkStubSealedSweep(sweepArgs, unix.EINVAL) {
		t.Fatal("isForkStubSealedSweep(sweepArgs, EINVAL) = true, want false")
	}
	if isForkStubSealedSweep([]arch.SyscallArgument{{Value: stubROMapEnd}}, unix.EPERM) {
		t.Fatal("isForkStubSealedSweep(shortArgs, EPERM) = true, want false")
	}
	otherRange := []arch.SyscallArgument{
		{Value: stubROMapEnd + 0x4000},
		{Value: maximumUserAddress - stubROMapEnd - 0x4000},
	}
	if isForkStubSealedSweep(otherRange, unix.EPERM) {
		t.Fatal("isForkStubSealedSweep(otherRange, EPERM) = true, want false")
	}
}

func saveAndResetSealedHoles(t *testing.T) {
	t.Helper()
	t.Setenv(disableSyscallPatchingEnv, "")
	sealedHoles.Lock()
	origRanges := slices.Clone(sealedHoles.ranges)
	sealedHoles.ranges = nil
	origSnap := sealedHolesSnapshot.Swap(nil)
	sealedHoles.Unlock()
	origUsertrap := usertrapRangeSealed.Swap(false)

	nestedUsertrapPolicyMu.Lock()
	origRelease := hostKernelRelease
	origVersion := hostKernelVersion
	origReady := nestedUsertrapPolicyReady.Swap(false)
	origHostDisabled := nestedUsertrapHostDisabled.Swap(false)
	origHostReason := nestedUsertrapHostReason.Swap(nil)
	hostKernelRelease = "6.12.0-generic"
	hostKernelVersion = "#1 SMP Linux"
	nestedUsertrapPolicyMu.Unlock()

	t.Cleanup(func() {
		sealedHoles.Lock()
		sealedHoles.ranges = origRanges
		sealedHolesSnapshot.Store(origSnap)
		sealedHoles.Unlock()
		usertrapRangeSealed.Store(origUsertrap)

		nestedUsertrapPolicyMu.Lock()
		hostKernelRelease = origRelease
		hostKernelVersion = origVersion
		nestedUsertrapHostReason.Store(origHostReason)
		nestedUsertrapHostDisabled.Store(origHostDisabled)
		nestedUsertrapPolicyReady.Store(origReady)
		nestedUsertrapPolicyMu.Unlock()
	})
}

func TestRecordSealedHoleUpdatesAtomicFlags(t *testing.T) {
	saveAndResetSealedHoles(t)

	if hasAnySealedHoles() || usertrapRangeSealed.Load() {
		t.Fatal("expected sealed hole flags false after reset")
	}

	recordSealedHole(mapsRegion{start: 0x90000, end: 0x91000})
	if !hasAnySealedHoles() {
		t.Fatal("hasAnySealedHoles = false after recording hole, want true")
	}
	if usertrapRangeSealed.Load() {
		t.Fatal("usertrapRangeSealed = true for non-overlapping hole 0x90000, want false")
	}

	// Ranges touching [0x60000, 0x70000) without overlapping must not trigger.
	recordSealedHole(mapsRegion{start: 0x5f000, end: 0x60000})
	recordSealedHole(mapsRegion{start: 0x70000, end: 0x71000})
	if usertrapRangeSealed.Load() {
		t.Fatal("usertrapRangeSealed = true for adjacent non-overlapping holes, want false")
	}

	// Any overlap inside [0x60000, 0x70000) sets usertrapRangeSealed on amd64 only.
	recordSealedHole(mapsRegion{start: 0x65000, end: 0x66000})
	wantUsertrap := runtime.GOARCH == "amd64"
	if got := usertrapRangeSealed.Load(); got != wantUsertrap {
		t.Fatalf("usertrapRangeSealed = %v after recording hole in [0x60000, 0x70000), want %v", got, wantUsertrap)
	}
}

func TestUnmapSegmentWithDeadSubprocessAndErrors(t *testing.T) {
	recorded := 0
	err := unmapSegmentWith(
		mapsRegion{start: 0x10000, end: 0x20000},
		0x1000,
		func(uintptr, uintptr) error { return errDeadSubprocess },
		func(mapsRegion) { recorded++ },
	)
	if !errors.Is(err, errDeadSubprocess) {
		t.Fatalf("unmapSegmentWith(errDeadSubprocess) = %v, want errDeadSubprocess", err)
	}
	if recorded != 0 {
		t.Fatalf("recordHole called %d times on dead subprocess, want 0", recorded)
	}

	err = unmapSegmentWith(
		mapsRegion{start: 0x10000, end: 0x20000},
		0x1000,
		func(uintptr, uintptr) error { return unix.EINVAL },
		func(mapsRegion) { recorded++ },
	)
	if !errors.Is(err, unix.EINVAL) {
		t.Fatalf("unmapSegmentWith(EINVAL) = %v, want wrapped EINVAL", err)
	}
	if recorded != 0 {
		t.Fatalf("recordHole called %d times on EINVAL, want 0", recorded)
	}
}

type emptyUsertrapMM struct {
	usermem.IO
}

func (*emptyUsertrapMM) MMap(pkgcontext.Context, memmap.MMapOpts) (hostarch.Addr, error) {
	return 0, unix.EPERM
}

func (*emptyUsertrapMM) AddressSpace() platform.AddressSpace { return nil }

func (*emptyUsertrapMM) FindVMAByName(hostarch.AddrRange, string) (hostarch.Addr, uint64, error) {
	return 0, 0, linuxerr.ENOENT
}

func (*emptyUsertrapMM) WithPinnedMappings(pkgcontext.Context, hostarch.Addr, int, func(safemem.BlockSeq) error) error {
	return linuxerr.EFAULT
}

func TestEnsureNestedUsertrapDisabled(t *testing.T) {
	saveAndResetSealedHoles(t)

	sp := &subprocess{usertrap: usertrap.New(false)}
	mm := &emptyUsertrapMM{}
	if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), mm); err != nil {
		t.Fatalf("ensureNestedUsertrapDisabled (unsealed): %v", err)
	}
	if sp.nestedUsertrapHandled.Load() {
		t.Fatal("nestedUsertrapHandled = true when usertrap range is not sealed, want false")
	}

	recordSealedHole(mapsRegion{start: 0x64000, end: 0x65000})
	if runtime.GOARCH != "amd64" {
		// On non-amd64, usertrap is always disabled and usertrapRangeSealed stays false.
		if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), mm); err != nil {
			t.Fatalf("ensureNestedUsertrapDisabled (non-amd64): %v", err)
		}
		return
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), mm); err != nil {
				errCh <- err
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ensureNestedUsertrapDisabled: %v", err)
	}
	if !sp.nestedUsertrapHandled.Load() {
		t.Fatal("nestedUsertrapHandled = false after sealed range, want true")
	}
	if !sp.usertrap.Disabled() {
		t.Fatal("usertrap.Disabled() = false after ensureNestedUsertrapDisabled, want true")
	}
}

func TestEvalNestedUsertrapPolicy(t *testing.T) {
	for _, tc := range []struct {
		name        string
		goarch      string
		envVal      string
		release     string
		version     string
		wantDisable bool
		wantWarn    bool
	}{
		{name: "bare metal linux", goarch: "amd64", release: "7.0.0-43-generic", version: "#43-Ubuntu SMP", wantDisable: false},
		{name: "custom linux localversion not false positive", goarch: "amd64", release: "6.12.0-gvisor-host", version: "#1 SMP PREEMPT_DYNAMIC", wantDisable: false},
		{name: "gvisor 4.19 release", goarch: "amd64", release: "4.19.0-gvisor\n", version: gvisorKernelVersion, wantDisable: true},
		{name: "gvisor 5.15 rdma release", goarch: "amd64", release: "5.15.0-gvisor", version: gvisorKernelVersion, wantDisable: true},
		{name: "gvisor mixed case release", goarch: "amd64", release: "4.19.0-gVisor", version: "", wantDisable: true},
		{name: "legacy gvisor 4.4.0 via version", goarch: "amd64", release: "4.4.0", version: gvisorKernelVersion, wantDisable: true},
		{name: "env force disable on bare metal", goarch: "amd64", envVal: "1", release: "7.0.0-43-generic", wantDisable: true},
		{name: "env true trimmed", goarch: "amd64", envVal: " TRUE ", release: "7.0.0-43-generic", wantDisable: true},
		{name: "env on", goarch: "amd64", envVal: "on", release: "7.0.0-43-generic", wantDisable: true},
		{name: "env 0 overrides gvisor detect", goarch: "amd64", envVal: "0", release: "4.19.0-gvisor", version: gvisorKernelVersion, wantDisable: false},
		{name: "env false overrides gvisor detect", goarch: "amd64", envVal: "false", release: "4.19.0-gvisor", version: gvisorKernelVersion, wantDisable: false},
		{name: "env off overrides gvisor detect", goarch: "amd64", envVal: "OFF", release: "4.19.0-gvisor", version: gvisorKernelVersion, wantDisable: false},
		{name: "env auto follows gvisor detect", goarch: "amd64", envVal: "auto", release: "4.19.0-gvisor", wantDisable: true},
		{name: "invalid env warns and falls back to auto bare metal", goarch: "amd64", envVal: "maybe", release: "7.0.0-43-generic", wantDisable: false, wantWarn: true},
		{name: "invalid env warns and falls back to auto gvisor", goarch: "amd64", envVal: "maybe", release: "4.19.0-gvisor", wantDisable: true, wantWarn: true},
		{name: "arm64 always false even on gvisor with env", goarch: "arm64", envVal: "1", release: "4.19.0-gvisor", version: gvisorKernelVersion, wantDisable: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotDisable, _, gotWarn := evalNestedUsertrapPolicy(tc.goarch, tc.envVal, tc.release, tc.version)
			if gotDisable != tc.wantDisable || gotWarn != tc.wantWarn {
				t.Fatalf("evalNestedUsertrapPolicy(%q, %q, %q, %q) = (disable=%v, warn=%v), want (disable=%v, warn=%v)",
					tc.goarch, tc.envVal, tc.release, tc.version, gotDisable, gotWarn, tc.wantDisable, tc.wantWarn)
			}
		})
	}
}

func TestEnsureNestedUsertrapDisabledForGVisorHostAndEnv(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("usertrap syscall patching exists only on amd64")
	}

	t.Run("gvisor host without sealed holes disables usertrap", func(t *testing.T) {
		saveAndResetSealedHoles(t)
		nestedUsertrapPolicyMu.Lock()
		hostKernelRelease = "4.19.0-gvisor"
		hostKernelVersion = gvisorKernelVersion
		nestedUsertrapPolicyMu.Unlock()

		sp := &subprocess{usertrap: usertrap.New(false)}
		mm := &emptyUsertrapMM{}
		var wg sync.WaitGroup
		errCh := make(chan error, 8)
		for range 8 {
			wg.Go(func() {
				if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), mm); err != nil {
					errCh <- err
				}
			})
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent ensureNestedUsertrapDisabled: %v", err)
		}
		if !sp.nestedUsertrapHandled.Load() || !sp.usertrap.Disabled() {
			t.Fatalf("handled=%v disabled=%v, want both true", sp.nestedUsertrapHandled.Load(), sp.usertrap.Disabled())
		}
	})

	t.Run("env 0 re-enables usertrap on unsealed gvisor host", func(t *testing.T) {
		saveAndResetSealedHoles(t)
		t.Setenv(disableSyscallPatchingEnv, "0")
		nestedUsertrapPolicyMu.Lock()
		hostKernelRelease = "4.19.0-gvisor"
		hostKernelVersion = gvisorKernelVersion
		nestedUsertrapPolicyMu.Unlock()

		sp := &subprocess{usertrap: usertrap.New(false)}
		if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), &emptyUsertrapMM{}); err != nil {
			t.Fatalf("ensureNestedUsertrapDisabled: %v", err)
		}
		if sp.nestedUsertrapHandled.Load() || sp.usertrap.Disabled() {
			t.Fatalf("handled=%v disabled=%v, want both false with %s=0", sp.nestedUsertrapHandled.Load(), sp.usertrap.Disabled(), disableSyscallPatchingEnv)
		}
	})

	t.Run("env 0 does not override host-sealed usertrap range", func(t *testing.T) {
		saveAndResetSealedHoles(t)
		t.Setenv(disableSyscallPatchingEnv, "0")
		recordSealedHole(mapsRegion{start: 0x64000, end: 0x65000})

		sp := &subprocess{usertrap: usertrap.New(false)}
		if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), &emptyUsertrapMM{}); err != nil {
			t.Fatalf("ensureNestedUsertrapDisabled: %v", err)
		}
		if !sp.nestedUsertrapHandled.Load() || !sp.usertrap.Disabled() {
			t.Fatalf("handled=%v disabled=%v, want both true for sealed range", sp.nestedUsertrapHandled.Load(), sp.usertrap.Disabled())
		}
	})

	t.Run("env 1 disables usertrap on bare metal host", func(t *testing.T) {
		saveAndResetSealedHoles(t)
		t.Setenv(disableSyscallPatchingEnv, "1")

		sp := &subprocess{usertrap: usertrap.New(false)}
		if err := sp.ensureNestedUsertrapDisabled(pkgcontext.Background(), &emptyUsertrapMM{}); err != nil {
			t.Fatalf("ensureNestedUsertrapDisabled: %v", err)
		}
		if !sp.nestedUsertrapHandled.Load() || !sp.usertrap.Disabled() {
			t.Fatalf("handled=%v disabled=%v, want both true with %s=1", sp.nestedUsertrapHandled.Load(), sp.usertrap.Disabled(), disableSyscallPatchingEnv)
		}
	})
}
