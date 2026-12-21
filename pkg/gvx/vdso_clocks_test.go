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
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvf"
	"z.gfire.dev/gvx/pkg/sentry/platform/whpx"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

type fakeDefaultPlatform struct {
	platform.Platform
}

type stubClocks struct {
	updateCalls int
	monotonicNS int64
	realtimeNS  int64
	resets      uint64
}

func (s *stubClocks) ResetCount() uint64 { return s.resets }

func (s *stubClocks) Update(bool) sentrytime.UpdateResult {
	s.updateCalls++
	return sentrytime.UpdateResult{
		Monotonic:      sentrytime.Parameters{BaseRef: 10, BaseCycles: 20, Frequency: 24_000_000},
		MonotonicOk:    true,
		Realtime:       sentrytime.Parameters{BaseRef: 30, BaseCycles: 40, Frequency: 24_000_000},
		RealtimeOk:     true,
		MonotonicRawOk: true,
	}
}

func (s *stubClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	if id == sentrytime.Realtime {
		return s.realtimeNS, nil
	}
	return s.monotonicNS, nil
}

func (*stubClocks) MonotonicRawEnabled() bool { return false }

func (*stubClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{Cycle: 100, RealtimeNsec: 200, Frequency: 24_000_000}, true
}

func TestClocksForPlatformSuppression(t *testing.T) {
	if platformSupportsHostVDSO((*whpx.Platform)(nil)) {
		t.Fatal("whpx.Platform reported SupportsHostVDSO() == true, want false")
	}
	if platformSupportsHostVDSO((*hvf.Platform)(nil)) {
		t.Fatal("hvf.Platform reported SupportsHostVDSO() == true, want false")
	}
	if !platformSupportsHostVDSO(fakeDefaultPlatform{}) {
		t.Fatal("platform without SupportsHostVDSO reported false, want default true")
	}

	inner := &stubClocks{monotonicNS: 1234, realtimeNS: 5678, resets: 3}

	sbWHPX := &Sandbox{plat: (*whpx.Platform)(nil)}
	wrapped := sbWHPX.clocksForPlatform(inner)

	rc, ok := wrapped.(interface{ ResetCount() uint64 })
	if !ok {
		t.Fatal("noVDSOClocks does not implement ResetCount()")
	}
	if got := rc.ResetCount(); got != 3 {
		t.Fatalf("noVDSOClocks.ResetCount() = %d, want 3", got)
	}
	cfg, ok := wrapped.(interface{ VDSOEnabled() bool })
	if !ok {
		t.Fatal("noVDSOClocks does not implement VDSOEnabled()")
	}
	if cfg.VDSOEnabled() {
		t.Fatal("noVDSOClocks.VDSOEnabled() = true, want false")
	}

	res := wrapped.Update(false)
	if inner.updateCalls != 1 {
		t.Fatalf("inner.Update calls = %d, want 1", inner.updateCalls)
	}
	if res.MonotonicOk || res.RealtimeOk || res.MonotonicRawOk {
		t.Fatalf("noVDSOClocks.Update returned ready flags: %+v", res)
	}
	if _, ok := wrapped.TSCSnapshot(); ok {
		t.Fatal("noVDSOClocks.TSCSnapshot() returned ok=true, want false")
	}
	gotMono, err := wrapped.GetTime(sentrytime.Monotonic)
	if err != nil || gotMono != 1234 {
		t.Fatalf("GetTime(Monotonic) = (%d, %v), want (1234, nil)", gotMono, err)
	}
	gotReal, err := wrapped.GetTime(sentrytime.Realtime)
	if err != nil || gotReal != 5678 {
		t.Fatalf("GetTime(Realtime) = (%d, %v), want (5678, nil)", gotReal, err)
	}

	sbDefault := &Sandbox{plat: fakeDefaultPlatform{}}
	passthrough := sbDefault.clocksForPlatform(inner)
	if passthrough != inner {
		t.Fatal("clocksForPlatform wrapped clocks for platform without SupportsHostVDSO override")
	}
}

type fakeCounterDomainPlatform struct {
	platform.Platform
	offset int64
	gen    uint64
	ok     bool
	checks int
}

func (f *fakeCounterDomainPlatform) SupportsHostVDSO() bool { return f.ok }
func (f *fakeCounterDomainPlatform) GuestCounterState() (int64, uint64, bool) {
	return f.offset, f.gen, f.ok
}
func (f *fakeCounterDomainPlatform) CheckCounterDrift() { f.checks++ }

func TestNewBootClocksUsesGuestCounterDomain(t *testing.T) {
	const (
		offA int64 = -1_000_000_000_000
		offB int64 = -4_000_000_000_000
	)
	domA := &fakeCounterDomainPlatform{offset: offA, gen: 1, ok: true}
	domB := &fakeCounterDomainPlatform{offset: offB, gen: 1, ok: true}
	sbA := &Sandbox{plat: domA}
	sbB := &Sandbox{plat: domB}

	clocksA := sbA.clocksForPlatform(sbA.newBootClocks())
	clocksB := sbB.clocksForPlatform(sbB.newBootClocks())
	if _, isNoVDSO := clocksA.(noVDSOClocks); isNoVDSO {
		t.Fatal("clocksForPlatform suppressed VDSO for synchronized GuestCounterDomain")
	}

	resA := clocksA.Update(true)
	resB := clocksB.Update(true)
	if domA.checks != 1 || domB.checks != 1 {
		t.Fatalf("CheckCounterDrift calls = (%d, %d), want (1, 1); newBootClocks bypassed GuestCounterDomain",
			domA.checks, domB.checks)
	}
	if resA.MonotonicOk && resB.MonotonicOk {
		gotDiff := int64(resA.Monotonic.BaseCycles) - int64(resB.Monotonic.BaseCycles)
		wantDiff := offA - offB
		// Allow generous margin for host TSC advancing between the two calls.
		const margin int64 = 500_000_000
		if gotDiff < wantDiff-margin || gotDiff > wantDiff+margin {
			t.Fatalf("BaseCycles delta (A - B) = %d, want near %d (offA - offB)", gotDiff, wantDiff)
		}
	}

	// Disabled GuestCounterDomain must suppress VDSO publishing while still
	// binding to GuestCounterDomain so Update never calibrates against raw Rdtsc
	// and GetTime falls back cleanly to host syscalls.
	domA.ok = false
	checksBefore := domA.checks
	disabledClocks := sbA.clocksForPlatform(sbA.newBootClocks())
	if _, isNoVDSO := disabledClocks.(noVDSOClocks); !isNoVDSO {
		t.Fatal("clocksForPlatform did not suppress VDSO when GuestCounterDomain ok=false")
	}
	resDisabled := disabledClocks.Update(true)
	if resDisabled.MonotonicOk || resDisabled.RealtimeOk {
		t.Fatalf("disabled domain Update returned ready flags: %+v", resDisabled)
	}
	if domA.checks != checksBefore+1 {
		t.Fatalf("disabled domain CheckCounterDrift calls = %d, want %d (newBootClocks must keep GuestCounterDomain)",
			domA.checks, checksBefore+1)
	}
	if _, ok := disabledClocks.TSCSnapshot(); ok {
		t.Fatal("disabled domain TSCSnapshot() = ok=true, want false")
	}
	mono, err := disabledClocks.GetTime(sentrytime.Monotonic)
	if err != nil || mono <= 0 {
		t.Fatalf("disabled domain GetTime(Monotonic) = (%d, %v), want >0, nil", mono, err)
	}
	real, err := disabledClocks.GetTime(sentrytime.Realtime)
	if err != nil || real <= 0 {
		t.Fatalf("disabled domain GetTime(Realtime) = (%d, %v), want >0, nil", real, err)
	}
}

type fakeHostBlockPlatform struct {
	platform.Platform
	blockSize uint64
}

func (f fakeHostBlockPlatform) HostBlockSize() uint64 { return f.blockSize }

func TestPlatformHostBlockSize(t *testing.T) {
	if got := platformHostBlockSize(fakeDefaultPlatform{}); got != 0 {
		t.Fatalf("platformHostBlockSize(default) = %#x, want 0", got)
	}
	if got := platformHostBlockSize(fakeHostBlockPlatform{blockSize: 0x4000}); got != 0x4000 {
		t.Fatalf("platformHostBlockSize(16 KiB) = %#x, want 0x4000", got)
	}
}

func TestAlignVDSOParamPage(t *testing.T) {
	mf, err := createKernelMemoryFile(0, 0, false)
	if err != nil {
		t.Fatalf("createKernelMemoryFile: %v", err)
	}
	defer mf.Destroy()

	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		t.Fatalf("PrepareVDSO: %v", err)
	}
	defer vdso.Release(gvcontext.Background())

	for _, bad := range []uint64{0x3000, 0x5000, 0x6000} {
		if err := alignVDSOParamPage(mf, vdso, bad); err == nil {
			t.Errorf("alignVDSOParamPage(%#x) succeeded, want error", bad)
		}
	}
	if err := alignVDSOParamPage(mf, vdso, 0); err != nil {
		t.Fatalf("alignVDSOParamPage(0): %v", err)
	}
	if got, want := vdso.ParamPage.Length(), uint64(hostarch.PageSize); got != want {
		t.Fatalf("default ParamPage.Length() = %#x, want %#x", got, want)
	}

	const blockSize = 0x4000
	if err := alignVDSOParamPage(mf, vdso, blockSize); err != nil {
		t.Fatalf("alignVDSOParamPage(%#x): %v", blockSize, err)
	}
	fr := vdso.ParamPage.FileRange()
	if fr.Length() != blockSize {
		t.Fatalf("aligned ParamPage length = %#x, want %#x", fr.Length(), blockSize)
	}
	if fr.Start%blockSize != 0 {
		t.Fatalf("aligned ParamPage start %#x is not aligned to %#x", fr.Start, blockSize)
	}
	paramsFR := vdso.ParamsFileRange()
	if paramsFR.Start != fr.End-uint64(hostarch.PageSize) || paramsFR.End != fr.End {
		t.Fatalf("ParamsFileRange() = %v, want [%#x, %#x)", paramsFR, fr.End-uint64(hostarch.PageSize), fr.End)
	}
}
