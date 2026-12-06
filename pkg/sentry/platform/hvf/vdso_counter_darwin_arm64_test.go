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

//go:build darwin && arm64

package hvf

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

type fakeCounterProbe struct {
	voff       uint64
	getErr     error
	setErr     error
	sampleFn   func() (machMid, guest, bracket uint64, ok bool)
	setCalls   int
	getVoffRaw func() (uint64, error)
}

func (f *fakeCounterProbe) getVTimerOffset() (uint64, error) {
	if f.getVoffRaw != nil {
		return f.getVoffRaw()
	}
	if f.getErr != nil {
		return 0, f.getErr
	}
	return f.voff, nil
}

func (f *fakeCounterProbe) setVTimerOffset(off uint64) error {
	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}
	f.voff = off
	return nil
}

func (f *fakeCounterProbe) sampleGuestCNTVCT() (uint64, uint64, uint64, bool) {
	return f.sampleFn()
}

func TestRealHVFGuestCounterMatchesEL0CNTVCT(t *testing.T) {
	plat := newTestPlatform(t)
	if !plat.SupportsHostVDSO() {
		t.Fatalf("SupportsHostVDSO() = false (reason=%q), want true on real HVF", plat.vm.counterCalibReason())
	}
	off, gen, ok := plat.GuestCounterState()
	if !ok || gen != 1 {
		t.Fatalf("GuestCounterState() = (%d, %d, %v), want gen=1 ok=true", off, gen, ok)
	}

	// Program executed at EL0 in the real guest:
	//   ISB
	//   MRS X0, CNTVCT_EL0
	//   SVC #0
	readCNTVCTProg := []uint32{
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 2)),
		hvcommon.SVC0,
	}

	// Run two guests concurrently so at least two vCPU workers verify cleanly.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for worker := range 2 {
		g := newGuest(t, plat, readCNTVCTProg...)
		wg.Add(1)
		go func(id int, g *guest) {
			defer wg.Done()
			before, okBefore := plat.GuestCycles()
			hostBefore := readHostVirtualCounter()
			sig, _, err := g.ctx.Switch(nil, g.mm, g.ac, -1)
			hostAfter := readHostVirtualCounter()
			after, okAfter := plat.GuestCycles()
			if err != nil || sig != nil {
				errCh <- errors.New("guest Switch failed")
				return
			}
			if !okBefore || !okAfter {
				errCh <- errors.New("GuestCycles returned ok=false")
				return
			}
			guestCnt := g.ac.StateData().Regs.Regs[0]
			// Real EL0 CNTVCT_EL0 must fall within [before, after] with tiny slack.
			const slack = 24_000 // 1 ms at 24 MHz.
			if int64(guestCnt) < before-slack || int64(guestCnt) > after+slack {
				t.Errorf("worker %d guest EL0 CNTVCT_EL0=%d outside GuestCycles [%d, %d]", id, guestCnt, before, after)
			}
			// host + offset must also bracket real guest EL0 CNTVCT_EL0.
			lo := int64(hostBefore) + off - slack
			hi := int64(hostAfter) + off + slack
			if int64(guestCnt) < lo || int64(guestCnt) > hi {
				t.Errorf("worker %d guest EL0 CNTVCT_EL0=%d outside host+offset [%d, %d]", id, guestCnt, lo, hi)
			}
		}(worker, g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if !plat.SupportsHostVDSO() {
		t.Fatalf("SupportsHostVDSO() dropped to false after multi-worker run (reason=%q)", plat.vm.counterCalibReason())
	}
}

func TestRealHVFTrappedCNTPCTMatchesGuestCNTVCT(t *testing.T) {
	plat := newTestPlatform(t)
	// Program executed at EL0 in the real guest:
	//   ISB
	//   MRS X0, CNTPCT_EL0   (traps to EL2 and is emulated by w.ids.Counter)
	//   ISB
	//   MRS X1, CNTVCT_EL0   (executes natively at EL0)
	//   SVC #0
	g := newGuest(t, plat,
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 1)),
		hvcommon.ISB,
		hvcommon.MRS(1, hvcommon.MakeSysReg(3, 3, 14, 0, 2)),
		hvcommon.SVC0,
	)
	sig, _, err := g.ctx.Switch(nil, g.mm, g.ac, -1)
	if err != nil || sig != nil {
		t.Fatalf("Switch: sig=%v err=%v", sig, err)
	}
	r := &g.ac.StateData().Regs
	cntpct, cntvct := r.Regs[0], r.Regs[1]
	// Emulated CNTPCT_EL0 must share the guest CNTVCT_EL0 epoch (within 50 ms),
	// not the host CNTPCT_EL0 epoch that diverges across host sleep.
	const tol = 24_000_000 / 20 // 50 ms at 24 MHz.
	if diff := absDiffUint64(cntpct, cntvct); diff > tol {
		t.Fatalf("trapped CNTPCT_EL0 (%d) diverged from native CNTVCT_EL0 (%d) by %d ticks (> %d)",
			cntpct, cntvct, diff, tol)
	}
}

func TestRealHVFNonZeroVTimerOffsetSynchronization(t *testing.T) {
	plat := newTestPlatform(t)
	// Run on a temporary probe VM state referencing the live kernel map while
	// creating real Hypervisor.framework vCPUs with a custom non-zero vtimer_offset.
	const customVOff uint64 = 100_000_000 // ~4.17 s at 24 MHz.
	if readMachAbsoluteTime() <= customVOff+1_000_000 {
		t.Skip("host uptime too small for custom vtimer_offset test")
	}

	probeVM := &vmState{kernel: plat.vm.kernel}

	// Step 1: Create real vCPU 0, set non-zero vtimer_offset, and calibrate via real hardware probe.
	done0 := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		id, exit, err := hvVCPUCreate()
		if err != nil {
			done0 <- err
			return
		}
		defer func() { _ = hvVCPUDestroy(id) }()
		if err := probeVM.configureProbeVCPU(id); err != nil {
			done0 <- err
			return
		}
		if err := hvSetVTimerOffset(id, customVOff); err != nil {
			done0 <- err
			return
		}
		probeVM.calibrateWithProbe(hvCounterProbe{vm: probeVM, id: id, exit: exit})
		done0 <- nil
	}()
	if err := <-done0; err != nil {
		t.Fatalf("vCPU 0 setup: %v", err)
	}
	if !probeVM.supportsHostVDSO() {
		t.Fatalf("calibration with non-zero vtimer_offset failed: %q", probeVM.counterCalibReason())
	}
	st := probeVM.counterState.Load()
	if st.vtimerOffset != customVOff {
		t.Fatalf("calibrated vtimerOffset = %d, want %d", st.vtimerOffset, customVOff)
	}

	// Step 2: Create real vCPU 1 (starts at default vtimer_offset=0) and verify
	// verifyProbe aligns it to customVOff and confirms real guest CNTVCT_EL0 matches.
	var v1Off uint64
	var v1Guest uint64
	var v1Before, v1After int64
	done1 := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		id, exit, err := hvVCPUCreate()
		if err != nil {
			done1 <- err
			return
		}
		defer func() { _ = hvVCPUDestroy(id) }()
		if err := probeVM.configureProbeVCPU(id); err != nil {
			done1 <- err
			return
		}
		probe := hvCounterProbe{vm: probeVM, id: id, exit: exit}
		probeVM.verifyProbe(probe)
		v1Off, err = hvGetVTimerOffset(id)
		if err != nil {
			done1 <- err
			return
		}
		var okBefore, okSample, okAfter bool
		v1Before, okBefore = probeVM.guestCycles()
		_, v1Guest, _, okSample = probe.sampleGuestCNTVCT()
		v1After, okAfter = probeVM.guestCycles()
		if !okBefore || !okSample || !okAfter {
			done1 <- fmt.Errorf("vCPU 1 counter sampling failed: okBefore=%v okSample=%v okAfter=%v", okBefore, okSample, okAfter)
			return
		}
		done1 <- nil
	}()
	if err := <-done1; err != nil {
		t.Fatalf("vCPU 1 setup: %v", err)
	}
	if !probeVM.supportsHostVDSO() {
		t.Fatalf("verifyProbe disabled VDSO on real vCPU 1: %q", probeVM.counterCalibReason())
	}
	if v1Off != customVOff {
		t.Fatalf("vCPU 1 vtimer_offset after verifyProbe = %d, want %d", v1Off, customVOff)
	}
	const slack = 24_000
	if int64(v1Guest) < v1Before-slack || int64(v1Guest) > v1After+slack {
		t.Fatalf("vCPU 1 guest CNTVCT_EL0=%d outside GuestCycles [%d, %d]", v1Guest, v1Before, v1After)
	}
}

func TestRealHVFSimulatedHostSleepGapAndLiveWake(t *testing.T) {
	plat := newTestPlatform(t)
	// Model Issue #355: host CNTVCT_EL0 is 5 days ahead of mach_absolute_time,
	// then jumps another 3 hours while the VM is running.
	const (
		fiveDaysTicks   uint64 = 5 * 24 * 3600 * 24_000_000
		threeHoursTicks uint64 = 3 * 3600 * 24_000_000
	)
	var sleepTicks atomic.Uint64
	sleepTicks.Store(fiveDaysTicks)

	origHostFn := plat.vm.hostCounterFn
	origState := plat.vm.counterState.Load()
	origCheckGen := plat.vm.counterCheckGen.Load()
	t.Cleanup(func() {
		plat.vm.hostCounterFn = origHostFn
		plat.vm.counterState.Store(origState)
		plat.vm.counterCheckGen.Store(origCheckGen)
	})

	plat.vm.hostCounterFn = func() uint64 {
		return readMachAbsoluteTime() + sleepTicks.Load()
	}
	plat.vm.calibrateCounter()

	if !plat.SupportsHostVDSO() {
		t.Fatalf("SupportsHostVDSO() = false under 5-day sleep gap (reason=%q)", plat.vm.counterCalibReason())
	}
	off1, gen1, ok1 := plat.GuestCounterState()
	if !ok1 || gen1 != 1 {
		t.Fatalf("GuestCounterState() = (%d, %d, %v), want gen=1 ok=true", off1, gen1, ok1)
	}
	const tol = 24_000 // 1 ms.
	if diff := absDiffInt64(off1, -int64(fiveDaysTicks)); diff > tol {
		t.Fatalf("offset = %d, want near %d (diff=%d)", off1, -int64(fiveDaysTicks), diff)
	}

	// Execute real guest EL0 MRS CNTVCT_EL0 and verify GuestCycles matches it
	// (NOT host CNTVCT_EL0 which is 5 days ahead).
	g := newGuest(t, plat,
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 2)),
		hvcommon.SVC0,
	)
	before, okB := plat.GuestCycles()
	sig, _, err := g.ctx.Switch(nil, g.mm, g.ac, -1)
	after, okA := plat.GuestCycles()
	if err != nil || sig != nil || !okB || !okA {
		t.Fatalf("initial guest probe failed: sig=%v err=%v ok=(%v,%v)", sig, err, okB, okA)
	}
	guestCnt := g.ac.StateData().Regs.Regs[0]
	if int64(guestCnt) < before-tol || int64(guestCnt) > after+tol {
		t.Fatalf("guest EL0 CNTVCT_EL0=%d outside GuestCycles [%d, %d]", guestCnt, before, after)
	}

	// Simulate live host sleep (+3 hours jump on host CNTVCT_EL0 while
	// mach_absolute_time and guest CNTVCT_EL0 pause together).
	sleepTicks.Add(threeHoursTicks)

	// Even BEFORE CheckCounterDrift runs, GuestCycles must NOT jump +3 hours.
	beforeWake, okBW := plat.GuestCycles()
	g.ac.StateData().Regs.Pc = uint64(guestCodeAddr)
	sig, _, err = g.ctx.Switch(nil, g.mm, g.ac, -1)
	afterWake, okAW := plat.GuestCycles()
	if err != nil || sig != nil || !okBW || !okAW {
		t.Fatalf("post-sleep guest probe failed: sig=%v err=%v", sig, err)
	}
	guestWake := g.ac.StateData().Regs.Regs[0]
	if int64(guestWake) < beforeWake-tol || int64(guestWake) > afterWake+tol {
		t.Fatalf("pre-CheckCounterDrift GuestCycles [%d, %d] diverged from real guest CNTVCT_EL0=%d",
			beforeWake, afterWake, guestWake)
	}

	// CheckCounterDrift refreshes cached offset without bumping gen and
	// increments counterCheckGen so every live worker checks its vtimer_offset
	// before entering EL0.
	plat.CheckCounterDrift()
	off2, gen2, ok2 := plat.GuestCounterState()
	if !ok2 || gen2 != gen1 {
		t.Fatalf("post-wake GuestCounterState = (%d, %d, %v), want gen=%d ok=true", off2, gen2, ok2, gen1)
	}
	wantOff2 := -int64(fiveDaysTicks + threeHoursTicks)
	if diff := absDiffInt64(off2, wantOff2); diff > tol {
		t.Fatalf("post-wake offset = %d, want near %d (diff=%d)", off2, wantOff2, diff)
	}
	wantCheckGen := origCheckGen + 1
	if got := plat.vm.counterCheckGen.Load(); got != wantCheckGen {
		t.Fatalf("counterCheckGen = %d after host sleep shift, want %d", got, wantCheckGen)
	}

	// Run two concurrent guests so multiple workers execute prepareEntry and
	// verify their own vtimer_offset against counterCheckGen without clearing it.
	g2 := newGuest(t, plat,
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 2)),
		hvcommon.SVC0,
	)
	g.ac.StateData().Regs.Pc = uint64(guestCodeAddr)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for _, cur := range []*guest{g, g2} {
		wg.Add(1)
		go func(cur *guest) {
			defer wg.Done()
			if sig, _, err := cur.ctx.Switch(nil, cur.mm, cur.ac, -1); err != nil || sig != nil {
				errCh <- fmt.Errorf("post-wake verification Switch: sig=%v err=%v", sig, err)
			}
		}(cur)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := plat.vm.counterCheckGen.Load(); got != wantCheckGen {
		t.Fatalf("counterCheckGen changed to %d after worker verification, want %d", got, wantCheckGen)
	}
	if !plat.SupportsHostVDSO() {
		t.Fatalf("SupportsHostVDSO() became false after valid post-wake check (reason=%q)", plat.vm.counterCalibReason())
	}

	// Verify on a real vCPU that a mutated vtimer_offset after wake fails
	// closed when checkCounterAfterWake runs for the new counterCheckGen.
	probeVM := &vmState{kernel: plat.vm.kernel}
	probeVM.counterState.Store(&counterDomainState{
		vtimerOffset: 0,
		gen:          1,
		ok:           true,
		reason:       "ok",
	})
	probeVM.counterCheckGen.Store(1)
	wakeErr := make(chan error, 1)
	var checkedGen uint64
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		id, exit, err := hvVCPUCreate()
		if err != nil {
			wakeErr <- err
			return
		}
		defer func() { _ = hvVCPUDestroy(id) }()
		const shiftedVOff uint64 = 50_000_000
		if err := hvSetVTimerOffset(id, shiftedVOff); err != nil {
			wakeErr <- err
			return
		}
		w := &vcpuWorker{vm: probeVM, id: id, exit: exit}
		w.checkCounterAfterWake(probeVM.counterCheckGen.Load())
		checkedGen = w.checkedCounterGen
		wakeErr <- nil
	}()
	if err := <-wakeErr; err != nil {
		t.Fatalf("real vCPU wake-drift check setup: %v", err)
	}
	if checkedGen != 1 {
		t.Fatalf("checkedCounterGen = %d, want 1", checkedGen)
	}
	if probeVM.supportsHostVDSO() {
		t.Fatal("supportsHostVDSO remained true after real vCPU vtimer_offset shifted on wake")
	}
	_, disabledGen, disabledOK := probeVM.guestCounterState()
	if disabledOK || disabledGen != 2 {
		t.Fatalf("guestCounterState after wake drift = (_, %d, %v), want gen=2 ok=false", disabledGen, disabledOK)
	}
}

func TestHVFCounterCalibrationFailsClosed(t *testing.T) {
	newFakeVM := func(mach *atomic.Uint64, host *atomic.Uint64) *vmState {
		return &vmState{
			machAbsFn:     func() uint64 { return mach.Add(1) },
			hostCounterFn: func() uint64 { return host.Add(1) },
			calibWaitFn:   func() { mach.Add(48_000); host.Add(48_000) },
		}
	}

	t.Run("get_vtimer_offset_error", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(1_000_000)
		host.Store(1_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{getErr: errors.New("unsupported")})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO = true on getVTimerOffset error, want false")
		}
	})

	t.Run("scaled_frequency", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(1_000_000)
		host.Store(1_000_000)
		vm := newFakeVM(&mach, &host)
		base := mach.Load()
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				// Guest advances at 0.90x mach_absolute_time rate.
				return m, base + (m-base)*9/10, 10, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO = true on 0.90x scaled guest counter, want false")
		}
	})

	t.Run("formula_mismatch", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(10_000_000)
		host.Store(10_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				// Same 1:1 rate, but shifted by 100,000 ticks vs vtimer_offset=0.
				return m, m - 100_000, 10, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO = true on guest != mach_absolute_time - vtimerOffset, want false")
		}
	})

	t.Run("noisy_bracket", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(10_000_000)
		host.Store(10_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				// 10% bracket noise (4,800 ticks over 48,000-tick span).
				return m, m, 4_800, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO = true on 10% bracket noise, want false")
		}
	})

	t.Run("near_int64_wrap", func(t *testing.T) {
		var mach, host atomic.Uint64
		nearWrap := uint64(math.MaxInt64 - 1000)
		mach.Store(nearWrap)
		host.Store(nearWrap)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m, 10, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO = true near int64 wrap, want false")
		}
	})

	t.Run("worker_offset_align_failure_disables_vdso", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(10_000_000)
		host.Store(20_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m, 10, true
			},
		})
		if !vm.supportsHostVDSO() {
			t.Fatalf("baseline calibration failed: %q", vm.counterCalibReason())
		}
		vm.verifyProbe(&fakeCounterProbe{
			voff:   5000,
			setErr: errors.New("denied"),
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m - 5000, 10, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO remained true after secondary worker offset align error")
		}
		_, gen, ok := vm.guestCounterState()
		if ok || gen < 2 {
			t.Fatalf("guestCounterState = (_, %d, %v), want gen>=2 ok=false", gen, ok)
		}
	})

	t.Run("worker_counter_divergence_disables_vdso", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(10_000_000)
		host.Store(20_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m, 10, true
			},
		})
		vm.verifyProbe(&fakeCounterProbe{
			voff: 0,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m - 1_000_000, 10, true
			},
		})
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO remained true after secondary worker counter divergence")
		}
	})

	t.Run("guest_cycles_wrap_disables_vdso", func(t *testing.T) {
		var mach, host atomic.Uint64
		mach.Store(10_000_000)
		host.Store(10_000_000)
		vm := newFakeVM(&mach, &host)
		vm.calibrateWithProbe(&fakeCounterProbe{
			voff: 1000,
			sampleFn: func() (uint64, uint64, uint64, bool) {
				m := mach.Add(20)
				return m, m - 1000, 10, true
			},
		})
		if !vm.supportsHostVDSO() {
			t.Fatalf("baseline calibration failed: %q", vm.counterCalibReason())
		}
		// Underflow: mach_absolute_time < vtimerOffset must fail closed.
		mach.Store(500)
		if _, ok := vm.guestCycles(); ok {
			t.Fatal("guestCycles() = ok=true on underflow, want false")
		}
		if vm.supportsHostVDSO() {
			t.Fatal("supportsHostVDSO remained true after guestCycles underflow")
		}
	})

	t.Run("nil_platform_fails_closed", func(t *testing.T) {
		var nilPlat *Platform
		if nilPlat.SupportsHostVDSO() {
			t.Fatal("(*Platform)(nil).SupportsHostVDSO() = true, want false")
		}
		if _, _, ok := nilPlat.GuestCounterState(); ok {
			t.Fatal("(*Platform)(nil).GuestCounterState() ok = true, want false")
		}
		if _, ok := nilPlat.GuestCycles(); ok {
			t.Fatal("(*Platform)(nil).GuestCycles() ok = true, want false")
		}
		nilPlat.CheckCounterDrift()
	})
}
