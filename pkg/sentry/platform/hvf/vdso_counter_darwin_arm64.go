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
	"math"
	"runtime"
	"time"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

const (
	// counterProbeAddr is the TTBR1 virtual address of the 3-instruction EL1
	// guest CNTVCT_EL0 probe inside the kernel vector page.
	counterProbeAddr = kernelVectorVA + vectorCounterProbeOffset

	// counterCalibInterval is the span between startup guest counter probes
	// used to verify a 1:1 rate between guest CNTVCT_EL0 and mach_absolute_time.
	counterCalibInterval = 2 * time.Millisecond

	// counterCalibAttempts is the number of clean probe samples per bracket.
	counterCalibAttempts = 5

	// counterCalibMaxRuns bounds total hv_vcpu_run attempts per bracket so
	// transient SIGURG unknown exits cannot spin forever.
	counterCalibMaxRuns = 16

	// counterCalibMaxBracketDiv rejects startup brackets wider than 1/20 of
	// the calibration span (100 us over 2 ms).
	counterCalibMaxBracketDiv = 20

	// counterMaxSkewDiv bounds guest vs mach_absolute_time rate skew beyond
	// half-bracket measurement error to 0.1%.
	counterMaxSkewDiv = 1000

	// counterFormulaSlack bounds residual quantization between mach_absolute_time
	// midpoint and guest CNTVCT_EL0 + vtimer_offset (~10 us at 24 MHz).
	counterFormulaSlack = 256

	// counterDriftMinCycles floors the 50 us host-sleep drift trigger.
	counterDriftMinCycles = 1_000

	// counterSignedHeadroom keeps guest CNTVCT_EL0 well below math.MaxInt64 so
	// signed int64 deltas in gVisor's ARM64 VDSO never wrap.
	counterSignedHeadroom = 1 << 50
)

// counterDomainState is an immutable snapshot published atomically on vmState
// so concurrent VDSO readers never observe torn calibration state.
type counterDomainState struct {
	// vtimerOffset is the Hypervisor.framework VTimer offset verified across
	// vCPUs: guest CNTVCT_EL0 = mach_absolute_time() - vtimerOffset.
	vtimerOffset uint64

	// offset is the live additive offset (guest CNTVCT_EL0 - host CNTVCT_EL0)
	// reported by GuestCounterState.
	offset int64

	// sleepDelta tracks (host CNTVCT_EL0 - mach_absolute_time) so host sleep
	// wake transitions trigger a one-shot vtimerOffset verification on a vCPU.
	sleepDelta int64

	driftCycles uint64
	gen         uint64
	ok          bool
	reason      string
}

type counterProbe interface {
	getVTimerOffset() (uint64, error)
	setVTimerOffset(uint64) error
	sampleGuestCNTVCT() (machMid, guest, bracket uint64, ok bool)
}

type hvCounterProbe struct {
	vm   *vmState
	id   uint64
	exit *hvVCPUExit
}

func (p hvCounterProbe) getVTimerOffset() (uint64, error) {
	return hvGetVTimerOffset(p.id)
}

func (p hvCounterProbe) setVTimerOffset(off uint64) error {
	return hvSetVTimerOffset(p.id, off)
}

func (p hvCounterProbe) sampleGuestCNTVCT() (machMid, guest, bracket uint64, ok bool) {
	bestBracket := uint64(math.MaxUint64)
	samples := 0
	for range counterCalibMaxRuns {
		if samples >= counterCalibAttempts {
			break
		}
		if err := hvSetReg(p.id, hvRegCPSR, hvcommon.PstateEL1h); err != nil {
			return 0, 0, 0, false
		}
		if err := hvSetReg(p.id, hvRegPC, counterProbeAddr); err != nil {
			return 0, 0, 0, false
		}
		m0 := p.vm.readMachAbs()
		err := hvVCPURun(p.id)
		m1 := p.vm.readMachAbs()
		if err != nil {
			return 0, 0, 0, false
		}
		if p.exit.reason == hvExitReasonUnknown {
			// Go async preemption (SIGURG) interrupted hv_vcpu_run; retry.
			continue
		}
		if p.exit.reason != hvExitReasonException || hvcommon.ESREC(p.exit.syndrome) != hvcommon.ECHVC64 {
			return 0, 0, 0, false
		}
		g, err := hvGetReg(p.id, hvRegX0)
		if err != nil {
			return 0, 0, 0, false
		}
		samples++
		if m1 < m0 {
			continue
		}
		br := m1 - m0
		if !ok || br < bestBracket {
			bestBracket = br
			machMid = m0 + br/2
			guest = g
			bracket = br
			ok = true
		}
	}
	return machMid, guest, bracket, ok
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}

func absDiffUint64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

func guestCounterInSafeSignedRange(guest uint64) bool {
	return guest < uint64(math.MaxInt64-counterSignedHeadroom)
}

func (v *vmState) readMachAbs() uint64 {
	if v.machAbsFn != nil {
		return v.machAbsFn()
	}
	return readMachAbsoluteTime()
}

func (v *vmState) readHostCounter() uint64 {
	if v.hostCounterFn != nil {
		return v.hostCounterFn()
	}
	return readHostVirtualCounter()
}

func (v *vmState) sampleHostAndMachAbs() (hostMid, machAbs, bracket uint64, ok bool) {
	bestBracket := uint64(math.MaxUint64)
	for range counterCalibAttempts {
		h0 := v.readHostCounter()
		ma := v.readMachAbs()
		h1 := v.readHostCounter()
		if h1 < h0 {
			continue
		}
		br := h1 - h0
		if !ok || br < bestBracket {
			bestBracket = br
			hostMid = h0 + br/2
			machAbs = ma
			bracket = br
			ok = true
		}
	}
	return hostMid, machAbs, bracket, ok
}

func (v *vmState) setCounterCalibrationFailed(reason string) {
	v.counterUpdateMu.Lock()
	v.counterState.Store(&counterDomainState{
		ok:     false,
		reason: reason,
	})
	v.counterUpdateMu.Unlock()
}

func (v *vmState) disableCounterVDSO(reason string) {
	v.counterUpdateMu.Lock()
	defer v.counterUpdateMu.Unlock()
	prev := v.counterState.Load()
	nextGen := uint64(1)
	if prev != nil {
		if !prev.ok {
			return
		}
		nextGen = prev.gen + 1
	}
	v.counterState.Store(&counterDomainState{
		gen:    nextGen,
		ok:     false,
		reason: reason,
	})
}

func (v *vmState) counterCalibReason() string {
	st := v.counterState.Load()
	if st == nil {
		return "not calibrated"
	}
	return st.reason
}

// configureProbeVCPU loads the minimal EL1 translation and counter registers
// needed to execute the TTBR1 counter probe routine at counterProbeAddr.
func (v *vmState) configureProbeVCPU(id uint64) error {
	mmfr0, err := hvGetSysReg(id, hvSysRegIDAA64MMFR0)
	if err != nil {
		return err
	}
	ips := min(mmfr0&0xf, 5)
	for _, s := range []struct {
		reg uint32
		val uint64
	}{
		{hvSysRegMAIR, hvcommon.MAIRNormalWB},
		{hvSysRegTCR, hvcommon.TCR(ips)},
		{hvSysRegTTBR1, v.kernel.ttbr1()},
		{hvSysRegCNTKCTL, hvcommon.CNTKCTLEL0},
		{hvSysRegCNTVCTL, cntvCtlMasked},
		{hvSysRegVBAR, kernelVectorVA},
		{hvSysRegSCTLR, sctlrEL1},
	} {
		if err := hvSetSysReg(id, s.reg, s.val); err != nil {
			return err
		}
	}
	return nil
}

// calibrateCounter verifies the guest CNTVCT_EL0 domain against
// mach_absolute_time on a temporary vCPU during VM bring-up, then destroys the
// temporary vCPU so the worker pool starts cleanly with zero live workers.
func (v *vmState) calibrateCounter() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		id, exit, err := hvVCPUCreate()
		if err != nil {
			v.setCounterCalibrationFailed("create calibration vCPU failed")
			return
		}
		defer func() {
			if err := hvVCPUDestroy(id); err != nil {
				log.Warningf("hvf: destroy calibration vCPU %d: %v", id, err)
			}
		}()

		if err := v.configureProbeVCPU(id); err != nil {
			v.setCounterCalibrationFailed("configure calibration vCPU failed")
			return
		}
		v.calibrateWithProbe(hvCounterProbe{vm: v, id: id, exit: exit})
	}()
	<-done
}

// calibrateWithProbe measures guest CNTVCT_EL0 twice across counterCalibInterval
// and verifies both the Hypervisor.framework formula
// (guest CNTVCT_EL0 == mach_absolute_time - vtimer_offset) and a 1:1 counter
// rate. Any mismatch, rate skew, noisy bracket, or unsafe range fails closed.
func (v *vmState) calibrateWithProbe(probe counterProbe) {
	voff, err := probe.getVTimerOffset()
	if err != nil {
		v.setCounterCalibrationFailed("read vtimer offset failed")
		return
	}
	m1, g1, br1, ok := probe.sampleGuestCNTVCT()
	if !ok {
		v.setCounterCalibrationFailed("initial guest counter probe failed")
		return
	}
	if v.calibWaitFn != nil {
		v.calibWaitFn()
	} else {
		time.Sleep(counterCalibInterval)
	}
	m2, g2, br2, ok := probe.sampleGuestCNTVCT()
	if !ok {
		v.setCounterCalibrationFailed("second guest counter probe failed")
		return
	}
	if m2 <= m1 || g2 <= g1 {
		v.setCounterCalibrationFailed("non-monotonic counter during calibration")
		return
	}
	if m1 < voff || m2 < voff || !guestCounterInSafeSignedRange(g2) {
		v.setCounterCalibrationFailed("guest counter outside safe signed range")
		return
	}
	dMach := m2 - m1
	if dMach < 1000 {
		v.setCounterCalibrationFailed("insufficient mach_absolute_time delta")
		return
	}
	if br1 >= dMach/counterCalibMaxBracketDiv || br2 >= dMach/counterCalibMaxBracketDiv {
		v.setCounterCalibrationFailed("hypervisor bracket noise exceeded calibration limit")
		return
	}

	dGuest := g2 - g1
	maxSkew := dMach/counterMaxSkewDiv + br1/2 + br2/2 + 2
	if absDiffUint64(dGuest, dMach) > maxSkew {
		v.setCounterCalibrationFailed("guest counter rate skew exceeded tolerance")
		return
	}

	expect1 := m1 - voff
	expect2 := m2 - voff
	if absDiffUint64(g1, expect1) > br1/2+counterFormulaSlack ||
		absDiffUint64(g2, expect2) > br2/2+counterFormulaSlack {
		v.setCounterCalibrationFailed("guest CNTVCT_EL0 disagreed with mach_absolute_time minus vtimer_offset")
		return
	}

	hostMid, ma, _, sampled := v.sampleHostAndMachAbs()
	if !sampled || ma < voff || !guestCounterInSafeSignedRange(ma-voff) {
		v.setCounterCalibrationFailed("sample host counter vs mach_absolute_time failed")
		return
	}

	freq := readCounterFreq()
	if freq == 0 {
		freq = 24_000_000
	}
	driftCycles := max(freq/20_000, counterDriftMinCycles)

	v.counterUpdateMu.Lock()
	v.counterState.Store(&counterDomainState{
		vtimerOffset: voff,
		offset:       int64((ma - voff) - hostMid),
		sleepDelta:   int64(hostMid - ma),
		driftCycles:  driftCycles,
		gen:          1,
		ok:           true,
		reason:       "ok",
	})
	v.counterUpdateMu.Unlock()
}

// verifyWorkerCounter checks on a newly created worker's locked OS thread that
// its vCPU shares the calibrated vtimer_offset and real guest CNTVCT_EL0 epoch.
// If another offset is present, it attempts to align vtimer_offset explicitly
// and fails closed if alignment or the real probe disagrees.
func (w *vcpuWorker) verifyCounter() {
	if w.vm == nil {
		return
	}
	gen := w.vm.counterCheckGen.Load()
	w.vm.verifyProbe(hvCounterProbe{vm: w.vm, id: w.id, exit: w.exit})
	w.checkedCounterGen = gen
}

func (v *vmState) verifyProbe(probe counterProbe) {
	st := v.counterState.Load()
	if st == nil || !st.ok {
		return
	}
	voff, err := probe.getVTimerOffset()
	if err != nil {
		v.disableCounterVDSO("read worker vtimer offset failed")
		return
	}
	if voff != st.vtimerOffset {
		if err := probe.setVTimerOffset(st.vtimerOffset); err != nil {
			v.disableCounterVDSO("align worker vtimer offset failed")
			return
		}
		voff2, err := probe.getVTimerOffset()
		if err != nil || voff2 != st.vtimerOffset {
			v.disableCounterVDSO("worker vtimer offset mismatch after alignment")
			return
		}
	}
	m, g, br, ok := probe.sampleGuestCNTVCT()
	if !ok {
		v.disableCounterVDSO("worker guest counter probe failed")
		return
	}
	if m < st.vtimerOffset || !guestCounterInSafeSignedRange(g) {
		v.disableCounterVDSO("worker guest counter outside safe signed range")
		return
	}
	expect := m - st.vtimerOffset
	if absDiffUint64(g, expect) > st.driftCycles*2+br/2+counterFormulaSlack {
		v.disableCounterVDSO("worker guest CNTVCT_EL0 diverged from calibrated epoch")
	}
}

// checkCounterAfterWake runs on each worker thread after a host-sleep shift to
// confirm Hypervisor.framework preserved its vtimer_offset across wake. It
// reads only the vCPU metadata register so it never calls hv_vcpu_run outside
// runLoop or races with hv_vcpus_exit cancellations.
func (w *vcpuWorker) checkCounterAfterWake(gen uint64) {
	if w.vm == nil {
		return
	}
	w.checkedCounterGen = gen
	st := w.vm.counterState.Load()
	if st == nil || !st.ok {
		return
	}
	voff, err := hvGetVTimerOffset(w.id)
	if err != nil || voff != st.vtimerOffset {
		w.vm.disableCounterVDSO("vCPU vtimer offset changed after host sleep")
	}
}

func (v *vmState) supportsHostVDSO() bool {
	if v == nil {
		return false
	}
	st := v.counterState.Load()
	return st != nil && st.ok
}

func (v *vmState) guestCounterState() (offset int64, gen uint64, ok bool) {
	if v == nil {
		return 0, 0, false
	}
	st := v.counterState.Load()
	if st == nil || !st.ok {
		if st != nil {
			return 0, st.gen, false
		}
		return 0, 0, false
	}
	return st.offset, st.gen, true
}

func (v *vmState) guestCycles() (int64, bool) {
	if v == nil {
		return 0, false
	}
	st := v.counterState.Load()
	if st == nil || !st.ok {
		return 0, false
	}
	ma := v.readMachAbs()
	if ma < st.vtimerOffset {
		v.disableCounterVDSO("mach_absolute_time fell below vtimer_offset")
		return 0, false
	}
	guest := ma - st.vtimerOffset
	if !guestCounterInSafeSignedRange(guest) {
		v.disableCounterVDSO("guest counter exceeded safe signed range")
		return 0, false
	}
	return int64(guest), true
}

func (v *vmState) checkCounterDrift() {
	if v == nil {
		return
	}
	st := v.counterState.Load()
	if st == nil || !st.ok {
		return
	}
	hostMid, ma, br, ok := v.sampleHostAndMachAbs()
	if !ok {
		return
	}
	if ma < st.vtimerOffset || !guestCounterInSafeSignedRange(ma-st.vtimerOffset) {
		v.disableCounterVDSO("guest counter exceeded safe signed range")
		return
	}
	if br > st.driftCycles {
		return
	}
	sleepDelta := int64(hostMid - ma)
	if absDiffInt64(sleepDelta, st.sleepDelta) <= st.driftCycles+br {
		return
	}
	// Host sleep shifted host CNTVCT_EL0 relative to mach_absolute_time.
	// Refresh cached offset without bumping gen because GuestCycles reads
	// mach_absolute_time - vtimerOffset directly and stays continuous; bump
	// counterCheckGen so every live worker verifies its vtimer_offset before
	// entering EL0.
	v.counterUpdateMu.Lock()
	cur := v.counterState.Load()
	if cur != nil && cur.ok && absDiffInt64(sleepDelta, cur.sleepDelta) > cur.driftCycles+br {
		updated := *cur
		updated.offset = int64((ma - cur.vtimerOffset) - hostMid)
		updated.sleepDelta = sleepDelta
		v.counterState.Store(&updated)
		v.counterCheckGen.Add(1)
	}
	v.counterUpdateMu.Unlock()
}

// guestCounterValue returns the guest virtual counter epoch for trapped EL0
// CNTPCT_EL0 or CNTVCT_EL0 reads so emulated reads match native CNTVCT_EL0.
func (v *vmState) guestCounterValue() uint64 {
	if v == nil {
		return readMachAbsoluteTime()
	}
	ma := v.readMachAbs()
	if st := v.counterState.Load(); st != nil && st.ok && ma >= st.vtimerOffset {
		return ma - st.vtimerOffset
	}
	return ma
}
