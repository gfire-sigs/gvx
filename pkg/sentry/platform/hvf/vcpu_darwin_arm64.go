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

package hvf

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// Design notes for the vCPU state that this backend does not virtualize.
//
// ASIDs: every user translation uses ASID 0, and a vCPU flushes its TLB through
// the stub when the address space or its generation changes. Apple M1 cores
// implement 8-bit ASIDs (ID_AA64MMFR0_EL1.ASIDBits is 0), so 255 live address
// spaces would exhaust them and force a global flush protocol. Later cores may
// report 16-bit ASIDs; EL0 receives the Linux safe value (hvcommon.IDAA64MMFR0SafeVal). TTBR1 already
// removes the walk-cache hazard that motivated ASIDs, and the generation check
// already removes the per-return TLBI, so ASIDs would add cost without a gain.
//
// Pointer authentication: SCTLR_EL1 leaves EnIA, EnIB, EnDA and EnDB clear, so
// PAC instructions are no-ops that never fault. AT_HWCAP comes from
// cpuid.AllowedHWCap1, which excludes HWCAP_PACA and HWCAP_PACG, and the
// emulated ID registers hide APA, API, GPA and GPI. SPEC 3.4 allows this mask in
// place of key preservation. The APxKey registers keep the framework reset
// value on every vCPU, so no key can differ between Contexts.
//
// Debug registers: arch.Context64 has no field for DBGBVR, DBGBCR, DBGWVR or
// DBGWCR, the Sentry ptrace implementation exposes no hardware breakpoints, and
// EL0 cannot access the registers. No cold path needs to synchronize them.
//
// TPIDRRO_EL0: EL0 only reads it and the Sentry has no setter, so it stays
// zero, which is the Linux value for 64-bit tasks.

// syncState names the translation state a vCPU last flushed for.
type syncState struct {
	pt  uint64 // stage1Tables.id; zero means unknown.
	tlb uint64
}

// entryState names the translation and I-cache state the current reload entry
// asked the stub to establish.
type entryState struct {
	pt         uint64
	tlb        uint64
	ic         uint64
	flushedTLB bool
	flushedIC  bool
}

type runResumeKind uint8

const (
	// resumeFromReload means the vCPU is parked at reloadAddr (initial Switch
	// entry, HVC exit from EL1 stub, or needsReset == true). The next loop
	// iteration must call prepareEntry and beginRun before hvVCPURun.
	resumeFromReload runResumeKind = iota
	// resumeMidFlight means the vCPU stopped mid-flight (at EL0 or inside the
	// reload stub) with no pending interrupt or table invalidation. Resume
	// hvVCPURun without modifying CommPage or w.entry, while still checking
	// tlbGen/dead via beginRun.
	resumeMidFlight
	// resumeFinishSpill means the vCPU stopped inside the EL1 spill routine
	// before HVC #0. Resume hvVCPURun directly so it finishes spilling guest
	// registers into CommPage without modifying CommPage or w.entry.
	resumeFinishSpill
)

// archWorker is the ARM64 state that only the worker thread touches.
type archWorker struct {
	// needsReset means the vCPU does not wait at the reload stub, so the next
	// entry must reset PC and PSTATE first.
	needsReset bool
	// synced is the flush state that a completed guest run confirmed. entry is
	// the state the current reload entry asks the stub to establish.
	synced syncState
	entry  entryState
	// resume records how the next iteration of runLoop should re-enter hvVCPURun.
	resume runResumeKind
	ids    hvcommon.IDRegisters
	// epoch is the use of the VM that the vCPU last served. See vmState.epoch.
	epoch uint64
	// unknownExits counts consecutive hvExitReasonUnknown exits.
	unknownExits int
	// icFlushCount tracks completed IC IALLUIS flushes issued by this worker.
	icFlushCount atomic.Uint64
	// tlbFlushCount tracks completed TTBR0/TLBI flushes issued by this worker.
	tlbFlushCount atomic.Uint64
	// checkedCounterGen is the highest vm.counterCheckGen verified on this vCPU.
	checkedCounterGen uint64
}

// reloadAddr is the address of the stub reload routine in the guest.
const reloadAddr = kernelVectorVA + vectorReloadOffset

// initVCPU creates the vCPU on the calling thread and loads the EL1 state that
// never changes between runs.
func (w *vcpuWorker) initVCPU() error {
	id, exit, err := hvVCPUCreate()
	if err != nil {
		return err
	}
	w.id, w.exit = id, exit
	if err := w.configure(); err != nil {
		w.destroyed.Store(true)
		return errors.Join(err, hvVCPUDestroy(id))
	}
	w.verifyCounter()
	return nil
}

func (w *vcpuWorker) configure() error {
	mmfr0, err := hvGetSysReg(w.id, hvSysRegIDAA64MMFR0)
	if err != nil {
		return err
	}
	// PARange (bits 3:0) bounds the output size. Values above 5 name sizes
	// the descriptors of this backend do not use.
	ips := min(mmfr0&0xf, 5)

	for _, s := range []struct {
		reg uint32
		val uint64
	}{
		// Every guest reads the same MIDR_EL1, whatever core the host has.
		// /proc/cpuinfo lists the fields of hvcommon.HVFMIDREL1.
		{hvSysRegMIDR, hvcommon.HVFMIDREL1},
		{hvSysRegMAIR, hvcommon.MAIRNormalWB},
		{hvSysRegTCR, hvcommon.TCR(ips)},
		{hvSysRegTTBR1, w.vm.kernel.ttbr1()},
		{hvSysRegCPACR, hvcommon.CPACRNoTrap},
		{hvSysRegCNTKCTL, hvcommon.CNTKCTLEL0},
		{hvSysRegCNTVCTL, cntvCtlMasked},
		{hvSysRegVBAR, kernelVectorVA},
		{hvSysRegSPEL1, w.comm.va},
		{hvSysRegTPIDRRO, 0},
		{hvSysRegSCTLR, sctlrEL1},
	} {
		if err := hvSetSysReg(w.id, s.reg, s.val); err != nil {
			return err
		}
	}
	if err := w.readIDRegisters(); err != nil {
		return err
	}
	w.ids.Counter = w.vm.guestCounterValue
	w.needsReset = true
	return nil
}

// readIDRegisters caches the ID registers of the vCPU that
// hvcommon.IDRegisters exposes through its EL0 allowlist masks. The framework
// can hide a host feature in them, so they are not the host registers.
// Platform.GuestFeatureSet limits AT_HWCAP to the features that they report.
func (w *vcpuWorker) readIDRegisters() error {
	for _, f := range []struct {
		reg uint32
		dst *uint64
	}{
		{hvSysRegMIDR, &w.ids.MIDR},
		{hvSysRegIDAA64PFR0, &w.ids.PFR0},
		{hvSysRegIDAA64ISAR0, &w.ids.ISAR0},
		{hvSysRegIDAA64ISAR1, &w.ids.ISAR1},
		{hvSysRegIDAA64MMFR2, &w.ids.MMFR2},
	} {
		v, err := hvGetSysReg(w.id, f.reg)
		if err != nil {
			return err
		}
		*f.dst = v
	}
	return nil
}

// invalidateState forgets everything the host believes about the vCPU. The
// next entry rebuilds PC, PSTATE, TTBR0 and the flush state.
func (w *vcpuWorker) invalidateState() {
	w.needsReset = true
	w.synced = syncState{}
}

// loadContext copies the Sentry thread state into the CommPage. Every Switch
// loads all registers: ac stays the single source of truth.
func (w *vcpuWorker) loadContext(comm *CommPage, ac *arch.Context64) error {
	fp := *ac.FloatingPointData()
	if len(fp) < arch.FPSIMDBodySize {
		return fmt.Errorf("hvf: floating point state has %d bytes, want %d", len(fp), arch.FPSIMDBodySize)
	}
	r := &ac.StateData().Regs
	comm.Regs = r.Regs
	comm.SP = r.Sp
	comm.PC = r.Pc
	comm.Pstate = r.Pstate & pstateUserMask
	comm.TLS = r.TPIDR_EL0
	copy(vregBytes(comm), fp[arch.FPSIMDOffV:arch.FPSIMDOffV+vregsSize])
	comm.FPSR = uint64(nativeUint32(fp[arch.FPSIMDOffFPSR:]))
	comm.FPCR = uint64(nativeUint32(fp[arch.FPSIMDOffFPCR:]))
	return nil
}

// storeContext copies the CommPage state back into ac.
func (w *vcpuWorker) storeContext(comm *CommPage, ac *arch.Context64) {
	r := &ac.StateData().Regs
	r.Regs = comm.Regs
	r.Sp = comm.SP
	r.Pc = comm.PC
	r.Pstate = comm.Pstate & pstateUserMask
	r.TPIDR_EL0 = comm.TLS
	fp := *ac.FloatingPointData()
	copy(fp[arch.FPSIMDOffV:arch.FPSIMDOffV+vregsSize], vregBytes(comm))
	putNativeUint32(fp[arch.FPSIMDOffFPSR:], uint32(comm.FPSR))
	putNativeUint32(fp[arch.FPSIMDOffFPCR:], uint32(comm.FPCR))
}

// vregsSize is the size of V0 to V31.
const vregsSize = 32 * 16

func vregBytes(comm *CommPage) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&comm.VRegs[0])), vregsSize)
}

// The host is little-endian ARM64, which matches the FP state layout.
func nativeUint32(b []byte) uint32 {
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

func putNativeUint32(b []byte, v uint32) {
	*(*uint32)(unsafe.Pointer(&b[0])) = v
}

// runSwitch executes one Switch request on the worker thread.
func (w *vcpuWorker) runSwitch(r *switchReq) (*linux.SignalInfo, hostarch.AccessType, error) {
	c, as, ac := r.c, r.as, r.ac
	pt := as.pt
	comm := w.comm.view

	// preemptNext reads runner after it sees curPT.
	if w.runner.Load() != c {
		w.runner.Store(c)
	}
	// Publish the table before any test of its state. retire and quiesce scan
	// curPT after they mark the table dead or bump its generation.
	w.curPT.Store(pt)
	defer w.curPT.Store(nil)
	epoch := w.vm.epoch.Load()
	if as.vm != w.vm || as.epoch != epoch {
		return nil, hostarch.NoAccess, errPlatformClosed
	}
	if w.epoch != epoch {
		// The thread kept this vCPU from an earlier use of the VM. cancel logged
		// its error, which does not belong to the guest of this call.
		w.invalidateState()
		w.unknownExits = 0
		w.cancelErr.Store(nil)
		w.epoch = epoch
	}

	if err := w.loadContext(comm, ac); err != nil {
		return nil, hostarch.NoAccess, err
	}
	info, at, err := w.runLoop(c, pt, ac)
	w.storeContext(comm, ac)
	return info, at, err
}

// runLoop enters the guest until an exit needs the Sentry.
//
// The first check consumes an interrupt that is already pending. The vCPU holds
// a complete state at that point. After a later exit that resumes the guest,
// onCancel handles a pending interrupt. Returning straight from the spill
// routine would leave the stub exception in the CommPage. The next entry would
// then replay the HVC against that stale exception.
func (w *vcpuWorker) runLoop(c *Context, pt *stage1Tables, ac *arch.Context64) (*linux.SignalInfo, hostarch.AccessType, error) {
	if c.interrupted.CompareAndSwap(true, false) {
		return nil, hostarch.NoAccess, platform.ErrContextInterrupt
	}
	w.resume = resumeFromReload
	for {
		if w.quit.Load() && w.resume != resumeFinishSpill {
			if w.resume == resumeMidFlight {
				// The registers of this guest are still in the vCPU, and a
				// direct vCPU can serve the next Platform.
				w.invalidateState()
			}
			return nil, hostarch.NoAccess, errPlatformClosed
		}
		switch w.resume {
		case resumeFromReload:
			if err := w.prepareEntry(pt); err != nil {
				return nil, hostarch.NoAccess, err
			}
			if !w.beginRun(pt) {
				continue
			}
		case resumeMidFlight:
			if !w.beginRun(pt) {
				// Table became stale or dead before we re-entered; inspect
				// EL0 vs EL1 state via onCancel without rewriting w.entry.
				done, info, at, err := w.onCancel(c, pt)
				if done || err != nil {
					return info, at, err
				}
				continue
			}
		case resumeFinishSpill:
			// The stub is spilling guest registers into CommPage using TTBR1.
			// Announce inGuest for memoryBarrier without rewriting w.entry or
			// blocking on TTBR0 tlbGen.
			w.inGuest.Swap(true)
		}
		runErr := hvVCPURun(w.id)
		w.exits.Add(1)
		w.inGuest.Store(false)
		if runErr != nil {
			w.invalidateState()
			return nil, hostarch.NoAccess, runErr
		}
		if e := w.cancelErr.Swap(nil); e != nil {
			w.invalidateState()
			return nil, hostarch.NoAccess, fmt.Errorf("hvf: a cancellation of the vCPU failed: %w", *e)
		}
		done, info, at, err := w.dispatchExit(c, pt, ac)
		if done || err != nil {
			// An exit that fails while it leaves the guest live, such as a
			// failed PC advance, must not enter the guest again: the next
			// prepareEntry would reload stale registers from the CommPage.
			return info, at, err
		}
		if w.resume != resumeFinishSpill && c.interrupted.Load() {
			if w.resume == resumeFromReload {
				// Parked at reloadAddr with full guest state in CommPage.
				if w.quit.Load() {
					return nil, hostarch.NoAccess, errPlatformClosed
				}
				if c.interrupted.CompareAndSwap(true, false) {
					return nil, hostarch.NoAccess, platform.ErrContextInterrupt
				}
			} else if done, info, at, err = w.onCancel(c, pt); done || err != nil {
				return info, at, err
			}
		}
	}
}

// prepareEntry readies PC, PSTATE, TTBR0 and the flush flags for one entry.
// Callers invoke prepareEntry only when the vCPU will start at reloadAddr
// (initial entry, HVC stub exit, or w.needsReset == true).
func (w *vcpuWorker) prepareEntry(pt *stage1Tables) error {
	if pt.dead.Load() {
		return errPageTableReleased
	}
	if w.vm != nil {
		if gen := w.vm.counterCheckGen.Load(); w.checkedCounterGen != gen {
			w.checkCounterAfterWake(gen)
		}
	}
	if w.needsReset {
		if err := hvSetReg(w.id, hvRegCPSR, hvcommon.PstateEL1h); err != nil {
			w.invalidateState()
			return err
		}
		if err := hvSetReg(w.id, hvRegPC, reloadAddr); err != nil {
			w.invalidateState()
			return err
		}
		w.needsReset = false
	}
	tlb := pt.tlbGen.Load()
	ic := w.vm.icGen.Load()
	var flags uint64
	flushedTLB := false
	if w.synced.pt != pt.id || w.synced.tlb != tlb {
		w.comm.view.Root = pt.RootIPA()
		flags |= flagFlushTLB
		flushedTLB = true
	}
	flushedIC := false
	if w.vm.icFlushed.Load() < ic {
		flags |= flagFlushICache
		flushedIC = true
	}
	w.comm.view.Flags = flags
	w.entry = entryState{
		pt:         pt.id,
		tlb:        tlb,
		ic:         ic,
		flushedTLB: flushedTLB,
		flushedIC:  flushedIC,
	}
	return nil
}

// beginRun announces the entry to quiesce. It reports false when the table
// changed between prepareEntry and the announcement: the caller prepares
// again, so the flush flags cover the newer generation.
func (w *vcpuWorker) beginRun(pt *stage1Tables) bool {
	w.enterTLB.Store(w.entry.tlb)
	// Swap, not Store: memoryBarrier needs a full barrier before the guest runs.
	w.inGuest.Swap(true)
	if pt.tlbGen.Load() != w.entry.tlb || pt.dead.Load() {
		w.inGuest.Store(false)
		return false
	}
	return true
}

// guestRan records that the guest executed at EL0 after the entry: the stub
// completed the flush it was asked for.
func (w *vcpuWorker) guestRan() {
	w.synced = syncState{pt: w.entry.pt, tlb: w.entry.tlb}
	if w.entry.flushedTLB {
		w.tlbFlushCount.Add(1)
		w.entry.flushedTLB = false
	}
	if w.entry.flushedIC {
		if w.vm != nil {
			w.vm.noteICFlushed(w.entry.ic)
		}
		w.icFlushCount.Add(1)
		w.entry.flushedIC = false
	}
}

// maxUnknownExits bounds the consecutive hvExitReasonUnknown exits that
// dispatchExit resumes. A signal storm resumes within a few entries, so a
// vCPU that keeps failing this way has a real fault.
const maxUnknownExits = 4096

// dispatchExit decodes one hv_vcpu_run exit. It reports done=false when the
// loop must enter the guest again.
func (w *vcpuWorker) dispatchExit(c *Context, pt *stage1Tables, ac *arch.Context64) (done bool, info *linux.SignalInfo, at hostarch.AccessType, err error) {
	if w.exit.reason != hvExitReasonUnknown {
		w.unknownExits = 0
	}
	switch w.exit.reason {
	case hvExitReasonCanceled:
		return w.onCancel(c, pt)
	case hvExitReasonException:
		if hvcommon.ESREC(w.exit.syndrome) == hvcommon.ECHVC64 {
			return w.onStubExit(ac)
		}
		return w.onHypervisorException(pt)
	case hvExitReasonUnknown:
		// WHY: under a collector that runs often (GOGC=1), 5 of 200 runs ended
		// with this reason, and the exit carried no information. With
		// GODEBUG=asyncpreemptoff=1, no run of 200 failed. A host signal that
		// interrupts hv_vcpu_run, such as the SIGURG of Go preemption, is the
		// probable cause. The vCPU keeps its registers across the exit. A real
		// fault repeats on the next entry and then reports its own reason, so a
		// resume loses nothing.
		w.unknownExits++
		if w.unknownExits > maxUnknownExits {
			w.invalidateState()
			return true, nil, hostarch.NoAccess, fmt.Errorf(
				"hvf: %d consecutive vCPU exits with an unknown reason", w.unknownExits)
		}
		return w.onCancel(c, pt)
	default:
		w.invalidateState()
		return true, nil, hostarch.NoAccess, fmt.Errorf(
			"hvf: unexpected vCPU exit reason %d (syndrome=%#x)", w.exit.reason, w.exit.syndrome)
	}
}

// inSpillRoutine reports whether an EL1 program counter lies before the HVC of
// the stub spill routine. The vCPU then holds guest state in hardware registers
// that only the stub can save.
func inSpillRoutine(pc uint64) bool {
	return pc >= kernelVectorVA && pc < reloadAddr
}

// onCancel resumes after a cancellation unless the Sentry needs the vCPU.
func (w *vcpuWorker) onCancel(c *Context, pt *stage1Tables) (bool, *linux.SignalInfo, hostarch.AccessType, error) {
	pending := c.interrupted.Load()
	stale := pt.tlbGen.Load() != w.entry.tlb || pt.dead.Load()
	quit := w.quit.Load()
	if !quit && w.vm != nil {
		if gen := w.vm.counterCheckGen.Load(); w.checkedCounterGen != gen {
			w.checkCounterAfterWake(gen)
		}
	}
	if !pending && !stale && !quit {
		// A stale cancellation or spurious unknown exit. Resume directly where
		// the vCPU stopped without rewriting CommPage or w.entry.
		w.resume = resumeMidFlight
		return false, nil, hostarch.NoAccess, nil
	}
	cpsr, err := hvGetReg(w.id, hvRegCPSR)
	if err != nil {
		w.invalidateState()
		return true, nil, hostarch.NoAccess, err
	}
	if cpsr&pstateModeMask == 0 {
		// The guest runs at EL0: read its registers from the hardware.
		if err := w.captureGuest(); err != nil {
			w.invalidateState()
			return true, nil, hostarch.NoAccess, err
		}
		w.needsReset = true
		w.guestRan()
	} else {
		pc, err := hvGetReg(w.id, hvRegPC)
		if err != nil {
			w.invalidateState()
			return true, nil, hostarch.NoAccess, err
		}
		if inSpillRoutine(pc) {
			// The stub holds the guest state in registers. Let it spill and
			// reach its HVC without rewriting CommPage or w.entry: the stub
			// exit then reports the state in CommPage and preserves the
			// original entry generations.
			w.resume = resumeFinishSpill
			return false, nil, hostarch.NoAccess, nil
		}
		// The reload routine only reads the CommPage, which is complete.
		// Restart it later from its first instruction and leave the guest.
		w.needsReset = true
		w.synced = syncState{}
	}
	w.resume = resumeFromReload
	switch {
	case quit:
		return true, nil, hostarch.NoAccess, errPlatformClosed
	case pending && c.interrupted.CompareAndSwap(true, false):
		return true, nil, hostarch.NoAccess, platform.ErrContextInterrupt
	}
	return false, nil, hostarch.NoAccess, nil
}

// onStubExit decodes an HVC from the EL1 stub. The CommPage holds the guest
// state.
func (w *vcpuWorker) onStubExit(ac *arch.Context64) (bool, *linux.SignalInfo, hostarch.AccessType, error) {
	comm := w.comm.view
	act := decodeStubExit(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC, comm.SP)
	if comm.Vector == vecLowerELSync {
		w.guestRan()
	} else {
		w.synced = syncState{}
	}
	w.resume = resumeFromReload
	if !w.quit.Load() && w.vm != nil {
		if gen := w.vm.counterCheckGen.Load(); w.checkedCounterGen != gen {
			w.checkCounterAfterWake(gen)
		}
	}
	switch act.kind {
	case exitSyscall:
		ac.StateData().OrigR0 = comm.Regs[0]
		return true, nil, hostarch.NoAccess, nil
	case exitSignal:
		return true, act.info, act.at, platform.ErrContextSignal
	case exitWFx:
		// A trapped WFI or WFE returns at once, which the architecture allows
		// as a spurious wake-up. The guest resumes behind the instruction. The
		// yield lets another goroutine run while the guest spins on WFE.
		comm.PC += 4
		runtime.Gosched()
		return false, nil, hostarch.NoAccess, nil
	case exitSysReg:
		iss := hvcommon.DecodeSysRegISS(comm.ESR)
		val, ok := w.ids.EmulateSysRegRead(iss)
		if !ok {
			// Writes and unknown registers raise SIGILL, as Linux does.
			ill := signalAction(linux.SIGILL, sigIllIllOpc, comm.PC, hostarch.NoAccess)
			return true, ill.info, ill.at, platform.ErrContextSignal
		}
		if iss.Rt != 31 {
			comm.Regs[iss.Rt] = val
		}
		comm.PC += 4
		return false, nil, hostarch.NoAccess, nil
	default:
		w.invalidateState()
		return true, nil, hostarch.NoAccess, act.err
	}
}

// onHypervisorException decodes an exception that the framework reports
// directly, without the stub. The guest registers still sit in the hardware.
func (w *vcpuWorker) onHypervisorException(pt *stage1Tables) (bool, *linux.SignalInfo, hostarch.AccessType, error) {
	exit := w.exit
	act := decodeHypervisorExit(exit.syndrome, exit.virtualAddress, exit.physicalAddress)
	cpsr, err := hvGetReg(w.id, hvRegCPSR)
	if err != nil {
		w.invalidateState()
		return true, nil, hostarch.NoAccess, err
	}
	if cpsr&pstateModeMask != 0 {
		// The guest ran EL1 code: only the stub does, and it uses no
		// instruction that traps. The backend is inconsistent.
		w.invalidateState()
		return true, nil, hostarch.NoAccess, fmt.Errorf(
			"hvf: exception in the EL1 stub (syndrome=%#x va=%#x ipa=%#x cpsr=%#x)",
			exit.syndrome, exit.virtualAddress, exit.physicalAddress, cpsr)
	}
	resumeEL0 := func() (bool, *linux.SignalInfo, hostarch.AccessType, error) {
		if err := w.advancePC(); err != nil {
			return true, nil, hostarch.NoAccess, err
		}
		// If a table change or executable mapping arrived concurrently, route
		// the next entry through reloadAddr so the stub runs the required
		// TLB or I-cache flush before returning to EL0.
		needReload := pt.tlbGen.Load() != w.entry.tlb || pt.dead.Load() ||
			(w.vm != nil && w.vm.icFlushed.Load() < w.vm.icGen.Load())
		if needReload {
			if err := w.captureGuest(); err != nil {
				w.invalidateState()
				return true, nil, hostarch.NoAccess, err
			}
			w.needsReset = true
			w.resume = resumeFromReload
			return false, nil, hostarch.NoAccess, nil
		}
		w.resume = resumeMidFlight
		return false, nil, hostarch.NoAccess, nil
	}
	switch act.kind {
	case exitWFx:
		w.guestRan()
		runtime.Gosched()
		return resumeEL0()
	case exitSysReg:
		iss := hvcommon.DecodeSysRegISS(exit.syndrome)
		if val, ok := w.ids.EmulateSysRegRead(iss); ok {
			w.guestRan()
			if iss.Rt != 31 {
				if err := hvSetReg(w.id, hvRegX0+iss.Rt, val); err != nil {
					w.invalidateState()
					return true, nil, hostarch.NoAccess, err
				}
			}
			return resumeEL0()
		}
	}
	// A fault, an unsupported register access, or an unknown exception: report
	// it with the full guest state.
	if err := w.captureGuest(); err != nil {
		w.invalidateState()
		return true, nil, hostarch.NoAccess, err
	}
	w.needsReset = true
	w.guestRan()
	switch act.kind {
	case exitSignal:
		return true, act.info, act.at, platform.ErrContextSignal
	case exitSysReg:
		pc := w.comm.view.PC
		ill := signalAction(linux.SIGILL, sigIllIllOpc, pc, hostarch.NoAccess)
		return true, ill.info, ill.at, platform.ErrContextSignal
	default:
		w.invalidateState()
		return true, nil, hostarch.NoAccess, act.err
	}
}

// advancePC steps the guest over the trapped instruction.
func (w *vcpuWorker) advancePC() error {
	pc, err := hvGetReg(w.id, hvRegPC)
	if err != nil {
		w.invalidateState()
		return err
	}
	if err := hvSetReg(w.id, hvRegPC, pc+4); err != nil {
		w.invalidateState()
		return err
	}
	return nil
}

// captureGuest reads the EL0 register state of the vCPU from the hardware into
// the CommPage. It is the cold path: 31 general registers, SP_EL0, PC, PSTATE,
// TPIDR_EL0, FPCR, FPSR and 32 V registers.
func (w *vcpuWorker) captureGuest() error {
	comm := w.comm.view
	for i := range comm.Regs {
		v, err := hvGetReg(w.id, hvRegX0+uint32(i))
		if err != nil {
			return err
		}
		comm.Regs[i] = v
	}
	sp, err := hvGetSysReg(w.id, hvSysRegSPEL0)
	if err != nil {
		return err
	}
	pc, err := hvGetReg(w.id, hvRegPC)
	if err != nil {
		return err
	}
	cpsr, err := hvGetReg(w.id, hvRegCPSR)
	if err != nil {
		return err
	}
	tls, err := hvGetSysReg(w.id, hvSysRegTPIDREL0)
	if err != nil {
		return err
	}
	fpcr, err := hvGetReg(w.id, hvRegFPCR)
	if err != nil {
		return err
	}
	fpsr, err := hvGetReg(w.id, hvRegFPSR)
	if err != nil {
		return err
	}
	for i := range comm.VRegs {
		v, err := hvGetSimdFPReg(w.id, uint32(i))
		if err != nil {
			return err
		}
		comm.VRegs[i] = v
	}
	comm.SP, comm.PC, comm.Pstate, comm.TLS = sp, pc, cpsr&pstateUserMask, tls
	comm.FPCR, comm.FPSR = fpcr, fpsr
	return nil
}
