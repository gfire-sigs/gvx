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

//go:build arm64

package whpx

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/sentry/arch"
)

// regBatchCap is the capacity of a register batch. The largest batch reads
// the general registers and the user system registers.
const regBatchCap = 48

// archInit sets global state. The arm64 page tables need none.
func archInit() {}

func hostCPUPABits() uint32 { return 0 }

func hostSupportsFSGSBase() bool { return false }

func (*Platform) probeHaltAutoResume(*vcpu) bool { return false }

// hostVectorState is the amd64 XSAVE source. An arm64 partition has no XSAVE
// state, so newPlatform never calls it.
func hostVectorState() (*xsaveLayout, int) { return nil, 0 }

// vpState is what the holder of a virtual processor knows about the guest
// state of the processor.
type vpState struct {
	// valid is true after the first run that completed. A zero vpState forces
	// the park state and a TLB flush.
	valid bool

	// parked is true when the processor waits at a stub exit or at the start
	// of the reload path.
	parked bool

	// exitPC is the program counter that the last stub exit reported.
	exitPC uint64

	// asID and asGen identify the translation state that the processor may hold.
	// pendingIC holds the partition icGen that the in-flight run asked the stub
	// to flush with IC IALLUIS.
	asID      uint64
	asGen     uint64
	pendingIC uint64
}

// rootValue returns the TTBR0_EL1 value of the address space.
func (as *AddressSpace) rootValue() uint64 {
	return as.pt.TTBR0_EL1(false, 0)
}

// archBringUp configures EL1 of a new processor: the MMU, the exception
// vectors and the kernel stack. The processor then waits at the start of the
// reload path.
func (v *vcpu) archBringUp() error {
	p := v.p
	layout := p.kernel.layout
	stubs := p.kernel.a64
	b := v.regs

	// SCTLR_EL1 keeps its reserved-to-one bits, so read it first.
	b.reset()
	b.want(a64RegSctlr)
	if err := p.be.getRegs(v.index, b); err != nil {
		return fmt.Errorf("read SCTLR_EL1: %w", err)
	}
	sctlr := b.u64(0)

	b.reset()
	b.add64(a64RegGicrBase, a64GicRedistBase+uint64(v.index)*a64GicRedistSize)
	b.add64(a64RegMair, a64Mair)
	b.add64(a64RegTcr, a64TCRForBits(p.gpaBits))
	b.add64(a64RegTtbr0, p.kernel.pt.TTBR0_EL1(false, 0))
	b.add64(a64RegTtbr1, p.kernel.pt.TTBR1_EL1(false, 0))
	b.add64(a64RegCpacr, a64CpacrNoTrap)
	b.add64(a64RegCntkctl, a64CntkctlEL0)
	b.add64(a64RegCntvCtl, 2)
	b.add64(a64RegSctlr, sctlr|a64SctlrSet)
	b.add64(a64RegVbar, layout.code()+uint64(stubs.Vectors))
	b.add64(a64RegTpidrro, 0)
	// Secondary processors start suspended until the guest powers them on.
	// Sentry schedules Linux threads directly, so every processor starts active.
	b.add64(a64RegInternalActivity, 0)
	v.addParkRegs(b)
	if err := p.be.setRegs(v.index, b); err != nil {
		return err
	}
	v.st.invalidate()
	return nil
}

// addParkRegs appends the registers that place the processor at the start of
// the reload path at EL1. SP_EL1 holds the CommPage address, which the stub
// uses as its base register.
func (v *vcpu) addParkRegs(b *regBatch) {
	b.add64(a64RegSpEl1, v.commVA)
	b.add64(a64RegPstate, a64PstateKernel)
	b.add64(a64RegPc, v.reloadVA())
}

func (v *vcpu) reloadVA() uint64 {
	return v.p.kernel.layout.code() + uint64(v.p.kernel.a64.Reload)
}

// prepareRun loads the registers of ac into the CommPage and arranges the
// processor so that the next run executes the reload path.
func (c *Context) prepareRun(v *vcpu, as *AddressSpace, ac *arch.Context64) (runResult, bool) {
	state := ac.StateData()
	r := &state.Regs

	if err := c.ensureFP(v, ac); err != nil {
		return runResult{err: err}, true
	}

	comm := v.comm
	comm.Regs = r.Regs
	comm.SP = r.Sp
	comm.PC = r.Pc
	comm.Pstate = r.Pstate & a64PstateUserMask
	comm.TLS = r.TPIDR_EL0
	comm.Root = as.rootValue()

	st := &v.st
	gen := as.gen.Load()
	var cflags uint32
	reloadRoot := rootStale(st, as, gen)
	if reloadRoot {
		cflags |= flagReloadRoot
	}
	icGen := v.p.icGen.Load()
	var pendingIC uint64
	if v.p.icFlushed.Load() < icGen {
		cflags |= flagICacheSync
		pendingIC = icGen
	}
	comm.Flags.Store(cflags)
	comm.ExitReason.Store(uint32(ExitNone))

	b := v.regs
	b.reset()
	switch {
	case !st.valid || !st.parked:
		v.addParkRegs(b)
	case st.exitPC != v.reloadVA():
		// The stub stops with a load from an unbacked GPA, and the memory
		// exit leaves PC at that load. Every stop therefore costs one PC
		// write. WHP consumes HVC #0 without an exit, so no instruction that
		// exits past itself is available.
		b.add64(a64RegPc, v.reloadVA())
	}
	if !st.valid || st.asID != as.id {
		// Point TTBR0_EL1 at the live address space before entering EL1 so
		// speculative walks under TCR_EL1.EPD0 == 0 never follow page tables
		// freed by a previous AddressSpace.Release. Same-AS Unmap bumps keep
		// the live root and flush in Reload.
		b.add64(a64RegTtbr0, as.rootValue())
	}
	if b.n > 0 {
		if err := v.p.be.setRegs(v.index, b); err != nil {
			st.invalidate()
			return runResult{err: fmt.Errorf("whpx: resume virtual processor %d: %w", v.index, err)}, true
		}
	}
	st.valid = true
	st.parked = true
	st.exitPC = v.reloadVA()
	st.asID, st.asGen, st.pendingIC = as.id, gen, pendingIC
	return runResult{}, false
}

// onStubExit reads the CommPage after the stub completed its register spill.
func (c *Context) onStubExit(v *vcpu, ex exitInfo, ac *arch.Context64) (runResult, bool) {
	comm := v.comm
	if reason := ExitReason(comm.ExitReason.Load()); reason != ExitException {
		v.st.invalidate()
		return runResult{err: fmt.Errorf("whpx: virtual processor %d stopped with stub exit reason %d", v.index, reason)}, false
	}
	if gen := v.st.pendingIC; gen != 0 && comm.Vector >= a64SlotLowA64Sync {
		v.st.pendingIC = 0
		v.p.noteICFlushed(gen)
	}
	v.st.parked = true
	v.st.exitPC = ex.pc
	if v.p.counterCheckDue.Load() && v.p.counterCheckDue.Swap(false) {
		v.p.checkVPCounterDrift(v)
	}

	var t trap
	if emulateA64SysReg(comm, &v.ids) {
		t = trap{kind: trapSkip}
	} else {
		var err error
		t, err = classifyA64(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC, comm.SP)
		if err != nil {
			v.st.invalidate()
			return runResult{err: err}, false
		}
	}
	if t.kind == trapSkip {
		// Resume after the instruction, as the KVM platform does for WFI.
		comm.PC += 4
		comm.Flags.Store(0)
		comm.ExitReason.Store(uint32(ExitNone))
		if ex.pc != v.reloadVA() {
			b := v.regs
			b.reset()
			b.add64(a64RegPc, v.reloadVA())
			if err := v.p.be.setRegs(v.index, b); err != nil {
				v.st.invalidate()
				return runResult{err: fmt.Errorf("whpx: resume virtual processor %d: %w", v.index, err)}, false
			}
			v.st.exitPC = v.reloadVA()
		}
		return runResult{}, true
	}

	r := &ac.StateData().Regs
	r.Regs = comm.Regs
	r.Sp = comm.SP
	r.Pc = comm.PC
	r.Pstate = comm.Pstate
	r.TPIDR_EL0 = comm.TLS
	if t.kind == trapSyscall {
		ac.StateData().OrigR0 = r.Regs[0]
		return runResult{}, false
	}
	return t.result(), false
}

// saveUserRegs reads the registers of a processor that stopped at EL0.
func (c *Context) saveUserRegs(v *vcpu, ac *arch.Context64) error {
	r := &ac.StateData().Regs
	b := v.regs
	b.reset()
	for i := range 31 {
		b.want(a64RegX0 + uint32(i))
	}
	b.want(a64RegSpEl0)
	b.want(a64RegPc)
	b.want(a64RegPstate)
	b.want(a64RegTpidrEl0)
	if err := v.p.be.getRegs(v.index, b); err != nil {
		return fmt.Errorf("whpx: read user registers of virtual processor %d: %w", v.index, err)
	}
	for i := range 31 {
		r.Regs[i] = b.u64(i)
	}
	r.Sp = b.u64(31)
	r.Pc = b.u64(32)
	r.Pstate = b.u64(33)
	r.TPIDR_EL0 = b.u64(34)
	return nil
}

// stubRanges returns the guest addresses of the entry and reload phases.
func (v *vcpu) stubRanges() (entry, reload addrRange) {
	code := v.p.kernel.layout.code()
	s := v.p.kernel.a64
	return addrRange{code + uint64(s.Vectors), code + uint64(s.Exit) + 4},
		addrRange{code + uint64(s.Reload), code + uint64(s.ReloadEnd)}
}

// onCancel decides what to do after a cancelled run. The cancel context has
// no program counter, so the function reads PC and PSTATE. A processor in the
// reload path forgets the whole state, because the cancel can stop the reload
// before its write to TTBR0_EL1.
func (c *Context) onCancel(v *vcpu, _ exitInfo, ac *arch.Context64) (cancelAction, error) {
	b := v.regs
	b.reset()
	b.want(a64RegPc)
	b.want(a64RegPstate)
	if err := v.p.be.getRegs(v.index, b); err != nil {
		return cancelInterrupt, fmt.Errorf("whpx: read state of cancelled virtual processor %d: %w", v.index, err)
	}
	pc, pstate := b.u64(0), b.u64(1)
	if pstate&a64PstateModeMask == 0 {
		if gen := v.st.pendingIC; gen != 0 {
			v.st.pendingIC = 0
			v.p.noteICFlushed(gen)
		}
		if err := c.saveUserRegs(v, ac); err != nil {
			return cancelInterrupt, err
		}
		v.st.parked = false
		if v.p.counterCheckDue.Load() && v.p.counterCheckDue.Swap(false) {
			v.p.checkVPCounterDrift(v)
		}
		return cancelInterrupt, nil
	}
	entry, reload := v.stubRanges()
	switch {
	case entry.contains(pc):
		return cancelContinue, nil
	case reload.contains(pc):
		v.st.invalidate()
		return cancelInterrupt, nil
	}
	return cancelInterrupt, fmt.Errorf("whpx: virtual processor %d was cancelled at unknown kernel address %#x", v.index, pc)
}
