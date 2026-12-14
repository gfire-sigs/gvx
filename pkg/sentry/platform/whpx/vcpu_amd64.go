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

//go:build amd64

package whpx

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// regBatchCap is the capacity of a register batch. The largest batch loads
// the park state together with the segment registers.
const regBatchCap = 48

// Control register bits of the amd64 guest.
const (
	x64Cr0PE = 1 << 0
	x64Cr0MP = 1 << 1
	x64Cr0ET = 1 << 4
	x64Cr0NE = 1 << 5
	x64Cr0WP = 1 << 16
	x64Cr0PG = 1 << 31

	x64Cr4PAE        = 1 << 5
	x64Cr4OSFXSR     = 1 << 9
	x64Cr4OSXMMEXCPT = 1 << 10
	x64Cr4FSGSBASE   = 1 << 16
	x64Cr4OSXSAVE    = 1 << 18

	x64EferSCE = 1 << 0
	x64EferLME = 1 << 8
	x64EferLMA = 1 << 10
	x64EferNXE = 1 << 11
)

var (
	archInitOnce   sync.Once
	archInitCalled atomic.Bool
)

// archInit disables 5-level page tables before WHPX creates any page tables.
// WHPX guests use 4-level paging, so hosts with LA57 must use 4 levels.
// Callers invoke this lazily during platform creation, not from init, so
// importing whpx on Linux does not break KVM on LA57 hosts.
func archInit() {
	archInitOnce.Do(func() {
		pagetables.DisableLA57()
		archInitCalled.Store(true)
	})
}

func hostCPUPABits() uint32 {
	cpuid.Initialize()
	return cpuid.HostFeatureSet().PhysicalAddressBits()
}

func hostSupportsFSGSBase() bool {
	cpuid.Initialize()
	return cpuid.HostFeatureSet().HasFeature(cpuid.X86FeatureFSGSBase)
}

func isCanonicalX64(addr uint64) bool {
	return uint64(int64(addr)<<16>>16) == addr
}

// probeHaltAutoResume tests whether WHP advances RIP past HLT and resumes
// without writing RIP or WHvRegisterInternalActivityState between runs.
// A 25 ms cancel guard ensures hosts that suspend a halted VP never block.
// It returns true if a timer cancel raced with a non-cancel exit and the
// caller must recreate v so no sticky cancel remains armed.
func (p *Platform) probeHaltAutoResume(v *vcpu) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	probePC := p.kernel.layout.code() + uint64(p.kernel.x64.ProbeHalt)
	b := v.regs
	b.reset()
	b.add64(x64RegRip, probePC)
	b.add64(x64RegInternalActivity, 0)
	if err := p.be.setRegs(v.index, b); err != nil {
		v.st.invalidate()
		return false
	}
	runWithTimeout := func() (ex exitInfo, ok bool, sticky bool) {
		var mu sync.Mutex
		done := false
		fired := false
		cancelDone := make(chan struct{})
		t := time.AfterFunc(25*time.Millisecond, func() {
			mu.Lock()
			if done {
				mu.Unlock()
				return
			}
			fired = true
			mu.Unlock()
			_ = p.be.cancel(v.index)
			close(cancelDone)
		})
		err := p.be.run(v.index, v.exit)
		mu.Lock()
		done = true
		wasFired := fired
		mu.Unlock()
		t.Stop()
		if wasFired {
			<-cancelDone
		}
		if err != nil {
			return exitInfo{}, false, wasFired
		}
		ex, err = decodeExitX64(v.exit)
		if err != nil {
			return exitInfo{}, false, wasFired
		}
		if ex.kind != exitStub {
			return exitInfo{}, false, wasFired && ex.kind != exitCanceled
		}
		return ex, true, wasFired
	}
	ex1, ok, sticky1 := runWithTimeout()
	if !ok || sticky1 {
		v.st.invalidate()
		v.xsaveCurrent = false
		return sticky1
	}
	// If WHP placed the processor in a halted or suspended activity state,
	// skip the second run instead of waiting 25 ms for the cancel timeout.
	b.reset()
	b.want(x64RegInternalActivity)
	if err := p.be.getRegs(v.index, b); err == nil && b.u64(0) != 0 {
		v.st.invalidate()
		v.xsaveCurrent = false
		return false
	}
	ex2, ok, sticky2 := runWithTimeout()
	v.st.invalidate()
	v.xsaveCurrent = false
	if !ok || sticky2 {
		return sticky2
	}
	switch {
	case ex1.pc == probePC+1 && ex2.pc == probePC+2:
		p.haltAutoResume = true
		p.haltExitAtInsn = false
	case ex1.pc == probePC && ex2.pc == probePC+1:
		p.haltAutoResume = true
		p.haltExitAtInsn = true
	}
	return false
}

// vpState is what the holder of a virtual processor knows about the guest
// state of the processor.
type vpState struct {
	// valid is true after the first run that completed. A zero vpState forces
	// the full park state and a TLB flush.
	valid bool

	// parked is true when the processor waits at a stub exit or at the start
	// of the reload path, so that setting RIP and the activity state resumes
	// it (or no register call is needed when haltAutoResume is true).
	parked bool

	// exitPC is the RIP reported by the last stub HLT exit.
	exitPC uint64

	// asID and asGen identify the translation state the TLB may hold.
	asID  uint64
	asGen uint64

	// fsBase, gsBase and the selectors are the values that the last full
	// park or FSGSBASE reload wrote.
	fsBase, gsBase uint64
	ds, es, fs, gs uint16
}

// rootValue returns the CR3 value of the address space.
func (as *AddressSpace) rootValue() uint64 {
	return as.pt.CR3(false, 0)
}

// archBringUp puts a new processor in 64-bit mode with the stub tables.
func (v *vcpu) archBringUp() error {
	p := v.p
	layout := p.kernel.layout
	stubs := p.kernel.x64
	b := v.regs
	b.reset()

	cr0 := uint64(x64Cr0PE | x64Cr0MP | x64Cr0ET | x64Cr0NE | x64Cr0WP | x64Cr0PG)
	cr4 := uint64(x64Cr4PAE | x64Cr4OSFXSR | x64Cr4OSXMMEXCPT | x64Cr4OSXSAVE)
	if p.fsgsbase {
		cr4 |= x64Cr4FSGSBASE
	}
	b.add64(x64RegXcr0, p.vec.xcr0)
	b.add64(x64RegCr0, cr0)
	b.add64(x64RegCr3, p.kernel.pt.CR3(false, 0))
	b.add64(x64RegCr4, cr4)
	b.add64(x64RegEfer, x64EferSCE|x64EferLME|x64EferLMA|x64EferNXE)
	b.add64(x64RegStar, uint64(x64StarUserBase)<<48|uint64(x64SelKernelCS)<<32)
	b.add64(x64RegLstar, layout.code()+uint64(stubs.Entry))
	b.add64(x64RegCstar, 0)
	b.add64(x64RegSfmask, x64SfMask)
	b.addTable(x64RegGdtr, layout.sys()+x64SysOffGDT, x64GDTLimit)
	b.addTable(x64RegIdtr, layout.sys()+x64SysOffIDT, x64IDTLimit)
	b.addSegment(x64RegTr, segmentValue{
		base:     v.commVA + commTSSOff,
		limit:    commTSSSize - 1,
		selector: x64SelTR,
		attr:     x64AttrTSS,
	})
	v.addParkRegs(b)
	b.add64(x64RegKernelGsBase, 0)
	b.addSegment(x64RegDs, segmentValue{limit: x64SegLimit})
	b.addSegment(x64RegEs, segmentValue{limit: x64SegLimit})
	b.addSegment(x64RegFs, segmentValue{limit: x64SegLimit})
	if err := p.be.setRegs(v.index, b); err != nil {
		return err
	}
	v.st.invalidate()
	v.xsave = alignedBuf(xsaveInitialSize, xsaveAlign)
	state, err := v.fetchXsave()
	if err != nil {
		return err
	}
	if _, err := p.vec.layout.checkCompacted(state, p.vec.xcr0); err != nil {
		return err
	}
	return nil
}

// xsaveInitialSize is the first size of the XSAVE state buffer. It holds the
// x87, SSE, AVX and AVX-512 state in the compacted format.
const xsaveInitialSize = 3 * pageSize

// hostVectorState returns the XSAVE layout of the host CPU and the size of
// the Sentry floating-point image.
func hostVectorState() (*xsaveLayout, int) {
	// Initialize runs once per process. The kernel runner calls it first in
	// production; the call here covers a direct user of the package.
	cpuid.Initialize()
	native := &cpuid.Native{}
	layout := newXsaveLayout(func(sub uint32) (eax, ebx, ecx uint32) {
		out := native.Query(cpuid.In{Eax: 0xD, Ecx: sub})
		return out.Eax, out.Ebx, out.Ecx
	})
	fs := cpuid.HostFeatureSet()
	size, _ := fs.ExtendedStateSize()
	return layout, int(size - fs.AMXExtendedStateSize())
}

// addParkRegs appends the registers that place the processor at the start of
// the reload path in kernel mode with the kernel GS base.
func (v *vcpu) addParkRegs(b *regBatch) {
	stubs := v.p.kernel.x64
	b.add64(x64RegRip, v.p.kernel.layout.code()+uint64(stubs.Reload))
	b.add64(x64RegRflags, 2)
	b.add64(x64RegRsp, v.commVA+commStackTop)
	b.addSegment(x64RegCs, x64KernelCSValue())
	b.addSegment(x64RegSs, x64KernelSSValue())
	b.addSegment(x64RegGs, segmentValue{base: v.commVA, limit: x64SegLimit})
	b.add64(x64RegInternalActivity, 0)
}

// prepareRun loads the registers of ac into the CommPage and arranges the
// processor so that the next run executes the reload path. It returns done
// when the Sentry must see a result without running the guest.
func (c *Context) prepareRun(v *vcpu, as *AddressSpace, ac *arch.Context64) (runResult, bool) {
	state := ac.StateData()
	r := &state.Regs

	if !x64UserRIPValid(r.Rip) {
		info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: linux.SI_KERNEL}
		return runResult{sig: info, err: platform.ErrContextSignal}, true
	}
	_, csOK := x64UserCSValue(uint16(r.Cs))
	if !csOK || uint16(r.Ss) != x64SelUserSS {
		info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: linux.SI_KERNEL}
		info.SetAddr(r.Rip)
		return runResult{sig: info, err: platform.ErrContextSignal}, true
	}
	fsSeg, fsOK := x64UserDataValue(uint16(r.Fs), r.Fs_base)
	gsSeg, gsOK := x64UserDataValue(uint16(r.Gs), r.Gs_base)
	dsSeg, dsOK := x64UserDataValue(uint16(r.Ds), 0)
	esSeg, esOK := x64UserDataValue(uint16(r.Es), 0)
	if !fsOK || !gsOK || !dsOK || !esOK {
		info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: linux.SI_KERNEL}
		info.SetAddr(r.Rip)
		return runResult{sig: info, err: platform.ErrContextSignal}, true
	}

	if err := c.ensureFP(v, ac); err != nil {
		return runResult{err: err}, true
	}

	comm := v.comm
	flags := x64UserFlags(r.Eflags)
	fast := !state.FullRestore() && flags == r.Eflags
	comm.Regs[0] = r.Rax
	comm.Regs[1] = r.Rcx
	comm.Regs[2] = r.Rdx
	comm.Regs[3] = r.Rbx
	comm.Regs[5] = r.Rbp
	comm.Regs[6] = r.Rsi
	comm.Regs[7] = r.Rdi
	comm.Regs[8] = r.R8
	comm.Regs[9] = r.R9
	comm.Regs[10] = r.R10
	comm.Regs[11] = r.R11
	comm.Regs[12] = r.R12
	comm.Regs[13] = r.R13
	comm.Regs[14] = r.R14
	comm.Regs[15] = r.R15
	comm.SP = r.Rsp
	comm.PC = r.Rip
	comm.Pstate = flags
	comm.CS = r.Cs
	comm.SS = r.Ss
	comm.Root = as.rootValue()
	var cflags uint32
	if fast {
		// SYSRET loads RIP from RCX and RFLAGS from R11.
		comm.Regs[1] = r.Rip
		comm.Regs[11] = flags
	} else {
		cflags |= flagFullRestore
	}
	st := &v.st
	gen := as.gen.Load()
	reloadRoot := rootStale(st, as, gen)
	if reloadRoot {
		cflags |= flagReloadRoot
	}
	fsgsFast := v.p.fsgsbase && st.valid && st.parked && !c.parkDirty &&
		st.ds == uint16(r.Ds) && st.es == uint16(r.Es) && st.fs == uint16(r.Fs) && st.gs == uint16(r.Gs) &&
		isCanonicalX64(r.Fs_base) && isCanonicalX64(r.Gs_base)
	if fsgsFast {
		if st.fsBase != r.Fs_base {
			comm.TLS = r.Fs_base
			cflags |= flagLoadFSBase
		}
		if st.gsBase != r.Gs_base {
			comm.GSBase = r.Gs_base
			cflags |= flagLoadGSBase
		}
	}
	comm.Flags.Store(cflags)
	comm.ExitReason.Store(uint32(ExitNone))

	full := !fsgsFast && (!st.valid || !st.parked || c.parkDirty ||
		st.fsBase != r.Fs_base || st.gsBase != r.Gs_base ||
		st.ds != uint16(r.Ds) || st.es != uint16(r.Es) || st.fs != uint16(r.Fs) || st.gs != uint16(r.Gs))
	b := v.regs
	b.reset()
	// Write CR3 on the host whenever the processor may hold a different or
	// invalidated root (which Release could have drained while busy). When the
	// processor already holds the live root of as and only as.gen changed, the
	// stub's MOV CR3, RAX flushes the TLB without a host register write.
	if !st.valid || st.asID != as.id {
		b.add64(x64RegCr3, as.rootValue())
	}
	stubs := v.p.kernel.x64
	code := v.p.kernel.layout.code()
	reloadVA := code + uint64(stubs.Reload)
	if full {
		v.addParkRegs(b)
		b.addSegment(x64RegDs, dsSeg)
		b.addSegment(x64RegEs, esSeg)
		b.addSegment(x64RegFs, fsSeg)
		b.add64(x64RegKernelGsBase, gsSeg.base)
	} else {
		wantSyscallPC := reloadVA
		wantExcPC := code + uint64(stubs.ExcJump)
		if v.p.haltExitAtInsn {
			wantSyscallPC = code + uint64(stubs.HltSyscall)
			wantExcPC = code + uint64(stubs.HltException)
		}
		if !(v.p.haltAutoResume && (st.exitPC == wantSyscallPC || st.exitPC == wantExcPC)) {
			b.add64(x64RegRip, reloadVA)
			b.add64(x64RegInternalActivity, 0)
		}
	}
	if b.n > 0 {
		if err := v.p.be.setRegs(v.index, b); err != nil {
			st.invalidate()
			return runResult{err: fmt.Errorf("whpx: resume virtual processor %d: %w", v.index, err)}, true
		}
	}
	if full {
		st.fsBase, st.gsBase = r.Fs_base, r.Gs_base
		st.ds, st.es, st.fs, st.gs = uint16(r.Ds), uint16(r.Es), uint16(r.Fs), uint16(r.Gs)
		c.parkDirty = false
	} else if fsgsFast {
		st.fsBase, st.gsBase = r.Fs_base, r.Gs_base
	}
	st.valid = true
	st.parked = true
	st.exitPC = reloadVA
	// Committing the address space before the run is safe. Whenever the root
	// changed, the batch above wrote CR3 on the host; when only as.gen bumped,
	// as is pinned by curAS and the stub flushes CR3 via flagReloadRoot. A path
	// that leaves without a run calls st.invalidate so the next entry writes
	// CR3 again.
	st.asID, st.asGen = as.id, gen
	return runResult{}, false
}

// onStubExit reads the CommPage after the stub halted the processor.
func (c *Context) onStubExit(v *vcpu, ex exitInfo, ac *arch.Context64) (runResult, bool) {
	comm := v.comm
	state := ac.StateData()
	r := &state.Regs
	reason := ExitReason(comm.ExitReason.Load())
	switch reason {
	case ExitSyscall, ExitException:
		r.Rax, r.Rcx, r.Rdx, r.Rbx = comm.Regs[0], comm.Regs[1], comm.Regs[2], comm.Regs[3]
		r.Rbp, r.Rsi, r.Rdi = comm.Regs[5], comm.Regs[6], comm.Regs[7]
		r.R8, r.R9, r.R10, r.R11 = comm.Regs[8], comm.Regs[9], comm.Regs[10], comm.Regs[11]
		r.R12, r.R13, r.R14, r.R15 = comm.Regs[12], comm.Regs[13], comm.Regs[14], comm.Regs[15]
		r.Rsp = comm.SP
		if v.p.fsgsbase {
			r.Fs_base = comm.TLS
			r.Gs_base = comm.GSBase
			v.st.fsBase = comm.TLS
			v.st.gsBase = comm.GSBase
		}
		v.st.parked = true
		if ex.kind == exitStub {
			v.st.exitPC = ex.pc
		} else {
			// A cancel right after writing ExitReason can stop before HLT
			// executes; force prepareRun to rewrite RIP and InternalActivity.
			v.st.exitPC = 0
		}
	default:
		v.st.invalidate()
		return runResult{err: fmt.Errorf("whpx: virtual processor %d halted with stub exit reason %d, rip %#x, vector %d, error code %#x",
			v.index, reason, comm.PC, comm.Vector, comm.ESR)}, false
	}
	if v.p.counterCheckDue.Load() && v.p.counterCheckDue.Swap(false) {
		v.p.checkVPCounterDrift(v)
	}
	if reason == ExitSyscall {
		// SYSCALL stores the return address in RCX and the flags in R11.
		r.Rip = r.Rcx
		r.Eflags = r.R11
		r.Orig_rax = r.Rax
		return runResult{}, false
	}
	r.Rip = comm.PC
	r.Eflags = comm.Pstate
	r.Cs = comm.CS
	r.Ss = comm.SS
	t, err := classifyX86(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC)
	if err != nil {
		v.st.invalidate()
		return runResult{err: err}, false
	}
	return t.result(), false
}

// saveUserRegs reads the registers of a processor that stopped in user mode.
func (c *Context) saveUserRegs(v *vcpu, ac *arch.Context64) error {
	r := &ac.StateData().Regs
	b := v.regs
	b.reset()
	for _, name := range [...]uint32{
		x64RegRax, x64RegRcx, x64RegRdx, x64RegRbx, x64RegRsp, x64RegRbp, x64RegRsi, x64RegRdi,
		x64RegR8, x64RegR9, x64RegR10, x64RegR11, x64RegR12, x64RegR13, x64RegR14, x64RegR15,
		x64RegRip, x64RegRflags,
	} {
		b.want(name)
	}
	if v.p.fsgsbase {
		b.want(x64RegFs)
		b.want(x64RegGs)
	}
	if err := v.p.be.getRegs(v.index, b); err != nil {
		return fmt.Errorf("whpx: read user registers of virtual processor %d: %w", v.index, err)
	}
	r.Rax, r.Rcx, r.Rdx, r.Rbx = b.u64(0), b.u64(1), b.u64(2), b.u64(3)
	r.Rsp, r.Rbp, r.Rsi, r.Rdi = b.u64(4), b.u64(5), b.u64(6), b.u64(7)
	r.R8, r.R9, r.R10, r.R11 = b.u64(8), b.u64(9), b.u64(10), b.u64(11)
	r.R12, r.R13, r.R14, r.R15 = b.u64(12), b.u64(13), b.u64(14), b.u64(15)
	r.Rip, r.Eflags = b.u64(16), b.u64(17)
	if v.p.fsgsbase {
		r.Fs_base = b.segment(18).base
		r.Gs_base = b.segment(19).base
		v.st.fsBase = r.Fs_base
		v.st.gsBase = r.Gs_base
	}
	return nil
}

// stubRanges returns the guest addresses of the stub phases. Entry and exc
// stop before their terminal HLT instructions because a cancel arriving at
// HltSyscall or HltException with ExitReason == ExitNone is a pre-resume park
// point on haltExitAtInsn hosts, not an in-progress register spill.
func (v *vcpu) stubRanges() (entry, exc, reload addrRange) {
	code := v.p.kernel.layout.code()
	s := v.p.kernel.x64
	return addrRange{code + uint64(s.Entry), code + uint64(s.HltSyscall)},
		addrRange{code + uint64(s.ExcStubs), code + uint64(s.HltException)},
		addrRange{code + uint64(s.Reload), code + uint64(s.ReloadEnd)}
}

// onCancel decides what to do after a cancelled run. A processor in user
// mode saves its registers and returns to the Sentry. A processor in the entry
// path continues so that it completes the spill. A processor in the reload
// path, at the post-exception JMP to Reload, or parked pre-resume at HLT
// returns to the Sentry too. The cancel can stop the reload before its MOV to
// CR3, so the function forgets the whole processor state and the next entry
// writes CR3 again.
func (c *Context) onCancel(v *vcpu, ex exitInfo, ac *arch.Context64) (cancelAction, error) {
	if ex.cpl == 3 {
		if err := c.saveUserRegs(v, ac); err != nil {
			return cancelInterrupt, err
		}
		v.st.parked = false
		if v.p.counterCheckDue.Load() && v.p.counterCheckDue.Swap(false) {
			v.p.checkVPCounterDrift(v)
		}
		return cancelInterrupt, nil
	}
	entry, exc, reload := v.stubRanges()
	code := v.p.kernel.layout.code()
	s := v.p.kernel.x64
	excJump := addrRange{code + uint64(s.ExcJump), code + uint64(s.ExcJumpEnd)}
	hltSyscall := code + uint64(s.HltSyscall)
	hltException := code + uint64(s.HltException)
	switch {
	case entry.contains(ex.pc) || exc.contains(ex.pc):
		return cancelContinue, nil
	case reload.contains(ex.pc) || excJump.contains(ex.pc) || ex.pc == hltSyscall || ex.pc == hltException:
		v.st.invalidate()
		return cancelInterrupt, nil
	}
	return cancelInterrupt, fmt.Errorf("whpx: virtual processor %d was cancelled at unknown kernel address %#x", v.index, ex.pc)
}
