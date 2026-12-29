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

//go:build windows && arm64

package systrap

import (
	"encoding/binary"
	"fmt"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// Windows runs a guest `svc #0` as an NT system call, and EL0 code cannot read
// CTR_EL0. The patcher replaces these instructions and the writes of TPIDR_EL0
// with BRK instructions. Windows reports a BRK with an immediate that it does
// not know as an illegal instruction, so the Sentry receives it through the
// debug object, finds the site in its table, and emulates the instruction
// (docs/systrap-windows.md, 3.4 and 6.3). The patcher replaces `ic ivau` and
// the `dc` cache-clean instructions with NOP, because the engine flushes the
// instruction cache when it maps a patched copy.
//
// Windows keeps TPIDR_EL0 and x18 of a thread across every stop and resume,
// so the guest reads TPIDR_EL0 natively. CONTEXT has no field for TPIDR_EL0.
// A small routine in the engine page writes it:
//
//	msr tpidr_el0, x16
//	brk #brkSetTLS

const (
	arm64BRK     = 0xd4200000 // brk #imm16 with imm16 in bits 20:5.
	arm64BRKMask = 0xffe0001f

	brkSyscall = 0x5c0
	brkCTR     = 0x5c1
	brkSetTLS  = 0x5c3
	brkMSRTLS  = 0x5c4
	// brkMRSTLS replaces `mrs xN, tpidr_el0` when the fast path has no slot for
	// it. 0x5c5 belongs to the cold resume of the fast path.
	brkMRSTLS = 0x5c6

	arm64ICIVAU = 0xd50b7520 // ic ivau, xN with N in bits 4:0.
)

func brkWord(imm uint32) uint32 { return hvcommon.BRK(uint16(imm)) }

// fetchWindow is the length of an instruction in bytes. Instructions are
// aligned, so a fetch never crosses a block.
const fetchWindow = 4

// archProc is the arm64 state of a stub process.
type archProc struct{}

// archThread is the arm64 state of a guest thread.
type archThread struct {
	// tls is the value of TPIDR_EL0 of the thread, valid when tlsKnown is true.
	tls      uint64
	tlsKnown bool
	// spare is the scratch record of the TLS routine.
	spare *hostContext
}

func configureArch() error {
	arch.ConfigureAddressSpace(1 << 48)
	return nil
}

func (th *thread) initArch() { th.spare = newHostContext() }

func (th *thread) resetArch() {}

func (th *thread) releaseArch() {}

// writeInternalCode writes the TLS routine at the start of the code page.
func writeInternalCode(page []byte) {
	for i := 0; i+4 <= len(page); i += 4 {
		binary.LittleEndian.PutUint32(page[i:], brkWord(0xfff))
	}
	binary.LittleEndian.PutUint32(page[0:], 0xd51bd050) // msr tpidr_el0, x16
	binary.LittleEndian.PutUint32(page[4:], brkWord(brkSetTLS))
}

// setTLS writes TPIDR_EL0 of the parked thread. It runs the TLS routine with
// the value in x16 and parks the thread again. th.ctx keeps the guest state.
// Callers hold mu.
func (th *thread) setTLS(value uint64) error {
	copy(th.spare.buf, th.ctx.buf)
	th.spare.setFlags(th.spare.gprFlags())
	th.spare.setReg(16, value)
	th.spare.setPC(internalBase)
	th.ctx, th.spare = th.spare, th.ctx
	err := th.resumeParked()
	th.ctx, th.spare = th.spare, th.ctx
	if err != nil {
		return err
	}
	ev, err := th.waitEvent(startTimeout)
	if err != nil {
		return fmt.Errorf("wait for the TLS routine: %w", err)
	}
	if ev.Addr != internalBase+4 {
		return fmt.Errorf("the TLS routine stopped at %#x with code %#x", ev.Addr, ev.Code)
	}
	if err := th.park(ev); err != nil {
		return err
	}
	th.tls, th.tlsKnown = value, true
	return nil
}

// archStart makes TPIDR_EL0 of the thread equal to the TLS value of ac. A fast
// thread keeps the address of its sysmsg there, and the guest value goes to the
// TLS word of the sysmsg.
func (th *thread) archStart(ac *arch.Context64) error {
	want := ac.StateData().Regs.TPIDR_EL0
	if f := th.fast.Load(); f != nil {
		f.slot.sm.tls().Store(want)
		want = f.slot.va
	}
	if th.tlsKnown && th.tls == want {
		return nil
	}
	return th.setTLS(want)
}

// resumePC returns pc unchanged on arm64 because a patched SVC never overwrites
// the instruction behind it.
func (th *thread) resumePC(pc uint64) uint64 { return pc }

// clearRestart does nothing on arm64, because a thread never continues inside
// a patch.
func (th *thread) clearRestart() {}

// continuationsIn returns no address on arm64, because a patch is one word and
// never covers an address where a thread continues.
func (as *addressSpace) continuationsIn(uint64) []uint64 { return nil }

// restartInsideLocked reports false on arm64 for the same reason.
func (as *addressSpace) restartInsideLocked(uint64, []patchSpan) bool { return false }

// guestPC returns pc unchanged on arm64, because a slot relocates no
// instruction of the guest.
func (th *thread) guestPC(pc uint64) uint64 { return pc }

// archStatsLine returns an empty line, because every arm64 SVC patches the same way.
func archStatsLine() string { return "" }

// pullArch completes the copy of the registers into ac.
func (th *thread) pullArch(ac *arch.Context64) {
	if f := th.fast.Load(); f != nil {
		ac.StateData().Regs.TPIDR_EL0 = f.slot.sm.tls().Load()
		return
	}
	if th.tlsKnown {
		ac.StateData().Regs.TPIDR_EL0 = th.tls
	}
}

// inEngineCode reports whether pc lies in the engine pages or in a trampoline
// island.
func (th *thread) inEngineCode(pc uint64) bool { return inInternal(pc) || th.inIslandPC(pc) }

// PrepareForPtrace implements platform.AddressSpace.PrepareForPtrace. The
// Windows systrap engine does not run Linux ptrace on stubbed tasks.
func (*addressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error { return nil }

// UserModifiedGS implements platform.AddressSpace.UserModifiedGS. arm64 has no
// GS register.
func (*addressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }

// lookupTrapSite resolves a trap stop at addr atomically under as.mu.
// It distinguishes an active patched site from a stale trap whose copy another
// thread dropped or replaced, and from a genuine guest BRK.
func (as *addressSpace) lookupTrapSite(addr uint64, inEngine bool) (siteInfo, trapSiteStatus, uint64) {
	if addr&3 != 0 {
		return siteInfo{}, trapSiteNone, 0
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	blk := as.blocks[blockRound(addr)]
	if blk == nil {
		if !inEngine && as.dropSeq > 0 && as.inGuestRange(addr, 4) {
			return siteInfo{}, trapSiteStale, as.dropSeq | staleDropGenBit
		}
		return siteInfo{}, trapSiteNone, 0
	}
	off := int(addr - blk.base)
	switch blk.state {
	case blockExec:
		if s, ok := blk.sites[uint16(off)]; ok {
			return s, trapSiteFound, blk.gen
		}
		if inEngine || as.dropSeq == 0 || !blk.hasPriv {
			return siteInfo{}, trapSiteNone, 0
		}
		if w := binary.LittleEndian.Uint32(blk.priv.bytes()[off : off+4]); w&arm64BRKMask != arm64BRK {
			return siteInfo{}, trapSiteStale, blk.gen
		}
	case blockData:
		if inEngine || as.dropSeq == 0 {
			return siteInfo{}, trapSiteNone, 0
		}
		orig := blk.frame()
		if orig == nil {
			return siteInfo{}, trapSiteNone, 0
		}
		if w := binary.LittleEndian.Uint32(orig[off : off+4]); w&arm64BRKMask != arm64BRK {
			return siteInfo{}, trapSiteStale, as.dropSeq | staleDropGenBit
		}
	}
	return siteInfo{}, trapSiteNone, 0
}

// archEvent serves the traps of patched instructions.
func (th *thread) archEvent(as *addressSpace, ac *arch.Context64, ev debugEvent) (outcome, bool) {
	switch ev.Code {
	case statusAccessViol, statusInPageError, statusDatatypeMis:
		return th.svcSlotFault(as, ac, ev)
	case statusIllegalInsn, statusBreakpoint:
	default:
		return outcome{}, false
	}
	if th.isFastExit(ev) {
		th.clearStaleTrap()
		return th.fastExit(ac, ev), true
	}
	site, status, gen := as.lookupTrapSite(ev.Addr, th.inEngineCode(ev.Addr))
	if status != trapSiteFound {
		if ev.Code == statusIllegalInsn && th.emulateARM64MRS(as, ev.Addr) {
			th.clearStaleTrap()
			if err := th.continueEvent(ev); err != nil {
				return fatal(err, unix.EFAULT), true
			}
			return running, true
		}
		if status == trapSiteStale {
			// A genuine trap without a patched site repeats at the same
			// (addr, gen). Allow at most one retry per non-zero generation
			// before reporting the guest signal.
			if !th.allowStaleTrapRetry(ev.Addr, gen) {
				return outcome{}, false
			}
			th.ctx.setPC(ev.Addr)
			if err := th.continueEvent(ev); err != nil {
				return fatal(err, unix.EFAULT), true
			}
			return running, true
		}
		th.clearStaleTrap()
		return outcome{}, false
	}
	th.clearStaleTrap()
	pc := ev.Addr
	switch site.kind {
	case siteSVC:
		th.ctx.setPC(pc + 4)
		if err := th.stopAndPull(ac, ev); err != nil {
			return fatal(err, unix.EFAULT), true
		}
		ac.StateData().OrigR0 = ac.StateData().Regs.Regs[0]
		return outcome{done: true}, true
	case siteCTR:
		if site.reg != 31 {
			th.ctx.setReg(int(site.reg), ctrEL0Value)
		}
	case siteMSR:
		var v uint64
		if site.reg != 31 {
			v = th.ctx.reg(int(site.reg))
		}
		th.ctx.setPC(pc + 4)
		if f := th.fast.Load(); f != nil {
			// The register of the thread keeps the address of the sysmsg. The
			// guest thread pointer lives in the sysmsg.
			f.slot.sm.tls().Store(v)
			if err := th.continueEvent(ev); err != nil {
				return fatal(err, unix.EFAULT), true
			}
			return running, true
		}
		if err := th.park(ev); err != nil {
			return fatal(err, unix.EFAULT), true
		}
		if err := th.setTLS(v); err != nil {
			return fatal(err, unix.EFAULT), true
		}
		if err := th.resumeParked(); err != nil {
			return fatal(err, unix.EFAULT), true
		}
		return running, true
	case siteMRS:
		// A read of the guest thread pointer that no slot serves.
		if f := th.fast.Load(); f != nil && site.reg != 31 {
			th.ctx.setReg(int(site.reg), f.slot.sm.tls().Load())
		}
	default:
		return outcome{}, false
	}
	th.ctx.setPC(pc + 4)
	if err := th.continueEvent(ev); err != nil {
		return fatal(err, unix.EFAULT), true
	}
	return running, true
}

// svcSlotFault serves an `svc #0` through the debug path when the first
// instruction of its trampoline slot faults. That instruction stores the guest
// x18 below the guest stack pointer, so it faults for an invalid or unaligned
// stack pointer and for a stack that ends at an unmapped page. No register has
// changed yet, and the guest continues behind the site as if the slot had run.
func (th *thread) svcSlotFault(as *addressSpace, ac *arch.Context64, ev debugEvent) (outcome, bool) {
	if th.fast.Load() == nil {
		return outcome{}, false
	}
	slot, ok := as.slotStart(th.ctx.pc())
	if !ok || slot.size != winSlotSize {
		return outcome{}, false
	}
	th.ctx.setPC(winSiteReturn(slot.site))
	if err := th.stopAndPull(ac, ev); err != nil {
		return fatal(err, unix.EFAULT), true
	}
	ac.StateData().OrigR0 = ac.StateData().Regs.Regs[0]
	return outcome{done: true}, true
}

// illegalSignal classifies an illegal-instruction exception. Windows reports
// every BRK with an unknown immediate as an illegal instruction, but Linux
// raises SIGTRAP for it.
func (th *thread) illegalSignal(as *addressSpace, pc uint64) (linuxSig, int32) {
	if b := as.codeBytes(pc, 4); len(b) == 4 && binary.LittleEndian.Uint32(b)&arm64BRKMask == arm64BRK {
		return sigTRAP, trapBrkpt
	}
	return sigILL, illIllOpc
}

// emulateARM64MRS emulates an EL0 read of an AArch64 ID register, CTR_EL0, or
// DCZID_EL0 when Windows reports an illegal instruction at pc.
func (th *thread) emulateARM64MRS(as *addressSpace, pc uint64) bool {
	b := as.codeBytes(pc, 4)
	if len(b) != 4 {
		return false
	}
	rt, val, ok := decodeARM64SysRegMRS(binary.LittleEndian.Uint32(b))
	if !ok {
		return false
	}
	if rt != 31 {
		th.ctx.setReg(int(rt), val)
	}
	th.ctx.setPC(pc + 4)
	return true
}

// archNoStoreStep reports whether the instruction at pc cannot run as a store
// step. A store exclusive fails each time it restarts after the fault of the
// step, so the guest loop around it would never end. The engine reports the
// fault instead.
func (th *thread) archNoStoreStep(as *addressSpace, pc uint64) bool {
	b := as.codeBytes(pc, 4)
	return len(b) == 4 && isStoreExclusive(binary.LittleEndian.Uint32(b))
}

// archFault reports whether the engine repaired a fault. arm64 has no FS base.
func (th *thread) archFault(*addressSpace, *arch.Context64, debugEvent) bool { return false }

// recoverIslandFault reports whether a fault inside a trampoline island slot
// was rewound to its guest site.
func (th *thread) recoverIslandFault(*addressSpace, *arch.Context64, *debugEvent) (bool, error) {
	return false, nil
}

// siteInfo describes one patched instruction.
type siteInfo struct {
	kind siteKind
	reg  uint8
}

// patchPage replaces the instructions that Windows cannot run with BRK or
// NOP. page is a copy of the original frame. With the fast path, each `svc #0`
// becomes a branch to a trampoline slot. A `svc #0` without a slot keeps the
// BRK. The patcher scans every executable page, writable or not, because an
// aligned word has no marker that tells code from data.
//
// A `svc #imm16` with a non-zero immediate gets the BRK only in the code
// sections of a file image, so no instruction there can invoke a Windows NT
// system call directly. On Windows the immediate selects an NT service, and a
// Linux guest uses only `svc #0`. The guest reads the copy that runs, and one
// data word in 65,536 equals a non-zero `svc` encoding. A JIT engine keeps data
// beside its code in anonymous memory, and an image keeps read-only data in
// its executable segment. A BRK in such a word changed the debug data of
// HotSpot methods, and the JVM aborted.
func (as *addressSpace) patchPage(ctx context.Context, mm platform.MemoryManager, base uint64, page []byte, _ bool, _ []uint64) (map[uint16]siteInfo, []winSlotRef, []patchSpan, []uint16, error) {
	sites := make(map[uint16]siteInfo)
	var slots []winSlotRef
	var scope *codeScope
	for _, s := range scanARM64(page) {
		var imm uint32
		switch s.Kind {
		case siteSVC:
			if s.Orig != arm64SVC0 {
				if scope == nil {
					sc := as.p.scopeOf(ctx, mm, base)
					scope = &sc
				}
				if !scope.containsRange(base+uint64(s.Offset), 4) {
					continue
				}
			} else if as.p.fast {
				if word, ref, ok := as.fastBranch(ctx, mm, base+uint64(s.Offset)); ok {
					binary.LittleEndian.PutUint32(page[s.Offset:], word)
					slots = append(slots, ref)
					continue
				}
			}
			imm = brkSyscall
		case siteCTR:
			imm = brkCTR
		case siteMSR:
			imm = brkMSRTLS
		case siteMRS:
			// With the fast path, TPIDR_EL0 holds the address of the sysmsg, so
			// the guest reads its thread pointer through a slot or a trap.
			if !as.p.fast || s.Reg == 31 {
				continue
			}
			if s.Reg != 18 {
				if word, ref, ok := as.fastTLSBranch(ctx, mm, base+uint64(s.Offset), s.Reg); ok {
					binary.LittleEndian.PutUint32(page[s.Offset:], word)
					slots = append(slots, ref)
					continue
				}
			}
			imm = brkMRSTLS
		default:
			// Reads of TPIDR_EL0 run natively.
			continue
		}
		binary.LittleEndian.PutUint32(page[s.Offset:], brkWord(imm))
		sites[uint16(s.Offset)] = siteInfo{kind: s.Kind, reg: s.Reg}
	}
	for off := 0; off+4 <= len(page); off += 4 {
		// The engine flushes the instruction cache when it maps the copy, and
		// the guest memory is coherent, so no stop is needed for these.
		if w := binary.LittleEndian.Uint32(page[off:]); isDataCacheMaintenance(w) || w&^arm64RegMask == arm64ICIVAU {
			binary.LittleEndian.PutUint32(page[off:], arm64NOP)
		}
	}
	return sites, slots, nil, nil, nil
}

// fastTLSBranch allocates a slot for the `mrs xN, tpidr_el0` at site and
// returns the branch that replaces the instruction.
func (as *addressSpace) fastTLSBranch(ctx context.Context, mm platform.MemoryManager, site uint64, reg uint8) (uint32, winSlotRef, bool) {
	slotVA, ref, err := as.installSlot(ctx, mm, plainSlot(site, winTLSSlotSize), func(buf []byte, slotVA uint64) error {
		return encodeWinTLSSlot(buf, slotVA, site, reg)
	})
	var word uint32
	if err == nil {
		if word, err = encodeBranch(site, slotVA); err != nil {
			as.discardSlotRefs([]winSlotRef{ref})
		}
	}
	if err != nil {
		if traceEvents {
			tracef("no trampoline slot for the mrs at %#x: %v", site, err)
		}
		return 0, winSlotRef{}, false
	}
	return word, ref, true
}

// fastBranch allocates a trampoline slot for the `svc #0` at site and returns
// the branch that replaces the instruction.
func (as *addressSpace) fastBranch(ctx context.Context, mm platform.MemoryManager, site uint64) (uint32, winSlotRef, bool) {
	slotVA, ref, err := as.installSlot(ctx, mm, plainSlot(site, winSlotSize), func(buf []byte, slotVA uint64) error {
		return encodeWinSlot(buf, slotVA, site, as.p.spillVA())
	})
	var word uint32
	if err == nil {
		if word, err = encodeBranch(site, slotVA); err != nil {
			as.discardSlotRefs([]winSlotRef{ref})
		}
	}
	if err != nil {
		if traceEvents {
			tracef("no trampoline slot for the svc at %#x: %v", site, err)
		}
		return 0, winSlotRef{}, false
	}
	return word, ref, true
}

// newWinTrap describes the trap of the `svc #0` at site.
func newWinTrap(site uint64, regs *winRegs) winTrap {
	return winTrap{site: site, ret: winSiteReturn(site), sp: regs.SP}
}

// archFastTrap adds the arm64 state to the registers of a fast trap.
func (th *thread) archFastTrap(ac *arch.Context64) { th.pullArch(ac) }

// archFastHot reports whether the thread can resume without a debug stop. The
// Sentry writes the TLS word of the sysmsg at each start, so the TLS value never
// forces a cold resume.
func (th *thread) archFastHot(ac *arch.Context64) bool {
	if f := th.fast.Load(); f != nil {
		f.slot.sm.tls().Store(ac.StateData().Regs.TPIDR_EL0)
	}
	return true
}

// archFastRecycleStart prepares a recycled thread that waits in the spill
// routine to enter the new guest context through a cold resume.
func (th *thread) archFastRecycleStart(_ *fastThread, ac *arch.Context64) uint32 {
	if f := th.fast.Load(); f != nil {
		f.slot.sm.tls().Store(ac.StateData().Regs.TPIDR_EL0)
	}
	return winStateRunCold
}

func archPC(ac *arch.Context64) uint64 { return ac.StateData().Regs.Pc }

// archAttachFast has nothing to write. The first start sets TPIDR_EL0 to the
// address of the sysmsg, which names the page to the spill routine.
func (th *thread) archAttachFast(*fastSlot) error { return nil }

// archFastSetFP writes the vector state of ac into the sysmsg of a thread that
// waits in the spill routine. The routine loads it on the next resume. A system
// call of Windows can clobber the volatile vector registers, so the live
// context of the thread cannot carry the state. Callers hold mu.
func (th *thread) archFastSetFP(f *fastThread, ac *arch.Context64) error {
	f.slot.sm.loadVector(ac)
	return nil
}

// archFastGetFP reads the vector state that the spill routine saved in the
// sysmsg into ac. Callers hold mu.
func (th *thread) archFastGetFP(f *fastThread, ac *arch.Context64) error {
	f.slot.sm.storeVector(ac)
	return nil
}

func initIslandBytes([]byte) {}

func islandBaseSafe(uint64, uint64) bool { return true }

func islandBaseSafeForPage(uint64, uint64) bool { return true }

func slotSeamSafe([]byte, uint32, uint32) bool { return true }
