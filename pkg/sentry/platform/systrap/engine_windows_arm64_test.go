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
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// TestDataCacheMaintenanceRuns runs the data cache operations that JIT
// engines and the compiler runtime use. Windows raises an illegal
// instruction exception for each of them at EL0. The engine replaces them with
// NOP, so the guest reaches its system call with the stored value intact.
func TestDataCacheMaintenanceRuns(t *testing.T) {
	r := newRig(t, newPlatform(t))
	code := gConst(1, dataVA)
	code = append(code, wordBytes(
		0xd50b7e21, // dc civac, x1
		0xd50b7b21, // dc cvau, x1
		0xd50b7a21, // dc cvac, x1
		0xd50b7c21, // dc cvap, x1
	)...)
	r.program(gStoreTo(dataVA, 0x0102030405060708), code, gInvalidateICache(), gSyscall(93))
	data := r.mapPage(dataVA, hostarch.ReadWrite)
	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
	if got := load64(data); got != 0x0102030405060708 {
		t.Errorf("data = %#x, want 0x0102030405060708", got)
	}
}

// ldrX18 loads x18 from the address in x1. The engine rewrites no load of x18.
var ldrX18 = wordBytes(0xf9400032) // ldr x18, [x1]

// addX18 sets x18 to x1 plus 16. The engine rewrites no add to x18.
var addX18 = wordBytes(0x91004032) // add x18, x1, #16

// movX0FromX18 copies x18 to the return register.
var movX0FromX18 = wordBytes(0xaa1203e0) // mov x0, x18

// TestFastPathKeepsGuestX18AcrossSystemCall runs a guest that sets x18 with an
// instruction that is not a register move, then calls the Sentry. A Linux guest
// can hold a live value in x18, and a system call must preserve it.
func TestFastPathKeepsGuestX18AcrossSystemCall(t *testing.T) {
	const value = 0x1122_3344_5566_7788
	for _, c := range []struct {
		name string
		set  []byte
		want uint64
	}{
		{"movz and movk", gConst(18, value), value},
		{"load", append(gConst(1, dataVA), ldrX18...), value},
		{"add", append(gConst(1, value-16), addX18...), value},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, newFastPlatform(t))
			r.program(c.set, gSyscall(172), movX0FromX18, gSyscall(93))
			store64(r.mapPage(dataVA, hostarch.ReadWrite), value)
			si, _, err := r.run()
			mustSyscall(t, si, err, 172, r.ac)
			if got := r.ac.StateData().Regs.Regs[18]; got != c.want {
				t.Fatalf("x18 at the system call = %#x, want %#x", got, c.want)
			}
			setRet(r.ac, 1000)
			si, _, err = r.run()
			mustSyscall(t, si, err, 93, r.ac)
			if got := regRet(r.ac); got != c.want {
				t.Errorf("x18 after the system call = %#x, want %#x", got, c.want)
			}
			if got := fastStats(t, r).traps.Load(); got != 2 {
				t.Errorf("the fast path served %d of 2 system calls", got)
			}
		})
	}
}

// TestFastPathResumeLoadsX18FromTheSentry covers the two resumes: the hot
// resume that keeps the program counter, and the cold resume after the Sentry
// moves it. In both, the guest sees the x18 that the Sentry left in the
// register state, as it does after a signal handler returns.
func TestFastPathResumeLoadsX18FromTheSentry(t *testing.T) {
	const guestValue, sentryValue = 0x1818_0000_0001, 0x1818_0000_0002
	for _, cold := range []bool{false, true} {
		name := "hot"
		if cold {
			name = "cold"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t, newFastPlatform(t))
			mem := r.program(gConst(18, guestValue), gSyscall(172), movX0FromX18, gSyscall(93))
			copy(mem[0x100:], append(append([]byte(nil), movX0FromX18...), gSyscall(93)...))
			si, _, err := r.run()
			mustSyscall(t, si, err, 172, r.ac)
			r.ac.StateData().Regs.Regs[18] = sentryValue
			if cold {
				r.ac.SetIP(codeVA + 0x100)
			}
			si, _, err = r.run()
			mustSyscall(t, si, err, 93, r.ac)
			if got := regRet(r.ac); got != sentryValue {
				t.Errorf("x18 after the %s resume = %#x, want %#x", name, got, uint64(sentryValue))
			}
			if got := fastStats(t, r).colds.Load(); (got == 1) != cold {
				t.Errorf("cold resumes = %d, want a cold resume: %v", got, cold)
			}
		})
	}
}

// TestFastPathServesSystemCallWhenTheStackPointerIsBad runs a system call with
// a stack pointer that the engine cannot use to save x18. Linux serves the call
// whatever the stack pointer holds, so the guest must get the call and keep x18.
func TestFastPathServesSystemCallWhenTheStackPointerIsBad(t *testing.T) {
	const value = 0x2828_2828_2828_2828
	for _, c := range []struct {
		name string
		sp   uint64
	}{
		{"zero", 0},
		{"unmapped address", 0x7000_0123_0000},
		{"mapped page above an unmapped page", stackVA},
		{"read-only page", dataVA + 0x800},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, newFastPlatform(t))
			r.program(gConst(18, value), gSyscall(172), movX0FromX18, gSyscall(93))
			r.mapPage(dataVA, hostarch.Read)
			r.ac.SetStack(uintptr(c.sp))
			si, _, err := r.run()
			mustSyscall(t, si, err, 172, r.ac)
			regs := &r.ac.StateData().Regs
			if regs.Sp != c.sp || regs.Regs[18] != value {
				t.Errorf("sp = %#x, x18 = %#x at the system call, want %#x and %#x", regs.Sp, regs.Regs[18], c.sp, uint64(value))
			}
			if got, want := regPC(r.ac), uint64(codeVA+len(gConst(18, value))+len(gSyscall(172))); got != want {
				t.Errorf("pc after the system call = %#x, want %#x", got, want)
			}
			setRet(r.ac, 1000)
			si, _, err = r.run()
			mustSyscall(t, si, err, 93, r.ac)
			if got := regRet(r.ac); got != value {
				t.Errorf("x18 after the system call = %#x, want %#x", got, uint64(value))
			}
			if got := fastStats(t, r).traps.Load(); got != 0 {
				t.Errorf("the fast path served %d system calls with a stack pointer it cannot use", got)
			}
		})
	}
}

// TestCacheTypeRegisterNeedsNoMaintenance reads CTR_EL0 in the guest. The
// engine flushes the instruction cache when it maps a patched copy, so the
// register reports that a guest needs neither `dc cvau` nor `ic ivau`.
func TestCacheTypeRegisterNeedsNoMaintenance(t *testing.T) {
	r := newRig(t, newPlatform(t))
	r.program(gReadCacheType(), gSyscall(93))
	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
	got := regRet(r.ac)
	const dic, idc = 1 << 29, 1 << 28
	if got&dic == 0 || got&idc == 0 {
		t.Errorf("CTR_EL0 = %#x, want DIC and IDC set", got)
	}
	if line := 4 << (got & 0xf); line != 64 {
		t.Errorf("CTR_EL0 = %#x reports an instruction line of %d bytes, want 64", got, line)
	}
}

// TestFastPathKeepsTheWordsBelowTheStackPointer runs a system call while the
// guest keeps data just below its stack pointer. The child of a Go clone does
// this: it keeps three words at sp-8 to sp-32 across its first system call, and
// the kernel never writes below the stack pointer.
func TestFastPathKeepsTheWordsBelowTheStackPointer(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	stackTop := uint64(stackVA + blockSize - 0x100)
	var set []byte
	words := map[uint64]uint64{8: 0xa1a1, 16: 0xb2b2, 24: 0xc3c3, 32: 0xd4d4}
	for below, v := range words {
		set = append(set, gConst(0, v)...)
		set = append(set, wordBytes(a64sturX(0, a64SP, -int32(below)))...)
	}
	r.mapPage(codeVA, execAccess, set, gSyscall(172))
	stack := r.mapPage(stackVA, hostarch.ReadWrite)
	r.ac.SetIP(codeVA)
	r.ac.SetStack(uintptr(stackTop))
	si, _, err := r.run()
	mustSyscall(t, si, err, 172, r.ac)
	if got := fastStats(t, r).traps.Load(); got != 1 {
		t.Fatalf("the fast path served %d of 1 system calls", got)
	}
	for below, want := range words {
		if got := load64(stack[stackTop-stackVA-below:]); got != want {
			t.Errorf("word at sp-%d = %#x after the system call, want %#x", below, got, want)
		}
	}
}

// TestFastPathServesSystemCallWhenTheStackPointerIsMisaligned runs a system call
// with a stack pointer that is not 16-byte aligned. Whether Windows faults on the
// store of the slot or lets it pass, the guest gets its call and its x18.
func TestFastPathServesSystemCallWhenTheStackPointerIsMisaligned(t *testing.T) {
	const value = 0x3838_3838_3838_3838
	r := newRig(t, newFastPlatform(t))
	r.program(gConst(18, value), gSyscall(172), movX0FromX18, gSyscall(93))
	r.ac.SetStack(uintptr(stackVA + blockSize - 0x100 + 8))
	si, _, err := r.run()
	mustSyscall(t, si, err, 172, r.ac)
	if got := r.ac.StateData().Regs.Regs[18]; got != value {
		t.Errorf("x18 at the system call = %#x, want %#x", got, uint64(value))
	}
	setRet(r.ac, 1000)
	si, _, err = r.run()
	mustSyscall(t, si, err, 93, r.ac)
	if got := regRet(r.ac); got != value {
		t.Errorf("x18 after the system call = %#x, want %#x", got, uint64(value))
	}
}

// TestInvalidateICacheCostsNoStop runs `ic ivau` between two system calls. The
// engine replaces the instruction with a nop, so the thread makes no debug stop
// for it and the second call takes the fast path through a hot resume.
func TestInvalidateICacheCostsNoStop(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	r.program(gSyscall(1), gInvalidateICache(), gSyscall(2))
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)
	f := fastStats(t, r)
	stops := f.stops.Load()
	si, _, err = r.run()
	mustSyscall(t, si, err, 2, r.ac)
	if got := f.stops.Load(); got != stops {
		t.Errorf("debug stops between the two system calls = %d, want %d", got, stops)
	}
	if got := f.traps.Load(); got != 2 {
		t.Errorf("the fast path served %d of 2 system calls", got)
	}
}

// TestNonZeroSVCTrapsToSentry runs `svc #0x18` (a Windows ARM64 NT syscall
// encoding) and verifies that the patcher intercepts it as a Linux system call
// instead of executing a host NT system call.
func TestNonZeroSVCTrapsToSentry(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	// mov x8, #39; svc #0x18 (0xd4000301); svc #0 (exit 93)
	r.program(gConst(8, 39), words(0xd4000301), gSyscall(93))
	si, _, err := r.run()
	mustSyscall(t, si, err, 39, r.ac)
	si, _, err = r.run()
	mustSyscall(t, si, err, 93, r.ac)
}

// TestAnonymousPageKeepsNonZeroSVCData runs code in a writable and executable
// anonymous page whose data at 0x400 holds two `svc #0x18` words. HotSpot keeps
// the debug data of its compiled methods beside their code in such pages. The
// guest loads the data from the copy that runs and must read the original
// words.
func TestAnonymousPageKeepsNonZeroSVCData(t *testing.T) {
	const svc18 = 0xd4000301 // svc #0x18
	r := newRig(t, newPlatform(t))
	r.program(gJump(dataVA))
	rwx := r.mapPage(dataVA, hostarch.AccessType{Read: true, Write: true, Execute: true}, gLoadFrom(dataVA+0x400), gSyscall(93))
	copy(rwx[0x400:], words(svc18, svc18))
	si, _, err := r.ctx.Switch(r.rctx, anonMM{r.mm}, r.ac, -1)
	mustSyscall(t, si, err, 93, r.ac)
	if got, want := regAcc(r.ac), uint64(svc18)<<32|svc18; got != want {
		t.Errorf("the guest read %#x at %#x, want the original words %#x", got, dataVA+0x400, want)
	}
}

// TestELFCodeSectionPatchesNonZeroSVCAndPreservesData maps a 64-bit ARM64 ELF
// page containing an SHF_EXECINSTR section at [0, 0x400) and a read-only data
// section at [0x400, 0x800). It verifies that a non-zero `svc #0x18` inside
// SHF_EXECINSTR is patched to trap to Sentry while the identical word in the
// data section remains unpatched.
func TestELFCodeSectionPatchesNonZeroSVCAndPreservesData(t *testing.T) {
	const svc18 = 0xd4000301 // svc #0x18
	img := buildTestELF64(
		[]testELFProg{
			{flags: elf.PF_R | elf.PF_X, off: 0x1000, vaddr: 0x1000, filesz: 0x800},
		},
		[]testELFSection{
			{typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, addr: 0x1000, off: 0x1000, size: 0x400},
			{typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, addr: 0x1400, off: 0x1400, size: 0x400},
		},
	)
	r := newRig(t, newPlatform(t))
	// Inside .text ([0, 0x400)): load .rodata at codeVA+0x400 into x0, then
	// run `mov x8, #39; svc #0x18` (must trap), then exit 93.
	page := r.program(gLoadFrom(codeVA+0x400), gConst(8, 39), words(svc18), gSyscall(93))
	copy(page[0x400:], words(svc18, svc18))
	mm := &elfTestMM{
		testMM: r.mm,
		resolve: func(addr hostarch.Addr) platform.ExecImage {
			if uint64(addr) != codeVA {
				return platform.ExecImage{Kind: platform.MappingAnonymous}
			}
			return platform.ExecImage{
				Kind:    platform.MappingFile,
				Device:  1,
				Inode:   99,
				Offset:  0x1000,
				File:    bytes.NewReader(img),
				Release: func() {},
			}
		},
	}
	si, _, err := r.ctx.Switch(r.rctx, mm, r.ac, -1)
	mustSyscall(t, si, err, 39, r.ac)
	if got, want := regAcc(r.ac), uint64(svc18)<<32|svc18; got != want {
		t.Errorf("rodata word at %#x = %#x, want unpatched %#x", codeVA+0x400, got, want)
	}
	si, _, err = r.ctx.Switch(r.rctx, mm, r.ac, -1)
	mustSyscall(t, si, err, 93, r.ac)
}

type elfTestMM struct {
	*testMM
	resolve func(hostarch.Addr) platform.ExecImage
}

func (m *elfTestMM) ExecImageAt(_ context.Context, addr hostarch.Addr) platform.ExecImage {
	return m.resolve(addr)
}

// TestPrivilegedOp02MRSRaisesSIGILL verifies that an op0=2 debug MRS does not
// alias an emulated op0=3 ID register and instead raises SIGILL.
func TestPrivilegedOp02MRSRaisesSIGILL(t *testing.T) {
	r := newRig(t, newPlatform(t))
	// mrs x0, osdtrrx_el1 (0xd5300000); svc #0
	r.program(words(0xd5300000), gSyscall(93))
	si, _, err := r.run()
	wantSignal(t, si, err, linux.SIGILL)
}

func TestLookupTrapSiteClassifiesActiveStaleAndGenuine(t *testing.T) {
	prev := fastPathMode
	fastPathMode = fastPathOff
	t.Cleanup(func() { fastPathMode = prev })

	r := newRig(t, newPlatform(t))
	sc := gSyscall(172)
	svcAddr := codeVA + uint64(len(sc)) - syscallWidth
	brkAddr := codeVA + uint64(len(sc))
	r.program(sc, gTraceBreak())

	si, _, err := r.run()
	mustSyscall(t, si, err, 172, r.ac)

	if site, status, gen := r.as.lookupTrapSite(svcAddr, false); status != trapSiteFound || site.kind != siteSVC || gen == 0 {
		t.Fatalf("active site lookup = (%+v, %v, %d), want (siteSVC, trapSiteFound, >0)", site, status, gen)
	}

	dropExecBlock(t, r.as, codeVA)

	if _, status, gen := r.as.lookupTrapSite(svcAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("dropped svc lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}
	if _, status, _ := r.as.lookupTrapSite(svcAddr, true); status != trapSiteNone {
		t.Fatalf("in-engine lookup = %v, want trapSiteNone", status)
	}
	if _, status, _ := r.as.lookupTrapSite(brkAddr, false); status != trapSiteNone {
		t.Fatalf("genuine BRK lookup = %v, want trapSiteNone", status)
	}

	// After unmapping the block, lookupTrapSite must still classify a stale
	// trap in guest range as trapSiteStale with a non-zero generation.
	r.as.Unmap(hostarch.Addr(codeVA), blockSize)
	if _, status, gen := r.as.lookupTrapSite(svcAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("unmapped svc lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}

	// Re-patch with the fast path so svc #0 becomes a branch to a trampoline slot.
	// A stale debug trap at svcAddr must still classify as stale.
	rf := newRig(t, newFastPlatform(t))
	fastSVCAddr := codeVA + uint64(len(sc)) - syscallWidth
	rf.program(sc, gSyscall(93))
	si, _, err = rf.run()
	mustSyscall(t, si, err, 172, rf.ac)
	if got := fastStats(t, rf).traps.Load(); got < 1 {
		t.Fatalf("fast traps = %d, want >= 1", got)
	}

	dropExecBlock(t, rf.as, codeVA)

	if err := rf.as.patchBlock(rf.rctx, rf.mm, codeVA); err != nil {
		t.Fatalf("patchBlock(fast): %v", err)
	}
	if _, ok := rf.as.siteAt(fastSVCAddr); ok {
		t.Fatalf("fast siteAt(%#x) returned true, want branch without debug site", fastSVCAddr)
	}
	rf.as.mu.Lock()
	blk := rf.as.blocks[codeVA]
	off := int(fastSVCAddr - codeVA)
	patchedWord := binary.LittleEndian.Uint32(blk.priv.bytes()[off : off+4])
	rf.as.mu.Unlock()
	if patchedWord&0xfc000000 != 0x14000000 {
		t.Fatalf("patched fast svc word = %#x, want unconditional B branch", patchedWord)
	}
	if _, status, gen := rf.as.lookupTrapSite(fastSVCAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("re-patched fast-branch svc lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}
}
