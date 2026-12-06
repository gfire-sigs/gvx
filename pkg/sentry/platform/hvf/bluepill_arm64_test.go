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
	"encoding/binary"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

func word(page []byte, off int) uint32 {
	return binary.LittleEndian.Uint32(page[off : off+4])
}

func TestVectorPageLayout(t *testing.T) {
	page := buildVectorPage()
	if len(page) != 4096 {
		t.Fatalf("vector page has %d bytes, want 4096", len(page))
	}
	if got := word(page, vectorReloadOffset-4); got != hvcommon.HVC(0) {
		t.Errorf("word before the reload routine = %#08x, want HVC #0 (%#08x)", got, hvcommon.HVC(0))
	}
	// Every slot records its own index in X0 and jumps to the common routine.
	for slot := range vectorSlotCount {
		base := slot * vectorSlotSize
		if got, want := word(page, base), hvcommon.STPXSP(0, 1, 0); got != want {
			t.Errorf("slot %d first word = %#08x, want STP X0,X1", slot, got)
		}
		if got, want := word(page, base+4), hvcommon.MOVZ(0, uint16(slot)); got != want {
			t.Errorf("slot %d second word = %#08x, want MOVZ X0,#%d", slot, got, slot)
		}
		branch := word(page, base+12)
		if branch>>26 != 0x14000000>>26 {
			t.Fatalf("slot %d fourth word %#08x is not a branch", slot, branch)
		}
		target := base + 12 + int(int32(branch<<6)>>6)*4
		if target != vectorCommonOffset {
			t.Errorf("slot %d branches to %#x, want %#x", slot, target, vectorCommonOffset)
		}
	}
	// ERET appears once, as the last instruction of the reload routine.
	eret := -1
	for off := vectorReloadOffset; off+4 <= len(page); off += 4 {
		if word(page, off) == hvcommon.ERET {
			if eret != -1 {
				t.Fatalf("second ERET at %#x", off)
			}
			eret = off
		}
	}
	if eret < 0 {
		t.Fatal("no ERET in the reload routine")
	}
	wantProbe := [3]uint32{
		hvcommon.ISB,
		hvcommon.MRS(0, hvcommon.MakeSysReg(3, 3, 14, 0, 2)),
		hvcommon.HVC(0),
	}
	for i, want := range wantProbe {
		off := vectorCounterProbeOffset + i*4
		if got := word(page, off); got != want {
			t.Fatalf("counter probe word %d at %#x = %#08x, want %#08x", i, off, got, want)
		}
	}
	probeEnd := vectorCounterProbeOffset + len(wantProbe)*4
	for off := eret + 4; off < len(page); off += 4 {
		if off >= vectorCounterProbeOffset && off < probeEnd {
			continue
		}
		if word(page, off) != 0 {
			t.Fatalf("non-zero word %#08x after ERET at %#x", word(page, off), off)
		}
	}
}

// The reload routine reloads TTBR0_EL1 and flushes local TLB on bit 0, and
// invalidates the instruction cache on bit 2, skipping each block when its
// flag bit is clear.
func TestReloadRoutineFlushBranches(t *testing.T) {
	page := buildVectorPage()
	// Reload order: FPSR/FPCR (4) + 16 LDP Q (16) + SP/PC/PSTATE/TLS (6) = 26 words.
	at := vectorReloadOffset + 26*4
	if got, want := word(page, at), hvcommon.LDRWSP(0, int(commOffFlags)); got != want {
		t.Fatalf("flags load word = %#08x, want LDR W0,[SP,Flags] (%#08x)", got, want)
	}
	if got, want := word(page, at+4), hvcommon.TBZ(0, 0, 7*4); got != want {
		t.Errorf("TBZ(TLB) word = %#08x, want %#08x", got, want)
	}
	if got, want := word(page, at+8), hvcommon.LDRXSP(1, int(commOffRoot)); got != want {
		t.Errorf("word after TBZ(TLB) = %#08x, want LDR X1,[SP,Root] (%#08x)", got, want)
	}
	if got, want := word(page, at+12), hvcommon.MSR(hvcommon.SysRegTTBR0EL1, 1); got != want {
		t.Errorf("TTBR0 write word = %#08x, want MSR TTBR0_EL1,X1 (%#08x)", got, want)
	}
	if got := word(page, at+16); got != hvcommon.ISB {
		t.Errorf("post-TTBR0 barrier = %#08x, want ISB", got)
	}
	if got := word(page, at+20); got != hvcommon.TLBIVMALLE1 {
		t.Errorf("TLBI word = %#08x, want TLBI VMALLE1", got)
	}
	if got := word(page, at+24); got != hvcommon.DSBNSH {
		t.Errorf("TLBI barrier word = %#08x, want DSB NSH", got)
	}
	if got := word(page, at+28); got != hvcommon.ISB {
		t.Errorf("post-TLBI barrier = %#08x, want ISB", got)
	}
	if got, want := word(page, at+32), hvcommon.TBZ(0, 2, 4*4); got != want {
		t.Errorf("TBZ(IC) word = %#08x, want %#08x", got, want)
	}
	if got := word(page, at+36); got != hvcommon.ICIALLUIS {
		t.Errorf("word after TBZ(IC) = %#08x, want IC IALLUIS", got)
	}
	if got := word(page, at+40); got != hvcommon.DSBISH {
		t.Errorf("IC barrier word = %#08x, want DSB ISH", got)
	}
	if got := word(page, at+44); got != hvcommon.ISB {
		t.Errorf("post-IC barrier = %#08x, want ISB", got)
	}
	if got, want := word(page, at+48), hvcommon.LDPXSP(2, 3, hvcommon.CommOffRegs+16); got != want {
		t.Errorf("post-flush target word = %#08x, want LDP X2,X3 (%#08x)", got, want)
	}
	if flagFlushTLB != hvcommon.A64FlagReloadTTBR0 || flagFlushICache != hvcommon.A64FlagFlushICache {
		t.Errorf("flush flag values changed: TLB=%#x IC=%#x", flagFlushTLB, flagFlushICache)
	}
}

func TestCommPageLayoutMatchesStub(t *testing.T) {
	var c CommPage
	if got := unsafe.Sizeof(c); got != 4096 {
		t.Fatalf("CommPage size = %d, want 4096", got)
	}
	// The stub stores register pairs, so these fields must stay adjacent and in order.
	pairs := []struct {
		name         string
		first, next  uintptr
		wantDistance uintptr
	}{
		{"SP,PC", unsafe.Offsetof(c.SP), unsafe.Offsetof(c.PC), 8},
		{"Pstate,TLS", unsafe.Offsetof(c.Pstate), unsafe.Offsetof(c.TLS), 8},
		{"FaultAddr,ESR", unsafe.Offsetof(c.FaultAddr), unsafe.Offsetof(c.ESR), 8},
		{"FPSR,FPCR", unsafe.Offsetof(c.FPSR), unsafe.Offsetof(c.FPCR), 8},
	}
	for _, p := range pairs {
		if p.next-p.first != p.wantDistance {
			t.Errorf("%s are %d bytes apart, want %d", p.name, p.next-p.first, p.wantDistance)
		}
	}
	if got := unsafe.Offsetof(c.Pstate); got != unsafe.Offsetof(c.PC)+8 {
		t.Errorf("Pstate offset %d does not follow PC", got)
	}
	if off := unsafe.Offsetof(c.VRegs); off%16 != 0 {
		t.Errorf("VRegs offset %d is not 16-byte aligned for STP Q", off)
	}
	if off := unsafe.Offsetof(c.Regs); off != 0 {
		t.Errorf("Regs offset = %d, want 0", off)
	}
}
