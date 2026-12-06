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

package whpx

import (
	"encoding/binary"
	"fmt"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// This file generates the ring-0 code that runs inside an amd64 partition.
//
// SYSCALL enters x64Stubs.Entry through MSR_LSTAR. The entry code swaps GS to
// the per-VP CommPage, spills the registers, writes ExitSyscall and halts.
// Exceptions enter through the IDT stubs and reach Common, which spills the
// vector, error code, CR2 and the interrupt frame before it halts. The Sentry
// then resumes the virtual processor at Reload, which writes CR3 when asked,
// loads the registers and returns with SYSRETQ or IRETQ.
//
// The code addresses CommPage through the GS segment. KernelGsBase holds the
// CommPage address while user code runs, so SWAPGS exchanges it with the user
// GS base on every entry and exit.

// Segment selectors of the guest GDT. They follow the Linux x86-64 layout, so
// the user selectors equal the values that pkg/sentry/arch expects.
const (
	x64SelKernelCS32 = 0x08
	x64SelKernelCS   = hvcommon.SelKernelCS
	x64SelKernelSS   = hvcommon.SelKernelSS
	x64SelUserCS32   = hvcommon.SelUserCS32
	x64SelUserSS     = hvcommon.SelUserSS
	x64SelUserCS     = hvcommon.SelUserCS64

	// x64StarUserBase is the SYSRET selector base. SYSRET adds 8 for SS and
	// 16 for the 64-bit CS.
	x64StarUserBase = x64SelUserCS32

	// x64SelTR is the task register selector. The value indexes past the GDT
	// limit because every virtual processor loads its own hidden TSS state.
	x64SelTR = 0x38

	// x64GDTLimit covers the seven descriptors of the guest GDT.
	x64GDTLimit = 0x37

	// x64IDTVectors counts the IDT entries. Vectors above it raise #GP.
	x64IDTVectors = 32
	x64IDTLimit   = x64IDTVectors*16 - 1

	// x64SfMask clears TF, IF, DF, IOPL, NT and AC on SYSCALL entry.
	x64SfMask = 0x47700
)

// Offsets inside the stub code page.
const (
	x64CodeOffEntry    = 0x000
	x64CodeOffExcStubs = 0x600
	x64CodeOffCommon   = 0x800
	x64ExcStubSize     = 16
	x64SysOffGDT       = 0x000
	x64SysOffIDT       = 0x100
	x64DescAttrCode64  = hvcommon.DescKernelCode64
	x64DescAttrCode32  = 0x00CF9B000000FFFF
	x64DescAttrData    = hvcommon.DescKernelData
	x64DescAttrUCode32 = hvcommon.DescUserCode32
	x64DescAttrUData   = hvcommon.DescUserData
	x64DescAttrUCode64 = hvcommon.DescUserCode64
)

// x64Regs lists the general registers that CommPage.Regs spills, as hardware
// register numbers. RSP has its own slot.
var x64Regs = [...]int{0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

// x64Stubs is the generated amd64 guest code and tables.
type x64Stubs struct {
	// Code and Sys are the page images for the code page and the GDT/IDT page.
	Code []byte
	Sys  []byte

	// Offsets inside Code.
	Entry      int
	EntryEnd   int
	Reload     int
	ReloadEnd  int
	Common     int
	CommonEnd  int
	ExcStubs   int
	ExcJump    int
	ExcJumpEnd int
	ProbeHalt  int

	// Hlt holds the offsets of the three HLT instructions.
	HltSyscall   int
	HltException int
	HltKernel    int
}

// buildX64Stubs generates the stub pages for a kernel region that starts at
// kernelBase without FSGSBASE instructions.
func buildX64Stubs(kernelBase uint64) (*x64Stubs, error) {
	return buildX64StubsWithOptions(kernelBase, false)
}

// buildX64StubsWithOptions generates the stub pages for a kernel region that
// starts at kernelBase. When useFSGSBase is true, the stubs save and restore
// user FS_BASE and GS_BASE in Ring 0 with RDFSBASE/WRFSBASE/RDGSBASE/WRGSBASE.
//
// Reload starts immediately after HltSyscall, and HltException is followed by
// a JMP back to Reload. When the hypervisor advances RIP past HLT on resume,
// steady-state syscalls and exceptions need no RIP write.
func buildX64StubsWithOptions(kernelBase uint64, useFSGSBase bool) (*x64Stubs, error) {
	layout := newKernelLayout(false)
	layout.base = kernelBase
	s := &x64Stubs{
		Code:     make([]byte, pageSize),
		Sys:      make([]byte, pageSize),
		Entry:    x64CodeOffEntry,
		Common:   x64CodeOffCommon,
		ExcStubs: x64CodeOffExcStubs,
	}

	// Syscall entry.
	a := newX86Asm()
	a.swapgs()
	a.movGSFromReg(commOffSP, 4)
	a.movRegFromGS(4, commOffRegs+4*8)
	for _, r := range x64Regs {
		a.movGSFromReg(commOffRegs+int32(r)*8, r)
	}
	if useFSGSBase {
		a.rdfsbaseRAX()
		a.movGSFromReg(commOffTLS, 0)
		a.swapgs()
		a.rdgsbaseRAX()
		a.swapgs()
		a.movGSFromReg(commOffGSBase, 0)
	}
	a.movGSImm32(commOffExitReason, uint32(ExitSyscall))
	s.HltSyscall = x64CodeOffEntry + a.pos()
	a.hlt()
	entry, err := a.finish()
	if err != nil {
		return nil, fmt.Errorf("whpx: assemble syscall entry: %w", err)
	}
	if x64CodeOffEntry+len(entry) > x64CodeOffExcStubs {
		return nil, fmt.Errorf("whpx: syscall entry is %d bytes and overlaps the exception stubs", len(entry))
	}
	copy(s.Code[x64CodeOffEntry:], entry)
	s.EntryEnd = x64CodeOffEntry + len(entry)
	// Place Reload right after HltSyscall so HLT auto-advance lands on Reload.
	s.Reload = s.EntryEnd

	// Reload path.
	a = newX86Asm()
	a.testGSImm32(commOffFlags, flagReloadRoot)
	a.jcc32(x86CondZ, "noroot")
	a.movRegFromGS(0, commOffRoot)
	a.movCR3FromRAX()
	a.label("noroot")
	if useFSGSBase {
		a.testGSImm32(commOffFlags, flagLoadFSBase)
		a.jcc32(x86CondZ, "nofsbase")
		a.movRegFromGS(0, commOffTLS)
		a.wrfsbaseRAX()
		a.label("nofsbase")
		a.testGSImm32(commOffFlags, flagLoadGSBase)
		a.jcc32(x86CondZ, "nogsbase")
		a.movRegFromGS(0, commOffGSBase)
		a.swapgs()
		a.wrgsbaseRAX()
		a.swapgs()
		a.label("nogsbase")
	}
	a.testGSImm32(commOffFlags, flagFullRestore)
	a.jcc32(x86CondNZ, "iret")
	for _, r := range x64Regs {
		a.movRegFromGS(r, commOffRegs+int32(r)*8)
	}
	a.movRegFromGS(4, commOffSP)
	a.swapgs()
	a.sysretq()
	a.label("iret")
	a.movRegFromGS(4, commOffRegs+4*8)
	a.pushGS(commOffSS)
	a.pushGS(commOffSP)
	a.pushGS(commOffPstate)
	a.pushGS(commOffCS)
	a.pushGS(commOffPC)
	for _, r := range x64Regs {
		a.movRegFromGS(r, commOffRegs+int32(r)*8)
	}
	a.swapgs()
	a.iretq()
	reload, err := a.finish()
	if err != nil {
		return nil, fmt.Errorf("whpx: assemble reload path: %w", err)
	}
	if s.Reload+len(reload) > x64CodeOffExcStubs {
		return nil, fmt.Errorf("whpx: reload path ends at %#x and overlaps the exception stubs at %#x", s.Reload+len(reload), x64CodeOffExcStubs)
	}
	copy(s.Code[s.Reload:], reload)
	s.ReloadEnd = s.Reload + len(reload)

	// Exception stubs.
	for v := range x64IDTVectors {
		stub := newX86Asm()
		if !hvcommon.VectorHasErrorCode(v) {
			stub.pushImm8(0)
		}
		stub.pushImm8(byte(v))
		off := x64CodeOffExcStubs + v*x64ExcStubSize
		rel := int32(x64CodeOffCommon) - int32(off+stub.pos()+5)
		stub.jmpRel32(rel)
		code, err := stub.finish()
		if err != nil {
			return nil, fmt.Errorf("whpx: assemble exception stub %d: %w", v, err)
		}
		if len(code) > x64ExcStubSize {
			return nil, fmt.Errorf("whpx: exception stub %d is %d bytes", v, len(code))
		}
		copy(s.Code[off:], code)
		for i := off + len(code); i < off+x64ExcStubSize; i++ {
			s.Code[i] = 0xCC
		}
	}

	// Common exception path.
	a = newX86Asm()
	a.testRSPByte(24, 3)
	a.jcc32(x86CondZ, "spill")
	a.swapgs()
	a.label("spill")
	for _, r := range x64Regs {
		a.movGSFromReg(commOffRegs+int32(r)*8, r)
	}
	for _, off := range []int32{commOffVector, commOffFaultCode, commOffPC, commOffCS, commOffPstate, commOffSP, commOffSS} {
		a.popRAX()
		a.movGSFromReg(off, 0)
	}
	a.movRAXFromCR2()
	a.movGSFromReg(commOffFaultAddr, 0)
	a.testGSImm32(commOffCS, 3)
	a.jcc32(x86CondZ, "kernel")
	if useFSGSBase {
		a.rdfsbaseRAX()
		a.movGSFromReg(commOffTLS, 0)
		a.swapgs()
		a.rdgsbaseRAX()
		a.swapgs()
		a.movGSFromReg(commOffGSBase, 0)
	}
	a.movGSImm32(commOffExitReason, uint32(ExitException))
	s.HltException = x64CodeOffCommon + a.pos()
	a.hlt()
	// Jump back to Reload so HLT auto-advance after an exception resumes
	// Reload without a host RIP write.
	s.ExcJump = x64CodeOffCommon + a.pos()
	a.jmpRel32(int32(s.Reload) - int32(s.ExcJump+5))
	s.ExcJumpEnd = x64CodeOffCommon + a.pos()
	a.label("kernel")
	a.movGSImm32(commOffExitReason, uint32(ExitKernelFault))
	s.HltKernel = x64CodeOffCommon + a.pos()
	a.hlt()
	common, err := a.finish()
	if err != nil {
		return nil, fmt.Errorf("whpx: assemble common exception path: %w", err)
	}
	if x64CodeOffCommon+len(common)+2 > pageSize {
		return nil, fmt.Errorf("whpx: common exception path is %d bytes and overflows the page", len(common))
	}
	copy(s.Code[x64CodeOffCommon:], common)
	s.CommonEnd = x64CodeOffCommon + len(common)
	// Two consecutive HLT instructions for the startup auto-advance probe.
	s.ProbeHalt = s.CommonEnd
	s.Code[s.ProbeHalt] = 0xF4
	s.Code[s.ProbeHalt+1] = 0xF4

	// GDT.
	gdt := s.Sys[x64SysOffGDT:]
	for i, d := range []uint64{
		0,
		x64DescAttrCode32,
		x64DescAttrCode64,
		x64DescAttrData,
		x64DescAttrUCode32,
		x64DescAttrUData,
		x64DescAttrUCode64,
	} {
		binary.LittleEndian.PutUint64(gdt[i*8:], d)
	}

	// IDT. Every gate is an interrupt gate with DPL 0, so INT n from user
	// mode raises #GP like a kernel without 32-bit emulation.
	idt := s.Sys[x64SysOffIDT:]
	for v := range x64IDTVectors {
		target := layout.code() + uint64(x64CodeOffExcStubs+v*x64ExcStubSize)
		g := hvcommon.IDTGate(target, 0)
		copy(idt[v*16:], g[:])
	}
	return s, nil
}

// x64InitTSS writes the task state segment of one virtual processor into its
// CommPage. Only RSP0 and the I/O map base are meaningful.
func x64InitTSS(page *CommPage, commVA uint64) {
	hvcommon.FillTSS(page.TSS[:], commVA+commStackTop)
}

// x86Cond is the low nibble of a Jcc opcode.
type x86Cond byte

const (
	x86CondZ  x86Cond = 0x4
	x86CondNZ x86Cond = 0x5
)

// x86Asm assembles the small instruction subset that the stubs use.
type x86Asm struct {
	buf    []byte
	labels map[string]int
	fixups []x86Fixup
}

type x86Fixup struct {
	at    int
	label string
}

func newX86Asm() *x86Asm {
	return &x86Asm{labels: make(map[string]int)}
}

func (a *x86Asm) pos() int { return len(a.buf) }

func (a *x86Asm) emit(b ...byte) { a.buf = append(a.buf, b...) }

func (a *x86Asm) emit32(v uint32) {
	a.buf = binary.LittleEndian.AppendUint32(a.buf, v)
}

func (a *x86Asm) label(name string) { a.labels[name] = len(a.buf) }

// movGSFromReg emits MOV [gs:disp], r64.
func (a *x86Asm) movGSFromReg(disp int32, reg int) {
	a.buf = hvcommon.AppendMovToGS(a.buf, reg, uint32(disp))
}

// movRegFromGS emits MOV r64, [gs:disp].
func (a *x86Asm) movRegFromGS(reg int, disp int32) {
	a.buf = hvcommon.AppendMovFromGS(a.buf, reg, uint32(disp))
}

// movGSImm32 emits MOV DWORD [gs:disp], imm32.
func (a *x86Asm) movGSImm32(disp int32, imm uint32) {
	a.emit(0x65, 0xC7)
	a.buf = hvcommon.AppendGSOperand(a.buf, 0, uint32(disp))
	a.emit32(imm)
}

// testGSImm32 emits TEST DWORD [gs:disp], imm32.
func (a *x86Asm) testGSImm32(disp int32, imm uint32) {
	a.emit(0x65, 0xF7)
	a.buf = hvcommon.AppendGSOperand(a.buf, 0, uint32(disp))
	a.emit32(imm)
}

// pushGS emits PUSH QWORD [gs:disp].
func (a *x86Asm) pushGS(disp int32) { a.buf = hvcommon.AppendPushGS(a.buf, uint32(disp)) }

// testRSPByte emits TEST BYTE [rsp+disp8], imm8.
func (a *x86Asm) testRSPByte(disp int8, imm byte) {
	a.emit(0xF6, 0x44, 0x24, byte(disp), imm)
}

func (a *x86Asm) pushImm8(v byte) { a.emit(0x6A, v) }
func (a *x86Asm) popRAX()         { a.emit(0x58) }
func (a *x86Asm) hlt()            { a.buf = hvcommon.AppendHlt(a.buf) }
func (a *x86Asm) swapgs()         { a.buf = hvcommon.AppendSwapgs(a.buf) }
func (a *x86Asm) sysretq()        { a.emit(0x48, 0x0F, 0x07) }
func (a *x86Asm) iretq()          { a.buf = hvcommon.AppendIretq(a.buf) }
func (a *x86Asm) movCR3FromRAX()  { a.emit(0x0F, 0x22, 0xD8) }
func (a *x86Asm) movRAXFromCR2()  { a.emit(0x0F, 0x20, 0xD0) }
func (a *x86Asm) rdfsbaseRAX()    { a.emit(0xF3, 0x48, 0x0F, 0xAE, 0xC0) }
func (a *x86Asm) rdgsbaseRAX()    { a.emit(0xF3, 0x48, 0x0F, 0xAE, 0xC8) }
func (a *x86Asm) wrfsbaseRAX()    { a.emit(0xF3, 0x48, 0x0F, 0xAE, 0xD0) }
func (a *x86Asm) wrgsbaseRAX()    { a.emit(0xF3, 0x48, 0x0F, 0xAE, 0xD8) }
func (a *x86Asm) jmpRel32(rel int32) {
	a.emit(0xE9)
	a.emit32(uint32(rel))
}

// jcc32 emits a conditional jump with a 32-bit displacement to a label.
func (a *x86Asm) jcc32(cond x86Cond, label string) {
	a.emit(0x0F, 0x80|byte(cond))
	a.fixups = append(a.fixups, x86Fixup{at: len(a.buf), label: label})
	a.emit32(0)
}

// finish resolves the jumps and returns the code.
func (a *x86Asm) finish() ([]byte, error) {
	for _, f := range a.fixups {
		target, ok := a.labels[f.label]
		if !ok {
			return nil, fmt.Errorf("undefined label %q", f.label)
		}
		binary.LittleEndian.PutUint32(a.buf[f.at:], uint32(int32(target-(f.at+4))))
	}
	return a.buf, nil
}
