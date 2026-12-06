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

//go:build windows && amd64

package whpx

import (
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/arch"
)

var (
	// syscall
	guestSyscallCode = []byte{0x0F, 0x05}
	// jmp .
	guestLoopCode = []byte{0xEB, 0xFE}
	// movabs rax, [0x10000000]
	guestFaultCode = []byte{0x48, 0xA1, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00}
	// lfence; rdtsc; shl rdx, 32; or rax, rdx; mov r8, rax; mov eax, 39; syscall
	guestReadCounterCode = []byte{
		0x0F, 0xAE, 0xE8, // lfence
		0x0F, 0x31, // rdtsc
		0x48, 0xC1, 0xE2, 0x20, // shl rdx, 32
		0x48, 0x09, 0xD0, // or rax, rdx
		0x49, 0x89, 0xC0, // mov r8, rax
		0xB8, 0x27, 0x00, 0x00, 0x00, // mov eax, 39
		0x0F, 0x05, // syscall
	}
)

func guestCounterResult(ac *arch.Context64) uint64 {
	return ac.StateData().Regs.R8
}

func setGuestEntry(ac *arch.Context64, pc uintptr) {
	r := &ac.StateData().Regs
	r.Rip = uint64(pc)
	r.Rsp = 0x7FFF0000
	r.Rax = 39
	r.Eflags = 0x202
	r.Rcx, r.R11 = r.Rip, r.Eflags
}

// guestVectorProbeCode reads the CPUID bits and XCR0 that the guest sees:
// R8 = CPUID.1:ECX, R9 = CPUID.(7,0):EBX, R10 = XCR0[31:0].
var guestVectorProbeCode = bytes.Join([][]byte{
	{0xB8, 0x01, 0x00, 0x00, 0x00}, // mov eax, 1
	{0x0F, 0xA2},                   // cpuid
	{0x49, 0x89, 0xC8},             // mov r8, rcx
	{0xB8, 0x07, 0x00, 0x00, 0x00}, // mov eax, 7
	{0x31, 0xC9},                   // xor ecx, ecx
	{0x0F, 0xA2},                   // cpuid
	{0x49, 0x89, 0xD9},             // mov r9, rbx
	{0x31, 0xC9},                   // xor ecx, ecx
	{0x0F, 0x01, 0xD0},             // xgetbv
	{0x49, 0x89, 0xC2},             // mov r10, rax
	{0x0F, 0x05},                   // syscall
}, nil)

// guestYMMCode fills YMM0 with ones, stops at a system call, and then moves
// the upper half of YMM0 into RAX before a second system call.
var guestYMMCode = bytes.Join([][]byte{
	{0xC5, 0xFC, 0xC2, 0xC0, 0x00},       // vcmpeqps ymm0, ymm0, ymm0
	{0x0F, 0x05},                         // syscall
	{0xC4, 0xE3, 0x7D, 0x19, 0xC1, 0x01}, // vextractf128 xmm1, ymm0, 1
	{0x66, 0x48, 0x0F, 0x7E, 0xC8},       // movq rax, xmm1
	{0x0F, 0x05},                         // syscall
}, nil)

// guestZMMCode is guestYMMCode for the upper 256 bits of ZMM0.
var guestZMMCode = bytes.Join([][]byte{
	{0x62, 0xF3, 0x7D, 0x48, 0x25, 0xC0, 0xFF}, // vpternlogd zmm0, zmm0, zmm0, 0xff
	{0x0F, 0x05}, // syscall
	{0x62, 0xF3, 0xFD, 0x48, 0x3B, 0xC1, 0x01}, // vextracti64x4 ymm1, zmm0, 1
	{0xC4, 0xE3, 0x7D, 0x39, 0xC9, 0x01},       // vextracti128 xmm1, ymm1, 1
	{0x66, 0x48, 0x0F, 0x7E, 0xC8},             // movq rax, xmm1
	{0x0F, 0x05},                               // syscall
}, nil)

func TestRealGuestCPUIDMatchesXCR0(t *testing.T) {
	p := newRealPlatform(t)
	c, mm, ac := realGuest(t, p, guestVectorProbeCode)
	if sig, _, err := c.Switch(nil, mm, ac, -1); err != nil || sig != nil {
		t.Fatalf("Switch returned %v, %v", sig, err)
	}
	r := &ac.StateData().Regs
	leaf1, leaf7, xcr0 := uint32(r.R8), uint32(r.R9), r.R10&0xFFFF_FFFF
	t.Logf("CPUID.1:ECX=%#x CPUID.7:EBX=%#x XCR0=%#x ProcessorXsaveFeatures=%#x", leaf1, leaf7, xcr0, p.info.xsaveFeatures)
	if xcr0 != p.vec.xcr0 {
		t.Errorf("guest XCR0 = %#x, want the selected %#x", xcr0, p.vec.xcr0)
	}
	const (
		osxsave = 1 << 27
		avx     = 1 << 28
		avx2    = 1 << 5
		avx512f = 1 << 16
		mpx     = 1 << 14
	)
	if leaf1&osxsave == 0 {
		t.Error("CPUID reports OSXSAVE clear")
	}
	if (leaf1&avx != 0) != (xcr0&xcr0AVX != 0) {
		t.Errorf("CPUID AVX is %v, XCR0 AVX is %v", leaf1&avx != 0, xcr0&xcr0AVX != 0)
	}
	if leaf7&avx2 != 0 && xcr0&xcr0AVX == 0 {
		t.Error("CPUID reports AVX2, and XCR0 does not enable the AVX state")
	}
	if (leaf7&avx512f != 0) != (xcr0&xcr0AVX512 == xcr0AVX512) {
		t.Errorf("CPUID AVX512F is %v, XCR0 AVX-512 state is %#x", leaf7&avx512f != 0, xcr0&xcr0AVX512)
	}
	if leaf7&mpx != 0 {
		t.Error("CPUID reports MPX, whose state the platform does not save")
	}
}

// runUpperHalf runs code that sets a vector register, moves the state out of
// the processor between its two system calls, and returns RAX of the end.
func runUpperHalf(t *testing.T, p *Platform, code []byte) uint64 {
	t.Helper()
	limitVPs(p, 1)
	c, mm, ac := realGuest(t, p, code)
	if sig, _, err := c.Switch(nil, mm, ac, -1); err != nil || sig != nil {
		t.Fatalf("first Switch returned %v, %v", sig, err)
	}
	// Signal delivery and ptrace pull the state into the Sentry and push it
	// back.
	if err := c.PullFullState(nil, ac); err != nil {
		t.Fatalf("PullFullState: %v", err)
	}
	c.FullStateChanged()
	// A second Context takes the only processor, so the state of c moves to
	// its saved buffer and back.
	other, otherMM, otherAC := realGuest(t, p, guestSyscallCode)
	if sig, _, err := other.Switch(nil, otherMM, otherAC, -1); err != nil || sig != nil {
		t.Fatalf("Switch of the second Context returned %v, %v", sig, err)
	}
	if sig, _, err := c.Switch(nil, mm, ac, -1); err != nil || sig != nil {
		t.Fatalf("second Switch returned %v, %v", sig, err)
	}
	return ac.StateData().Regs.Rax
}

func TestRealYMMSurvivesTheSentryAndProcessorSharing(t *testing.T) {
	p := newRealPlatform(t)
	if p.vec.xcr0&xcr0AVX == 0 {
		t.Skipf("the guest XCR0 %#x has no AVX state", p.vec.xcr0)
	}
	if got := runUpperHalf(t, p, guestYMMCode); got != ^uint64(0) {
		t.Errorf("upper half of YMM0 = %#x, want all ones", got)
	}
}

func TestRealZMMSurvivesTheSentryAndProcessorSharing(t *testing.T) {
	p := newRealPlatform(t)
	if p.vec.xcr0&xcr0AVX512 != xcr0AVX512 {
		t.Skipf("the guest XCR0 %#x has no AVX-512 state", p.vec.xcr0)
	}
	if got := runUpperHalf(t, p, guestZMMCode); got != ^uint64(0) {
		t.Errorf("upper 256 bits of ZMM0 = %#x, want all ones", got)
	}
}

func checkSyscallExit(t *testing.T, ac *arch.Context64) {
	t.Helper()
	r := &ac.StateData().Regs
	if r.Rax != 39 || r.Orig_rax != 39 || r.Rip != guestCodeAddr+2 || r.Rcx != guestCodeAddr+2 {
		t.Errorf("after SYSCALL: rax=%d orig=%d rip=%#x rcx=%#x", r.Rax, r.Orig_rax, r.Rip, r.Rcx)
	}
}

// guestSegBaseCode loads [fs:0] into RAX and [gs:0] into RDX twice across two
// SYSCALLs so steady-state resume (zero setRegs under haltAutoResume) and
// hardware FS_BASE/GS_BASE switching are verified inside the real guest.
func guestSegBaseCode(fsOff, gsOff int, fsWord, gsWord uint64) []byte {
	code := bytes.Join([][]byte{
		{0x64, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00}, // mov rax, [fs:0]
		{0x65, 0x48, 0x8B, 0x14, 0x25, 0x00, 0x00, 0x00, 0x00}, // mov rdx, [gs:0]
		{0x0F, 0x05}, // syscall #1
		{0x64, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00}, // mov rax, [fs:0]
		{0x65, 0x48, 0x8B, 0x14, 0x25, 0x00, 0x00, 0x00, 0x00}, // mov rdx, [gs:0]
		{0x0F, 0x05}, // syscall #2
	}, nil)
	page := make([]byte, 0x100)
	copy(page, code)
	binary.LittleEndian.PutUint64(page[fsOff:], fsWord)
	binary.LittleEndian.PutUint64(page[gsOff:], gsWord)
	return page
}

// guestFSGSBaseInsnCode exercises Ring-3 RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE.
var guestFSGSBaseInsnCode = bytes.Join([][]byte{
	{0xF3, 0x48, 0x0F, 0xAE, 0xC0}, // rdfsbase rax
	{0xF3, 0x48, 0x0F, 0xAE, 0xCA}, // rdgsbase rdx
	{0x0F, 0x05},                   // syscall #1
	{0xF3, 0x49, 0x0F, 0xAE, 0xD0}, // wrfsbase r8
	{0xF3, 0x49, 0x0F, 0xAE, 0xD9}, // wrgsbase r9
	{0x0F, 0x05},                   // syscall #2
}, nil)

// TestRealHaltAutoResumeAndFSGSBase verifies steady-state syscall resumes,
// hardware FS_BASE and GS_BASE switching across threads sharing one VP, and
// Ring-3 WRFSBASE/WRGSBASE capture when CR4.FSGSBASE is enabled.
func TestRealHaltAutoResumeAndFSGSBase(t *testing.T) {
	p := newRealPlatform(t)
	t.Logf("WHPX capabilities: haltAutoResume=%v haltExitAtInsn=%v fsgsbase=%v",
		p.haltAutoResume, p.haltExitAtInsn, p.fsgsbase)

	limitVPs(p, 1)
	const (
		fsWordA uint64 = 0xA1A2A3A4A5A6A7A8
		gsWordA uint64 = 0xB1B2B3B4B5B6B7B8
		fsWordB uint64 = 0xC1C2C3C4C5C6C7C8
		gsWordB uint64 = 0xD1D2D3D4D5D6D7D8
	)
	a, mmA, acA := realGuest(t, p, guestSegBaseCode(0x80, 0x90, fsWordA, gsWordA))
	b, mmB, acB := realGuest(t, p, guestSegBaseCode(0xA0, 0xB0, fsWordB, gsWordB))
	// Give A and B distinct FS_BASE and GS_BASE addresses so every switch
	// between A and B must reload both segment bases on VP 0.
	acA.StateData().Regs.Fs_base = guestCodeAddr + 0x80
	acA.StateData().Regs.Gs_base = guestCodeAddr + 0x90
	acB.StateData().Regs.Fs_base = guestCodeAddr + 0xA0
	acB.StateData().Regs.Gs_base = guestCodeAddr + 0xB0

	for step := range 2 {
		if sig, _, err := a.Switch(nil, mmA, acA, -1); err != nil || sig != nil {
			t.Fatalf("a Switch %d: sig=%v err=%v", step, sig, err)
		}
		if r := &acA.StateData().Regs; r.Rax != fsWordA || r.Rdx != gsWordA {
			t.Fatalf("a step %d read ([fs:0]=%#x, [gs:0]=%#x), want (%#x, %#x)", step, r.Rax, r.Rdx, fsWordA, gsWordA)
		}
		if sig, _, err := b.Switch(nil, mmB, acB, -1); err != nil || sig != nil {
			t.Fatalf("b Switch %d: sig=%v err=%v", step, sig, err)
		}
		if r := &acB.StateData().Regs; r.Rax != fsWordB || r.Rdx != gsWordB {
			t.Fatalf("b step %d read ([fs:0]=%#x, [gs:0]=%#x), want (%#x, %#x)", step, r.Rax, r.Rdx, fsWordB, gsWordB)
		}
	}

	if !p.fsgsbase {
		return
	}
	c, mmC, acC := realGuest(t, p, guestFSGSBaseInsnCode)
	const (
		initFS    = 0x7F0000011000
		initGS    = 0x7F0000022000
		mutatedFS = 0x7F0000033000
		mutatedGS = 0x7F0000044000
	)
	r := &acC.StateData().Regs
	r.Fs_base, r.Gs_base = initFS, initGS
	if sig, _, err := c.Switch(nil, mmC, acC, -1); err != nil || sig != nil {
		t.Fatalf("fsgsbase read Switch: sig=%v err=%v", sig, err)
	}
	if r.Rax != initFS || r.Rdx != initGS {
		t.Fatalf("Ring-3 RDFSBASE/RDGSBASE = (%#x, %#x), want (%#x, %#x)", r.Rax, r.Rdx, initFS, initGS)
	}
	r.R8, r.R9 = mutatedFS, mutatedGS
	if sig, _, err := c.Switch(nil, mmC, acC, -1); err != nil || sig != nil {
		t.Fatalf("fsgsbase write Switch: sig=%v err=%v", sig, err)
	}
	if r.Fs_base != mutatedFS || r.Gs_base != mutatedGS {
		t.Fatalf("after Ring-3 WRFSBASE/WRGSBASE: (Fs_base=%#x, Gs_base=%#x), want (%#x, %#x)",
			r.Fs_base, r.Gs_base, mutatedFS, mutatedGS)
	}
}
