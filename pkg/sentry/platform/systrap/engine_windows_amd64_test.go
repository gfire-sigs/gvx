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

package systrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

// TestFSBaseIsRepairedAfterPreemption runs a loop that reads through %fs for
// long enough that Windows switches the thread out. The switch resets the FS
// base, the next read faults at a low address, and the engine loads the base
// again. The sum proves that no read returned a wrong value.
func TestFSBaseIsRepairedAfterPreemption(t *testing.T) {
	r := newRig(t, newPlatform(t))
	const iterations = 1_500_000_000
	loop := imm64([]byte{0x48, 0xB9}, iterations)                 // mov rcx, iterations
	loop = append(loop, 0x31, 0xDB)                               // xor ebx, ebx
	loop = append(loop, 0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0) // loop: mov rax, fs:[0]
	loop = append(loop, 0x48, 0x01, 0xC3)                         // add rbx, rax
	loop = append(loop, 0x48, 0xFF, 0xC9)                         // dec rcx
	loop = append(loop, 0x75, 0xEF)                               // jnz loop (back 17 bytes)
	r.program(loop, gSyscall(93))
	page := r.mapPage(dataVA, hostarch.ReadWrite)
	store64(page, 7)
	setTLSBase(r.ac, dataVA)
	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
	if got, want := regAcc(r.ac), uint64(7*iterations); got != want {
		t.Errorf("sum = %d, want %d", got, want)
	}
	t.Logf("the engine repaired the FS base %d times", r.as.sp.fsRepairs.Load())
}

// TestInstructionCrossesBlockBoundary runs an instruction whose first bytes
// end one block and whose last bytes start the next block. The first block is
// executable when the fetch of the next block faults, so pc stays in a block
// that needs no patch. The engine must patch the block that the fault names.
// A guest that runs a pipeline of a shell hit this fault in a call
// instruction.
func TestInstructionCrossesBlockBoundary(t *testing.T) {
	r := newRig(t, newPlatform(t))
	movabs := imm64([]byte{0x48, 0xB8}, 93) // mov rax, 93: ten bytes.
	const inFirst = 4
	first := make([]byte, blockSize)
	for i := range first {
		first[i] = 0x90 // nop
	}
	copy(first[blockSize-inFirst:], movabs[:inFirst])
	second := append(append([]byte(nil), movabs[inFirst:]...), 0x0F, 0x05)
	r.mapPage(codeVA, execAccess, first)
	r.mapPage(codeVA+blockSize, execAccess, second)
	r.mapPage(stackVA, hostarch.ReadWrite)
	r.ac.SetIP(codeVA)
	r.ac.SetStack(stackVA + blockSize - 0x100)

	// A livelock of faults would block Switch for good, so a timer stops it.
	stop := time.AfterFunc(30*time.Second, r.ctx.Interrupt)
	defer stop.Stop()
	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
}

// TestFastPathResumeBehindPatchedSyscall starts a thread at the return address
// of a SYSCALL that the patcher replaced with a JMP. A new thread of clone and
// a sigreturn to an interrupted system call do this. The JMP overwrote the
// bytes at that address, so the thread must continue in the slot tail, run the
// relocated instruction, and go on behind it. A real Go guest crashed in the
// child of clone before this rule.
//
// The test resumes behind every one of many sites. Each site has its own slot,
// so the bytes of its JMP differ. A resume at the raw address executes those
// bytes as code, and the chance that all of them run without a fault and keep
// the count is negligible.
func TestFastPathResumeBehindPatchedSyscall(t *testing.T) {
	const sites = 12
	r := newRig(t, newFastPlatform(t))
	inc := []byte{0x48, 0xFF, 0xC3} // inc rbx
	var prog []byte
	var returns []uint64
	for range sites {
		prog = append(prog, gSyscall(1)...)
		returns = append(returns, codeVA+uint64(len(prog)))
		prog = append(prog, inc...)
	}
	prog = append(prog, gSyscall(3)...)
	r.program(prog)

	// runToExit continues after each system call 1 until system call 3.
	runToExit := func() {
		t.Helper()
		for {
			si, _, err := r.run()
			if si == nil && err == nil && regNr(r.ac) == 1 {
				continue
			}
			mustSyscall(t, si, err, 3, r.ac)
			return
		}
	}
	runToExit()
	if got := regAcc(r.ac); got != sites {
		t.Fatalf("the first pass counted %d, want %d", got, sites)
	}
	for i, ret := range returns {
		r.as.mu.Lock()
		_, ok := r.as.jumpTailLocked(ret, nil)
		r.as.mu.Unlock()
		if !ok {
			t.Fatalf("the SYSCALL before %#x did not become a JMP", ret)
		}
		// Continue at the return address, as the child of a clone does. The
		// Sentry never writes the island address to the registers.
		r.ac.StateData().Regs.Rbx = 0
		r.ac.SetIP(uintptr(ret))
		runToExit()
		if got, want := regAcc(r.ac), uint64(sites-i); got != want {
			t.Errorf("resume behind site %d (%#x): the relocated instructions ran %d times, want %d", i, ret, got, want)
		}
	}

	// Simulate the child of fork: a fresh address space where the block is still
	// in blockData when the thread starts at the return address of a SYSCALL.
	// The first execute fault patches the block under the thread and must redirect
	// the program counter to the new slot tail.
	rFork := newRig(t, r.p)
	rFork.program(prog)
	rFork.ac.StateData().Regs.Rbx = 0
	rFork.ac.SetIP(uintptr(returns[0]))
	for {
		si, _, err := rFork.run()
		if si == nil && err == nil && regNr(rFork.ac) == 1 {
			continue
		}
		mustSyscall(t, si, err, 3, rFork.ac)
		break
	}
	if got := regAcc(rFork.ac); got != sites {
		t.Errorf("fork child resume behind site 0 on unpatched block: relocated instructions ran %d times, want %d", got, sites)
	}
}

// TestNearZeroBase checks which faults look like an access through a lost FS
// base. A positive offset from a zero base lies below the lowest guest
// address. A real guest address never counts, so a static executable at
// 0x400000 can use its own TLS block when the low window exists.
func TestNearZeroBase(t *testing.T) {
	for _, tc := range []struct {
		name     string
		guestMin uint64
		addr     uint64
		want     bool
	}{
		{"high window only, zero base", winBase, 0, true},
		{"high window only, small offset", winBase, 0x28, true},
		{"high window only, offset of a large TLS block", winBase, 0x100000, true},
		{"high window only, a guest address", winBase, winBase, false},
		{"low window, small offset", lowBase, 0x28, true},
		{"low window, last address below the guest range", lowBase, lowBase - 1, true},
		{"low window, lowest guest address", lowBase, lowBase, false},
		{"low window, address in a static executable", lowBase, 0x400000, false},
		{"low window, small negative offset", lowBase, ^uint64(0) - 7, true},
		{"high window only, small negative offset", winBase, ^uint64(0) - 0xfff, true},
		{"low window, a high guest address", lowBase, 0x7e4a080dfb28, false},
	} {
		if got := nearZeroBase(tc.addr, tc.guestMin); got != tc.want {
			t.Errorf("%s: nearZeroBase(%#x, %#x) = %v, want %v", tc.name, tc.addr, tc.guestMin, got, tc.want)
		}
	}
}

// TestFastPathTLSAndGSMovSlots verifies that RDFSBASE, RDGSBASE, and GS-segment
// MOV instructions execute through trampoline island slots without modifying
// RFLAGS, and that a faulting GS MOV restores the scratch register and reports
// SIGSEGV at the guest instruction address.
func TestFastPathTLSAndGSMovSlots(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	page := r.mapPage(dataVA, hostarch.ReadWrite)
	store64(page[0x28:], 0x1122_3344_5566_7788)

	var prog []byte
	prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)                // mov rax, dataVA
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD8)                        // wrgsbase rax
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xCB)                        // rdgsbase rbx
	prog = append(prog, 0x65, 0x4C, 0x8B, 0x24, 0x25, 0x28, 0, 0, 0)         // mov r12, gs:[0x28]
	prog = append(prog, imm64([]byte{0x49, 0xBD}, 0xDEAD_BEEF_CAFE_0001)...) // mov r13, 0xdeadbeefcafe0001
	prog = append(prog, 0x65, 0x4C, 0x89, 0x2C, 0x25, 0x30, 0, 0, 0)         // mov gs:[0x30], r13
	prog = append(prog, 0x65, 0x4C, 0x8B, 0x34, 0x25, 0x30, 0, 0, 0)         // mov r14, gs:[0x30]
	prog = append(prog, gSyscall(93)...)
	r.program(prog)

	si, _, err := r.run()
	mustSyscall(t, si, err, 93, r.ac)
	regs := &r.ac.StateData().Regs
	if regs.Rbx != dataVA {
		t.Errorf("rdgsbase rbx = %#x, want %#x", regs.Rbx, uint64(dataVA))
	}
	if regs.R12 != 0x1122_3344_5566_7788 {
		t.Errorf("mov r12, gs:[0x28] = %#x, want 0x1122334455667788", regs.R12)
	}
	if regs.R14 != 0xDEAD_BEEF_CAFE_0001 {
		t.Errorf("mov r14, gs:[0x30] = %#x, want 0xdeadbeefcafe0001", regs.R14)
	}

	// Verify that a faulting GS MOV with Gs_base == 0 preserves the destination
	// register and reports SIGSEGV at the guest instruction address.
	rFault := newRig(t, r.p)
	var faultProg []byte
	faultProg = append(faultProg, imm64([]byte{0x49, 0xBC}, 0xABCD_1234_5678_9000)...) // mov r12, sentinel
	faultSite := codeVA + uint64(len(faultProg))
	faultProg = append(faultProg, 0x65, 0x4C, 0x8B, 0x24, 0x25, 0x28, 0, 0, 0) // mov r12, gs:[0x28]
	faultProg = append(faultProg, gSyscall(93)...)
	rFault.program(faultProg)

	si, _, err = rFault.run()
	if si == nil || err == nil {
		t.Fatalf("expected SIGSEGV from GS load with zero base, got si=%v err=%v", si, err)
	}
	fregs := &rFault.ac.StateData().Regs
	if fregs.Rip != faultSite {
		t.Errorf("fault RIP = %#x, want %#x", fregs.Rip, faultSite)
	}
	if fregs.R12 != 0xABCD_1234_5678_9000 {
		t.Errorf("fault clobbered r12 = %#x, want 0xabcd123456789000", fregs.R12)
	}
	if si.Addr() != 0x28 {
		t.Errorf("fault addr = %#x, want 0x28", si.Addr())
	}
}

// preWindowGuest is a loop whose SYSCALL has the shape of the cancellation
// point of musl: instructions that carry the plan stand in front of the
// SYSCALL, and a jump follows it. The post plan fails on the jump, so only the
// pre-window can patch the SYSCALL. The loop counts in RBX and enters the
// system call 1.
type preWindowGuest struct {
	code []byte
	// start is the guest address of the first instruction of the window, which
	// the JMP replaces. site is the guest address of the SYSCALL.
	start, site uint64
}

// newPreWindowGuest returns a guest whose window holds the instructions of
// window, with at least five bytes.
func newPreWindowGuest(window ...[]byte) preWindowGuest {
	code := nops(64)
	loop := len(code)
	code = append(code, 0x48, 0xFF, 0xC3) // inc rbx
	code = append(code, 0xB8, 1, 0, 0, 0) // mov eax, 1
	start := len(code)
	for _, w := range window {
		code = append(code, w...)
	}
	site := len(code)
	code = append(code, 0x0F, 0x05)                           // syscall
	code = append(code, 0xEB, byte(int8(loop-(len(code)+2)))) // jmp loop
	return preWindowGuest{code: code, start: codeVA + uint64(start), site: codeVA + uint64(site)}
}

// movStackRbx is `mov [rsp+8], rbx`, which stores the count where a signal
// frame of musl keeps the cancellation state.
var movStackRbx = []byte{0x48, 0x89, 0x5C, 0x24, 0x08}

const preWindowSP = stackVA + blockSize - 0x100

// mapInto maps the guest and its stack and points the registers at the loop. It
// returns the Sentry view of the stack page.
func (g preWindowGuest) mapInto(r *rig) []byte {
	r.mapPage(codeVA, execAccess, g.code)
	stack := r.mapPage(stackVA, hostarch.ReadWrite)
	r.ac.SetIP(codeVA)
	r.ac.SetStack(preWindowSP)
	return stack
}

// stackWord reads the word at the guest address va of the stack page.
func stackWord(stack []byte, va uint64) uint64 { return load64(stack[va-stackVA:]) }

// TestFastPathPreWindowServesEverySystemCall runs the guest through 2000
// system calls. Every call must take the fast path, and the instruction in
// the window must run before each one.
func TestFastPathPreWindowServesEverySystemCall(t *testing.T) {
	g := newPreWindowGuest(movStackRbx)
	r := newRig(t, newFastPlatform(t))
	stack := g.mapInto(r)
	const calls = 2000
	for i := uint64(1); i <= calls; i++ {
		si, _, err := r.run()
		mustSyscall(t, si, err, 1, r.ac)
		if got := regPC(r.ac); got != g.site+2 {
			t.Fatalf("call %d: the guest pc is %#x, want %#x behind the SYSCALL", i, got, g.site+2)
		}
		if got := stackWord(stack, preWindowSP+8); got != i {
			t.Fatalf("call %d: the instruction in the window stored %d", i, got)
		}
		if got := regAcc(r.ac); got != i {
			t.Fatalf("call %d: the loop counted %d", i, got)
		}
	}
	f := fastStats(t, r)
	if got := f.traps.Load(); got != calls {
		t.Errorf("the fast path served %d of %d system calls", got, calls)
	}
	if got := f.colds.Load(); got != 0 {
		t.Errorf("%d resumes ended in a debug stop, want none", got)
	}
	if s, ok := r.as.siteAt(g.start); !ok || s.kind != winSiteJumpBefore {
		t.Errorf("site at the window = %+v, %v, want winSiteJumpBefore", s, ok)
	}
	if s, ok := r.as.siteAt(g.site); !ok || s.kind != amd64SiteSyscall || s.entry == 0 {
		t.Errorf("site at the SYSCALL = %+v, %v, want a trap with a slot entry", s, ok)
	}
}

// TestPreWindowFaultReportsTheOriginalAddress makes the second instruction of
// the window fault on a stack page that is not mapped. The slot runs that
// instruction, so the stop lies in the island. The guest must see the address
// of the instruction in the original code. After the Sentry maps the page, the
// guest continues at that instruction, and the first instruction of the window
// does not run again.
func TestPreWindowFaultReportsTheOriginalAddress(t *testing.T) {
	g := newPreWindowGuest(
		[]byte{0x48, 0x89, 0xDA}, // mov rdx, rbx
		movStackRbx,
	)
	r := newRig(t, newFastPlatform(t))
	r.mapPage(codeVA, execAccess, g.code)
	const sp = stackVA + 0x800 // the page at stackVA is not mapped
	r.ac.SetIP(codeVA)
	r.ac.SetStack(sp)

	si, at, err := r.run()
	wantSignal(t, si, err, linux.SIGSEGV)
	if at != hostarch.Write || si.Addr() != sp+8 {
		t.Fatalf("fault = access %v addr %#x, want a write at %#x", at, si.Addr(), uint64(sp+8))
	}
	pc := regPC(r.ac)
	if r.as.inIsland(pc) {
		t.Fatalf("the guest pc %#x lies in an island", pc)
	}
	if want := g.start + 3; pc != want {
		t.Fatalf("the guest pc is %#x, want %#x of the faulting instruction", pc, want)
	}
	if got := regArg(r.ac, 2); got != 1 {
		t.Fatalf("rdx = %d after the first instruction, want 1", got)
	}

	// The Sentry changes RBX and maps the page. A guest that runs the first
	// instruction again would copy the new value to RDX.
	r.ac.StateData().Regs.Rbx = 999
	stack := r.mapPage(stackVA, hostarch.ReadWrite)
	si, _, err = r.run()
	mustSyscall(t, si, err, 1, r.ac)
	if got := regArg(r.ac, 2); got != 1 {
		t.Errorf("rdx = %d, the first instruction of the window ran again", got)
	}
	if got := stackWord(stack, sp+8); got != 999 {
		t.Errorf("the stored word = %d, want 999", got)
	}
	if got := regPC(r.ac); got != g.site+2 {
		t.Errorf("the guest pc is %#x, want %#x behind the SYSCALL", got, g.site+2)
	}
}

// TestPreWindowRestartAndSignalHandler restarts a system call the way the
// Sentry does after a signal: the program counter goes back to the SYSCALL. The
// handler and the sigreturn must see guest addresses only. The restart must
// not run the window again, and it stays on the fast path.
func TestPreWindowRestartAndSignalHandler(t *testing.T) {
	g := newPreWindowGuest(movStackRbx)
	r := newRig(t, newFastPlatform(t))
	stack := g.mapInto(r)
	const handlerVA = dataVA
	// mov eax, 2; syscall; nop; nop; nop; nop: the post plan patches this one.
	r.mapPage(handlerVA, execAccess, []byte{0xB8, 2, 0, 0, 0, 0x0F, 0x05, 0x90, 0x90, 0x90, 0x90})

	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)
	if pc := regPC(r.ac); pc != g.site+2 || r.as.inIsland(pc) {
		t.Fatalf("the signal frame would hold pc %#x, want %#x", pc, g.site+2)
	}

	// Deliver a signal at the system call: save the frame with the restart
	// address, and run the handler.
	saved := *r.ac.StateData()
	saved.Regs.Rip = g.site
	r.ac.SetIP(handlerVA)
	si, _, err = r.run()
	mustSyscall(t, si, err, 2, r.ac)

	// sigreturn.
	*r.ac.StateData() = saved
	si, _, err = r.run()
	mustSyscall(t, si, err, 1, r.ac)
	if got := regAcc(r.ac); got != 1 {
		t.Errorf("the restart ran the loop again: RBX = %d, want 1", got)
	}
	if got := stackWord(stack, preWindowSP+8); got != 1 {
		t.Errorf("the restart ran the window again: stored word = %d, want 1", got)
	}
	if pc := regPC(r.ac); pc != g.site+2 {
		t.Errorf("the guest pc after the restart is %#x, want %#x", pc, g.site+2)
	}
	f := fastStats(t, r)
	if got := f.traps.Load(); got != 3 {
		t.Errorf("fast traps = %d, want 3: the restart must enter the slot", got)
	}
}

// TestPreWindowCloneChildStartsBehindTheSyscall starts a second thread at the
// byte behind the SYSCALL of a pre-window, as the child of clone does. The
// bytes there did not change, so the child runs them in place.
func TestPreWindowCloneChildStartsBehindTheSyscall(t *testing.T) {
	g := newPreWindowGuest(movStackRbx)
	r := newRig(t, newFastPlatform(t))
	g.mapInto(r)
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)

	child := r.newThread()
	child.ac.SetIP(uintptr(g.site + 2))
	child.ac.SetStack(preWindowSP - 0x200)
	child.ac.StateData().Regs.Rbx = 40
	si, _, err = child.run()
	mustSyscall(t, si, err, 1, child.ac)
	if got := regAcc(child.ac); got != 41 {
		t.Errorf("the child counted %d, want 41", got)
	}
	if got := regPC(child.ac); got != g.site+2 {
		t.Errorf("the child pc is %#x, want %#x", got, g.site+2)
	}
}

// TestStopThreadReturnsWhenTheThreadFaultsInASlot makes the instruction that a
// slot relocates fault. The thread then stands frozen at the exception inside
// the island, which counts as trap code, until Switch replies. This is the amd64
// form of the deadlock that TestStopThreadReturnsWhenTheThreadWaitsAtAnEvent
// covers on arm64. A hung guest on windows-latest showed it: Switch and the
// interrupter both stood in stopThread, and the thread had one event queued at
// the first instruction of a slot tail.
func TestStopThreadReturnsWhenTheThreadFaultsInASlot(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	// syscall; mov [rsp+8], rax; nop...: the post-window plan relocates the MOV.
	r.program(gSyscall(1), []byte{0x48, 0x89, 0x44, 0x24, 0x08}, nops(16), gSyscall(2))
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)

	// The relocated MOV writes to an address that no page backs.
	const unmapped = 0x7000_5000_0000
	r.ac.StateData().Regs.Rsp = unmapped
	th := r.ctx.th.Load()
	if err := th.start(r.ac, false); err != nil {
		t.Fatal(err)
	}
	if err := th.run(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for th.evQueued.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the relocated MOV raised no event")
		}
		runtime.Gosched()
	}

	r.ctx.kicked.Store(true)
	done := make(chan struct{})
	go func() {
		r.ctx.stopThread(th)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("stopThread did not return while the thread waited at a fault in a slot")
	}

	// Switch serves the fault as a SIGSEGV of the guest.
	r.ctx.kicked.Store(false)
	ev, trapped, err := th.waitNext()
	if err != nil || trapped {
		t.Fatalf("waitNext = (trapped %v, %v), want the fault event", trapped, err)
	}
	out := r.ctx.handleEvent(r.rctx, r.mm, r.as, th, r.ac, ev)
	if !out.done || !errors.Is(out.err, platform.ErrContextSignal) {
		t.Fatalf("the fault ended with %+v, want a signal", out)
	}
}

// TestPatchKeepsTheAddressWhereAThreadContinues drops and patches a block while
// a thread of the stub continues at the return address of a SYSCALL. A
// sigreturn to an interrupted system call, the child of clone, and the return
// from a trap that the debugger served start a thread there. The Sentry cannot
// translate the address for a block that has no patched copy, so the thread
// runs the bytes at that address. A JMP over the SYSCALL covers them, and the
// thread would run the bytes of the JMP as code. A real Go guest died with
// SIGILL in syscall.rawSyscallNoError when another thread patched the page of
// that function between the start and the first fetch.
func TestPatchKeepsTheAddressWhereAThreadContinues(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	inc := []byte{0x48, 0xFF, 0xC3} // inc rbx
	prog := append(gSyscall(1), inc...)
	prog = append(prog, gSyscall(3)...)
	ret := codeVA + uint64(len(gSyscall(1)))
	site := uint16(ret - winSiteLen - codeVA)
	r.program(prog)
	// The first run patches the block and runs to the first system call.
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)
	th := r.ctx.th.Load()

	drop := func() {
		t.Helper()
		r.as.mu.Lock()
		defer r.as.mu.Unlock()
		if blk := r.as.blocks[codeVA]; blk == nil || blk.state != blockExec {
			t.Fatalf("the block is not executable before the drop")
		} else if err := r.as.returnToDataLocked(blk); err != nil {
			t.Fatalf("returnToDataLocked: %v", err)
		}
	}
	// patched patches the block and returns the site and the bytes that the
	// copy holds at ret.
	patched := func() (siteInfo, []byte) {
		t.Helper()
		if err := r.as.patchBlock(r.rctx, r.mm, codeVA); err != nil {
			t.Fatalf("patchBlock: %v", err)
		}
		r.as.mu.Lock()
		defer r.as.mu.Unlock()
		blk := r.as.blocks[codeVA]
		return blk.sites[site], bytes.Clone(blk.priv.bytes()[ret-codeVA : ret-codeVA+uint64(len(inc))])
	}

	// A thread continues behind the SYSCALL in a block without a copy. The
	// patch keeps the bytes behind the SYSCALL and the trap at the SYSCALL.
	drop()
	if got := th.continueAt(ret, false); got != ret {
		t.Fatalf("continueAt(%#x) = %#x in a block without a copy, want the address itself", ret, got)
	}
	if s, got := patched(); s.kind == winSiteJump || !bytes.Equal(got, inc) {
		t.Errorf("a patch covered the address %#x where a thread continues: site %+v, bytes % x, want the bytes % x", ret, s, got, inc)
	}

	// A thread that continues outside the bytes of the JMP does not matter.
	for _, pc := range []uint64{codeVA, ret - winSiteLen, ret + uint64(len(inc))} {
		drop()
		th.restartPC.Store(pc)
		if s, _ := patched(); s.kind != winSiteJump {
			t.Errorf("a thread that continues at %#x kept the SYSCALL before %#x as a trap: site %+v", pc, ret, s)
		}
	}

	// The stop of the thread ends its record, and the block gets its JMP.
	drop()
	th.restartPC.Store(0)
	if s, _ := patched(); s.kind != winSiteJump {
		t.Errorf("the SYSCALL before %#x stayed a trap after the thread stopped: site %+v", ret, s)
	}
}

func TestHiddenSyscallInImmediateTrapsInteriorJumpAndPreservesFallthrough(t *testing.T) {
	p := newFastPlatform(t)

	t.Run("fallthrough_preserves_imm64", func(t *testing.T) {
		r := newRig(t, p)
		const wantImm = uint64(0x8877_6655_4433_050F)
		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, imm64([]byte{0x48, 0xB8}, wantImm)...) // movabs rax, 0x887766554433050f
		prog = append(prog, 0x48, 0x89, 0xC3)                      // mov rbx, rax
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := r.ac.StateData().Regs.Rbx; got != wantImm {
			t.Fatalf("movabs rax with embedded 0F 05 loaded %#x, want %#x", got, wantImm)
		}
	})

	t.Run("direct_interior_jump_traps_to_sentry", func(t *testing.T) {
		r := newRig(t, p)
		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, 0xB8, 39, 0, 0, 0) // mov eax, 39
		prog = append(prog, 0xEB, 0x02)        // jmp +2 into the 0F 05 inside movabs rcx, imm64
		exitVA := codeVA + uint64(len(prog)) + 2
		prog = append(prog, 0x48, 0xB9, 0x0F, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90)
		prog = append(prog, 0x0F, 0x0B) // ud2 if host NT syscall ran instead of Sentry trap
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 39, r.ac)
		if got := regPC(r.ac); got != exitVA+2 {
			t.Fatalf("interior jump trapped with Rip=%#x, want %#x", got, exitVA+2)
		}
	})

	t.Run("indirect_interior_jump_traps_to_sentry", func(t *testing.T) {
		r := newRig(t, p)
		var prog []byte
		prog = append(prog, nops(64)...)
		movIdx := 64 + 10 + 5 + 2
		exitVA := codeVA + uint64(movIdx) + 2
		prog = append(prog, imm64([]byte{0x48, 0xB9}, exitVA)...) // movabs rcx, exitVA
		prog = append(prog, 0xB8, 39, 0, 0, 0)                    // mov eax, 39
		prog = append(prog, 0xFF, 0xE1)                           // jmp rcx
		prog = append(prog, 0x48, 0xBA, 0x0F, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90)
		prog = append(prog, 0x0F, 0x0B) // ud2
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 39, r.ac)
		if got := regPC(r.ac); got != exitVA+2 {
			t.Fatalf("indirect interior jump trapped with Rip=%#x, want %#x", got, exitVA+2)
		}
	})

	t.Run("vector_load_with_0f05_disp_runs_in_guard_slot", func(t *testing.T) {
		r := newRig(t, p)
		const vecPageVA = codeVA + 0x10000
		vecPage := r.mapPage(vecPageVA, hostarch.ReadWrite)
		const targetOff = 0x50F
		store64(vecPage[targetOff:], 0x1122_3344_5566_7788)
		store64(vecPage[targetOff+8:], 0x99AA_BBCC_DDEE_FF00)

		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, imm64([]byte{0x48, 0xB9}, vecPageVA)...)        // movabs rcx, vecPageVA
		prog = append(prog, imm64([]byte{0x48, 0xBB}, 0xCAFE_BABE_1234)...) // sentinel in rbx
		// movups xmm0, [rcx + 0x0000050f] (0f 10 81 0f 05 00 00)
		prog = append(prog, 0x0F, 0x10, 0x81, 0x0F, 0x05, 0x00, 0x00)
		// movups [rcx + 0x100], xmm0 (0f 11 81 00 01 00 00)
		prog = append(prog, 0x0F, 0x11, 0x81, 0x00, 0x01, 0x00, 0x00)
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := load64(vecPage[0x100:]); got != 0x1122_3344_5566_7788 {
			t.Fatalf("low qword of stored xmm0 = %#x, want 0x1122334455667788", got)
		}
		if got := load64(vecPage[0x108:]); got != 0x99AA_BBCC_DDEE_FF00 {
			t.Fatalf("high qword of stored xmm0 = %#x, want 0x99aabbccddeeff00", got)
		}
		if got := r.ac.StateData().Regs.Rbx; got != 0xCAFE_BABE_1234 {
			t.Fatalf("scratch execution clobbered RBX = %#x, want 0xcafebabe1234", got)
		}
	})

	t.Run("int2e_traps_with_sigsegv", func(t *testing.T) {
		r := newRig(t, p)
		var prog []byte
		prog = append(prog, nops(64)...)
		intVA := codeVA + uint64(len(prog))
		prog = append(prog, 0xCD, 0x2E) // int 0x2e
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		if si == nil || err == nil || si.Signo != int32(linux.SIGSEGV) {
			t.Fatalf("int 0x2e produced si=%+v err=%v, want SIGSEGV", si, err)
		}
		if got := regPC(r.ac); got != intVA {
			t.Fatalf("int 0x2e Rip = %#x, want %#x", got, intVA)
		}
	})

	t.Run("negative_rip_disp32_with_cd2e_preserves_signed_addr", func(t *testing.T) {
		r := newRig(t, p)
		var prog []byte
		prog = append(prog, nops(64)...)
		leaVA := codeVA + uint64(len(prog))
		// lea rax, [rip - 0x166d133] (48 8d 05 cd 2e 99 fe)
		prog = append(prog, 0x48, 0x8D, 0x05, 0xCD, 0x2E, 0x99, 0xFE)
		prog = append(prog, 0x48, 0x89, 0xC3) // mov rbx, rax
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		want := leaVA + 7 - 0x166d133
		if got := r.ac.StateData().Regs.Rbx; got != want {
			t.Fatalf("lea rax, [rip - 0x166d133] loaded %#x, want %#x", got, want)
		}
	})

	t.Run("negative_disp32_vector_load_runs_in_guard_slot", func(t *testing.T) {
		r := newRig(t, p)
		const vecPageVA = codeVA + 0x10000
		vecPage := r.mapPage(vecPageVA, hostarch.ReadWrite)
		const targetOff = 0xCD
		store64(vecPage[targetOff:], 0x0123_4567_89AB_CDEF)
		store64(vecPage[targetOff+8:], 0xFEDC_BA98_7654_3210)

		var prog []byte
		prog = append(prog, nops(64)...)
		// rcx - 0xd133 == vecPageVA + 0xcd
		prog = append(prog, imm64([]byte{0x48, 0xB9}, vecPageVA+0xD200)...)
		prog = append(prog, imm64([]byte{0x48, 0xBA}, vecPageVA+0x100)...)
		// movups xmm0, [rcx - 0xd133] (0f 10 81 cd 2e ff ff)
		prog = append(prog, 0x0F, 0x10, 0x81, 0xCD, 0x2E, 0xFF, 0xFF)
		// movups [rdx], xmm0 (0f 11 02)
		prog = append(prog, 0x0F, 0x11, 0x02)
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := load64(vecPage[0x100:]); got != 0x0123_4567_89AB_CDEF {
			t.Fatalf("low qword = %#x, want 0x0123456789abcdef", got)
		}
		if got := load64(vecPage[0x108:]); got != 0xFEDC_BA98_7654_3210 {
			t.Fatalf("high qword = %#x, want 0xfedcba9876543210", got)
		}
	})
}

// TestGSStoreIntoReadOnlyViewFaults runs a trapped store through %gs into a
// page that the stub maps read-only. The store must raise a write fault at the
// address, so that the memory manager can copy the page on write, and must
// leave the shared frame unchanged. A direct WriteProcessMemory call writes the
// frame without any fault. This test is verified by the Windows CI job.
func TestGSStoreIntoReadOnlyViewFaults(t *testing.T) {
	r := newRig(t, newPlatform(t))
	page := r.mapPage(dataVA, hostarch.Read)
	store64(page[0x30:], 0x1111_2222_3333_4444)

	var prog []byte
	prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)                // mov rax, dataVA
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD8)                        // wrgsbase rax
	prog = append(prog, imm64([]byte{0x49, 0xBD}, 0xDEAD_BEEF_CAFE_0001)...) // mov r13, value
	storeSite := codeVA + uint64(len(prog))
	prog = append(prog, 0x65, 0x4C, 0x89, 0x2C, 0x25, 0x30, 0, 0, 0) // mov gs:[0x30], r13
	prog = append(prog, gSyscall(93)...)
	r.program(prog)

	si, at, err := r.run()
	wantSignal(t, si, err, linux.SIGSEGV)
	if !at.Write {
		t.Errorf("fault access = %v, want a write", at)
	}
	if got, want := si.Addr(), uint64(dataVA)+0x30; got != want {
		t.Errorf("fault address = %#x, want %#x", got, want)
	}
	if got := regPC(r.ac); got != storeSite {
		t.Errorf("fault pc = %#x, want %#x", got, storeSite)
	}
	if got := load64(page[0x30:]); got != 0x1111_2222_3333_4444 {
		t.Errorf("a store through a read-only view changed the frame to %#x", got)
	}
}

// TestGSStoreReportsFirstReadOnlyPage runs a trapped store through %gs that
// starts in a writable page and ends in a read-only one. The fault address
// must lie in the read-only page, or the memory manager resolves the writable
// page and the thread repeats the store forever. No byte may change.
func TestGSStoreReportsFirstReadOnlyPage(t *testing.T) {
	r := newRig(t, newPlatform(t))
	fr, mem := r.allocFrames(2)
	r.mapRange(dataVA, memmap.FileRange{Start: fr.Start, End: fr.Start + blockSize}, hostarch.ReadWrite)
	r.mapRange(dataVA+blockSize, memmap.FileRange{Start: fr.Start + blockSize, End: fr.End}, hostarch.Read)

	disp := uint16(blockSize - 4)
	var prog []byte
	prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)                          // mov rax, dataVA
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD8)                                  // wrgsbase rax
	prog = append(prog, imm64([]byte{0x49, 0xBD}, 0xDEAD_BEEF_CAFE_0001)...)           // mov r13, value
	prog = append(prog, 0x65, 0x4C, 0x89, 0x2C, 0x25, byte(disp), byte(disp>>8), 0, 0) // mov gs:[disp], r13
	prog = append(prog, gSyscall(93)...)
	r.program(prog)

	si, at, err := r.run()
	wantSignal(t, si, err, linux.SIGSEGV)
	if !at.Write {
		t.Errorf("fault access = %v, want a write", at)
	}
	if got, want := si.Addr(), uint64(dataVA)+blockSize; got != want {
		t.Errorf("fault address = %#x, want %#x", got, want)
	}
	if got := load64(mem[disp:]); got != 0 {
		t.Errorf("a partial store changed the writable page to %#x", got)
	}
}

// TestWRFSBASEZeroClearsTheHardwareBase sets a non-zero FS base with WRFSBASE
// and then writes zero. A read through %fs afterwards must fault at the low
// address. A stale hardware base would let the read succeed.
func TestWRFSBASEZeroClearsTheHardwareBase(t *testing.T) {
	r := newRig(t, newPlatform(t))
	page := r.mapPage(dataVA, hostarch.ReadWrite)
	store64(page, 0x1234)

	var prog []byte
	prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)     // mov rax, dataVA
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD0)             // wrfsbase rax
	prog = append(prog, 0x31, 0xC0)                               // xor eax, eax
	prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD0)             // wrfsbase rax
	prog = append(prog, 0x64, 0x48, 0x8B, 0x1C, 0x25, 0, 0, 0, 0) // mov rbx, fs:[0]
	prog = append(prog, gSyscall(93)...)
	r.program(prog)

	si, _, err := r.run()
	wantSignal(t, si, err, linux.SIGSEGV)
	if got := si.Addr(); got != 0 {
		t.Errorf("fault address = %#x, want 0", got)
	}
	if got := regAcc(r.ac); got == 0x1234 {
		t.Errorf("the read through a zero FS base returned the old data")
	}
}

// TestFaultInARelocatedInstructionKeepsTheSlotPinned makes a thread fault in
// an instruction that the patch moved into the tail of a post-window slot. The
// stop reports an address in the slot, and the Sentry can start the thread
// there again. The thread must keep the slot as its pin while it is parked, or
// the allocator can reuse the slot bytes before the thread continues. This
// test is verified by the Windows CI job.
func TestFaultInARelocatedInstructionKeepsTheSlotPinned(t *testing.T) {
	r := newRig(t, newFastPlatform(t))
	first := gSyscall(1)
	ret := codeVA + uint64(len(first))
	r.program(first, []byte{0x48, 0x8B, 0x16}, gSyscall(93)) // mov rdx, [rsi]
	r.ac.StateData().Regs.Rsi = 0
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)

	r.as.mu.Lock()
	tail, ok := r.as.jumpTailLocked(ret, nil)
	r.as.mu.Unlock()
	if !ok {
		t.Fatalf("the SYSCALL before %#x did not become a JMP with a slot tail", ret)
	}

	// The thread continues in the tail, runs the load, and faults at address 0.
	si, _, err = r.run()
	wantSignal(t, si, err, linux.SIGSEGV)
	th := r.ctx.th.Load()
	f := th.fast.Load()
	if f == nil {
		t.Fatal("the thread has no fast slot")
	}
	if got, want := f.slot.reader.pin.Load(), tail-winSlotTailOffset; got != want {
		t.Errorf("pin of the parked thread = %#x, want the slot at %#x", got, want)
	}
}

func TestInGuestRangeRejectsWraparound(t *testing.T) {
	r := newRig(t, newPlatform(t))
	if r.as.inGuestRange(^uint64(3), 8) {
		t.Fatal("inGuestRange accepted wraparound range [0xfffffffffffffffc, +8)")
	}
	if r.as.inGuestRange(r.as.p.userMax-4, 8) {
		t.Fatal("inGuestRange accepted span crossing userMax")
	}
	if !r.as.inGuestRange(r.as.p.userMin, 8) {
		t.Fatal("inGuestRange rejected valid range at userMin")
	}
}

func TestHardenedAMD64RealGuestPaths(t *testing.T) {
	p := newFastPlatform(t)

	t.Run("gs_vex_vmovdqu_writes_guest_gs_not_host_teb", func(t *testing.T) {
		r := newRig(t, p)
		page := r.mapPage(dataVA, hostarch.ReadWrite)
		store64(page[0x00:], 0x1122_3344_5566_7788)
		store64(page[0x08:], 0x99AA_BBCC_DDEE_FF00)

		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)              // mov rax, dataVA
		prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD8)                      // wrgsbase rax
		prog = append(prog, 0x0F, 0x10, 0x00)                                  // movups xmm0, [rax]
		prog = append(prog, 0x65, 0xC5, 0xFA, 0x7F, 0x04, 0x25, 0x30, 0, 0, 0) // vmovdqu gs:[0x30], xmm0
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := load64(page[0x30:]); got != 0x1122_3344_5566_7788 {
			t.Fatalf("low qword at gs:[0x30] = %#x, want 0x1122334455667788", got)
		}
		if got := load64(page[0x38:]); got != 0x99AA_BBCC_DDEE_FF00 {
			t.Fatalf("high qword at gs:[0x38] = %#x, want 0x99aabbccddeeff00", got)
		}
	})

	t.Run("cross_page_gs_read_reports_second_unmapped_page", func(t *testing.T) {
		r := newRig(t, p)
		r.mapPage(dataVA, hostarch.ReadWrite)
		disp := uint16(blockSize - 4)
		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, imm64([]byte{0x48, 0xB8}, dataVA)...)
		prog = append(prog, 0xF3, 0x48, 0x0F, 0xAE, 0xD8)
		prog = append(prog, 0x65, 0x48, 0x8B, 0x1C, 0x25, byte(disp), byte(disp>>8), 0, 0) // mov rbx, gs:[blockSize-4]
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		wantSignal(t, si, err, linux.SIGSEGV)
		if got, want := si.Addr(), uint64(dataVA)+blockSize; got != want {
			t.Fatalf("cross-page GS read fault addr = %#x, want %#x", got, want)
		}
	})

	t.Run("vex2_with_rsi_and_rdi_promotes_to_vex3_in_guard_slot", func(t *testing.T) {
		r := newRig(t, p)
		const vecPageVA = codeVA + 0x10000
		vecPage := r.mapPage(vecPageVA, hostarch.ReadWrite)
		store64(vecPage[0x50F:], 0xAAAA_BBBB_CCCC_DDDD)
		store64(vecPage[0x517:], 0x1234_5678_9ABC_DEF0)

		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, imm64([]byte{0x48, 0xBE}, vecPageVA-0x1000)...) // mov rsi, vecPageVA-0x1000
		prog = append(prog, imm64([]byte{0x48, 0xBF}, 0x1000)...)           // mov rdi, 0x1000
		prog = append(prog, 0xC5, 0xFA, 0x6F, 0x84, 0x3E, 0x0F, 0x05, 0, 0) // vmovdqu xmm0, [rsi+rdi+0x50f]
		prog = append(prog, imm64([]byte{0x48, 0xB8}, vecPageVA+0x100)...)  // mov rax, vecPageVA+0x100
		prog = append(prog, 0x0F, 0x11, 0x00)                               // movups [rax], xmm0
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := load64(vecPage[0x100:]); got != 0xAAAA_BBBB_CCCC_DDDD {
			t.Fatalf("low qword = %#x, want 0xaaaabbbbccccdddd", got)
		}
		if got := load64(vecPage[0x108:]); got != 0x1234_5678_9ABC_DEF0 {
			t.Fatalf("high qword = %#x, want 0x123456789abcdef0", got)
		}
	})

	t.Run("invalid_lock_guarded_insn_raises_sigill", func(t *testing.T) {
		r := newRig(t, p)
		var prog []byte
		prog = append(prog, nops(64)...)
		prog = append(prog, 0xF0, 0x48, 0xB8, 0x0F, 0x05, 0, 0, 0, 0, 0, 0) // lock movabs rax, 0x50f
		prog = append(prog, gSyscall(93)...)
		r.program(prog)

		si, _, err := r.run()
		wantSignal(t, si, err, linux.SIGILL)
	})
}

func TestLookupTrapSiteClassifiesActiveStaleAndGenuine(t *testing.T) {
	prev := fastPathMode
	fastPathMode = fastPathOff
	t.Cleanup(func() { fastPathMode = prev })

	r := newRig(t, newPlatform(t))
	sc := gSyscall(172)
	syscallAddr := codeVA + uint64(len(sc)) - syscallWidth
	int3Addr := codeVA + uint64(len(sc))
	cd03Addr := int3Addr + 1
	r.program(sc, gTraceBreak(), []byte{0xCD, 0x03})

	si, _, err := r.run()
	mustSyscall(t, si, err, 172, r.ac)

	if site, status, gen := r.as.lookupTrapSite(syscallAddr, false); status != trapSiteFound || site.kind != amd64SiteSyscall || gen == 0 {
		t.Fatalf("active site lookup = (%+v, %v, %d), want (amd64SiteSyscall, trapSiteFound, >0)", site, status, gen)
	}

	dropExecBlock(t, r.as, codeVA)

	if _, status, gen := r.as.lookupTrapSite(syscallAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("dropped syscall lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}
	if _, status, _ := r.as.lookupTrapSite(syscallAddr, true); status != trapSiteNone {
		t.Fatalf("in-engine lookup = %v, want trapSiteNone", status)
	}
	if _, status, _ := r.as.lookupTrapSite(int3Addr, false); status != trapSiteNone {
		t.Fatalf("genuine INT3 lookup = %v, want trapSiteNone", status)
	}
	if _, status, _ := r.as.lookupTrapSite(cd03Addr+1, false); status != trapSiteNone {
		t.Fatalf("genuine CD 03 (ev.Addr=A+1) lookup = %v, want trapSiteNone", status)
	}
	if _, status, _ := r.as.lookupTrapSite(cd03Addr, false); status != trapSiteNone {
		t.Fatalf("genuine CD 03 (ev.Addr=A) lookup = %v, want trapSiteNone", status)
	}

	// After unmapping the block, lookupTrapSite must still classify a stale
	// trap in guest range as trapSiteStale with a non-zero generation.
	r.as.Unmap(hostarch.Addr(codeVA), blockSize)
	if _, status, gen := r.as.lookupTrapSite(syscallAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("unmapped syscall lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}

	// Re-patch with the fast path so the 7-byte window has 0xCC padding.
	// Stale traps at both the JMP start and its trailing 0xCC padding must
	// classify as stale.
	rf := newRig(t, newFastPlatform(t))
	prog := append(gSyscall(172), 0x48, 0x89, 0x44, 0x24, 0x08) // mov [rsp+8], rax
	prog = append(prog, gSyscall(93)...)
	fastSyscallAddr := codeVA + uint64(len(gSyscall(172))) - syscallWidth
	padAddr := fastSyscallAddr + winJmpLen
	rf.program(prog)
	si, _, err = rf.run()
	mustSyscall(t, si, err, 172, rf.ac)
	if got := fastStats(t, rf).traps.Load(); got < 1 {
		t.Fatalf("fast traps = %d, want >= 1", got)
	}

	dropExecBlock(t, rf.as, codeVA)

	if err := rf.as.patchBlock(rf.rctx, rf.mm, codeVA); err != nil {
		t.Fatalf("patchBlock(fast): %v", err)
	}
	if site, ok := rf.as.siteAt(fastSyscallAddr); !ok || site.kind != winSiteJump {
		t.Fatalf("fast siteAt(%#x) = (%+v, %v), want (winSiteJump, true)", fastSyscallAddr, site, ok)
	}
	rf.as.mu.Lock()
	blk := rf.as.blocks[codeVA]
	padOff := int(padAddr - codeVA)
	privPad := blk.priv.bytes()[padOff]
	origPad := blk.frame()[padOff]
	rf.as.mu.Unlock()
	if privPad != amd64INT3 || origPad == amd64INT3 {
		t.Fatalf("fast jump pad bytes = (priv=%#x, orig=%#x), want (priv=0xcc, orig!=0xcc)", privPad, origPad)
	}
	if _, status, gen := rf.as.lookupTrapSite(fastSyscallAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("re-patched fast-jump syscall lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}
	if _, status, gen := rf.as.lookupTrapSite(padAddr, false); status != trapSiteStale || gen == 0 {
		t.Fatalf("re-patched fast-jump 0xCC pad lookup = (%v, %d), want (trapSiteStale, >0)", status, gen)
	}
}

// TestCD03BreakpointAfterBlockDropRaisesSIGTRAP executes 2-byte INT 3 (CD 03)
// in a real stub after a block drop, both inside one page and spanning a page
// boundary. Windows x64 reports ev.Addr = A+1; lookupTrapSite must recognize
// CD 03 so archEvent delivers SIGTRAP instead of resuming mid-instruction.
func TestCD03BreakpointAfterBlockDropRaisesSIGTRAP(t *testing.T) {
	prev := fastPathMode
	fastPathMode = fastPathOff
	t.Cleanup(func() { fastPathMode = prev })
	p := newPlatform(t)

	t.Run("intra_page", func(t *testing.T) {
		r := newRig(t, p)
		r.mapPage(codeVA, hostarch.AnyAccess, gSyscall(172), []byte{0xCD, 0x03}, gSyscall(93))
		r.mapPage(stackVA, hostarch.ReadWrite)
		r.ac.SetIP(codeVA)
		r.ac.SetStack(stackVA + blockSize - 0x100)

		si, _, err := r.run()
		mustSyscall(t, si, err, 172, r.ac)
		dropped, err := r.as.restoreData(codeVA)
		if err != nil || !dropped {
			t.Fatalf("restoreData = (%v, %v), want (true, nil)", dropped, err)
		}
		si, _, err = r.run()
		wantSignal(t, si, err, linux.SIGTRAP)
	})

	t.Run("cross_page", func(t *testing.T) {
		r := newRig(t, p)
		first := make([]byte, blockSize)
		for i := range first {
			first[i] = 0x90 // nop
		}
		sc := gSyscall(172)
		copy(first, sc)
		first[blockSize-1] = 0xCD
		second := append([]byte{0x03}, gSyscall(93)...)
		r.mapPage(codeVA, hostarch.AnyAccess, first)
		r.mapPage(codeVA+blockSize, hostarch.AnyAccess, second)
		r.mapPage(stackVA, hostarch.ReadWrite)
		r.ac.SetIP(codeVA)
		r.ac.SetStack(stackVA + blockSize - 0x100)

		si, _, err := r.run()
		mustSyscall(t, si, err, 172, r.ac)
		dropped, err := r.as.restoreData(codeVA)
		if err != nil || !dropped {
			t.Fatalf("restoreData = (%v, %v), want (true, nil)", dropped, err)
		}
		si, _, err = r.run()
		wantSignal(t, si, err, linux.SIGTRAP)
	})
}

// TestExtendedVectorStateSurvivesInterruptAndReload exercises real guest YMM
// (and, when enabled by the host CPU/OS, ZMM0, ZMM16, and K1) registers across
// forced interrupts, signal-handler vzeroupper, rt_sigreturn reloads on parked
// debug-path threads, fast-path cold resumes, and active-to-initial resets.
func TestExtendedVectorStateSurvivesInterruptAndReload(t *testing.T) {
	mask := xstateMask()
	const avxBit = uint64(1) << 2
	if mask&avxBit == 0 {
		t.Skip("host does not enable AVX XState")
	}
	const avx512Mask = uint64(1<<5 | 1<<6 | 1<<7)
	hasAVX512 := mask&avx512Mask == avx512Mask

	// Build guest sequences operating on a data page pointed to by R12:
	//   [0x000..0x040) input YMM0/ZMM0   [0x100..0x140) output YMM0/ZMM0
	//   [0x040..0x080) input ZMM16       [0x140..0x180) output ZMM16
	//   [0x080..0x082) input K1          [0x180..0x182) output K1
	//   [0x200..0x208) spin counter
	loadVec := func() []byte {
		var c []byte
		if hasAVX512 {
			c = append(c, 0x62, 0xD1, 0xFE, 0x48, 0x6F, 0x04, 0x24)                // vmovdqu64 zmm0, [r12]
			c = append(c, 0x62, 0xC1, 0xFE, 0x48, 0x6F, 0x84, 0x24, 0x40, 0, 0, 0) // vmovdqu64 zmm16, [r12+0x40]
			c = append(c, 0xC4, 0xC1, 0x78, 0x90, 0x8C, 0x24, 0x80, 0, 0, 0)       // kmovw k1, [r12+0x80]
		} else {
			c = append(c, 0xC4, 0xC1, 0x7E, 0x6F, 0x04, 0x24) // vmovdqu ymm0, [r12]
		}
		return c
	}
	storeVecAndExit := func() []byte {
		var c []byte
		if hasAVX512 {
			c = append(c, 0x62, 0xD1, 0xFE, 0x48, 0x7F, 0x84, 0x24, 0x00, 0x01, 0, 0) // vmovdqu64 [r12+0x100], zmm0
			c = append(c, 0x62, 0xC1, 0xFE, 0x48, 0x7F, 0x84, 0x24, 0x40, 0x01, 0, 0) // vmovdqu64 [r12+0x140], zmm16
			c = append(c, 0xC4, 0xC1, 0x78, 0x91, 0x8C, 0x24, 0x80, 0x01, 0, 0)       // kmovw [r12+0x180], k1
		} else {
			c = append(c, 0xC4, 0xC1, 0x7E, 0x7F, 0x84, 0x24, 0x00, 0x01, 0, 0) // vmovdqu [r12+0x100], ymm0
		}
		return append(c, gSyscall(93)...)
	}
	fillInput := func(seed byte) (zmm0, zmm16 []byte, k1 uint16) {
		n := 32
		if hasAVX512 {
			n = 64
		}
		zmm0 = make([]byte, n)
		for i := range zmm0 {
			zmm0[i] = seed + byte(i*11+3)
		}
		if hasAVX512 {
			zmm16 = make([]byte, 64)
			for i := range zmm16 {
				zmm16[i] = seed ^ byte(i*19+0x41)
			}
			k1 = uint16(0xA500) | uint16(seed)
		}
		return zmm0, zmm16, k1
	}
	assertOutput := func(t *testing.T, data, wantZMM0, wantZMM16 []byte, wantK1 uint16) {
		t.Helper()
		if got := data[0x100 : 0x100+len(wantZMM0)]; !bytes.Equal(got, wantZMM0) {
			t.Fatalf("output YMM0/ZMM0 = %x, want %x", got, wantZMM0)
		}
		if hasAVX512 {
			if got := data[0x140 : 0x140+64]; !bytes.Equal(got, wantZMM16) {
				t.Fatalf("output ZMM16 = %x, want %x", got, wantZMM16)
			}
			if got := binary.LittleEndian.Uint16(data[0x180:]); got != wantK1 {
				t.Fatalf("output K1 = %#x, want %#x", got, wantK1)
			}
		}
	}

	p := newFastPlatform(t)

	t.Run("interrupt_vzeroupper_and_parked_sigreturn", func(t *testing.T) {
		r := newRig(t, p)
		data := r.mapPage(dataVA, hostarch.ReadWrite)
		wantZMM0, wantZMM16, wantK1 := fillInput(0x23)
		copy(data[0x000:], wantZMM0)
		if hasAVX512 {
			copy(data[0x040:], wantZMM16)
			binary.LittleEndian.PutUint16(data[0x080:], wantK1)
		}

		// Main guest: load vector registers, spin until R13 != 0, then store
		// vector registers to [r12+0x100..] and exit via syscall 93.
		prog := append([]byte(nil), loadVec()...)
		prog = append(prog,
			0x49, 0xFF, 0x84, 0x24, 0x00, 0x02, 0x00, 0x00, // loop: inc qword [r12+0x200]
			0x4D, 0x85, 0xED, // test r13, r13
			0x74, 0xF3, // jz loop (-13)
		)
		prog = append(prog, storeVecAndExit()...)

		page := r.program(prog)
		// Signal handler at codeVA+0x400 resets extended registers to initial
		// state via vzeroupper and parks the thread on the debug path via int3.
		const handlerVA = codeVA + 0x400
		copy(page[0x400:], []byte{0xC5, 0xF8, 0x77, 0xCC}) // vzeroupper; int3

		r.ac.StateData().Regs.R12 = dataVA
		r.ac.StateData().Regs.R13 = 0
		counterWord := (*uint64)(unsafe.Pointer(&data[0x200]))

		done := make(chan error, 1)
		go func() {
			si, _, err := r.run()
			if si != nil {
				err = errors.New(describe(si))
			}
			done <- err
		}()
		deadline := time.Now().Add(20 * time.Second)
		for atomic.LoadUint64(counterWord) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("guest did not enter spin loop")
			}
			runtime.Gosched()
		}
		r.ctx.Interrupt()
		select {
		case err := <-done:
			if !errors.Is(err, platform.ErrContextInterrupt) {
				t.Fatalf("Switch after Interrupt = %v, want ErrContextInterrupt", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Interrupt did not stop spinning guest")
		}

		if err := r.ctx.PullFullState(r.as, r.ac); err != nil {
			t.Fatalf("PullFullState after Interrupt: %v", err)
		}
		savedFP := bytes.Clone(*r.ac.FloatingPointData())
		savedRegs := r.ac.StateData().Regs

		// Run the vzeroupper handler, parking the thread via SIGTRAP while its
		// AVX/AVX-512 components are in initial state.
		fp := *r.ac.FloatingPointData()
		clear(fp[160:416])
		clear(fp[xsaveHeaderOffset+8:])
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], winXsaveLegacy)
		r.ctx.FullStateChanged()
		r.ac.SetIP(handlerVA)
		si, _, err := r.run()
		wantSignal(t, si, err, linux.SIGTRAP)

		// PullFullState on the vzeroupper-parked thread leaves th.ctx's XState
		// mask cleared before sigreturn reloads the saved vector state.
		if err := r.ctx.PullFullState(r.as, r.ac); err != nil {
			t.Fatalf("PullFullState after vzeroupper: %v", err)
		}

		// Simulate rt_sigreturn: restore registers and FP state on the parked
		// thread, set R13=1 to exit the spin loop, and verify hardware output.
		r.ac.StateData().Regs = savedRegs
		r.ac.StateData().Regs.R13 = 1
		copy(*r.ac.FloatingPointData(), savedFP)
		r.ctx.FullStateChanged()
		si, _, err = r.run()
		mustSyscall(t, si, err, 93, r.ac)
		assertOutput(t, data, wantZMM0, wantZMM16, wantK1)
	})

	t.Run("fastpath_cold_resume_with_loadFP", func(t *testing.T) {
		r := newRig(t, p)
		data := r.mapPage(dataVA, hostarch.ReadWrite)
		entry := gSyscall(1)
		const storeVA = codeVA + 0x200
		r.program(entry, nops(0x200-len(entry)), storeVecAndExit())

		si, _, err := r.run()
		mustSyscall(t, si, err, 1, r.ac)

		wantZMM0, wantZMM16, wantK1 := fillInput(0x6D)
		fp := *r.ac.FloatingPointData()
		copy(fp[160:176], wantZMM0[:16])
		copy(fp[576:592], wantZMM0[16:32])
		bv := uint64(winXsaveLegacy | avxBit)
		if hasAVX512 {
			copy(fp[xstateComponents[2].offset:], wantZMM0[32:64])
			copy(fp[xstateComponents[3].offset:], wantZMM16)
			binary.LittleEndian.PutUint64(fp[xstateComponents[1].offset+8:], uint64(wantK1))
			bv |= avx512Mask
		}
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], bv)
		r.ctx.FullStateChanged()
		r.ac.StateData().Regs.R12 = dataVA
		r.ac.SetIP(storeVA)

		si, _, err = r.run()
		mustSyscall(t, si, err, 93, r.ac)
		if got := fastStats(t, r).colds.Load(); got != 1 {
			t.Errorf("cold resumes = %d, want 1", got)
		}
		assertOutput(t, data, wantZMM0, wantZMM16, wantK1)
	})

	t.Run("parked_initial_clears_stale_vector_state", func(t *testing.T) {
		r := newRig(t, p)
		data := r.mapPage(dataVA, hostarch.ReadWrite)
		inZMM0, inZMM16, inK1 := fillInput(0x4B)
		copy(data[0x000:], inZMM0)
		if hasAVX512 {
			copy(data[0x040:], inZMM16)
			binary.LittleEndian.PutUint16(data[0x080:], inK1)
		}
		// Poison output slots so untouched stores fail.
		for i := 0x100; i < 0x190; i++ {
			data[i] = 0xFF
		}

		page := r.program(append(loadVec(), 0xCC)) // load vector regs; int3
		const storeVA = codeVA + 0x200
		copy(page[0x200:], storeVecAndExit())
		r.ac.StateData().Regs.R12 = dataVA

		si, _, err := r.run()
		wantSignal(t, si, err, linux.SIGTRAP)

		// Mark extended components initial while leaving non-zero bytes in the
		// FP buffer to prove loadXState zeroes CONTEXT instead of copying them.
		fp := *r.ac.FloatingPointData()
		clear(fp[160:416])
		for i := xsaveHeaderOffset + 8; i < len(fp); i++ {
			fp[i] = 0xEE
		}
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], winXsaveLegacy)
		r.ctx.FullStateChanged()
		r.ac.SetIP(storeVA)

		si, _, err = r.run()
		mustSyscall(t, si, err, 93, r.ac)
		zeroZMM0 := make([]byte, len(inZMM0))
		var zeroZMM16 []byte
		if hasAVX512 {
			zeroZMM16 = make([]byte, 64)
		}
		assertOutput(t, data, zeroZMM0, zeroZMM16, 0)
	})

	t.Run("fresh_parked_thread_loadFP", func(t *testing.T) {
		r := newRig(t, p)
		data := r.mapPage(dataVA, hostarch.ReadWrite)
		r.program(storeVecAndExit())

		// A fresh Context acquires a brand-new parked thread whose hostContext
		// has never run GetThreadContext(fpFlags), so XState.Mask starts at 0
		// for every extended component (YMM, K, ZMM_Hi256, Hi16_ZMM).
		wantZMM0, wantZMM16, wantK1 := fillInput(0x83)
		fp := *r.ac.FloatingPointData()
		copy(fp[160:176], wantZMM0[:16])
		copy(fp[576:592], wantZMM0[16:32])
		bv := uint64(winXsaveLegacy | avxBit)
		if hasAVX512 {
			copy(fp[xstateComponents[2].offset:], wantZMM0[32:64])
			copy(fp[xstateComponents[3].offset:], wantZMM16)
			binary.LittleEndian.PutUint64(fp[xstateComponents[1].offset+8:], uint64(wantK1))
			bv |= avx512Mask
		}
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], bv)
		r.ctx.FullStateChanged()
		r.ac.StateData().Regs.R12 = dataVA

		si, _, err := r.run()
		mustSyscall(t, si, err, 93, r.ac)
		assertOutput(t, data, wantZMM0, wantZMM16, wantK1)
	})
}

// TestPreWindowRestartInterruptDoesNotLeakTrapFlag repeatedly restarts a
// pre-window SYSCALL with a non-zero FS base (routing through trampAddr into
// the pre-window slot's entry code) while concurrently interrupting the thread.
// Single-stepping must never leak TF=1 into the spill routine or stop inside
// engine code.
func TestPreWindowRestartInterruptDoesNotLeakTrapFlag(t *testing.T) {
	g := newPreWindowGuest(movStackRbx)
	r := newRig(t, newFastPlatform(t))
	g.mapInto(r)
	r.mapPage(dataVA, hostarch.ReadWrite)
	setTLSBase(r.ac, dataVA)

	// First call patches the block with a pre-window slot and establishes th.
	si, _, err := r.run()
	mustSyscall(t, si, err, 1, r.ac)
	th := r.ctx.th.Load()
	if !th.inFastCode(trampAddr(0)) {
		t.Fatalf("inFastCode(trampAddr(0)=%#x) = false, want true", trampAddr(0))
	}
	if !th.inFastCode(guardCodeAddr(0)) {
		t.Fatalf("inFastCode(guardCodeAddr(0)=%#x) = false, want true", guardCodeAddr(0))
	}

	freq := sentrytime.CounterFrequencyHz()
	for i := range 150 {
		// Restart at g.site so fastStart takes a cold resume and archStart
		// routes through trampAddr(slot) directly into the pre-window s.entry.
		r.ac.SetIP(uintptr(g.site))
		type result struct {
			si  *linux.SignalInfo
			err error
		}
		done := make(chan result, 1)
		go func() {
			si, _, err := r.run()
			done <- result{si, err}
		}()
		delayTicks := uint64(i%25) * 2 * freq / 1_000_000
		for start := sentrytime.ReadCounterTicks(); sentrytime.ReadCounterTicks()-start < delayTicks; {
			runtime.Gosched()
		}
		r.ctx.Interrupt()
		select {
		case res := <-done:
			if res.si != nil {
				t.Fatalf("round %d: unexpected signal %s", i, describe(res.si))
			}
			if res.err != nil && !errors.Is(res.err, platform.ErrContextInterrupt) {
				t.Fatalf("round %d: unexpected error %v", i, res.err)
			}
			regs := &r.ac.StateData().Regs
			if regs.Eflags&eflagsTrap != 0 {
				t.Fatalf("round %d: guest EFLAGS leaked TF=1 (%#x) at RIP %#x", i, regs.Eflags, regs.Rip)
			}
			if inInternal(regs.Rip) || r.as.inIsland(regs.Rip) || r.p.inSpillCode(regs.Rip) {
				t.Fatalf("round %d: guest stopped inside engine code at RIP %#x", i, regs.Rip)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: Switch hung under concurrent pre-window restart and Interrupt", i)
		}
	}
}
