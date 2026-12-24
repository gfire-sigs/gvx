// Copyright 2019 The gVisor Authors.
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

//go:build linux && arm64

package systrap

import (
	"fmt"
	"strings"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg"
)

const (
	// initRegsRipAdjustment is the size of the svc instruction.
	initRegsRipAdjustment = 4
)

// resetSysemuRegs sets up emulation registers.
//
// This should be called prior to calling sysemu.
func (s *subprocess) resetSysemuRegs(regs *arch.Registers) {
}

// createSyscallRegs sets up syscall registers.
//
// This should be called to generate registers for a system call.
func createSyscallRegs(initRegs *arch.Registers, sysno uintptr, args ...arch.SyscallArgument) arch.Registers {
	// Copy initial registers (Pc, Sp, etc.).
	regs := *initRegs

	// Set our syscall number.
	// r8 for the syscall number.
	// r0-r5 store the system call arguments.
	regs.Regs[8] = uint64(sysno)
	// Zero out the unused arguments rather than inheriting
	// from initRegs.
	clear(regs.Regs[:6])
	if len(args) >= 1 {
		regs.Regs[0] = args[0].Uint64()
	}
	if len(args) >= 2 {
		regs.Regs[1] = args[1].Uint64()
	}
	if len(args) >= 3 {
		regs.Regs[2] = args[2].Uint64()
	}
	if len(args) >= 4 {
		regs.Regs[3] = args[3].Uint64()
	}
	if len(args) >= 5 {
		regs.Regs[4] = args[4].Uint64()
	}
	if len(args) >= 6 {
		regs.Regs[5] = args[5].Uint64()
	}

	return regs
}

// updateSyscallRegs updates registers after finishing sysemu.
func updateSyscallRegs(regs *arch.Registers, ctxState sysmsg.ContextState) {
	// The host kernel only rewinds regs.Pc when delivering SIGSYS on the
	// sighandler path (sysmsg.ContextStateSyscall). If the syscall fastpath
	// was used (sysmsg.ContextStateSyscallTrap), no host signal was delivered,
	// so regs.Pc was not rewound and must not be adjusted.
	if ctxState == sysmsg.ContextStateSyscallTrap {
		return
	}

	// In the Linux kernel (arch/arm64/kernel/signal.c:arch_do_signal_or_restart),
	// if in_syscall(regs) is true and regs[0] matches an internal syscall restart
	// code, the kernel treats regs[0] as a return value and rewinds regs.Pc by 4
	// (SyscallWidth) to re-execute the svc instruction.
	//
	// Under systrap, seccomp traps the syscall via SIGSYS before the host kernel
	// executes it. The host kernel's SECCOMP_RET_TRAP path restores regs[0] to
	// orig_x0 via syscall_rollback(). On the way to delivering SIGSYS,
	// arch_do_signal_or_restart() misinterprets this first argument as a syscall
	// return value.
	//
	// Because SIGSYS is delivered without SA_RESTART, Linux's get_signal() reverts
	// the restart decision for -ERESTARTSYS, -ERESTARTNOHAND, and -ERESTART_RESTARTBLOCK,
	// resetting regs.Pc back to continue_addr. However, for -ERESTARTNOINTR, the
	// kernel does not revert the restart, leaving regs.Pc pointing at the svc instruction.
	//
	// In Linux, regs->regs[0] is assigned to an `int retval` (32-bit signed),
	// truncating the register before checking for restart codes. Userspace
	// callers (such as libc wrappers taking a 32-bit argument) may zero-extend
	// the upper 32 bits into the 64-bit register. Therefore, we must do a
	// 32-bit comparison to match the kernel's behavior.
	//
	// Check if regs[0] matches -ERESTARTNOINTR, and if so, restore the PC to
	// continue_addr (regs.Pc + 4).
	if sysno := int32(regs.Regs[8]); sysno >= 0 && int32(regs.Regs[0]) == -int32(ERESTARTNOINTR) {
		regs.Pc += arch.SyscallWidth
	}
}

// syscallReturnValue extracts a sensible return from registers.
func syscallReturnValue(regs *arch.Registers) (uintptr, error) {
	rval := int64(regs.Regs[0])
	if rval < 0 {
		return 0, unix.Errno(-rval)
	}
	return uintptr(rval), nil
}

func dumpRegs(regs *arch.Registers) string {
	var m strings.Builder

	fmt.Fprintf(&m, "Registers:\n")

	for i := 0; i < 31; i++ {
		fmt.Fprintf(&m, "\tRegs[%d]\t = %016x\n", i, regs.Regs[i])
	}
	fmt.Fprintf(&m, "\tSp\t = %016x\n", regs.Sp)
	fmt.Fprintf(&m, "\tPc\t = %016x\n", regs.Pc)
	fmt.Fprintf(&m, "\tPstate\t = %016x\n", regs.Pstate)

	return m.String()
}

// adjustInitregsRip adjust the current register RIP value to
// be just before the system call instruction execution.
func (t *thread) adjustInitRegsRip() {
	t.initRegs.Pc -= initRegsRipAdjustment
}

// Pass the expected PPID to the child via X7 when creating stub process
func initChildProcessPPID(initregs *arch.Registers, ppid int32) {
	// R9 has to be set to 1 when creating stub process.
	initregs.Regs[9] = _NEW_STUB
}

func maybePatchSignalInfo(regs *arch.Registers, signalInfo *linux.SignalInfo) (patched bool) {
	// vsyscall emulation is not supported on ARM64. No need to patch anything.
	return false
}

// Noop on arm64.
//
//go:nosplit
func enableCpuidFault() {
}

// stubProcessFilterName returns the name of the seccomp program for the stub process.
func stubProcessFilterName(*sysmsg.ArchState) string {
	return stubfilter.StubProcessName
}

func (s *subprocess) restoreArchSpecificState(ctx *sysmsg.ThreadContext, ac *arch.Context64) {
	ctx.TLS = uint64(ac.TLS())
}

func setArchSpecificRegs(msgSelf uint64, regs *arch.Registers) {
}

func (s *subprocess) retrieveArchSpecificState(ctx *sysmsg.ThreadContext, ac *arch.Context64) {
	if !ac.SetTLS(uintptr(ctx.TLS)) {
		panic(fmt.Sprintf("ac.SetTLS(%+v) failed", ctx.TLS))
	}
}

func sigErrorToAccessType(sigError uint64) hostarch.AccessType {
	return hostarch.ESRAccessType(sigError)
}
