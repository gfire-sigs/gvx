//go:build linux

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

// Package stubfilter defines the seccomp-bpf programs that the systrap
// platform installs in its stub processes and threads.
package stubfilter

import (
	"fmt"
	"maps"
	"math"
	"slices"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
)

// Program names.
const (
	// StubProcessName is the program installed in stub processes.
	// amd64 hosts without FSGSBASE use `StubProcessArchPrctlName` instead.
	StubProcessName = "systrap_stub_process"

	// SysmsgThreadName is the program installed in sysmsg threads.
	SysmsgThreadName = "systrap_sysmsg_thread"

	// SyscallThreadName is the program installed in syscall threads.
	SyscallThreadName = "systrap_syscall_thread"
)

// StubProcess variable names.
//
// The addresses held in the "Low32" variables lie in
// [StubLayout.Start, StubLayout.ROMapEnd], which has one upper 32-bit value
// (stubHigh32Var). Each "Low32" variable holds the lower 32 bits of one of
// these addresses.
//
// The program compiler merges checks of equal upper 32-bit values, so one
// variable for all of them keeps the rendered program the same as a program
// compiled with the real addresses.
const (
	maxUserAddrVar           = "max_user_addr"
	stubHigh32Var            = "stub_high32"
	stubStartLow32Var        = "stub_start_low32"
	stubSysmsgStartLow32Var  = "stub_sysmsg_start_low32"
	stubSigreturnIPLow32Var  = "stub_sigreturn_ip_low32"
	stubExecMapEndLow32Var   = "stub_exec_map_end_low32"
	stubSyscallRulesLow32Var = "stub_syscall_rules_low32"
	stubROMapEndLow32Var     = "stub_ro_map_end_low32"
	// stubROMapLenVar must be set to `StubLayout.ROMapEnd - StubLayout.Start`.
	stubROMapLenVar = "stub_ro_map_len"
)

// SysmsgThread 64-bit variable names.
const (
	stubStartVar       = "stub_start"
	stubSysmsgStartVar = "stub_sysmsg_start"
)

// StubLayout holds the addresses of the systrap stub mapping.
// All addresses in [Start, ROMapEnd] must have the same upper 32 bits.
type StubLayout struct {
	// MaxUserAddress is the upper bound (exclusive) of guest mappings.
	MaxUserAddress uint64

	// Start is the start of the stub code.
	Start uint64

	// SysmsgStart is the start of the sysmsg code.
	SysmsgStart uint64

	// SigreturnIP is the address after the rt_sigreturn system call
	// instruction of the signal restorer, in the sysmsg code.
	SigreturnIP uint64

	// ExecMapEnd is the end of the executable stub mapping (init code and
	// sysmsg code). The sysmsg thread seccomp rules start at ExecMapEnd.
	ExecMapEnd uint64

	// SyscallRules is the address of the syscall thread seccomp rules.
	SyscallRules uint64

	// ROMapEnd is the end of the read-only stub mapping.
	ROMapEnd uint64
}

// StubProcessVars returns the variables of the StubProcessName program.
// Panics if `l` violates its requirements.
func StubProcessVars(l StubLayout) precompiledseccomp.Values {
	if !(l.MaxUserAddress <= l.Start && l.Start < l.SysmsgStart && l.SysmsgStart < l.SigreturnIP &&
		l.SigreturnIP <= l.ExecMapEnd && l.ExecMapEnd < l.SyscallRules && l.SyscallRules < l.ROMapEnd) {
		panic(fmt.Sprintf("stub layout %+v is not in order", l))
	}
	if l.Start>>32 != l.ROMapEnd>>32 {
		panic(fmt.Sprintf("stub layout %+v has more than one upper 32-bit value", l))
	}
	return stubProcessVars(l)
}

// stubProcessVars returns the variables of the StubProcessName program
// without checking l.
func stubProcessVars(l StubLayout) precompiledseccomp.Values {
	vars := precompiledseccomp.Values{}
	vars.SetUint64(maxUserAddrVar, l.MaxUserAddress)
	vars[stubHigh32Var] = uint32(l.Start >> 32)
	vars[stubStartLow32Var] = uint32(l.Start)
	vars[stubSysmsgStartLow32Var] = uint32(l.SysmsgStart)
	vars[stubSigreturnIPLow32Var] = uint32(l.SigreturnIP)
	vars[stubExecMapEndLow32Var] = uint32(l.ExecMapEnd)
	vars[stubSyscallRulesLow32Var] = uint32(l.SyscallRules)
	vars[stubROMapEndLow32Var] = uint32(l.ROMapEnd)
	vars[stubROMapLenVar] = uint32(l.ROMapEnd - l.Start)
	return vars
}

// stubAddr returns the stub address whose lower 32 bits are in `low32Var`.
func stubAddr(vars precompiledseccomp.Values, low32Var string) uint64 {
	return uint64(vars[stubHigh32Var])<<32 | uint64(vars[low32Var])
}

// SysmsgThreadVars returns the variables of the SysmsgThreadName program.
func SysmsgThreadVars(stubStart, stubSysmsgStart uint64) precompiledseccomp.Values {
	vars := precompiledseccomp.Values{}
	vars.SetUint64(stubSysmsgStartVar, stubSysmsgStart)
	setSysmsgThreadArchVars(vars, stubStart)
	return vars
}

// ipInRange returns a `SyscallRule` that matches system calls that satisfy all
// of rules and that come from a RIP in `[start, end)`.
func ipInRange(start, end uint64, rules ...seccomp.SyscallRule) seccomp.SyscallRule {
	return append(seccomp.And{
		// The instruction pointer in seccomp data is the address
		// **after** the system call instruction, so the actual interval
		// checked here is `(start, end]`.
		seccomp.PerArg{seccomp.RuleIP: seccomp.GreaterThan(start)},
		seccomp.PerArg{seccomp.RuleIP: seccomp.LessThanOrEqual(end)},
	}, rules...)
}

// StubProcess returns the program that allows only the system calls needed by
// the stub and all its children.
func StubProcess(vars precompiledseccomp.Values) *seccomp.Program {
	maxUserAddr := vars.GetUint64(maxUserAddrVar)
	stubStart := stubAddr(vars, stubStartLow32Var)
	stubSysmsgStart := stubAddr(vars, stubSysmsgStartLow32Var)
	stubSigreturnIP := stubAddr(vars, stubSigreturnIPLow32Var)
	stubExecMapEnd := stubAddr(vars, stubExecMapEndLow32Var)
	stubROMapEnd := stubAddr(vars, stubROMapEndLow32Var)
	stubSyscallRules := stubAddr(vars, stubSyscallRulesLow32Var)
	stubROMapLen := uint64(vars[stubROMapLenVar])
	stubSysmsgRules := stubExecMapEnd

	fromInit := func(rules ...seccomp.SyscallRule) seccomp.SyscallRule {
		return ipInRange(stubStart, stubSysmsgStart, rules...)
	}

	rules := []seccomp.RuleSet{{
		Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_CLONE: fromInit(seccomp.Or{
				// Allow creation of new stub processes.
				seccomp.PerArg{
					seccomp.EqualTo(unix.CLONE_FILES | unix.CLONE_PARENT | unix.SIGCHLD),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
				},
				// Allow creation of ptraced sysmsg threads in the same address space.
				seccomp.PerArg{
					seccomp.EqualTo(
						unix.CLONE_FILES |
							unix.CLONE_FS |
							unix.CLONE_VM |
							unix.CLONE_PTRACE |
							linux.SIGKILL),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
				},
			}),

			unix.SYS_EXIT: fromInit(),

			unix.SYS_PRCTL: fromInit(seccomp.Or{
				seccomp.PerArg{seccomp.EqualTo(unix.PR_SET_PDEATHSIG), seccomp.EqualTo(unix.SIGKILL)},
				seccomp.PerArg{
					seccomp.EqualTo(unix.PR_SET_SYSCALL_USER_DISPATCH),
					seccomp.EqualTo(unix.PR_SYS_DISPATCH_ON),
					seccomp.EqualTo(stubStart),
					seccomp.EqualTo(stubROMapLen),
					seccomp.EqualTo(0),
				},
			}),
			unix.SYS_GETPPID: fromInit(),

			// For the stub to stop itself.
			unix.SYS_GETPID: fromInit(),
			unix.SYS_KILL: fromInit(seccomp.And{
				seccomp.PerArg{
					seccomp.GreaterThan(0),
					seccomp.EqualTo(unix.SIGSTOP),
				},
				seccomp.PerArg{
					seccomp.LessThanOrEqual(math.MaxInt32),
				},
			}),

			// Address space operations injected by the Sentry.
			unix.SYS_MMAP: fromInit(seccomp.Or{
				// Guest mappings: shared, of a file, that end at or below
				// `maxUserAddr`. The guest and stub rules have the same
				// flags and differ in the address.
				// Only guest mappings can be executable.
				seccomp.And{
					seccomp.PerArg{
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.BitsAllowlist(unix.PROT_READ | unix.PROT_WRITE | unix.PROT_EXEC),
						seccomp.MaskedEqual(^uintptr(unix.MAP_POPULATE), unix.MAP_SHARED|unix.MAP_FIXED),
						seccomp.NonNegativeFD{},
					},
					seccomp.SumAtMost{Arg1: 0, Arg2: 1, Max: uintptr(maxUserAddr)},
				},
				// Stub shared regions: stacks, context queue and contexts.
				seccomp.PerArg{
					seccomp.GreaterThanOrEqual(stubROMapEnd),
					seccomp.AnyValue{},
					seccomp.BitsAllowlist(unix.PROT_READ | unix.PROT_WRITE),
					seccomp.EqualTo(unix.MAP_SHARED | unix.MAP_FIXED),
					seccomp.NonNegativeFD{},
				},
				// Stub private anonymous regions: private stacks and
				// spinning queue.
				seccomp.PerArg{
					seccomp.GreaterThanOrEqual(stubROMapEnd),
					seccomp.AnyValue{},
					seccomp.EqualTo(unix.PROT_READ | unix.PROT_WRITE),
					seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
				},
			}),
			unix.SYS_MUNMAP: seccomp.MatchAll{},

			// For sysmsg threads and syscall threads.
			unix.SYS_RT_SIGRETURN: seccomp.PerArg{seccomp.RuleIP: seccomp.EqualTo(stubSigreturnIP)},
			unix.SYS_FUTEX: ipInRange(stubStart, stubExecMapEnd, seccomp.Or{
				seccomp.PerArg{
					seccomp.GreaterThanOrEqual(stubROMapEnd),
					seccomp.MaskedEqual(math.MaxUint32, linux.FUTEX_WAKE),
					seccomp.MaskedEqual(math.MaxUint32, 1),
				},
				seccomp.PerArg{
					seccomp.GreaterThanOrEqual(stubROMapEnd),
					seccomp.MaskedEqual(math.MaxUint32, linux.FUTEX_WAIT),
					seccomp.AnyValue{},
					seccomp.EqualTo(0), // timeout
				},
			}),
			unix.SYS_SIGALTSTACK: fromInit(seccomp.PerArg{
				seccomp.GreaterThanOrEqual(stubROMapEnd),
				seccomp.EqualTo(0),
			}),
			unix.SYS_EXIT_GROUP: fromInit(),
			seccomp.SYS_SECCOMP: fromInit(seccomp.Or{
				seccomp.PerArg{
					seccomp.EqualTo(linux.SECCOMP_SET_MODE_FILTER),
					seccomp.EqualTo(0),
					seccomp.EqualTo(stubSysmsgRules),
				},
				seccomp.PerArg{
					seccomp.EqualTo(linux.SECCOMP_SET_MODE_FILTER),
					seccomp.EqualTo(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER),
					seccomp.EqualTo(stubSyscallRules),
				},
			}),
		}),
		Action: seccomp.Allow,
	}}
	return &seccomp.Program{
		RuleSets: rules,
		Options: seccomp.ProgramOptions{
			DefaultAction: seccomp.Trap,
			BadArchAction: seccomp.Trap,
			HotSyscalls:   []uintptr{unix.SYS_RT_SIGRETURN, unix.SYS_FUTEX},
		},
	}
}

// SysmsgThread returns the program that only allows system calls made from
// the sysmsg code stub.
func SysmsgThread(vars precompiledseccomp.Values) *seccomp.Program {
	stubSysmsgStart := vars.GetUint64(stubSysmsgStartVar)
	rules := []seccomp.RuleSet{{
		// Allow instructions from the sysmsg code stub, which is limited by one page.
		Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_FUTEX: seccomp.Or{
				seccomp.PerArg{
					seccomp.GreaterThan(stubSysmsgStart),
					seccomp.EqualTo(linux.FUTEX_WAKE),
					seccomp.EqualTo(1),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.AnyValue{},                   // val3: FUTEX_WAKE ignores it.
					seccomp.GreaterThan(stubSysmsgStart), // rip
				},
				seccomp.PerArg{
					seccomp.GreaterThan(stubSysmsgStart),
					seccomp.EqualTo(linux.FUTEX_WAIT),
					seccomp.AnyValue{},
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.EqualTo(0),
					seccomp.GreaterThan(stubSysmsgStart), // rip
				},
			},
			unix.SYS_RT_SIGRETURN: seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.GreaterThan(stubSysmsgStart), // rip
			},
		}),
		Action: seccomp.Allow,
	}}
	return &seccomp.Program{
		RuleSets: slices.Concat(sysmsgThreadArchRules(vars), rules),
		Options: seccomp.ProgramOptions{
			DefaultAction: seccomp.Trap,
			BadArchAction: seccomp.Trap,
		},
	}
}

// SyscallThread returns the program installed in syscall threads when seccomp
// user notifications are used.
// It sends `exit_group` to the Sentry as a notification.
func SyscallThread(precompiledseccomp.Values) *seccomp.Program {
	return &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_CLONE: seccomp.PerArg{
						seccomp.MaskedEqual(unix.CLONE_PARENT, unix.CLONE_PARENT),
					},
					seccomp.SYS_SECCOMP: seccomp.PerArg{
						seccomp.AnyValue{},
						seccomp.MaskedEqual(linux.SECCOMP_FILTER_FLAG_NEW_LISTENER, linux.SECCOMP_FILTER_FLAG_NEW_LISTENER),
					},
					unix.SYS_KILL: seccomp.MatchAll{},
				}),
				Action: seccomp.Trap,
			},
			{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_EXIT_GROUP: seccomp.MatchAll{},
				}),
				Action: seccomp.UserNotify,
			},
		},
		Options: seccomp.ProgramOptions{
			DefaultAction: seccomp.Allow,
			BadArchAction: seccomp.Trap,
		},
	}
}

// stubProgram is a seccomp program to precompile.
type stubProgram struct {
	name string
	vars precompiledseccomp.Values
	fn   func(precompiledseccomp.Values) *seccomp.Program
}

// PrecompiledPrograms returns the set of seccomp programs to precompile.
func PrecompiledPrograms() ([]precompiledseccomp.Program, error) {
	var programs []precompiledseccomp.Program
	for _, p := range slices.Concat([]stubProgram{
		{StubProcessName, stubProcessVars(StubLayout{}), StubProcess},
		{SysmsgThreadName, SysmsgThreadVars(0, 0), SysmsgThread},
		{SyscallThreadName, nil, SyscallThread},
	}, archPrograms()) {
		program, err := precompiledseccomp.Precompile(p.name, slices.Collect(maps.Keys(p.vars)), p.fn)
		if err != nil {
			return nil, fmt.Errorf("cannot precompile seccomp program %q: %w", p.name, err)
		}
		programs = append(programs, program)
	}
	return programs, nil
}
