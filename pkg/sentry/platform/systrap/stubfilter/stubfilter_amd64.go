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

//go:build linux && amd64

package stubfilter

import (
	"slices"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
)

// StubProcessArchPrctlName is the program installed in stub processes on
// hosts without FSGSBASE.
const StubProcessArchPrctlName = "systrap_stub_process_arch_prctl"

func setSysmsgThreadArchVars(vars precompiledseccomp.Values, stubStart uint64) {
	vars.SetUint64(stubStartVar, stubStart)
}

func archPrograms() []stubProgram {
	return []stubProgram{
		{StubProcessArchPrctlName, stubProcessVars(StubLayout{}), StubProcessPlusArchPrctl},
	}
}

// StubProcessPlusArchPrctl returns the same program as `StubProcess`, plus a
// rule to allow stub-specific uses of `arch_prctl(2)`.
func StubProcessPlusArchPrctl(vars precompiledseccomp.Values) *seccomp.Program {
	stubSysmsgStart := stubAddr(vars, stubSysmsgStartLow32Var)
	stubExecMapEnd := stubAddr(vars, stubExecMapEndLow32Var)
	stubROMapEnd := stubAddr(vars, stubROMapEndLow32Var)
	p := StubProcess(vars)
	p.RuleSets = slices.Concat(p.RuleSets, []seccomp.RuleSet{
		{
			Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
				unix.SYS_ARCH_PRCTL: ipInRange(stubSysmsgStart, stubExecMapEnd, seccomp.Or{
					seccomp.PerArg{seccomp.EqualTo(linux.ARCH_SET_FS)},
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_GET_FS),
						seccomp.GreaterThanOrEqual(stubROMapEnd),
					},
					seccomp.PerArg{seccomp.EqualTo(linux.ARCH_SET_GS)},
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_GET_GS),
						seccomp.GreaterThanOrEqual(stubROMapEnd),
					},
				}),
			}),
			Action: seccomp.Allow,
		},
	})
	return p
}

func sysmsgThreadArchRules(vars precompiledseccomp.Values) []seccomp.RuleSet {
	stubStart := vars.GetUint64(stubStartVar)
	return []seccomp.RuleSet{
		{
			Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
				unix.SYS_ARCH_PRCTL: seccomp.Or{
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_SET_FS),
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.GreaterThan(stubStart), // rip
					},
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_GET_FS),
						seccomp.GreaterThan(stubStart),
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.GreaterThan(stubStart), // rip
					},
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_SET_GS),
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.GreaterThan(stubStart), // rip
					},
					seccomp.PerArg{
						seccomp.EqualTo(linux.ARCH_GET_GS),
						seccomp.GreaterThan(stubStart),
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.GreaterThan(stubStart), // rip
					},
				},
			}),
			Action: seccomp.Allow,
		},
	}
}
