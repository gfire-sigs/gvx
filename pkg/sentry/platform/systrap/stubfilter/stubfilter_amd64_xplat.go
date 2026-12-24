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
	"fmt"
	"maps"
	"slices"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
)

func withInitGSBase(p *seccomp.Program, vars precompiledseccomp.Values) *seccomp.Program {
	stubStart := stubAddr(vars, stubStartLow32Var)
	stubSysmsgStart := stubAddr(vars, stubSysmsgStartLow32Var)
	stubROMapEnd := stubAddr(vars, stubROMapEndLow32Var)
	p.RuleSets = append(p.RuleSets, seccomp.RuleSet{
		Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			unix.SYS_ARCH_PRCTL: ipInRange(stubStart, stubSysmsgStart, seccomp.PerArg{
				seccomp.EqualTo(linux.ARCH_SET_GS),
				seccomp.GreaterThanOrEqual(stubROMapEnd),
			}),
		}),
		Action: seccomp.Allow,
	})
	return p
}

// StubProcessWithInitGSBase returns StubProcess plus an allow rule for
// arch_prctl(ARCH_SET_GS) from initStubProcess with a stub stack address.
// setStubGSBase injects that call from initRegs.Rip so a host Sentry stops
// patching the syscall instructions of the stub on amd64.
func StubProcessWithInitGSBase(vars precompiledseccomp.Values) *seccomp.Program {
	return withInitGSBase(StubProcess(vars), vars)
}

// StubProcessPlusArchPrctlWithInitGSBase returns StubProcessPlusArchPrctl plus
// the initStubProcess arch_prctl(ARCH_SET_GS) allow rule for amd64 hosts
// without FSGSBASE.
func StubProcessPlusArchPrctlWithInitGSBase(vars precompiledseccomp.Values) *seccomp.Program {
	return withInitGSBase(StubProcessPlusArchPrctl(vars), vars)
}

// RuntimePrecompiledPrograms compiles both amd64 stub process seccomp programs
// (FSGSBASE and non-FSGSBASE) with the initStubProcess ARCH_SET_GS rule at
// runtime.
func RuntimePrecompiledPrograms() ([]precompiledseccomp.Program, error) {
	vars := stubProcessVars(StubLayout{})
	varNames := slices.Collect(maps.Keys(vars))
	specs := []struct {
		name string
		fn   func(precompiledseccomp.Values) *seccomp.Program
	}{
		{StubProcessName, StubProcessWithInitGSBase},
		{StubProcessArchPrctlName, StubProcessPlusArchPrctlWithInitGSBase},
	}
	programs := make([]precompiledseccomp.Program, 0, len(specs))
	for _, spec := range specs {
		p, err := precompiledseccomp.Precompile(spec.name, varNames, spec.fn)
		if err != nil {
			return nil, fmt.Errorf("cannot precompile seccomp program %q: %w", spec.name, err)
		}
		programs = append(programs, p)
	}
	return programs, nil
}
