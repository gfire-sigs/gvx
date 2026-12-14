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

// StubProcessWithInitGSBase returns StubProcess plus an allow rule for
// arch_prctl(ARCH_SET_GS) from initStubProcess with a stub stack address.
// setStubGSBase injects that call from initRegs.Rip so a host Sentry stops
// patching the syscall instructions of the stub on amd64.
func StubProcessWithInitGSBase(vars precompiledseccomp.Values) *seccomp.Program {
	p := StubProcess(vars)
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

// RuntimePrecompiledPrograms compiles the StubProcess seccomp program for amd64
// with the initStubProcess ARCH_SET_GS rule at runtime.
func RuntimePrecompiledPrograms() ([]precompiledseccomp.Program, error) {
	vars := stubProcessVars(StubLayout{})
	p, err := precompiledseccomp.Precompile(
		StubProcessName,
		slices.Collect(maps.Keys(vars)),
		StubProcessWithInitGSBase,
	)
	if err != nil {
		return nil, fmt.Errorf("cannot precompile seccomp program %q: %w", StubProcessName, err)
	}
	return []precompiledseccomp.Program{p}, nil
}
