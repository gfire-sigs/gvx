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

//go:build linux

package systrap

import (
	"fmt"
	"runtime"
	"slices"
	"sync"

	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
)

// The go branch of gVisor checks in stubfilter_precompiled.go, which its
// generator built on amd64. Non-amd64 hosts compile all stub programs at
// runtime because their rules and variables differ from the amd64 file. On
// amd64, lookupStubFilter compiles both StubProcess and StubProcessPlusArchPrctl
// at runtime so setStubGSBase can invoke arch_prctl(ARCH_SET_GS) from
// initStubProcess on FSGSBASE and non-FSGSBASE hosts without editing upstream
// stubfilter files.
var (
	runtimeStubFiltersOnce sync.Once
	runtimeStubFilters     map[string]precompiledseccomp.Program
	runtimeStubFiltersErr  error
)

// lookupStubFilter returns the program for name and whether it exists.
func lookupStubFilter(name string) (precompiledseccomp.Program, bool) {
	runtimeStubFiltersOnce.Do(func() {
		programs, err := stubfilter.RuntimePrecompiledPrograms()
		if err != nil {
			runtimeStubFiltersErr = err
			return
		}
		runtimeStubFilters = make(map[string]precompiledseccomp.Program, len(programs))
		for _, p := range programs {
			runtimeStubFilters[p.Name] = p
		}
	})
	if runtimeStubFiltersErr != nil {
		panic(fmt.Sprintf("cannot build the seccomp programs of the stubs: %v", runtimeStubFiltersErr))
	}
	if p, ok := runtimeStubFilters[name]; ok {
		// RenderInstructions writes variable values into Bytecode32 in place,
		// so return an isolated copy matching GetPrecompiled.
		p.Bytecode32 = slices.Clone(p.Bytecode32)
		return p, true
	}
	if runtime.GOARCH == "amd64" {
		return GetPrecompiled(name)
	}
	return precompiledseccomp.Program{}, false
}
