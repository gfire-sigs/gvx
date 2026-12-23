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
	"runtime"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
)

func TestLookupStubFilterReturnsIsolatedBytecode(t *testing.T) {
	layoutA := stubfilter.StubLayout{
		MaxUserAddress: 0x0000_7fff_0000_0000,
		Start:          0x0000_7fff_1000_0000,
		SysmsgStart:    0x0000_7fff_1000_1000,
		SigreturnIP:    0x0000_7fff_1000_1009,
		ExecMapEnd:     0x0000_7fff_1000_4000,
		SyscallRules:   0x0000_7fff_1000_6000,
		ROMapEnd:       0x0000_7fff_1000_7000,
	}
	layoutB := stubfilter.StubLayout{
		MaxUserAddress: 0x0000_7fff_0000_0000,
		Start:          0x0000_7fff_2000_0000,
		SysmsgStart:    0x0000_7fff_2000_1000,
		SigreturnIP:    0x0000_7fff_2000_1009,
		ExecMapEnd:     0x0000_7fff_2000_4000,
		SyscallRules:   0x0000_7fff_2000_6000,
		ROMapEnd:       0x0000_7fff_2000_7000,
	}

	names := []string{stubfilter.StubProcessName}
	if runtime.GOARCH == "amd64" {
		names = append(names, "systrap_stub_process_arch_prctl")
	}
	var wg sync.WaitGroup
	for _, name := range names {
		for i := 0; i < 8; i++ {
			layout := layoutA
			if i%2 == 1 {
				layout = layoutB
			}
			wg.Add(1)
			go func(progName string, l stubfilter.StubLayout) {
				defer wg.Done()
				prog, ok := lookupStubFilter(progName)
				if !ok {
					t.Errorf("lookupStubFilter(%q) returned !ok", progName)
					return
				}
				if _, err := prog.RenderInstructions(stubfilter.StubProcessVars(l)); err != nil {
					t.Errorf("RenderInstructions(%q): %v", progName, err)
				}
			}(name, layout)
		}
	}
	wg.Wait()
}
