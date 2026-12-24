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

package kernel

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

type copyUnitPlatform struct{ platform.Platform }

func (copyUnitPlatform) CopyUnit() uint64 { return 16 << 10 }

// TestKernelForwardsThePlatformCopyUnit checks the view that the memory manager
// has. A unit that only the concrete platform reports would stay invisible, and
// each write after a fork would copy 2 MiB.
func TestKernelForwardsThePlatformCopyUnit(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    platform.Platform
		want uint64
	}{
		{"platform with a unit", copyUnitPlatform{}, 16 << 10},
		{"platform without a unit", plainPlatform{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p platform.Platform = &Kernel{Platform: tc.p}
			cp, ok := p.(platform.CopyUnitPlatform)
			if !ok {
				t.Fatal("the kernel does not implement platform.CopyUnitPlatform")
			}
			if got := cp.CopyUnit(); got != tc.want {
				t.Errorf("CopyUnit() = %d, want %d", got, tc.want)
			}
		})
	}
}
