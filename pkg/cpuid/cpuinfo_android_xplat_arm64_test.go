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

//go:build android && arm64

package cpuid

import "testing"

// TestHostCPUInfoOnAndroidReadsProcCPUInfo checks that an Android host fills
// the /proc/cpuinfo fields of the host feature set. Linux prints 8 as the
// "CPU architecture" of every arm64 core.
func TestHostCPUInfoOnAndroidReadsProcCPUInfo(t *testing.T) {
	Initialize()
	fs := HostFeatureSet()
	if got := fs.CPUArchitecture(); got != 8 {
		t.Errorf("CPU architecture = %d, want 8", got)
	}
	if fs.CPUImplementer() == 0 {
		t.Errorf("CPU implementer = 0, want the host's value")
	}
}
