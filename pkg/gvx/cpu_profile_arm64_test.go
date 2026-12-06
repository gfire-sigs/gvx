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

package gvx

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
)

// featureSetWithoutFeatures returns the feature set of a processor that
// reports no AT_HWCAP bit.
func featureSetWithoutFeatures() cpuid.FeatureSet {
	return cpuid.FeatureSet{}
}

// auxvValue returns the value of key in the auxiliary vector auxv.
func auxvValue(t *testing.T, auxv []byte, key uint64) uint64 {
	t.Helper()
	for ; len(auxv) >= 16; auxv = auxv[16:] {
		if binary.LittleEndian.Uint64(auxv) == key {
			return binary.LittleEndian.Uint64(auxv[8:])
		}
	}
	t.Fatalf("the guest auxiliary vector has no entry %d", key)
	return 0
}

func TestPortableCPUProfileHidesHostFeaturesInGuestHWCap(t *testing.T) {
	auxv := catInGuest(t, CPUProfilePortable, "/proc/self/auxv")
	want := uint64(cpuid.HWCAP_FP | cpuid.HWCAP_ASIMD | cpuid.HWCAP_AES | cpuid.HWCAP_PMULL |
		cpuid.HWCAP_SHA1 | cpuid.HWCAP_SHA2 | cpuid.HWCAP_CRC32)
	if got := auxvValue(t, auxv, linux.AT_HWCAP); got != want {
		t.Errorf("guest AT_HWCAP = %#x, want %#x", got, want)
	}
	if got := auxvValue(t, auxv, linux.AT_HWCAP2); got != 0 {
		t.Errorf("guest AT_HWCAP2 = %#x, want 0", got)
	}

	hostAuxv, wantFS := catInGuestWithPlatformFeatures(t, CPUProfileHost, "/proc/self/auxv")
	if got, want := auxvValue(t, hostAuxv, linux.AT_HWCAP), wantFS.AllowedHWCap1(); got != want {
		t.Errorf("guest AT_HWCAP with the host profile = %#x, want the platform guest value %#x", got, want)
	}
	if got, want := auxvValue(t, hostAuxv, linux.AT_HWCAP2), wantFS.AllowedHWCap2(); got != want {
		t.Errorf("guest AT_HWCAP2 with the host profile = %#x, want the platform guest value %#x", got, want)
	}
}
