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

package cpuid

import "math/bits"

// archProfile holds the AT_HWCAP bits of one profile. A profile requires
// every bit and keeps no other bit.
type archProfile struct {
	hwCap1 uint64
}

// armCommonHWCap1 holds the AT_HWCAP bits of the features that the Arm
// architecture leaves optional and that the processors of current hosts have
// in common: the Armv8.0 cryptographic extensions (AES, PMULL, SHA1, and SHA2)
// and CRC32. Each profile requires them, so that a guest keeps hardware
// cryptography and checksums. A processor without them, such as the
// Cortex-A72 of a Raspberry Pi 4, satisfies no profile.
const armCommonHWCap1 = HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32

// The AT_HWCAP bits of each profile: the features that the Arm architecture
// version makes mandatory at EL0, and armCommonHWCap1. Armv8.1 makes LSE and
// RDM mandatory. Armv8.2 adds DPB. No version up to Armv8.2 makes an
// AT_HWCAP2 feature mandatory, so every profile clears AT_HWCAP2.
const (
	armv80HWCap1 = HWCAP_FP | HWCAP_ASIMD | armCommonHWCap1
	armv81HWCap1 = armv80HWCap1 | HWCAP_ATOMICS | HWCAP_ASIMDRDM
	armv82HWCap1 = armv81HWCap1 | HWCAP_DCPOP
)

// profiles lists the profiles of arm64 from the smallest baseline to the
// largest. The names match the GOARM64 values of the release targets.
var profiles = []Profile{
	{name: "armv8.0", arch: archProfile{hwCap1: armv80HWCap1}},
	{name: "armv8.1", arch: archProfile{hwCap1: armv81HWCap1}},
	{name: "armv8.2", arch: archProfile{hwCap1: armv82HWCap1}},
}

// RestrictToProfile returns a copy of fs that keeps only the AT_HWCAP bits of
// p and no AT_HWCAP2 bit. It returns a *ProfileError when fs lacks a bit that
// p requires. The Sentry derives /proc/cpuinfo, AT_HWCAP, and AT_HWCAP2 from
// the result.
func (fs FeatureSet) RestrictToProfile(p Profile) (FeatureSet, error) {
	if absent := p.arch.hwCap1 &^ fs.hwCap.hwCap1; absent != 0 {
		return FeatureSet{}, &ProfileError{Profile: p.name, Missing: hwCap1Names(absent)}
	}
	fs.hwCap.hwCap1 &= p.arch.hwCap1
	fs.hwCap.hwCap2 = 0
	return fs, nil
}

// hwCap1Names returns the /proc/cpuinfo names of the AT_HWCAP bits in mask,
// from the lowest bit to the highest.
func hwCap1Names(mask uint64) []string {
	var names []string
	for ; mask != 0; mask &= mask - 1 {
		names = append(names, Feature(bits.TrailingZeros64(mask)).String())
	}
	return names
}
