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

import (
	"errors"
	"math/bits"
)

// archProfile holds the AT_HWCAP bits of one profile. A profile requires
// every bit and keeps no other bit.
type archProfile struct {
	hwCap1 uint64
}

// The AT_HWCAP bits of each profile. A profile holds the instruction set
// extensions of the first phone processors of its Arm architecture version,
// because phones are the smallest arm64 hosts that gvx supports. The Arm
// architecture leaves several of these extensions optional, so a profile
// holds more than the mandatory features of its version. The profiles omit
// EVTSTRM and CPUID, which describe the kernel and not an instruction set.
//
//   - armv8.0: the Cortex-A53 and Cortex-A57 processors of the first arm64
//     phones (2014): floating point, Advanced SIMD, the cryptographic
//     extensions (AES, PMULL, SHA1, and SHA2), and CRC32. A processor without
//     the cryptographic extensions, such as the Cortex-A72 of a Raspberry
//     Pi 4, satisfies no profile.
//   - armv8.1: no phone generation stopped at Armv8.1, so the profile adds
//     only the mandatory features of the version: LSE and RDM.
//   - armv8.2: the Cortex-A55 and Cortex-A75 processors of the first Armv8.2
//     phones (2018): DPB, half-precision floating point, the dot product
//     instructions, and LDAPR (RCpc).
//
// No profile holds an AT_HWCAP2 feature, so every profile clears AT_HWCAP2.
const (
	armv80HWCap1 = HWCAP_FP | HWCAP_ASIMD | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32
	armv81HWCap1 = armv80HWCap1 | HWCAP_ATOMICS | HWCAP_ASIMDRDM
	armv82HWCap1 = armv81HWCap1 | HWCAP_DCPOP | HWCAP_FPHP | HWCAP_ASIMDHP | HWCAP_ASIMDDP | HWCAP_LRCPC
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
	if p.name == "" {
		return FeatureSet{}, errors.New("empty CPU profile")
	}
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
