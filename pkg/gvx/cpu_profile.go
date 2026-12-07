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
	"fmt"
	"runtime"
	"strings"

	"z.gfire.dev/gvx/pkg/cpuid"
)

// CPUProfile names the set of CPU features that the Sentry reports to the
// guest. Config.CPUProfile describes the effect and its limits.
//
// Each profile other than CPUProfileHost also holds the features that the
// processors of its generation have in common. On amd64, a profile matches
// Intel Westmere and AMD Bulldozer (x86-64-v2), or Intel Haswell and AMD Zen
// (x86-64-v3). On arm64, a profile matches the first phone processors of its
// Arm architecture version. A host without these features does not satisfy
// the profile.
type CPUProfile string

const (
	// CPUProfileHost reports every feature that the backend supports on the
	// host. It is the default.
	CPUProfileHost CPUProfile = "host"
	// CPUProfilePortable selects the smallest baseline of the host
	// architecture: CPUProfileX8664V2 on amd64 and CPUProfileARMv80 on arm64.
	CPUProfilePortable CPUProfile = cpuid.PortableProfileName
	// CPUProfileX8664V2 is the x86-64-v2 level of the x86-64 psABI (SSE4.2,
	// SSSE3, POPCNT, and CMPXCHG16B) with AES, PCLMULQDQ, and RDTSCP, and
	// without XSAVE and AVX.
	CPUProfileX8664V2 CPUProfile = "x86-64-v2"
	// CPUProfileX8664V3 is the x86-64-v3 level of the x86-64 psABI. It adds
	// AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE, and RDRAND.
	CPUProfileX8664V3 CPUProfile = "x86-64-v3"
	// CPUProfileARMv80 is the Armv8.0 baseline of the first arm64 phones
	// (Cortex-A53 and Cortex-A57): floating point, Advanced SIMD, the
	// cryptographic extensions, and CRC32.
	CPUProfileARMv80 CPUProfile = "armv8.0"
	// CPUProfileARMv81 is the Armv8.1 baseline. It adds the LSE atomic
	// instructions and RDM.
	CPUProfileARMv81 CPUProfile = "armv8.1"
	// CPUProfileARMv82 is the Armv8.2 baseline of the first Armv8.2 phones
	// (Cortex-A55 and Cortex-A75). It adds DC CVAP, half-precision floating
	// point, the dot product instructions, and LDAPR.
	CPUProfileARMv82 CPUProfile = "armv8.2"
)

// ParseCPUProfile returns the CPU profile that s names on the host
// architecture. An empty s selects CPUProfileHost. A name that the host
// architecture does not define wraps ErrInvalidConfig.
func ParseCPUProfile(s string) (CPUProfile, error) {
	name := strings.ToLower(strings.TrimSpace(s))
	if name == "" || name == string(CPUProfileHost) {
		return CPUProfileHost, nil
	}
	if _, ok := cpuid.LookupProfile(name); !ok {
		names := append([]string{string(CPUProfileHost), string(CPUProfilePortable)}, cpuid.ProfileNames()...)
		return "", fmt.Errorf("%w: unsupported CPU profile %q on %s (want %s)", ErrInvalidConfig, s, runtime.GOARCH, strings.Join(names, ", "))
	}
	return CPUProfile(name), nil
}

// restrictToCPUProfile returns the features of fs that profile keeps.
// CPUProfileHost keeps fs whole. An error wraps ErrInvalidConfig: profile has
// no definition on the host architecture, or fs lacks a feature that profile
// requires.
func restrictToCPUProfile(fs cpuid.FeatureSet, profile CPUProfile) (cpuid.FeatureSet, error) {
	profile, err := ParseCPUProfile(string(profile))
	if err != nil {
		return cpuid.FeatureSet{}, err
	}
	if profile == CPUProfileHost {
		return fs, nil
	}
	// ParseCPUProfile accepted the name, so the lookup succeeds.
	baseline, _ := cpuid.LookupProfile(string(profile))
	restricted, err := fs.RestrictToProfile(baseline)
	if err != nil {
		return cpuid.FeatureSet{}, fmt.Errorf("%w: the host or backend does not satisfy the requested CPU profile: %w", ErrInvalidConfig, err)
	}
	return restricted, nil
}
