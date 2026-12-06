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
	"fmt"
	"slices"
)

// XCR0 bits of the state components that a profile can enable.
const (
	xcr0X87 = 1 << 0
	xcr0SSE = 1 << 1
	xcr0AVX = 1 << 2
)

// archProfile holds one microarchitecture level of the x86-64 psABI and the
// features of its processor generation.
type archProfile struct {
	// required lists the features of the profile. A profile requires each of
	// them.
	required []Feature

	// xcr0 holds the XCR0 bits of the state components that the level uses.
	// A zero value hides XSAVE, because the level includes no XSAVE feature.
	xcr0 uint64
}

// x8664Common lists the features that every x86-64 processor reports and that
// no psABI level names. A profile keeps the ones that the host has, and
// requires none, so that /proc/cpuinfo and CPUID stay plausible. The list
// follows the kvm64 model of QEMU. It omits the features that depend on the
// machine and not on the processor generation, such as hypervisor and ht.
var x8664Common = []Feature{
	X86FeatureDE,
	X86FeaturePSE,
	X86FeatureTSC,
	X86FeatureMSR,
	X86FeaturePAE,
	X86FeatureMCE,
	X86FeatureAPIC,
	X86FeatureSEP,
	X86FeatureMTRR,
	X86FeaturePGE,
	X86FeatureMCA,
	X86FeaturePAT,
	X86FeaturePSE36,
	X86FeatureCLFSH,
	X86FeatureNX,
	X86FeatureLM,
}

// The instruction set extensions that no psABI level names and that the
// processors of one generation have in common. A profile holds the psABI
// level and the extensions of its generation, in the same way as an arm64
// profile holds the extensions of the first phone processors of its Arm
// architecture version. A host without them does not satisfy the profile.
//
// The lists hold only the extensions that an application executes. They omit
// three groups:
//
//   - FSGSBASE: WRGSBASE of the guest changes the GS base that the systrap
//     platform uses, so the Sentry hides the feature from guests.
//   - XSAVEOPT and the other XSAVE variants: a profile reports the smallest
//     XSAVE description, so that signal frames stay equal on each host.
//   - ERMS: AMD Zen and Zen 2 do not report it.
var (
	// x8664V2Generation lists the extensions of Intel Westmere (2010) and
	// AMD Bulldozer (2011). Intel Nehalem (2008) has the psABI level without
	// AES and PCLMULQDQ, so it satisfies no profile.
	x8664V2Generation = []Feature{
		X86FeaturePCLMULDQ,
		X86FeatureAES,
		X86FeatureRDTSCP,
	}

	// x8664V3Generation lists the extensions of Intel Haswell (2013) and
	// AMD Zen (2017). Linux hides RDRAND on AMD families 15h and 16h, so an
	// AMD Excavator host satisfies x86-64-v2 only.
	x8664V3Generation = []Feature{
		X86FeatureRDRAND,
	}
)

// The feature lists of the profiles: the x86-64 psABI microarchitecture
// levels and the extensions of their generations. OSFXSR of the baseline
// level is a CR4 bit and has no CPUID bit.
var (
	x8664V1 = []Feature{
		X86FeatureFPU,
		X86FeatureCX8,
		X86FeatureCMOV,
		X86FeatureMMX,
		X86FeatureFXSR,
		X86FeatureSSE,
		X86FeatureSSE2,
		X86FeatureSYSCALL,
	}
	x8664V2 = slices.Concat(x8664V1, []Feature{
		X86FeatureSSE3,
		X86FeatureSSSE3,
		X86FeatureCX16,
		X86FeatureSSE4_1,
		X86FeatureSSE4_2,
		X86FeaturePOPCNT,
		X86FeatureLAHF64,
	}, x8664V2Generation)
	x8664V3 = slices.Concat(x8664V2, []Feature{
		X86FeatureFMA,
		X86FeatureMOVBE,
		X86FeatureXSAVE,
		X86FeatureOSXSAVE,
		X86FeatureAVX,
		X86FeatureF16C,
		X86FeatureBMI1,
		X86FeatureAVX2,
		X86FeatureBMI2,
		X86FeatureLZCNT,
	}, x8664V3Generation)
)

// profiles lists the profiles of amd64 from the smallest baseline to the
// largest. The names match the x86-64 psABI and the GOAMD64 values. Each
// profile also holds the extensions of its processor generation.
var profiles = []Profile{
	{name: "x86-64-v2", arch: archProfile{required: x8664V2}},
	{name: "x86-64-v3", arch: archProfile{required: x8664V3, xcr0: xcr0X87 | xcr0SSE | xcr0AVX}},
}

// RestrictToProfile returns a copy of fs that reports only the features of p
// and the features of x8664Common that fs has. It returns a *ProfileError
// when fs lacks a feature that p requires.
//
// CPUID leaf 0xD of the result reports the XCR0 bits of p, so the signal
// frame xfeatures and the sigreturn checks of the Sentry follow p. A profile
// without XSAVE reports no leaf 0xD. The feature registers report no bit that
// has no Feature, so an emulated CPUID shows the guest no newer extension.
// The vendor, the processor signature, and the brand string stay those of fs.
func (fs FeatureSet) RestrictToProfile(p Profile) (FeatureSet, error) {
	var missing []string
	for _, f := range p.arch.required {
		if !fs.HasFeature(f) {
			missing = append(missing, f.String())
		}
	}
	if len(missing) > 0 {
		return FeatureSet{}, &ProfileError{Profile: p.name, Missing: missing}
	}
	xcr0 := p.arch.xcr0
	if absent := xcr0 &^ fs.ValidXCR0Mask(); absent != 0 {
		return FeatureSet{}, &ProfileError{Profile: p.name, Missing: []string{fmt.Sprintf("XCR0 bits %#x", absent)}}
	}

	base := fs
	if xcr0 != 0 {
		base = fs.RestrictXSAVE(xcr0)
	}
	s := base.ToStatic()
	clearFeatureBits(s)
	for _, f := range x8664Common {
		if fs.HasFeature(f) {
			s.Add(f)
		}
	}
	for _, f := range p.arch.required {
		s.Add(f)
	}
	keepXSAVEComponents(s, xcr0)

	rfs := s.ToFeatureSet()
	rfs.hwCap = fs.hwCap
	return rfs, nil
}

// clearFeatureBits clears each register of s that reports feature bits,
// including the bits that have no Feature.
func clearFeatureBits(s Static) {
	in := In{Eax: uint32(featureInfo)}
	out := s[in]
	out.Ecx, out.Edx = 0, 0
	s[in] = out

	// Each register of leaf 7 reports features, except for EAX of sub-leaf 0,
	// which holds the number of the highest sub-leaf.
	s[In{Eax: uint32(extendedFeatureInfo)}] = Out{}
	delete(s, In{Eax: extendedFeatureInfoSub.eax(), Ecx: extendedFeatureInfoSub.ecx()})

	in = In{Eax: uint32(extendedFeatures)}
	out = s[in]
	out.Ecx, out.Edx = 0, 0
	s[in] = out

	// EBX of the address size leaf reports AMD extensions such as CLZERO.
	in = In{Eax: uint32(addressSizes)}
	out = s[in]
	out.Ebx = 0
	s[in] = out
}

// keepXSAVEComponents deletes each sub-leaf of leaf 0xD that xcr0 does not
// describe. Sub-leaf 0 stays when xcr0 has a bit. Sub-leaf 1 reports the
// XSAVEOPT, XSAVEC, and XSAVES features and the supervisor components, which
// no profile keeps. Each later sub-leaf describes the state component of its
// number.
func keepXSAVEComponents(s Static, xcr0 uint64) {
	for in := range s {
		if in.Eax != uint32(xSaveInfo) {
			continue
		}
		component := in.Ecx >= 2 && xcr0&(uint64(1)<<in.Ecx) != 0
		if xcr0 == 0 || in.Ecx != 0 && !component {
			delete(s, in)
		}
	}
}
