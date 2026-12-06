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
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// XCR0 bits of the AVX-512 state components.
const xcr0AVX512 = XSAVEFeatureAVX512op | XSAVEFeatureAVX512zmm0 | XSAVEFeatureAVX512zmm16

// ring0HostExtras lists optional Ring-0 features present on many bare-metal
// CPUs but absent on some cloud microVM templates.
var ring0HostExtras = []Feature{
	X86FeatureDE,
	X86FeaturePSE,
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
}

// westmereFeatures lists the features of an Intel Westmere processor: the
// x86-64-v2 level with AES, PCLMULQDQ, and RDTSCP, and without XSAVE.
var westmereFeatures = slices.Concat(ring0HostExtras, x8664V2, []Feature{
	X86FeatureVME,
	X86FeatureHTT,
})

// nehalemFeatures lists the features of an Intel Nehalem processor: the
// x86-64-v2 level of the psABI with RDTSCP, and without AES and PCLMULQDQ.
var nehalemFeatures = slices.DeleteFunc(slices.Clone(westmereFeatures), func(f Feature) bool {
	return f == X86FeatureAES || f == X86FeaturePCLMULDQ
})

// excavatorFeatures lists a subset of the features that Linux reports on an
// AMD Excavator processor: the x86-64-v3 level without RDRAND, which Linux
// hides on AMD family 15h.
var excavatorFeatures = slices.DeleteFunc(slices.Concat(ring0HostExtras, x8664V3), func(f Feature) bool {
	return f == X86FeatureRDRAND
})

// sapphireRapidsFeatures lists a subset of the features of an Intel Sapphire
// Rapids processor that runs as a virtual machine: the x86-64-v3 level with
// AVX-512 and the XSAVE variants.
var sapphireRapidsFeatures = slices.Concat(ring0HostExtras, x8664V3, []Feature{
	X86FeatureVME,
	X86FeatureHTT,
	X86FeatureHypervisor,
	X86FeatureERMS,
	X86FeatureFSGSBase,
	X86FeatureSHA,
	X86FeatureAVX512F,
	X86FeatureAVX512DQ,
	X86FeatureAVX512CD,
	X86FeatureAVX512BW,
	X86FeatureAVX512VL,
	X86FeatureAVX512_BF16,
	X86FeatureXSAVEOPT,
	X86FeatureXSAVEC,
	X86FeatureXSAVES,
})

// syntheticHost returns the feature set of a host that reports features and
// the XCR0 bits of xcr0. The cache line size is 64 bytes.
func syntheticHost(xcr0 uint64, features []Feature) FeatureSet {
	s := Static{
		In{Eax: uint32(vendorID)}:    {Eax: uint32(xSaveInfo), Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		In{Eax: uint32(featureInfo)}: {Eax: 0x806f8, Ebx: 8 << 8},
	}
	if xcr0 != 0 {
		s[In{Eax: uint32(xSaveInfo)}] = Out{Eax: uint32(xcr0), Ebx: 2696, Ecx: 2696}
		s[In{Eax: uint32(xSaveInfo), Ecx: 2}] = Out{Eax: 256, Ebx: 576}
		for _, c := range []struct{ component, size, offset uint32 }{{5, 64, 1088}, {6, 512, 1152}, {7, 1024, 1664}} {
			if xcr0&(1<<c.component) != 0 {
				s[In{Eax: uint32(xSaveInfo), Ecx: c.component}] = Out{Eax: c.size, Ebx: c.offset}
			}
		}
	}
	for _, f := range features {
		s.Add(f)
	}
	return s.ToFeatureSet()
}

func mustLookupProfile(t *testing.T, name string) Profile {
	t.Helper()
	p, ok := LookupProfile(name)
	if !ok {
		t.Fatalf("LookupProfile(%q) found no profile", name)
	}
	return p
}

func mustRestrict(t *testing.T, fs FeatureSet, profile string) FeatureSet {
	t.Helper()
	got, err := fs.RestrictToProfile(mustLookupProfile(t, profile))
	if err != nil {
		t.Fatalf("RestrictToProfile(%s): %v", profile, err)
	}
	return got
}

// cpuinfoFlags returns the names on the flags line that fs writes to
// /proc/cpuinfo.
func cpuinfoFlags(t *testing.T, fs FeatureSet) []string {
	t.Helper()
	var b strings.Builder
	fs.WriteCPUInfoTo(0, 1, 2000, &b)
	for line := range strings.SplitSeq(b.String(), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "flags" {
			return strings.Fields(value)
		}
	}
	t.Fatalf("/proc/cpuinfo has no flags line:\n%s", b.String())
	return nil
}

// saveAndLoad returns fs as a checkpoint saves it and a restore loads it.
func saveAndLoad(fs FeatureSet) FeatureSet {
	var loaded FeatureSet
	loaded.loadFunction(context.Background(), fs.saveFunction())
	loaded.hwCap = fs.hwCap
	return loaded
}

func TestLookupProfileResolvesNamesAndPortableAlias(t *testing.T) {
	if got, want := ProfileNames(), []string{"x86-64-v2", "x86-64-v3"}; !slices.Equal(got, want) {
		t.Errorf("ProfileNames() = %v, want %v", got, want)
	}
	if got := mustLookupProfile(t, PortableProfileName).Name(); got != "x86-64-v2" {
		t.Errorf("LookupProfile(%q).Name() = %q, want x86-64-v2", PortableProfileName, got)
	}
	for _, name := range []string{"", "host", "armv8.0", "x86-64-v4", "X86-64-V2"} {
		if p, ok := LookupProfile(name); ok {
			t.Errorf("LookupProfile(%q) = %q, want no profile", name, p.Name())
		}
	}
}

func TestRestrictToProfileHidesFeaturesOutsideBaseline(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX|xcr0AVX512, sapphireRapidsFeatures)
	for _, tc := range []struct {
		profile string
		xcr0    uint64
		present []string
		absent  []string
	}{
		{
			profile: "x86-64-v2",
			present: []string{"fpu", "tsc", "cx8", "cmov", "clflush", "sse2", "syscall", "nx", "lm", "pni", "ssse3", "cx16", "sse4_1", "sse4_2", "popcnt", "lahf_lm", "aes", "pclmulqdq", "rdtscp"},
			absent:  []string{"mtrr", "pat", "apic", "vme", "ht", "hypervisor", "rdrand", "erms", "fsgsbase", "sha_ni", "xsave", "xsaveopt", "xsavec", "xsaves", "avx", "avx2", "fma", "bmi1", "bmi2", "f16c", "movbe", "abm", "avx512f", "avx512vl", "avx512_bf16"},
		},
		{
			profile: "x86-64-v3",
			xcr0:    XSAVEFeatureX87 | XSAVEFeatureSSE | XSAVEFeatureAVX,
			present: []string{"fpu", "tsc", "clflush", "nx", "lm", "sse4_2", "popcnt", "xsave", "avx", "avx2", "fma", "bmi1", "bmi2", "f16c", "movbe", "abm", "aes", "pclmulqdq", "rdtscp", "rdrand"},
			absent:  []string{"mtrr", "pat", "apic", "vme", "ht", "hypervisor", "erms", "fsgsbase", "sha_ni", "xsaveopt", "xsavec", "xsaves", "avx512f", "avx512vl", "avx512_bf16"},
		},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			got := mustRestrict(t, host, tc.profile)
			flags := cpuinfoFlags(t, got)
			for _, name := range tc.present {
				if !slices.Contains(flags, name) {
					t.Errorf("/proc/cpuinfo flags lack %q: %v", name, flags)
				}
			}
			for _, name := range tc.absent {
				if slices.Contains(flags, name) {
					t.Errorf("/proc/cpuinfo flags hold %q: %v", name, flags)
				}
			}
			if mask := got.ValidXCR0Mask(); mask != tc.xcr0 {
				t.Errorf("ValidXCR0Mask() = %#x, want %#x", mask, tc.xcr0)
			}
			if use := got.UseXsave(); use != (tc.xcr0 != 0) {
				t.Errorf("UseXsave() = %t, want %t", use, tc.xcr0 != 0)
			}
			if got.VendorID() != host.VendorID() {
				t.Errorf("VendorID() = %q, want the host value %q", got.VendorID(), host.VendorID())
			}
			if got.CacheLine() != host.CacheLine() {
				t.Errorf("CacheLine() = %d, want the host value %d", got.CacheLine(), host.CacheLine())
			}
		})
	}
}

func TestRestrictToProfileReportsOnlyTheXSAVEComponentsOfTheProfile(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX|xcr0AVX512, sapphireRapidsFeatures)

	v2 := mustRestrict(t, host, "x86-64-v2")
	for sub := range uint32(xSaveInfoNumLeaves) {
		if out := v2.Query(In{Eax: uint32(xSaveInfo), Ecx: sub}); out != (Out{}) {
			t.Errorf("x86-64-v2: CPUID leaf 0xD sub-leaf %d = %+v, want zero", sub, out)
		}
	}

	v3 := mustRestrict(t, host, "x86-64-v3")
	if out := v3.Query(In{Eax: uint32(xSaveInfo), Ecx: 2}); out != (Out{Eax: 256, Ebx: 576}) {
		t.Errorf("x86-64-v3: the AVX sub-leaf = %+v, want the host value", out)
	}
	for _, sub := range []uint32{1, 5, 6, 7} {
		if out := v3.Query(In{Eax: uint32(xSaveInfo), Ecx: sub}); out != (Out{}) {
			t.Errorf("x86-64-v3: CPUID leaf 0xD sub-leaf %d = %+v, want zero", sub, out)
		}
	}
}

func TestRestrictToProfileClearsFeatureBitsWithoutAName(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX, sapphireRapidsFeatures)
	s := host.ToStatic()
	leaf7 := In{Eax: uint32(extendedFeatureInfo)}
	out := s[leaf7]
	out.Eax, out.Ecx = 1, out.Ecx|1<<31
	s[leaf7] = out
	s[In{Eax: extendedFeatureInfoSub.eax(), Ecx: extendedFeatureInfoSub.ecx()}] = Out{Eax: 1 << 23, Edx: 1 << 19}
	s[In{Eax: uint32(addressSizes)}] = Out{Eax: 0x3030, Ebx: 1}
	host = s.ToFeatureSet()

	got := mustRestrict(t, host, "x86-64-v3")
	if out := got.Query(leaf7); out.Eax != 0 || out.Ecx != 0 || out.Edx != 0 {
		t.Errorf("CPUID leaf 7 = %+v, want only the EBX bits of the profile", out)
	}
	if out := got.Query(In{Eax: extendedFeatureInfoSub.eax(), Ecx: extendedFeatureInfoSub.ecx()}); out != (Out{}) {
		t.Errorf("CPUID leaf 7 sub-leaf 1 = %+v, want zero", out)
	}
	if out := got.Query(In{Eax: uint32(addressSizes)}); out != (Out{Eax: 0x3030}) {
		t.Errorf("CPUID leaf 0x80000008 = %+v, want only the address sizes", out)
	}
}

func TestRestrictToProfileOmitsOptionalRing0FeaturesForPortability(t *testing.T) {
	hostWithMTRR := syntheticHost(0, westmereFeatures)
	hostWithoutMTRR := syntheticHost(0, x8664V2)

	restricted := mustRestrict(t, hostWithMTRR, "x86-64-v2")
	for _, f := range ring0HostExtras {
		if restricted.HasFeature(f) {
			t.Errorf("restricted feature set keeps optional Ring-0 feature %v", f)
		}
	}
	if err := saveAndLoad(restricted).checkCompatible(hostWithoutMTRR); err != nil {
		t.Errorf("x86-64-v2 checkpoint from host with Ring-0 extras failed restore on minimal x86-64-v2 host: %v", err)
	}
}

func TestRestrictToProfileRejectsZeroProfile(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX, sapphireRapidsFeatures)
	if _, err := host.RestrictToProfile(Profile{}); err == nil {
		t.Fatal("RestrictToProfile(Profile{}) succeeded, want error")
	}
}

func TestRestrictToProfileRejectsHostBelowBaseline(t *testing.T) {
	_, err := syntheticHost(0, westmereFeatures).RestrictToProfile(mustLookupProfile(t, "x86-64-v3"))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
	if perr.Profile != "x86-64-v3" {
		t.Errorf("ProfileError.Profile = %q, want x86-64-v3", perr.Profile)
	}
	want := []string{"fma", "movbe", "xsave", "osxsave", "avx", "f16c", "bmi1", "avx2", "bmi2", "abm", "rdrand"}
	if !slices.Equal(perr.Missing, want) {
		t.Errorf("ProfileError.Missing = %v, want %v", perr.Missing, want)
	}
}

func TestRestrictToProfileRejectsV3HostWithoutTheFeaturesOfItsGeneration(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX, excavatorFeatures)
	_, err := host.RestrictToProfile(mustLookupProfile(t, "x86-64-v3"))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
	if want := []string{"rdrand"}; !slices.Equal(perr.Missing, want) {
		t.Errorf("ProfileError.Missing = %v, want %v", perr.Missing, want)
	}
	if _, err := host.RestrictToProfile(mustLookupProfile(t, "x86-64-v2")); err != nil {
		t.Errorf("the host does not satisfy x86-64-v2: %v", err)
	}
}

func TestRestrictToProfileRejectsHostWithoutTheFeaturesOfItsGeneration(t *testing.T) {
	for _, profile := range ProfileNames() {
		_, err := syntheticHost(0, nehalemFeatures).RestrictToProfile(mustLookupProfile(t, profile))
		var perr *ProfileError
		if !errors.As(err, &perr) {
			t.Fatalf("%s: RestrictToProfile error = %v, want a *ProfileError", profile, err)
		}
		for _, name := range []string{"pclmulqdq", "aes"} {
			if !slices.Contains(perr.Missing, name) {
				t.Errorf("%s: ProfileError.Missing = %v, want it to name %q", profile, perr.Missing, name)
			}
		}
	}
}

func TestRestrictToProfileRejectsHostWithoutTheXCR0BitsOfTheProfile(t *testing.T) {
	host := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE, sapphireRapidsFeatures)
	_, err := host.RestrictToProfile(mustLookupProfile(t, "x86-64-v3"))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
}

func TestRestrictedCheckpointIsCompatibleWithOlderHost(t *testing.T) {
	newer := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX|xcr0AVX512, sapphireRapidsFeatures)
	older := syntheticHost(0, westmereFeatures)
	haswell := syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX, slices.Concat(ring0HostExtras, x8664V3))

	if err := saveAndLoad(newer).checkCompatible(older); err == nil {
		t.Fatal("the unrestricted checkpoint is compatible with the older host, so the test cannot show the effect of a profile")
	}
	for _, tc := range []struct {
		profile string
		host    FeatureSet
		wantErr bool
	}{
		{"x86-64-v2", older, false},
		{"x86-64-v2", haswell, false},
		{"x86-64-v3", haswell, false},
		{"x86-64-v3", older, true},
	} {
		restored := saveAndLoad(mustRestrict(t, newer, tc.profile))
		err := restored.checkCompatible(tc.host)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s checkpoint on a host with flags %v: checkCompatible = %v, want an error: %t", tc.profile, cpuinfoFlags(t, tc.host), err, tc.wantErr)
		}
	}
}

func TestRestrictToProfileOnHostStaysCompatibleWithHost(t *testing.T) {
	Initialize()
	restricted, err := HostFeatureSet().RestrictToProfile(mustLookupProfile(t, PortableProfileName))
	if err != nil {
		t.Fatalf("the host does not satisfy the portable profile: %v", err)
	}
	if err := saveAndLoad(restricted).CheckHostCompatible(); err != nil {
		t.Errorf("CheckHostCompatible: %v", err)
	}
	for _, f := range []Feature{X86FeatureXSAVE, X86FeatureAVX, X86FeatureAVX2, X86FeatureAVX512F, X86FeatureHypervisor} {
		if restricted.HasFeature(f) {
			t.Errorf("the portable feature set reports %v", f)
		}
	}
	for _, f := range x8664V2Generation {
		if !restricted.HasFeature(f) {
			t.Errorf("the portable feature set lacks %v", f)
		}
	}
}
