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
	"slices"
	"strings"
	"testing"
)

// neoverseV1HWCap1 and neoverseV1HWCap2 hold the AT_HWCAP and AT_HWCAP2 bits
// that Linux reports on a Neoverse V1 core, an Armv8.4 processor with SVE.
const (
	neoverseV1HWCap1 = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_AES | HWCAP_PMULL |
		HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32 | HWCAP_ATOMICS | HWCAP_FPHP | HWCAP_ASIMDHP |
		HWCAP_CPUID | HWCAP_ASIMDRDM | HWCAP_JSCVT | HWCAP_FCMA | HWCAP_LRCPC | HWCAP_DCPOP |
		HWCAP_SHA3 | HWCAP_SM3 | HWCAP_SM4 | HWCAP_ASIMDDP | HWCAP_SHA512 | HWCAP_SVE |
		HWCAP_ASIMDFHM | HWCAP_DIT | HWCAP_USCAT | HWCAP_ILRCPC | HWCAP_FLAGM | HWCAP_SSBS |
		HWCAP_PACA | HWCAP_PACG
	neoverseV1HWCap2 = HWCAP2_DCPODP | HWCAP2_SVEI8MM | HWCAP2_SVEBF16 | HWCAP2_I8MM |
		HWCAP2_BF16 | HWCAP2_DGH | HWCAP2_RNG
)

// cortexA72HWCap1 holds the AT_HWCAP bits that Linux reports on the
// Cortex-A72 cores of an AWS Graviton1, an Armv8.0 processor with the
// cryptographic extensions.
const cortexA72HWCap1 = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_AES | HWCAP_PMULL |
	HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_CRC32 | HWCAP_CPUID

// raspberryPi4HWCap1 holds the AT_HWCAP bits that Linux reports on the
// Cortex-A72 cores of a Raspberry Pi 4, which have no cryptographic
// extensions.
const raspberryPi4HWCap1 = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_CRC32 | HWCAP_CPUID

// armv80Features lists the /proc/cpuinfo names of the armv8.0 profile.
var armv80Features = []string{"fp", "asimd", "aes", "pmull", "sha1", "sha2", "crc32"}

func mustLookupProfile(t *testing.T, name string) Profile {
	t.Helper()
	p, ok := LookupProfile(name)
	if !ok {
		t.Fatalf("LookupProfile(%q) found no profile", name)
	}
	return p
}

// cpuinfoFeatures returns the feature names on the Features line that fs
// writes to /proc/cpuinfo.
func cpuinfoFeatures(t *testing.T, fs FeatureSet) []string {
	t.Helper()
	var b strings.Builder
	fs.WriteCPUInfoTo(0, 1, fs.CPUFreqMHz(), &b)
	for line := range strings.SplitSeq(b.String(), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "Features" {
			return strings.Fields(value)
		}
	}
	t.Fatalf("/proc/cpuinfo has no Features line:\n%s", b.String())
	return nil
}

func TestLookupProfileResolvesNamesAndPortableAlias(t *testing.T) {
	if got, want := ProfileNames(), []string{"armv8.0", "armv8.1", "armv8.2"}; !slices.Equal(got, want) {
		t.Errorf("ProfileNames() = %v, want %v", got, want)
	}
	if got := mustLookupProfile(t, PortableProfileName).Name(); got != "armv8.0" {
		t.Errorf("LookupProfile(%q).Name() = %q, want armv8.0", PortableProfileName, got)
	}
	for _, name := range []string{"", "host", "x86-64-v2", "armv8.3", "ARMv8.0"} {
		if p, ok := LookupProfile(name); ok {
			t.Errorf("LookupProfile(%q) = %q, want no profile", name, p.Name())
		}
	}
}

func TestRestrictToProfileHidesFeaturesOutsideBaseline(t *testing.T) {
	host := FeatureSet{hwCap: hwCap{hwCap1: neoverseV1HWCap1, hwCap2: neoverseV1HWCap2}, cpuPartHex: 0xd40}
	for _, tc := range []struct {
		profile  string
		hwCap1   uint64
		features []string
	}{
		{"armv8.0", armv80HWCap1, armv80Features},
		{"armv8.1", armv80HWCap1 | HWCAP_ATOMICS | HWCAP_ASIMDRDM, slices.Concat(armv80Features, []string{"atomics", "asimdrdm"})},
		{
			"armv8.2",
			armv80HWCap1 | HWCAP_ATOMICS | HWCAP_ASIMDRDM | HWCAP_DCPOP | HWCAP_FPHP | HWCAP_ASIMDHP | HWCAP_ASIMDDP | HWCAP_LRCPC,
			// The order and the names match /proc/cpuinfo of a Cortex-A75
			// phone, without evtstrm and cpuid.
			slices.Concat(armv80Features, []string{"atomics", "fphp", "asimdhp", "asimdrdm", "lrcpc", "dcpop", "asimddp"}),
		},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			got, err := host.RestrictToProfile(mustLookupProfile(t, tc.profile))
			if err != nil {
				t.Fatalf("RestrictToProfile: %v", err)
			}
			if hw := got.AllowedHWCap1(); hw != tc.hwCap1 {
				t.Errorf("AT_HWCAP = %#x, want %#x", hw, tc.hwCap1)
			}
			if hw := got.AllowedHWCap2(); hw != 0 {
				t.Errorf("AT_HWCAP2 = %#x, want 0", hw)
			}
			if features := cpuinfoFeatures(t, got); !slices.Equal(features, tc.features) {
				t.Errorf("/proc/cpuinfo Features = %v, want %v", features, tc.features)
			}
			if got.CPUPartnum() != host.CPUPartnum() {
				t.Errorf("CPUPartnum() = %#x, want the host value %#x", got.CPUPartnum(), host.CPUPartnum())
			}
		})
	}
}

func TestRestrictToProfileRejectsHostBelowBaseline(t *testing.T) {
	host := FeatureSet{hwCap: hwCap{hwCap1: cortexA72HWCap1}}
	_, err := host.RestrictToProfile(mustLookupProfile(t, "armv8.1"))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
	if perr.Profile != "armv8.1" {
		t.Errorf("ProfileError.Profile = %q, want armv8.1", perr.Profile)
	}
	if want := []string{"atomics", "asimdrdm"}; !slices.Equal(perr.Missing, want) {
		t.Errorf("ProfileError.Missing = %v, want %v", perr.Missing, want)
	}
}

func TestRestrictToProfileRejectsHostWithoutTheCommonFeatures(t *testing.T) {
	host := FeatureSet{hwCap: hwCap{hwCap1: raspberryPi4HWCap1}}
	_, err := host.RestrictToProfile(mustLookupProfile(t, PortableProfileName))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
	if want := []string{"aes", "pmull", "sha1", "sha2"}; !slices.Equal(perr.Missing, want) {
		t.Errorf("ProfileError.Missing = %v, want %v", perr.Missing, want)
	}
}

func TestRestrictToProfileRejectsArmv82HostWithoutThePhoneFeatures(t *testing.T) {
	// The host has each mandatory feature of Armv8.2 and lacks the dot
	// product instructions and LDAPR, which the Arm architecture leaves
	// optional in that version.
	host := FeatureSet{hwCap: hwCap{hwCap1: neoverseV1HWCap1 &^ (HWCAP_ASIMDDP | HWCAP_LRCPC)}}
	_, err := host.RestrictToProfile(mustLookupProfile(t, "armv8.2"))
	var perr *ProfileError
	if !errors.As(err, &perr) {
		t.Fatalf("RestrictToProfile error = %v, want a *ProfileError", err)
	}
	if want := []string{"lrcpc", "asimddp"}; !slices.Equal(perr.Missing, want) {
		t.Errorf("ProfileError.Missing = %v, want %v", perr.Missing, want)
	}
	if _, err := host.RestrictToProfile(mustLookupProfile(t, "armv8.1")); err != nil {
		t.Errorf("the host does not satisfy armv8.1: %v", err)
	}
}

func TestRestrictedFeatureSetIsCompatibleWithOlderHost(t *testing.T) {
	newer := FeatureSet{hwCap: hwCap{hwCap1: neoverseV1HWCap1, hwCap2: neoverseV1HWCap2}}
	older := FeatureSet{hwCap: hwCap{hwCap1: cortexA72HWCap1}}

	if err := newer.checkCompatible(older); err == nil {
		t.Fatal("the unrestricted feature set is compatible with the older host, so the test cannot show the effect of a profile")
	}
	restricted, err := newer.RestrictToProfile(mustLookupProfile(t, PortableProfileName))
	if err != nil {
		t.Fatalf("RestrictToProfile: %v", err)
	}
	if err := restricted.checkCompatible(older); err != nil {
		t.Errorf("the portable feature set is incompatible with the older host: %v", err)
	}
}

func TestRestrictToProfileOnHostStaysCompatibleWithHost(t *testing.T) {
	Initialize()
	host := HostFeatureSet()
	restricted, err := host.RestrictToProfile(mustLookupProfile(t, PortableProfileName))
	if err != nil {
		t.Fatalf("the host does not satisfy the portable profile: %v", err)
	}
	if err := restricted.CheckHostCompatible(); err != nil {
		t.Errorf("CheckHostCompatible: %v", err)
	}
	if hw := restricted.AllowedHWCap1(); hw != armv80HWCap1 {
		t.Errorf("AT_HWCAP = %#x, want %#x", hw, uint64(armv80HWCap1))
	}
}

func TestRestrictToProfileRejectsZeroProfile(t *testing.T) {
	host := FeatureSet{hwCap: hwCap{hwCap1: neoverseV1HWCap1, hwCap2: neoverseV1HWCap2}}
	if _, err := host.RestrictToProfile(Profile{}); err == nil {
		t.Fatal("RestrictToProfile(Profile{}) succeeded, want error")
	}
}
