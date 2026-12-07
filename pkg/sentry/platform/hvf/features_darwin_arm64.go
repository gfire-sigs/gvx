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

//go:build darwin && arm64

package hvf

import (
	"errors"
	"unsafe"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// Feature register identifiers of hv_feature_reg_t (hv_vcpu_config.h).
const (
	hvFeatureRegIDAA64ISAR0 uint32 = 2
	hvFeatureRegIDAA64ISAR1 uint32 = 3
	hvFeatureRegIDAA64MMFR2 uint32 = 6
	hvFeatureRegIDAA64PFR0  uint32 = 7
)

// hvDefaultFeatureRegisters returns the ID registers of a vCPU that has the
// default configuration. Every vCPU of this backend has that configuration,
// so the values equal what vcpuWorker.readIDRegisters reads later. The query
// needs no vCPU, so New can run it before the first worker starts.
func hvDefaultFeatureRegisters() (hvcommon.IDRegisters, error) {
	s, err := loadSymbols()
	if err != nil {
		return hvcommon.IDRegisters{}, err
	}
	config, _, _ := darwinSyscall6(s.vcpuConfigCreate, 0, 0, 0, 0, 0, 0)
	if config == 0 {
		return hvcommon.IDRegisters{}, errors.New("hvf: hv_vcpu_config_create returned no configuration")
	}
	defer darwinSyscall6(s.osRelease, config, 0, 0, 0, 0, 0)

	var ids hvcommon.IDRegisters
	for _, f := range []struct {
		reg uint32
		dst *uint64
	}{
		{hvFeatureRegIDAA64PFR0, &ids.PFR0},
		{hvFeatureRegIDAA64ISAR0, &ids.ISAR0},
		{hvFeatureRegIDAA64ISAR1, &ids.ISAR1},
		{hvFeatureRegIDAA64MMFR2, &ids.MMFR2},
	} {
		r1, _, _ := darwinSyscall6(s.vcpuConfigGetFeatureReg, config, uintptr(f.reg), uintptr(unsafe.Pointer(f.dst)), 0, 0, 0)
		if err := hvResult("hv_vcpu_config_get_feature_reg", r1); err != nil {
			return hvcommon.IDRegisters{}, err
		}
	}
	return ids, nil
}

// guestIDRegisters returns the values that EL0 reads from the ID registers
// that report AT_HWCAP features. It applies the same emulation as a trapped
// MRS, so the allowlist masks of hvcommon have one definition.
func guestIDRegisters(ids hvcommon.IDRegisters) cpuid.GuestIDRegisters {
	read := func(crm, op2 uint32) uint64 {
		// The four registers are in the emulated ID space, so the read
		// always succeeds.
		v, _ := ids.EmulateSysRegRead(hvcommon.SysRegISS{Read: true, Op0: 3, CRm: crm, Op2: op2})
		return v
	}
	return cpuid.GuestIDRegisters{
		PFR0:  read(4, 0),
		ISAR0: read(6, 0),
		ISAR1: read(6, 1),
		MMFR2: read(7, 2),
	}
}

// GuestFeatureSet returns the CPU features that guests of the platform can
// use. The Sentry builds AT_HWCAP, AT_HWCAP2, and /proc/cpuinfo from it.
//
// The host feature set comes from the hw.optional sysctl keys, and the guest
// reads the ID registers of its vCPU. Hypervisor.framework can hide a host
// feature in those registers. On macOS 26.5 it hides FEAT_I8MM from a binary
// whose Mach-O build version names an SDK older than 26.3. The Go 1.27 linker
// names 26.2 unless the -macsdk linker flag overrides it. The result keeps a
// feature only when the guest registers report it.
func (p *Platform) GuestFeatureSet(host cpuid.FeatureSet) cpuid.FeatureSet {
	return host.RestrictToGuestIDRegisters(guestIDRegisters(p.vm.featureIDs))
}
