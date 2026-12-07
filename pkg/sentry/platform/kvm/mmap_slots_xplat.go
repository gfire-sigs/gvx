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

//go:build linux

package kvm

import (
	"z.gfire.dev/gvx/pkg/hostarch"
)

// HasMappedVirtualAddr reports whether the KVM memory slot covering virtual is
// mapped in k.
func (k *KVM) HasMappedVirtualAddr(virtual uintptr) bool {
	if k == nil || k.machine == nil {
		return false
	}
	physical, _, ok := translateToPhysical(virtual)
	if !ok {
		return false
	}
	_, physicalStart, _, pr := calculateBluepillFault(physical)
	if pr == nil || pr.mmio {
		return false
	}
	return k.machine.hasSlot(physicalStart)
}

// UnmappedVirtualHint returns a page-aligned virtual address at or above
// minAddr inside a non-MMIO physical region whose KVM slot is not yet mapped.
func (k *KVM) UnmappedVirtualHint(minAddr uintptr) (uintptr, bool) {
	if k == nil || k.machine == nil {
		return 0, false
	}
	if minAddr < 1<<30 {
		minAddr = 1 << 30
	}
	for _, pr := range physicalRegions {
		if pr.mmio || pr.length == 0 {
			continue
		}
		for off := uintptr(0); off < pr.length; {
			phys := pr.physical + off
			virtStart, physStart, blockLen, region := calculateBluepillFault(phys)
			if region == nil || blockLen == 0 {
				break
			}
			if virtStart >= minAddr && blockLen >= 64<<10 &&
				virtStart&(uintptr(hostarch.PageSize)-1) == 0 &&
				!k.machine.hasSlot(physStart) {
				return virtStart, true
			}
			nextOff := (physStart - pr.physical) + blockLen
			if nextOff <= off {
				break
			}
			off = nextOff
		}
	}
	return 0, false
}
