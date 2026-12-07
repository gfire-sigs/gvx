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

//go:build linux && amd64

package kvm

import (
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/ring0"
)

// init defaults direct kvm.New callers on linux/amd64 to full bounded address
// space mapping and clamps PhysicalAddressBits to at most 40 bits.
func init() {
	// Direct kvm.New callers (cgo, unconfined embedders, and package tests)
	// map the bounded address space instead of installing SECCOMP_RET_TRAP on
	// SYS_MMAP. That filter would survive fork/execve and kill child processes
	// with SIGSYS. Locked-down linux/amd64 !cgo sandboxes opt into deferred
	// trapping through NewDeferredMmap and SealWithMmapTrap.
	//
	// Clamp PhysicalAddressBits to the host CPU physical width (at most 40
	// bits) via native CPUID without touching /proc or pkg/log. Because this
	// file sorts after machine_cgo.go, it also clamps 36/39-bit CPUs under cgo.
	forceMappingEntireAddressSpace = true
	fs := cpuid.FeatureSet{Function: &cpuid.Native{}}
	if bits := uintptr(fs.PhysicalAddressBits()); bits >= 36 && bits < 40 {
		ring0.PhysicalAddressBits = bits
	} else {
		ring0.PhysicalAddressBits = 40
	}
}
