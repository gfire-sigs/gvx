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

func init() {
	// gvx embeds KVM inside multi-sandbox Go binaries and spawns pre-lockdown
	// helpers before hostlockdown applies. Installing a process-wide
	// SECCOMP_RET_TRAP filter on SYS_MMAP would survive fork/execve and kill
	// child processes with SIGSYS. Map the entire address space on both cgo
	// and !cgo builds, and clamp PhysicalAddressBits to the host CPU physical
	// width (or 40 bits) via native CPUID without touching /proc or pkg/log.
	// This filename sorts after machine_cgo.go, so it also clamps 36/39-bit
	// CPUs when cgo is enabled (such as under go test -race).
	forceMappingEntireAddressSpace = true
	fs := cpuid.FeatureSet{Function: &cpuid.Native{}}
	if bits := uintptr(fs.PhysicalAddressBits()); bits >= 36 && bits < 40 {
		ring0.PhysicalAddressBits = bits
	} else {
		ring0.PhysicalAddressBits = 40
	}
}
