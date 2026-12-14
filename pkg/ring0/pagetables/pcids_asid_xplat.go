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

//go:build linux && arm64

package pagetables

// linuxASIDBits is the ASID width that sizes limitPCID on Linux hosts.
//
// Package init runs at EL0, where an MRS of ID_AA64MMFR0_EL1 traps to the
// kernel. Linux 4.11 and later emulate the read but hide the ASIDBits field
// (FTR_HIDDEN in arch/arm64/kernel/cpufeature.c). The field reads as 0, so
// GetASIDBits returns 8 on every kernel that emulates the read. Earlier
// kernels, such as 4.9 on some Android 12 devices, raise SIGILL instead.
// Every ARMv8-A CPU supports 8-bit ASIDs.
const linuxASIDBits = 8
