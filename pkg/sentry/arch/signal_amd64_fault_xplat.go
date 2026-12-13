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

//go:build amd64

package arch

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

const (
	// x86TrapPageFault is the trap number of a page fault.
	x86TrapPageFault = 14
)

// setFaultInSignalContext fills the trap number and the error code of sc from
// the recorded fault when info matches it.
func (c *Context64) setFaultInSignalContext(sc *SignalContext64, info *linux.SignalInfo) {
	fault, ok := c.consumePendingFault(info)
	if !ok {
		return
	}
	sc.Trapno = x86TrapPageFault
	sc.Err = pageFaultErrorCode(fault.access, fault.present)
}

// pageFaultErrorCode returns the error code of a page fault from user mode.
// present is true when the page is mapped with non-empty effective permissions
// and the access violates them. Compare Linux arch/x86/mm/fault.c.
func pageFaultErrorCode(at hostarch.AccessType, present bool) uint64 {
	code := uint64(linux.X86_PF_USER)
	if present {
		code |= linux.X86_PF_PROT
	}
	switch {
	case at.Execute:
		code |= linux.X86_PF_INSTR
	case at.Write:
		code |= linux.X86_PF_WRITE
	}
	return code
}
