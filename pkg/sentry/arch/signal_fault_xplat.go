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

//go:build amd64 || arm64

package arch

import (
	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

// pendingFault records an unhandled user fault until signal frame setup
// consumes it. present reports whether a hardware-present page (non-empty
// effective permissions) already covered the faulting address.
type pendingFault struct {
	signo   int32
	addr    uint64
	access  hostarch.AccessType
	present bool
}

// pendingFaultAccess stores the unhandled user fault of each Context64 until
// matching signal frame setup consumes it.
var pendingFaultAccess weakmap.Map[Context64, pendingFault]

// SetFaultAccess records the signal number, faulting address, access type, and
// page presence of an unhandled user fault that turns into SIGSEGV or SIGBUS.
// The matching signal frame reports them in the architecture fault fields
// (trapno and err on amd64; esr_context on arm64), as Linux does.
func (c *Context64) SetFaultAccess(signo int32, addr uint64, at hostarch.AccessType, present bool) {
	if !at.Any() || (signo != int32(linux.SIGSEGV) && signo != int32(linux.SIGBUS)) {
		pendingFaultAccess.Delete(c)
		return
	}
	pendingFaultAccess.Store(c, pendingFault{
		signo:   signo,
		addr:    addr,
		access:  at,
		present: present,
	})
}

// consumePendingFault returns and deletes the recorded fault when info matches
// it. Unrelated signals (such as SIGUSR1 delivered ahead of SIGSEGV) leave the
// recorded fault intact, and non-fault signals (SI_USER or SI_KERNEL) never
// consume a recorded fault.
func (c *Context64) consumePendingFault(info *linux.SignalInfo) (pendingFault, bool) {
	if info.Signo != int32(linux.SIGSEGV) && info.Signo != int32(linux.SIGBUS) {
		return pendingFault{}, false
	}
	if info.Code <= 0 || info.Code == linux.SI_KERNEL {
		return pendingFault{}, false
	}
	var matched pendingFault
	var ok bool
	pendingFaultAccess.Update(c, func(old pendingFault, exists bool) (pendingFault, bool) {
		if !exists || !old.access.Any() {
			return pendingFault{}, false
		}
		if old.signo != info.Signo || old.addr != info.Addr() {
			return old, true
		}
		matched = old
		ok = true
		return pendingFault{}, false
	})
	return matched, ok
}
