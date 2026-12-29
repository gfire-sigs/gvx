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

package kernel

import (
	"math/bits"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// synchronousSignals are the signals that an instruction or a system call of
// the task itself can cause.
var synchronousSignals = linux.MakeSignalSet(linux.SIGSEGV, linux.SIGBUS, linux.SIGILL, linux.SIGTRAP, linux.SIGFPE, linux.SIGSYS)

// dequeueSynchronous dequeues a pending signal that the task caused itself, as
// Linux's kernel/signal.c:dequeue_synchronous_signal() does before it looks for
// others. The handler finds the registers of the cause only if no other handler
// starts in between. runsc in a guest depends on that: it takes the system calls
// of its applications from SIGSYS, and interrupts them with SIGCHLD.
func (p *pendingSignals) dequeueSynchronous(mask linux.SignalSet) *linux.SignalInfo {
	pending := linux.SignalSet(p.pendingSet.RacyLoad()) &^ mask
	if pending&linux.SignalSetOf(linux.SIGKILL) != 0 {
		return nil
	}
	for set := uint64(pending & synchronousSignals); set != 0; set &= set - 1 {
		sig := linux.Signal(bits.TrailingZeros64(set) + 1)
		if first := p.signals[sig.Index()].pendingSignalList.Front(); first != nil && first.SignalInfo.Code > linux.SI_USER {
			return p.dequeueSpecific(sig)
		}
	}
	return nil
}
