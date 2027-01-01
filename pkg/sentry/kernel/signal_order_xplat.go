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

var synchronousSignals = linux.MakeSignalSet(linux.SIGSEGV, linux.SIGBUS, linux.SIGILL, linux.SIGTRAP, linux.SIGFPE, linux.SIGSYS)

// dequeueSignalForDeliveryLocked gives task-local, synchronous signals priority
// at delivery, as Linux's dequeue_synchronous_signal does. The handler must see
// the registers from the faulting instruction or syscall, not another handler's
// registers. Signal waits use the ordinary dequeue order instead.
//
// +checklocks:t.tg.signalHandlers.mu
func (t *Task) dequeueSignalForDeliveryLocked(mask linux.SignalSet) *linux.SignalInfo {
	pending := t.pendingSignals.pendingSet.RacyLoad()
	if t.freezeOrdered {
		// A frozen task waits for thaw unless a fatal signal is pending.
		// In that case, keep the ordinary dequeue order.
		actions := t.tg.signalHandlers.actions
		if !anyFatalPending(pending, mask, actions) &&
			!anyFatalPending(t.tg.pendingSignals.pendingSet.RacyLoad(), mask, actions) {
			return nil
		}
	} else if pending&uint64(linux.SignalSetOf(linux.SIGKILL)) == 0 {
		// Sending SIGKILL to the group also queues it on each task.
		for set := pending & uint64(synchronousSignals&^mask); set != 0; set &= set - 1 {
			sig := linux.Signal(bits.TrailingZeros64(set) + 1)
			// Each candidate is a standard signal, with one queued instance.
			if t.pendingSignals.signals[sig.Index()].Front().Code > linux.SI_USER {
				return t.pendingSignals.dequeueSpecific(sig)
			}
		}
	}
	return t.dequeueSignalLocked(mask)
}
