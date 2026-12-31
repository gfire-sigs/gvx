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

//go:build darwin

package hvf

import (
	"sync/atomic"
	"time"
)

// minHostWait is the shortest gap that counts as a wait for the host. The
// hand-off to the vCPU thread and the entry to the guest take a few
// microseconds of CPU time in each Switch. That time is work, so a shorter gap
// stays on the bill of the task. The error is always a bill that is too high.
const minHostWait = 20 * time.Microsecond

// hostWait measures the time in which a Context waits for the host: for a free
// vCPU, or for a host CPU that runs its vCPU thread.
//
// begin and end run on the goroutine of the Switch. total runs on one other
// goroutine. seq is odd while a Switch is active. end makes seq even before it
// adds to done, so a reader that sees the same odd value twice read a done
// without the active Switch.
type hostWait struct {
	seq   atomic.Uint64
	done  atomic.Int64
	start int64 // Start of the active Switch. Only the Switch uses it.

	// flight is the estimate of total for the active Switch.
	flight struct {
		seq    uint64
		thread uint32
		at     int64
		cpu    int64
		wait   int64
	}
}

func (h *hostWait) begin(now int64) {
	h.start = now
	h.seq.Add(1)
}

// end closes the Switch that began last. The argument busy is the time that the
// vCPU thread spent on it, less the waits inside hv_vcpu_run. The rest is the
// wait for a vCPU and for the two hand-offs.
func (h *hostWait) end(now, busy int64) {
	h.seq.Add(1)
	h.done.Add(countedWait(now-h.start, busy))
}

// countedWait returns the wait in a wall time of which busy ns were work.
func countedWait(wall, busy int64) int64 {
	if wait := wall - busy; wait >= int64(minHostWait) {
		return wait
	}
	return 0
}

// total returns the wait of all finished Switches, and an estimate for an active
// one. The estimate compares the wall time between two calls with the CPU time
// of the vCPU thread. The time before the first call in a Switch, and the call
// in which the thread changes, count as work: end corrects them.
//
// The argument thread returns the thread of the active Switch, or false while
// the Switch waits for a vCPU. The argument threadCPU returns the CPU time of a
// thread, or false if the host does not tell. That time then counts as work.
func (h *hostWait) total(now int64, thread func() (uint32, bool), threadCPU func(uint32) (int64, bool)) int64 {
	seq := h.seq.Load()
	done := h.done.Load()
	if seq&1 == 0 {
		return done
	}
	th, found := thread()
	cpu, ok := int64(0), true
	if found {
		cpu, ok = threadCPU(th)
	}
	if h.seq.Load() != seq {
		// The Switch ended, and the thread can serve another Context by now.
		return h.done.Load()
	}
	f := &h.flight
	if f.seq != seq {
		f.seq, f.wait = seq, 0
	} else if ok && th == f.thread {
		// A thread can show its CPU time late. The sum stays right.
		f.wait += (now - f.at) - (cpu - f.cpu)
	}
	f.at, f.cpu, f.thread = now, cpu, th
	if !ok {
		f.seq = 0 // Start again: the next call has nothing to compare with.
	}
	return done + max(f.wait, 0)
}
