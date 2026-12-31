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
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

var _ platform.HostWaiter = (*Context)(nil)

// Bound: every Switch of 1..4 steps, with every choice of run or wait in each
// step, every number of steps before a vCPU is found, and every set of steps
// after which the reader looks. A reader never sees more wait than there was,
// and after the end it sees the wait less handOffWork.
func TestFormalHostWaitIsNeverTooHigh(t *testing.T) {
	const step = int64(time.Millisecond)
	for steps := 1; steps <= 4; steps++ {
		for ran := range 1 << steps {
			for free := range steps + 1 {
				for look := range 1 << steps {
					var h hostWait
					var now, cpu, waited int64
					h.begin(now)
					for i := range steps {
						now += step
						if i >= free && ran&(1<<i) != 0 {
							cpu += step
						} else {
							waited += step
						}
						if look&(1<<i) == 0 {
							continue
						}
						got := h.total(now, func() (uint32, bool) { return 7, i >= free }, func(uint32) (int64, bool) { return cpu, true })
						if got < 0 || got > waited {
							t.Fatalf("steps %d ran %b free %d look %b: saw a wait of %d after step %d, want at most %d", steps, ran, free, look, got, i, waited)
						}
					}
					h.end(now, cpu)
					if got, want := h.total(now, nil, nil), max(waited-int64(handOffWork), 0); got != want {
						t.Fatalf("steps %d ran %b free %d look %b: wait %d, want %d", steps, ran, free, look, got, want)
					}
				}
			}
		}
	}
}

func TestHostWaitKeepsTheHandOffOnTheBill(t *testing.T) {
	for _, gap := range []time.Duration{0, callerSpin, handOffWork, time.Second} {
		var h hostWait
		h.begin(0)
		h.end(int64(gap), 0)
		if got, want := h.total(0, nil, nil), int64(max(gap-handOffWork, 0)); got != want {
			t.Errorf("a gap of %v is a wait of %d ns, want %d", gap, got, want)
		}
	}
}

// Bound: every split of 0..4 units of time before a run, and of 0..4 units in
// it, into guest time, other work of the thread, and wait. The mark is taken
// before both. The result is never more than the wait of the run, and it is
// exact if the thread did no other work before it.
func TestFormalRunWaitIsNeverTooHigh(t *testing.T) {
	const n = 5
	for guest0 := range int64(n) {
		for work0 := range int64(n) {
			for guest := range int64(n) {
				for work := range int64(n) {
					for wait := range int64(n) {
						m := cpuMark{cpu: 100, exec: 50, ok: true}
						got := m.runWait(guest+work+wait, 50+guest0, 50+guest0+guest, 100+guest0+work0+guest+work)
						if got > wait || got < 0 || work0 == 0 && got != wait {
							t.Fatalf("before %d+%d, run %d+%d+%d: wait %d", guest0, work0, guest, work, wait, got)
						}
					}
				}
			}
		}
	}
}

// The CPU clock of the thread lags behind the run time of the vCPU.
func TestRunWaitKeepsTheGuestTimeOnTheBill(t *testing.T) {
	m := cpuMark{cpu: 100, exec: 50, ok: true}
	if got := m.runWait(10, 90, 97, 100); got != 3 {
		t.Errorf("wait %d of a run of 10 with 7 of guest time, want 3", got)
	}
}

func TestHostWaitDropsAThreadThatServesAnotherContext(t *testing.T) {
	var h hostWait
	h.begin(0)
	h.total(0, func() (uint32, bool) { return 7, true }, func(uint32) (int64, bool) { return 0, true })
	// The Switch ends while the reader asks for the CPU time.
	got := h.total(int64(time.Second), func() (uint32, bool) { return 7, true }, func(uint32) (int64, bool) {
		h.end(int64(time.Second), int64(time.Second))
		return 0, true
	})
	if got != 0 {
		t.Errorf("wait %d ns, but the guest ran all the time", got)
	}
}

// A worker whose CPU time the host does not report must not look like a wait.
func TestHostWaitCountsAnUnknownThreadAsWork(t *testing.T) {
	var h hostWait
	h.begin(0)
	for now := range int64(5) {
		got := h.total(now*int64(time.Second), func() (uint32, bool) { return 0, true }, func(uint32) (int64, bool) { return 0, false })
		if got != 0 {
			t.Fatalf("wait %d ns after %d s without a reading", got, now)
		}
	}
	if _, ok := threadCPUTime(0); ok {
		t.Error("port 0 has a CPU time")
	}
}

// The worker works 5 ms for the guest between two runs. That is no wait.
func TestHostWaitBillsTheWorkBetweenRuns(t *testing.T) {
	const ms = int64(time.Millisecond)
	var h hostWait
	h.begin(0)
	const waited = 6 * ms // In the first of two runs of 10 ms.
	h.end(25*ms+int64(handOffWork), 25*ms-waited)
	if got := h.total(0, nil, nil); got != waited {
		t.Errorf("wait %v, want 6ms", time.Duration(got))
	}
}

// loadHost keeps every CPU of the host busy until the test ends.
func loadHost(t *testing.T) {
	var stop atomic.Bool
	n := 3 * runtime.NumCPU()
	done := make(chan struct{}, n)
	old := runtime.GOMAXPROCS(n + 8)
	for range n {
		go func() {
			runtime.LockOSThread()
			for !stop.Load() {
			}
			done <- struct{}{}
		}()
	}
	t.Cleanup(func() {
		stop.Store(true)
		for range n {
			<-done
		}
		runtime.GOMAXPROCS(old)
	})
}

// A guest spins on a host that has three busy threads for each CPU. The run time
// less the wait must be the CPU time of the vCPU thread, also for a reader that
// looks while the guest runs.
func TestHostWaitOnABusyHostOnARealVM(t *testing.T) {
	plat := newTestPlatform(t)
	loadHost(t)
	g := newGuest(t, plat, insnBSelf)
	finished := make(chan struct{})
	start := monotonic()
	go func() {
		g.ctx.Switch(nil, g.mm, g.ac, 0)
		close(finished)
	}()
	for g.ctx.hw.worker.Load() == nil {
		time.Sleep(time.Millisecond)
	}
	w := g.ctx.hw.worker.Load()
	if w.thread == 0 {
		t.Fatal("the worker has no thread port")
	}
	cpu0, _ := threadCPUTime(w.thread)
	begin, wait0 := monotonic(), g.ctx.HostWait()
	for range 100 {
		time.Sleep(10 * time.Millisecond)
		g.ctx.HostWait()
	}
	cpu1, _ := threadCPUTime(w.thread)
	seen, wait1 := monotonic(), g.ctx.HostWait()
	wall, cpu, wait := time.Duration(seen-begin), time.Duration(cpu1-cpu0), wait1-wait0
	t.Logf("running: wall %v, CPU %v, wait %v", wall, cpu, wait)
	if diff := (wall - wait - cpu).Abs(); diff > 30*time.Millisecond {
		t.Errorf("wall less wait is %v, but the thread used %v", wall-wait, cpu)
	}
	if wait < wall/10 {
		t.Errorf("waited only %v of %v on an overloaded host", wait, wall)
	}
	g.ctx.Interrupt()
	<-finished
	total := time.Duration(monotonic() - start)
	cpu2, _ := threadCPUTime(w.thread)
	t.Logf("finished: wall %v, wait %v, CPU of the thread since the first look %v", total, g.ctx.HostWait(), time.Duration(cpu2-cpu0))
	if bill := total - g.ctx.HostWait(); bill < time.Duration(cpu2-cpu0)-30*time.Millisecond {
		t.Errorf("the bill of %v misses CPU time of %v", bill, time.Duration(cpu2-cpu0))
	}
}

func BenchmarkSwitch(b *testing.B) {
	plat := newTestPlatform(b)
	g := newGuest(b, plat, insnSVC0, 0x17ffffff) // SVC #0; B .-4
	for b.Loop() {
		g.ctx.Switch(nil, g.mm, g.ac, 0)
	}
}

func BenchmarkThreadCPUTime(b *testing.B) {
	port := currentThreadPort()
	for b.Loop() {
		threadCPUTime(port)
	}
}
