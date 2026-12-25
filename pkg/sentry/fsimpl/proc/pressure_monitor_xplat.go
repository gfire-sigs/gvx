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

package proc

import (
	"slices"
	"time"
	"weak"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

// pressureStates holds the pressure state of each sandbox. The map keeps no
// strong reference to a kernel, so the state of a dropped kernel leaves the
// map.
var pressureStates weakmap.Map[kernel.Kernel, *pressureState]

// pressureWatch is one trigger of an open pressure file.
type pressureWatch struct {
	fd     *pressureFD
	owner  *pressureState
	memory bool
	spec   pressureSpec
	trig   pressureTrigger
}

// pressureState holds the stall meter and the triggers of one sandbox. The
// monitor samples the fill while at least one trigger exists.
type pressureState struct {
	// kernel refers to the sandbox weakly. The monitor reads the fill through
	// it, and the monitor stops when the sandbox is gone.
	kernel weak.Pointer[kernel.Kernel]
	// newTicker returns the ticks of the monitor and the function that stops
	// them. Tests replace it before the first trigger of a sandbox.
	newTicker func() (<-chan time.Time, func())
	// scan finds the committed pages of the sandbox and then returns its fill.
	// Tests replace it to count the scans.
	scan func(*kernel.Kernel) (used, total uint64)
	// fill returns the known use and the total memory of the sandbox.
	// Tests replace it to hold a sample in progress.
	fill func(*kernel.Kernel) (used, total uint64)
	// runners counts the monitor goroutines that have not exited. Add runs under
	// mu, before a goroutine starts. No Add runs after closed is set.
	runners sync.WaitGroup

	mu sync.Mutex
	// +checklocks:mu
	meter stallMeter
	// +checklocks:mu
	watches []*pressureWatch
	// +checklocks:mu
	running bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	stop chan struct{}
}

// pressureStateOf returns the pressure state of k. It creates the state at the
// first call for k.
func pressureStateOf(k *kernel.Kernel) *pressureState {
	s, _ := pressureStates.LoadOrStore(k, func() *pressureState {
		s := &pressureState{
			kernel:    weak.Make(k),
			newTicker: newPressureTicker,
			scan:      memoryFill,
		}
		s.fill = s.monitorFill
		return s
	})
	return s
}

// StopPressureMonitor ends the pressure monitor of k. The sandbox calls it
// before the memory file of k is destroyed. It closes the state of k, so a
// later trigger starts no monitor. It returns after every monitor goroutine of
// k has exited, so no sample of k runs after the return. A kernel without a
// pressure state returns at once.
func StopPressureMonitor(k *kernel.Kernel) {
	if k == nil {
		return
	}
	s, ok := pressureStates.Load(k)
	if !ok {
		if !k.AndroidGuest() {
			return
		}
		s = pressureStateOf(k)
	}
	s.mu.Lock()
	s.closed = true
	if s.running {
		s.running = false
		close(s.stop)
	}
	s.mu.Unlock()
	s.runners.Wait()
}

// newPressureTicker returns the ticks of the real clock, one for each sample
// interval, and the function that stops them.
func newPressureTicker() (<-chan time.Time, func()) {
	t := time.NewTicker(pressureSampleInterval)
	return t.C, t.Stop
}

// memoryFill returns the committed memory and the total memory of k. It reads
// the same values as /proc/meminfo does.
func memoryFill(k *kernel.Kernel) (used, total uint64) {
	if mf := k.MemoryFile(); mf != nil {
		_ = mf.UpdateUsage(nil) // Best effort, as /proc/meminfo does.
	}
	return knownFill(k)
}

// knownFill returns the known use and the total memory of k. The known use is
// the committed memory that the accounting contains now. knownFill makes no
// scan.
func knownFill(k *kernel.Kernel) (used, total uint64) {
	mf := k.MemoryFile()
	if mf == nil {
		return 0, 0
	}
	_, used = mf.Accounting().Copy()
	total = usage.TotalMemory(mf.TotalSize(), used)
	if reported, ok := k.ReportedMemory(); ok {
		total = reported
	}
	return used, total
}

// monitorFill returns the fill of k for one sample of the monitor. A scan adds
// only pages of the memory file to the known use. The known use plus the file
// size is thus an upper bound of the use after a scan. When no stall grows at
// this bound, monitorFill makes no scan and returns the known use. The stall
// rates are then 0, as after a scan.
func (s *pressureState) monitorFill(k *kernel.Kernel) (used, total uint64) {
	used, total = knownFill(k)
	if mf := k.MemoryFile(); mf != nil && someStallRate(used+mf.TotalSize(), total) > 0 {
		return s.scan(k)
	}
	return used, total
}

// snapshot returns a copy of the stall meter of s.
func (s *pressureState) snapshot() stallMeter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.meter
}

// arm adds the trigger w to s at time now. It starts the monitor when no
// monitor runs and the state is open. When the sandbox already holds
// pressureMaxTriggers triggers, arm adds nothing and returns ENOMEM.
func (s *pressureState) arm(w *pressureWatch, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.watches) >= pressureMaxTriggers {
		return linuxerr.ENOMEM
	}
	window := time.Duration(w.spec.windowUS) * time.Microsecond
	w.trig = newPressureTrigger(w.spec.stallUS, window, now, s.sourceTotalLocked(w))
	s.watches = append(s.watches, w)
	if !s.running && !s.closed {
		s.startLocked()
	}
	return nil
}

// disarm removes the trigger w from s. The monitor stops when no trigger is
// left. It does not wait for the goroutine, because a file release can run
// while other locks are held. StopPressureMonitor waits.
func (s *pressureState) disarm(w *pressureWatch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watches = slices.DeleteFunc(s.watches, func(x *pressureWatch) bool {
		return x == w
	})
	if len(s.watches) == 0 && s.running {
		s.running = false
		close(s.stop)
	}
}

// startLocked starts the monitor goroutine. The caller holds s.mu.
//
// +checklocks:s.mu
func (s *pressureState) startLocked() {
	ticks, stopTicks := s.newTicker()
	stop := make(chan struct{})
	s.running = true
	s.stop = stop
	s.meter.restart()
	s.runners.Add(1)
	go s.loop(ticks, stopTicks, stop)
}

// loop samples the fill at each tick. It returns when stop closes or when the
// sandbox has ended.
func (s *pressureState) loop(ticks <-chan time.Time, stopTicks func(), stop <-chan struct{}) {
	defer s.runners.Done()
	defer stopTicks()
	for {
		select {
		case <-stop:
			return
		case now := <-ticks:
			// A stop that is already closed wins over a tick.
			select {
			case <-stop:
				return
			default:
			}
			if !s.sample(now) {
				return
			}
		}
	}
}

// sample reads the fill of the sandbox and feeds it to the monitor. It returns
// false when the sandbox has ended.
func (s *pressureState) sample(now time.Time) bool {
	k := s.kernel.Value()
	if k == nil {
		return false
	}
	used, total := s.fill(k)
	s.observe(now, used, total)
	return true
}

// observe feeds one fill sample to the meter and evaluates each trigger. A
// trigger that fires sets its event and notifies its waiters.
func (s *pressureState) observe(now time.Time, used, total uint64) {
	var fired []*pressureFD
	s.mu.Lock()
	s.meter.sample(now, used, total)
	for _, w := range s.watches {
		if w.trig.observe(now, s.sourceTotalLocked(w)) {
			fired = append(fired, w.fd)
		}
	}
	s.mu.Unlock()
	for _, fd := range fired {
		fd.fire()
	}
}

// sourceTotalLocked returns the stall total that the trigger w reads. The cpu
// and io files read 0, because gvx records only memory stalls. The caller holds
// s.mu.
//
// +checklocks:s.mu
func (s *pressureState) sourceTotalLocked(w *pressureWatch) uint64 {
	switch {
	case !w.memory:
		return 0
	case w.spec.full:
		return s.meter.full.totalUS()
	default:
		return s.meter.some.totalUS()
	}
}

// fire records a new trigger event on fd and notifies its waiters with EventPri.
func (fd *pressureFD) fire() {
	fd.eventMu.Lock()
	fd.eventSeq++
	fd.eventMu.Unlock()
	fd.queue.Notify(waiter.EventPri)
}
