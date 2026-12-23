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

package tcpip

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type hostClockEpoch struct {
	baseTime  time.Time
	baseTicks int64
	offset    MonotonicTime
	frozen    bool
}

// hostClock implements Clock with a monotonic source that keeps sub-millisecond
// resolution on hosts where time.Since reads a coarse interrupt clock. It also
// supports refcounted Pause and Resume for checkpoint quiescing.
//
// Keeping hostClock in a Tier 2 xplat file leaves stdclock.go and
// stdclock_state.go pristine while preserving cross-OS checkpoint/restore
// compatibility because every OS registers pkg/tcpip.hostClock.
//
// +stateify savable
type hostClock struct {
	monotonicOffset MonotonicTime `state:".(MonotonicTime)"`

	seq        atomic.Uint64                  `state:"nosave"`
	epoch      atomic.Pointer[hostClockEpoch] `state:"nosave"`
	mu         sync.Mutex                     `state:"nosave"`
	paused     int                            `state:"nosave"`
	frozen     bool                           `state:"nosave"`
	timers     map[*hostTimer]struct{}        `state:"nosave"`
	active     int                            `state:"nosave"`
	activeCond *sync.Cond                     `state:"nosave"`
}

// NewHostClock returns a Clock backed by the finest monotonic host counter.
func NewHostClock() Clock {
	hc := &hostClock{}
	hc.epoch.Store(&hostClockEpoch{
		baseTime:  time.Now(),
		baseTicks: hostTicks(),
	})
	return hc
}

var _ Clock = (*hostClock)(nil)

func (s *hostClock) ensureEpochLocked() *hostClockEpoch {
	if ep := s.epoch.Load(); ep != nil {
		return ep
	}
	ep := &hostClockEpoch{
		baseTime:  time.Now(),
		baseTicks: hostTicks(),
		offset:    s.monotonicOffset,
	}
	s.epoch.Store(ep)
	return ep
}

func (s *hostClock) ensureEpoch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureEpochLocked()
}

func readEpochMonotonic(ep *hostClockEpoch) MonotonicTime {
	if ep.frozen {
		return ep.offset
	}
	sinceBase := hostSince(ep.baseTime, ep.baseTicks)
	if sinceBase < 0 {
		panic(fmt.Sprintf("got negative duration = %s since base time = %s", sinceBase, ep.baseTime))
	}
	return ep.offset.Add(sinceBase)
}

// Now implements Clock.Now.
func (*hostClock) Now() time.Time {
	return time.Now()
}

// NowMonotonic implements Clock.NowMonotonic.
func (s *hostClock) NowMonotonic() MonotonicTime {
	for {
		seq1 := s.seq.Load()
		if seq1&1 != 0 {
			runtime.Gosched()
			continue
		}
		ep := s.epoch.Load()
		if ep == nil {
			s.ensureEpoch()
			continue
		}
		t := readEpochMonotonic(ep)
		if s.seq.Load() == seq1 {
			return t
		}
	}
}

func (s *hostClock) nowMonotonicLocked() MonotonicTime {
	return readEpochMonotonic(s.ensureEpochLocked())
}

// AfterFunc implements Clock.AfterFunc.
func (s *hostClock) AfterFunc(d time.Duration, f func()) Timer {
	ht := &hostTimer{
		clock: s,
		fn:    f,
	}
	ht.Reset(d)
	return ht
}

// Pause stops armed timers, parks new timers until Resume, waits for running
// callbacks to finish, and freezes monotonic time. Calls nest via refcounting.
func (s *hostClock) Pause() {
	s.mu.Lock()
	if s.paused == 0 {
		s.parkTimersLocked(s.nowMonotonicLocked())
	}
	s.paused++
	for s.active > 0 {
		if s.activeCond == nil {
			s.activeCond = sync.NewCond(&s.mu)
		}
		s.activeCond.Wait()
	}
	if s.paused > 0 && !s.frozen {
		s.freezeLocked()
	}
	s.mu.Unlock()
}

func (s *hostClock) freezeLocked() {
	s.seq.Add(1)
	defer s.seq.Add(1)
	frozenAt := s.nowMonotonicLocked()
	s.epoch.Store(&hostClockEpoch{
		offset: frozenAt,
		frozen: true,
	})
	s.frozen = true
}

func (s *hostClock) unfreezeLocked(now MonotonicTime) {
	s.seq.Add(1)
	defer s.seq.Add(1)
	s.epoch.Store(&hostClockEpoch{
		baseTime:  time.Now(),
		baseTicks: hostTicks(),
		offset:    now,
	})
	s.frozen = false
}

func (s *hostClock) parkTimersLocked(now MonotonicTime) {
	for ht := range s.timers {
		ht.gen++
		if ht.timer != nil {
			ht.timer.Stop()
			ht.timer = nil
		}
		elapsed := max(now.Sub(ht.armedAt), 0)
		if ht.dur > elapsed {
			ht.remaining = ht.dur - elapsed
		} else {
			ht.remaining = 0
		}
	}
}

// Resume releases one Pause reference, unfreezes monotonic time, and re-arms
// parked timers asynchronously once the pause count reaches zero.
func (s *hostClock) Resume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paused == 0 {
		return
	}
	s.paused--
	if s.paused > 0 {
		return
	}
	now := s.nowMonotonicLocked()
	if s.frozen {
		s.unfreezeLocked(now)
	}
	for ht := range s.timers {
		ht.gen++
		ht.armedAt = now
		ht.dur = ht.remaining
		ht.startLocked(ht.remaining)
	}
}

func (s *hostClock) trackTimerLocked(ht *hostTimer) {
	if ht.armed {
		return
	}
	if s.timers == nil {
		s.timers = make(map[*hostTimer]struct{})
	}
	s.timers[ht] = struct{}{}
	ht.armed = true
}

func (s *hostClock) fire(ht *hostTimer, gen uint64) {
	s.mu.Lock()
	if s.paused > 0 || !ht.armed || ht.gen != gen {
		s.mu.Unlock()
		return
	}
	ht.armed = false
	ht.timer = nil
	delete(s.timers, ht)
	s.active++
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.active--
		if s.active == 0 && s.activeCond != nil {
			s.activeCond.Broadcast()
		}
		s.mu.Unlock()
	}()
	ht.fn()
}

type hostTimer struct {
	clock     *hostClock
	fn        func()
	timer     *time.Timer
	armed     bool
	gen       uint64
	armedAt   MonotonicTime
	dur       time.Duration
	remaining time.Duration
}

var _ Timer = (*hostTimer)(nil)

// Stop implements Timer.Stop.
func (ht *hostTimer) Stop() bool {
	s := ht.clock
	s.mu.Lock()
	wasArmed := ht.armed
	ht.armed = false
	ht.gen++
	if ht.timer != nil {
		ht.timer.Stop()
		ht.timer = nil
	}
	delete(s.timers, ht)
	s.mu.Unlock()
	return wasArmed
}

// Reset implements Timer.Reset.
func (ht *hostTimer) Reset(d time.Duration) {
	s := ht.clock
	dur := max(d, 0)

	s.mu.Lock()
	s.trackTimerLocked(ht)
	if s.paused > 0 {
		ht.gen++
		if ht.timer != nil {
			ht.timer.Stop()
			ht.timer = nil
		}
		ht.remaining = dur
		s.mu.Unlock()
		return
	}
	ht.armedAt = s.nowMonotonicLocked()
	ht.dur = dur
	if ht.timer != nil && ht.timer.Stop() {
		ht.timer.Reset(dur)
		s.mu.Unlock()
		return
	}
	ht.gen++
	ht.startLocked(dur)
	s.mu.Unlock()
}

func (ht *hostTimer) startLocked(d time.Duration) {
	s := ht.clock
	gen := ht.gen
	ht.timer = time.AfterFunc(d, func() {
		s.fire(ht, gen)
	})
}

func (s *hostClock) saveMonotonicOffset() MonotonicTime {
	return s.NowMonotonic()
}

func (s *hostClock) loadMonotonicOffset(_ context.Context, offset MonotonicTime) {
	s.monotonicOffset = offset
}

func (s *hostClock) afterLoad(context.Context) {
	s.ensureEpoch()
}
