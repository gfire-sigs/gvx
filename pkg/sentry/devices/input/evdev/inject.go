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

package evdev

// Inject applies the filter to each event of evs in order. The events that
// pass go into the queue of each client, or only into the queue of the
// grabbing client while a grab exists.
//
// All passed events of one call get one time. Inject reads the clock once for
// each clock id of the clients that get the events. It reads no clock when no
// event passes. After it releases the lock, Inject calls the notify function of
// each client that got an event. A notify can run after a Close of that client
// returns, because Inject collects the notify functions before it releases the
// lock. Inject does not keep evs. The clock runs while the locks are held, so it
// must not call the device.
//
// Inject allocates one slot for each passed event and holds the lock of the
// device for the whole call. The caller must bound the number of events of one
// call.
func (d *Device) Inject(evs []Event, clock Clock) {
	d.mu.Lock()
	wake := d.injectLocked(evs, clock)
	d.mu.Unlock()
	for _, notify := range wake {
		notify()
	}
}

// injectLocked runs the filter and fills the queues. It returns the notify
// functions that the caller must call after it releases d.mu.
//
// +checklocks:d.mu
func (d *Device) injectLocked(evs []Event, clock Clock) []func() {
	if d.destroyed.Load() {
		return nil
	}
	var passed []Event
	for _, e := range evs {
		if d.filterLocked(e) {
			passed = append(passed, e)
		}
	}
	if len(passed) == 0 {
		return nil
	}

	targets := d.clients
	if d.grabber != nil {
		targets = []*Client{d.grabber}
	}
	var times timeCache
	wake := make([]func(), 0, len(targets))
	for _, c := range targets {
		c.mu.Lock()
		sec, usec := times.get(c.clock, clock)
		for _, e := range passed {
			c.q.push(Record{Sec: sec, Usec: usec, Event: e})
		}
		c.mu.Unlock()
		wake = append(wake, c.notify)
	}
	return wake
}

// filterLocked applies the filter table to e. It reports whether e passes, and
// it updates the state of the device for an event that passes.
//
// +checklocks:d.mu
func (d *Device) filterLocked(e Event) bool {
	if !hasBit(d.caps.Types, int(e.Type)) {
		return false
	}
	if e.Type == EvSyn {
		return d.filterSynLocked(e.Code)
	}
	var pass bool
	switch e.Type {
	case EvKey:
		if !hasBit(d.caps.Keys, int(e.Code)) {
			return false
		}
		// The value 2 is a repeat. It passes and leaves the state unchanged.
		pass = e.Value == 2 || changeState(d.keys[:], e.Code, e.Value)
	case EvSw:
		if !hasBit(d.caps.Sw, int(e.Code)) {
			return false
		}
		// The S1 report measured the values of a key (sixth run). A switch uses the same rule.
		pass = e.Value == 2 || changeState(d.sw[:], e.Code, e.Value)
	case EvRel:
		pass = hasBit(d.caps.Rels, int(e.Code)) && e.Value != 0
	case EvAbs:
		pass = d.filterAbsLocked(e)
	case EvMsc:
		pass = hasBit(d.caps.Msc, int(e.Code))
	default:
		// EvLed, EvSnd, EvFf, EvRep, and the types that the device does not know never pass.
		return false
	}
	if pass {
		d.reportDue = true
	}
	return pass
}

// filterSynLocked applies the filter table to a SYN event.
//
// +checklocks:d.mu
func (d *Device) filterSynLocked(code uint16) bool {
	switch code {
	case SynReport:
		// A report passes only when another event passed after the last passed report.
		if !d.reportDue {
			return false
		}
		d.reportDue = false
		return true
	case SynMTReport:
		d.reportDue = true
		return true
	}
	return false
}

// filterAbsLocked applies the filter table to an ABS event.
//
// +checklocks:d.mu
func (d *Device) filterAbsLocked(e Event) bool {
	if !hasBit(d.caps.Abs, int(e.Code)) {
		return false
	}
	axis := &d.axes[e.Code]
	// The multi-touch position axes of protocol A pass every value. The other
	// axes drop a value that equals the axis value. No axis clamps a value.
	// Two parts are choices of gvx that the report did not measure: the update
	// of the axis value of 0x35 and 0x36, and the plain filter of the other
	// multi-touch axes.
	if e.Code != absMTX && e.Code != absMTY && axis.Value == e.Value {
		return false
	}
	axis.Value = e.Value
	return true
}

// filterState applies the filter table to a KEY or SW event. The codes are the
// bit map of the codes that the device has. It reports whether the event passes.
func filterState(codes, state []byte, e Event) bool {
	if !hasBit(codes, int(e.Code)) {
		return false
	}
	// The value 2 is a repeat. It passes and leaves the state unchanged.
	return e.Value == 2 || changeState(state, e.Code, e.Value)
}

// changeState sets bit code of the state to the pressed state of value. Any value
// that is not 0 means pressed (S1 report, section 8, sixth run). It reports
// whether the state changed. When it did not, the event drops.
func changeState(state []byte, code uint16, value int32) bool {
	if hasBit(state, int(code)) == (value != 0) {
		return false
	}
	flipBit(state, int(code))
	return true
}

// timeCache holds the times that one Inject call has read. It has one slot for
// each valid clock id.
type timeCache struct {
	read      [3]bool
	sec, usec [3]int64
}

// slot returns the slot of the clock id. The ids 0, 1, and 7 are the only valid ids.
func slot(id int32) int {
	switch id {
	case 1:
		return 1
	case 7:
		return 2
	}
	return 0
}

// get returns the time of the clock id. It calls clock for the first request of each id.
func (t *timeCache) get(id int32, clock Clock) (sec, usec int64) {
	i := slot(id)
	if !t.read[i] {
		t.read[i] = true
		if clock != nil {
			t.sec[i], t.usec[i] = clock(id)
		}
	}
	return t.sec[i], t.usec[i]
}
