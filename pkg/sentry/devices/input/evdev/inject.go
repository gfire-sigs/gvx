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
// Inject allocates one queue entry for each passed event and holds the lock of
// the device for the whole call. A device with slots can insert the event of the
// slot axis before an event of a slot axis. Each insertion after the first needs
// a slot event of evs that does not pass. So a call passes at most len(evs)+1
// events. The caller must bound the number of events of one call. The write call
// of the uinput device bounds the size of a write.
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
		passed = d.filterLocked(e, passed)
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

// filterLocked applies the filter table to e. It appends the events that pass
// to passed, and it returns the result. It updates the state of the device for
// an event that passes. An event of a slot axis can give two events. The event
// of the slot axis with the current slot comes first, as on a Linux kernel.
//
// +checklocks:d.mu
func (d *Device) filterLocked(e Event, passed []Event) []Event {
	if !hasBit(d.caps.Types, int(e.Type)) {
		return passed
	}
	if e.Type == EvSyn {
		if d.filterSynLocked(e.Code) {
			passed = append(passed, e)
		}
		return passed
	}
	var pass bool
	switch e.Type {
	case EvKey:
		pass = filterState(d.caps.Keys, d.keys[:], e)
	case EvSw:
		// A Linux probe measured the values of a key. A switch uses the same rule.
		pass = filterState(d.caps.Sw, d.sw[:], e)
	case EvRel:
		pass = hasBit(d.caps.Rels, int(e.Code)) && e.Value != 0
	case EvAbs:
		n := len(passed)
		passed = d.filterAbsLocked(e, passed)
		if len(passed) > n {
			d.reportDue = true
		}
		return passed
	case EvMsc:
		pass = hasBit(d.caps.Msc, int(e.Code))
	default:
		// EvLed, EvSnd, EvFf, EvRep, and the types that the device does not know never pass.
		return passed
	}
	if pass {
		d.reportDue = true
		passed = append(passed, e)
	}
	return passed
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

// filterAbsLocked applies the filter table to an ABS event. It appends the
// events that pass to passed, and it returns the result. The caller sets
// reportDue when this function appends an event.
//
// The slot axis never passes. A value in the range of the slots selects the
// current slot, and any other value changes nothing. An axis from AbsMTFirst to
// AbsMTLast of a device with slots compares with the value in the current slot.
// The axis info of that axis keeps its value. When such an event passes and the
// current slot is not the last sent slot, the event of the slot axis passes
// first. A device without slots passes every value of these axes. The report
// did not measure the axis info after such an event, so its update is a choice
// of gvx. The other axes drop a value that equals the axis value. No axis
// clamps a value.
//
// +checklocks:d.mu
func (d *Device) filterAbsLocked(e Event, passed []Event) []Event {
	if !hasBit(d.caps.Abs, int(e.Code)) {
		return passed
	}
	switch {
	case e.Code == AbsMTSlot:
		if e.Value >= 0 && int64(e.Value) < int64(d.slotCount) {
			d.curSlot = int(e.Value)
		}
		return passed
	case e.Code >= AbsMTFirst && e.Code <= AbsMTLast && d.slotCount > 0:
		vals := &d.slotVals[d.curSlot]
		i := e.Code - AbsMTFirst
		if vals[i] == e.Value {
			return passed
		}
		vals[i] = e.Value
		if sent := &d.axes[AbsMTSlot].Value; int(*sent) != d.curSlot {
			*sent = int32(d.curSlot)
			passed = append(passed, Event{Type: EvAbs, Code: AbsMTSlot, Value: *sent})
		}
		return append(passed, e)
	case e.Code >= AbsMTFirst && e.Code <= AbsMTLast:
		d.axes[e.Code].Value = e.Value
		return append(passed, e)
	}
	axis := &d.axes[e.Code]
	if axis.Value == e.Value {
		return passed
	}
	axis.Value = e.Value
	return append(passed, e)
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
// that is not 0 means pressed, as on a Linux kernel. It reports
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
