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

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// TestInjectFilterMatchesLinux has the rows of two probe runs on a Linux kernel.
// Each write is one Inject call. The Linux probe ended
// each write with SYN_REPORT, and so does each row.
func TestInjectFilterMatchesLinux(t *testing.T) {
	pa := []Event{abs(53, 100), abs(54, 200), synMT(), abs(53, 100), abs(54, 300), synMT(), syn()}
	tests := []struct {
		name     string
		writes   [][]Event
		want     []Event       // The events that pass, in order.
		wantKeys []int         // The key state afterwards.
		wantAxis map[int]int32 // The axis values afterwards.
	}{
		{
			name:     "four events of one write",
			writes:   [][]Event{{key(0x14a, 1), abs(0, 100), abs(53, 100), syn()}},
			want:     []Event{key(0x14a, 1), abs(0, 100), abs(53, 100), syn()},
			wantKeys: []int{0x14a},
			wantAxis: map[int]int32{0: 100, 53: 100},
		},
		{
			name:     "the same key value again gives no event",
			writes:   [][]Event{{key(0x14a, 1), syn()}, {key(0x14a, 1), syn()}},
			want:     []Event{key(0x14a, 1), syn()},
			wantKeys: []int{0x14a},
		},
		{
			name:     "the same axis value again gives no event and no report",
			writes:   [][]Event{{abs(0, 200), syn()}, {abs(0, 200), syn()}},
			want:     []Event{abs(0, 200), syn()},
			wantAxis: map[int]int32{0: 200},
		},
		{
			name:     "an axis value above its maximum passes and is not clamped",
			writes:   [][]Event{{abs(0, 5000), syn()}},
			want:     []Event{abs(0, 5000), syn()},
			wantAxis: map[int]int32{0: 5000},
		},
		{
			name:     "a key, an axis, and a misc code without a bit give no event",
			writes:   [][]Event{{key(0x2fe, 1), syn()}, {abs(2, 5), syn()}, {msc(1), syn()}},
			wantAxis: map[int]int32{2: 0},
		},
		{
			name:   "key value 2 while the key is up passes and keeps the state",
			writes: [][]Event{{key(0x1e, 2), syn()}},
			want:   []Event{key(0x1e, 2), syn()},
		},
		{
			name:   "key down, value 2, and up all pass",
			writes: [][]Event{{key(0x1e, 1), syn()}, {key(0x1e, 2), syn()}, {key(0x1e, 0), syn()}},
			want:   []Event{key(0x1e, 1), syn(), key(0x1e, 2), syn(), key(0x1e, 0), syn()},
		},
		{
			name:     "key value 2 while the key is down keeps the state",
			writes:   [][]Event{{key(0x1e, 1), syn()}, {key(0x1e, 2), syn()}},
			want:     []Event{key(0x1e, 1), syn(), key(0x1e, 2), syn()},
			wantKeys: []int{0x1e},
		},
		{
			name:   "relative value 3 twice passes and value 0 gives no event",
			writes: [][]Event{{rel(3), syn()}, {rel(3), syn()}, {rel(0), syn()}},
			want:   []Event{rel(3), syn(), rel(3), syn()},
		},
		{
			name:     "a frame of protocol A passes, and so does the same frame again",
			writes:   [][]Event{pa, pa},
			want:     append(append([]Event(nil), pa...), pa...),
			wantAxis: map[int]int32{53: 100, 54: 300},
		},
		{
			name:     "the same value on axis 54 of protocol A passes again",
			writes:   [][]Event{{abs(54, 200), syn()}, {abs(54, 200), syn()}},
			want:     []Event{abs(54, 200), syn(), abs(54, 200), syn()},
			wantAxis: map[int]int32{54: 200},
		},
		{
			name:   "SYN_MT_REPORT and then SYN_REPORT both pass",
			writes: [][]Event{{synMT(), syn()}},
			want:   []Event{synMT(), syn()},
		},
		{
			name:   "SYN_REPORT alone gives no event",
			writes: [][]Event{{syn()}},
		},
		{
			// The device keeps the mark across calls, because uinputd can write one event in each call.
			name:     "SYN_REPORT in a call of its own passes once",
			writes:   [][]Event{{abs(0, 7)}, {syn()}, {syn()}},
			want:     []Event{abs(0, 7), syn()},
			wantAxis: map[int]int32{0: 7},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newDev(t)
			c := openClient(t, d, nil)
			for _, w := range tc.writes {
				d.Inject(w, fixedClock(100, 200))
			}
			if got := events(drain(t, c)); !equalEvents(got, tc.want) {
				t.Errorf("passed events:\n got %+v\nwant %+v", got, tc.want)
			}
			keys, _, err := c.Ioctl(cmdGetKeyState, 0, nil)
			if wantKeys := padded(96, bitmap(tc.wantKeys...)); err != nil || !bytes.Equal(keys, wantKeys) {
				t.Errorf("key state = % x, %v; want % x", keys, err, wantKeys)
			}
			for axis, want := range tc.wantAxis {
				out, _, err := c.Ioctl(cmdGetAbs0+uint32(axis), 0, nil)
				if err != nil || len(out) != 24 {
					t.Errorf("axis %d info = % x, %v", axis, out, err)
					continue
				}
				if got := int32(binary.LittleEndian.Uint32(out)); got != want {
					t.Errorf("value of axis %d = %d, want %d", axis, got, want)
				}
			}
		})
	}
}

// TestInjectFilterOfOtherTypes covers the rows of the filter table that the
// uinputd device cannot reach: the switch state, and the types that always drop.
func TestInjectFilterOfOtherTypes(t *testing.T) {
	caps := Caps{
		Name:  "all types",
		Types: bitmap(0, 1, 2, 3, 4, 5, 0x11, 0x12, 0x14, 0x15),
		Keys:  bitmap(0x1e),
		Rels:  bitmap(0),
		Abs:   bitmap(0),
		Msc:   bitmap(4),
		Sw:    bitmap(0, 16),
		Led:   bitmap(0),
		Snd:   bitmap(0),
		Ff:    bitmap(0),
	}
	d, err := NewDevice(caps)
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	c := openClient(t, d, nil)

	// A switch follows the rule of a key for the values 0 and 1.
	d.Inject([]Event{ev(typSW, 0, 1), syn()}, fixedClock(1, 1))
	d.Inject([]Event{ev(typSW, 0, 1), syn()}, fixedClock(1, 1))
	d.Inject([]Event{ev(typSW, 16, 1), syn()}, fixedClock(1, 1))
	want := []Event{ev(typSW, 0, 1), syn(), ev(typSW, 16, 1), syn()}
	if got := events(drain(t, c)); !equalEvents(got, want) {
		t.Errorf("switch events:\n got %+v\nwant %+v", got, want)
	}
	state, ret, err := c.Ioctl(cmdGetSwState, 0, nil)
	if wantState := padded(3, bitmap(0, 16)); err != nil || ret != 3 || !bytes.Equal(state, wantState) {
		t.Errorf("switch state = % x, %d, %v; want % x, 3, nil", state, ret, err, wantState)
	}
	d.Inject([]Event{ev(typSW, 0, 0), syn()}, fixedClock(1, 1))
	want = []Event{ev(typSW, 0, 0), syn()}
	if got := events(drain(t, c)); !equalEvents(got, want) {
		t.Errorf("switch events after the release:\n got %+v\nwant %+v", got, want)
	}
	state, _, _ = c.Ioctl(cmdGetSwState, 0, nil)
	if want := padded(3, bitmap(16)); !bytes.Equal(state, want) {
		t.Errorf("switch state after the release = % x, want % x", state, want)
	}

	// MSC passes. LED, SND, FF, and REP never pass, even when the device has the bit.
	d.Inject([]Event{
		msc(9),
		ev(typLED, 0, 1), ev(typSND, 0, 1), ev(typFF, 0, 1), ev(typREP, 0, 1),
		syn(),
	}, fixedClock(1, 1))
	want = []Event{msc(9), syn()}
	if got := events(drain(t, c)); !equalEvents(got, want) {
		t.Errorf("misc and output events:\n got %+v\nwant %+v", got, want)
	}
	// The LED and sound states stay at zero.
	for _, cmd := range []uint32{0x80084519, 0x8008451a} {
		if out, _, err := c.Ioctl(cmd, 0, nil); err != nil || !bytes.Equal(out, make([]byte, 8)) {
			t.Errorf("state call %#x = % x, %v; want 8 zero bytes", cmd, out, err)
		}
	}

	// Other SYN codes never pass, and SYN_DROPPED from a writer is one of them.
	d.Inject([]Event{rel(1), ev(typSYN, 1, 0), ev(typSYN, codeSynDropped, 0), ev(typSYN, 4, 0), syn()}, fixedClock(1, 1))
	want = []Event{rel(1), syn()}
	if got := events(drain(t, c)); !equalEvents(got, want) {
		t.Errorf("events with other SYN codes:\n got %+v\nwant %+v", got, want)
	}

	// A switch follows the rule of a key for the other values too: 2 passes and keeps the state,
	// and any other value that is not 0 means pressed. The Linux probe measured this for keys only,
	// so for a switch it is a choice of gvx.
	d.Inject([]Event{ev(typSW, 0, 2), syn()}, fixedClock(1, 1))
	d.Inject([]Event{ev(typSW, 0, 7), syn()}, fixedClock(1, 1))
	d.Inject([]Event{ev(typSW, 0, 1), syn()}, fixedClock(1, 1))
	want = []Event{ev(typSW, 0, 2), syn(), ev(typSW, 0, 7), syn()}
	if got := events(drain(t, c)); !equalEvents(got, want) {
		t.Errorf("switch events with the values 2, 7, and 1:\n got %+v\nwant %+v", got, want)
	}
	state, _, _ = c.Ioctl(cmdGetSwState, 0, nil)
	if want := padded(3, bitmap(0, 16)); !bytes.Equal(state, want) {
		t.Errorf("switch state after the value 7 = % x, want % x", state, want)
	}
}

// TestInjectKeyValuesMatchLinux follows a probe run on a Linux kernel. The
// device has the KEY type only and one key. Each step writes one key event of
// key 0x1e and one SYN_REPORT.
func TestInjectKeyValuesMatchLinux(t *testing.T) {
	d, err := NewDevice(Caps{Name: "one key", Types: bitmap(1), Keys: bitmap(0x1e)})
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	c := openClient(t, d, nil)
	steps := []struct {
		name    string
		value   int32
		passes  bool
		pressed bool // The key state afterwards.
	}{
		{"value 5 while the key is up passes with the value 5", 5, true, true},
		{"value 5 again gives no event", 5, false, true},
		{"value 1 after the value 5 gives no event", 1, false, true},
		{"value 0 passes", 0, true, false},
		{"value -1 while the key is up passes with the value -1", -1, true, true},
		{"value 2 passes and keeps the state", 2, true, true},
		{"value 0 passes again", 0, true, false},
		{"value 2 while the key is up passes and keeps the state", 2, true, false},
	}
	for _, s := range steps {
		d.Inject([]Event{key(0x1e, s.value), syn()}, fixedClock(1, 1))
		var want []Event
		if s.passes {
			want = []Event{key(0x1e, s.value), syn()}
		}
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", s.name, got, want)
		}
		state, _, err := c.Ioctl(cmdGetKeyState, 0, nil)
		wantState := padded(96, nil)
		if s.pressed {
			wantState = padded(96, bitmap(0x1e))
		}
		if err != nil || !bytes.Equal(state, wantState) {
			t.Errorf("%s: key state = % x, %v; want % x", s.name, state, err, wantState)
		}
	}
}

// TestInjectDropsWithoutTypeOrCodeBit tests the type bit rule and the code bit
// rule of the filter one at a time. In each row the device has every bit except the one under test.
func TestInjectDropsWithoutTypeOrCodeBit(t *testing.T) {
	// full has the type bit of each of the types and one code for each of them.
	full := func() Caps {
		return Caps{
			Name:  "full",
			Types: bitmap(0, 1, 2, 3, 4, 5),
			Keys:  bitmap(0x1e),
			Rels:  bitmap(0),
			Abs:   bitmap(0),
			Msc:   bitmap(4),
			Sw:    bitmap(0),
		}
	}
	tests := []struct {
		name  string
		edit  func(c *Caps)
		event Event
		pass  bool
	}{
		{"key with its type bit and its code bit", func(c *Caps) {}, key(0x1e, 1), true},
		{"relative axis with its type bit and its code bit", func(c *Caps) {}, rel(1), true},
		{"absolute axis with its type bit and its code bit", func(c *Caps) {}, abs(0, 5), true},
		{"misc code with its type bit and its code bit", func(c *Caps) {}, msc(1), true},
		{"switch with its type bit and its code bit", func(c *Caps) {}, ev(typSW, 0, 1), true},

		{"key without the KEY type bit", func(c *Caps) { c.Types = bitmap(2, 3, 4, 5) }, key(0x1e, 1), false},
		{"relative axis without the REL type bit", func(c *Caps) { c.Types = bitmap(1, 3, 4, 5) }, rel(1), false},
		{"absolute axis without the ABS type bit", func(c *Caps) { c.Types = bitmap(1, 2, 4, 5) }, abs(0, 5), false},
		{"misc code without the MSC type bit", func(c *Caps) { c.Types = bitmap(1, 2, 3, 5) }, msc(1), false},
		{"switch without the SW type bit", func(c *Caps) { c.Types = bitmap(1, 2, 3, 4) }, ev(typSW, 0, 1), false},

		{"key without its code bit", func(c *Caps) { c.Keys = bitmap(0x1f) }, key(0x1e, 1), false},
		{"relative axis without its code bit", func(c *Caps) { c.Rels = bitmap(1) }, rel(1), false},
		{"absolute axis without its code bit", func(c *Caps) { c.Abs = bitmap(1) }, abs(0, 5), false},
		{"misc code without its code bit", func(c *Caps) { c.Msc = bitmap(5) }, msc(1), false},
		{"switch without its code bit", func(c *Caps) { c.Sw = bitmap(1) }, ev(typSW, 0, 1), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			caps := full()
			tc.edit(&caps)
			d, err := NewDevice(caps)
			if err != nil {
				t.Fatalf("NewDevice: %v", err)
			}
			c := openClient(t, d, nil)
			d.Inject([]Event{tc.event, syn()}, fixedClock(1, 1))
			var want []Event
			if tc.pass {
				want = []Event{tc.event, syn()}
			}
			if got := events(drain(t, c)); !equalEvents(got, want) {
				t.Errorf("events:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestInjectGivesOneTimePerCall(t *testing.T) {
	d := newDev(t)
	// The default clock of a client is CLOCK_REALTIME, id 0 (a choice of gvx).
	c0 := openClient(t, d, nil)
	c1 := openClient(t, d, nil)
	c1b := openClient(t, d, nil)
	c7 := openClient(t, d, nil)
	for c, id := range map[*Client]byte{c1: 1, c1b: 1, c7: 7} {
		if _, ret, err := c.Ioctl(cmdSetClock, 0, []byte{id, 0, 0, 0}); err != nil || ret != 0 {
			t.Fatalf("set clock %d: %d, %v", id, ret, err)
		}
	}

	calls := map[int32]int{}
	round := int64(0)
	clock := func(id int32) (int64, int64) {
		calls[id]++
		return int64(id)*1000 + round, int64(id) + 500
	}
	for round = 1; round <= 2; round++ {
		clear(calls)
		d.Inject([]Event{key(0x14a, int32(round)&1), abs(0, int32(round)), abs(53, int32(round)), syn()}, clock)
		if len(calls) != 3 || calls[0] != 1 || calls[1] != 1 || calls[7] != 1 {
			t.Errorf("round %d: clock calls = %v, want one call for each of the ids 0, 1, and 7", round, calls)
		}
		for _, tc := range []struct {
			name string
			c    *Client
			id   int64
		}{{"default", c0, 0}, {"id 1", c1, 1}, {"id 1 again", c1b, 1}, {"id 7", c7, 7}} {
			got := drain(t, tc.c)
			if len(got) != 4 {
				t.Errorf("round %d, client %s: %d records, want 4", round, tc.name, len(got))
				continue
			}
			for i, r := range got {
				if r.sec != tc.id*1000+int64(round) || r.usec != tc.id+500 {
					t.Errorf("round %d, client %s, record %d: time %d.%06d, want %d.%06d",
						round, tc.name, i, r.sec, r.usec, tc.id*1000+int64(round), tc.id+500)
				}
			}
		}
	}

	// A call that passes no event reads no clock.
	clear(calls)
	d.Inject([]Event{abs(0, 2), syn()}, clock) // The same value as in the last round.
	if len(calls) != 0 {
		t.Errorf("clock calls without a passed event = %v, want none", calls)
	}
}

const (
	overflowFrames = 4000
	// On a Linux kernel, after 8000 events without a read, one read
	// gives 350 events. SYN_DROPPED is the first, and the newest events follow.
	overflowLinuxEvents = 350
)

func TestOverflowStartsWithSynDropped(t *testing.T) {
	var all []Event
	for i := 1; i <= overflowFrames; i++ {
		all = append(all, frame(int32(i))...)
	}
	for _, mode := range []string{"one call for each frame", "one call for all events"} {
		t.Run(mode, func(t *testing.T) {
			d := newDev(t)
			slow := openClient(t, d, nil)
			fast := openClient(t, d, nil)
			var fastGot []Event
			call := int64(0)
			clock := func(int32) (int64, int64) { call++; return call, 0 }
			if mode == "one call for all events" {
				d.Inject(all, clock)
			} else {
				for i := range overflowFrames {
					d.Inject(all[2*i:2*i+2], clock)
					fastGot = append(fastGot, events(drain(t, fast))...)
				}
			}

			got := drain(t, slow)
			verifyOverflow(t, got, all)
			if mode == "one call for each frame" {
				if got[0].sec >= int64(overflowFrames) {
					t.Errorf("SYN_DROPPED has the time of the newest frame, %d", got[0].sec)
				}
				// A client that reads after each frame loses nothing: the queues are separate.
				if !equalEvents(fastGot, all) {
					t.Errorf("the reading client got %d events, want all %d without SYN_DROPPED", len(fastGot), len(all))
				}
			}
			// The queue is usable after the overflow.
			d.Inject(frame(9999), fixedClock(5, 5))
			if more := drain(t, slow); len(more) != 2 || more[0].event() != abs(0, 9999) {
				t.Errorf("records after the overflow = %+v, want the new frame", more)
			}
		})
	}
}

// verifyOverflow verifies the records that a client reads after an overflow. The
// first is SYN_DROPPED, and the newest events of all follow.
func verifyOverflow(t *testing.T, got []rec, all []Event) {
	t.Helper()
	if len(got) != overflowLinuxEvents {
		t.Fatalf("a read after the overflow gave %d records, want %d", len(got), overflowLinuxEvents)
	}
	first := got[0]
	if first.typ != typSYN || first.code != codeSynDropped || first.val != 0 {
		t.Errorf("first record = %+v, want SYN_DROPPED (type 0, code 3, value 0)", first)
	}
	// The newest events follow SYN_DROPPED, and the last record is the last frame.
	if tail, want := events(got[1:]), all[len(all)-(overflowLinuxEvents-1):]; !equalEvents(tail, want) {
		t.Errorf("the records after SYN_DROPPED are not the newest events:\n got %+v\nwant %+v", tail, want)
	}
	if last := got[len(got)-1]; last.event() != syn() {
		t.Errorf("last record = %+v, want the SYN_REPORT of the last frame", last)
	}
	if prev := got[len(got)-2]; prev.event() != abs(0, overflowFrames) {
		t.Errorf("record before the last = %+v, want axis 0 with value %d", prev, overflowFrames)
	}
	// SYN_DROPPED has the time of the event that caused it, which is the record after it.
	if got[0].sec != got[1].sec || got[0].usec != got[1].usec {
		t.Errorf("SYN_DROPPED time = %d.%06d, want the time of the next record %d.%06d",
			got[0].sec, got[0].usec, got[1].sec, got[1].usec)
	}
}

// TestOverflowBoundary pins the size of the queue. The 350 events after 8000
// events on a Linux kernel need a queue of 511 records. Such a queue first
// overflows at the 512th event, and then at every 510th event after that. The
// last reset is then at event 7652, and 2 + (8000 - 7652) = 350.
func TestOverflowBoundary(t *testing.T) {
	d := newDev(t)
	c := openClient(t, d, nil)
	for i := 1; i <= 511; i++ {
		d.Inject([]Event{rel(int32(i))}, fixedClock(1, 1))
	}
	got := drain(t, c)
	if len(got) != 511 || got[0].event() != rel(1) || got[510].event() != rel(511) {
		t.Fatalf("511 events gave %d records, want 511 without SYN_DROPPED", len(got))
	}
	for i := 1; i <= 511; i++ {
		d.Inject([]Event{rel(int32(i))}, fixedClock(1, 1))
	}
	d.Inject([]Event{rel(512)}, fixedClock(2, 2))
	got = drain(t, c)
	if len(got) != 2 || got[0].event() != ev(typSYN, codeSynDropped, 0) || got[1].event() != rel(512) {
		t.Fatalf("the 512th event gave %+v, want SYN_DROPPED and the new event", got)
	}
	if got[0].sec != 2 || got[1].sec != 2 {
		t.Errorf("times = %d, %d; want 2, 2", got[0].sec, got[1].sec)
	}
}

func TestGrabDeliversOnlyToGrabber(t *testing.T) {
	d := newDev(t)
	var n1, n2 atomic.Int32
	c1 := openClient(t, d, func() { n1.Add(1) })
	c2 := openClient(t, d, func() { n2.Add(1) })
	// grab runs one grab call and verifies its error. An arg of 0 releases the grab.
	grab := func(what string, c *Client, arg uint64, want error) {
		t.Helper()
		out, ret, err := c.Ioctl(cmdGrab, arg, nil)
		if len(out) != 0 || ret != 0 {
			t.Errorf("grab with %d returned data % x and %d", arg, out, ret)
		}
		if err != want {
			t.Errorf("%s = %v, want %v", what, err, want)
		}
	}

	// On a Linux kernel, an ungrab by a client without the grab gives EINVAL.
	grab("ungrab without a grab", c2, 0, linuxerr.EINVAL)
	grab("grab by client 1", c1, 1, nil)
	// On a Linux kernel, a second grab gives EBUSY, also for the client that holds it.
	grab("second grab by client 1", c1, 1, linuxerr.EBUSY)
	grab("grab by client 2", c2, 1, linuxerr.EBUSY)
	grab("ungrab by client 2 while client 1 holds the grab", c2, 0, linuxerr.EINVAL)

	d.Inject([]Event{abs(0, 10), syn()}, fixedClock(1, 1))
	if got, want := events(drain(t, c1)), []Event{abs(0, 10), syn()}; !equalEvents(got, want) {
		t.Errorf("grabbing client got %+v, want %+v", got, want)
	}
	if got := drain(t, c2); len(got) != 0 {
		t.Errorf("client 2 got %+v during the grab, want nothing", got)
	}
	if n1.Load() != 1 || n2.Load() != 0 {
		t.Errorf("notify counts during the grab = %d, %d; want 1, 0", n1.Load(), n2.Load())
	}

	grab("ungrab by client 1", c1, 0, nil)
	grab("second ungrab by client 1", c1, 0, linuxerr.EINVAL)
	d.Inject([]Event{abs(0, 11), syn()}, fixedClock(1, 1))
	want := []Event{abs(0, 11), syn()}
	for name, c := range map[string]*Client{"client 1": c1, "client 2": c2} {
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("%s after the ungrab got %+v, want %+v", name, got, want)
		}
	}
	if n1.Load() != 2 || n2.Load() != 1 {
		t.Errorf("notify counts after the ungrab = %d, %d; want 2, 1", n1.Load(), n2.Load())
	}

	// The grab uses the whole value of arg, not its low 32 bits.
	grab("grab with 1<<32", c2, 1<<32, nil)
	// Close releases the grab.
	c2.Close()
	grab("grab after the grabber closed", c1, 1, nil)
}

func TestNotifyRunsWithoutLock(t *testing.T) {
	d := newDev(t)
	var c1 *Client
	var notified atomic.Int32
	// Readiness and Read take the lock of the client. Ioctl and Inject take the lock of the device.
	// The callback deadlocks if Inject holds one of these locks.
	c1 = openClient(t, d, func() {
		notified.Add(1)
		c1.Readiness()
		if _, _, err := c1.Ioctl(cmdGetName, 0, nil); err != nil {
			t.Errorf("Ioctl in notify: %v", err)
		}
		if _, err := c1.Read(24); err != nil {
			t.Errorf("Read in notify: %v", err)
		}
		d.Inject(nil, fixedClock(0, 0))
	})
	within(t, "Inject", func() { d.Inject(frame(3), fixedClock(1, 1)) })
	if notified.Load() != 1 {
		t.Errorf("notify count = %d, want 1 for one call with two records", notified.Load())
	}
	// A call that passes nothing gives no notify.
	within(t, "Inject with a dropped event", func() { d.Inject(frame(3), fixedClock(1, 1)) })
	if notified.Load() != 1 {
		t.Errorf("notify count after a dropped event = %d, want 1", notified.Load())
	}
}

// TestConcurrentInjectAndRead runs 4 injectors and 4 reading clients. A fifth
// client reads at the end, so it must see an overflow.
func TestConcurrentInjectAndRead(t *testing.T) {
	const producers, readers, frames = 4, 4, 2000
	d := newDev(t)
	streams := make([][]rec, readers+1)
	clients := make([]*Client, readers+1)
	for i := range clients {
		clients[i] = openClient(t, d, nil)
	}

	var injectors, reading sync.WaitGroup
	var done atomic.Bool
	for r := range readers {
		reading.Go(func() {
			for {
				finished := done.Load()
				b, err := clients[r].Read(24 * 64)
				if err == linuxerr.ErrWouldBlock {
					if finished {
						return
					}
					runtime.Gosched()
					continue
				}
				recs, ok := parseRecords(b)
				if err != nil || !ok {
					t.Errorf("reader %d: Read = %d bytes, %v", r, len(b), err)
					return
				}
				streams[r] = append(streams[r], recs...)
			}
		})
	}
	for p := 1; p <= producers; p++ {
		injectors.Go(func() {
			for s := 1; s <= frames; s++ {
				// The value is unique, so the filter never drops the event.
				d.Inject(frame(int32(p<<16|s)), fixedClock(int64(p), int64(s)))
			}
		})
	}
	injectors.Wait()
	done.Store(true)
	reading.Wait()
	streams[readers] = drain(t, clients[readers])

	var first []rec
	firstName := ""
	for i, recs := range streams {
		name := fmt.Sprintf("client %d", i)
		if i == readers {
			name = "the late client"
		}
		sawDrop := checkStream(t, name, recs, producers, frames)
		if i == readers && !sawDrop {
			t.Errorf("%s got %d records and no SYN_DROPPED, but the queue holds 511 records", name, len(recs))
		}
		if !sawDrop {
			if want := 2 * producers * frames; len(recs) != want {
				t.Errorf("%s got %d records without SYN_DROPPED, want %d", name, len(recs), want)
			}
			// Two clients that lost no record must have the same stream, with the same times.
			if first == nil {
				first, firstName = recs, name
			} else if !slices.Equal(first, recs) {
				t.Errorf("%s and %s lost no record, but their streams differ", firstName, name)
			}
		} else {
			t.Logf("%s saw SYN_DROPPED", name)
		}
	}
}

// checkStream verifies that each producer arrives in order, and that a gap has a
// SYN_DROPPED record before it. It reports whether the stream has a SYN_DROPPED.
func checkStream(t *testing.T, name string, recs []rec, producers, frames int) bool {
	t.Helper()
	lastSeq := make([]int, producers+1)
	lastPos := make([]int, producers+1)
	for p := range lastPos {
		lastPos[p] = -1
	}
	droppedPos := -1
	for i, r := range recs {
		if r.typ == typSYN && r.code == codeSynDropped {
			droppedPos = i
			continue
		}
		if r.typ != typABS {
			continue
		}
		p, s := int(r.val>>16), int(r.val&0xffff)
		if p < 1 || p > producers || s < 1 || s > frames {
			t.Errorf("%s: record %d has the value %#x, which no injector wrote", name, i, r.val)
			continue
		}
		if s <= lastSeq[p] {
			t.Errorf("%s: injector %d went from frame %d to frame %d", name, p, lastSeq[p], s)
		} else if s != lastSeq[p]+1 && droppedPos < lastPos[p] {
			t.Errorf("%s: injector %d has a gap from frame %d to frame %d and no SYN_DROPPED", name, p, lastSeq[p], s)
		}
		lastSeq[p], lastPos[p] = s, i
		// One call holds the axis event and its report, so they stay together.
		if !startsWithReport(recs[i+1:], p, s) {
			t.Errorf("%s: the axis event of frame %d of injector %d is not followed by its own SYN_REPORT", name, s, p)
		}
	}
	return droppedPos >= 0
}

// startsWithReport reports whether the first record of recs is the SYN_REPORT of
// frame s of injector p.
func startsWithReport(recs []rec, p, s int) bool {
	return len(recs) > 0 && recs[0].event() == syn() && recs[0].sec == int64(p) && recs[0].usec == int64(s)
}

// TestConcurrentInjectGivesEveryClientOneOrder injects from 4 goroutines into
// the same device with 3 clients. The total is below the size of a queue, so
// no client overflows. All the clients must then read the same records in the
// same order, with the same times.
func TestConcurrentInjectGivesEveryClientOneOrder(t *testing.T) {
	// The fault that this test finds needs two goroutines that run at once.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	const rounds, producers, clients, frames = 100, 4, 3, 60
	for round := range rounds {
		d := newDev(t)
		cs := make([]*Client, clients)
		for i := range cs {
			cs[i] = openClient(t, d, nil)
		}
		var start, done sync.WaitGroup
		start.Add(1)
		for p := 1; p <= producers; p++ {
			done.Go(func() {
				start.Wait()
				for s := 1; s <= frames; s++ {
					d.Inject(frame(int32(p<<16|s)), fixedClock(int64(p), int64(s)))
				}
			})
		}
		start.Done()
		done.Wait()

		want := drain(t, cs[0])
		if len(want) != 2*producers*frames {
			t.Fatalf("round %d: client 0 got %d records, want %d", round, len(want), 2*producers*frames)
		}
		for i := 1; i < clients; i++ {
			if got := drain(t, cs[i]); !slices.Equal(got, want) {
				t.Fatalf("round %d: client %d read other records than client 0, or in another order", round, i)
			}
		}
	}
}
