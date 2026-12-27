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
	"encoding/binary"
	"math"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// The tests of this file follow the measured rules of protocol B. The probe made a
// touch screen with the slot axis through uinput on a Linux kernel. The record
// of each frame is the oracle. The tests list the events that Linux passed.
// They do not compute these events with the filter rules of the code.

// touchCaps is the touch screen of the Linux probe: 10 slots, the axes 0, 1,
// 0x35, 0x36, and 0x39, and the key 0x14a.
func touchCaps() Caps {
	return Caps{
		Name:  "probe mt b",
		ID:    ID{Bustype: 6},
		Types: bitmap(1, 3),
		Keys:  bitmap(0x14a),
		Abs:   bitmap(0, 1, 0x2f, 0x35, 0x36, 0x39),
		Props: bitmap(1),
		AbsInfo: map[uint16]AbsInfo{
			0:    {Maximum: 32767},
			1:    {Maximum: 32767},
			0x2f: {Maximum: 9},
			0x35: {Maximum: 32767},
			0x36: {Maximum: 32767},
			0x39: {Maximum: 65535},
		},
	}
}

// slotCaps is the device of the slot count runs: the axes 0x2f, 0x35, and 0x39,
// with the given range of the slot axis.
func slotCaps(minimum, maximum int32) Caps {
	return Caps{
		Name:  "probe mt b3",
		Types: bitmap(3),
		Abs:   bitmap(0x2f, 0x35, 0x39),
		AbsInfo: map[uint16]AbsInfo{
			0x2f: {Minimum: minimum, Maximum: maximum},
			0x35: {Maximum: 100},
			0x39: {Maximum: 65535},
		},
	}
}

func newMTDevice(t testing.TB, c Caps) (*Device, *Client) {
	t.Helper()
	d, err := NewDevice(c)
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	return d, openClient(t, d, nil)
}

// mtSlotsCmd is EVIOCGMTSLOTS(size): the read direction, the type 'E', the
// number 0x0a, and the size.
func mtSlotsCmd(size int) uint32 { return 2<<30 | uint32(size)<<16 | 0x45<<8 | 0x0a }

// mtCode is the 4-byte argument of EVIOCGMTSLOTS that the caller copied in.
func mtCode(code uint32) []byte { return binary.LittleEndian.AppendUint32(nil, code) }

// mtValues runs EVIOCGMTSLOTS for the axis code and returns the values that the
// call gives. The call must succeed with the result 0.
func mtValues(t testing.TB, c *Client, code uint32, size int) []int32 {
	t.Helper()
	out, ret, err := c.Ioctl(mtSlotsCmd(size), 0, mtCode(code))
	if err != nil || ret != 0 {
		t.Fatalf("EVIOCGMTSLOTS(code %#x, size %d) = % x, %d, %v; want values, 0, nil", code, size, out, ret, err)
	}
	if len(out)%4 != 0 {
		t.Fatalf("EVIOCGMTSLOTS(code %#x, size %d) gave %d bytes, want a multiple of 4", code, size, len(out))
	}
	var values []int32
	for ; len(out) > 0; out = out[4:] {
		values = append(values, int32(binary.LittleEndian.Uint32(out)))
	}
	return values
}

func repeat(v int32, n int) []int32 {
	out := make([]int32, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// axisInfo runs EVIOCGABS for the axis and returns the value, the minimum, and the maximum.
func axisInfo(t testing.TB, c *Client, axis uint32) (value, minimum, maximum int32) {
	t.Helper()
	out, _, err := c.Ioctl(cmdGetAbs0+axis, 0, nil)
	if err != nil || len(out) != 24 {
		t.Fatalf("EVIOCGABS(%#x) = % x, %v", axis, out, err)
	}
	return int32(binary.LittleEndian.Uint32(out[0:])), int32(binary.LittleEndian.Uint32(out[4:])), int32(binary.LittleEndian.Uint32(out[8:]))
}

func TestProtocolBConstants(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want uint16
	}{
		{"AbsMTSlot", AbsMTSlot, 0x2f},
		{"AbsMTFirst", AbsMTFirst, 0x30},
		{"AbsMTLast", AbsMTLast, 0x3d},
		{"AbsMTTrackingID", AbsMTTrackingID, 0x39},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
	if MaxSlots != 100 {
		t.Errorf("MaxSlots = %d, want 100", MaxSlots)
	}
}

// TestIsMTSlotsCall tests the one definition of the call number that the event
// file uses to find the call. The numbers are written as literals.
func TestIsMTSlotsCall(t *testing.T) {
	if MTCodeBytes != 4 {
		t.Errorf("MTCodeBytes = %d, want 4", MTCodeBytes)
	}
	for _, tc := range []struct {
		name string
		cmd  uint32
		want bool
	}{
		{"size 44", 0x802c450a, true},
		{"size 0", 0x8000450a, true},
		{"size 3620", 0x8e24450a, true},
		{"size 0x3fff", 0xbfff450a, true},
		{"write direction", 0x402c450a, false},
		{"no direction", 0x002c450a, false},
		{"both direction bits", 0xc02c450a, false},
		{"type F", 0x802c460a, false},
		{"type 0", 0x802c000a, false},
		{"number 0x0b", 0x802c450b, false},
		{"number 0x8a", 0x802c458a, false},
		{"number 0", 0x802c4500, false},
		{"get name", 0x804f4506, false},
	} {
		if got := IsMTSlotsCall(tc.cmd); got != tc.want {
			t.Errorf("%s: IsMTSlotsCall(%#x) = %v, want %v", tc.name, tc.cmd, got, tc.want)
		}
	}
}

// TestProtocolBFramesMatchLinux replays two probes on a Linux kernel. The frames
// a to n go to one device, and the frames p to t go to another device. The calls
// between the frames are the calls of the probe at the same points.
func TestProtocolBFramesMatchLinux(t *testing.T) {
	t.Run("frames a to n", func(t *testing.T) {
		d, c := newMTDevice(t, touchCaps())
		send := func(name string, in []Event, want ...Event) {
			t.Helper()
			d.Inject(in, fixedClock(1, 1))
			if got := events(drain(t, c)); !equalEvents(got, want) {
				t.Errorf("frame %s:\n got %+v\nwant %+v", name, got, want)
			}
		}
		slotNow := func(name string, want int32) {
			t.Helper()
			value, minimum, maximum := axisInfo(t, c, 0x2f)
			if value != want || minimum != 0 || maximum != 9 {
				t.Errorf("%s: axis info of 0x2f = %d, %d, %d; want %d, 0, 9", name, value, minimum, maximum, want)
			}
		}
		values := func(name string, code uint32, want ...int32) {
			t.Helper()
			if got := mtValues(t, c, code, 44); !slices.Equal(got, want) {
				t.Errorf("%s: values of %#x = %v, want %v", name, code, got, want)
			}
		}

		send("a slot0 down",
			[]Event{abs(0x2f, 0), abs(0x39, 10), abs(0x35, 100), abs(0x36, 200), key(0x14a, 1), abs(0, 100), abs(1, 200), syn()},
			abs(0x39, 10), abs(0x35, 100), abs(0x36, 200), key(0x14a, 1), abs(0, 100), abs(1, 200), syn())
		send("b slot1 down same x",
			[]Event{abs(0x2f, 1), abs(0x39, 11), abs(0x35, 100), abs(0x36, 300), syn()},
			abs(0x2f, 1), abs(0x39, 11), abs(0x35, 100), abs(0x36, 300), syn())
		send("c slot0 same x new y",
			[]Event{abs(0x2f, 0), abs(0x35, 100), abs(0x36, 250), syn()},
			abs(0x2f, 0), abs(0x36, 250), syn())
		send("d slot0 only same values",
			[]Event{abs(0x2f, 0), abs(0x35, 100), abs(0x36, 250), syn()})
		send("e slot1 then slot0 same track",
			[]Event{abs(0x2f, 1), abs(0x2f, 0), abs(0x39, 10), syn()})
		slotNow("after e", 0)
		// The axis info of a slot axis keeps its value: the kernel stores no value there.
		for _, axis := range []uint32{0x35, 0x36, 0x39} {
			if value, _, _ := axisInfo(t, c, axis); value != 0 {
				t.Errorf("after e: value of the axis info of %#x = %d, want 0", axis, value)
			}
		}
		values("after e", 0x36, 250, 300, 0, 0, 0, 0, 0, 0, 0, 0)

		send("f both up",
			[]Event{abs(0x2f, 0), abs(0x39, -1), abs(0x2f, 1), abs(0x39, -1), key(0x14a, 0), syn()},
			abs(0x39, -1), abs(0x2f, 1), abs(0x39, -1), key(0x14a, 0), syn())
		values("after f", 0x39, repeat(-1, 10)...)
		send("g slot10 out of range",
			[]Event{abs(0x2f, 10), abs(0x35, 7), syn()},
			abs(0x35, 7), syn())
		slotNow("after g", 1)
		values("after g", 0x35, 100, 7, 0, 0, 0, 0, 0, 0, 0, 0)
		send("h slot -1",
			[]Event{abs(0x2f, -1), abs(0x35, 8), syn()},
			abs(0x35, 8), syn())
		slotNow("after h", 1)
		values("after h", 0x35, 100, 8, 0, 0, 0, 0, 0, 0, 0, 0)
		send("i x on lifted slot1",
			[]Event{abs(0x2f, 1), abs(0x35, 500), syn()},
			abs(0x35, 500), syn())
		send("j track 70000 over max",
			[]Event{abs(0x2f, 2), abs(0x39, 70000), syn()},
			abs(0x2f, 2), abs(0x39, 70000), syn())
		values("after j", 0x39, -1, -1, 70000, -1, -1, -1, -1, -1, -1, -1)
		send("k x over max 40000",
			[]Event{abs(0x2f, 2), abs(0x35, 40000), syn()},
			abs(0x35, 40000), syn())
		send("l absx repeated",
			[]Event{abs(0, 100), abs(0, 100), syn()})
		send("m slot only then syn",
			[]Event{abs(0x2f, 3), syn()})
		slotNow("after m", 2)
		send("n x after m",
			[]Event{abs(0x35, 900), syn()},
			abs(0x2f, 3), abs(0x35, 900), syn())
	})

	t.Run("frames p to t", func(t *testing.T) {
		d, c := newMTDevice(t, touchCaps())
		send := func(name string, in []Event, want ...Event) {
			t.Helper()
			d.Inject(in, fixedClock(1, 1))
			if got := events(drain(t, c)); !equalEvents(got, want) {
				t.Errorf("frame %s:\n got %+v\nwant %+v", name, got, want)
			}
		}
		send("p slot0 down",
			[]Event{abs(0x2f, 0), abs(0x39, 20), abs(0x35, 10), syn()},
			abs(0x39, 20), abs(0x35, 10), syn())
		send("q slot0 up",
			[]Event{abs(0x39, -1), syn()},
			abs(0x39, -1), syn())
		send("r slot0 up again",
			[]Event{abs(0x39, -1), syn()})
		send("s slot0 down same id 20",
			[]Event{abs(0x39, 20), syn()},
			abs(0x39, 20), syn())
		send("t syn mt report",
			[]Event{synMT(), syn()},
			synMT(), syn())
	})
}

// TestProtocolBStartState follows the records of a Linux probe before the first frame.
func TestProtocolBStartState(t *testing.T) {
	_, c := newMTDevice(t, touchCaps())
	if got := mtValues(t, c, 0x39, 44); !slices.Equal(got, repeat(-1, 10)) {
		t.Errorf("values of 0x39 = %v, want ten times -1", got)
	}
	if got := mtValues(t, c, 0x35, 44); !slices.Equal(got, repeat(0, 10)) {
		t.Errorf("values of 0x35 = %v, want ten times 0", got)
	}
	for _, tc := range []struct {
		axis                 uint32
		value, minimum, maxi int32
	}{
		{0x2f, 0, 0, 9}, {0x39, 0, 0, 65535}, {0x35, 0, 0, 32767},
	} {
		if v, lo, hi := axisInfo(t, c, tc.axis); v != tc.value || lo != tc.minimum || hi != tc.maxi {
			t.Errorf("axis info of %#x = %d, %d, %d; want %d, %d, %d", tc.axis, v, lo, hi, tc.value, tc.minimum, tc.maxi)
		}
	}
}

// slotRun is one device of a Linux probe. It holds the range of the slot
// axis that uinput set up. It also holds the slot count that Linux gave.
type slotRun struct {
	minimum, maximum int32
	slots            int
}

func TestProtocolBSlotCountsMatchLinux(t *testing.T) {
	runs := []slotRun{
		{0, 0, 1},
		{0, 9, 10},
		{0, 31, 32},
		{0, 32, 33},
		{0, 63, 64},
		{0, 64, 65},
		{0, 65, 66},
		{0, 66, 67},
		{0, 80, 81},
		{0, 95, 96},
		{0, 96, 97},
		{0, 97, 98},
		{0, 98, 99},
		{0, 99, 100},
		{1, 99, 100},
		{-1, 3, 4},
		{2, 5, 6},
		// A count above 100 gives 1 slot, and so does a minimum above the maximum.
		{0, 100, 1},
		{0, 112, 1},
		{0, 120, 1},
		{0, 126, 1},
		{0, 127, 1},
		{0, 128, 1},
		{0, 255, 1},
		{0, 256, 1},
		{0, 511, 1},
		{0, 512, 1},
		{0, 1022, 1},
		{0, 1023, 1},
		{0, 4095, 1},
		{3, 101, 1},
		// Linux refuses the range 5..2 in the uinput setup, and the report did not
		// measure a negative maximum. These rows are choices of gvx: 1 slot.
		{5, 2, 1},
		{0, -1, 1},
		{-5, -1, 1},
		{math.MinInt32, 99, 100},
		{0, math.MaxInt32, 1},
		{-9, 0, 1},
	}
	for _, r := range runs {
		_, c := newMTDevice(t, slotCaps(r.minimum, r.maximum))
		got := mtValues(t, c, 0x39, 3620)
		if !slices.Equal(got, repeat(-1, r.slots)) {
			t.Errorf("range %d..%d: values of 0x39 = %d values, want %d values of -1", r.minimum, r.maximum, len(got), r.slots)
		}
		if v, lo, hi := axisInfo(t, c, 0x2f); v != 0 || lo != 0 || hi != int32(r.slots-1) {
			t.Errorf("range %d..%d: axis info of 0x2f = %d, %d, %d; want 0, 0, %d", r.minimum, r.maximum, v, lo, hi, r.slots-1)
		}
	}
}

// TestProtocolBSlotCountFollowsTheSlotAxis verifies the slot count for each range of the slot axis.
func TestProtocolBSlotCountFollowsTheSlotAxis(t *testing.T) {
	for _, tc := range []struct {
		minimum, maximum int32
		slots            int
	}{
		{0, 9, 10}, {0, 99, 100}, {0, 100, 1}, {5, 2, 1}, {-1, 3, 4},
	} {
		_, c := newMTDevice(t, slotCaps(tc.minimum, tc.maximum))
		if got := len(mtValues(t, c, 0x39, 4+4*200)); got != tc.slots {
			t.Errorf("range %d..%d gives %d slots through EVIOCGMTSLOTS, want %d", tc.minimum, tc.maximum, got, tc.slots)
		}
		if _, lo, hi := axisInfo(t, c, 0x2f); lo != 0 || hi != int32(tc.slots-1) {
			t.Errorf("range %d..%d gives the range %d..%d through EVIOCGABS, want 0..%d", tc.minimum, tc.maximum, lo, hi, tc.slots-1)
		}
	}
}

// TestProtocolBFramesOfOtherSlotCounts replays the two frames that a Linux probe
// sent to each device: slot 3 with x 9, and slot 1 with x 9.
func TestProtocolBFramesOfOtherSlotCounts(t *testing.T) {
	for _, r := range []slotRun{{2, 5, 6}, {-1, 3, 4}, {0, 99, 100}, {0, 100, 1}, {5, 2, 1}, {0, 1023, 1}} {
		d, c := newMTDevice(t, slotCaps(r.minimum, r.maximum))
		var first, second []Event
		if r.slots > 1 {
			first = []Event{abs(0x2f, 3), abs(0x35, 9), syn()}
			second = []Event{abs(0x2f, 1), abs(0x35, 9), syn()}
		} else {
			// Slot 3 is out of range, so the value goes to slot 0. Slot 1 is out of range too.
			first = []Event{abs(0x35, 9), syn()}
		}
		for i, want := range [][]Event{first, second} {
			d.Inject([]Event{abs(0x2f, [2]int32{3, 1}[i]), abs(0x35, 9), syn()}, fixedClock(1, 1))
			if got := events(drain(t, c)); !equalEvents(got, want) {
				t.Errorf("range %d..%d, frame %d:\n got %+v\nwant %+v", r.minimum, r.maximum, i, got, want)
			}
		}
	}
}

func TestEviocgmtslotsMatchesLinux(t *testing.T) {
	d, c := newMTDevice(t, touchCaps())
	call := func(name string, cmd uint32, in []byte, wantErr error) {
		t.Helper()
		out, ret, err := c.Ioctl(cmd, 0, in)
		if err != wantErr || ret != 0 || (wantErr != nil && len(out) != 0) {
			t.Errorf("%s: Ioctl(%#x) = % x, %d, %v; want %v with the result 0 and no data on an error", name, cmd, out, ret, err, wantErr)
		}
	}

	t.Run("codes", func(t *testing.T) {
		for _, tc := range []struct {
			code uint32
			want []int32
		}{
			{0x39, repeat(-1, 10)},
			{0x35, repeat(0, 10)},
			{0x30, repeat(0, 10)},
			// The axis 0x3a has no bit, and so the values are zeros.
			{0x3a, repeat(0, 10)},
			{0x3d, repeat(0, 10)},
		} {
			if got := mtValues(t, c, tc.code, 44); !slices.Equal(got, tc.want) {
				t.Errorf("code %#x: values = %v, want %v", tc.code, got, tc.want)
			}
		}
		for _, code := range []uint32{0x00, 0x2e, 0x2f, 0x3e, 0x40, 0xffff, 0x01000039, 0x80000039} {
			call("code", mtSlotsCmd(44), mtCode(code), linuxerr.EINVAL)
		}
	})

	t.Run("sizes", func(t *testing.T) {
		for _, tc := range []struct{ size, values int }{
			{0, 0},
			{1, 0},
			{2, 0},
			{3, 0},
			{4, 0},
			{5, 0},
			{6, 0},
			{7, 0},
			{8, 1},
			{11, 1},
			{12, 2},
			{44, 10},
			{48, 10},
			{52, 10},
			{3620, 10},
			{0x3fff, 10},
		} {
			got := mtValues(t, c, 0x39, tc.size)
			if !slices.Equal(got, repeat(-1, tc.values)) {
				t.Errorf("size %d: %d values, want %d values of -1", tc.size, len(got), tc.values)
			}
		}
	})

	t.Run("argument of the call", func(t *testing.T) {
		// The call reads the 4 bytes of the code. Any other length is a fault of the caller.
		for _, in := range [][]byte{nil, {}, {0x39}, {0x39, 0, 0}, {0x39, 0, 0, 0, 0}, {0x39, 0, 0, 0, 0, 0, 0, 0}} {
			call("length of in", mtSlotsCmd(44), in, linuxerr.EINVAL)
		}
		// The number 0x0a needs the read direction.
		call("write direction", 1<<30|44<<16|0x45<<8|0x0a, mtCode(0x39), linuxerr.EINVAL)
		call("no direction", 44<<16|0x45<<8|0x0a, mtCode(0x39), linuxerr.EINVAL)
		call("type F", 2<<30|44<<16|0x46<<8|0x0a, mtCode(0x39), linuxerr.EINVAL)
	})

	t.Run("values follow the events", func(t *testing.T) {
		d.Inject([]Event{
			abs(0x2f, 0), abs(0x35, 11), abs(0x39, 5),
			abs(0x2f, 9), abs(0x35, 22), abs(0x39, 6),
			syn(),
		}, fixedClock(1, 1))
		if got, want := mtValues(t, c, 0x35, 44), []int32{11, 0, 0, 0, 0, 0, 0, 0, 0, 22}; !slices.Equal(got, want) {
			t.Errorf("values of 0x35 = %v, want %v", got, want)
		}
		if got, want := mtValues(t, c, 0x39, 44), []int32{5, -1, -1, -1, -1, -1, -1, -1, -1, 6}; !slices.Equal(got, want) {
			t.Errorf("values of 0x39 = %v, want %v", got, want)
		}
		// A buffer of 4 slots gives the first 4 values.
		if got, want := mtValues(t, c, 0x35, 20), []int32{11, 0, 0, 0}; !slices.Equal(got, want) {
			t.Errorf("values of 0x35 with size 20 = %v, want %v", got, want)
		}
	})
}

func TestEviocgmtslotsWithoutSlots(t *testing.T) {
	for _, tc := range []struct {
		name string
		caps Caps
	}{
		{"the device of uinputd", uinputdCaps()},
		{"axes 0x35 and 0x39 without the slot axis", Caps{Name: "no slot", Types: bitmap(3), Abs: bitmap(0x35, 0x39)}},
	} {
		_, c := newMTDevice(t, tc.caps)
		for _, code := range []uint32{0x30, 0x35, 0x39, 0x3d} {
			out, ret, err := c.Ioctl(mtSlotsCmd(44), 0, mtCode(code))
			if err != linuxerr.EINVAL || ret != 0 || len(out) != 0 {
				t.Errorf("%s: code %#x = % x, %d, %v; want EINVAL", tc.name, code, out, ret, err)
			}
		}
	}
}

// TestEviocgmtslotsOfAxisWithoutBit follows the second device of a Linux probe.
// It has the slot axis 0..9 and the axis 0x35, but no bit for 0x39. A code of the
// range gives the stored values, so 0x39 gives -1 for each slot.
func TestEviocgmtslotsOfAxisWithoutBit(t *testing.T) {
	d, c := newMTDevice(t, Caps{
		Name: "probe b6 b", Types: bitmap(3), Abs: bitmap(0x2f, 0x35),
		AbsInfo: map[uint16]AbsInfo{0x2f: {Maximum: 9}, 0x35: {Maximum: 100}},
	})
	if got := mtValues(t, c, 0x39, 44); !slices.Equal(got, repeat(-1, 10)) {
		t.Errorf("values of 0x39 without its bit = %v, want ten times -1", got)
	}
	if got := mtValues(t, c, 0x35, 44); !slices.Equal(got, repeat(0, 10)) {
		t.Errorf("values of 0x35 = %v, want ten zeros", got)
	}
	// An event of an axis without its bit drops, so the stored value stays.
	d.Inject([]Event{abs(0x39, 5), syn()}, fixedClock(1, 1))
	if got := events(drain(t, c)); len(got) != 0 {
		t.Errorf("an event of 0x39 without its bit passed: %+v", got)
	}
	if got := mtValues(t, c, 0x39, 44); !slices.Equal(got, repeat(-1, 10)) {
		t.Errorf("values of 0x39 after an event without its bit = %v, want ten times -1", got)
	}
}

// TestProtocolBSlotEventStaysBehindOtherEvents replays the frames u to x of a
// Linux probe. The device has ABS_X, ABS_Y, the slot axis 0..9, the axes 0x35 and
// 0x39, and BTN_TOUCH. The slot event comes before an event of a slot axis only.
// It never comes before ABS_X or a key.
func TestProtocolBSlotEventStaysBehindOtherEvents(t *testing.T) {
	d, c := newMTDevice(t, Caps{
		Name: "probe b6 a", Types: bitmap(1, 3), Keys: bitmap(0x14a),
		Abs: bitmap(0, 1, 0x2f, 0x35, 0x39),
		AbsInfo: map[uint16]AbsInfo{
			0: {Maximum: 32767}, 1: {Maximum: 32767}, 0x2f: {Maximum: 9},
			0x35: {Maximum: 32767}, 0x39: {Maximum: 65535},
		},
	})
	send := func(name string, in []Event, want ...Event) {
		t.Helper()
		d.Inject(in, fixedClock(1, 1))
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("frame %s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	send("u slot3 absx5",
		[]Event{abs(0x2f, 3), abs(0, 5), syn()},
		abs(0, 5), syn())
	if v, _, _ := axisInfo(t, c, 0x2f); v != 0 {
		t.Errorf("after u: axis info value of 0x2f = %d, want 0", v)
	}
	send("v mtx9",
		[]Event{abs(0x35, 9), syn()},
		abs(0x2f, 3), abs(0x35, 9), syn())
	send("w slot4 key",
		[]Event{abs(0x2f, 4), key(0x14a, 1), syn()},
		key(0x14a, 1), syn())
	send("x mtx9 in slot4",
		[]Event{abs(0x35, 9), syn()},
		abs(0x2f, 4), abs(0x35, 9), syn())
	// ABS_Y follows the same rule as ABS_X. Linux measured only ABS_X, so this
	// frame is a choice of gvx.
	send("slot5 absy7",
		[]Event{abs(0x2f, 5), abs(1, 7), syn()},
		abs(1, 7), syn())
}

func TestProtocolBWithoutSlots(t *testing.T) {
	caps := Caps{
		Name: "no slot axis", Types: bitmap(3), Abs: bitmap(0x2e, 0x30, 0x35, 0x39, 0x3d, 0x3e),
		AbsInfo: map[uint16]AbsInfo{0x39: {Maximum: 65535}},
	}
	d, c := newMTDevice(t, caps)
	send := func(name string, in []Event, want ...Event) {
		t.Helper()
		d.Inject(in, fixedClock(1, 1))
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	send("the tracking ID 5 two times",
		[]Event{abs(0x39, 5), abs(0x39, 5), syn()},
		abs(0x39, 5), abs(0x39, 5), syn())
	send("the tracking ID 5 again in the next write",
		[]Event{abs(0x39, 5), syn()},
		abs(0x39, 5), syn())
	send("the axis 0x30 value two times",
		[]Event{abs(0x30, 7), abs(0x30, 7), syn()},
		abs(0x30, 7), abs(0x30, 7), syn())
	send("the first and the last axis of the range",
		[]Event{abs(0x30, 1), abs(0x3d, 0), abs(0x3d, 0), syn()},
		abs(0x30, 1), abs(0x3d, 0), abs(0x3d, 0), syn())
	// The passed value is the axis value of the device.
	if v, _, _ := axisInfo(t, c, 0x39); v != 5 {
		t.Errorf("axis info value of 0x39 = %d, want 5", v)
	}
	if v, _, _ := axisInfo(t, c, 0x30); v != 1 {
		t.Errorf("axis info value of 0x30 = %d, want 1", v)
	}
	// The axes next to the range keep the plain filter: the value of the axis drops.
	send("the axes 0x2e and 0x3e",
		[]Event{abs(0x2e, 4), abs(0x2e, 4), abs(0x3e, 4), abs(0x3e, 4), syn()},
		abs(0x2e, 4), abs(0x3e, 4), syn())
	// The slot axis has no bit, so an event of it gives nothing.
	send("the slot axis without its bit",
		[]Event{abs(0x2f, 1), syn()})
}

// TestProtocolBSlotSelection tests the slot events with values in and out of the range.
func TestProtocolBSlotSelection(t *testing.T) {
	d, c := newMTDevice(t, touchCaps())
	send := func(name string, in []Event, want ...Event) {
		t.Helper()
		d.Inject(in, fixedClock(1, 1))
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	send("the last slot of the range",
		[]Event{abs(0x2f, 9), abs(0x35, 5), syn()},
		abs(0x2f, 9), abs(0x35, 5), syn())
	for _, v := range []int32{10, -1, math.MinInt32, math.MaxInt32, 100} {
		send("a slot event out of the range keeps the slot 9",
			[]Event{abs(0x2f, v), abs(0x35, 6+v&1), syn()},
			abs(0x35, 6+v&1), syn())
	}
	send("slot 0 after slot 9 gives the slot event first",
		[]Event{abs(0x2f, 0), abs(0x35, 1), syn()},
		abs(0x2f, 0), abs(0x35, 1), syn())
	// A slot event alone does not pass, and a later slot event with the same slot passes nothing.
	send("a slot event alone", []Event{abs(0x2f, 4), syn()})
	send("a slot event with the same value", []Event{abs(0x2f, 4), abs(0x2f, 4), syn()})
	// An event of a slot axis in the slot that is current but not sent adds the slot event.
	send("the tracking ID of slot 4",
		[]Event{abs(0x39, 3), syn()},
		abs(0x2f, 4), abs(0x39, 3), syn())
	if v, _, _ := axisInfo(t, c, 0x2f); v != 4 {
		t.Errorf("axis info value of 0x2f = %d, want 4", v)
	}
	// An event that drops does not send the slot.
	send("an equal value in another slot",
		[]Event{abs(0x2f, 5), abs(0x39, -1), syn()})
	if v, _, _ := axisInfo(t, c, 0x2f); v != 4 {
		t.Errorf("axis info value of 0x2f = %d, want 4 after a frame that passed nothing", v)
	}
}

// TestProtocolBClientsGetTheSameEvents tests that the slot event that the filter
// adds reaches each client in the same place.
func TestProtocolBClientsGetTheSameEvents(t *testing.T) {
	d, c1 := newMTDevice(t, touchCaps())
	c2 := openClient(t, d, nil)
	d.Inject([]Event{abs(0x2f, 3), abs(0x39, 8), abs(0x35, 1), syn()}, fixedClock(1, 1))
	want := []Event{abs(0x2f, 3), abs(0x39, 8), abs(0x35, 1), syn()}
	for i, c := range []*Client{c1, c2} {
		if got := events(drain(t, c)); !equalEvents(got, want) {
			t.Errorf("client %d:\n got %+v\nwant %+v", i+1, got, want)
		}
	}
}

// TestProtocolBNeverPanics gives the device events and calls with extreme numbers.
func TestProtocolBNeverPanics(t *testing.T) {
	values := []int32{0, 1, -1, 9, 10, 99, 100, 101, math.MaxInt32, math.MinInt32}
	for _, caps := range []Caps{touchCaps(), slotCaps(0, math.MaxInt32), slotCaps(math.MaxInt32, math.MinInt32), slotCaps(0, 99)} {
		d, c := newMTDevice(t, caps)
		for code := range uint16(0x50) {
			for _, v := range values {
				d.Inject([]Event{abs(code, v), abs(0x2f, v), abs(code, v), syn()}, fixedClock(1, 1))
			}
		}
		d.Inject([]Event{abs(0xffff, 1), ev(0xffff, 0x2f, 1), abs(0x2f, 1), abs(0x39, 1)}, fixedClock(1, 1))
		drain(t, c)
		sizes := []int{0, 1, 3, 4, 7, 8, 9, 400, 3620, 0x3fff}
		inputs := [][]byte{nil, {1}, mtCode(0x39), mtCode(0x2f), mtCode(0xffffffff), make([]byte, 8)}
		for _, size := range sizes {
			for _, in := range inputs {
				out, ret, err := c.Ioctl(mtSlotsCmd(size), 1<<63, in)
				if err != nil && (len(out) != 0 || ret != 0) {
					t.Fatalf("size %d: an error comes with data", size)
				}
				if len(out) > 400 || (size >= 8 && len(out) > size-4) || (size < 8 && len(out) != 0) {
					t.Fatalf("size %d: the result has %d bytes", size, len(out))
				}
			}
		}
	}
}
