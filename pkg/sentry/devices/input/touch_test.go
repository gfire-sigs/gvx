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

package input

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
)

// The tests of this file read the records of the touch screen through a client of
// its device. So the filter of the core decides which events a frame gives. The
// expected events follow the Linux results for a device with slots. A slot event
// comes only before an event of a slot axis. It comes only when the current slot
// differs from the last sent slot. The numbers are literals, so a wrong constant
// of the package fails a test.
const (
	axSlot   uint16 = 0x2f
	axX      uint16 = 0x35
	axY      uint16 = 0x36
	axID     uint16 = 0x39
	keyTouch uint16 = 0x14a
)

func absEv(code uint16, value int32) evdev.Event { return ev(typABS, code, value) }
func slotEv(slot int32) evdev.Event              { return absEv(axSlot, slot) }
func idEv(id int32) evdev.Event                  { return absEv(axID, id) }
func xEv(x int32) evdev.Event                    { return absEv(axX, x) }
func yEv(y int32) evdev.Event                    { return absEv(axY, y) }
func touchKey(v int32) evdev.Event               { return ev(typKEY, keyTouch, v) }
func synReport() evdev.Event                     { return ev(typSYN, 0, 0) }

// pt is a contact.
func pt(id uint32, x, y int32) Contact { return Contact{ID: id, X: x, Y: y} }

// evText returns a short text of events for a failure message.
func evText(es []evdev.Event) string {
	var parts []string
	for _, e := range es {
		parts = append(parts, fmt.Sprintf("%d/%#x=%d", e.Type, e.Code, e.Value))
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// drainTouch reads every queued record of c and returns the events of the records.
func drainTouch(c *evdev.Client) ([]evdev.Event, error) {
	var out []evdev.Event
	for {
		b, err := c.Read(24 * 64)
		if wouldBlock(err) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if len(b)%24 != 0 {
			return out, fmt.Errorf("a read returned %d bytes, not a multiple of 24", len(b))
		}
		for ; len(b) > 0; b = b[24:] {
			out = append(out, evdev.Event{
				Type:  binary.LittleEndian.Uint16(b[16:]),
				Code:  binary.LittleEndian.Uint16(b[18:]),
				Value: int32(binary.LittleEndian.Uint32(b[20:])),
			})
		}
	}
}

// touchRig is a touch screen in a table of its own, with one client.
type touchRig struct {
	t   *testing.T
	reg *Registry
	scr *TouchScreen
	cl  *evdev.Client
}

// newTouchRig adds a touch screen to a new table and opens one client of it. The
// clock is a fixed time.
func newTouchRig(t *testing.T) *touchRig {
	t.Helper()
	reg := Of(newVFSKey(t))
	scr, err := reg.AddTouchScreen(context.Background(), fixedClock(5, 6))
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	cl, err := scr.Handle().Device().Open(nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(cl.Close)
	return &touchRig{t: t, reg: reg, scr: scr, cl: cl}
}

// frame writes a frame and fails the test when the write fails.
func (r *touchRig) frame(contacts ...Contact) {
	r.t.Helper()
	if err := r.scr.Frame(contacts); err != nil {
		r.t.Fatalf("Frame(%+v): %v", contacts, err)
	}
}

// read returns the events that the client has queued.
func (r *touchRig) read() []evdev.Event {
	r.t.Helper()
	evs, err := drainTouch(r.cl)
	if err != nil {
		r.t.Fatalf("read: %v", err)
	}
	return evs
}

// expect reads the queued events and compares them with want.
func (r *touchRig) expect(what string, want ...evdev.Event) {
	r.t.Helper()
	if got := r.read(); !slices.Equal(got, want) {
		r.t.Errorf("%s:\n got %s\nwant %s", what, evText(got), evText(want))
	}
}

// call runs an ioctl on the client.
func (r *touchRig) call(cmd uint32, in []byte) []byte {
	r.t.Helper()
	out, _, err := r.cl.Ioctl(cmd, 0, in)
	if err != nil {
		r.t.Fatalf("ioctl %#x: %v", cmd, err)
	}
	return out
}

// slotValues returns the values of the 10 slots for the axis code, through EVIOCGMTSLOTS.
func (r *touchRig) slotValues(code uint16) []int32 {
	r.t.Helper()
	out := r.call(mtSlotsCmd(44), binary.LittleEndian.AppendUint32(nil, uint32(code)))
	if len(out) != 40 {
		r.t.Fatalf("EVIOCGMTSLOTS(%#x) gave %d bytes, want 40", code, len(out))
	}
	vals := make([]int32, 10)
	for i := range vals {
		vals[i] = int32(binary.LittleEndian.Uint32(out[4*i:]))
	}
	return vals
}

// ids returns the tracking ID of each slot.
func (r *touchRig) ids() []int32 { return r.slotValues(axID) }

// The ioctl numbers that the Caps test uses: the read direction, the type 'E', the
// call number, and the size.
func absCmd(axis uint32) uint32               { return 0x80184540 + axis }
func bitsCmd(typ, size uint32) uint32         { return 2<<30 | size<<16 | 0x45<<8 | (0x20 + typ) }
func plainCmd(nr, size uint32) uint32         { return 2<<30 | size<<16 | 0x45<<8 | nr }
func repeat(v int32, n int) []int32           { return slices.Repeat([]int32{v}, n) }
func absInfoOf(c []byte) (v []int32, ok bool) { return decodeInt32s(c, 6) }

// decodeInt32s decodes n little-endian 32-bit values from b.
func decodeInt32s(b []byte, n int) ([]int32, bool) {
	if len(b) != 4*n {
		return nil, false
	}
	out := make([]int32, n)
	for i := range out {
		out[i] = int32(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return out, true
}

func TestTouchTwoFingers(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	// The slot 0 events come without a slot event, because the current slot and
	// the last sent slot both start at 0.
	r.expect("two new contacts",
		idEv(0), xEv(100), yEv(200),
		slotEv(1), idEv(1), xEv(300), yEv(400),
		touchKey(1), synReport())
	if got, want := r.ids(), []int32{0, 1, -1, -1, -1, -1, -1, -1, -1, -1}; !slices.Equal(got, want) {
		t.Errorf("tracking IDs of the slots = %v, want %v", got, want)
	}
	if got, want := r.slotValues(axX), []int32{100, 300, 0, 0, 0, 0, 0, 0, 0, 0}; !slices.Equal(got, want) {
		t.Errorf("X of the slots = %v, want %v", got, want)
	}
	if got, want := r.slotValues(axY), []int32{200, 400, 0, 0, 0, 0, 0, 0, 0, 0}; !slices.Equal(got, want) {
		t.Errorf("Y of the slots = %v, want %v", got, want)
	}
}

func TestTouchMove(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	r.read()

	// The last sent slot is 1. A move of slot 0 needs the slot event, and the
	// unchanged contact gives nothing.
	r.frame(pt(7, 150, 200), pt(8, 300, 400))
	r.expect("move of the contact in slot 0", slotEv(0), xEv(150), synReport())

	// The last sent slot is 0 now.
	r.frame(pt(7, 150, 200), pt(8, 300, 450))
	r.expect("move of the contact in slot 1", slotEv(1), yEv(450), synReport())

	// The last sent slot is 1 again, so a second move of slot 1 needs no slot event.
	r.frame(pt(7, 150, 200), pt(8, 300, 460))
	r.expect("second move of the contact in slot 1", yEv(460), synReport())

	// A frame that changes nothing gives no record, also no SYN_REPORT.
	r.frame(pt(7, 150, 200), pt(8, 300, 460))
	r.expect("frame without a change")

	// The contact in slot 0 moves on both axes. The key stays down: no key event.
	r.frame(pt(7, 160, 210), pt(8, 300, 460))
	r.expect("move on both axes", slotEv(0), xEv(160), yEv(210), synReport())

	// The order of the contacts in the frame does not change the slots.
	r.frame(pt(8, 300, 460), pt(7, 160, 210))
	r.expect("same frame in another order")
}

func TestTouchLift(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	r.read()

	// The contact 7 leaves. The count goes from 2 to 1, so the key stays down.
	r.frame(pt(8, 300, 400))
	r.expect("lift of the contact in slot 0", slotEv(0), idEv(-1), synReport())
	if got, want := r.ids(), []int32{-1, 1, -1, -1, -1, -1, -1, -1, -1, -1}; !slices.Equal(got, want) {
		t.Errorf("tracking IDs after the first lift = %v, want %v", got, want)
	}

	// An empty frame lifts the rest and releases the key.
	r.frame()
	r.expect("empty frame", slotEv(1), idEv(-1), touchKey(0), synReport())
	if got, want := r.ids(), repeat(-1, 10); !slices.Equal(got, want) {
		t.Errorf("tracking IDs after the empty frame = %v, want %v", got, want)
	}

	// A second empty frame has nothing to lift and no key to release.
	r.frame()
	r.expect("second empty frame")
}

func TestTouchSlotReuse(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	r.frame(pt(8, 300, 400))
	r.read()

	// The slot 0 is free. The new contact takes it and the next tracking ID, 2.
	r.frame(pt(8, 300, 400), pt(9, 500, 600))
	r.expect("new contact in the free slot 0", idEv(2), xEv(500), yEv(600), synReport())
	if got, want := r.ids(), []int32{2, 1, -1, -1, -1, -1, -1, -1, -1, -1}; !slices.Equal(got, want) {
		t.Errorf("tracking IDs = %v, want %v", got, want)
	}
}

// TestTouchReusedSlotKeepsPosition verifies a Linux result: a slot keeps its
// position after a lift, and the filter drops an event of a slot axis with the
// value that the slot holds. So a new contact at the old position of its slot
// gives no position event for that axis.
func TestTouchReusedSlotKeepsPosition(t *testing.T) {
	t.Run("same position", func(t *testing.T) {
		r := newTouchRig(t)
		r.frame(pt(1, 100, 200))
		r.expect("first contact", idEv(0), xEv(100), yEv(200), touchKey(1), synReport())
		r.frame()
		r.expect("lift", idEv(-1), touchKey(0), synReport())
		r.frame(pt(2, 100, 200))
		r.expect("new contact at the old position", idEv(1), touchKey(1), synReport())
	})
	t.Run("same X", func(t *testing.T) {
		r := newTouchRig(t)
		r.frame(pt(1, 100, 200))
		r.frame()
		r.read()
		r.frame(pt(2, 100, 250))
		r.expect("new contact with the old X", idEv(1), yEv(250), touchKey(1), synReport())
	})
	t.Run("origin", func(t *testing.T) {
		// A slot starts at 0 on every axis, so a first contact at the origin has no position event.
		r := newTouchRig(t)
		r.frame(pt(1, 0, 0))
		r.expect("first contact at the origin", idEv(0), touchKey(1), synReport())
	})
}

// TestTouchFrameOrder verifies the order of the events of one frame: the lifts,
// then the kept contacts, then the new contacts. Under MT Protocol B, a slot
// lifted in the current frame is not reused until after a SYN_REPORT boundary.
func TestTouchFrameOrder(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(1, 100, 200), pt(2, 300, 400), pt(3, 500, 600))
	r.read()

	// Contact 1 leaves from slot 0, contact 2 moves in slot 1, and contact 4
	// arrives. Slot 0 was lifted in this frame, so contact 4 takes slot 3.
	r.frame(pt(2, 350, 400), pt(3, 500, 600), pt(4, 700, 800))
	r.expect("lift, move, and new contact",
		slotEv(0), idEv(-1),
		slotEv(1), xEv(350),
		slotEv(3), idEv(3), xEv(700), yEv(800),
		synReport())

	// Contact 2 leaves from slot 1. Slot 0 was freed in the previous frame, so
	// contact 5 takes slot 0 without colliding with slot 1's lift in this frame.
	r.frame(pt(4, 700, 800), pt(3, 500, 600), pt(5, 900, 1000))
	r.expect("new contact avoids same-frame lifted slot",
		slotEv(1), idEv(-1),
		slotEv(0), idEv(4), xEv(900), yEv(1000),
		synReport())
	if got, want := r.ids(), []int32{4, -1, 2, 3, -1, -1, -1, -1, -1, -1}; !slices.Equal(got, want) {
		t.Errorf("tracking IDs = %v, want %v", got, want)
	}
}

// TestTouchReplaceKeepsKey verifies that a frame that replaces the only contact
// allocates a distinct slot (MT Protocol B) and does not release BTN_TOUCH.
func TestTouchReplaceKeepsKey(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(1, 100, 200))
	r.expect("first contact", idEv(0), xEv(100), yEv(200), touchKey(1), synReport())
	r.frame(pt(2, 300, 400))
	r.expect("replacement", idEv(-1), slotEv(1), idEv(1), xEv(300), yEv(400), synReport())
}

// TestTouchFullReplacementFlushesIntermediateSynReport verifies that replacing
// contacts when all TouchSlots are occupied emits a SYN_REPORT before reusing
// any lifted slot.
func TestTouchFullReplacementFlushesIntermediateSynReport(t *testing.T) {
	r := newTouchRig(t)
	initial := make([]Contact, TouchSlots)
	for i := range TouchSlots {
		initial[i] = pt(uint32(100+i), int32(10*i+1), int32(20*i+2))
	}
	r.frame(initial...)
	r.read()

	// Replace contact in slot 0 with a new contact while slots 1..9 remain held.
	next := slices.Clone(initial)
	next[0] = pt(200, 900, 950)
	r.frame(next...)
	r.expect("10-slot replacement splits lift and reuse across SYN_REPORT",
		slotEv(0), idEv(-1),
		synReport(),
		idEv(10), xEv(900), yEv(950),
		synReport())

	// Replace 8 contacts (slots 0..7) with 5 new contacts in one frame: slots 8
	// and 9 are populated before the intermediate SYN_REPORT, so BTN_TOUCH must
	// never be released.
	r2 := newTouchRig(t)
	eight := make([]Contact, 8)
	for i := range eight {
		eight[i] = pt(uint32(10+i), int32(10*i+1), int32(20*i+2))
	}
	r2.frame(eight...)
	r2.read()
	five := make([]Contact, 5)
	for i := range five {
		five[i] = pt(uint32(50+i), int32(100+10*i), int32(200+10*i))
	}
	r2.frame(five...)
	for _, ev := range r2.read() {
		if ev.Type == evdev.EvKey && ev.Code == btnTouch {
			t.Errorf("unexpected BTN_TOUCH event %+v while new contacts remain active", ev)
		}
	}
}

func TestTouchRefusal(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	r.read()

	eleven := make([]Contact, 11)
	for i := range eleven {
		eleven[i] = pt(uint32(i+1), 10, 20)
	}
	bad := []struct {
		name     string
		contacts []Contact
	}{
		{"11 contacts", eleven},
		{"a repeated ID", []Contact{pt(7, 100, 200), pt(7, 101, 201)}},
		{"a repeated ID of a new contact", []Contact{pt(9, 1, 1), pt(9, 2, 2)}},
		{"X -1", []Contact{pt(9, -1, 5)}},
		{"X 32768", []Contact{pt(9, 32768, 5)}},
		{"Y -1", []Contact{pt(9, 5, -1)}},
		{"Y 32768", []Contact{pt(9, 5, 32768)}},
		{"X below zero after a valid contact", []Contact{pt(7, 150, 200), pt(8, -1, 0)}},
		{"a large coordinate", []Contact{pt(9, 1<<30, 5)}},
		{"a small coordinate", []Contact{pt(9, -1<<31, 5)}},
	}
	for _, tc := range bad {
		if err := r.scr.Frame(tc.contacts); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("%s: Frame = %v, want EINVAL", tc.name, err)
		}
		if got := r.read(); len(got) != 0 {
			t.Errorf("%s: the client read %s, want nothing", tc.name, evText(got))
		}
	}

	// The state stayed: the same contacts give no event, and the next new contact
	// gets the slot 2 and the tracking ID 2.
	r.frame(pt(7, 100, 200), pt(8, 300, 400))
	r.expect("same contacts after the refusals")
	r.frame(pt(7, 100, 200), pt(8, 300, 400), pt(9, 10, 20))
	r.expect("third contact after the refusals", slotEv(2), idEv(2), xEv(10), yEv(20), synReport())
}

func TestTouchLimitsAccepted(t *testing.T) {
	t.Run("ten contacts fill the ten slots", func(t *testing.T) {
		r := newTouchRig(t)
		var contacts []Contact
		var want []evdev.Event
		for i := range 10 {
			x, y := int32(10*i+1), int32(20*i+2)
			contacts = append(contacts, pt(uint32(100+i), x, y))
			if i > 0 {
				want = append(want, slotEv(int32(i)))
			}
			want = append(want, idEv(int32(i)), xEv(x), yEv(y))
		}
		want = append(want, touchKey(1), synReport())
		r.frame(contacts...)
		r.expect("ten contacts", want...)
		if got, want := r.ids(), []int32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(got, want) {
			t.Errorf("tracking IDs = %v, want %v", got, want)
		}
	})

	t.Run("the largest coordinates and IDs", func(t *testing.T) {
		r := newTouchRig(t)
		r.frame(pt(0xffffffff, 32767, 32767), pt(0, 1, 1))
		r.expect("extreme values",
			idEv(0), xEv(32767), yEv(32767),
			slotEv(1), idEv(1), xEv(1), yEv(1),
			touchKey(1), synReport())
	})
}

func TestTouchTrackingIDWraps(t *testing.T) {
	reg := Of(newVFSKey(t))
	scr, err := reg.AddTouchScreen(context.Background(), fixedClock(1, 1))
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	// The contacts 0 to 65534 take the tracking IDs 0 to 65534. No client is open,
	// so no queue fills.
	for i := range 65535 {
		if err := scr.Frame([]Contact{pt(1, 1, 1)}); err != nil {
			t.Fatalf("down %d: %v", i, err)
		}
		if err := scr.Frame(nil); err != nil {
			t.Fatalf("up %d: %v", i, err)
		}
	}
	cl, err := scr.Handle().Device().Open(nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer cl.Close()
	r := &touchRig{t: t, reg: reg, scr: scr, cl: cl}

	r.frame(pt(1, 10, 20))
	r.expect("contact 65535", idEv(65535), xEv(10), yEv(20), touchKey(1), synReport())
	r.frame()
	r.read()
	r.frame(pt(1, 30, 40))
	r.expect("contact after 65535", idEv(0), xEv(30), yEv(40), touchKey(1), synReport())
	r.frame()
	r.read()
	r.frame(pt(1, 50, 60))
	r.expect("contact after the wrap", idEv(1), xEv(50), yEv(60), touchKey(1), synReport())
}

// TestTouchTrackingIDSkipsHeldIDs holds contacts down while a second contact goes
// down and up until the tracking IDs wrap. The next ID is then the ID of a held
// contact. A new contact must skip each ID that a held contact uses.
func TestTouchTrackingIDSkipsHeldIDs(t *testing.T) {
	// The count of held contacts 9 needs the longest skip: 9 held IDs in a row.
	for _, held := range []int{1, 3, 9} {
		t.Run(fmt.Sprintf("%d held", held), func(t *testing.T) {
			reg := Of(newVFSKey(t))
			scr, err := reg.AddTouchScreen(context.Background(), fixedClock(1, 1))
			if err != nil {
				t.Fatalf("AddTouchScreen: %v", err)
			}
			// The held contacts take the tracking IDs 0 to held-1.
			holding := make([]Contact, held)
			for i := range holding {
				holding[i] = pt(uint32(100+i), int32(10+i), int32(20+i))
			}
			if err := scr.Frame(holding); err != nil {
				t.Fatalf("Frame of the held contacts: %v", err)
			}
			// The second contact takes the tracking IDs held to 65535. No client is
			// open, so no queue fills.
			with := slices.Concat(holding, []Contact{pt(1, 5, 6)})
			for i := held; i <= 65535; i++ {
				if err := scr.Frame(with); err != nil {
					t.Fatalf("down %d: %v", i, err)
				}
				if err := scr.Frame(holding); err != nil {
					t.Fatalf("up %d: %v", i, err)
				}
			}
			cl, err := scr.Handle().Device().Open(nil)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer cl.Close()
			r := &touchRig{t: t, reg: reg, scr: scr, cl: cl}

			// The counter is at 0 now. The IDs 0 to held-1 are held, so the next ID is held.
			with[held] = pt(1, 7, 8)
			r.frame(with...)
			r.expect("new contact after the wrap", idEv(int32(held)), xEv(7), yEv(8), synReport())
			want := make([]int32, TouchSlots)
			for i := range want {
				want[i] = -1
				if i <= held {
					want[i] = int32(i)
				}
			}
			if got := r.ids(); !slices.Equal(got, want) {
				t.Errorf("tracking IDs of the slots = %v, want %v", got, want)
			}
		})
	}
}

func TestTouchCaps(t *testing.T) {
	r := newTouchRig(t)

	// Before the first frame, every slot has the tracking ID -1 and the other axes 0.
	if got, want := r.ids(), repeat(-1, 10); !slices.Equal(got, want) {
		t.Errorf("EVIOCGMTSLOTS(0x39) = %v, want ten -1 values", got)
	}
	if got, want := r.slotValues(axX), repeat(0, 10); !slices.Equal(got, want) {
		t.Errorf("EVIOCGMTSLOTS(0x35) = %v, want ten zeros", got)
	}

	// The expected bit maps are written out byte by byte, as a guest reads them.
	pad := func(n int, set map[int]byte) []byte {
		b := make([]byte, n)
		for i, v := range set {
			b[i] = v
		}
		return b
	}
	byteRows := []struct {
		name string
		cmd  uint32
		want []byte
	}{
		{"EVIOCGPROP", plainCmd(0x09, 8), pad(8, map[int]byte{0: 0x02})},
		{"EVIOCGID", plainCmd(0x02, 8), []byte{6, 0, 0, 0, 0, 0, 1, 0}},
		{"EVIOCGNAME", plainCmd(0x06, 80), append([]byte("gvx touchscreen"), 0)},
		{"event types", bitsCmd(0, 4), []byte{0x0b, 0, 0, 0}},
		{"keys", bitsCmd(1, 96), pad(96, map[int]byte{41: 0x04})},
		{"relative axes", bitsCmd(2, 8), pad(8, nil)},
		{"absolute axes", bitsCmd(3, 8), []byte{0, 0, 0, 0, 0, 0x80, 0x60, 0x02}},
	}
	for _, tc := range byteRows {
		if got := r.call(tc.cmd, nil); !slices.Equal(got, tc.want) {
			t.Errorf("%s = % x, want % x", tc.name, got, tc.want)
		}
	}

	// The info of each axis is the value, the minimum, the maximum, the fuzz, the flat, and the resolution.
	absRows := []struct {
		axis uint32
		want []int32
	}{
		{0x2f, []int32{0, 0, 9, 0, 0, 0}},
		{0x35, []int32{0, 0, 32767, 0, 0, 0}},
		{0x36, []int32{0, 0, 32767, 0, 0, 0}},
		{0x39, []int32{0, 0, 65535, 0, 0, 0}},
		{0x30, []int32{0, 0, 0, 0, 0, 0}},
	}
	for _, tc := range absRows {
		got, ok := absInfoOf(r.call(absCmd(tc.axis), nil))
		if !ok || !slices.Equal(got, tc.want) {
			t.Errorf("EVIOCGABS(%#x) = %v, want %v", tc.axis, got, tc.want)
		}
	}
}

func TestTouchTwoTables(t *testing.T) {
	a, b := newTouchRig(t), newTouchRig(t)
	if a.reg == b.reg {
		t.Fatal("two VFS objects share one table")
	}
	if got, want := names(a.scr.Handle()), "input0 event0 64"; got != want {
		t.Errorf("screen A = %q, want %q", got, want)
	}
	if got, want := names(b.scr.Handle()), "input0 event0 64"; got != want {
		t.Errorf("screen B = %q, want %q", got, want)
	}

	// Both screens start with the tracking ID 0. A frame of one reaches no client of the other.
	a.frame(pt(1, 100, 200))
	a.expect("first contact on A", idEv(0), xEv(100), yEv(200), touchKey(1), synReport())
	b.expect("client of B after a frame of A")
	b.frame(pt(1, 100, 200))
	b.expect("first contact on B", idEv(0), xEv(100), yEv(200), touchKey(1), synReport())
	a.expect("client of A after a frame of B")

	// Contacts on A use up its tracking IDs. B keeps its own count.
	a.frame()
	a.frame(pt(1, 5, 6))
	a.frame()
	a.frame(pt(1, 7, 8))
	a.read()
	b.frame()
	b.read()
	b.frame(pt(1, 9, 10))
	b.expect("second contact on B", idEv(1), xEv(9), yEv(10), touchKey(1), synReport())

	// A lift on one screen leaves the contacts of the other.
	a.frame()
	b.read()
	if got := b.ids(); got[0] != 1 {
		t.Errorf("tracking ID of the slot 0 of B after a lift on A = %d, want 1", got[0])
	}
}

func TestTouchOpened(t *testing.T) {
	reg := Of(newVFSKey(t))
	scr, err := reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	if scr.Opened() {
		t.Error("Opened() = true before an open")
	}
	first, err := scr.Handle().Device().Open(nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !scr.Opened() {
		t.Error("Opened() = false with one client")
	}
	second, err := scr.Handle().Device().Open(nil)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	first.Close()
	if !scr.Opened() {
		t.Error("Opened() = false with one client left")
	}
	second.Close()
	if scr.Opened() {
		t.Error("Opened() = true after the close of every client")
	}
}

// TestTouchNotifyRunsWithoutDeviceLock opens a client whose notify function asks
// the screen and the device. A frame that holds a lock of the device while it
// calls notify would deadlock.
func TestTouchNotifyRunsWithoutDeviceLock(t *testing.T) {
	reg := Of(newVFSKey(t))
	scr, err := reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	var calls int
	cl, err := scr.Handle().Device().Open(func() {
		calls++
		if !scr.Opened() {
			t.Error("Opened() = false inside notify")
		}
		scr.Handle().Device().Inject(nil, nil)
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer cl.Close()
	within(t, "Frame", func() {
		if err := scr.Frame([]Contact{pt(1, 5, 6)}); err != nil {
			t.Errorf("Frame: %v", err)
		}
	})
	if calls != 1 {
		t.Errorf("notify ran %d times for one frame, want 1", calls)
	}
}

// touchUevents returns the fields of the two kernel events of the touch screen
// for the action. The screen is the first device of its table. The values are
// written out, so a wrong text of the package fails a test.
func touchUevents(action string) (input, event []string) {
	input = []string{
		action + "@/devices/virtual/input/input0",
		"ACTION=" + action,
		"DEVPATH=/devices/virtual/input/input0",
		"SUBSYSTEM=input",
		"PRODUCT=6/0/0/1",
		`NAME="gvx touchscreen"`,
		"PROP=2",
		"EV=b",
		"KEY=400 0 0 0 0 0",
		"ABS=260800000000000",
	}
	event = []string{
		action + "@/devices/virtual/input/input0/event0",
		"ACTION=" + action,
		"DEVPATH=/devices/virtual/input/input0/event0",
		"SUBSYSTEM=input",
		"MAJOR=13",
		"MINOR=64",
		"DEVNAME=input/event0",
	}
	return input, event
}

func TestTouchAddSendsUevents(t *testing.T) {
	reg := Of(newVFSKey(t))
	var log ueventLog
	reg.SetEventSender(log.send)
	scr, err := reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	input, event := touchUevents("add")
	got := log.all()
	if len(got) != 2 || !slices.Equal(got[0], input) || !slices.Equal(got[1], event) {
		t.Errorf("uevents of AddTouchScreen:\n got %q\nwant %q and %q", got, input, event)
	}
	if infos := reg.Devices(); len(infos) != 1 || infos[0].Caps.Name != "gvx touchscreen" {
		t.Errorf("table after AddTouchScreen = %+v, want the one touch screen", infos)
	}
	if scr.Handle().InputName() != "input0" {
		t.Errorf("InputName = %q, want input0", scr.Handle().InputName())
	}
}

// TestTouchRemove verifies the removal: the remove events leave in the order of
// the destroy call of /dev/uinput, the event file first. The device still holds
// its event number while they leave. A second call sends nothing.
func TestTouchRemove(t *testing.T) {
	reg := Of(newVFSKey(t))
	var log ueventLog
	// The sender reads the table while it sends a remove event. The table must
	// still list the device then, and it must mark it as removing.
	var listed []DeviceInfo
	reg.SetEventSender(func(ctx context.Context, fields []string) func(context.Context) {
		if slices.Contains(fields, "ACTION=remove") && listed == nil {
			listed = reg.Devices()
		}
		return log.send(ctx, fields)
	})
	scr, err := reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen: %v", err)
	}
	cl, err := scr.Handle().Device().Open(nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer cl.Close()
	if !scr.Opened() {
		t.Fatal("Opened() = false with an open client")
	}

	scr.Remove(context.Background())
	addInput, addEvent := touchUevents("add")
	removeInput, removeEvent := touchUevents("remove")
	want := [][]string{addInput, addEvent, removeEvent, removeInput}
	verifyUevents(t, log.all(), want)
	if len(listed) != 1 || !listed[0].Removing {
		t.Errorf("table while the remove events leave = %+v, want the device with Removing set", listed)
	}
	if scr.Opened() {
		t.Error("Opened() = true after Remove, with a client still open")
	}
	if err := scr.Frame([]Contact{pt(1, 5, 6)}); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("Frame after Remove = %v, want ENODEV", err)
	}
	if _, err := cl.Read(24); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("Read after Remove = %v, want ENODEV", err)
	}

	// A second call changes nothing, and the number is free again.
	scr.Remove(context.Background())
	if n := len(log.all()); n != len(want) {
		t.Errorf("a second Remove brought the events to %d, want %d", n, len(want))
	}
	if devs := reg.Devices(); len(devs) != 0 {
		t.Errorf("table after Remove = %+v, want no device", devs)
	}
	again, err := reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen after Remove: %v", err)
	}
	if got, want := names(again.Handle()), "input1 event0 64"; got != want {
		t.Errorf("screen after Remove = %q, want %q", got, want)
	}
}

// verifyUevents verifies that the table sent the events of want, in this order.
func verifyUevents(t *testing.T, got, want [][]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("the table sent %d events, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("event %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}

func TestTouchAddFailsWhenTableFull(t *testing.T) {
	reg := Of(newVFSKey(t))
	var log ueventLog
	reg.SetEventSender(log.send)
	var handles []*Handle
	for range MaxDevices {
		handles = append(handles, mustAdd(t, reg, oneKeyCaps()))
	}
	scr, err := reg.AddTouchScreen(context.Background(), nil)
	if !linuxerr.Equals(linuxerr.ENOSPC, err) || scr != nil {
		t.Fatalf("AddTouchScreen in a full table = %v, %v; want nil and ENOSPC", scr, err)
	}
	if got := log.all(); len(got) != 0 {
		t.Errorf("a failed AddTouchScreen sent %d uevents, want none", len(got))
	}
	handles[3].Remove()
	scr, err = reg.AddTouchScreen(context.Background(), nil)
	if err != nil {
		t.Fatalf("AddTouchScreen after a removal: %v", err)
	}
	if got, want := names(scr.Handle()), "input32 event3 67"; got != want {
		t.Errorf("screen after a removal = %q, want %q", got, want)
	}
}

func TestTouchFrameAfterRemove(t *testing.T) {
	r := newTouchRig(t)
	r.frame(pt(1, 10, 20))
	r.read()
	if !r.scr.Opened() {
		t.Fatal("Opened() = false with an open client")
	}
	r.scr.Handle().Remove()
	// The device is gone. A frame gives ENODEV before it looks at the contacts.
	eleven := make([]Contact, 11)
	for _, contacts := range [][]Contact{{pt(1, 11, 21)}, nil, {pt(1, -1, 0)}, eleven} {
		if err := r.scr.Frame(contacts); !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Errorf("Frame(%d contacts) after Remove = %v, want ENODEV", len(contacts), err)
		}
	}
	if _, err := r.cl.Read(24); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("Read after Remove = %v, want ENODEV", err)
	}
	// The client is still open, but the device is gone.
	if r.scr.Opened() {
		t.Error("Opened() = true after the removal of the device")
	}
}

// syncProblem compares the contacts of the screen with the state of the device.
// It returns the first difference as text, or an empty string. The caller must
// have no frame in progress.
func (r *touchRig) syncProblem() string {
	r.scr.mu.Lock()
	st := r.scr.state
	r.scr.mu.Unlock()
	ids := r.ids()
	down := 0
	for slot, held := range st.slots {
		if held.used {
			down++
		}
		if held.used != (ids[slot] >= 0) {
			return fmt.Sprintf("slot %d: the screen has a contact = %v, the device has tracking ID %d", slot, held.used, ids[slot])
		}
	}
	if st.count != down {
		return fmt.Sprintf("the screen counts %d contacts and holds %d", st.count, down)
	}
	keys := r.call(0x80604518, nil)
	if len(keys) != 96 {
		return fmt.Sprintf("the key state has %d bytes, want 96", len(keys))
	}
	if keyDown := keys[keyTouch/8]&(1<<(keyTouch%8)) != 0; keyDown != (down > 0) {
		return fmt.Sprintf("BTN_TOUCH is down = %v with %d contacts", keyDown, down)
	}
	return ""
}

// TestTouchConcurrentFramesKeepStateInSync writes bursts of frames from 8
// goroutines while a reader drains the client. The frames lift and add each
// other's contacts. After each burst, the contacts of the screen must be the
// contacts that reached the device. Suppose a frame left the lock of the screen
// before its events reached the device. Another frame could then swap with it,
// and the screen and the device would disagree.
func TestTouchConcurrentFramesKeepStateInSync(t *testing.T) {
	r := newTouchRig(t)
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := drainTouch(r.cl); err != nil {
				t.Errorf("reader: %v", err)
				return
			}
			runtime.Gosched()
		}
	}()
	defer func() {
		close(stop)
		<-readerDone
	}()

	const workers, rounds, burst = 8, 300, 4
	within(t, "concurrent frames", func() {
		for round := range rounds {
			var wg sync.WaitGroup
			for g := range workers {
				wg.Go(func() {
					for i := range burst {
						contacts := make([]Contact, (round+g+i)%3)
						for j := range contacts {
							contacts[j] = pt(uint32(10*g+j), int32(round+i+j+1), int32(5*g+j+1))
						}
						if err := r.scr.Frame(contacts); err != nil {
							t.Errorf("Frame: %v", err)
							return
						}
					}
				})
			}
			wg.Wait()
			if msg := r.syncProblem(); msg != "" {
				t.Errorf("round %d: %s", round, msg)
				return
			}
		}
	})
}
