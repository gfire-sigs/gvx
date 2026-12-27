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
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sync"
)

// The touch screen of an Android sandbox.
const (
	// TouchName is the name of the touch screen device.
	TouchName = "gvx touchscreen"
	// TouchSlots is the number of slots of protocol B, so the number of contacts.
	TouchSlots = 10
	// TouchMax is the maximum of each position axis.
	TouchMax = 32767
	// TouchIDMax is the maximum of the tracking ID axis.
	TouchIDMax = 65535
)

// The numbers of the description of the touch screen.
const (
	// touchBustype is the bus type of a virtual device.
	touchBustype = 0x06
	// touchVersion is the version in the IDs of the device.
	touchVersion = 1
	// btnTouch is the key that is down while any contact is down.
	btnTouch uint16 = 0x14a
	// propDirect is the property bit of a screen that the finger touches directly.
	propDirect = 1
	// absMTPositionX and absMTPositionY are the position axes of one contact.
	absMTPositionX uint16 = 0x35
	absMTPositionY uint16 = 0x36
)

// Contact is one finger of a frame. ID names the finger for the caller. X and Y
// are from 0 to TouchMax.
type Contact struct {
	ID   uint32
	X, Y int32
}

// TouchCaps returns the description of the touch screen. The screen uses
// protocol B with TouchSlots slots. It has two position axes, a tracking ID axis,
// the key BTN_TOUCH, and the property INPUT_PROP_DIRECT. The bit map of the types
// has no SYN bit, because the table adds it.
func TouchCaps() evdev.Caps {
	return evdev.Caps{
		Name:  TouchName,
		ID:    evdev.ID{Bustype: touchBustype, Version: touchVersion},
		Types: setBits(int(evdev.EvKey), int(evdev.EvAbs)),
		Keys:  setBits(int(btnTouch)),
		Abs:   setBits(int(evdev.AbsMTSlot), int(absMTPositionX), int(absMTPositionY), int(evdev.AbsMTTrackingID)),
		Props: setBits(propDirect),
		AbsInfo: map[uint16]evdev.AbsInfo{
			evdev.AbsMTSlot:       {Maximum: TouchSlots - 1},
			absMTPositionX:        {Maximum: TouchMax},
			absMTPositionY:        {Maximum: TouchMax},
			evdev.AbsMTTrackingID: {Maximum: TouchIDMax},
		},
	}
}

// setBits returns a bit map with the given bits set. It is as short as it can
// be. Each bit must not be negative.
func setBits(bits ...int) []byte {
	var m []byte
	for _, n := range bits {
		for len(m) <= n/8 {
			m = append(m, 0)
		}
		m[n/8] |= 1 << (n % 8)
	}
	return m
}

// TouchScreen is the touch screen of one sandbox. A host caller writes frames of
// contacts into it with Frame.
//
// The lock order is mu, then the lock of the device, then the lock of one client.
// Frame holds mu while it calls Inject, so frames reach the device in the order
// of their state changes. The device calls the notify function of a client after
// it releases its own lock, but Frame still holds mu then. A notify function must
// not call Frame. Remove takes no lock of the screen.
type TouchScreen struct {
	// h is the device of the screen. It never changes.
	h *Handle
	// clock gives the time of the records. It never changes, and it can be nil.
	clock evdev.Clock
	// removed is set once, when Remove starts. A frame after that gives ENODEV.
	removed atomic.Bool

	mu sync.Mutex
	// state holds the contacts that the screen has sent to the device.
	state touchState // +checklocks:mu
}

// touchSlot is one slot of the screen.
type touchSlot struct {
	// used is set while a contact holds the slot.
	used bool
	// id is the ID that the caller gave to that contact.
	id uint32
	// tracking is the tracking ID that the device holds for that contact.
	tracking int32
}

// touchState is the part of the screen that a frame changes.
type touchState struct {
	// slots holds the contact of each slot.
	slots [TouchSlots]touchSlot
	// nextID is the first tracking ID that the next new contact tries.
	nextID int32
	// count is the number of contacts that are down.
	count int
}

// AddTouchScreen adds the touch screen to the table. It then sends the two kernel
// events of the action add, as the create call of /dev/uinput does. The screen
// uses clock for the time of its records. A failed Add gives its error and no event.
func (r *Registry) AddTouchScreen(ctx context.Context, clock evdev.Clock) (*TouchScreen, error) {
	h, err := r.Add(TouchCaps())
	if err != nil {
		return nil, err
	}
	r.sendUevents(ctx, "add", h)
	return &TouchScreen{h: h, clock: clock}, nil
}

// Handle returns the table entry of the screen. Remove removes the device with
// its events. The owner must not remove the entry directly.
func (t *TouchScreen) Handle() *Handle { return t.h }

// Opened reports whether a client has the device of the screen open. It is false
// for a removed device.
func (t *TouchScreen) Opened() bool { return t.h.Device().HasClients() }

// Remove removes the device of the screen, so that each client gets ENODEV. It
// sends the two kernel events of the action remove, as the destroy call of
// /dev/uinput does: the event of the event file first. The table frees the event
// number after those events left. A second call does nothing, and so does a
// call after a direct removal of the handle.
func (t *TouchScreen) Remove(ctx context.Context) {
	h := t.h
	if !t.removed.CompareAndSwap(false, true) || h.removing.Load() {
		return
	}
	h.RemoveThen(func() { h.reg.sendUevents(ctx, "remove", h) })
}

// Frame writes the full set of contacts that are down in the new frame. A contact
// that was down and is not in contacts lifts. A contact with a known ID moves. A
// contact with a new ID takes the lowest free slot.
//
// Frame gives ENODEV for a removed device, before it looks at the contacts. It
// gives EINVAL for more than TouchSlots contacts, for a repeated ID, and for a
// coordinate outside 0 to TouchMax. The device then gets no event, and the state
// of the screen stays. One call of Inject writes the whole frame. The core filter
// drops each value that a slot already holds, so a frame without a change gives no
// record. Frame reads the slice of the caller once, and it keeps no reference.
func (t *TouchScreen) Frame(contacts []Contact) error {
	if t.removed.Load() || t.h.removing.Load() {
		return linuxerr.ENODEV
	}
	if len(contacts) > TouchSlots {
		return linuxerr.EINVAL
	}
	// The caller can change its slice after this copy, and the frame stays as validated.
	var copied [TouchSlots]Contact
	frame := copied[:copy(copied[:], contacts)]
	if err := validateContacts(frame); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next, evs, err := t.state.apply(frame)
	if err != nil {
		return err
	}
	t.h.Device().Inject(evs, t.clock)
	t.state = next
	return nil
}

// validateContacts returns EINVAL for a repeated ID and for a coordinate outside
// 0 to TouchMax. The caller has bounded the number of contacts by TouchSlots.
func validateContacts(contacts []Contact) error {
	for i, c := range contacts {
		if c.X < 0 || c.X > TouchMax || c.Y < 0 || c.Y > TouchMax {
			return linuxerr.EINVAL
		}
		for _, earlier := range contacts[:i] {
			if earlier.ID == c.ID {
				return linuxerr.EINVAL
			}
		}
	}
	return nil
}

// apply returns the state after the frame and the events of the frame. The
// contacts must pass validateContacts, and there are at most TouchSlots of them.
// The events are in this order: the lifts, the kept contacts, the new contacts,
// the key, and SYN_REPORT. A slot lifted in the current frame is not reused
// before a SYN_REPORT boundary (MT Protocol B). When all TouchSlots were
// occupied and lifted slots must be reused, apply flushes an intermediate
// SYN_REPORT before allocating the lifted slots. The receiver stays as it is.
func (s touchState) apply(contacts []Contact) (touchState, []evdev.Event, error) {
	evs := make([]evdev.Event, 0, 4*TouchSlots+4)
	var lifted [TouchSlots]bool
	for slot, held := range s.slots {
		if held.used && !hasContact(contacts, held.id) {
			evs = append(evs, absEvent(evdev.AbsMTSlot, int32(slot)), absEvent(evdev.AbsMTTrackingID, -1))
			s.slots[slot] = touchSlot{}
			lifted[slot] = true
		}
	}

	var fresh []Contact
	kept := 0
	for _, c := range contacts {
		slot := s.slotOf(c.ID)
		if slot < 0 {
			fresh = append(fresh, c)
			continue
		}
		kept++
		evs = append(evs, absEvent(evdev.AbsMTSlot, int32(slot)), absEvent(absMTPositionX, c.X), absEvent(absMTPositionY, c.Y))
	}

	for i, c := range fresh {
		slot := s.freeSlotExcluding(&lifted)
		if slot < 0 {
			evs = s.flushLiftedSlots(evs, &lifted, kept == 0 && i == 0)
			slot = s.freeSlot()
		}
		if slot < 0 {
			// The frame validation bounds the contacts by the slots, so this is unreachable.
			return s, nil, linuxerr.EINVAL
		}
		tracking := s.takeTrackingID()
		s.slots[slot] = touchSlot{used: true, id: c.ID, tracking: tracking}
		evs = append(evs,
			absEvent(evdev.AbsMTSlot, int32(slot)),
			absEvent(evdev.AbsMTTrackingID, tracking),
			absEvent(absMTPositionX, c.X),
			absEvent(absMTPositionY, c.Y))
	}

	evs = s.appendTouchKey(evs, len(contacts))
	s.count = len(contacts)
	evs = append(evs, evdev.Event{Type: evdev.EvSyn, Code: evdev.SynReport})
	return s, evs, nil
}

// flushLiftedSlots emits an intermediate SYN_REPORT before reusing any slot
// lifted in the current frame, releasing BTN_TOUCH only when zero contacts are
// active at that boundary.
func (s *touchState) flushLiftedSlots(evs []evdev.Event, lifted *[TouchSlots]bool, noneActive bool) []evdev.Event {
	if noneActive && s.count > 0 {
		evs = append(evs, evdev.Event{Type: evdev.EvKey, Code: btnTouch, Value: 0})
		s.count = 0
	}
	*lifted = [TouchSlots]bool{}
	return append(evs, evdev.Event{Type: evdev.EvSyn, Code: evdev.SynReport})
}

func (s *touchState) appendTouchKey(evs []evdev.Event, nextCount int) []evdev.Event {
	switch {
	case s.count == 0 && nextCount > 0:
		return append(evs, evdev.Event{Type: evdev.EvKey, Code: btnTouch, Value: 1})
	case s.count > 0 && nextCount == 0:
		return append(evs, evdev.Event{Type: evdev.EvKey, Code: btnTouch, Value: 0})
	default:
		return evs
	}
}

// takeTrackingID returns the next tracking ID that no held contact uses, and it
// moves nextID to the ID after it. The ID after TouchIDMax is 0. A held contact
// keeps its ID for as long as it is down, so two held contacts never share one.
//
// The caller has a free slot, so at most TouchSlots-1 contacts are held. The loop
// therefore skips at most TouchSlots-1 IDs, and it ends on a free ID.
func (s *touchState) takeTrackingID() int32 {
	var id int32
	for range TouchSlots {
		id = s.nextID
		s.nextID = (id + 1) % (TouchIDMax + 1)
		if !s.trackingHeld(id) {
			break
		}
	}
	return id
}

// trackingHeld reports whether a held contact uses the tracking ID id.
func (s *touchState) trackingHeld(id int32) bool {
	for _, held := range s.slots {
		if held.used && held.tracking == id {
			return true
		}
	}
	return false
}

// slotOf returns the slot of the contact with the caller ID id, or -1 when no slot holds it.
func (s *touchState) slotOf(id uint32) int {
	for slot, held := range s.slots {
		if held.used && held.id == id {
			return slot
		}
	}
	return -1
}

// freeSlot returns the lowest slot that no contact holds, or -1 when every slot is held.
func (s *touchState) freeSlot() int {
	for slot, held := range s.slots {
		if !held.used {
			return slot
		}
	}
	return -1
}

// freeSlotExcluding returns the lowest free slot not marked in excluded, or -1
// when none is available.
func (s *touchState) freeSlotExcluding(excluded *[TouchSlots]bool) int {
	for slot, held := range s.slots {
		if !held.used && !excluded[slot] {
			return slot
		}
	}
	return -1
}

// hasContact reports whether a contact of the list has the caller ID id.
func hasContact(contacts []Contact, id uint32) bool {
	for _, c := range contacts {
		if c.ID == id {
			return true
		}
	}
	return false
}

// absEvent returns an ABS event.
func absEvent(code uint16, value int32) evdev.Event {
	return evdev.Event{Type: evdev.EvAbs, Code: code, Value: value}
}
