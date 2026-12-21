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

// Package evdev is the pure core of the input devices of a guest. It holds the
// devices, the open clients, and the event queues. It gives the results of a
// real Linux kernel for the evdev calls.
//
// The package copies no bytes from guest memory and imports no Sentry package.
// The event file of the guest passes bytes to this core and takes bytes from it.
package evdev

import (
	"encoding/binary"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	// RecordSize is the size of one record, which is struct input_event of 64-bit Linux.
	RecordSize = 24
	// NameMax is the size of a device name with its zero byte.
	NameMax = 80
	// MaxClients is the number of clients that one device allows.
	MaxClients = 32
	// QueueLen is the number of slots in the queue of a client. One slot stays
	// free, so a queue holds at most QueueLen-1 records. This is the size that
	// gives the 350 events that a Linux kernel returns after 8000 events.
	QueueLen = 512
)

// The event types.
const (
	EvSyn uint16 = 0x00
	EvKey uint16 = 0x01
	EvRel uint16 = 0x02
	EvAbs uint16 = 0x03
	EvMsc uint16 = 0x04
	EvSw  uint16 = 0x05
	EvLed uint16 = 0x11
	EvSnd uint16 = 0x12
	EvRep uint16 = 0x14
	EvFf  uint16 = 0x15
)

// The codes of the type EvSyn.
const (
	SynReport   uint16 = 0
	SynMTReport uint16 = 2
	SynDropped  uint16 = 3
)

// The sizes of the bit maps. Each size is the bit count of the map, rounded up
// to a multiple of 8 bytes, as measured on a Linux kernel.
const (
	typesBytes  = 8  // 32 bits
	keysBytes   = 96 // 768 bits
	relsBytes   = 8  // 16 bits
	absMapBytes = 8  // 64 bits
	mscBytes    = 8  // 8 bits
	swBytes     = 8  // 17 bits
	ledBytes    = 8  // 16 bits
	sndBytes    = 8  // 8 bits
	ffBytes     = 16 // 128 bits
	propsBytes  = 8  // 32 bits
	absAxes     = 64 // The number of bits of the absolute axis map.
)

// The multi-touch axes of protocol B, as on a Linux kernel. A device with the
// slot axis AbsMTSlot has slots. A slot holds one value for each axis from
// AbsMTFirst to AbsMTLast.
const (
	AbsMTSlot       uint16 = 0x2f
	AbsMTFirst      uint16 = 0x30
	AbsMTLast       uint16 = 0x3d
	AbsMTTrackingID uint16 = 0x39
	// MaxSlots is the largest number of slots. A device that asks for more has 1 slot.
	MaxSlots = 100
	// mtAxes is the number of axes that one slot holds.
	mtAxes = int(AbsMTLast-AbsMTFirst) + 1
)

// Event is one input event without its time.
type Event struct {
	Type, Code uint16
	Value      int32
}

// Record is an event with the time of the clock of a client. Marshal and
// UnmarshalEvent use the 24-byte layout of struct input_event on 64-bit
// Linux: 8 bytes of seconds, 8 bytes of microseconds, 2 bytes of type,
// 2 bytes of code, and 4 bytes of value, all little-endian.
type Record struct {
	Sec, Usec int64
	Event
}

// Marshal writes r into b. The length of b must be RecordSize.
func (r Record) Marshal(b []byte) {
	_ = b[RecordSize-1]
	binary.LittleEndian.PutUint64(b[0:], uint64(r.Sec))
	binary.LittleEndian.PutUint64(b[8:], uint64(r.Usec))
	binary.LittleEndian.PutUint16(b[16:], r.Type)
	binary.LittleEndian.PutUint16(b[18:], r.Code)
	binary.LittleEndian.PutUint32(b[20:], uint32(r.Value))
}

// UnmarshalEvent reads the event of a record from b. The length of b must be
// RecordSize. The time of the record is ignored.
func UnmarshalEvent(b []byte) Event {
	_ = b[RecordSize-1]
	return Event{
		Type:  binary.LittleEndian.Uint16(b[16:]),
		Code:  binary.LittleEndian.Uint16(b[18:]),
		Value: int32(binary.LittleEndian.Uint32(b[20:])),
	}
}

// ID is the identity of a device. The fields have the order of struct input_id.
type ID struct{ Bustype, Vendor, Product, Version uint16 }

// AbsInfo describes one absolute axis. The fields have the order of struct input_absinfo.
// The device stores and returns Fuzz, but it does not apply it to the events. No
// Linux probe measured this, so it is a choice of gvx.
type AbsInfo struct{ Value, Minimum, Maximum, Fuzz, Flat, Resolution int32 }

// Caps is the fixed description of a device. Each bit map is little-endian:
// bit n is bit n%8 of byte n/8.
type Caps struct {
	Name, Phys, Uniq string
	ID               ID
	Types            []byte
	Keys             []byte
	Rels             []byte
	Abs              []byte
	Msc              []byte
	Sw               []byte
	Led              []byte
	Snd              []byte
	Ff               []byte
	Props            []byte
	AbsInfo          map[uint16]AbsInfo
}

// Clock returns the time of the clock id (0, 1, or 7) in seconds and
// microseconds. The event file passes the clocks of the kernel.
type Clock func(id int32) (sec, usec int64)

// Device is one input device.
//
// The lock order is the numbered list below. A path takes its locks in ascending order.
//
//  1. Device.mu. It guards the state, the list of clients, and the grab.
//  2. Client.mu. It guards the queue of one client. Inject holds Device.mu while it
//     pushes records, so all clients see the records in the same order.
//
// No function calls a notify function while it holds a lock.
type Device struct {
	// caps never changes after NewDevice. Each bit map has its full size.
	// The axis info of the device is in axes.
	caps Caps
	// destroyed is set once under mu. Other code reads it without the lock.
	destroyed atomic.Bool

	mu sync.Mutex
	// keys is the key state.
	keys [keysBytes]byte // +checklocks:mu
	// sw is the switch state.
	sw [swBytes]byte // +checklocks:mu
	// axes holds the info of each axis. Inject changes the value field. For the
	// slot axis, the value field is the last slot that Inject sent to the clients.
	axes [absAxes]AbsInfo // +checklocks:mu
	// slotCount is the number of slots. It is 0 for a device without the slot
	// axis. It never changes after NewDevice, so a reader needs no lock.
	slotCount int
	// slotVals holds the value of each axis from AbsMTFirst to AbsMTLast, for
	// each slot. The length is slotCount.
	slotVals [][mtAxes]int32 // +checklocks:mu
	// curSlot is the slot that the next event of a slot axis changes.
	curSlot int // +checklocks:mu
	// reportDue is set when an event passed since the last passed SYN_REPORT.
	reportDue bool // +checklocks:mu
	// clients holds the open clients.
	clients []*Client // +checklocks:mu
	// grabber is the client that holds the grab, or nil.
	grabber *Client // +checklocks:mu
}

// NewDevice returns a device with the capabilities c. It returns EINVAL for a
// name, a physical path, or a unique ID of NameMax bytes or more, for a bit map
// that is longer than its size, and for an AbsInfo of an axis without its bit.
// It pads a shorter bit map with zeros. It sets the SYN type bit in Types, as the
// kernel does. The device does not use the
// slices and the map of c after it returns.
//
// A device whose axis map has the slot axis has slots, as on a Linux kernel.
// The count is the maximum of the axis info of the slot axis plus 1. It applies
// when the minimum is not above the maximum and the count is from 1 to MaxSlots.
// Any other case gives 1 slot. Linux refuses a minimum above the maximum in the
// uinput setup, so the result for that range is a choice of gvx. NewDevice sets the axis info of the slot axis to
// the minimum 0, the maximum of the count minus 1, and the value 0. Each slot
// starts with the tracking ID -1 and with 0 for the other axes.
func NewDevice(c Caps) (*Device, error) {
	if len(c.Name) >= NameMax || len(c.Phys) >= NameMax || len(c.Uniq) >= NameMax {
		return nil, linuxerr.EINVAL
	}
	d := &Device{}
	d.caps.Name, d.caps.Phys, d.caps.Uniq, d.caps.ID = c.Name, c.Phys, c.Uniq, c.ID
	maps := []struct {
		dst  *[]byte
		src  []byte
		size int
	}{
		{&d.caps.Types, c.Types, typesBytes},
		{&d.caps.Keys, c.Keys, keysBytes},
		{&d.caps.Rels, c.Rels, relsBytes},
		{&d.caps.Abs, c.Abs, absMapBytes},
		{&d.caps.Msc, c.Msc, mscBytes},
		{&d.caps.Sw, c.Sw, swBytes},
		{&d.caps.Led, c.Led, ledBytes},
		{&d.caps.Snd, c.Snd, sndBytes},
		{&d.caps.Ff, c.Ff, ffBytes},
		{&d.caps.Props, c.Props, propsBytes},
	}
	for _, m := range maps {
		if len(m.src) > m.size {
			return nil, linuxerr.EINVAL
		}
		*m.dst = make([]byte, m.size)
		copy(*m.dst, m.src)
	}
	d.caps.Types[EvSyn/8] |= 1 << (EvSyn % 8)
	for axis, info := range c.AbsInfo {
		if !hasBit(d.caps.Abs, int(axis)) {
			return nil, linuxerr.EINVAL
		}
		d.axes[axis] = info
	}
	if hasBit(d.caps.Abs, int(AbsMTSlot)) {
		slot := &d.axes[AbsMTSlot]
		d.slotCount = slotCountOf(*slot)
		slot.Minimum, slot.Maximum, slot.Value = 0, int32(d.slotCount-1), 0
		d.slotVals = make([][mtAxes]int32, d.slotCount)
		for i := range d.slotVals {
			d.slotVals[i][AbsMTTrackingID-AbsMTFirst] = -1
		}
	}
	return d, nil
}

// slotCountOf returns the number of slots for the axis info of the slot axis.
// The sum uses 64 bits, so that the largest maximum does not wrap around.
func slotCountOf(info AbsInfo) int {
	if info.Minimum > info.Maximum {
		return 1
	}
	n := int64(info.Maximum) + 1
	if n < 1 || n > MaxSlots {
		return 1
	}
	return int(n)
}

// Destroy removes the device. Each later call of a client gives ENODEV. Destroy
// calls the notify function of each client, so that a waiting reader wakes up.
// It calls them after it releases the lock. A client that Close removes at the
// same time can still get its notify after Close returns, so the owner of a
// client must accept a notify after Close.
func (d *Device) Destroy() {
	d.mu.Lock()
	if d.destroyed.Load() {
		d.mu.Unlock()
		return
	}
	d.destroyed.Store(true)
	wake := make([]func(), 0, len(d.clients))
	for _, c := range d.clients {
		wake = append(wake, c.notify)
	}
	d.mu.Unlock()
	for _, notify := range wake {
		notify()
	}
}

// hasBit reports whether bit n of the bit map m is set. A bit beyond the map is not set.
func hasBit(m []byte, n int) bool {
	return n >= 0 && n/8 < len(m) && m[n/8]&(1<<(n%8)) != 0
}

// flipBit changes bit n of the bit map m. The caller makes sure that the bit is in the map.
func flipBit(m []byte, n int) {
	m[n/8] ^= 1 << (n % 8)
}
