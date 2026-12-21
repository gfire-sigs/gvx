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
	"slices"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// The fields of an ioctl number. The directions are the values of bits 30 and 31
// of the numbers of a Linux kernel. In these numbers, 0x80 is a read call and
// 0x40 is a write call.
const (
	ioctlType = 'E'
	dirWrite  = 1
	dirRead   = 2
)

// The call numbers (bits 0 to 7 of an ioctl number).
const (
	nrVersion    = 0x01
	nrIDs        = 0x02
	nrRepeat     = 0x03
	nrName       = 0x06
	nrPhys       = 0x07
	nrUniq       = 0x08
	nrProps      = 0x09
	nrMTSlots    = 0x0a // EVIOCGMTSLOTS.
	nrKeyState   = 0x18
	nrLedState   = 0x19
	nrSndState   = 0x1a
	nrSwState    = 0x1b
	nrBitsFirst  = 0x20 // Bit map of a type: 0x20 plus the type.
	nrBitsLast   = 0x3f
	nrAbsFirst   = 0x40 // Axis info: 0x40 plus the axis.
	nrAbsLast    = 0x7f
	nrGrab       = 0x90
	nrSetClock   = 0xa0
	versionValue = 0x010001 // The version that the version call gives.
	versionBytes = 4
	idsBytes     = 8
	absInfoBytes = 24
	clockBytes   = 4
)

// MTCodeBytes is the size of the axis code that EVIOCGMTSLOTS reads from the
// start of its argument. The caller of Ioctl copies these bytes into in.
const MTCodeBytes = 4

// IsMTSlotsCall reports whether cmd is EVIOCGMTSLOTS: the read direction, the
// type 'E', and the call number 0x0a, with any size. The event file uses it to
// find the one read call that needs MTCodeBytes bytes of input and writes its
// result after them.
func IsMTSlotsCall(cmd uint32) bool {
	return cmd>>30 == dirRead && (cmd>>8)&0xff == ioctlType && cmd&0xff == nrMTSlots
}

// Ioctl runs one evdev call. The fields of cmd are the bits 0 to 7 (the call
// number nr), the bits 8 to 15 (the type, which must be 'E'), the bits 16 to 29
// (the size), and the bits 30 and 31 (the direction). For a write call, in
// holds the bytes that the caller copied from guest memory. Grab takes its
// value from arg.
//
// EVIOCGMTSLOTS has the read direction, and it takes in too. The caller copies
// the 4-byte axis code from the start of the argument into in.
//
// A read call returns out with min(size, n) bytes, where n is the size of the
// value. The result ret is the length of out, unless the call gives 0. For
// EVIOCGMTSLOTS, out holds only the values of the slots, and the caller copies
// them to the argument plus 4. A client that is closed gets EBADF. A device that
// is destroyed gives ENODEV for any call. Any call that this function does not
// name gives EINVAL.
func (c *Client) Ioctl(cmd uint32, arg uint64, in []byte) (out []byte, ret uintptr, err error) {
	d := c.dev
	d.mu.Lock()
	defer d.mu.Unlock()

	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, 0, linuxerr.EBADF
	}
	if d.destroyed.Load() {
		return nil, 0, linuxerr.ENODEV
	}
	if (cmd>>8)&0xff != ioctlType {
		return nil, 0, linuxerr.EINVAL
	}
	nr := cmd & 0xff
	size := int(cmd >> 16 & 0x3fff)
	switch cmd >> 30 {
	case dirRead:
		return d.readCallLocked(nr, size, in)
	case dirWrite:
		return d.writeCallLocked(c, nr, size, arg, in)
	}
	return nil, 0, linuxerr.EINVAL
}

// readCallLocked runs a call with the read direction.
//
// +checklocks:d.mu
func (d *Device) readCallLocked(nr uint32, size int, in []byte) ([]byte, uintptr, error) {
	switch {
	case nr == nrMTSlots:
		return d.mtSlotsLocked(size, in)
	case nr == nrVersion:
		if size != versionBytes {
			return nil, 0, linuxerr.EINVAL
		}
		return binary.LittleEndian.AppendUint32(nil, versionValue), 0, nil
	case nr == nrIDs:
		return d.idsOut(size)
	case nr == nrRepeat:
		// The device has no repeat bit, so a get call gives ENOSYS, as the set call does.
		return nil, 0, linuxerr.ENOSYS
	case nr == nrName:
		return stringOut(d.caps.Name, size)
	case nr == nrPhys:
		return optionalStringOut(d.caps.Phys, size)
	case nr == nrUniq:
		return optionalStringOut(d.caps.Uniq, size)
	case nr >= nrAbsFirst && nr <= nrAbsLast:
		// The call needs the exact size 24. A recorded Linux run used only that size, so
		// the rejection of other sizes is a choice of gvx.
		if size != absInfoBytes {
			return nil, 0, linuxerr.EINVAL
		}
		return d.absInfoLocked(int(nr - nrAbsFirst)), 0, nil
	}
	if bits, ok := d.readBitsLocked(nr); ok {
		return bitsOut(bits, size)
	}
	return nil, 0, linuxerr.EINVAL
}

// idsOut returns the 8 bytes of the device IDs. A call with another size gives EINVAL.
func (d *Device) idsOut(size int) ([]byte, uintptr, error) {
	if size != idsBytes {
		return nil, 0, linuxerr.EINVAL
	}
	id := d.caps.ID
	var out []byte
	for _, v := range []uint16{id.Bustype, id.Vendor, id.Product, id.Version} {
		out = binary.LittleEndian.AppendUint16(out, v)
	}
	return out, 0, nil
}

// readBitsLocked returns the bits that a read call of a bit map or of a state
// gives. The result ok is false for the number of any other call.
//
// +checklocks:d.mu
func (d *Device) readBitsLocked(nr uint32) (bits []byte, ok bool) {
	switch {
	case nr == nrProps:
		return d.caps.Props, true
	case nr == nrKeyState:
		return d.keys[:], true
	case nr == nrLedState:
		return make([]byte, ledBytes), true
	case nr == nrSndState:
		return make([]byte, sndBytes), true
	case nr == nrSwState:
		return d.sw[:], true
	case nr >= nrBitsFirst && nr <= nrBitsLast:
		return d.bitMap(uint16(nr - nrBitsFirst)), true
	}
	return nil, false
}

// writeCallLocked runs a call with the write direction.
//
// +checklocks:d.mu
func (d *Device) writeCallLocked(c *Client, nr uint32, size int, arg uint64, in []byte) ([]byte, uintptr, error) {
	switch nr {
	case nrRepeat:
		return nil, 0, linuxerr.ENOSYS
	case nrGrab:
		return nil, 0, d.grabLocked(c, arg)
	case nrSetClock:
		if size != clockBytes || len(in) < clockBytes {
			return nil, 0, linuxerr.EINVAL
		}
		id := int32(binary.LittleEndian.Uint32(in))
		if id != 0 && id != 1 && id != 7 {
			return nil, 0, linuxerr.EINVAL
		}
		// A new clock keeps the queued records. No recorded Linux run shows
		// whether Linux clears the queue, so this is a choice of gvx.
		c.mu.Lock()
		c.clock = id
		c.mu.Unlock()
		return nil, 0, nil
	}
	return nil, 0, linuxerr.EINVAL
}

// grabLocked grabs the device for c when arg is not 0, and releases the grab otherwise.
//
// +checklocks:d.mu
func (d *Device) grabLocked(c *Client, arg uint64) error {
	if arg != 0 {
		if d.grabber != nil {
			return linuxerr.EBUSY
		}
		d.grabber = c
		return nil
	}
	if d.grabber != c {
		return linuxerr.EINVAL
	}
	d.grabber = nil
	return nil
}

// bitMap returns the bit map of an event type. A type without a bit map gives
// nil, which is a choice of gvx: the call then returns no data.
func (d *Device) bitMap(typ uint16) []byte {
	switch typ {
	case EvSyn:
		return d.caps.Types
	case EvKey:
		return d.caps.Keys
	case EvRel:
		return d.caps.Rels
	case EvAbs:
		return d.caps.Abs
	case EvMsc:
		return d.caps.Msc
	case EvSw:
		return d.caps.Sw
	case EvLed:
		return d.caps.Led
	case EvSnd:
		return d.caps.Snd
	case EvFf:
		return d.caps.Ff
	}
	return nil
}

// absInfoLocked returns the 24 bytes of the axis info. An axis without its bit gives zeros.
//
// +checklocks:d.mu
func (d *Device) absInfoLocked(axis int) []byte {
	out := make([]byte, absInfoBytes)
	if !hasBit(d.caps.Abs, axis) {
		return out
	}
	a := d.axes[axis]
	for i, v := range []int32{a.Value, a.Minimum, a.Maximum, a.Fuzz, a.Flat, a.Resolution} {
		binary.LittleEndian.PutUint32(out[4*i:], uint32(v))
	}
	return out
}

// mtSlotsLocked runs EVIOCGMTSLOTS as a Linux kernel does. The caller passes
// the 4-byte axis code in in. The call gives EINVAL for another length of in,
// for a code outside AbsMTFirst to AbsMTLast, and for a device without slots.
// Otherwise it gives the stored values of min(count, size/4-1) slots, 4 bytes
// each, starting at slot 0. A size below 8 gives no values. The axis bit of the
// code does not matter on a Linux kernel: an axis without its bit
// keeps its start values.
// The result is 0.
//
// +checklocks:d.mu
func (d *Device) mtSlotsLocked(size int, in []byte) ([]byte, uintptr, error) {
	if len(in) != MTCodeBytes || d.slotCount == 0 {
		return nil, 0, linuxerr.EINVAL
	}
	code := binary.LittleEndian.Uint32(in)
	if code < uint32(AbsMTFirst) || code > uint32(AbsMTLast) {
		return nil, 0, linuxerr.EINVAL
	}
	n := min(d.slotCount, size/4-1)
	if n <= 0 {
		return nil, 0, nil
	}
	out := make([]byte, 4*n)
	axis := code - uint32(AbsMTFirst)
	for slot := range n {
		binary.LittleEndian.PutUint32(out[4*slot:], uint32(d.slotVals[slot][axis]))
	}
	return out, 0, nil
}

// bitsOut returns a copy of the first min(size, len(m)) bytes of m.
func bitsOut(m []byte, size int) ([]byte, uintptr, error) {
	out := slices.Clone(m[:min(size, len(m))])
	return out, uintptr(len(out)), nil
}

// stringOut returns the first min(size, len(s)+1) bytes of s and its zero byte.
func stringOut(s string, size int) ([]byte, uintptr, error) {
	return bitsOut(append([]byte(s), 0), size)
}

// optionalStringOut is stringOut, but an empty string gives ENOENT.
func optionalStringOut(s string, size int) ([]byte, uintptr, error) {
	if s == "" {
		return nil, 0, linuxerr.ENOENT
	}
	return stringOut(s, size)
}
