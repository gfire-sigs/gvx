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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// The tests write the numbers of a Linux kernel as literals. A wrong constant of
// the package then fails a test.
const (
	typSYN uint16 = 0
	typKEY uint16 = 1
	typREL uint16 = 2
	typABS uint16 = 3
	typMSC uint16 = 4
	typSW  uint16 = 5
	typLED uint16 = 0x11
	typSND uint16 = 0x12
	typREP uint16 = 0x14
	typFF  uint16 = 0x15

	codeSynReport   uint16 = 0
	codeSynMTReport uint16 = 2
	codeSynDropped  uint16 = 3

	codeRelX    uint16 = 0
	codeAbsX    uint16 = 0
	codeMscScan uint16 = 4
)

// Ioctl numbers of a Linux kernel that several tests use.
const (
	cmdGetKeyState uint32 = 0x80604518
	cmdGetSwState  uint32 = 0x8003451b
	cmdGetAbs0     uint32 = 0x80184540
	cmdGetName     uint32 = 0x804f4506
	cmdSetClock    uint32 = 0x400445a0
	cmdGrab        uint32 = 0x40044590
)

func ev(typ, code uint16, value int32) Event { return Event{Type: typ, Code: code, Value: value} }
func key(code uint16, value int32) Event     { return ev(typKEY, code, value) }
func rel(value int32) Event                  { return ev(typREL, codeRelX, value) }
func abs(code uint16, value int32) Event     { return ev(typABS, code, value) }
func msc(value int32) Event                  { return ev(typMSC, codeMscScan, value) }
func syn() Event                             { return ev(typSYN, codeSynReport, 0) }
func synMT() Event                           { return ev(typSYN, codeSynMTReport, 0) }

// frame is one touch frame: a change of axis 0 and its SYN_REPORT.
func frame(value int32) []Event { return []Event{abs(codeAbsX, value), syn()} }

// bitmap returns a bit map with the given bits set. It is as short as it can be.
func bitmap(bits ...int) []byte {
	var b []byte
	for _, n := range bits {
		for len(b) <= n/8 {
			b = append(b, 0)
		}
		b[n/8] |= 1 << (n % 8)
	}
	return b
}

// padded returns b as a map of exactly size bytes.
func padded(size int, b []byte) []byte {
	out := make([]byte, size)
	copy(out, b)
	return out
}

// uinputdCaps is the device that uinputd creates on a Linux kernel. Its
// 256 key codes are 1 to 255 and 0x14a, as the key bits of the Linux kernel
// show.
func uinputdCaps() Caps {
	keys := []int{0x14a}
	for k := 1; k < 256; k++ {
		keys = append(keys, k)
	}
	return Caps{
		Name:  "redroid vinput",
		Types: bitmap(0, 1, 2, 3),
		Keys:  bitmap(keys...),
		Rels:  bitmap(0, 1, 8),
		Abs:   bitmap(0, 1, 53, 54),
		Props: bitmap(1),
		AbsInfo: map[uint16]AbsInfo{
			0:  {Maximum: 720},
			1:  {Maximum: 1280},
			53: {Maximum: 720},
			54: {Maximum: 1280},
		},
	}
}

func newDev(t testing.TB) *Device {
	t.Helper()
	return newDevOf(t, uinputdCaps())
}

func newDevOf(t testing.TB, caps Caps) *Device {
	t.Helper()
	d, err := NewDevice(caps)
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	return d
}

func openClient(t testing.TB, d *Device, notify func()) *Client {
	t.Helper()
	c, err := d.Open(notify)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return c
}

// fixedClock returns the same time for every clock id.
func fixedClock(sec, usec int64) Clock {
	return func(int32) (int64, int64) { return sec, usec }
}

// rec is a record that a test decoded with its own reader of the 24-byte layout.
type rec struct {
	sec, usec int64
	typ, code uint16
	val       int32
}

func (r rec) event() Event { return Event{Type: r.typ, Code: r.code, Value: r.val} }

// parseRecords decodes records from the bytes of a Read. It does not use the package decoder.
func parseRecords(b []byte) ([]rec, bool) {
	if len(b)%24 != 0 {
		return nil, false
	}
	var out []rec
	for ; len(b) > 0; b = b[24:] {
		out = append(out, rec{
			sec:  int64(binary.LittleEndian.Uint64(b[0:])),
			usec: int64(binary.LittleEndian.Uint64(b[8:])),
			typ:  binary.LittleEndian.Uint16(b[16:]),
			code: binary.LittleEndian.Uint16(b[18:]),
			val:  int32(binary.LittleEndian.Uint32(b[20:])),
		})
	}
	return out, true
}

func decodeRecords(t testing.TB, b []byte) []rec {
	t.Helper()
	recs, ok := parseRecords(b)
	if !ok {
		t.Fatalf("a read returned %d bytes, which is not a multiple of 24", len(b))
	}
	return recs
}

// drain reads every queued record of c.
func drain(t testing.TB, c *Client) []rec {
	t.Helper()
	var all []rec
	for {
		b, err := c.Read(24 * 1024)
		if err == linuxerr.ErrWouldBlock {
			return all
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		all = append(all, decodeRecords(t, b)...)
	}
}

func events(recs []rec) []Event {
	var out []Event
	for _, r := range recs {
		out = append(out, r.event())
	}
	return out
}

func equalEvents(a, b []Event) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// within fails the test when f does not return in time. A deadlock gives this failure.
func within(t testing.TB, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return: a lock is held across a callback", what)
	}
}

// bitSet reports bit n of the bit map m, as a test reads it.
func bitSet(m []byte, n int) bool {
	return n/8 < len(m) && m[n/8]&(1<<(n%8)) != 0
}

// absBytes encodes the 24 bytes of one axis info.
func absBytes(value, minimum, maximum, fuzz, flat, resolution int32) []byte {
	b := make([]byte, 24)
	for i, v := range []int32{value, minimum, maximum, fuzz, flat, resolution} {
		binary.LittleEndian.PutUint32(b[4*i:], uint32(v))
	}
	return b
}

// reenter calls the functions that take the lock of the client (Readiness) and
// the lock of the device (Ioctl and Inject). A notify callback that runs while
// the device or the client holds its lock deadlocks in this function.
func reenter(d *Device, c *Client) {
	c.Readiness()
	c.Ioctl(cmdGetName, 0, nil)
	d.Inject(nil, fixedClock(0, 0))
}
