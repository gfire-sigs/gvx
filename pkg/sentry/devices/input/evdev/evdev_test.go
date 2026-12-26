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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func TestConstants(t *testing.T) {
	if RecordSize != 24 || NameMax != 80 || MaxClients != 32 || QueueLen != 512 {
		t.Errorf("RecordSize, NameMax, MaxClients, QueueLen = %d, %d, %d, %d; want 24, 80, 32, 512",
			RecordSize, NameMax, MaxClients, QueueLen)
	}
	for _, c := range []struct {
		name      string
		got, want uint16
	}{
		{"EvSyn", EvSyn, 0},
		{"EvKey", EvKey, 1},
		{"EvRel", EvRel, 2},
		{"EvAbs", EvAbs, 3},
		{"EvMsc", EvMsc, 4},
		{"EvSw", EvSw, 5},
		{"EvLed", EvLed, 0x11},
		{"EvSnd", EvSnd, 0x12},
		{"EvRep", EvRep, 0x14},
		{"EvFf", EvFf, 0x15},
		{"SynReport", SynReport, 0},
		{"SynMTReport", SynMTReport, 2},
		{"SynDropped", SynDropped, 3},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
}

func TestRecordLayout(t *testing.T) {
	// The layout is struct input_event of 64-bit Linux.
	r := Record{
		Sec:  0x0807060504030201,
		Usec: 0x100f0e0d0c0b0a09,
		Type: 0x1211, Code: 0x1413, Value: 0x18171615,
	}
	want := []byte{
		1, 2, 3, 4, 5, 6, 7, 8, // seconds
		9, 10, 11, 12, 13, 14, 15, 16, // microseconds
		0x11, 0x12, // type
		0x13, 0x14, // code
		0x15, 0x16, 0x17, 0x18, // value
	}
	got := bytes.Repeat([]byte{0xaa}, RecordSize)
	r.Marshal(got)
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal = % x, want % x", got, want)
	}
	if ev := UnmarshalEvent(want); ev != r.Event {
		t.Errorf("UnmarshalEvent = %+v, want %+v", ev, r.Event)
	}

	// Negative numbers use two's complement. UnmarshalEvent ignores the time.
	neg := Record{Sec: -1, Usec: -2, Type: 0xffff, Code: 0xfffe, Value: -3}
	wantNeg := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xfe, 0xff, 0xfd, 0xff, 0xff, 0xff,
	}
	gotNeg := make([]byte, RecordSize)
	neg.Marshal(gotNeg)
	if !bytes.Equal(gotNeg, wantNeg) {
		t.Errorf("Marshal of negative values = % x, want % x", gotNeg, wantNeg)
	}
	if ev := UnmarshalEvent(wantNeg); ev != neg.Event {
		t.Errorf("UnmarshalEvent of negative values = %+v, want %+v", ev, neg.Event)
	}
	clean := append([]byte(nil), want...)
	for i := range 16 {
		clean[i] = 0x55
	}
	if ev := UnmarshalEvent(clean); ev != r.Event {
		t.Errorf("UnmarshalEvent changed with the time: %+v, want %+v", ev, r.Event)
	}
}

func TestNewDeviceRejects(t *testing.T) {
	tests := []struct {
		name string
		edit func(c *Caps)
	}{
		{"name of 80 bytes", func(c *Caps) { c.Name = strings.Repeat("a", 80) }},
		{"name of 81 bytes", func(c *Caps) { c.Name = strings.Repeat("a", 81) }},
		{"physical path of 80 bytes", func(c *Caps) { c.Phys = strings.Repeat("a", 80) }},
		{"physical path of 81 bytes", func(c *Caps) { c.Phys = strings.Repeat("a", 81) }},
		{"unique ID of 80 bytes", func(c *Caps) { c.Uniq = strings.Repeat("a", 80) }},
		{"unique ID of 81 bytes", func(c *Caps) { c.Uniq = strings.Repeat("a", 81) }},
		{"types map of 9 bytes", func(c *Caps) { c.Types = make([]byte, 9) }},
		{"key map of 97 bytes", func(c *Caps) { c.Keys = make([]byte, 97) }},
		{"relative map of 9 bytes", func(c *Caps) { c.Rels = make([]byte, 9) }},
		{"absolute map of 9 bytes", func(c *Caps) { c.Abs = make([]byte, 9) }},
		{"misc map of 9 bytes", func(c *Caps) { c.Msc = make([]byte, 9) }},
		{"switch map of 9 bytes", func(c *Caps) { c.Sw = make([]byte, 9) }},
		{"LED map of 9 bytes", func(c *Caps) { c.Led = make([]byte, 9) }},
		{"sound map of 9 bytes", func(c *Caps) { c.Snd = make([]byte, 9) }},
		{"force feedback map of 17 bytes", func(c *Caps) { c.Ff = make([]byte, 17) }},
		{"property map of 9 bytes", func(c *Caps) { c.Props = make([]byte, 9) }},
		{"axis info of an axis without its bit", func(c *Caps) { c.AbsInfo[2] = AbsInfo{Maximum: 10} }},
		{"axis info of an axis beyond the map", func(c *Caps) { c.AbsInfo[64] = AbsInfo{Maximum: 10} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := uinputdCaps()
			tc.edit(&c)
			d, err := NewDevice(c)
			if err != linuxerr.EINVAL {
				t.Errorf("NewDevice error = %v, want EINVAL", err)
			}
			if d != nil {
				t.Errorf("NewDevice returned a device with the error")
			}
		})
	}

	// A map of its full size, and a name, a physical path, and a unique ID of 79 bytes, are valid.
	full := uinputdCaps()
	full.Name = strings.Repeat("a", 79)
	full.Phys = strings.Repeat("b", 79)
	full.Uniq = strings.Repeat("c", 79)
	full.Types = make([]byte, 8)
	full.Keys = make([]byte, 96)
	full.Rels = make([]byte, 8)
	full.Abs = bitmap(0, 1, 53, 54, 63)
	full.Msc = make([]byte, 8)
	full.Sw = make([]byte, 8)
	full.Led = make([]byte, 8)
	full.Snd = make([]byte, 8)
	full.Ff = make([]byte, 16)
	full.Props = make([]byte, 8)
	full.AbsInfo[63] = AbsInfo{Maximum: 9}
	if _, err := NewDevice(full); err != nil {
		t.Errorf("NewDevice of the largest valid device: %v", err)
	}
}

func TestNewDeviceState(t *testing.T) {
	// A short map is padded with zeros to the size of its bit count.
	caps := uinputdCaps()
	caps.Types = []byte{0x0f}
	c := openClient(t, newDevOf(t, caps), nil)
	out, ret, err := c.Ioctl(0x80084520, 0, nil)
	if err != nil || ret != 8 || !bytes.Equal(out, []byte{0x0f, 0, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("types map = % x, %d, %v; want 0f followed by 7 zero bytes, 8, nil", out, ret, err)
	}

	// The device keeps its own copy of the maps of the caller.
	keys := bitmap(0x1e)
	caps = uinputdCaps()
	caps.Keys = keys
	d := newDevOf(t, caps)
	keys[0x1e/8] = 0xff
	c = openClient(t, d, nil)
	out, _, err = c.Ioctl(0x80604521, 0, nil)
	if err != nil || !bytes.Equal(out, padded(96, bitmap(0x1e))) {
		t.Errorf("key map changed after the caller edited its slice: % x, %v", out, err)
	}

	// Each axis value starts at the value of its AbsInfo, and each state starts at zero.
	caps = uinputdCaps()
	caps.AbsInfo[0] = AbsInfo{Value: 42, Minimum: -5, Maximum: 720}
	d = newDevOf(t, caps)
	c = openClient(t, d, nil)
	out, ret, err = c.Ioctl(cmdGetAbs0, 0, nil)
	if want := absBytes(42, -5, 720, 0, 0, 0); err != nil || ret != 0 || !bytes.Equal(out, want) {
		t.Errorf("axis 0 info = % x, %d, %v; want % x, 0, nil", out, ret, err, want)
	}
	for _, cmd := range []uint32{cmdGetKeyState, cmdGetSwState, 0x80084519, 0x8008451a} {
		out, _, err = c.Ioctl(cmd, 0, nil)
		if err != nil || len(out) == 0 || !bytes.Equal(out, make([]byte, len(out))) {
			t.Errorf("state call %#x = % x, %v; want zero bytes", cmd, out, err)
		}
	}
	// An event with the start value is no change, so the filter drops it.
	d.Inject([]Event{abs(0, 42), syn()}, fixedClock(1, 1))
	if got := drain(t, c); len(got) != 0 {
		t.Errorf("axis 0 with its start value passed: %+v", got)
	}
	d.Inject([]Event{abs(0, 43), syn()}, fixedClock(1, 1))
	if got := drain(t, c); len(got) != 2 {
		t.Errorf("axis 0 with a new value gave %d records, want 2", len(got))
	}
}

func TestOpenLimit(t *testing.T) {
	d := newDev(t)
	var clients []*Client
	for i := range 32 {
		c, err := d.Open(nil)
		if err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
		clients = append(clients, c)
	}
	if c, err := d.Open(nil); err != linuxerr.ENOSPC || c != nil {
		t.Fatalf("Open with 32 clients = %v, %v; want nil, ENOSPC", c, err)
	}
	clients[7].Close()
	clients[7].Close() // A second Close changes nothing.
	c, err := d.Open(nil)
	if err != nil {
		t.Fatalf("Open after a Close: %v", err)
	}
	if _, err := d.Open(nil); err != linuxerr.ENOSPC {
		t.Errorf("Open with 32 clients again = %v, want ENOSPC", err)
	}
	// The double Close above freed one place only.
	clients[7] = c
	for _, c := range clients {
		c.Close()
	}
	for i := range 32 {
		if _, err := d.Open(nil); err != nil {
			t.Fatalf("Open %d after all clients closed: %v", i, err)
		}
	}
}

func TestDestroyGivesENODEVAndHangup(t *testing.T) {
	d := newDev(t)
	var n1, n2 atomic.Int32
	var c1, c2 *Client
	// Each callback calls Readiness, which takes the lock of the client, and Ioctl and Inject,
	// which take the lock of the device. A callback that runs under one of these locks deadlocks.
	c1 = openClient(t, d, func() { n1.Add(1); reenter(d, c1) })
	c2 = openClient(t, d, func() { n2.Add(1); reenter(d, c2) })
	// wantNotified verifies how many times the notify function of each client ran.
	wantNotified := func(when string, want int32) {
		t.Helper()
		if n1.Load() != want || n2.Load() != want {
			t.Errorf("notify counts after %s = %d, %d; want %d, %d", when, n1.Load(), n2.Load(), want, want)
		}
	}

	if r, h := c1.Readiness(); r || h {
		t.Errorf("Readiness of an empty queue = %v, %v; want false, false", r, h)
	}
	within(t, "Inject", func() { d.Inject(frame(5), fixedClock(1, 2)) })
	if r, h := c1.Readiness(); !r || h {
		t.Errorf("Readiness with records = %v, %v; want true, false", r, h)
	}
	wantNotified("Inject", 1)
	drain(t, c2) // c1 keeps its records. c2 has an empty queue.

	within(t, "Destroy", d.Destroy)
	wantNotified("Destroy, which wakes each client", 2)
	within(t, "second Destroy", d.Destroy)
	wantNotified("a second Destroy", 2)

	for name, c := range map[string]*Client{"with records": c1, "with an empty queue": c2} {
		verifyDestroyedClient(t, name, c)
	}
	if c, err := d.Open(nil); err != linuxerr.ENODEV || c != nil {
		t.Errorf("Open after Destroy = %v, %v; want nil, ENODEV", c, err)
	}
	d.Inject(frame(6), fixedClock(3, 4))
	wantNotified("an Inject after Destroy, which calls no notify", 2)
	c1.Close()
	c2.Close()
}

// verifyDestroyedClient verifies that a client of a destroyed device gives
// ENODEV for each call, and that it is readable and hung up.
func verifyDestroyedClient(t *testing.T, name string, c *Client) {
	t.Helper()
	if _, err := c.Read(24); err != linuxerr.ENODEV {
		t.Errorf("Read %s after Destroy = %v, want ENODEV", name, err)
	}
	// A Linux kernel gives EPOLLIN, EPOLLERR, and EPOLLHUP from epoll_wait after the destroy.
	if r, h := c.Readiness(); !r || !h {
		t.Errorf("Readiness %s after Destroy = %v, %v; want true, true", name, r, h)
	}
	for _, cmd := range []uint32{cmdGetName, 0x80044501, 0x4004ff00, 0x80044601} {
		if out, ret, err := c.Ioctl(cmd, 0, nil); err != linuxerr.ENODEV || len(out) != 0 || ret != 0 {
			t.Errorf("Ioctl %#x %s after Destroy = % x, %d, %v; want no data, 0, ENODEV", cmd, name, out, ret, err)
		}
	}
}

func TestReadRejectsShortBuffer(t *testing.T) {
	d := newDev(t)
	c := openClient(t, d, nil)
	// Three records: the frame of axis 0, its report, and one more key event.
	d.Inject([]Event{abs(0, 5), syn(), key(0x1e, 1)}, fixedClock(9, 8))
	for _, n := range []int{-1, 0, 1, 10, 23} {
		if b, err := c.Read(n); err != linuxerr.EINVAL || len(b) != 0 {
			t.Errorf("Read(%d) = % x, %v; want no data, EINVAL", n, b, err)
		}
	}
	// A short buffer takes no record from the queue.
	b, err := c.Read(50)
	if err != nil || len(b) != 48 {
		t.Fatalf("Read(50) = %d bytes, %v; want 48 bytes, nil", len(b), err)
	}
	if got, want := events(decodeRecords(t, b)), []Event{abs(0, 5), syn()}; !equalEvents(got, want) {
		t.Errorf("Read(50) events = %+v, want %+v", got, want)
	}
	b, err = c.Read(24)
	if err != nil || len(b) != 24 {
		t.Fatalf("Read(24) = %d bytes, %v; want 24 bytes, nil", len(b), err)
	}
	if got, want := events(decodeRecords(t, b)), []Event{key(0x1e, 1)}; !equalEvents(got, want) {
		t.Errorf("Read(24) events = %+v, want %+v", got, want)
	}
	if b, err := c.Read(24); err != linuxerr.ErrWouldBlock || len(b) != 0 {
		t.Errorf("Read of an empty queue = % x, %v; want no data, ErrWouldBlock", b, err)
	}
	if b, err := c.Read(1 << 30); err != linuxerr.ErrWouldBlock || len(b) != 0 {
		t.Errorf("Read of a huge size from an empty queue = % x, %v; want no data, ErrWouldBlock", b, err)
	}
}

func TestClosedClientIsGone(t *testing.T) {
	d := newDev(t)
	var n atomic.Int32
	c := openClient(t, d, func() { n.Add(1) })
	c.Close()
	d.Inject(frame(1), fixedClock(1, 1))
	if n.Load() != 0 {
		t.Errorf("a closed client got a notify")
	}
	if _, err := c.Read(24); err != linuxerr.EBADF {
		t.Errorf("Read after Close = %v, want EBADF", err)
	}
	if _, _, err := c.Ioctl(cmdGrab, 1, nil); err != linuxerr.EBADF {
		t.Errorf("grab after Close = %v, want EBADF", err)
	}
	if r, h := c.Readiness(); r || h {
		t.Errorf("Readiness after Close = %v, %v; want false, false", r, h)
	}
	// The failed grab left no grab behind.
	other := openClient(t, d, nil)
	d.Inject(frame(2), fixedClock(1, 1))
	if got := drain(t, other); len(got) != 2 {
		t.Errorf("the other client got %d records, want 2", len(got))
	}
}

// TestNewDeviceSetsSynType follows a probe on a Linux kernel. The kernel sets the
// SYN type bit for a device whose setup sets the KEY type only.
func TestNewDeviceSetsSynType(t *testing.T) {
	d, err := NewDevice(Caps{Name: "one key", Types: bitmap(1), Keys: bitmap(0x1e)})
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	c := openClient(t, d, nil)
	out, ret, err := c.Ioctl(0x80084520, 0, nil)
	if want := []byte{0x03, 0, 0, 0, 0, 0, 0, 0}; err != nil || ret != 8 || !bytes.Equal(out, want) {
		t.Errorf("type bits = % x, %d, %v; want % x, 8, nil", out, ret, err, want)
	}
	// So the SYN_REPORT of a key event passes.
	d.Inject([]Event{key(0x1e, 1), syn()}, fixedClock(1, 1))
	if got, want := events(drain(t, c)), []Event{key(0x1e, 1), syn()}; !equalEvents(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}

	// A device without any type bit gets the SYN bit too.
	d, err = NewDevice(Caps{Name: "empty"})
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	out, _, err = openClient(t, d, nil).Ioctl(0x80084520, 0, nil)
	if want := []byte{0x01, 0, 0, 0, 0, 0, 0, 0}; err != nil || !bytes.Equal(out, want) {
		t.Errorf("type bits of an empty device = % x, %v; want % x", out, err, want)
	}
	// The device does not change the map of the caller.
	types := bitmap(1)
	if _, err := NewDevice(Caps{Name: "x", Types: types}); err != nil || types[0] != 0x02 {
		t.Errorf("NewDevice changed the map of the caller: % x, %v", types, err)
	}
}

// TestCloseRacingGrabLeavesNoGrab runs Ioctl calls that grab and release the
// grab, and a Close, in several goroutines. A grab must never stay with a closed
// client, so a new client can grab after all closes.
func TestCloseRacingGrabLeavesNoGrab(t *testing.T) {
	// The fault that this test finds needs two goroutines that run at once.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	const rounds, grabbers, calls = 30000, 3, 20
	for round := range rounds {
		d := newDev(t)
		c := openClient(t, d, nil)
		var start, done sync.WaitGroup
		start.Add(1)
		done.Add(grabbers + 1)
		for range grabbers {
			go func() {
				defer done.Done()
				start.Wait()
				for range calls {
					c.Ioctl(cmdGrab, 1, nil)
					c.Ioctl(cmdGrab, 0, nil)
				}
			}()
		}
		go func() {
			defer done.Done()
			start.Wait()
			c.Close()
		}()
		start.Done()
		done.Wait()

		next := openClient(t, d, nil)
		if _, _, err := next.Ioctl(cmdGrab, 1, nil); err != nil {
			t.Fatalf("round %d: grab by a new client = %v, want nil: a closed client keeps the grab", round, err)
		}
	}
}
