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
	"bytes"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// The event types and codes that the tests use. The numbers are those of a Linux kernel.
const (
	typSYN uint16 = 0
	typKEY uint16 = 1
	typABS uint16 = 3
)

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

// uinputdCaps is the device that uinputd creates on a Linux kernel. Its
// 256 key codes are 1 to 255 and 0x14a.
func uinputdCaps() evdev.Caps {
	keys := []int{0x14a}
	for k := 1; k < 256; k++ {
		keys = append(keys, k)
	}
	return evdev.Caps{
		Name:  "redroid vinput",
		Types: bitmap(0, 1, 2, 3),
		Keys:  bitmap(keys...),
		Rels:  bitmap(0, 1, 8),
		Abs:   bitmap(0, 1, 53, 54),
		Props: bitmap(1),
		AbsInfo: map[uint16]evdev.AbsInfo{
			0:  {Maximum: 720},
			1:  {Maximum: 1280},
			53: {Maximum: 720},
			54: {Maximum: 1280},
		},
	}
}

// oneKeyCaps is a small device of one key, like the devices of a Linux probe.
func oneKeyCaps() evdev.Caps {
	return evdev.Caps{Name: "one key", Types: bitmap(1), Keys: bitmap(0x1e)}
}

func ev(typ, code uint16, value int32) evdev.Event {
	return evdev.Event{Type: typ, Code: code, Value: value}
}

// frame is one touch frame: an axis change and its SYN_REPORT.
func frame(axis uint16, value int32) []evdev.Event {
	return []evdev.Event{ev(typABS, axis, value), ev(typSYN, 0, 0)}
}

// fixedClock returns the same time for every clock id.
func fixedClock(sec, usec int64) evdev.Clock {
	return func(int32) (int64, int64) { return sec, usec }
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

// mustAdd adds a device to reg.
func mustAdd(t testing.TB, reg *Registry, caps evdev.Caps) *Handle {
	t.Helper()
	h, err := reg.Add(caps)
	if err != nil {
		t.Fatalf("Add(%q): %v", caps.Name, err)
	}
	return h
}

// names returns the three numbers of a handle as one text, for example "input1 event1 65".
func names(h *Handle) string {
	return fmt.Sprintf("%s %s %d", h.InputName(), h.EventName(), h.Minor())
}

func TestTablesAreSeparate(t *testing.T) {
	v1, v2 := new(vfs.VirtualFilesystem), new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v1)
	defer runtime.KeepAlive(v2)
	r1, r2 := Of(v1), Of(v2)
	if r1 == r2 {
		t.Fatal("two VFS objects share one table")
	}
	if Of(v1) != r1 || Of(v2) != r2 {
		t.Fatal("a second call of Of gives another table for the same VFS")
	}

	h1 := mustAdd(t, r1, uinputdCaps())
	if got := r2.Devices(); len(got) != 0 {
		t.Errorf("the device of table 1 is visible in table 2: %+v", got)
	}
	if got := r1.Devices(); len(got) != 1 || got[0].InputName != "input0" {
		t.Errorf("table 1 lists %+v, want its one device input0", got)
	}

	// Table 2 has its own numbers. They start at input0 and event0 again.
	h2 := mustAdd(t, r2, uinputdCaps())
	if got, want := names(h2), "input0 event0 64"; got != want {
		t.Errorf("first device of table 2 = %q, want %q", got, want)
	}

	// A removal in table 1 leaves table 2 as it was.
	h1.Remove()
	if got := r1.Devices(); len(got) != 0 {
		t.Errorf("table 1 lists %+v after the removal", got)
	}
	if got := r2.Devices(); len(got) != 1 || got[0].EventName != "event0" {
		t.Errorf("table 2 lists %+v after a removal in table 1, want event0", got)
	}
}

// TestAddNumbering uses the numbers of a Linux probe: the input
// names grow, and the event numbers take the lowest free number.
func TestAddNumbering(t *testing.T) {
	t.Run("lowest free event number", func(t *testing.T) {
		v := new(vfs.VirtualFilesystem)
		defer runtime.KeepAlive(v)
		reg := Of(v)
		// Two devices, then a close of the first, then a new device: the input
		// names are input0, input1, input2, and the event nodes are event0,
		// event1, and event0 again.
		a := mustAdd(t, reg, oneKeyCaps())
		b := mustAdd(t, reg, oneKeyCaps())
		if got, want := names(a), "input0 event0 64"; got != want {
			t.Errorf("first device = %q, want %q", got, want)
		}
		if got, want := names(b), "input1 event1 65"; got != want {
			t.Errorf("second device = %q, want %q", got, want)
		}
		a.Remove()
		c := mustAdd(t, reg, oneKeyCaps())
		if got, want := names(c), "input2 event0 64"; got != want {
			t.Errorf("device after the removal = %q, want %q", got, want)
		}
		d := mustAdd(t, reg, oneKeyCaps())
		if got, want := names(d), "input3 event2 66"; got != want {
			t.Errorf("next device = %q, want %q", got, want)
		}

		// A second Remove of a handle does nothing. The event number of a stays
		// with c.
		a.Remove()
		e := mustAdd(t, reg, oneKeyCaps())
		if got, want := names(e), "input4 event3 67"; got != want {
			t.Errorf("device after a second Remove = %q, want %q", got, want)
		}
	})

	t.Run("the 33rd device gives ENOSPC", func(t *testing.T) {
		v := new(vfs.VirtualFilesystem)
		defer runtime.KeepAlive(v)
		reg := Of(v)
		var hs []*Handle
		for i := range 32 {
			h := mustAdd(t, reg, oneKeyCaps())
			want := fmt.Sprintf("input%d event%d %d", i, i, 64+i)
			if got := names(h); got != want {
				t.Fatalf("device %d = %q, want %q", i, got, want)
			}
			hs = append(hs, h)
		}
		if _, err := reg.Add(oneKeyCaps()); err != linuxerr.ENOSPC {
			t.Fatalf("33rd Add = %v, want ENOSPC", err)
		}
		// A removal frees one event number. The failed Add took no input number.
		hs[5].Remove()
		h := mustAdd(t, reg, oneKeyCaps())
		if got, want := names(h), "input32 event5 69"; got != want {
			t.Errorf("device after the removal = %q, want %q", got, want)
		}
		if got := len(reg.Devices()); got != 32 {
			t.Errorf("Devices lists %d devices, want 32", got)
		}
	})
}

func TestAddRejectsInvalidCaps(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	bad := oneKeyCaps()
	bad.Name = string(bytes.Repeat([]byte{'x'}, 80))
	if h, err := reg.Add(bad); err != linuxerr.EINVAL || h != nil {
		t.Fatalf("Add with a name of 80 bytes = %v, %v, want nil and EINVAL", h, err)
	}
	// A failed Add takes no number.
	h := mustAdd(t, reg, oneKeyCaps())
	if got, want := names(h), "input0 event0 64"; got != want {
		t.Errorf("first device after a failed Add = %q, want %q", got, want)
	}
}

func TestDevicesReturnsCopies(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	caps := uinputdCaps()
	caps.Phys = "phys0"
	caps.Uniq = "uniq0"
	caps.ID = evdev.ID{Bustype: 3, Vendor: 4, Product: 5, Version: 6}
	mustAdd(t, reg, oneKeyCaps())
	h := mustAdd(t, reg, caps)

	// The table does not keep the slices and the map of the caps of the caller.
	wantKeys := slices.Clone(caps.Keys)
	caps.Keys[0] ^= 0xff
	caps.Name = "changed"
	delete(caps.AbsInfo, 0)

	infos := reg.Devices()
	if len(infos) != 2 {
		t.Fatalf("Devices lists %d devices, want 2", len(infos))
	}
	// The order is the order of the event numbers.
	if infos[0].EventName != "event0" || infos[1].EventName != "event1" {
		t.Errorf("order of the devices = %s, %s", infos[0].EventName, infos[1].EventName)
	}
	got := infos[1]
	if got.InputName != h.InputName() || got.EventName != h.EventName() || got.Minor != h.Minor() {
		t.Errorf("DeviceInfo = %+v, want the names and the minor of the handle %s", got, names(h))
	}
	verifyCopiedCaps(t, got.Caps, wantKeys)

	// The caller of Devices cannot change the table.
	got.Caps.Keys[0] ^= 0xff
	got.Caps.Types[0] = 0
	got.Caps.AbsInfo[0] = evdev.AbsInfo{Maximum: 1}
	again := reg.Devices()[1]
	if !bytes.Equal(again.Caps.Keys, wantKeys) || again.Caps.Types[0] != 0x0f || again.Caps.AbsInfo[0].Maximum != 720 {
		t.Errorf("a change of the result of Devices reached the table: %+v", again.Caps)
	}
}

// verifyCopiedCaps verifies that got has the caps that TestDevicesReturnsCopies
// passed to Add, without the later changes of the caller.
func verifyCopiedCaps(t *testing.T, got evdev.Caps, wantKeys []byte) {
	t.Helper()
	if got.Name != "redroid vinput" || got.Phys != "phys0" || got.Uniq != "uniq0" {
		t.Errorf("strings of the caps = %q, %q, %q", got.Name, got.Phys, got.Uniq)
	}
	if got.ID != (evdev.ID{Bustype: 3, Vendor: 4, Product: 5, Version: 6}) {
		t.Errorf("ID = %+v", got.ID)
	}
	if !bytes.Equal(got.Keys, wantKeys) {
		t.Errorf("key bits changed with the caps of the caller")
	}
	if got.AbsInfo[0].Maximum != 720 || got.AbsInfo[54].Maximum != 1280 {
		t.Errorf("axis info = %+v", got.AbsInfo)
	}
}

// TestDevicesGivesTheKernelTypeBits reads the type bits of a device of one key.
// The kernel sets the SYN bit: the first byte is 03.
func TestDevicesGivesTheKernelTypeBits(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	mustAdd(t, reg, oneKeyCaps())
	if got := reg.Devices()[0].Caps.Types; len(got) == 0 || got[0] != 0x03 {
		t.Errorf("type bits = % x, want 03", got)
	}
	// An empty Types gives only the SYN bit.
	empty := evdev.Caps{Name: "empty"}
	mustAdd(t, reg, empty)
	if got := reg.Devices()[1].Caps.Types; len(got) == 0 || got[0] != 0x01 {
		t.Errorf("type bits of an empty device = % x, want 01", got)
	}
}

func TestHandleDeviceInjects(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	h := mustAdd(t, reg, uinputdCaps())
	if h.Device() == nil {
		t.Fatal("Device() is nil")
	}
	c, err := h.Device().Open(nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	h.Device().Inject(frame(0, 100), fixedClock(1, 2))
	if b, err := c.Read(24 * 8); err != nil || len(b) != 48 {
		t.Errorf("Read = %d bytes, %v, want 48 bytes", len(b), err)
	}
	// Remove destroys the device.
	h.Remove()
	if _, err := c.Read(24); err != linuxerr.ENODEV {
		t.Errorf("Read after Remove = %v, want ENODEV", err)
	}
	if _, err := h.Device().Open(nil); err != linuxerr.ENODEV {
		t.Errorf("Open after Remove = %v, want ENODEV", err)
	}
}

// TestRemoveNotifiesWithoutTheTableLock removes a device while a waiter of one
// of its clients reads the table. The waiter deadlocks if Remove holds a lock of
// the table across the wake-up.
func TestRemoveNotifiesWithoutTheTableLock(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	h := mustAdd(t, reg, oneKeyCaps())
	var woke int
	var mu sync.Mutex
	c, err := h.Device().Open(func() {
		reg.Devices()
		if h2, err := reg.Add(oneKeyCaps()); err == nil {
			h2.Remove()
		}
		mu.Lock()
		woke++
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()
	within(t, "Remove", h.Remove)
	mu.Lock()
	defer mu.Unlock()
	if woke == 0 {
		t.Error("Remove did not wake the client")
	}
}

func TestConcurrentAddRemove(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	const workers, rounds = 8, 300
	var mu sync.Mutex
	seen := make(map[string]bool)
	var wg sync.WaitGroup
	errs := make(chan string, workers*rounds)
	for range workers {
		wg.Go(func() {
			for range rounds {
				h, err := reg.Add(oneKeyCaps())
				if err != nil {
					errs <- fmt.Sprintf("Add: %v", err)
					return
				}
				mu.Lock()
				if seen[h.InputName()] {
					errs <- "the input name " + h.InputName() + " was given twice"
				}
				seen[h.InputName()] = true
				mu.Unlock()
				// Every live device has its own event number.
				live := map[string]bool{}
				for _, info := range reg.Devices() {
					if live[info.EventName] {
						errs <- "the event name " + info.EventName + " is in the list twice"
					}
					live[info.EventName] = true
				}
				h.Remove()
			}
		})
	}
	within(t, "the workers", wg.Wait)
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if got := reg.Devices(); len(got) != 0 {
		t.Errorf("%d devices stay after every Remove", len(got))
	}
	if len(seen) != workers*rounds {
		t.Errorf("%d input names, want %d", len(seen), workers*rounds)
	}
}

// fullCaps is a device that has every bit map and an axis info. A change of an
// empty map would show nothing, so each map has a bit.
func fullCaps() evdev.Caps {
	return evdev.Caps{
		Name:    "full",
		Phys:    "phys",
		Uniq:    "uniq",
		ID:      evdev.ID{Bustype: 1, Vendor: 2, Product: 3, Version: 4},
		Types:   bitmap(1, 2, 3, 4, 5, 0x11, 0x12, 0x15),
		Keys:    bitmap(0x1e, 0x14a),
		Rels:    bitmap(0, 8),
		Abs:     bitmap(0, 1),
		Msc:     bitmap(4),
		Sw:      bitmap(1),
		Led:     bitmap(0),
		Snd:     bitmap(1),
		Ff:      bitmap(0x50),
		Props:   bitmap(1),
		AbsInfo: map[uint16]evdev.AbsInfo{0: {Maximum: 720}, 1: {Maximum: 1280}},
	}
}

// TestDevicesClonesEveryMap changes each map of the Caps that Devices returned.
// The table must not change, so every bit map and the axis info are copies.
func TestDevicesClonesEveryMap(t *testing.T) {
	v := new(vfs.VirtualFilesystem)
	defer runtime.KeepAlive(v)
	reg := Of(v)
	mustAdd(t, reg, fullCaps())
	// The caps that the table must give. The kernel sets the SYN bit.
	want := fullCaps()
	want.Types[0] |= 1

	mutations := []struct {
		name   string
		mutate func(c *evdev.Caps)
	}{
		{"types", func(c *evdev.Caps) { c.Types[0] ^= 0xff }},
		{"keys", func(c *evdev.Caps) { c.Keys[0] ^= 0xff }},
		{"rels", func(c *evdev.Caps) { c.Rels[0] ^= 0xff }},
		{"abs", func(c *evdev.Caps) { c.Abs[0] ^= 0xff }},
		{"msc", func(c *evdev.Caps) { c.Msc[0] ^= 0xff }},
		{"sw", func(c *evdev.Caps) { c.Sw[0] ^= 0xff }},
		{"led", func(c *evdev.Caps) { c.Led[0] ^= 0xff }},
		{"snd", func(c *evdev.Caps) { c.Snd[0] ^= 0xff }},
		{"ff", func(c *evdev.Caps) { c.Ff[0] ^= 0xff }},
		{"props", func(c *evdev.Caps) { c.Props[0] ^= 0xff }},
		{"axis info", func(c *evdev.Caps) { c.AbsInfo[0] = evdev.AbsInfo{Maximum: 1}; delete(c.AbsInfo, 1) }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			got := reg.Devices()[0].Caps
			m.mutate(&got)
			if again := reg.Devices()[0].Caps; !reflect.DeepEqual(again, want) {
				t.Errorf("a change of %s reached the table:\n got %+v\nwant %+v", m.name, again, want)
			}
		})
	}
}
