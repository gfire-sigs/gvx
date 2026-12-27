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
	"runtime"
	"slices"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// newVFSKey returns a VFS object that only serves as the key of a table. The
// table map holds the object weakly, so the test keeps it alive.
func newVFSKey(t *testing.T) *vfs.VirtualFilesystem {
	t.Helper()
	v := new(vfs.VirtualFilesystem)
	t.Cleanup(func() { runtime.KeepAlive(v) })
	return v
}

// ueventLog records the events that a table sends. Each entry is the list of
// fields of one event.
type ueventLog struct {
	mu   sync.Mutex
	list [][]string
}

// send is the event sender of a table. It returns no wait function.
func (l *ueventLog) send(_ context.Context, fields []string) func(context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, slices.Clone(fields))
	return nil
}

// all returns the events that the log holds.
func (l *ueventLog) all() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.list)
}

// uinputdKeyText is the KEY value of the device of uinputd. A Linux kernel gives
// the bit map as 96 bytes: the key codes 1 to 255 and 0x14a. The 8 words
// of 64 bits are fffffffffffffffe, three words of all ones, a word of zero, and
// the word 400 (bit 10 of the word of the bits 320 to 383, which is the bit 0x14a).
const uinputdKeyText = "400 0 ffffffffffffffff ffffffffffffffff ffffffffffffffff fffffffffffffffe"

// eventsOfUinputd returns the fields of the two events of the device of uinputd for
// the action, without MODALIAS and SEQNUM. The values are those of the uevent
// files of a Linux kernel. The names are input0 and event0, with the
// numbers 13 and 64.
func eventsOfUinputd(action string) (input, event []string) {
	input = []string{
		action + "@/devices/virtual/input/input0",
		"ACTION=" + action,
		"DEVPATH=/devices/virtual/input/input0",
		"SUBSYSTEM=input",
		"PRODUCT=0/0/0/0",
		`NAME="redroid vinput"`,
		"PROP=2",
		"EV=f",
		"KEY=" + uinputdKeyText,
		"REL=103",
		"ABS=60000000000003",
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

func TestFormatBitmap(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []byte
		want string
	}{
		{"a nil map", nil, "0"},
		{"an empty map", []byte{}, "0"},
		{"one zero byte", []byte{0}, "0"},
		{"eight zero bytes", make([]byte, 8), "0"},
		// The four values of a Linux kernel.
		{"the event types of uinputd", bitmap(0, 1, 2, 3), "f"},
		{"the relative axes of uinputd", bitmap(0, 1, 8), "103"},
		{"the absolute axes of uinputd", bitmap(0, 1, 53, 54), "60000000000003"},
		{"the properties of uinputd", bitmap(1), "2"},
		{"the keys of uinputd", linuxKeyBits(t), uinputdKeyText},
		// The word rules of the uevent text: 64-bit words, no leading zeros, the highest
		// word that is not zero first, one space between words.
		{"the top bit of a word", bitmap(63), "8000000000000000"},
		{"the lowest bit of the second word", bitmap(64), "1 0"},
		{"a word of 1 is not padded", bitmap(0, 64), "1 1"},
		{"a word of zero between two words", bitmap(0, 128), "1 0 1"},
		{"a map that ends inside a word", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0x80}, "80 1"},
		{"zero words above the last bit are cut", append(bitmap(3), make([]byte, 16)...), "8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatBitmap(tc.in); got != tc.want {
				t.Errorf("FormatBitmap = %q, want %q", got, tc.want)
			}
		})
	}
}

// infoOf returns the DeviceInfo of the device of uinputd, as the table gives it.
func infoOf(t *testing.T) DeviceInfo {
	t.Helper()
	reg := Of(newVFSKey(t))
	h := mustAdd(t, reg, uinputdCaps())
	t.Cleanup(h.Remove)
	infos := reg.Devices()
	if len(infos) != 1 {
		t.Fatalf("Devices has %d entries, want 1", len(infos))
	}
	return infos[0]
}

func TestUeventFieldsOfUinputd(t *testing.T) {
	info := infoOf(t)
	for _, action := range []string{"add", "remove", "change"} {
		wantInput, wantEvent := eventsOfUinputd(action)
		gotInput, gotEvent := UeventFields(action, info)
		if !slices.Equal(gotInput, wantInput) {
			t.Errorf("%s: input fields:\n got %q\nwant %q", action, gotInput, wantInput)
		}
		if !slices.Equal(gotEvent, wantEvent) {
			t.Errorf("%s: event fields:\n got %q\nwant %q", action, gotEvent, wantEvent)
		}
	}
}

func TestUeventFieldsOrderAndSelection(t *testing.T) {
	// A device with every type that the fields name. The type bits are 0 to 5, 0x11,
	// 0x12, and 0x15, so EV is 26003f: bits 0 to 5 are 3f, and bits 17, 18, and 21 are 260000.
	caps := evdev.Caps{
		Name:  "everything",
		ID:    evdev.ID{Bustype: 3, Vendor: 0x1d6b, Product: 0x104, Version: 0x100},
		Types: bitmap(0, 1, 2, 3, 4, 5, 0x11, 0x12, 0x15),
		Keys:  bitmap(30),
		Rels:  bitmap(0),
		Abs:   bitmap(0),
		Msc:   bitmap(4),
		Sw:    bitmap(1),
		Led:   bitmap(2),
		Snd:   bitmap(1),
		Ff:    bitmap(0x50),
		Props: bitmap(0),
	}
	info := DeviceInfo{InputName: "input7", EventName: "event3", Minor: 67, Caps: caps}
	gotInput, gotEvent := UeventFields("add", info)
	wantInput := []string{
		"add@/devices/virtual/input/input7",
		"ACTION=add",
		"DEVPATH=/devices/virtual/input/input7",
		"SUBSYSTEM=input",
		"PRODUCT=3/1d6b/104/100",
		`NAME="everything"`,
		"PROP=1",
		"EV=26003f",
		"KEY=40000000",
		"REL=1",
		"ABS=1",
		"MSC=10",
		"LED=4",
		"SND=2",
		"FF=10000 0",
		"SW=2",
	}
	if !slices.Equal(gotInput, wantInput) {
		t.Errorf("input fields:\n got %q\nwant %q", gotInput, wantInput)
	}
	wantEvent := []string{
		"add@/devices/virtual/input/input7/event3",
		"ACTION=add",
		"DEVPATH=/devices/virtual/input/input7/event3",
		"SUBSYSTEM=input",
		"MAJOR=13",
		"MINOR=67",
		"DEVNAME=input/event3",
	}
	if !slices.Equal(gotEvent, wantEvent) {
		t.Errorf("event fields:\n got %q\nwant %q", gotEvent, wantEvent)
	}

	t.Run("a bit map without its type bit gives no field", func(t *testing.T) {
		caps := evdev.Caps{Name: "keys only", Types: bitmap(0, 1), Keys: bitmap(1), Rels: bitmap(0), Abs: bitmap(0), Led: bitmap(0)}
		got, _ := UeventFields("add", DeviceInfo{InputName: "input0", EventName: "event0", Minor: 64, Caps: caps})
		want := []string{
			"add@/devices/virtual/input/input0",
			"ACTION=add",
			"DEVPATH=/devices/virtual/input/input0",
			"SUBSYSTEM=input",
			"PRODUCT=0/0/0/0",
			`NAME="keys only"`,
			"PROP=0",
			"EV=3",
			"KEY=2",
		}
		if !slices.Equal(got, want) {
			t.Errorf("input fields:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("a type bit with an empty map gives the value 0", func(t *testing.T) {
		caps := evdev.Caps{Name: "empty", Types: bitmap(0, 1, 2)}
		got, _ := UeventFields("remove", DeviceInfo{InputName: "input0", EventName: "event0", Minor: 64, Caps: caps})
		want := []string{
			"remove@/devices/virtual/input/input0",
			"ACTION=remove",
			"DEVPATH=/devices/virtual/input/input0",
			"SUBSYSTEM=input",
			"PRODUCT=0/0/0/0",
			`NAME="empty"`,
			"PROP=0",
			"EV=7",
			"KEY=0",
			"REL=0",
		}
		if !slices.Equal(got, want) {
			t.Errorf("input fields:\n got %q\nwant %q", got, want)
		}
	})
}

func TestSetEventSenderAndNoSender(t *testing.T) {
	reg := Of(newVFSKey(t))
	h := mustAdd(t, reg, oneKeyCaps())
	t.Cleanup(h.Remove)

	// A table without a sender drops the events and does not panic.
	reg.sendUevents(nil, "add", h)

	var first, second ueventLog
	reg.SetEventSender(first.send)
	reg.sendUevents(nil, "add", h)
	if got := len(first.all()); got != 2 {
		t.Fatalf("first sender got %d events, want 2", got)
	}
	// A new sender replaces the old one.
	reg.SetEventSender(second.send)
	reg.sendUevents(nil, "remove", h)
	if got := len(first.all()); got != 2 {
		t.Errorf("first sender got %d events after the replacement, want 2", got)
	}
	if got := len(second.all()); got != 2 {
		t.Errorf("second sender got %d events, want 2", got)
	}
	// A nil sender removes the sender.
	reg.SetEventSender(nil)
	reg.sendUevents(nil, "add", h)
	if got := len(second.all()); got != 2 {
		t.Errorf("second sender got %d events after SetEventSender(nil), want 2", got)
	}
}

func TestSendUeventsOrder(t *testing.T) {
	reg := Of(newVFSKey(t))
	h := mustAdd(t, reg, uinputdCaps())
	t.Cleanup(h.Remove)
	var log ueventLog
	reg.SetEventSender(log.send)

	wantAddInput, wantAddEvent := eventsOfUinputd("add")
	wantRemoveInput, wantRemoveEvent := eventsOfUinputd("remove")
	reg.sendUevents(nil, "add", h)
	reg.sendUevents(nil, "remove", h)
	want := [][]string{wantAddInput, wantAddEvent, wantRemoveEvent, wantRemoveInput}
	got := log.all()
	if len(got) != len(want) {
		t.Fatalf("got %d events, want %d", len(got), len(want))
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("event %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}
