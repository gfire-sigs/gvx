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
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
)

// eventSender holds the event sender of a table. The table keeps it behind an
// atomic pointer, so a send reads the sender without a lock.
type eventSender struct {
	fn func(ctx context.Context, fields []string) (wait func(context.Context))
}

// SetEventSender sets the function that sends one kernel event of an input
// device. The function gets the fields of the event without SEQNUM. It adds the
// sequence number, so that all events of the sandbox share one sequence. A nil fn
// removes the sender, and then the table drops its events.
//
// The function returns a wait function for the event, or nil. The wait function
// blocks until each reader of the event took it, for a limited time. Only the
// create call of /dev/uinput runs it, after both add events.
//
// The table never holds its own lock mu while it calls the sender. A Resend holds
// the send lock of its device, for reading, while it calls the sender. The lock
// order is Handle.sendMu (read), then the mutex of the uevent sender, then the
// multicast lock of the network namespace. The sender must not call Resend or
// RemoveThen of the same device. A caller runs a wait function without any of
// these locks, without the lock of its /dev/uinput file, and after the end of
// its turn.
func (r *Registry) SetEventSender(fn func(ctx context.Context, fields []string) (wait func(context.Context))) {
	if fn == nil {
		r.sender.Store(nil)
		return
	}
	r.sender.Store(&eventSender{fn: fn})
}

// sendUevents sends the two events of action for the device of h. The remove
// action sends the event of the event file first, then the event of the input
// device. Every other action sends the input device first.
//
// It returns the wait function of the second event, or nil. A reader gets the
// datagrams of a socket in order. So a reader that took the second event took
// the first event too. For an add action, the second event names the event file,
// and its reader makes the node of the file.
func (r *Registry) sendUevents(ctx context.Context, action string, h *Handle) (wait func(context.Context)) {
	s := r.sender.Load()
	if s == nil {
		return nil
	}
	input, event := UeventFields(action, h.deviceInfo())
	if action == "remove" {
		s.fn(ctx, event)
		return s.fn(ctx, input)
	}
	s.fn(ctx, input)
	return s.fn(ctx, event)
}

// deviceInfo returns the description of the device of h. The Caps field shares
// its bit maps with h, so the caller must not change them.
func (h *Handle) deviceInfo() DeviceInfo {
	return DeviceInfo{
		InputName: h.InputName(),
		EventName: h.EventName(),
		Minor:     h.Minor(),
		Caps:      h.caps,
	}
}

// typeFields lists the bit map fields of the event of an input device, in the
// order of that event. A field appears only when its event type bit is set.
var typeFields = []struct {
	key  string
	typ  uint16
	bits func(c *evdev.Caps) []byte
}{
	{"KEY", evdev.EvKey, func(c *evdev.Caps) []byte { return c.Keys }},
	{"REL", evdev.EvRel, func(c *evdev.Caps) []byte { return c.Rels }},
	{"ABS", evdev.EvAbs, func(c *evdev.Caps) []byte { return c.Abs }},
	{"MSC", evdev.EvMsc, func(c *evdev.Caps) []byte { return c.Msc }},
	{"LED", evdev.EvLed, func(c *evdev.Caps) []byte { return c.Led }},
	{"SND", evdev.EvSnd, func(c *evdev.Caps) []byte { return c.Snd }},
	{"FF", evdev.EvFf, func(c *evdev.Caps) []byte { return c.Ff }},
	{"SW", evdev.EvSw, func(c *evdev.Caps) []byte { return c.Sw }},
}

// UeventFields returns the fields of the two kernel events of an input device,
// without SEQNUM and without MODALIAS: the event of the input device and the
// event of its event file. The values follow the uevent files of a Linux kernel.
// The caller sends the events of an add action in the order input,
// event, and the events of a remove action in the order event, input.
func UeventFields(action string, info DeviceInfo) (input, event []string) {
	inputPath := SysfsDir + "/" + info.InputName
	eventPath := inputPath + "/" + info.EventName
	c := &info.Caps
	input = []string{
		action + "@" + inputPath,
		"ACTION=" + action,
		"DEVPATH=" + inputPath,
		"SUBSYSTEM=input",
		"PRODUCT=" + productText(c.ID),
		`NAME="` + c.Name + `"`,
		"PROP=" + FormatBitmap(c.Props),
		"EV=" + FormatBitmap(c.Types),
	}
	for _, tf := range typeFields {
		if bitSet(c.Types, int(tf.typ)) {
			input = append(input, tf.key+"="+FormatBitmap(tf.bits(c)))
		}
	}
	event = []string{
		action + "@" + eventPath,
		"ACTION=" + action,
		"DEVPATH=" + eventPath,
		"SUBSYSTEM=input",
		"MAJOR=" + strconv.Itoa(Major),
		"MINOR=" + strconv.FormatUint(uint64(info.Minor), 10),
		"DEVNAME=input/" + info.EventName,
	}
	return input, event
}

// productText returns the four IDs as lowercase hexadecimal numbers without
// leading zeros, separated by slashes.
func productText(id evdev.ID) string {
	parts := [...]uint16{id.Bustype, id.Vendor, id.Product, id.Version}
	var sb strings.Builder
	for i, p := range parts {
		if i > 0 {
			sb.WriteByte('/')
		}
		sb.WriteString(strconv.FormatUint(uint64(p), 16))
	}
	return sb.String()
}

// bitSet reports whether bit n of the bit map m is set. A bit beyond the map is not set.
func bitSet(m []byte, n int) bool {
	return n >= 0 && n/8 < len(m) && m[n/8]&(1<<(n%8)) != 0
}

// FormatBitmap returns the text of a bit map as the kernel prints it in a
// uevent and in the files of sysfs. The map is a list of 64-bit words, and
// byte n of the map is bits 8*(n%8) to 8*(n%8)+7 of word n/8. The text has the
// words in lowercase hexadecimal without leading zeros. The highest word that
// is not zero comes first, word 0 comes last, and one space separates the words.
// An empty map, and a map of only zero bits, give "0".
func FormatBitmap(m []byte) string {
	words := make([]uint64, (len(m)+7)/8)
	for i, b := range m {
		words[i/8] |= uint64(b) << (8 * (i % 8))
	}
	top := len(words) - 1
	for top >= 0 && words[top] == 0 {
		top--
	}
	if top < 0 {
		return "0"
	}
	var sb strings.Builder
	for i := top; i >= 0; i-- {
		if i != top {
			sb.WriteByte(' ')
		}
		sb.WriteString(strconv.FormatUint(words[i], 16))
	}
	return sb.String()
}
