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

package main

import (
	"maps"
	"math"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// maxLines is the largest number of wheel lines that one scroll event sends on one axis.
const maxLines = 32

// maxTextRunes is the largest number of runes of one text event that the input reads.
// Control runes count too.
const maxTextRunes = 1024

// Wheel bits of the button mask of a PointerEvent. The bits for the X axis follow
// the table of the viewer design: a positive X sends 32, a negative X sends 64.
const (
	wheelUp    = 8
	wheelDown  = 16
	wheelLeft  = 32
	wheelRight = 64
)

// modClass is a group of the keys of one modifier: Shift, Control, Alt, or Meta.
type modClass int

const (
	noClass modClass = iota
	shiftClass
	ctrlClass
	altClass
	metaClass
)

// heldClasses lists the classes that a key press can hold, in the order of the table.
var heldClasses = []modClass{ctrlClass, altClass, metaClass}

// input turns the events of the window into client messages. The zero value is
// ready to use.
type input struct {
	keys   map[ggwd.Key]uint32 // sent keys that are down, and their symbols
	mask   uint8
	x, y   int
	sx, sy float64 // scroll lines that are not sent yet
	altGr  bool    // Right Alt was pressed with Control: the AltGr state
}

// key returns the messages of a key press or release. The modifiers of the event
// come first.
func (in *input) key(ev ggwd.KeyEvent) []message {
	out := in.sync(ev.Modifiers, ev.Key)
	if !ev.Pressed {
		return append(out, in.release(ev.Key)...)
	}
	return append(out, in.press(ev)...)
}

// sync returns the releases of the kept modifier keys whose class is up in m, in
// the order of the key number. The class of own, the key of the event, is excepted.
// The event of a mouse button or a scroll passes -1 as own. sync clears the AltGr
// state when Alt is up and own is not an Alt key.
func (in *input) sync(m ggwd.Mods, own ggwd.Key) []message {
	var out []message
	owned := classOf(own)
	for _, k := range slices.Sorted(maps.Keys(in.keys)) {
		c := classOf(k)
		if c == noClass || c == owned || modDown(c, m) {
			continue
		}
		out = append(out, keyMessage(in.keys[k], false))
		delete(in.keys, k)
	}
	if !m.Alt && owned != altClass {
		in.altGr = false
	}
	return out
}

// press returns the messages of a key press. A printable key sends its text
// through a TextEvent, so it sends nothing here, unless a chord holds.
func (in *input) press(ev ggwd.KeyEvent) []message {
	sym, ok := screen.KeySym(ev.Key)
	if !ok {
		return nil
	}
	if ev.Key == ggwd.KeyAltRight {
		if in.startsAltGr(ev.Modifiers) {
			in.altGr = true
			return nil
		}
		in.altGr = false
	}
	if kept, down := in.keys[ev.Key]; down {
		// A client repeats a held key by sending its press again.
		return []message{keyMessage(kept, true)}
	}
	if ev.Repeat {
		return nil
	}
	var out []message
	if !isModifierKey(ev.Key) && !in.altGr {
		out = in.held(ev.Modifiers)
	}
	if screen.Printable(ev.Key) && !in.chord() {
		return out
	}
	in.keep(ev.Key, sym)
	return append(out, keyMessage(sym, true))
}

// startsAltGr reports whether a press of Right Alt starts the AltGr state. Control
// must be down, and no Control key and no Right Alt key may be kept.
func (in *input) startsAltGr(m ggwd.Mods) bool {
	_, rightAltKept := in.keys[ggwd.KeyAltRight]
	return m.Ctrl && !rightAltKept && !in.classKept(ctrlClass)
}

// held presses and keeps the left key of each of Control, Alt, and Meta that m
// says is down, when no key of that class is kept. It returns the presses.
func (in *input) held(m ggwd.Mods) []message {
	var out []message
	for _, c := range heldClasses {
		if !modDown(c, m) || in.classKept(c) {
			continue
		}
		k := leftKey(c)
		sym, _ := screen.KeySym(k)
		in.keep(k, sym)
		out = append(out, keyMessage(sym, true))
	}
	return out
}

// release returns the release of a key that is down. It uses the symbol that
// the press sent, so the release matches the press. The release of Right Alt in
// the AltGr state only ends that state.
func (in *input) release(k ggwd.Key) []message {
	if k == ggwd.KeyAltRight && in.altGr {
		in.altGr = false
		return nil
	}
	sym, down := in.keys[k]
	if !down {
		return nil
	}
	delete(in.keys, k)
	return []message{keyMessage(sym, false)}
}

// keep records that the key k is down and sent with the symbol sym.
func (in *input) keep(k ggwd.Key, sym uint32) {
	if in.keys == nil {
		in.keys = make(map[ggwd.Key]uint32)
	}
	in.keys[k] = sym
}

// chord reports whether a Control, Alt, or Meta key is kept.
func (in *input) chord() bool {
	return slices.ContainsFunc(heldClasses, in.classKept)
}

// classKept reports whether a key of the class c is kept.
func (in *input) classKept(c modClass) bool {
	for k := range in.keys {
		if classOf(k) == c {
			return true
		}
	}
	return false
}

// text returns a press and a release for each rune of s. It returns nothing
// while a chord holds. It skips control runes and invalid UTF-8. It reads only
// the first maxTextRunes runes of s, and the rest of the event is dropped.
func (in *input) text(s string) []message {
	if in.chord() {
		return nil
	}
	var out []message
	n := 0
	for _, r := range s {
		if n == maxTextRunes {
			break
		}
		n++
		if r == utf8.RuneError || unicode.IsControl(r) {
			continue
		}
		sym := screen.RuneKeySym(r)
		out = append(out, keyMessage(sym, true), keyMessage(sym, false))
	}
	return out
}

// move stores the position of the pointer and returns a PointerEvent for it.
func (in *input) move(x, y int) []message {
	in.x, in.y = x, y
	return []message{in.pointer()}
}

// button stores the position and the state of a mouse button. It returns the
// releases of the modifiers that m says are up, then a PointerEvent for the buttons
// 1, 2, and 3 of the table. Other buttons send no PointerEvent.
func (in *input) button(b ggwd.MouseButton, pressed bool, x, y int, m ggwd.Mods) []message {
	out := in.sync(m, -1)
	in.x, in.y = x, y
	bit := buttonBit(b)
	if bit == 0 {
		return out
	}
	if pressed {
		in.mask |= bit
	} else {
		in.mask &^= bit
	}
	return append(out, in.pointer())
}

// scroll releases the modifiers that m says are up, adds the scroll of one event to
// the sums of the two axes, and sends each whole line as a press and a release of a
// wheel bit at the last position.
func (in *input) scroll(dx, dy float64, m ggwd.Mods) []message {
	out := in.sync(m, -1)
	in.sy += finite(dy)
	out = in.wheel(&in.sy, wheelUp, wheelDown, out)
	in.sx += finite(dx)
	out = in.wheel(&in.sx, wheelLeft, wheelRight, out)
	return out
}

// wheel appends the wheel lines of the sum to out and updates the sum. A positive
// sum uses the bit pos, and a negative sum uses the bit neg. The fraction below
// one line stays in the sum. More than maxLines lines drop the rest of the sum.
func (in *input) wheel(sum *float64, pos, neg uint8, out []message) []message {
	lines := math.Trunc(*sum)
	if lines == 0 {
		return out
	}
	bit := pos
	if lines < 0 {
		bit = neg
	}
	n := math.Abs(lines)
	if n > maxLines {
		n = maxLines
		*sum = 0
	} else {
		*sum -= lines
	}
	for range int(n) {
		out = append(out, in.pointerWith(in.mask|bit), in.pointer())
	}
	return out
}

// blur releases the keys that are down, releases the buttons, clears the scroll
// sums, and ends the AltGr state. It runs when the window loses the keyboard focus.
func (in *input) blur() []message {
	var out []message
	for _, k := range slices.Sorted(maps.Keys(in.keys)) {
		out = append(out, keyMessage(in.keys[k], false))
	}
	clear(in.keys)
	if in.mask != 0 {
		in.mask = 0
		out = append(out, in.pointer())
	}
	in.sx, in.sy = 0, 0
	in.altGr = false
	return out
}

// pointer returns a PointerEvent with the current mask and position.
func (in *input) pointer() message {
	return in.pointerWith(in.mask)
}

// pointerWith returns a PointerEvent with the mask m and the current position.
func (in *input) pointerWith(m uint8) message {
	return message{kind: msgPointer, mask: m, x: in.x, y: in.y}
}

// keyMessage returns a KeyEvent with the symbol sym.
func keyMessage(sym uint32, down bool) message {
	return message{kind: msgKey, keysym: sym, down: down}
}

// classOf returns the modifier class of a key. It returns noClass for any other
// key, and for -1, which mouse and scroll events pass.
func classOf(k ggwd.Key) modClass {
	switch k {
	case ggwd.KeyShift, ggwd.KeyShiftLeft, ggwd.KeyShiftRight:
		return shiftClass
	case ggwd.KeyControl, ggwd.KeyControlLeft, ggwd.KeyControlRight:
		return ctrlClass
	case ggwd.KeyAlt, ggwd.KeyAltLeft, ggwd.KeyAltRight:
		return altClass
	case ggwd.KeyMeta, ggwd.KeyMetaLeft, ggwd.KeyMetaRight:
		return metaClass
	}
	return noClass
}

// isModifierKey reports whether k is a modifier key. CapsLock counts as one.
func isModifierKey(k ggwd.Key) bool {
	return classOf(k) != noClass || k == ggwd.KeyCapsLock
}

// leftKey returns the left key of a class of heldClasses.
func leftKey(c modClass) ggwd.Key {
	switch c {
	case altClass:
		return ggwd.KeyAltLeft
	case metaClass:
		return ggwd.KeyMetaLeft
	}
	return ggwd.KeyControlLeft
}

// modDown reports whether the modifier of the class c is down in m.
func modDown(c modClass, m ggwd.Mods) bool {
	switch c {
	case shiftClass:
		return m.Shift
	case ctrlClass:
		return m.Ctrl
	case altClass:
		return m.Alt
	case metaClass:
		return m.Meta
	}
	return false
}

// buttonBit returns the mask bit of a mouse button, or 0 for a button without one.
func buttonBit(b ggwd.MouseButton) uint8 {
	switch b {
	case ggwd.MouseButtonLeft:
		return 1
	case ggwd.MouseButtonMiddle:
		return 2
	case ggwd.MouseButtonRight:
		return 4
	}
	return 0
}

// finite returns v, or 0 when v is NaN or infinite.
func finite(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}
