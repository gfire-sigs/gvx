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
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/ironpark/ggwd"
)

// Modifier states of an event. Each event carries the state of the modifiers at that moment.
var (
	mNone    ggwd.Mods
	mCtrl    = ggwd.Mods{Ctrl: true}
	mAlt     = ggwd.Mods{Alt: true}
	mMeta    = ggwd.Mods{Meta: true}
	mShift   = ggwd.Mods{Shift: true}
	mCtrlAlt = ggwd.Mods{Ctrl: true, Alt: true}
)

// keyMsg returns the KeyEvent message of a symbol.
func keyMsg(sym uint32, down bool) message {
	return message{kind: msgKey, keysym: sym, down: down}
}

// ptrMsg returns the PointerEvent message of a mask and a position.
func ptrMsg(mask uint8, x, y int) message {
	return message{kind: msgPointer, mask: mask, x: x, y: y}
}

// kd returns the event of a key press with the modifiers m.
func kd(k ggwd.Key, m ggwd.Mods) ggwd.KeyEvent {
	return ggwd.KeyEvent{Key: k, Pressed: true, Modifiers: m}
}

// kr returns the event of an automatic repeat of a key press with the modifiers m.
func kr(k ggwd.Key, m ggwd.Mods) ggwd.KeyEvent {
	return ggwd.KeyEvent{Key: k, Pressed: true, Repeat: true, Modifiers: m}
}

// ku returns the event of a key release with the modifiers m.
func ku(k ggwd.Key, m ggwd.Mods) ggwd.KeyEvent {
	return ggwd.KeyEvent{Key: k, Modifiers: m}
}

// checkMessages reports an error when got and want differ.
func checkMessages(t *testing.T, got, want []message) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("messages\n got: %+v\nwant: %+v", got, want)
	}
}

// wheelX and wheelY are the pointer position of the wheel tests.
const wheelX, wheelY = 7, 9

// wheelPair returns the press and the release of one wheel bit at (wheelX, wheelY).
func wheelPair(bit, mask uint8) []message {
	return []message{ptrMsg(mask|bit, wheelX, wheelY), ptrMsg(mask, wheelX, wheelY)}
}

func TestInputKeyPress(t *testing.T) {
	t.Run("no symbol", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.Key(-1), mNone)), nil)
	})
	t.Run("printable key without chord", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyC, mNone)), nil)
		if len(in.keys) != 0 {
			t.Errorf("kept keys = %v, want none", in.keys)
		}
	})
	t.Run("special key sends the press", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyArrowLeft, mNone)), []message{keyMsg(0xff51, true)})
	})
	t.Run("repeat of a key that is not down", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kr(ggwd.KeyArrowLeft, mNone)), nil)
	})
	t.Run("repeat of a printable key with a chord that is not down", func(t *testing.T) {
		var in input
		in.key(kd(ggwd.KeyControlLeft, mCtrl))
		checkMessages(t, in.key(kr(ggwd.KeyC, mCtrl)), nil)
	})
	t.Run("held key sends the press again", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyArrowLeft, mNone)), []message{keyMsg(0xff51, true)})
		checkMessages(t, in.key(kr(ggwd.KeyArrowLeft, mNone)), []message{keyMsg(0xff51, true)})
	})
	t.Run("printable key with a chord", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlLeft, mCtrl)), []message{keyMsg(0xffe3, true)})
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, true)})
	})
}

func TestInputKeyRelease(t *testing.T) {
	t.Run("release of a key that is not down", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(ku(ggwd.KeyC, mNone)), nil)
	})
	t.Run("release uses the kept symbol", func(t *testing.T) {
		var in input
		in.key(kd(ggwd.KeyControlLeft, mCtrl))
		in.key(kd(ggwd.KeyC, mCtrl))
		checkMessages(t, in.key(ku(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, false)})
		if len(in.keys) != 1 {
			t.Errorf("kept keys = %v, want only Control", in.keys)
		}
	})
	t.Run("release sends the symbol that was kept, not a new lookup", func(t *testing.T) {
		var in input
		in.keys = map[ggwd.Key]uint32{ggwd.KeyA: 0x1234}
		checkMessages(t, in.key(ku(ggwd.KeyA, mNone)), []message{keyMsg(0x1234, false)})
	})
}

func TestInputCtrlC(t *testing.T) {
	t.Run("control released last", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlLeft, mCtrl)), []message{keyMsg(0xffe3, true)})
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, true)})
		checkMessages(t, in.key(ku(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, false)})
		checkMessages(t, in.key(ku(ggwd.KeyControlLeft, mNone)), []message{keyMsg(0xffe3, false)})
	})
	t.Run("control released first", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlLeft, mCtrl)), []message{keyMsg(0xffe3, true)})
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, true)})
		checkMessages(t, in.key(ku(ggwd.KeyControlLeft, mNone)), []message{keyMsg(0xffe3, false)})
		checkMessages(t, in.key(ku(ggwd.KeyC, mNone)), []message{keyMsg(0x63, false)})
		if len(in.keys) != 0 {
			t.Errorf("kept keys = %v, want none", in.keys)
		}
	})
}

func TestInputChordKeys(t *testing.T) {
	chords := []struct {
		name string
		key  ggwd.Key
		mods ggwd.Mods
	}{
		{"ControlLeft", ggwd.KeyControlLeft, mCtrl},
		{"ControlRight", ggwd.KeyControlRight, mCtrl},
		{"Control", ggwd.KeyControl, mCtrl},
		{"AltLeft", ggwd.KeyAltLeft, mAlt},
		{"AltRight", ggwd.KeyAltRight, mAlt},
		{"Alt", ggwd.KeyAlt, mAlt},
		{"MetaLeft", ggwd.KeyMetaLeft, mMeta},
		{"MetaRight", ggwd.KeyMetaRight, mMeta},
		{"Meta", ggwd.KeyMeta, mMeta},
	}
	for _, c := range chords {
		t.Run(c.name, func(t *testing.T) {
			var in input
			in.key(kd(c.key, c.mods))
			checkMessages(t, in.key(kd(ggwd.KeyX, c.mods)), []message{keyMsg(0x78, true)})
		})
	}
	t.Run("Shift is not a chord", func(t *testing.T) {
		var in input
		in.key(kd(ggwd.KeyShiftLeft, mShift))
		checkMessages(t, in.key(kd(ggwd.KeyX, mShift)), nil)
	})
}

func TestInputText(t *testing.T) {
	t.Run("ASCII rune", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("a"), []message{keyMsg(0x61, true), keyMsg(0x61, false)})
	})
	t.Run("text after a printable key sends only the rune", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyA, mNone)), nil)
		checkMessages(t, in.key(ku(ggwd.KeyA, mNone)), nil)
		checkMessages(t, in.text("a"), []message{keyMsg(0x61, true), keyMsg(0x61, false)})
	})
	t.Run("Latin-1 rune", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("\xc3\xa9"), []message{keyMsg(0xe9, true), keyMsg(0xe9, false)})
	})
	t.Run("Korean rune", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("\xea\xb0\x80"), []message{keyMsg(0x0100ac00, true), keyMsg(0x0100ac00, false)})
	})
	t.Run("control runes are skipped", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("\x01\n\x7f"), nil)
	})
	t.Run("invalid UTF-8 is skipped", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("\xff"), nil)
	})
	t.Run("control runes between letters", func(t *testing.T) {
		var in input
		checkMessages(t, in.text("a\x01b"), []message{
			keyMsg(0x61, true), keyMsg(0x61, false),
			keyMsg(0x62, true), keyMsg(0x62, false),
		})
	})
	t.Run("text with a chord is not sent", func(t *testing.T) {
		var in input
		in.key(kd(ggwd.KeyControlLeft, mCtrl))
		checkMessages(t, in.text("c"), nil)
	})
	t.Run("text is cut at 1024 runes", func(t *testing.T) {
		var in input
		got := in.text(strings.Repeat("a", 5000))
		if len(got) != 2048 {
			t.Fatalf("5000 runes gave %d messages, want 2048", len(got))
		}
		checkMessages(t, got[:2], []message{keyMsg(0x61, true), keyMsg(0x61, false)})
	})
	t.Run("control runes count toward the 1024 runes", func(t *testing.T) {
		var in input
		checkMessages(t, in.text(strings.Repeat("\x01", 1024)+"a"), nil)
	})
}

func TestInputPointer(t *testing.T) {
	var in input
	checkMessages(t, in.move(5, 6), []message{ptrMsg(0, 5, 6)})
	checkMessages(t, in.button(ggwd.MouseButtonLeft, true, 10, 11, mNone), []message{ptrMsg(1, 10, 11)})
	checkMessages(t, in.button(ggwd.MouseButtonLeft, true, 10, 11, mNone), []message{ptrMsg(1, 10, 11)}) // repeated press
	checkMessages(t, in.move(12, 13), []message{ptrMsg(1, 12, 13)})
	checkMessages(t, in.button(ggwd.MouseButtonMiddle, true, 12, 13, mNone), []message{ptrMsg(3, 12, 13)})
	checkMessages(t, in.button(ggwd.MouseButtonRight, true, 12, 13, mNone), []message{ptrMsg(7, 12, 13)})
	checkMessages(t, in.button(ggwd.MouseButtonLeft, false, 12, 13, mNone), []message{ptrMsg(6, 12, 13)})
	checkMessages(t, in.button(ggwd.MouseButton3, true, 14, 15, mNone), nil) // other buttons send nothing
	checkMessages(t, in.move(14, 15), []message{ptrMsg(6, 14, 15)})
	checkMessages(t, in.button(ggwd.MouseButtonLeft, false, 14, 15, mNone), []message{ptrMsg(6, 14, 15)}) // release of a button that is not down
	checkMessages(t, in.button(ggwd.MouseButtonMiddle, false, 14, 15, mNone), []message{ptrMsg(4, 14, 15)})
	checkMessages(t, in.button(ggwd.MouseButtonRight, false, 14, 15, mNone), []message{ptrMsg(0, 14, 15)})
}

func TestInputScroll(t *testing.T) {
	t.Run("three fractions make one line", func(t *testing.T) {
		var in input
		in.move(7, 9)
		checkMessages(t, in.scroll(0, 0.4, mNone), nil)
		checkMessages(t, in.scroll(0, 0.4, mNone), nil)
		checkMessages(t, in.scroll(0, 0.4, mNone), []message{ptrMsg(8, 7, 9), ptrMsg(0, 7, 9)})
		checkMessages(t, in.scroll(0, 0.8, mNone), []message{ptrMsg(8, 7, 9), ptrMsg(0, 7, 9)})
	})
	t.Run("direction of each axis", func(t *testing.T) {
		var in input
		in.move(7, 9)
		checkMessages(t, in.scroll(0, -1, mNone), wheelPair(16, 0))
		checkMessages(t, in.scroll(1, 0, mNone), wheelPair(32, 0))
		checkMessages(t, in.scroll(-1, 0, mNone), wheelPair(64, 0))
		checkMessages(t, in.scroll(0, 1, mNone), wheelPair(8, 0))
	})
	t.Run("both axes in one event", func(t *testing.T) {
		var in input
		in.move(7, 9)
		want := append(wheelPair(8, 0), wheelPair(32, 0)...)
		checkMessages(t, in.scroll(1, 1, mNone), want)
	})
	t.Run("wheel with a button held", func(t *testing.T) {
		var in input
		in.button(ggwd.MouseButtonLeft, true, 7, 9, mNone)
		checkMessages(t, in.scroll(0, 1, mNone), wheelPair(8, 1))
	})
	t.Run("33 lines in one event send 32", func(t *testing.T) {
		var in input
		in.move(7, 9)
		var want []message
		for range 32 {
			want = append(want, wheelPair(8, 0)...)
		}
		checkMessages(t, in.scroll(0, 33, mNone), want)
		checkMessages(t, in.scroll(0, 0.5, mNone), nil) // the rest of the sum is dropped
		checkMessages(t, in.scroll(0, 0.5, mNone), wheelPair(8, 0))
	})
	t.Run("NaN and infinity are ignored", func(t *testing.T) {
		var in input
		in.move(7, 9)
		checkMessages(t, in.scroll(math.NaN(), math.Inf(1), mNone), nil)
		checkMessages(t, in.scroll(math.Inf(-1), math.NaN(), mNone), nil)
		checkMessages(t, in.scroll(math.NaN(), 1, mNone), wheelPair(8, 0))
	})
}

func TestInputBlur(t *testing.T) {
	t.Run("releases keys in key order and clears the button", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlLeft, mCtrl)), []message{keyMsg(0xffe3, true)})
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, true)})
		checkMessages(t, in.button(ggwd.MouseButtonLeft, true, 3, 4, mCtrl), []message{ptrMsg(1, 3, 4)})
		checkMessages(t, in.blur(), []message{
			keyMsg(0x63, false),
			keyMsg(0xffe3, false),
			ptrMsg(0, 3, 4),
		})
		checkMessages(t, in.move(5, 6), []message{ptrMsg(0, 5, 6)})
		checkMessages(t, in.key(ku(ggwd.KeyC, mNone)), nil)
	})
	t.Run("clears the scroll sums", func(t *testing.T) {
		var in input
		in.move(1, 1)
		checkMessages(t, in.scroll(0, 0.9, mNone), nil)
		checkMessages(t, in.blur(), nil)
		checkMessages(t, in.scroll(0, 0.2, mNone), nil)
	})
	t.Run("without keys or buttons", func(t *testing.T) {
		var in input
		checkMessages(t, in.blur(), nil)
	})
}

func TestInputSync(t *testing.T) {
	t.Run("kept Meta is released by the event of a key that says Meta is up", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyMetaLeft, mMeta)), []message{keyMsg(0xffeb, true)})
		checkMessages(t, in.key(kd(ggwd.KeyA, mNone)), []message{keyMsg(0xffeb, false)})
		checkMessages(t, in.text("x"), []message{keyMsg(0x78, true), keyMsg(0x78, false)})
	})
	t.Run("kept Shift is released by a key event", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyShiftLeft, mShift)), []message{keyMsg(0xffe1, true)})
		checkMessages(t, in.key(kd(ggwd.KeyA, mNone)), []message{keyMsg(0xffe1, false)})
	})
	t.Run("kept Shift is released by a mouse button with all modifiers up", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyShiftLeft, mShift)), []message{keyMsg(0xffe1, true)})
		checkMessages(t, in.button(ggwd.MouseButtonLeft, true, 1, 2, mNone), []message{
			keyMsg(0xffe1, false),
			ptrMsg(1, 1, 2),
		})
	})
	t.Run("the release of ControlRight leaves Control left until the next event", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0xffe3, true), keyMsg(0x63, true)})
		checkMessages(t, in.key(ku(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, false)})
		// The event is excepted from its own class, so it releases nothing by itself.
		checkMessages(t, in.key(ku(ggwd.KeyControlRight, mNone)), nil)
		checkMessages(t, in.key(kd(ggwd.KeyB, mNone)), []message{keyMsg(0xffe3, false)})
		if len(in.keys) != 0 {
			t.Errorf("kept keys = %v, want none", in.keys)
		}
	})
}

func TestInputHeldModifier(t *testing.T) {
	t.Run("Ctrl held at the focus gain", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0xffe3, true), keyMsg(0x63, true)})
		checkMessages(t, in.key(ku(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, false)})
		checkMessages(t, in.key(ku(ggwd.KeyControlLeft, mNone)), []message{keyMsg(0xffe3, false)})
	})
	t.Run("Alt held", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyX, mAlt)), []message{keyMsg(0xffe9, true), keyMsg(0x78, true)})
		checkMessages(t, in.key(ku(ggwd.KeyX, mAlt)), []message{keyMsg(0x78, false)})
		checkMessages(t, in.key(ku(ggwd.KeyAltLeft, mNone)), []message{keyMsg(0xffe9, false)})
	})
	t.Run("Ctrl, Alt, and Meta held in that order", func(t *testing.T) {
		var in input
		all := ggwd.Mods{Ctrl: true, Alt: true, Meta: true}
		checkMessages(t, in.key(kd(ggwd.KeyX, all)), []message{
			keyMsg(0xffe3, true), keyMsg(0xffe9, true), keyMsg(0xffeb, true), keyMsg(0x78, true),
		})
	})
	t.Run("a kept key of the class suppresses the held key", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlRight, mCtrl)), []message{keyMsg(0xffe4, true)})
		checkMessages(t, in.key(kd(ggwd.KeyC, mCtrl)), []message{keyMsg(0x63, true)})
	})
	t.Run("Shift is not added", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyC, mShift)), nil)
	})
	t.Run("a modifier key adds no held key", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlRight, mCtrl)), []message{keyMsg(0xffe4, true)})
	})
	t.Run("CapsLock adds no held key", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyCapsLock, mCtrl)), []message{keyMsg(0xffe5, true)})
	})
}

func TestInputAltGr(t *testing.T) {
	t.Run("German AltGr+Q sends the text only", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), nil)
		checkMessages(t, in.key(kd(ggwd.KeyQ, mCtrlAlt)), nil)
		checkMessages(t, in.text("@"), []message{keyMsg(0x40, true), keyMsg(0x40, false)})
		checkMessages(t, in.key(ku(ggwd.KeyQ, mCtrlAlt)), nil)
		checkMessages(t, in.key(ku(ggwd.KeyAltRight, mNone)), nil)
		if in.altGr || len(in.keys) != 0 {
			t.Errorf("after AltGr: altGr = %v, kept keys = %v; want none", in.altGr, in.keys)
		}
	})
	t.Run("AltGr sends no Control key", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), nil)
		if len(in.keys) != 0 {
			t.Errorf("kept keys = %v, want none", in.keys)
		}
	})
	t.Run("US layout Right Alt is a normal Alt key", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mAlt)), []message{keyMsg(0xffea, true)})
		checkMessages(t, in.key(ku(ggwd.KeyAltRight, mNone)), []message{keyMsg(0xffea, false)})
	})
	t.Run("kept Control with Right Alt is Ctrl+Alt", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyControlLeft, mCtrl)), []message{keyMsg(0xffe3, true)})
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), []message{keyMsg(0xffea, true)})
		checkMessages(t, in.key(ku(ggwd.KeyAltRight, mCtrl)), []message{keyMsg(0xffea, false)})
		checkMessages(t, in.key(ku(ggwd.KeyControlLeft, mNone)), []message{keyMsg(0xffe3, false)})
	})
	t.Run("Korean Han/Eng key whose release never comes", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mNone)), []message{keyMsg(0xffea, true)})
		checkMessages(t, in.key(kd(ggwd.KeyA, mNone)), []message{keyMsg(0xffea, false)})
		checkMessages(t, in.text("\xea\xb0\x80"), []message{keyMsg(0x0100ac00, true), keyMsg(0x0100ac00, false)})
	})
	t.Run("an event with Alt up ends AltGr", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), nil)
		checkMessages(t, in.key(kd(ggwd.KeyA, mNone)), nil)
		checkMessages(t, in.key(kd(ggwd.KeyX, mCtrl)), []message{keyMsg(0xffe3, true), keyMsg(0x78, true)})
	})
	t.Run("blur ends AltGr", func(t *testing.T) {
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), nil)
		checkMessages(t, in.blur(), nil)
		checkMessages(t, in.key(kd(ggwd.KeyX, mCtrl)), []message{keyMsg(0xffe3, true), keyMsg(0x78, true)})
	})
	t.Run("blur ends AltGr when the next event says Alt is down", func(t *testing.T) {
		// An event with Alt down does not end AltGr in sync, so only blur can end it here.
		var in input
		checkMessages(t, in.key(kd(ggwd.KeyAltRight, mCtrlAlt)), nil)
		checkMessages(t, in.blur(), nil)
		checkMessages(t, in.key(kd(ggwd.KeyX, mCtrlAlt)), []message{keyMsg(0xffe3, true), keyMsg(0xffe9, true), keyMsg(0x78, true)})
	})
}
