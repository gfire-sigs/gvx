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

package screen

import (
	"testing"

	"github.com/ironpark/ggwd"
)

// TestKeySymAll verifies that each physical key has a symbol and that other values have none.
func TestKeySymAll(t *testing.T) {
	count := 0
	for k := ggwd.Key(0); k <= ggwd.KeyMax; k++ {
		sym, ok := KeySym(k)
		if !ok || sym == 0 {
			t.Errorf("KeySym(%d) = %#x, %t; want a symbol", k, sym, ok)
			continue
		}
		count++
	}
	if count != 122 {
		t.Errorf("%d keys have a symbol; want 122", count)
	}
	for _, k := range []ggwd.Key{-1, ggwd.KeyMax + 1, 100000} {
		if sym, ok := KeySym(k); sym != 0 || ok {
			t.Errorf("KeySym(%d) = %#x, %t; want 0, false", k, sym, ok)
		}
	}
}

// TestKeySymTable verifies the symbol of each key against literal values.
func TestKeySymTable(t *testing.T) {
	tests := []struct {
		key ggwd.Key
		sym uint32
	}{
		// Letters.
		{ggwd.KeyA, 0x61},
		{ggwd.KeyB, 0x62},
		{ggwd.KeyC, 0x63},
		{ggwd.KeyD, 0x64},
		{ggwd.KeyE, 0x65},
		{ggwd.KeyF, 0x66},
		{ggwd.KeyG, 0x67},
		{ggwd.KeyH, 0x68},
		{ggwd.KeyI, 0x69},
		{ggwd.KeyJ, 0x6a},
		{ggwd.KeyK, 0x6b},
		{ggwd.KeyL, 0x6c},
		{ggwd.KeyM, 0x6d},
		{ggwd.KeyN, 0x6e},
		{ggwd.KeyO, 0x6f},
		{ggwd.KeyP, 0x70},
		{ggwd.KeyQ, 0x71},
		{ggwd.KeyR, 0x72},
		{ggwd.KeyS, 0x73},
		{ggwd.KeyT, 0x74},
		{ggwd.KeyU, 0x75},
		{ggwd.KeyV, 0x76},
		{ggwd.KeyW, 0x77},
		{ggwd.KeyX, 0x78},
		{ggwd.KeyY, 0x79},
		{ggwd.KeyZ, 0x7a},

		// Digits.
		{ggwd.KeyDigit0, 0x30},
		{ggwd.KeyDigit1, 0x31},
		{ggwd.KeyDigit2, 0x32},
		{ggwd.KeyDigit3, 0x33},
		{ggwd.KeyDigit4, 0x34},
		{ggwd.KeyDigit5, 0x35},
		{ggwd.KeyDigit6, 0x36},
		{ggwd.KeyDigit7, 0x37},
		{ggwd.KeyDigit8, 0x38},
		{ggwd.KeyDigit9, 0x39},

		// Function keys.
		{ggwd.KeyF1, 0xffbe},
		{ggwd.KeyF2, 0xffbf},
		{ggwd.KeyF3, 0xffc0},
		{ggwd.KeyF4, 0xffc1},
		{ggwd.KeyF5, 0xffc2},
		{ggwd.KeyF6, 0xffc3},
		{ggwd.KeyF7, 0xffc4},
		{ggwd.KeyF8, 0xffc5},
		{ggwd.KeyF9, 0xffc6},
		{ggwd.KeyF10, 0xffc7},
		{ggwd.KeyF11, 0xffc8},
		{ggwd.KeyF12, 0xffc9},
		{ggwd.KeyF13, 0xffca},
		{ggwd.KeyF14, 0xffcb},
		{ggwd.KeyF15, 0xffcc},
		{ggwd.KeyF16, 0xffcd},
		{ggwd.KeyF17, 0xffce},
		{ggwd.KeyF18, 0xffcf},
		{ggwd.KeyF19, 0xffd0},
		{ggwd.KeyF20, 0xffd1},
		{ggwd.KeyF21, 0xffd2},
		{ggwd.KeyF22, 0xffd3},
		{ggwd.KeyF23, 0xffd4},
		{ggwd.KeyF24, 0xffd5},

		// Numpad digits.
		{ggwd.KeyNumpad0, 0xffb0},
		{ggwd.KeyNumpad1, 0xffb1},
		{ggwd.KeyNumpad2, 0xffb2},
		{ggwd.KeyNumpad3, 0xffb3},
		{ggwd.KeyNumpad4, 0xffb4},
		{ggwd.KeyNumpad5, 0xffb5},
		{ggwd.KeyNumpad6, 0xffb6},
		{ggwd.KeyNumpad7, 0xffb7},
		{ggwd.KeyNumpad8, 0xffb8},
		{ggwd.KeyNumpad9, 0xffb9},

		// Numpad operators.
		{ggwd.KeyNumpadMultiply, 0xffaa},
		{ggwd.KeyNumpadAdd, 0xffab},
		{ggwd.KeyNumpadSubtract, 0xffad},
		{ggwd.KeyNumpadDecimal, 0xffae},
		{ggwd.KeyNumpadDivide, 0xffaf},
		{ggwd.KeyNumpadEnter, 0xff8d},
		{ggwd.KeyNumpadEqual, 0xffbd},

		// Editing keys.
		{ggwd.KeyBackspace, 0xff08},
		{ggwd.KeyTab, 0xff09},
		{ggwd.KeyEnter, 0xff0d},
		{ggwd.KeyEscape, 0xff1b},
		{ggwd.KeyDelete, 0xffff},

		// Navigation keys.
		{ggwd.KeyHome, 0xff50},
		{ggwd.KeyArrowLeft, 0xff51},
		{ggwd.KeyArrowUp, 0xff52},
		{ggwd.KeyArrowRight, 0xff53},
		{ggwd.KeyArrowDown, 0xff54},
		{ggwd.KeyPageUp, 0xff55},
		{ggwd.KeyPageDown, 0xff56},
		{ggwd.KeyEnd, 0xff57},

		// Lock and system keys.
		{ggwd.KeyInsert, 0xff63},
		{ggwd.KeyContextMenu, 0xff67},
		{ggwd.KeyNumLock, 0xff7f},
		{ggwd.KeyScrollLock, 0xff14},
		{ggwd.KeyPause, 0xff13},
		{ggwd.KeyPrintScreen, 0xff61},
		{ggwd.KeyCapsLock, 0xffe5},

		// Side-specific modifier keys.
		{ggwd.KeyShiftLeft, 0xffe1},
		{ggwd.KeyShiftRight, 0xffe2},
		{ggwd.KeyControlLeft, 0xffe3},
		{ggwd.KeyControlRight, 0xffe4},
		{ggwd.KeyAltLeft, 0xffe9},
		{ggwd.KeyAltRight, 0xffea},
		{ggwd.KeyMetaLeft, 0xffeb},
		{ggwd.KeyMetaRight, 0xffec},

		// Side-neutral modifier keys.
		{ggwd.KeyShift, 0xffe1},
		{ggwd.KeyControl, 0xffe3},
		{ggwd.KeyAlt, 0xffe9},
		{ggwd.KeyMeta, 0xffeb},

		// Punctuation, first row.
		{ggwd.KeySpace, 0x20},
		{ggwd.KeyMinus, 0x2d},
		{ggwd.KeyEqual, 0x3d},
		{ggwd.KeyBracketLeft, 0x5b},
		{ggwd.KeyBracketRight, 0x5d},
		{ggwd.KeyBackslash, 0x5c},
		{ggwd.KeyIntlBackslash, 0x3c},

		// Punctuation, second row.
		{ggwd.KeySemicolon, 0x3b},
		{ggwd.KeyQuote, 0x27},
		{ggwd.KeyBackquote, 0x60},
		{ggwd.KeyComma, 0x2c},
		{ggwd.KeyPeriod, 0x2e},
		{ggwd.KeySlash, 0x2f},
	}
	for _, tc := range tests {
		sym, ok := KeySym(tc.key)
		if !ok || sym != tc.sym {
			t.Errorf("KeySym(%v) = %#x, %t; want %#x, true", tc.key, sym, ok, tc.sym)
		}
	}
}

// TestKeySymUnique verifies that only the side-neutral keys share a symbol with another key.
func TestKeySymUnique(t *testing.T) {
	// Each side-neutral key shares the symbol of its left key.
	neutral := [][2]ggwd.Key{
		{ggwd.KeyShiftLeft, ggwd.KeyShift},
		{ggwd.KeyControlLeft, ggwd.KeyControl},
		{ggwd.KeyAltLeft, ggwd.KeyAlt},
		{ggwd.KeyMetaLeft, ggwd.KeyMeta},
	}
	first := make(map[uint32]ggwd.Key)
	for k := ggwd.Key(0); k <= ggwd.KeyMax; k++ {
		sym, ok := KeySym(k)
		if !ok {
			// TestKeySymAll reports a key without a symbol.
			continue
		}
		prev, dup := first[sym]
		if !dup {
			first[sym] = k
			continue
		}
		if !isNeutralPair(neutral, prev, k) {
			t.Errorf("%v and %v share the symbol %#x", prev, k, sym)
		}
	}
}

// isNeutralPair reports whether a and b are a side-neutral key and its left key, in either order.
func isNeutralPair(pairs [][2]ggwd.Key, a, b ggwd.Key) bool {
	for _, p := range pairs {
		if (p[0] == a && p[1] == b) || (p[0] == b && p[1] == a) {
			return true
		}
	}
	return false
}

// TestKeyPrintable verifies the exact set of keys that normally make text.
func TestKeyPrintable(t *testing.T) {
	printable := []ggwd.Key{
		// Letters.
		ggwd.KeyA, ggwd.KeyB, ggwd.KeyC, ggwd.KeyD, ggwd.KeyE, ggwd.KeyF, ggwd.KeyG,
		ggwd.KeyH, ggwd.KeyI, ggwd.KeyJ, ggwd.KeyK, ggwd.KeyL, ggwd.KeyM, ggwd.KeyN,
		ggwd.KeyO, ggwd.KeyP, ggwd.KeyQ, ggwd.KeyR, ggwd.KeyS, ggwd.KeyT, ggwd.KeyU,
		ggwd.KeyV, ggwd.KeyW, ggwd.KeyX, ggwd.KeyY, ggwd.KeyZ,

		// Digits.
		ggwd.KeyDigit0, ggwd.KeyDigit1, ggwd.KeyDigit2, ggwd.KeyDigit3, ggwd.KeyDigit4,
		ggwd.KeyDigit5, ggwd.KeyDigit6, ggwd.KeyDigit7, ggwd.KeyDigit8, ggwd.KeyDigit9,

		// Punctuation, first and second rows.
		ggwd.KeySpace, ggwd.KeyMinus, ggwd.KeyEqual, ggwd.KeyBracketLeft,
		ggwd.KeyBracketRight, ggwd.KeyBackslash, ggwd.KeyIntlBackslash,
		ggwd.KeySemicolon, ggwd.KeyQuote, ggwd.KeyBackquote, ggwd.KeyComma,
		ggwd.KeyPeriod, ggwd.KeySlash,

		// Numpad digits.
		ggwd.KeyNumpad0, ggwd.KeyNumpad1, ggwd.KeyNumpad2, ggwd.KeyNumpad3, ggwd.KeyNumpad4,
		ggwd.KeyNumpad5, ggwd.KeyNumpad6, ggwd.KeyNumpad7, ggwd.KeyNumpad8, ggwd.KeyNumpad9,

		// Numpad operators.
		ggwd.KeyNumpadMultiply, ggwd.KeyNumpadAdd, ggwd.KeyNumpadSubtract,
		ggwd.KeyNumpadDecimal, ggwd.KeyNumpadDivide, ggwd.KeyNumpadEqual,
	}
	want := make(map[ggwd.Key]bool, len(printable))
	for _, k := range printable {
		if want[k] {
			t.Errorf("%v is listed twice", k)
		}
		want[k] = true
	}
	if len(want) != 65 {
		t.Fatalf("the list has %d keys; want 65", len(want))
	}
	for k := ggwd.Key(0); k <= ggwd.KeyMax; k++ {
		if got := Printable(k); got != want[k] {
			t.Errorf("Printable(%v) = %t; want %t", k, got, want[k])
		}
	}
	for _, k := range []ggwd.Key{ggwd.KeyNumpadEnter, ggwd.KeyEnter, ggwd.KeyTab, ggwd.KeyBackspace, ggwd.KeyDelete, ggwd.KeyEscape, -1, ggwd.KeyMax + 1} {
		if Printable(k) {
			t.Errorf("Printable(%d) = true; want false", k)
		}
	}
}

// TestKeyRune verifies the key symbol of each rune.
func TestKeyRune(t *testing.T) {
	tests := []struct {
		r    rune
		want uint32
	}{
		{'a', 0x61},
		{'A', 0x41},
		{' ', 0x20},
		{'~', 0x7e},
		{0x7f, 0x0100007f},
		{0x80, 0x01000080},
		{0x9f, 0x0100009f},
		{0xa0, 0xa0},
		{'é', 0xe9},
		{'ÿ', 0xff},
		{0x100, 0x01000100},
		{'가', 0x0100ac00},
		{'\U0001f600', 0x0101f600},
		{'\n', 0x0100000a},
		{-1, 0},
	}
	for _, tc := range tests {
		if got := RuneKeySym(tc.r); got != tc.want {
			t.Errorf("RuneKeySym(%d) = %#x; want %#x", tc.r, got, tc.want)
		}
	}
}
