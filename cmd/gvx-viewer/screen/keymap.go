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

import "github.com/ironpark/ggwd"

// keyInfo is one row of keyTable.
type keyInfo struct {
	sym       uint32 // The X key symbol of the key.
	printable bool   // The key normally makes text.
}

// keyTable maps each physical key to its X key symbol and its printable flag.
var keyTable = map[ggwd.Key]keyInfo{
	// Letters.
	ggwd.KeyA: {0x61, true},
	ggwd.KeyB: {0x62, true},
	ggwd.KeyC: {0x63, true},
	ggwd.KeyD: {0x64, true},
	ggwd.KeyE: {0x65, true},
	ggwd.KeyF: {0x66, true},
	ggwd.KeyG: {0x67, true},
	ggwd.KeyH: {0x68, true},
	ggwd.KeyI: {0x69, true},
	ggwd.KeyJ: {0x6a, true},
	ggwd.KeyK: {0x6b, true},
	ggwd.KeyL: {0x6c, true},
	ggwd.KeyM: {0x6d, true},
	ggwd.KeyN: {0x6e, true},
	ggwd.KeyO: {0x6f, true},
	ggwd.KeyP: {0x70, true},
	ggwd.KeyQ: {0x71, true},
	ggwd.KeyR: {0x72, true},
	ggwd.KeyS: {0x73, true},
	ggwd.KeyT: {0x74, true},
	ggwd.KeyU: {0x75, true},
	ggwd.KeyV: {0x76, true},
	ggwd.KeyW: {0x77, true},
	ggwd.KeyX: {0x78, true},
	ggwd.KeyY: {0x79, true},
	ggwd.KeyZ: {0x7a, true},

	// Digits.
	ggwd.KeyDigit0: {0x30, true},
	ggwd.KeyDigit1: {0x31, true},
	ggwd.KeyDigit2: {0x32, true},
	ggwd.KeyDigit3: {0x33, true},
	ggwd.KeyDigit4: {0x34, true},
	ggwd.KeyDigit5: {0x35, true},
	ggwd.KeyDigit6: {0x36, true},
	ggwd.KeyDigit7: {0x37, true},
	ggwd.KeyDigit8: {0x38, true},
	ggwd.KeyDigit9: {0x39, true},

	// Function keys.
	ggwd.KeyF1:  {0xffbe, false},
	ggwd.KeyF2:  {0xffbf, false},
	ggwd.KeyF3:  {0xffc0, false},
	ggwd.KeyF4:  {0xffc1, false},
	ggwd.KeyF5:  {0xffc2, false},
	ggwd.KeyF6:  {0xffc3, false},
	ggwd.KeyF7:  {0xffc4, false},
	ggwd.KeyF8:  {0xffc5, false},
	ggwd.KeyF9:  {0xffc6, false},
	ggwd.KeyF10: {0xffc7, false},
	ggwd.KeyF11: {0xffc8, false},
	ggwd.KeyF12: {0xffc9, false},
	ggwd.KeyF13: {0xffca, false},
	ggwd.KeyF14: {0xffcb, false},
	ggwd.KeyF15: {0xffcc, false},
	ggwd.KeyF16: {0xffcd, false},
	ggwd.KeyF17: {0xffce, false},
	ggwd.KeyF18: {0xffcf, false},
	ggwd.KeyF19: {0xffd0, false},
	ggwd.KeyF20: {0xffd1, false},
	ggwd.KeyF21: {0xffd2, false},
	ggwd.KeyF22: {0xffd3, false},
	ggwd.KeyF23: {0xffd4, false},
	ggwd.KeyF24: {0xffd5, false},

	// Numpad digits.
	ggwd.KeyNumpad0: {0xffb0, true},
	ggwd.KeyNumpad1: {0xffb1, true},
	ggwd.KeyNumpad2: {0xffb2, true},
	ggwd.KeyNumpad3: {0xffb3, true},
	ggwd.KeyNumpad4: {0xffb4, true},
	ggwd.KeyNumpad5: {0xffb5, true},
	ggwd.KeyNumpad6: {0xffb6, true},
	ggwd.KeyNumpad7: {0xffb7, true},
	ggwd.KeyNumpad8: {0xffb8, true},
	ggwd.KeyNumpad9: {0xffb9, true},

	// Numpad operators.
	ggwd.KeyNumpadMultiply: {0xffaa, true},
	ggwd.KeyNumpadAdd:      {0xffab, true},
	ggwd.KeyNumpadSubtract: {0xffad, true},
	ggwd.KeyNumpadDecimal:  {0xffae, true},
	ggwd.KeyNumpadDivide:   {0xffaf, true},
	ggwd.KeyNumpadEnter:    {0xff8d, false},
	ggwd.KeyNumpadEqual:    {0xffbd, true},

	// Editing keys.
	ggwd.KeyBackspace: {0xff08, false},
	ggwd.KeyTab:       {0xff09, false},
	ggwd.KeyEnter:     {0xff0d, false},
	ggwd.KeyEscape:    {0xff1b, false},
	ggwd.KeyDelete:    {0xffff, false},

	// Navigation keys.
	ggwd.KeyHome:       {0xff50, false},
	ggwd.KeyArrowLeft:  {0xff51, false},
	ggwd.KeyArrowUp:    {0xff52, false},
	ggwd.KeyArrowRight: {0xff53, false},
	ggwd.KeyArrowDown:  {0xff54, false},
	ggwd.KeyPageUp:     {0xff55, false},
	ggwd.KeyPageDown:   {0xff56, false},
	ggwd.KeyEnd:        {0xff57, false},

	// Lock and system keys.
	ggwd.KeyInsert:      {0xff63, false},
	ggwd.KeyContextMenu: {0xff67, false},
	ggwd.KeyNumLock:     {0xff7f, false},
	ggwd.KeyScrollLock:  {0xff14, false},
	ggwd.KeyPause:       {0xff13, false},
	ggwd.KeyPrintScreen: {0xff61, false},
	ggwd.KeyCapsLock:    {0xffe5, false},

	// Side-specific modifier keys.
	ggwd.KeyShiftLeft:    {0xffe1, false},
	ggwd.KeyShiftRight:   {0xffe2, false},
	ggwd.KeyControlLeft:  {0xffe3, false},
	ggwd.KeyControlRight: {0xffe4, false},
	ggwd.KeyAltLeft:      {0xffe9, false},
	ggwd.KeyAltRight:     {0xffea, false},
	ggwd.KeyMetaLeft:     {0xffeb, false},
	ggwd.KeyMetaRight:    {0xffec, false},

	// Side-neutral modifier keys.
	ggwd.KeyShift:   {0xffe1, false},
	ggwd.KeyControl: {0xffe3, false},
	ggwd.KeyAlt:     {0xffe9, false},
	ggwd.KeyMeta:    {0xffeb, false},

	// Punctuation, first row.
	ggwd.KeySpace:         {0x20, true},
	ggwd.KeyMinus:         {0x2d, true},
	ggwd.KeyEqual:         {0x3d, true},
	ggwd.KeyBracketLeft:   {0x5b, true},
	ggwd.KeyBracketRight:  {0x5d, true},
	ggwd.KeyBackslash:     {0x5c, true},
	ggwd.KeyIntlBackslash: {0x3c, true},

	// Punctuation, second row.
	ggwd.KeySemicolon: {0x3b, true},
	ggwd.KeyQuote:     {0x27, true},
	ggwd.KeyBackquote: {0x60, true},
	ggwd.KeyComma:     {0x2c, true},
	ggwd.KeyPeriod:    {0x2e, true},
	ggwd.KeySlash:     {0x2f, true},
}

// KeySym returns the X key symbol of a physical key, or false.
func KeySym(k ggwd.Key) (uint32, bool) {
	info, ok := keyTable[k]
	return info.sym, ok
}

// Printable reports whether the key normally makes text.
func Printable(k ggwd.Key) bool {
	return keyTable[k].printable
}

// RuneKeySym returns the key symbol of a rune.
func RuneKeySym(r rune) uint32 {
	if r < 0 {
		return 0
	}
	// Printable ASCII and Latin-1 use the rune itself as the symbol.
	if (r >= 0x20 && r <= 0x7e) || (r >= 0xa0 && r <= 0xff) {
		return uint32(r)
	}
	// Other runes use the Unicode symbol range.
	return 0x01000000 + uint32(r)
}
