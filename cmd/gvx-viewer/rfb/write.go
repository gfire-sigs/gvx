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

package rfb

import (
	"encoding/binary"
	"errors"
	"image"
)

// ErrTextTooLong reports clipboard text that is above 1 MiB after the Latin-1 conversion.
var ErrTextTooLong = errors.New("rfb: the clipboard text is above 1 MiB")

// RequestUpdate asks the server for the pixels of r. It cuts r to the frame
// and sends nothing when the cut is empty. It is safe for concurrent use.
func (c *Conn) RequestUpdate(incremental bool, r image.Rectangle) error {
	w, h := c.Size()
	r = r.Intersect(image.Rect(0, 0, w, h))
	if r.Empty() {
		return nil
	}
	msg := make([]byte, 10)
	msg[0] = 3 // FramebufferUpdateRequest
	if incremental {
		msg[1] = 1
	}
	binary.BigEndian.PutUint16(msg[2:], uint16(r.Min.X))
	binary.BigEndian.PutUint16(msg[4:], uint16(r.Min.Y))
	binary.BigEndian.PutUint16(msg[6:], uint16(r.Dx()))
	binary.BigEndian.PutUint16(msg[8:], uint16(r.Dy()))
	return c.write(msg)
}

// SendKey sends a KeyEvent for keysym. The key is pressed when down is true.
// It is safe for concurrent use.
func (c *Conn) SendKey(keysym uint32, down bool) error {
	msg := make([]byte, 8)
	msg[0] = 4 // KeyEvent
	if down {
		msg[1] = 1
	}
	binary.BigEndian.PutUint32(msg[4:], keysym)
	return c.write(msg)
}

// SendPointer sends a PointerEvent with the pressed buttons in mask. It clamps
// x to 0 to w-1 and y to 0 to h-1 of the frame. It is safe for concurrent use.
func (c *Conn) SendPointer(mask uint8, x, y int) error {
	w, h := c.Size()
	msg := make([]byte, 6)
	msg[0] = 5 // PointerEvent
	msg[1] = mask
	binary.BigEndian.PutUint16(msg[2:], uint16(clampAxis(x, w)))
	binary.BigEndian.PutUint16(msg[4:], uint16(clampAxis(y, h)))
	return c.write(msg)
}

// clampAxis returns v limited to 0 to n-1. It returns 0 when n is 0 or less.
func clampAxis(v, n int) int {
	if n <= 0 || v < 0 {
		return 0
	}
	return min(v, n-1)
}

// SendCutText sends the clipboard text s. It replaces each CRLF with LF, and
// it converts the result to Latin-1. It returns ErrTextTooLong and sends
// nothing when the converted text is above 1 MiB. It is safe for concurrent use.
func (c *Conn) SendCutText(s string) error {
	text, err := encodeLatin1(s, maxText)
	if err != nil {
		return err
	}
	msg := make([]byte, 8, 8+len(text))
	msg[0] = 6 // ClientCutText
	binary.BigEndian.PutUint32(msg[4:], uint32(len(text)))
	msg = append(msg, text...)
	return c.write(msg)
}

// encodeLatin1 converts s to Latin-1 bytes while replacing CRLF with LF. A rune
// above U+00FF becomes '?'. Each invalid byte of UTF-8 becomes '?' too, because
// it decodes to U+FFFD. It enforces limit before allocating oversized buffers
// and returns ErrTextTooLong as soon as the output would exceed limit bytes.
func encodeLatin1(s string, limit int) ([]byte, error) {
	// Every output byte consumes at most 4 UTF-8 bytes (or 2 bytes for CRLF).
	if len(s) > 4*limit {
		return nil, ErrTextTooLong
	}
	b := make([]byte, 0, min(len(s), limit))
	for i, r := range s {
		if r == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			continue
		}
		if len(b) == limit {
			return nil, ErrTextTooLong
		}
		if r > 0xff {
			r = '?'
		}
		b = append(b, byte(r))
	}
	return b, nil
}
