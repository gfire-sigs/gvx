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
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	// maxSide is the largest width or height of a frame, in pixels.
	maxSide = 8192
	// maxText is the largest name, reason, or clipboard text, in bytes.
	maxText = 1 << 20

	// Encoding numbers of the rectangles of a FramebufferUpdate.
	encRaw         = 0
	encCopyRect    = 1
	encZRLE        = 16
	encDesktopSize = -223
)

// Conn is one RFB connection.
type Conn struct {
	// Name is the desktop name of the server.
	Name string

	rw      io.ReadWriter
	br      *bufio.Reader
	version int // 3, 7, or 8

	wmu sync.Mutex // protects writes to rw

	smu  sync.Mutex // protects w and h
	w, h int

	z zrle // ZRLE state, used only by ReadMessage
}

// Size returns the current size of the frame. It is safe for concurrent use.
func (c *Conn) Size() (w, h int) {
	c.smu.Lock()
	defer c.smu.Unlock()
	return c.w, c.h
}

// readU8 reads one byte.
func readU8(br *bufio.Reader) (uint8, error) {
	var b [1]byte
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// readU16 reads a big-endian uint16.
func readU16(br *bufio.Reader) (uint16, error) {
	var b [2]byte
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// readU32 reads a big-endian uint32.
func readU32(br *bufio.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(br, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

// readText reads a u32 length and then that many bytes of text. what names
// the text in the error messages. It refuses a length above maxText before it
// reads any byte of the text.
func readText(br *bufio.Reader, what string) (string, error) {
	n, err := readU32(br)
	if err != nil {
		return "", fmt.Errorf("rfb: read the length of the %s: %w", what, err)
	}
	if n > maxText {
		return "", fmt.Errorf("rfb: the %s has %d bytes, above the limit of %d bytes", what, n, maxText)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return "", fmt.Errorf("rfb: read the %s: %w", what, err)
	}
	return string(buf), nil
}

// checkSize returns an error when w or h is outside 1 to maxSide. The desktop size of
// ServerInit and the size of a DesktopSize rectangle both use checkSize.
func checkSize(w, h int) error {
	if w < 1 || w > maxSide || h < 1 || h > maxSide {
		return fmt.Errorf("rfb: the desktop size %dx%d is outside 1 to %d", w, h, maxSide)
	}
	return nil
}
