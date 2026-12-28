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
	"fmt"
	"image"
	"io"
	"strings"
)

// maxUpdatePixels is the largest total number of decoded pixels permitted in a
// single FramebufferUpdate message (two full maxSide x maxSide frames).
const maxUpdatePixels int64 = 2 * maxSide * maxSide

// ErrUpdateTooLarge reports a FramebufferUpdate whose rectangles exceed maxUpdatePixels.
var ErrUpdateTooLarge = errors.New("rfb: FramebufferUpdate exceeds the pixel limit")

// errTwoResizes reports a FramebufferUpdate with a second DesktopSize rectangle.
var errTwoResizes = errors.New("rfb: two DesktopSize rectangles in one update")

// Sink receives decoded pixels. screen.Frame satisfies it. The adapter in main only adds locking.
type Sink interface {
	// SetRow writes whole pixels of one row. rgba holds 4 bytes for each pixel.
	// The reader reuses rgba for the next row, so the sink must copy it.
	SetRow(x, y int, rgba []byte) error
	// Fill paints the rectangle r with the colour c.
	Fill(r image.Rectangle, c [4]byte) error
	// Copy moves the pixels of the rectangle that starts at src to dst. The areas may overlap.
	Copy(dst image.Rectangle, src image.Point) error
	// Resize changes the frame to w x h pixels.
	Resize(w, h int) error
	// MarkDamage records that the rectangle r changed.
	MarkDamage(r image.Rectangle)
}

// Event tells which server message ReadMessage read.
type Event int

const (
	// EventUpdate is a FramebufferUpdate. Its pixels went to the Sink.
	EventUpdate Event = iota + 1
	// EventBell is a Bell message.
	EventBell
	// EventCutText is a ServerCutText message. Its text is returned.
	EventCutText
	// EventOther is a message without a visible effect on the frame.
	EventOther
)

// Server message types.
const (
	msgFramebufferUpdate   = 0
	msgSetColourMapEntries = 1
	msgBell                = 2
	msgServerCutText       = 3
)

// ReadMessage reads one server message and draws its pixels on s. It returns the
// kind of the message and, for EventCutText, the clipboard text. Only one
// goroutine may call ReadMessage. Other goroutines may call Size.
func (c *Conn) ReadMessage(s Sink) (ev Event, text string, err error) {
	t, err := readU8(c.br)
	if err != nil {
		return 0, "", fmt.Errorf("rfb: read a message: %w", err)
	}
	switch t {
	case msgFramebufferUpdate:
		if err := c.readUpdate(s); err != nil {
			return 0, "", err
		}
		return EventUpdate, "", nil
	case msgSetColourMapEntries:
		if err := c.readColourMap(); err != nil {
			return 0, "", err
		}
		return EventOther, "", nil
	case msgBell:
		return EventBell, "", nil
	case msgServerCutText:
		clip, err := c.readCutText()
		if err != nil {
			return 0, "", err
		}
		return EventCutText, clip, nil
	}
	return 0, "", fmt.Errorf("rfb: the server message type %d is not supported", t)
}

// readUpdate reads the body of a FramebufferUpdate: a padding byte, the count, and the rectangles.
func (c *Conn) readUpdate(s Sink) error {
	if _, err := readU8(c.br); err != nil {
		return fmt.Errorf("rfb: read the padding of a FramebufferUpdate: %w", err)
	}
	n, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the rectangle count: %w", err)
	}
	resized := false // a DesktopSize rectangle was read in this update
	var updatePixels int64
	for range int(n) {
		fw, fh := c.Size() // a DesktopSize rectangle before this one changes the size
		if err := c.readRect(s, fw, fh, &resized, &updatePixels); err != nil {
			return err
		}
	}
	return nil
}

// readRect reads one rectangle and draws it on s. fw and fh are the size of the
// frame before the rectangle. resized is set by a DesktopSize rectangle, and a second
// one in the same update is an error. It marks the damage after the rectangle is drawn.
func (c *Conn) readRect(s Sink, fw, fh int, resized *bool, updatePixels *int64) error {
	var hdr [12]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return fmt.Errorf("rfb: read a rectangle header: %w", err)
	}
	x := int(binary.BigEndian.Uint16(hdr[0:2]))
	y := int(binary.BigEndian.Uint16(hdr[2:4]))
	w := int(binary.BigEndian.Uint16(hdr[4:6]))
	h := int(binary.BigEndian.Uint16(hdr[6:8]))
	enc := int32(binary.BigEndian.Uint32(hdr[8:12]))
	r := image.Rect(x, y, x+w, y+h)

	var err error
	switch enc {
	case encRaw:
		if err = c.checkPixelRect(r, fw, fh, updatePixels); err == nil {
			err = c.readRaw(s, r)
		}
	case encCopyRect:
		if err = c.checkPixelRect(r, fw, fh, updatePixels); err == nil {
			err = c.readCopyRect(s, r, fw, fh)
		}
	case encZRLE:
		if err = c.checkPixelRect(r, fw, fh, updatePixels); err == nil {
			err = c.readZRLE(s, r)
		}
	case encDesktopSize:
		if *resized {
			return errTwoResizes
		}
		*resized = true
		r, err = c.readDesktopSize(s, w, h)
	default:
		return fmt.Errorf("rfb: the encoding %d is not supported", enc)
	}
	if err != nil {
		return err
	}
	s.MarkDamage(r)
	return nil
}

// checkPixelRect validates that r lies inside a frame of fw x fh pixels and charges
// its pixel count against the per-update budget.
func (c *Conn) checkPixelRect(r image.Rectangle, fw, fh int, updatePixels *int64) error {
	if err := validateRect("rectangle", r, fw, fh); err != nil {
		return err
	}
	pixels := int64(r.Dx()) * int64(r.Dy())
	if *updatePixels+pixels > maxUpdatePixels {
		return fmt.Errorf("%w: %d pixels exceeds the limit of %d", ErrUpdateTooLarge, *updatePixels+pixels, maxUpdatePixels)
	}
	*updatePixels += pixels
	return nil
}

// validateRect returns an error that names what when r does not lie inside a frame of fw x fh pixels.
func validateRect(what string, r image.Rectangle, fw, fh int) error {
	if r.Min.X < 0 || r.Min.Y < 0 || r.Max.X > fw || r.Max.Y > fh {
		return fmt.Errorf("rfb: the %s %v is outside the frame of %dx%d", what, r, fw, fh)
	}
	return nil
}

// readRaw reads the pixels of a Raw rectangle r and draws them row by row.
// Each pixel has 4 bytes. The fourth byte is unused by the server, so it becomes 255.
func (c *Conn) readRaw(s Sink, r image.Rectangle) error {
	if r.Empty() {
		return nil
	}
	row := make([]byte, r.Dx()*4)
	for i := range r.Dy() {
		if _, err := io.ReadFull(c.br, row); err != nil {
			return fmt.Errorf("rfb: read a Raw row: %w", err)
		}
		for p := 3; p < len(row); p += 4 {
			row[p] = 255
		}
		if err := s.SetRow(r.Min.X, r.Min.Y+i, row); err != nil {
			return fmt.Errorf("rfb: draw: %w", err)
		}
	}
	return nil
}

// readCopyRect copies the source rectangle to r. The source position follows the header.
func (c *Conn) readCopyRect(s Sink, r image.Rectangle, fw, fh int) error {
	sx, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the source x of a CopyRect: %w", err)
	}
	sy, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the source y of a CopyRect: %w", err)
	}
	src := image.Rect(int(sx), int(sy), int(sx)+r.Dx(), int(sy)+r.Dy())
	if err := validateRect("CopyRect source", src, fw, fh); err != nil {
		return err
	}
	if r.Empty() {
		return nil
	}
	if err := s.Copy(r, image.Pt(int(sx), int(sy))); err != nil {
		return fmt.Errorf("rfb: draw: %w", err)
	}
	return nil
}

// readDesktopSize changes the frame to w x h. The x and y of the header are not used.
// It returns the area of the new frame, which is the damaged area.
func (c *Conn) readDesktopSize(s Sink, w, h int) (image.Rectangle, error) {
	if err := checkSize(w, h); err != nil {
		return image.Rectangle{}, err
	}
	if err := s.Resize(w, h); err != nil {
		return image.Rectangle{}, fmt.Errorf("rfb: draw: %w", err)
	}
	c.smu.Lock()
	c.w, c.h = w, h
	c.smu.Unlock()
	return image.Rect(0, 0, w, h), nil
}

// readColourMap skips the entries of a SetColourMapEntries message. Each entry has 6 bytes.
func (c *Conn) readColourMap() error {
	if _, err := readU8(c.br); err != nil {
		return fmt.Errorf("rfb: read the padding of SetColourMapEntries: %w", err)
	}
	if _, err := readU16(c.br); err != nil { // first colour, not used
		return fmt.Errorf("rfb: read the first colour of SetColourMapEntries: %w", err)
	}
	n, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the colour count of SetColourMapEntries: %w", err)
	}
	if _, err := c.br.Discard(6 * int(n)); err != nil {
		return fmt.Errorf("rfb: skip the colour entries: %w", err)
	}
	return nil
}

// readCutText reads the body of a ServerCutText message. The text is Latin-1.
func (c *Conn) readCutText() (string, error) {
	if _, err := c.br.Discard(3); err != nil {
		return "", fmt.Errorf("rfb: read the padding of ServerCutText: %w", err)
	}
	text, err := readText(c.br, "clipboard text")
	if err != nil {
		return "", err
	}
	return latin1(text), nil
}

// latin1 returns the text of the Latin-1 bytes in s. Each byte becomes one rune with the same value.
func latin1(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}
