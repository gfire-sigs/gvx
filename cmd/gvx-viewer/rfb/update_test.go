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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"slices"
	"strings"
	"testing"
)

// memSink is a naive Sink for the tests. It keeps the pixels in one slice and
// records each call in order, including a call that fails.
type memSink struct {
	w, h   int
	pix    []byte // nil when the frame has no pixels
	lazy   bool   // Resize changes the size and allocates no pixels
	calls  []string
	damage []image.Rectangle
}

var _ Sink = (*memSink)(nil)

// newMemSink returns a black frame of w x h pixels with alpha 255.
func newMemSink(w, h int) *memSink {
	s := &memSink{w: w, h: h, pix: make([]byte, w*h*4)}
	setAlpha(s.pix)
	return s
}

// setAlpha sets the fourth byte of each pixel in pix to 255.
func setAlpha(pix []byte) {
	for i := 3; i < len(pix); i += 4 {
		pix[i] = 255
	}
}

// pixel returns the four bytes of the pixel at x, y.
func (s *memSink) pixel(x, y int) [4]byte {
	o := (y*s.w + x) * 4
	return [4]byte(s.pix[o : o+4])
}

// packed returns the pixels of r in one slice, row after row.
func (s *memSink) packed(r image.Rectangle) []byte {
	var b []byte
	for y := r.Min.Y; y < r.Max.Y; y++ {
		o := (y*s.w + r.Min.X) * 4
		b = append(b, s.pix[o:o+r.Dx()*4]...)
	}
	return b
}

// usable returns an error when r is outside the frame or when the frame has no pixels.
func (s *memSink) usable(r image.Rectangle) error {
	if s.pix == nil {
		return errors.New("memSink: the frame has no pixels")
	}
	if r.Min.X < 0 || r.Min.Y < 0 || r.Max.X > s.w || r.Max.Y > s.h {
		return fmt.Errorf("memSink: %v is outside the frame of %dx%d", r, s.w, s.h)
	}
	return nil
}

// SetRow records the call and writes one row of whole pixels.
func (s *memSink) SetRow(x, y int, rgba []byte) error {
	s.calls = append(s.calls, fmt.Sprintf("row %d,%d", x, y))
	if len(rgba)%4 != 0 {
		return errors.New("memSink: the row is not whole pixels")
	}
	r := image.Rect(x, y, x+len(rgba)/4, y+1)
	if err := s.usable(r); err != nil {
		return err
	}
	copy(s.pix[(y*s.w+x)*4:], rgba)
	return nil
}

// Fill records the call and paints the rectangle r with c.
func (s *memSink) Fill(r image.Rectangle, c [4]byte) error {
	s.calls = append(s.calls, fmt.Sprintf("fill %v", r))
	if err := s.usable(r); err != nil {
		return err
	}
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			o := (y*s.w + x) * 4
			copy(s.pix[o:o+4], c[:])
		}
	}
	return nil
}

// Copy records the call and moves the pixels. It reads the source first, so overlap is safe.
func (s *memSink) Copy(dst image.Rectangle, src image.Point) error {
	s.calls = append(s.calls, fmt.Sprintf("copy %v from %v", dst, src))
	from := image.Rectangle{Min: src, Max: src.Add(dst.Size())}
	if err := s.usable(dst); err != nil {
		return err
	}
	if err := s.usable(from); err != nil {
		return err
	}
	pix := s.packed(from)
	row := dst.Dx() * 4
	for j := 0; j < dst.Dy(); j++ {
		o := ((dst.Min.Y+j)*s.w + dst.Min.X) * 4
		copy(s.pix[o:o+row], pix[j*row:(j+1)*row])
	}
	return nil
}

// Resize records the call and replaces the frame with black pixels. A lazy frame has no pixels.
func (s *memSink) Resize(w, h int) error {
	s.calls = append(s.calls, fmt.Sprintf("resize %dx%d", w, h))
	s.w, s.h = w, h
	s.pix = nil
	if s.lazy {
		return nil
	}
	s.pix = make([]byte, w*h*4)
	setAlpha(s.pix)
	return nil
}

// MarkDamage records the call and the damaged rectangle.
func (s *memSink) MarkDamage(r image.Rectangle) {
	s.calls = append(s.calls, fmt.Sprintf("damage %v", r))
	s.damage = append(s.damage, r)
}

// updateConn returns a Conn that reads the server bytes b. The frame is w x h pixels.
func updateConn(b []byte, w, h int) *Conn {
	rw := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(b), io.Discard}
	return &Conn{rw: rw, br: bufio.NewReader(rw), version: 8, w: w, h: h}
}

// be16 returns v as two big-endian bytes.
func be16(v int) []byte {
	return binary.BigEndian.AppendUint16(nil, uint16(v))
}

// concat returns the bytes of all parts in order.
func concat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// rectHeader returns the 12-byte header of a rectangle.
func rectHeader(x, y, w, h int, enc int32) []byte {
	b := concat(be16(x), be16(y), be16(w), be16(h))
	return append(b, be32(uint32(enc))...)
}

// updateHead returns the type byte, the padding byte, and the count of a FramebufferUpdate.
func updateHead(count int) []byte {
	return concat([]byte{0, 0}, be16(count))
}

// expectEnd verifies that the next ReadMessage call reports io.EOF.
func expectEnd(t *testing.T, c *Conn, s Sink) {
	t.Helper()
	if _, _, err := c.ReadMessage(s); !errors.Is(err, io.EOF) {
		t.Errorf("after the last message: err %v, want io.EOF", err)
	}
}

// wantError verifies that err is an error and that its text starts with "rfb: ".
func wantError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("ReadMessage returned no error")
	}
	if !strings.HasPrefix(err.Error(), "rfb: ") {
		t.Errorf("error %q does not start with %q", err, "rfb: ")
	}
}

// TestUpdateRaw draws a 2x2 Raw rectangle at (1, 1) of a 4x3 frame.
// The fourth byte of each pixel is 0 or 7 on the wire, so the test verifies alpha 255.
func TestUpdateRaw(t *testing.T) {
	msg := concat(
		updateHead(1),
		rectHeader(1, 1, 2, 2, encRaw),
		[]byte{10, 20, 30, 0, 40, 50, 60, 7},    // row 1 of the rectangle
		[]byte{70, 80, 90, 0, 100, 110, 120, 7}, // row 2 of the rectangle
	)
	c := updateConn(msg, 4, 3)
	s := newMemSink(4, 3)
	ev, text, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate || text != "" {
		t.Errorf("ReadMessage = %v %q, want EventUpdate and no text", ev, text)
	}
	want := []byte{
		0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255,
		0, 0, 0, 255, 10, 20, 30, 255, 40, 50, 60, 255, 0, 0, 0, 255,
		0, 0, 0, 255, 70, 80, 90, 255, 100, 110, 120, 255, 0, 0, 0, 255,
	}
	if !bytes.Equal(s.pix, want) {
		t.Errorf("pixels % x, want % x", s.pix, want)
	}
	wantDamage := []image.Rectangle{image.Rect(1, 1, 3, 3)}
	if !slices.Equal(s.damage, wantDamage) {
		t.Errorf("damage %v, want %v", s.damage, wantDamage)
	}
	wantCalls := []string{"row 1,1", "row 1,2", "damage (1,1)-(3,3)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	expectEnd(t, c, s)
}

// TestUpdateRawEmpty reads one message with two empty Raw rectangles and one pixel.
// The empty rectangles draw nothing and take no bytes, so the pixel is the last data.
func TestUpdateRawEmpty(t *testing.T) {
	msg := concat(
		updateHead(3),
		rectHeader(0, 0, 0, 5, encRaw),
		rectHeader(0, 0, 5, 0, encRaw),
		rectHeader(2, 2, 1, 1, encRaw),
		[]byte{1, 2, 3, 0},
	)
	c := updateConn(msg, 6, 6)
	s := newMemSink(6, 6)
	ev, _, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate {
		t.Errorf("ReadMessage = %v, want EventUpdate", ev)
	}
	wantCalls := []string{"damage (0,0)-(0,5)", "damage (0,0)-(5,0)", "row 2,2", "damage (2,2)-(3,3)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	if got := s.pixel(2, 2); got != [4]byte{1, 2, 3, 255} {
		t.Errorf("pixel (2,2) = % x, want 01 02 03 ff", got)
	}
	expectEnd(t, c, s)
}

// TestUpdateCopyRect copies a 2x2 area from (2, 1) to (1, 0) of a 4x3 frame.
// Each pixel holds 16*x+y in its red byte, so the copy is easy to read.
func TestUpdateCopyRect(t *testing.T) {
	msg := concat(
		updateHead(1),
		rectHeader(1, 0, 2, 2, encCopyRect),
		be16(2),
		be16(1),
	)
	c := updateConn(msg, 4, 3)
	s := newMemSink(4, 3)
	for y := range 3 {
		for x := range 4 {
			o := (y*4 + x) * 4
			s.pix[o] = byte(16*x + y)
			s.pix[o+1] = 100
			s.pix[o+2] = 200
		}
	}
	ev, _, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate {
		t.Errorf("ReadMessage = %v, want EventUpdate", ev)
	}
	wantCalls := []string{"copy (1,0)-(3,2) from (2,1)", "damage (1,0)-(3,2)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	wantDamage := []image.Rectangle{image.Rect(1, 0, 3, 2)}
	if !slices.Equal(s.damage, wantDamage) {
		t.Errorf("damage %v, want %v", s.damage, wantDamage)
	}
	for _, p := range []struct {
		x, y int
		want [4]byte
	}{
		{1, 0, [4]byte{33, 100, 200, 255}},
		{2, 0, [4]byte{49, 100, 200, 255}},
		{1, 1, [4]byte{34, 100, 200, 255}},
		{2, 1, [4]byte{50, 100, 200, 255}},
		{0, 0, [4]byte{0, 100, 200, 255}},
		{3, 2, [4]byte{50, 100, 200, 255}},
	} {
		if got := s.pixel(p.x, p.y); got != p.want {
			t.Errorf("pixel (%d,%d) = % x, want % x", p.x, p.y, got, p.want)
		}
	}
	expectEnd(t, c, s)
}

// TestUpdateCopyRectEmpty reads an empty CopyRect followed by a real pixel.
// The empty CopyRect consumes its 4-byte source coordinate payload and validates
// source bounds, but does not invoke s.Copy.
func TestUpdateCopyRectEmpty(t *testing.T) {
	msg := concat(
		updateHead(3),
		rectHeader(0, 0, 0, 2, encCopyRect), be16(1), be16(1),
		rectHeader(0, 0, 2, 0, encCopyRect), be16(1), be16(1),
		rectHeader(2, 2, 1, 1, encRaw), []byte{4, 5, 6, 0},
	)
	c := updateConn(msg, 4, 4)
	s := newMemSink(4, 4)
	ev, _, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate {
		t.Errorf("ReadMessage = %v, want EventUpdate", ev)
	}
	wantCalls := []string{"damage (0,0)-(0,2)", "damage (0,0)-(2,0)", "row 2,2", "damage (2,2)-(3,3)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	if got := s.pixel(2, 2); got != [4]byte{4, 5, 6, 255} {
		t.Errorf("pixel (2,2) = % x, want 04 05 06 ff", got)
	}
	expectEnd(t, c, s)
}

// noopSink accepts every call without allocating a framebuffer, for budget tests.
type noopSink struct{ copies int }

func (n *noopSink) SetRow(int, int, []byte) error       { return nil }
func (n *noopSink) Fill(image.Rectangle, [4]byte) error { return nil }
func (n *noopSink) Copy(image.Rectangle, image.Point) error {
	n.copies++
	return nil
}
func (n *noopSink) Resize(int, int) error      { return nil }
func (n *noopSink) MarkDamage(image.Rectangle) {}

// TestUpdatePixelLimit verifies that a FramebufferUpdate exceeding maxUpdatePixels
// fails immediately with ErrUpdateTooLarge before reading the offending rectangle body.
func TestUpdatePixelLimit(t *testing.T) {
	t.Run("two full maxSide frames succeed", func(t *testing.T) {
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, maxSide, maxSide, encCopyRect), be16(0), be16(0),
			rectHeader(0, 0, maxSide, maxSide, encCopyRect), be16(0), be16(0),
		)
		c := updateConn(msg, maxSide, maxSide)
		s := &noopSink{}
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatalf("ReadMessage error: %v", err)
		}
		if ev != EventUpdate || s.copies != 2 {
			t.Errorf("ev=%v copies=%d, want EventUpdate and 2", ev, s.copies)
		}
	})
	t.Run("three full maxSide frames fail before reading the third body", func(t *testing.T) {
		msg := concat(
			updateHead(3),
			rectHeader(0, 0, maxSide, maxSide, encCopyRect), be16(0), be16(0),
			rectHeader(0, 0, maxSide, maxSide, encCopyRect), be16(0), be16(0),
			rectHeader(0, 0, maxSide, maxSide, encCopyRect), // no source coordinates follow
		)
		c := updateConn(msg, maxSide, maxSide)
		s := &noopSink{}
		_, _, err := c.ReadMessage(s)
		wantError(t, err)
		if !errors.Is(err, ErrUpdateTooLarge) {
			t.Errorf("error = %v, want ErrUpdateTooLarge", err)
		}
		if s.copies != 2 {
			t.Errorf("copies = %d, want 2", s.copies)
		}
	})
}

// TestUpdateBounds sends rectangles and sources that leave the 4x3 frame.
// Each one is an error before the sink gets a call.
func TestUpdateBounds(t *testing.T) {
	cases := []struct {
		name string
		msg  []byte
	}{
		{"raw one pixel too wide", concat(updateHead(1), rectHeader(0, 0, 5, 1, encRaw), make([]byte, 20))},
		{"raw one pixel too tall", concat(updateHead(1), rectHeader(0, 0, 1, 4, encRaw), make([]byte, 16))},
		{"raw x and w of 65535", concat(updateHead(1), rectHeader(65535, 0, 65535, 1, encRaw))},
		{"raw sum wraps 16 bits", concat(updateHead(1), rectHeader(65534, 0, 3, 1, encRaw), make([]byte, 12))},
		{"raw sum wraps back inside", concat(updateHead(1), rectHeader(2, 0, 65535, 1, encRaw), make([]byte, 4))},
		{"copy source one pixel too wide", concat(updateHead(1), rectHeader(0, 0, 2, 2, encCopyRect), be16(3), be16(0))},
		{"copy source one pixel too low", concat(updateHead(1), rectHeader(0, 0, 2, 2, encCopyRect), be16(0), be16(2))},
		{"copy target outside", concat(updateHead(1), rectHeader(3, 0, 2, 2, encCopyRect), be16(0), be16(0))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := updateConn(tc.msg, 4, 3)
			s := newMemSink(4, 3)
			_, _, err := c.ReadMessage(s)
			wantError(t, err)
			if len(s.calls) != 0 {
				t.Errorf("the sink got calls %q, want none", s.calls)
			}
		})
	}
}

// TestUpdateExactFit accepts a Raw rectangle that fills the frame and a CopyRect
// whose source touches the right and bottom edges of the frame.
func TestUpdateExactFit(t *testing.T) {
	raw := make([]byte, 0, 48)
	for k := range 12 {
		raw = append(raw, byte(k), byte(k+1), byte(k+2), 0)
	}
	msg := concat(
		updateHead(1), rectHeader(0, 0, 4, 3, encRaw), raw,
		updateHead(1), rectHeader(0, 0, 2, 2, encCopyRect), be16(2), be16(1),
	)
	c := updateConn(msg, 4, 3)
	s := newMemSink(4, 3)
	for i := range 2 {
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if ev != EventUpdate {
			t.Errorf("message %d: ReadMessage = %v, want EventUpdate", i, ev)
		}
	}
	if got := s.pixel(3, 2); got != [4]byte{11, 12, 13, 255} {
		t.Errorf("pixel (3,2) = % x, want 0b 0c 0d ff", got)
	}
	if got := s.pixel(0, 0); got != [4]byte{6, 7, 8, 255} {
		t.Errorf("pixel (0,0) = % x, want 06 07 08 ff, copied from (2,1)", got)
	}
	if !slices.Contains(s.calls, "copy (0,0)-(2,2) from (2,1)") {
		t.Errorf("calls %q do not hold the copy from (2,1)", s.calls)
	}
	wantDamage := []image.Rectangle{image.Rect(0, 0, 4, 3), image.Rect(0, 0, 2, 2)}
	if !slices.Equal(s.damage, wantDamage) {
		t.Errorf("damage %v, want %v", s.damage, wantDamage)
	}
}

// TestUpdateDesktopSize verifies the size changes of DesktopSize rectangles.
func TestUpdateDesktopSize(t *testing.T) {
	t.Run("resize", func(t *testing.T) {
		c := updateConn(concat(updateHead(1), rectHeader(7, 9, 10, 20, encDesktopSize)), 4, 3)
		s := newMemSink(4, 3)
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventUpdate {
			t.Errorf("ReadMessage = %v, want EventUpdate", ev)
		}
		if w, h := c.Size(); w != 10 || h != 20 {
			t.Errorf("Size() = %d, %d, want 10, 20", w, h)
		}
		if s.w != 10 || s.h != 20 {
			t.Errorf("sink size %dx%d, want 10x20", s.w, s.h)
		}
		wantCalls := []string{"resize 10x20", "damage (0,0)-(10,20)"}
		if !slices.Equal(s.calls, wantCalls) {
			t.Errorf("calls %q, want %q", s.calls, wantCalls)
		}
		expectEnd(t, c, s)
	})

	t.Run("bad sizes", func(t *testing.T) {
		for _, sz := range [][2]int{{0, 5}, {5, 0}, {8193, 1}, {1, 8193}} {
			t.Run(fmt.Sprintf("%dx%d", sz[0], sz[1]), func(t *testing.T) {
				c := updateConn(concat(updateHead(1), rectHeader(0, 0, sz[0], sz[1], encDesktopSize)), 4, 3)
				s := newMemSink(4, 3)
				_, _, err := c.ReadMessage(s)
				wantError(t, err)
				if w, h := c.Size(); w != 4 || h != 3 {
					t.Errorf("Size() = %d, %d after an error, want 4, 3", w, h)
				}
				if len(s.calls) != 0 {
					t.Errorf("the sink got calls %q, want none", s.calls)
				}
			})
		}
	})

	t.Run("largest", func(t *testing.T) {
		c := updateConn(concat(updateHead(1), rectHeader(0, 0, 8192, 8192, encDesktopSize)), 4, 3)
		s := newMemSink(4, 3)
		s.lazy = true // a real 8192 x 8192 frame would need 256 MiB
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventUpdate {
			t.Errorf("ReadMessage = %v, want EventUpdate", ev)
		}
		if w, h := c.Size(); w != 8192 || h != 8192 {
			t.Errorf("Size() = %d, %d, want 8192, 8192", w, h)
		}
		wantCalls := []string{"resize 8192x8192", "damage (0,0)-(8192,8192)"}
		if !slices.Equal(s.calls, wantCalls) {
			t.Errorf("calls %q, want %q", s.calls, wantCalls)
		}
	})

	t.Run("raw uses the new size", func(t *testing.T) {
		data := make([]byte, 40)
		copy(data, []byte{9, 8, 7, 0})
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 10, 20, encDesktopSize),
			rectHeader(8, 15, 2, 5, encRaw),
			data,
		)
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		_, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.pixel(8, 15); got != [4]byte{9, 8, 7, 255} {
			t.Errorf("pixel (8,15) = % x, want 09 08 07 ff", got)
		}
		wantDamage := []image.Rectangle{image.Rect(0, 0, 10, 20), image.Rect(8, 15, 10, 20)}
		if !slices.Equal(s.damage, wantDamage) {
			t.Errorf("damage %v, want %v", s.damage, wantDamage)
		}
	})

	t.Run("two resizes in one update are an error", func(t *testing.T) {
		// A to B to A in one update. The second resize is refused before it changes the frame.
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 10, 20, encDesktopSize),
			rectHeader(0, 0, 4, 3, encDesktopSize),
		)
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		_, _, err := c.ReadMessage(s)
		if err == nil || err.Error() != "rfb: two DesktopSize rectangles in one update" {
			t.Fatalf("ReadMessage error = %v, want rfb: two DesktopSize rectangles in one update", err)
		}
		wantCalls := []string{"resize 10x20", "damage (0,0)-(10,20)"}
		if !slices.Equal(s.calls, wantCalls) {
			t.Errorf("calls %q, want %q", s.calls, wantCalls)
		}
		if w, h := c.Size(); w != 10 || h != 20 {
			t.Errorf("Size() = %d, %d after the error, want 10, 20", w, h)
		}
	})

	t.Run("raw fits only the old size", func(t *testing.T) {
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 2, 2, encDesktopSize),
			rectHeader(0, 0, 3, 1, encRaw),
			make([]byte, 12),
		)
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		_, _, err := c.ReadMessage(s)
		wantError(t, err)
		wantCalls := []string{"resize 2x2", "damage (0,0)-(2,2)"}
		if !slices.Equal(s.calls, wantCalls) {
			t.Errorf("calls %q, want %q", s.calls, wantCalls)
		}
	})
}

// TestUpdateEncoding verifies that an unknown encoding is an error that names the number.
func TestUpdateEncoding(t *testing.T) {
	for _, enc := range []int32{7, -224, 0x7fffffff} {
		t.Run(fmt.Sprint(enc), func(t *testing.T) {
			c := updateConn(concat(updateHead(1), rectHeader(0, 0, 1, 1, enc)), 4, 3)
			s := newMemSink(4, 3)
			_, _, err := c.ReadMessage(s)
			wantError(t, err)
			want := fmt.Sprintf("rfb: the encoding %d is not supported", enc)
			if err.Error() != want {
				t.Errorf("error %q, want %q", err, want)
			}
			if len(s.calls) != 0 {
				t.Errorf("the sink got calls %q, want none", s.calls)
			}
		})
	}
}

// TestUpdateMessages verifies the messages that are not rectangles, and the limits of the clipboard text.
func TestUpdateMessages(t *testing.T) {
	t.Run("count zero", func(t *testing.T) {
		c := updateConn(updateHead(0), 4, 3)
		s := newMemSink(4, 3)
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventUpdate {
			t.Errorf("ReadMessage = %v, want EventUpdate", ev)
		}
		if len(s.calls) != 0 {
			t.Errorf("the sink got calls %q, want none", s.calls)
		}
		expectEnd(t, c, s)
	})

	t.Run("colour map then bell", func(t *testing.T) {
		msg := concat(
			[]byte{1, 0}, be16(5), be16(2), bytes.Repeat([]byte{0x40}, 12),
			[]byte{2},
		)
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventOther {
			t.Errorf("first ReadMessage = %v, want EventOther", ev)
		}
		ev, _, err = c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventBell {
			t.Errorf("second ReadMessage = %v, want EventBell", ev)
		}
		expectEnd(t, c, s)
	})

	t.Run("cut text", func(t *testing.T) {
		c := updateConn(concat([]byte{3, 0, 0, 0}, lenText("hello")), 4, 3)
		ev, text, err := c.ReadMessage(newMemSink(4, 3))
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventCutText || text != "hello" {
			t.Errorf("ReadMessage = %v %q, want EventCutText and hello", ev, text)
		}
	})

	t.Run("cut text is Latin-1", func(t *testing.T) {
		c := updateConn(concat([]byte{3, 0, 0, 0}, be32(3), []byte{0x41, 0xe9, 0xff}), 4, 3)
		ev, text, err := c.ReadMessage(newMemSink(4, 3))
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventCutText || text != "Aéÿ" {
			t.Errorf("ReadMessage = %v %q, want EventCutText and Aéÿ", ev, text)
		}
	})

	t.Run("empty cut text", func(t *testing.T) {
		c := updateConn(concat([]byte{3, 0, 0, 0}, be32(0)), 4, 3)
		ev, text, err := c.ReadMessage(newMemSink(4, 3))
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventCutText || text != "" {
			t.Errorf("ReadMessage = %v %q, want EventCutText and no text", ev, text)
		}
	})

	t.Run("cut text of 1 MiB", func(t *testing.T) {
		msg := concat([]byte{3, 0, 0, 0}, be32(1<<20), bytes.Repeat([]byte{'x'}, 1<<20))
		c := updateConn(msg, 4, 3)
		ev, text, err := c.ReadMessage(newMemSink(4, 3))
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventCutText || len(text) != 1<<20 {
			t.Errorf("ReadMessage = %v with %d bytes, want EventCutText and 1048576 bytes", ev, len(text))
		}
	})

	t.Run("cut text of 1 MiB plus 1", func(t *testing.T) {
		c := updateConn(concat([]byte{3, 0, 0, 0}, be32(1<<20+1)), 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		wantError(t, err)
		if !strings.Contains(err.Error(), "above the limit") {
			t.Errorf("error %q does not say that the text is above the limit", err)
		}
	})

	t.Run("cut text of 0xffffffff bytes", func(t *testing.T) {
		c := updateConn(concat([]byte{3, 0, 0, 0}, be32(0xffffffff)), 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		wantError(t, err)
		if !strings.Contains(err.Error(), "above the limit") {
			t.Errorf("error %q does not say that the text is above the limit", err)
		}
	})

	t.Run("unknown message type", func(t *testing.T) {
		c := updateConn([]byte{9, 0}, 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		wantError(t, err)
		if want := "rfb: the server message type 9 is not supported"; err.Error() != want {
			t.Errorf("error %q, want %q", err, want)
		}
	})

	t.Run("closed connection", func(t *testing.T) {
		c := updateConn(nil, 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		if !errors.Is(err, io.EOF) {
			t.Errorf("err %v, want io.EOF", err)
		}
	})
}

// truncationStream returns one server stream with every message type and every encoding of this card.
func truncationStream() []byte {
	update := concat(
		updateHead(3),
		rectHeader(0, 0, 2, 2, encRaw), []byte{1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0},
		rectHeader(2, 0, 2, 2, encCopyRect), be16(0), be16(0),
		rectHeader(0, 0, 3, 2, encDesktopSize),
	)
	colour := concat([]byte{1, 0}, be16(0), be16(1), make([]byte, 6))
	bell := []byte{2}
	cut := concat([]byte{3, 0, 0, 0}, lenText("hi"))
	last := concat(updateHead(1), rectHeader(1, 0, 2, 2, encRaw), make([]byte, 16))
	return concat(update, colour, bell, cut, last)
}

// TestUpdateTruncated reads every prefix of one stream. Each prefix ends with an error that starts with "rfb: ".
func TestUpdateTruncated(t *testing.T) {
	stream := truncationStream()
	wantEvents := []Event{EventUpdate, EventOther, EventBell, EventCutText, EventUpdate}
	wantTexts := []string{"", "", "", "hi", ""}

	c := updateConn(stream, 4, 3)
	s := newMemSink(4, 3)
	var events []Event
	var texts []string
	for {
		ev, text, err := c.ReadMessage(s)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatalf("full stream: err %v, want io.EOF", err)
			}
			break
		}
		events = append(events, ev)
		texts = append(texts, text)
		if len(events) > len(wantEvents) {
			t.Fatalf("full stream: more than %d messages", len(wantEvents))
		}
	}
	if !slices.Equal(events, wantEvents) {
		t.Errorf("full stream events %v, want %v", events, wantEvents)
	}
	if !slices.Equal(texts, wantTexts) {
		t.Errorf("full stream texts %q, want %q", texts, wantTexts)
	}

	for n := range len(stream) {
		verifyPrefixError(t, stream[:n], len(wantEvents))
	}
}

// verifyPrefixError reads the bytes prefix of a stream that holds messages
// messages. It reports an error unless a read fails with the package prefix.
func verifyPrefixError(t *testing.T, prefix []byte, messages int) {
	t.Helper()
	c := updateConn(prefix, 4, 3)
	s := newMemSink(4, 3)
	var err error
	for range messages + 1 {
		if _, _, err = c.ReadMessage(s); err != nil {
			break
		}
	}
	if err == nil {
		t.Errorf("prefix of %d bytes: no error", len(prefix))
		return
	}
	if !strings.HasPrefix(err.Error(), "rfb: ") {
		t.Errorf("prefix of %d bytes: error %q does not start with %q", len(prefix), err, "rfb: ")
	}
}

// failSink is a memSink that fails in one method. The field fail names the method.
type failSink struct {
	*memSink
	fail string // "row", "copy", or "resize"
}

// errSink is the error of a failing sink.
var errSink = errors.New("sink failed")

func (f failSink) SetRow(x, y int, rgba []byte) error {
	if f.fail == "row" {
		return errSink
	}
	return f.memSink.SetRow(x, y, rgba)
}

func (f failSink) Copy(dst image.Rectangle, src image.Point) error {
	if f.fail == "copy" {
		return errSink
	}
	return f.memSink.Copy(dst, src)
}

func (f failSink) Resize(w, h int) error {
	if f.fail == "resize" {
		return errSink
	}
	return f.memSink.Resize(w, h)
}

// TestUpdateSinkError verifies that an error of the sink is wrapped with "rfb: draw: ".
func TestUpdateSinkError(t *testing.T) {
	cases := []struct {
		name string
		msg  []byte
		fail string
	}{
		{"row", concat(updateHead(1), rectHeader(0, 0, 1, 1, encRaw), []byte{1, 2, 3, 0}), "row"},
		{"copy", concat(updateHead(1), rectHeader(0, 0, 1, 1, encCopyRect), be16(0), be16(0)), "copy"},
		{"resize", concat(updateHead(1), rectHeader(0, 0, 2, 2, encDesktopSize)), "resize"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := updateConn(tc.msg, 4, 3)
			_, _, err := c.ReadMessage(failSink{newMemSink(4, 3), tc.fail})
			wantError(t, err)
			if !errors.Is(err, errSink) {
				t.Errorf("error %v does not wrap the sink error", err)
			}
			if !strings.HasPrefix(err.Error(), "rfb: draw: ") {
				t.Errorf("error %q does not start with %q", err, "rfb: draw: ")
			}
			if tc.fail == "resize" {
				if w, h := c.Size(); w != 4 || h != 3 {
					t.Errorf("Size() = %d, %d after Resize error, want 4, 3", w, h)
				}
			}
		})
	}
}

// TestUpdateSizeConcurrent reads 1000 updates, each with one DesktopSize rectangle, while
// another goroutine calls Size. Each size that Size returns is the start size or one of
// the two sizes of the messages.
func TestUpdateSizeConcurrent(t *testing.T) {
	const rounds = 1000
	var msg []byte
	for i := range rounds {
		w, h := 10, 20
		if i%2 == 1 {
			w, h = 30, 40
		}
		msg = append(msg, updateHead(1)...)
		msg = append(msg, rectHeader(0, 0, w, h, encDesktopSize)...)
	}
	c := updateConn(msg, 4, 3)
	s := newMemSink(4, 3)
	s.lazy = true // the test verifies sizes only

	stop := make(chan struct{})
	result := make(chan map[[2]int]bool, 1)
	go func() {
		seen := map[[2]int]bool{}
		for {
			select {
			case <-stop:
				result <- seen
				return
			default:
			}
			w, h := c.Size()
			seen[[2]int{w, h}] = true
		}
	}()
	var err error
	for range rounds {
		if _, _, err = c.ReadMessage(s); err != nil {
			break
		}
	}
	close(stop)
	seen := <-result
	if err != nil {
		t.Fatal(err)
	}
	valid := map[[2]int]bool{{4, 3}: true, {10, 20}: true, {30, 40}: true}
	for p := range seen {
		if !valid[p] {
			t.Errorf("Size returned %dx%d, want 4x3, 10x20, or 30x40", p[0], p[1])
		}
	}
	if w, h := c.Size(); w != 30 || h != 40 {
		t.Errorf("final Size() = %d, %d, want 30, 40", w, h)
	}
}
