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
	"fmt"
	"image"
)

// Limits of a frame and its damage.
const (
	maxSide   = 8192 // largest width or height of a frame
	maxDamage = 16   // largest number of rectangles that TakeDamage returns
	mergeAt   = 64   // MarkDamage merges the damage above this many rectangles
)

// Frame holds the pixels and the damage of a screen. A pixel is 4 bytes: R, G,
// B, and A. The pixels are stored row after row, with w*4 bytes for each row.
// NewFrame and Resize set alpha to 255. The other methods store the bytes that
// the caller gives.
//
// A Frame has no lock. The caller must hold its own lock for every call.
type Frame struct {
	w, h   int
	pix    []byte
	damage []image.Rectangle
}

// NewFrame returns a frame of w x h black pixels with alpha 255. The whole
// frame is damaged. It returns an error when w or h is outside 1 to 8192.
func NewFrame(w, h int) (*Frame, error) {
	f := new(Frame)
	if err := f.Resize(w, h); err != nil {
		return nil, err
	}
	return f, nil
}

// Bounds returns the rectangle of the frame. Its top left corner is the origin.
func (f *Frame) Bounds() image.Rectangle {
	return image.Rect(0, 0, f.w, f.h)
}

// Resize sets the size of the frame to w x h. The pixels become black with
// alpha 255, and the whole frame is damaged. It returns an error and changes
// nothing when w or h is outside 1 to 8192.
func (f *Frame) Resize(w, h int) error {
	if err := validSize(w, h); err != nil {
		return err
	}
	f.w, f.h = w, h
	f.pix = blackPixels(w * h * 4)
	f.damage = []image.Rectangle{f.Bounds()}
	return nil
}

// SetRow stores the pixels of rgba in row y, starting at column x. It stores the
// bytes as they are. It does not mark damage. It returns an error and changes
// nothing when the row does not fit in the frame.
func (f *Frame) SetRow(x, y int, rgba []byte) error {
	n := len(rgba) / 4
	switch {
	case len(rgba)%4 != 0:
		return fmt.Errorf("screen: row of %d bytes is not a whole number of pixels", len(rgba))
	case x < 0 || y < 0 || y >= f.h:
		return fmt.Errorf("screen: row at (%d, %d) is outside the frame", x, y)
	// A column after the width also fails this case, because f.w-x is then negative.
	case n > f.w-x:
		return fmt.Errorf("screen: %d pixels at column %d do not fit in width %d", n, x, f.w)
	}
	copy(f.pix[f.offset(x, y):], rgba)
	return nil
}

// Fill sets every pixel of r to c. It does not mark damage. An empty r does
// nothing. It returns an error and changes nothing when r is not inside the frame.
func (f *Frame) Fill(r image.Rectangle, c [4]byte) error {
	if r.Empty() {
		return nil
	}
	if !r.In(f.Bounds()) {
		return fmt.Errorf("screen: rectangle %v is outside the frame", r)
	}
	// Write the first row pixel by pixel, then copy it to the other rows.
	row := f.pix[f.offset(r.Min.X, r.Min.Y):][:r.Dx()*4]
	for i := 0; i < len(row); i += 4 {
		copy(row[i:i+4], c[:])
	}
	for y := r.Min.Y + 1; y < r.Max.Y; y++ {
		copy(f.pix[f.offset(r.Min.X, y):], row)
	}
	return nil
}

// Copy moves the pixels of the rectangle that starts at src to dst. The size of
// the source is the size of dst. Copy is right for overlapping rectangles. It
// does not mark damage. An empty dst does nothing. It returns an error and
// changes nothing when dst or the source is not inside the frame.
func (f *Frame) Copy(dst image.Rectangle, src image.Point) error {
	if dst.Empty() {
		return nil
	}
	if !dst.In(f.Bounds()) {
		return fmt.Errorf("screen: copy target %v is outside the frame", dst)
	}
	// The subtraction form cannot overflow, unlike src plus the size.
	if src.X < 0 || src.Y < 0 || src.X > f.w-dst.Dx() || src.Y > f.h-dst.Dy() {
		return fmt.Errorf("screen: copy source %v does not fit in the frame", src)
	}
	// Copy the rows from top to bottom when the source starts at or below the
	// target. Otherwise copy them from bottom to top. Either order never
	// overwrites a source row before the copy reads it.
	rowLen := dst.Dx() * 4
	rows := dst.Dy()
	for j := range rows {
		k := j
		if src.Y < dst.Min.Y {
			k = rows - 1 - j
		}
		s := f.offset(src.X, src.Y+k)
		d := f.offset(dst.Min.X, dst.Min.Y+k)
		copy(f.pix[d:d+rowLen], f.pix[s:s+rowLen])
	}
	return nil
}

// MarkDamage adds r to the damage. The rectangle is cut to the frame, and an
// empty result is ignored. The damage is merged when it grows above mergeAt.
func (f *Frame) MarkDamage(r image.Rectangle) {
	r = r.Intersect(f.Bounds())
	if r.Empty() {
		return
	}
	f.damage = append(f.damage, r)
	if len(f.damage) > mergeAt {
		f.damage = merge(f.damage)
	}
}

// TakeDamage returns the damage merged into at most maxDamage rectangles, and
// clears the damage. It returns nil when there is no damage. The returned slice
// does not share memory with the frame.
func (f *Frame) TakeDamage() []image.Rectangle {
	if len(f.damage) == 0 {
		return nil
	}
	out := merge(f.damage)
	f.damage = nil
	return out
}

// Read returns a packed copy of the pixels of r: r.Dx()*4 bytes for each row.
// It returns nil when r is empty or is not inside the frame.
func (f *Frame) Read(r image.Rectangle) []byte {
	if r.Empty() || !r.In(f.Bounds()) {
		return nil
	}
	rowLen := r.Dx() * 4
	out := make([]byte, 0, rowLen*r.Dy())
	for y := r.Min.Y; y < r.Max.Y; y++ {
		s := f.offset(r.Min.X, y)
		out = append(out, f.pix[s:s+rowLen]...)
	}
	return out
}

// merge joins the rectangles that touch until no pair touches. When more than
// maxDamage rectangles remain, it returns their union as one rectangle. merge
// reorders rs and may reuse its memory.
func merge(rs []image.Rectangle) []image.Rectangle {
	for {
		i, j := findTouching(rs)
		if i < 0 {
			break
		}
		rs[i] = rs[i].Union(rs[j])
		rs[j] = rs[len(rs)-1]
		rs = rs[:len(rs)-1]
	}
	if len(rs) > maxDamage {
		u := rs[0]
		for _, r := range rs[1:] {
			u = u.Union(r)
		}
		return []image.Rectangle{u}
	}
	return rs
}

// findTouching returns the indexes of the first pair of rectangles that touch.
// It returns -1 and -1 when no pair touches.
func findTouching(rs []image.Rectangle) (int, int) {
	for i := range rs {
		for j := i + 1; j < len(rs); j++ {
			if touch(rs[i], rs[j]) {
				return i, j
			}
		}
	}
	return -1, -1
}

// touch reports whether a and b touch or overlap. Rectangles that share an
// edge touch. A gap of one pixel keeps them apart.
func touch(a, b image.Rectangle) bool {
	return a.Min.X <= b.Max.X && b.Min.X <= a.Max.X &&
		a.Min.Y <= b.Max.Y && b.Min.Y <= a.Max.Y
}

// validSize returns an error when w or h is outside 1 to maxSide.
func validSize(w, h int) error {
	if w < 1 || w > maxSide || h < 1 || h > maxSide {
		return fmt.Errorf("screen: size %dx%d is outside 1 to %d", w, h, maxSide)
	}
	return nil
}

// blackPixels returns n bytes of black pixels with alpha 255. n is a multiple of 4.
func blackPixels(n int) []byte {
	pix := make([]byte, n)
	for i := 3; i < n; i += 4 {
		pix[i] = 255
	}
	return pix
}

// offset returns the index of the first byte of the pixel in column x and row y.
func (f *Frame) offset(x, y int) int {
	return (y*f.w + x) * 4
}
