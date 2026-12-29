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
	"math"
	"math/bits"
)

// The picture is the frame as the user sees it. A rotation is 0, 1, 2, or 3, and
// it is the value that Android gives to the display. Android then draws in a
// frame that keeps its size, and the viewer turns the picture back. The value 1
// shows the frame turned by 90 degrees counterclockwise, 2 by 180 degrees, and 3
// by 90 degrees clockwise.

// Size returns the size of the picture of a frame of fw x fh pixels. The rotations
// 1 and 3 exchange the two sides.
func Size(fw, fh, rotation int) (w, h int) {
	if rotation == 1 || rotation == 3 {
		return fh, fw
	}
	return fw, fh
}

// Fit returns the scale and the offset that center a picture in a window without
// distortion. The frame has fw x fh pixels, and the window has ww x wh pixels.
//
// The scale is the smaller of the two ratios, so the whole picture fits the
// window. The scale can be above 1, so a small picture grows to fill the window.
// The offsets are whole numbers. A picture at scale 1 therefore lands on whole
// window pixels and stays sharp. Fit returns 0, 0, 0 when a size is 0 or less.
func Fit(fw, fh, ww, wh, rotation int) (scale, dx, dy float64) {
	if fw <= 0 || fh <= 0 || ww <= 0 || wh <= 0 {
		return 0, 0, 0
	}
	w, h := Size(fw, fh, rotation)
	// Compare ww/w and wh/h and compute floor((free)/2) in exact 128-bit
	// integer arithmetic so FMA contraction on arm64 and rounding near exact
	// integers produce identical results on every architecture.
	aHi, aLo := bits.Mul64(uint64(ww), uint64(h))
	bHi, bLo := bits.Mul64(uint64(wh), uint64(w))
	if aHi < bHi || (aHi == bHi && aLo <= bLo) {
		scale = float64(ww) / float64(w)
		diffLo, borrow := bits.Sub64(bLo, aLo, 0)
		diffHi, _ := bits.Sub64(bHi, aHi, borrow)
		q, _ := bits.Div64(diffHi, diffLo, uint64(w))
		return scale, 0, float64(q / 2)
	}
	scale = float64(wh) / float64(h)
	diffLo, borrow := bits.Sub64(aLo, bLo, 0)
	diffHi, _ := bits.Sub64(aHi, bHi, borrow)
	q, _ := bits.Div64(diffHi, diffLo, uint64(h))
	return scale, float64(q / 2), 0
}

// ToFrame converts a window position in pixels to a frame pixel of v. A position
// outside the picture gives the nearest pixel at its edge. The result is 0, 0 when
// Fit gives scale 0.
func ToFrame(x, y float64, v View) (int, int) {
	px, py, ok := toPicture(x, y, v)
	if !ok {
		return 0, 0
	}
	w, h := Size(v.FrameW, v.FrameH, v.Rotation)
	return framePixel(pixel(px, w), pixel(py, h), v.FrameW, v.FrameH, v.Rotation)
}

// framePixel returns the pixel of a frame of fw x fh pixels that the picture shows at the
// pixel x, y of the picture.
func framePixel(x, y, fw, fh, rotation int) (int, int) {
	switch rotation {
	case 1:
		return fw - 1 - y, x
	case 2:
		return fw - 1 - x, fh - 1 - y
	case 3:
		return y, fh - 1 - x
	}
	return x, y
}

// Picture returns the pixels and the size of the picture of a frame of fw x fh pixels. Each
// pixel has 4 bytes in pix. Without a rotation, the result is pix.
func Picture(pix []byte, fw, fh, rotation int) (out []byte, w, h int) {
	w, h = Size(fw, fh, rotation)
	if rotation == 0 {
		return pix, w, h
	}
	out = make([]byte, 0, len(pix))
	for y := range h {
		for x := range w {
			fx, fy := framePixel(x, y, fw, fh, rotation)
			at := 4 * (fy*fw + fx)
			out = append(out, pix[at:at+4]...)
		}
	}
	return out, w, h
}

// toPicture converts a window position in pixels to a point of the picture, in
// pixels of the frame. It reports false when Fit gives scale 0.
func toPicture(x, y float64, v View) (px, py float64, ok bool) {
	scale, dx, dy := Fit(v.FrameW, v.FrameH, v.WindowW, v.WindowH, v.Rotation)
	if scale == 0 {
		return 0, 0, false
	}
	return (x - dx) / scale, (y - dy) / scale, true
}

// pixel returns the pixel in 0..n-1 that holds the point v. The clamp runs on the
// float value. Go does not define the int value of NaN or of a float beyond the
// range of int, so the float must be clamped first.
func pixel(v float64, n int) int {
	p := math.Floor(v)
	switch {
	case math.IsNaN(p) || p <= 0:
		return 0
	case p >= float64(n-1):
		return n - 1
	}
	return int(p)
}

// View is the geometry of a window that shows a frame. Its methods take a window
// position in DIP, except Matrix.
type View struct {
	FrameW, FrameH   int     // size of the frame in pixels
	WindowW, WindowH int     // size of the window in pixels
	Scale            float64 // window pixels for each DIP
	Rotation         int     // 0 to 3
}

// Matrix maps a point (x, y) to the point (m[0][0]*x + m[0][1]*y + m[0][2],
// m[1][0]*x + m[1][1]*y + m[1][2]).
type Matrix [2][3]float64

// Matrix returns the draw matrix. It maps a point of the frame to a window
// position in pixels. ToFrame is its inverse.
func (v View) Matrix() Matrix {
	s, dx, dy := Fit(v.FrameW, v.FrameH, v.WindowW, v.WindowH, v.Rotation)
	w, h := float64(v.FrameW), float64(v.FrameH)
	switch v.Rotation {
	case 1:
		return Matrix{{0, s, dx}, {-s, 0, dy + s*w}}
	case 2:
		return Matrix{{-s, 0, dx + s*w}, {0, -s, dy + s*h}}
	case 3:
		return Matrix{{0, -s, dx + s*h}, {s, 0, dy}}
	}
	return Matrix{{s, 0, dx}, {0, s, dy}}
}

// Frame returns the frame pixel at a window position, by the rule of ToFrame.
func (v View) Frame(x, y float64) (int, int) {
	return ToFrame(x*v.Scale, y*v.Scale, v)
}

// Inside reports whether a window position is on the picture, not on the black
// border around it.
func (v View) Inside(x, y float64) bool {
	px, py, ok := toPicture(x*v.Scale, y*v.Scale, v)
	w, h := Size(v.FrameW, v.FrameH, v.Rotation)
	return ok && px >= 0 && px < float64(w) && py >= 0 && py < float64(h)
}

// Touch returns the position of a window position on the touch screen, which has
// the direction of the frame. Each axis runs from 0 to largest.
func (v View) Touch(x, y float64, largest int) (int32, int32) {
	fx, fy := v.Frame(x, y)
	return touchCoord(fx, v.FrameW, largest), touchCoord(fy, v.FrameH, largest)
}

// touchCoord maps the pixel p of a frame side of n pixels to the touch screen. The
// first pixel gives 0, and the last pixel gives largest. The value is
// round(p * largest / (n - 1)), with a half rounded up. A side of one pixel
// gives 0. The caller passes a pixel from 0 to n - 1.
func touchCoord(p, n, largest int) int32 {
	if n <= 1 {
		return 0
	}
	p = min(max(p, 0), n-1)
	return int32((2*p*largest + n - 1) / (2 * (n - 1)))
}
