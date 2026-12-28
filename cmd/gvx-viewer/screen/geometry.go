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

// Fit returns the scale and the offset that center a frame of fw x fh pixels
// in a window of ww x wh pixels without distortion.
//
// The scale is the smaller of the two ratios, so the whole frame fits the
// window. The scale can be above 1, so a small frame grows to fill the window.
// The offsets are whole numbers. A frame at scale 1 therefore lands on whole
// window pixels and stays sharp. Fit returns 0, 0, 0 when a size is 0 or less.
func Fit(fw, fh, ww, wh int) (scale, dx, dy float64) {
	if fw <= 0 || fh <= 0 || ww <= 0 || wh <= 0 {
		return 0, 0, 0
	}
	// Compare ww/fw and wh/fh and compute floor((free)/2) in exact 128-bit
	// integer arithmetic so FMA contraction on arm64 and rounding near exact
	// integers produce identical results on every architecture.
	aHi, aLo := bits.Mul64(uint64(ww), uint64(fh))
	bHi, bLo := bits.Mul64(uint64(wh), uint64(fw))
	if aHi < bHi || (aHi == bHi && aLo <= bLo) {
		scale = float64(ww) / float64(fw)
		diffLo, borrow := bits.Sub64(bLo, aLo, 0)
		diffHi, _ := bits.Sub64(bHi, aHi, borrow)
		q, _ := bits.Div64(diffHi, diffLo, uint64(fw))
		return scale, 0, float64(q / 2)
	}
	scale = float64(wh) / float64(fh)
	diffLo, borrow := bits.Sub64(aLo, bLo, 0)
	diffHi, _ := bits.Sub64(aHi, bHi, borrow)
	q, _ := bits.Div64(diffHi, diffLo, uint64(fh))
	return scale, float64(q / 2), 0
}

// ToFrame converts a window position to a frame pixel. The result is clamped
// to 0..fw-1 and 0..fh-1. It is 0, 0 when Fit gives scale 0.
func ToFrame(x, y float64, fw, fh, ww, wh int) (int, int) {
	scale, dx, dy := Fit(fw, fh, ww, wh)
	if scale == 0 {
		return 0, 0
	}
	return framePixel(x, dx, scale, fw), framePixel(y, dy, scale, fh)
}

// framePixel returns the pixel in 0..n-1 that holds the window position v.
// The clamp runs on the float value. Go does not define the int value of NaN
// or of a float beyond the range of int, so the float must be clamped first.
func framePixel(v, offset, scale float64, n int) int {
	p := math.Floor((v - offset) / scale)
	switch {
	case math.IsNaN(p) || p <= 0:
		return 0
	case p >= float64(n-1):
		return n - 1
	}
	return int(p)
}
