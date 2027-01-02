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
	"math/rand/v2"
	"testing"
)

// randomSizes returns a frame of 1 to 8192 pixels and a window of 1 to 4000
// pixels in each direction.
func randomSizes(r *rand.Rand) (fw, fh, ww, wh int) {
	return 1 + r.IntN(8192), 1 + r.IntN(8192), 1 + r.IntN(4000), 1 + r.IntN(4000)
}

func TestFit(t *testing.T) {
	tests := []struct {
		name           string
		fw, fh, ww, wh int
		scale, dx, dy  float64
	}{
		{"same size", 640, 480, 640, 480, 1, 0, 0},
		{"double size", 640, 480, 1280, 960, 2, 0, 0},
		{"wide window", 640, 480, 1280, 480, 1, 320, 0},
		{"tall window", 640, 480, 640, 960, 1, 0, 240},
		{"window one pixel larger", 640, 480, 641, 481, 1.0015625, 0, 0},
		{"half of the free width is floored", 640, 480, 1281, 480, 1, 320, 0},
		{"window half size", 640, 480, 320, 240, 0.5, 0, 0},
		{"small frame, window 1.01 times", 100, 100, 101, 103, 1.01, 0, 1},
		{"half of the free height is floored", 100, 50, 201, 200, 2.01, 0, 49},
		{"tall frame in a wide window", 1080, 2400, 1280, 800, 1.0 / 3, 460, 0},
		{"one pixel frame in a large window", 1, 1, 8192, 8192, 8192, 0, 0},
		{"large frame in a one pixel window", 8192, 8192, 1, 1, 1.0 / 8192, 0, 0},
		{"zero frame width", 0, 480, 1280, 960, 0, 0, 0},
		{"zero frame height", 640, 0, 1280, 960, 0, 0, 0},
		{"zero window width", 640, 480, 0, 960, 0, 0, 0},
		{"zero window height", 640, 480, 1280, 0, 0, 0, 0},
		{"negative frame width", -1, 480, 1280, 960, 0, 0, 0},
		{"negative frame height", 640, -1, 1280, 960, 0, 0, 0},
		{"negative window width", 640, 480, -1, 960, 0, 0, 0},
		{"negative window height", 640, 480, 1280, -1, 0, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scale, dx, dy := Fit(tc.fw, tc.fh, tc.ww, tc.wh, 0)
			if math.Abs(scale-tc.scale) > 1e-12 || dx != tc.dx || dy != tc.dy {
				t.Errorf("Fit(%d, %d, %d, %d) = %v, %v, %v; want %v, %v, %v",
					tc.fw, tc.fh, tc.ww, tc.wh, scale, dx, dy, tc.scale, tc.dx, tc.dy)
			}
		})
	}
}

func TestFitInside(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		fw, fh, ww, wh := randomSizes(r)
		scale, dx, dy := Fit(fw, fh, ww, wh, 0)
		drawnW := float64(fw) * scale
		drawnH := float64(fh) * scale
		if dx < 0 || dy < 0 {
			t.Fatalf("Fit(%d, %d, %d, %d) gives negative offset %v, %v", fw, fh, ww, wh, dx, dy)
		}
		if dx+drawnW > float64(ww)+1e-6 || dy+drawnH > float64(wh)+1e-6 {
			t.Fatalf("Fit(%d, %d, %d, %d) gives a frame that leaves the window", fw, fh, ww, wh)
		}
		fillsW := math.Abs(drawnW-float64(ww)) < 1e-6
		fillsH := math.Abs(drawnH-float64(wh)) < 1e-6
		if !fillsW && !fillsH {
			t.Fatalf("Fit(%d, %d, %d, %d) gives no axis that fills the window", fw, fh, ww, wh)
		}
		if dx != math.Trunc(dx) || dy != math.Trunc(dy) {
			t.Fatalf("Fit(%d, %d, %d, %d) gives offset %v, %v that is not whole", fw, fh, ww, wh, dx, dy)
		}
	}
}

func TestToFrame(t *testing.T) {
	tests := []struct {
		name           string
		x, y           float64
		fw, fh, ww, wh int
		wantX, wantY   int
	}{
		{"smaller frame, top left", 0, 0, 640, 480, 1280, 960, 0, 0},
		{"smaller frame, bottom right", 1279, 959, 640, 480, 1280, 960, 639, 479},
		{"smaller frame, past the bottom right", 1280, 960, 640, 480, 1280, 960, 639, 479},
		{"smaller frame, third window pixel", 3, 3, 640, 480, 1280, 960, 1, 1},
		{"equal size, top left", 0, 0, 640, 480, 640, 480, 0, 0},
		{"equal size, bottom right", 639, 479, 640, 480, 640, 480, 639, 479},
		{"equal size, past the bottom right", 640, 480, 640, 480, 640, 480, 639, 479},
		{"larger frame, top left", 0, 0, 1280, 960, 640, 480, 0, 0},
		{"larger frame, bottom right", 639.9, 479.9, 1280, 960, 640, 480, 1279, 959},
		{"larger frame, center", 320, 240, 1280, 960, 640, 480, 640, 480},
		{"left bar", 100, 100, 640, 480, 1280, 480, 0, 100},
		{"left bar edge", 319.5, 0, 640, 480, 1280, 480, 0, 0},
		{"right bar", 1000, 100, 640, 480, 1280, 480, 639, 100},
		{"top bar", 100, 100, 640, 480, 640, 960, 100, 0},
		{"bottom bar", 100, 900, 640, 480, 640, 960, 100, 479},
		{"one pixel frame, past the window", 8192, 8192, 1, 1, 8192, 8192, 0, 0},
		{"large frame in a one pixel window", 0.9999, 0.5, 8192, 8192, 1, 1, 8191, 4096},
		{"window 0 by 0", 10, 10, 640, 480, 0, 0, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotX, gotY := ToFrame(tc.x, tc.y, View{tc.fw, tc.fh, tc.ww, tc.wh, 1, 0, Zoom{}})
			if gotX != tc.wantX || gotY != tc.wantY {
				t.Errorf("ToFrame(%v, %v, %d, %d, %d, %d) = %d, %d; want %d, %d",
					tc.x, tc.y, tc.fw, tc.fh, tc.ww, tc.wh, gotX, gotY, tc.wantX, tc.wantY)
			}
		})
	}
}

// TestToFrameNonFinite tests values that have no usable int value. The frame
// is 640 x 480 in a 1280 x 960 window, so the last pixel is 639 on x and 479
// on y.
func TestToFrameNonFinite(t *testing.T) {
	tests := []struct {
		name         string
		v            float64
		wantX, wantY int // the pixel for the x axis and for the y axis
	}{
		{"NaN", math.NaN(), 0, 0},
		{"positive infinity", math.Inf(1), 639, 479},
		{"negative infinity", math.Inf(-1), 0, 0},
		{"1e300", 1e300, 639, 479},
		{"-1e300", -1e300, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if gotX, _ := ToFrame(tc.v, 0, View{640, 480, 1280, 960, 1, 0, Zoom{}}); gotX != tc.wantX {
				t.Errorf("x = %v gives pixel %d; want %d", tc.v, gotX, tc.wantX)
			}
			if _, gotY := ToFrame(0, tc.v, View{640, 480, 1280, 960, 1, 0, Zoom{}}); gotY != tc.wantY {
				t.Errorf("y = %v gives pixel %d; want %d", tc.v, gotY, tc.wantY)
			}
		})
	}
}

// scanPixel returns the pixel k that holds v, so that offset + k*scale <= v
// and v < offset + (k+1)*scale. It scans the pixels 0 to n-1 in order. It also
// returns the distance from v to the nearer border of that pixel. The last
// result is false when no pixel holds v.
func scanPixel(v, offset, scale float64, n int) (int, float64, bool) {
	for k := range n {
		lo := offset + float64(k)*scale
		hi := offset + float64(k+1)*scale
		if lo <= v && v < hi {
			return k, min(v-lo, hi-v), true
		}
	}
	return 0, 0, false
}

// wantPixel returns the pixel that holds v, and the distance from v to the
// nearer border of that pixel. A position past the end of the frame, after
// rounding, belongs to the last pixel.
func wantPixel(v, offset, scale float64, n int) (int, float64) {
	if k, border, ok := scanPixel(v, offset, scale, n); ok {
		return k, border
	}
	return n - 1, math.Abs(v - (offset + float64(n)*scale))
}

// pixelMatches reports whether got is the wanted pixel. A pixel one away is
// accepted only when the position is closer than 1e-9 to a border.
func pixelMatches(got, want int, border float64) bool {
	if border < 1e-9 {
		return got >= want-1 && got <= want+1
	}
	return got == want
}

// randomPosition returns a window position that may lie outside the window.
// One position in ten is a value with no usable int value.
func randomPosition(r *rand.Rand, span int) float64 {
	if r.IntN(10) == 0 {
		return []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e300, -1e300}[r.IntN(5)]
	}
	return (2*r.Float64() - 1) * 2 * float64(span)
}

func TestToFrameRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 1000 {
		fw, fh, ww, wh := randomSizes(r)
		scale, dx, dy := Fit(fw, fh, ww, wh, 0)
		x := dx + r.Float64()*float64(fw)*scale
		y := dy + r.Float64()*float64(fh)*scale
		gotX, gotY := ToFrame(x, y, View{fw, fh, ww, wh, 1, 0, Zoom{}})
		wantX, borderX := wantPixel(x, dx, scale, fw)
		wantY, borderY := wantPixel(y, dy, scale, fh)
		if !pixelMatches(gotX, wantX, borderX) || !pixelMatches(gotY, wantY, borderY) {
			t.Fatalf("ToFrame(%v, %v, %d, %d, %d, %d) = %d, %d; want %d, %d",
				x, y, fw, fh, ww, wh, gotX, gotY, wantX, wantY)
		}
	}
	for range 1000 {
		fw, fh, ww, wh := randomSizes(r)
		x := randomPosition(r, ww+fw)
		y := randomPosition(r, wh+fh)
		gotX, gotY := ToFrame(x, y, View{fw, fh, ww, wh, 1, 0, Zoom{}})
		if gotX < 0 || gotX >= fw || gotY < 0 || gotY >= fh {
			t.Fatalf("ToFrame(%v, %v, %d, %d, %d, %d) = %d, %d; want 0..%d and 0..%d",
				x, y, fw, fh, ww, wh, gotX, gotY, fw-1, fh-1)
		}
	}
}

func TestToFrameRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for range 1000 {
		fw, fh, ww, wh := randomSizes(r)
		scale, dx, dy := Fit(fw, fh, ww, wh, 0)
		if scale <= 0 {
			t.Fatalf("Fit(%d, %d, %d, %d) gives scale %v; want more than 0", fw, fh, ww, wh, scale)
		}
		px, py := r.IntN(fw), r.IntN(fh)
		x := dx + (float64(px)+0.5)*scale
		y := dy + (float64(py)+0.5)*scale
		gotX, gotY := ToFrame(x, y, View{fw, fh, ww, wh, 1, 0, Zoom{}})
		if gotX != px || gotY != py {
			t.Fatalf("center of pixel (%d, %d) of a %dx%d frame in a %dx%d window gives %d, %d",
				px, py, fw, fh, ww, wh, gotX, gotY)
		}
	}
}
