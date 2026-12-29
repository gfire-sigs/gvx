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
	"testing"
)

// rotationTable holds the frame pixel of some pixels of the picture, for a frame
// of 720 x 1280 pixels. The values come from the VNC frame and from screencap of
// an Android guest. The first four rows of each rotation are the corners.
var rotationTable = []struct {
	rotation, lx, ly, fx, fy int
}{
	{0, 0, 0, 0, 0},
	{0, 719, 0, 719, 0},
	{0, 0, 1279, 0, 1279},
	{0, 719, 1279, 719, 1279},
	{0, 200, 900, 200, 900},
	{1, 0, 0, 719, 0},
	{1, 1279, 0, 719, 1279},
	{1, 0, 719, 0, 0},
	{1, 1279, 719, 0, 1279},
	{1, 900, 200, 519, 900},
	{2, 0, 0, 719, 1279},
	{2, 719, 0, 0, 1279},
	{2, 0, 1279, 719, 0},
	{2, 719, 1279, 0, 0},
	{2, 200, 900, 519, 379},
	{3, 0, 0, 0, 1279},
	{3, 1279, 0, 0, 0},
	{3, 0, 719, 719, 1279},
	{3, 1279, 719, 719, 0},
	{3, 900, 200, 200, 379},
}

// testWindow is a window with the scale and the offset of the picture in it.
type testWindow struct {
	view   View
	scale  float64
	dx, dy float64
}

// at returns the position in DIP of the point (lx, ly) of the picture.
func (w testWindow) at(lx, ly float64) (x, y float64) {
	return (w.dx + lx*w.scale) / w.view.Scale, (w.dy + ly*w.scale) / w.view.Scale
}

// testWindows returns two windows for a frame of 720 x 1280 pixels. The first one
// has the size of the picture. The second one is a square with black borders.
func testWindows(rotation int) []testWindow {
	exact := View{FrameW: 720, FrameH: 1280, WindowW: 720, WindowH: 1280, Scale: 1, Rotation: rotation}
	square := View{FrameW: 720, FrameH: 1280, WindowW: 3200, WindowH: 3200, Scale: 2, Rotation: rotation}
	if rotation%2 == 0 {
		return []testWindow{{exact, 1, 0, 0}, {square, 2.5, 700, 0}}
	}
	exact.WindowW, exact.WindowH = 1280, 720
	return []testWindow{{exact, 1, 0, 0}, {square, 2.5, 0, 700}}
}

// apply maps the point (x, y) of the frame to the window.
func (m Matrix) apply(x, y float64) (float64, float64) {
	return m[0][0]*x + m[0][1]*y + m[0][2], m[1][0]*x + m[1][1]*y + m[1][2]
}

func TestViewRotationTable(t *testing.T) {
	for _, tt := range rotationTable {
		for _, w := range testWindows(tt.rotation) {
			t.Run(fmt.Sprintf("rotation %d, (%d,%d), window %d", tt.rotation, tt.lx, tt.ly, w.view.WindowW), func(t *testing.T) {
				x, y := w.at(float64(tt.lx)+0.5, float64(tt.ly)+0.5)
				if fx, fy := w.view.Frame(x, y); fx != tt.fx || fy != tt.fy {
					t.Errorf("Frame(%g, %g) = %d, %d; want %d, %d", x, y, fx, fy, tt.fx, tt.fy)
				}
				if !w.view.Inside(x, y) {
					t.Errorf("Inside(%g, %g) = false, want true", x, y)
				}
				gotX, gotY := w.view.Matrix().apply(float64(tt.fx)+0.5, float64(tt.fy)+0.5)
				if wantX, wantY := x*w.view.Scale, y*w.view.Scale; gotX != wantX || gotY != wantY {
					t.Errorf("the draw matrix puts the frame pixel (%d, %d) at %g, %g; want %g, %g", tt.fx, tt.fy, gotX, gotY, wantX, wantY)
				}
			})
		}
	}
}

func TestViewInsideBorder(t *testing.T) {
	for rotation := range 4 {
		w, h := 720.0, 1280.0
		if rotation%2 == 1 {
			w, h = h, w
		}
		for _, win := range testWindows(rotation) {
			for _, tt := range []struct {
				name string
				x, y float64 // the point of the picture
				want bool
			}{
				{"top left", 0, 0, true},
				{"bottom right", w - 0.1, h - 0.1, true},
				{"left border", -0.1, h / 2, false},
				{"right border", w, h / 2, false},
				{"top border", w / 2, -0.1, false},
				{"bottom border", w / 2, h, false},
			} {
				x, y := win.at(tt.x, tt.y)
				if got := win.view.Inside(x, y); got != tt.want {
					t.Errorf("rotation %d, window %d, %s: Inside(%g, %g) = %v, want %v", rotation, win.view.WindowW, tt.name, x, y, got, tt.want)
				}
			}
		}
	}
	if (View{WindowW: 10, WindowH: 10, Scale: 1}).Inside(5, 5) {
		t.Error("Inside without a frame = true, want false")
	}
}

func TestViewTouch(t *testing.T) {
	const largest = 32767
	for _, tt := range []struct {
		rotation, lx, ly int
		x, y             int32
	}{
		{0, 0, 0, 0, 0},
		{0, 719, 1279, largest, largest},
		{0, 200, 900, 9115, 23057},
		{1, 0, 0, largest, 0},
		{1, 1279, 719, 0, largest},
		{1, 900, 200, 23652, 23057},
		{2, 0, 0, largest, largest},
		{2, 200, 900, 23652, 9710},
		{3, 0, 0, 0, largest},
		{3, 900, 200, 9115, 9710},
	} {
		for _, w := range testWindows(tt.rotation) {
			x, y := w.at(float64(tt.lx)+0.5, float64(tt.ly)+0.5)
			if gotX, gotY := w.view.Touch(x, y, largest); gotX != tt.x || gotY != tt.y {
				t.Errorf("rotation %d, window %d: Touch at (%d,%d) = %d, %d; want %d, %d", tt.rotation, w.view.WindowW, tt.lx, tt.ly, gotX, gotY, tt.x, tt.y)
			}
		}
	}
}

func TestSize(t *testing.T) {
	for rotation, want := range [][2]int{{7, 4}, {4, 7}, {7, 4}, {4, 7}} {
		if w, h := Size(7, 4, rotation); w != want[0] || h != want[1] {
			t.Errorf("Size(7, 4, %d) = %d, %d; want %v", rotation, w, h, want)
		}
	}
}

// TestViewRoundTrip draws each pixel of a small frame with the draw matrix. Frame
// must find the same pixel at its center and near each corner.
func TestViewRoundTrip(t *testing.T) {
	const fw, fh = 7, 4
	for rotation := range 4 {
		for _, win := range [][2]int{{fw, fh}, {fh, fw}, {70, 70}, {100, 31}, {31, 100}, {3, 3}} {
			v := View{FrameW: fw, FrameH: fh, WindowW: win[0], WindowH: win[1], Scale: 1.5, Rotation: rotation}
			for i := range fw * fh {
				roundTrip(t, v, i%fw, i/fw)
			}
		}
	}
}

// roundTrip draws five points of the frame pixel (px, py) in the window of v and
// finds the pixel again.
func roundTrip(t *testing.T, v View, px, py int) {
	t.Helper()
	m := v.Matrix()
	for _, d := range [][2]float64{{0.5, 0.5}, {0.01, 0.01}, {0.99, 0.01}, {0.01, 0.99}, {0.99, 0.99}} {
		x, y := m.apply(float64(px)+d[0], float64(py)+d[1])
		fx, fy := v.Frame(x/v.Scale, y/v.Scale)
		if fx != px || fy != py {
			t.Fatalf("%+v: the pixel (%d, %d) is drawn at %g, %g, and Frame gives (%d, %d)", v, px, py, x, y, fx, fy)
		}
		if !v.Inside(x/v.Scale, y/v.Scale) || x < 0 || y < 0 || x > float64(v.WindowW) || y > float64(v.WindowH) {
			t.Fatalf("%+v: the pixel (%d, %d) is drawn at %g, %g, outside the picture or the window", v, px, py, x, y)
		}
	}
}

func TestTouchCoord(t *testing.T) {
	const largest = 32767
	t.Run("the first and the last pixel give 0 and 32767", func(t *testing.T) {
		for _, n := range []int{2, 3, 99, 100, 720, 1280, 8192} {
			if got := touchCoord(0, n, largest); got != 0 {
				t.Errorf("touchCoord(0, %d, largest) = %d, want 0", n, got)
			}
			if got := touchCoord(n-1, n, largest); got != largest {
				t.Errorf("touchCoord(%d, %d, largest) = %d, want %d", n-1, n, got, largest)
			}
		}
	})
	t.Run("rounding", func(t *testing.T) {
		tests := []struct {
			p, n int
			want int32
		}{
			{1, 3, 16384},    // 16383.5 rounds up
			{50, 100, 16549}, // 16548.98
			{5, 100, 1655},   // 1654.90
			{1, 720, 46},     // 45.57
			{0, 1, 0},        // a side of one pixel
		}
		for _, tt := range tests {
			if got := touchCoord(tt.p, tt.n, largest); got != tt.want {
				t.Errorf("touchCoord(%d, %d, largest) = %d, want %d", tt.p, tt.n, got, tt.want)
			}
		}
	})
}

// TestPicture turns the pixels of a frame of 720 x 1280 pixels. Each pixel of the picture has
// the pixel of the frame that rotationTable gives.
func TestPicture(t *testing.T) {
	const fw, fh = 720, 1280
	pix := make([]byte, 0, 4*fw*fh)
	for y := range fh {
		for x := range fw {
			pix = append(pix, byte(x), byte(x>>8), byte(y), byte(y>>8))
		}
	}
	for _, tt := range rotationTable {
		out, w, h := Picture(pix, fw, fh, tt.rotation)
		if wantW, wantH := Size(fw, fh, tt.rotation); w != wantW || h != wantH || len(out) != len(pix) {
			t.Fatalf("the picture with the rotation %d has %d x %d pixels in %d bytes, want %d x %d in %d bytes", tt.rotation, w, h, len(out), wantW, wantH, len(pix))
		}
		p := out[4*(tt.ly*w+tt.lx):]
		if x, y := int(p[0])|int(p[1])<<8, int(p[2])|int(p[3])<<8; x != tt.fx || y != tt.fy {
			t.Errorf("rotation %d: the picture has the frame pixel %d, %d at %d, %d; want %d, %d", tt.rotation, x, y, tt.lx, tt.ly, tt.fx, tt.fy)
		}
	}
}
