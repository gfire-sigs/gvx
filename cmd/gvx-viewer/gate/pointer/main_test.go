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

package main

import (
	"image"
	"image/color"
	"testing"

	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// TestPosition compares the frame pixel of a point with the value that a comparison
// of the frame with a screenshot of Android gave.
func TestPosition(t *testing.T) {
	for _, tt := range []struct{ rotation, x, y, fx, fy int }{
		{0, 200, 900, 200, 900},
		{1, 900, 200, 519, 900},
		{2, 200, 900, 519, 379},
		{3, 900, 200, 200, 379},
	} {
		v := screen.View{FrameW: 720, FrameH: 1280, WindowW: windowW, WindowH: windowH, Scale: windowScale, Rotation: tt.rotation}
		x, y := position(v, tt.x, tt.y)
		if fx, fy := v.Frame(x, y); fx != tt.fx || fy != tt.fy {
			t.Errorf("rotation %d: the point %d, %d is the frame pixel %d, %d, want %d, %d", tt.rotation, tt.x, tt.y, fx, fy, tt.fx, tt.fy)
		}
	}
}

func TestLines(t *testing.T) {
	picture := func(x, y int) *image.NRGBA {
		img := image.NewNRGBA(image.Rect(0, 0, 128, 72))
		for i := range 128 * 72 {
			px, py := i%128, i/128
			c := color.NRGBA{A: 255}
			switch {
			case py < 10:
				c = color.NRGBA{R: 200, G: 200, B: 200, A: 255} // the text of the display covers the lines
			case px == x || py == y:
				c.B = 192
			case px > 100 && px < 120 && py > 50:
				c = color.NRGBA{B: 192, A: 255} // a small blue area
			}
			img.SetNRGBA(px, py, c)
		}
		return img
	}
	if x, y, ok := lines(picture(90, 20)); !ok || x != 90 || y != 20 {
		t.Errorf("lines = %d, %d, %v; want 90, 20, true", x, y, ok)
	}
	for name, img := range map[string]image.Image{"no line": picture(-1, -1), "no column": picture(-1, 20), "no row": picture(90, -1)} {
		if x, y, ok := lines(img); ok {
			t.Errorf("%s: lines = %d, %d, true; want false", name, x, y)
		}
	}
}
