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

package panel

import "testing"

func TestPlaceWithoutWorkArea(t *testing.T) {
	viewer := Rect{X: 100, Y: 80, W: 400, H: 800}
	for _, work := range []Rect{
		{W: 1920, H: 48},
		{W: 1920, H: 47},
		{W: 0, H: 1040},
		{W: -1, H: 1040},
	} {
		if got := Place(viewer, work); got != (Rect{}) {
			t.Errorf("Place with work area %v returned %v, want an empty rectangle", work, got)
		}
	}
}

func TestPlace(t *testing.T) {
	const border = 48 // the title bar and the border below the page
	full := Rect{0, 0, 1920, 1040}
	for _, tt := range []struct {
		name         string
		viewer, work Rect
		want         Rect
		covers       bool // no side of the viewer has room
	}{
		{"viewer on the left", Rect{100, 80, 400, 800}, full, Rect{516, 48, 360, 720}, false},
		{"viewer in the middle", Rect{760, 80, 400, 800}, full, Rect{1176, 48, 360, 720}, false},
		{"viewer on the right", Rect{1500, 80, 400, 800}, full, Rect{1124, 48, 360, 720}, false},
		{"the last place with room on the right", Rect{1136, 80, 400, 800}, full, Rect{1552, 48, 360, 720}, false},
		{"one less on the right", Rect{1137, 80, 400, 800}, full, Rect{761, 48, 360, 720}, false},
		{"the last place with room on the left", Rect{384, 80, 1500, 800}, full, Rect{8, 48, 360, 720}, false},
		{"one less on the left", Rect{383, 80, 1500, 800}, full, Rect{1552, 48, 360, 720}, true},
		{"viewer as wide as the work area", Rect{0, 32, 1920, 1008}, full, Rect{1552, 0, 360, 720}, true},
		{"another origin", Rect{70, 60, 400, 800}, Rect{60, 48, 1500, 900}, Rect{486, 48, 360, 720}, false},
		{"another origin without room on the left", Rect{380, 90, 1100, 800}, Rect{60, 48, 1500, 900}, Rect{1192, 58, 360, 720}, true},
		{"600 high", Rect{100, 32, 400, 560}, Rect{0, 0, 1000, 600}, Rect{516, 0, 360, 552}, false},
		{"viewer near the bottom", Rect{100, 700, 400, 300}, full, Rect{516, 272, 360, 720}, false},
		{"viewer above the work area", Rect{100, -20, 400, 800}, full, Rect{516, 0, 360, 720}, false},
	} {
		got := Place(tt.viewer, tt.work)
		if got != tt.want {
			t.Errorf("%s: Place gives %v, want %v", tt.name, got, tt.want)
		}
		if got.X < tt.work.X || got.X+got.W > tt.work.X+tt.work.W || got.Y < tt.work.Y || got.Y+border+got.H > tt.work.Y+tt.work.H {
			t.Errorf("%s: the panel %v is outside the work area %v", tt.name, got, tt.work)
		}
		if covers := got.X < tt.viewer.X+tt.viewer.W && got.X+got.W > tt.viewer.X; covers != tt.covers {
			t.Errorf("%s: the panel %v covers the viewer %v: %v, want %v", tt.name, got, tt.viewer, covers, tt.covers)
		}
	}
}
