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

func TestPlace(t *testing.T) {
	const titleBar = 32
	full := Rect{0, 0, 1920, 1040}
	for _, tt := range []struct {
		name         string
		viewer, work Rect
		want         Rect
		covers       bool // no side of the viewer has room
	}{
		{"viewer on the left", Rect{100, 80, 400, 800}, full, Rect{516, 80, 320, 640}, false},
		{"viewer in the middle", Rect{760, 80, 400, 800}, full, Rect{1176, 80, 320, 640}, false},
		{"viewer on the right", Rect{1500, 80, 400, 800}, full, Rect{1164, 80, 320, 640}, false},
		{"the last place with room on the right", Rect{1176, 80, 400, 800}, full, Rect{1592, 80, 320, 640}, false},
		{"one less on the right", Rect{1177, 80, 400, 800}, full, Rect{841, 80, 320, 640}, false},
		{"the last place with room on the left", Rect{344, 80, 1500, 800}, full, Rect{8, 80, 320, 640}, false},
		{"one less on the left", Rect{343, 80, 1500, 800}, full, Rect{1592, 80, 320, 640}, true},
		{"viewer as wide as the work area", Rect{0, 32, 1920, 1008}, full, Rect{1592, 32, 320, 640}, true},
		{"another origin", Rect{70, 60, 400, 800}, Rect{60, 48, 1500, 900}, Rect{486, 80, 320, 640}, false},
		{"another origin without room on the left", Rect{380, 90, 1100, 800}, Rect{60, 48, 1500, 900}, Rect{1232, 90, 320, 640}, true},
		{"600 high", Rect{100, 32, 400, 560}, Rect{0, 0, 1000, 600}, Rect{516, 32, 320, 560}, false},
		{"viewer near the bottom", Rect{100, 700, 400, 300}, full, Rect{516, 400, 320, 640}, false},
		{"viewer above the work area", Rect{100, -20, 400, 800}, full, Rect{516, 32, 320, 640}, false},
	} {
		got := Place(tt.viewer, tt.work)
		if got != tt.want {
			t.Errorf("%s: Place gives %v, want %v", tt.name, got, tt.want)
		}
		if got.X < tt.work.X || got.X+got.W > tt.work.X+tt.work.W || got.Y-titleBar < tt.work.Y || got.Y+got.H > tt.work.Y+tt.work.H {
			t.Errorf("%s: the panel %v is outside the work area %v", tt.name, got, tt.work)
		}
		if covers := got.X < tt.viewer.X+tt.viewer.W && got.X+got.W > tt.viewer.X; covers != tt.covers {
			t.Errorf("%s: the panel %v covers the viewer %v: %v, want %v", tt.name, got, tt.viewer, covers, tt.covers)
		}
	}
}
