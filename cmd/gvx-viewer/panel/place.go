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

// Rect is a rectangle in device-independent pixels.
type Rect struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	W float64 `json:"w"`
	H float64 `json:"h"`
}

// The numbers of Place.
const (
	panelWidth  = 360
	panelHeight = 828
	frame       = 48 // the most that the title bar and the borders add to a side of the page
	gap         = 16 // the space between the viewer and the panel
	margin      = 8  // the space between the panel and the side of the work area
)

// TitleBar is the height of the title bar of a window in device-independent pixels.
const TitleBar = 32

// Place returns the place of the panel. viewer is the content of the viewer window without
// its title bar, and work is the part of its monitor for windows. X and Y of the result belong
// to the window of the panel with its title bar. W and H are the size of the page.
//
// The panel comes to the right of the viewer. Without room there, it comes to the left.
// Without room there also, it comes to the right side of the work area and covers a part of
// the viewer. An empty result means the work area has no room for the panel.
func Place(viewer, work Rect) Rect {
	if work.H <= frame || work.W <= 0 {
		return Rect{}
	}
	p := Rect{W: panelWidth, H: min(panelHeight, work.H-frame)}
	right, end := viewer.X+viewer.W, work.X+work.W
	switch {
	case right+gap+p.W+margin <= end:
		p.X = right + gap
	case viewer.X-gap-p.W-margin >= work.X:
		p.X = viewer.X - gap - p.W
	default:
		p.X = end - margin - p.W
	}
	p.Y = max(min(viewer.Y-TitleBar, work.Y+work.H-frame-p.H), work.Y)
	return p
}
