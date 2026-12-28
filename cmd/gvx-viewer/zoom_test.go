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
	"strings"
	"testing"

	"github.com/ironpark/ggwd"

	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// own are the keys that give the mouse to the viewer.
var own = ggwd.Mods{Ctrl: true, Alt: true}

// zoomApp returns an app with a frame of 720 x 1280 pixels in a window of 360 x 640 DIP. sent takes
// the messages that the app sent, without those of the keys.
func zoomApp(t *testing.T) (a *app, sent func() []message) {
	a = guestApp(t, guestState{})
	a.iw, a.ih = 720, 1280
	a.layout(720, 1280, 2)
	return a, func() (out []message) {
		for len(a.s.out) > 0 {
			if m := <-a.s.out; m.kind == msgPointer {
				out = append(out, m)
			}
		}
		return out
	}
}

// pixels returns the frame pixels at the left end and at the right end of a line of 100 DIP.
func pixels(a *app, x, y float64) (left, right int) {
	left, _, _ = a.framePos(x, y)
	right, _, _ = a.framePos(x+100, y)
	return left, right
}

// The wheel with Ctrl and Alt makes the picture larger below the mouse, and the guest gets nothing.
// A click then goes to the place that the user sees.
func TestAppZoom(t *testing.T) {
	a, sent := zoomApp(t)
	w := a.win.(*fakeWindow)
	a.onMove(ggwd.MouseMoveEvent{X: 100.25, Y: 200.25})
	sent()
	frames := w.frames
	for range 4 {
		a.onScroll(ggwd.ScrollEvent{Y: 1, Modifiers: own})
	}
	checkMessages(t, sent(), nil)
	if left, right := pixels(a, 100.25, 200.25); left != 200 || right != 282 { // 200 pixels / 1.25^4 = 81.92
		t.Errorf("the picture has the pixels %d to %d on 100 DIP, want 200 to 282", left, right)
	}
	if title := w.titles[len(w.titles)-1]; !strings.HasSuffix(title, ": zoom 244 %") || w.frames == frames {
		t.Errorf("the title is %q, and the window drew %d frames", title, w.frames-frames)
	}
	a.onButton(ggwd.MouseButtonEvent{Button: ggwd.MouseButtonLeft, Pressed: true, X: 200.25, Y: 200.25})
	a.onButton(ggwd.MouseButtonEvent{Button: ggwd.MouseButtonLeft, X: 200.25, Y: 200.25})
	checkMessages(t, sent(), []message{ptrMsg(1, 282, 400), ptrMsg(0, 282, 400)})

	a.onScroll(ggwd.ScrollEvent{Y: -9, Modifiers: own})
	if left, right := pixels(a, 100.25, 200.25); left != 200 || right != 400 {
		t.Errorf("at the end, the picture has the pixels %d to %d on 100 DIP, want 200 to 400", left, right)
	}
	if title := w.titles[len(w.titles)-1]; strings.Contains(title, "zoom") {
		t.Errorf("at the end, the title is %q", title)
	}
	a.onScroll(ggwd.ScrollEvent{Y: 1, Modifiers: ggwd.Mods{Ctrl: true}}) // the guest has its own zoom
	if got := sent(); len(got) != 2 {
		t.Errorf("for the wheel with only Ctrl, the guest got %v", got)
	}
}

// The left button with Ctrl and Alt moves the zoomed picture. The guest gets nothing until the button
// is up, also when the keys are up before.
func TestAppMovesZoom(t *testing.T) {
	a, sent := zoomApp(t)
	left := func(pressed bool, m ggwd.Mods) {
		a.onButton(ggwd.MouseButtonEvent{Button: ggwd.MouseButtonLeft, Pressed: pressed, X: 100, Y: 100, Modifiers: m})
	}
	left(true, own)
	left(false, own)
	if got := sent(); len(got) != 2 {
		t.Errorf("without a zoom, the guest got %v for a click", got)
	}
	a.onMove(ggwd.MouseMoveEvent{X: 180, Y: 320})
	sent()
	a.onScroll(ggwd.ScrollEvent{Y: 4, Modifiers: own})
	left(true, own)
	a.onMove(ggwd.MouseMoveEvent{X: 60, Y: 100, Modifiers: own})
	a.onMove(ggwd.MouseMoveEvent{X: 50, Y: 100})
	left(false, ggwd.Mods{})
	checkMessages(t, sent(), nil)
	if x, _, _ := a.framePos(130.1, 320); x != 360 { // the center moved from 180 to 130
		t.Errorf("after the move, the pixel is %d, want 360", x)
	}
	a.onMove(ggwd.MouseMoveEvent{X: 130.1, Y: 320})
	if got := sent(); len(got) != 1 || got[0].x != 360 {
		t.Errorf("after the move, the guest got %v", got)
	}
	// A button that is down belongs to the guest until it is up, and so does the left button then.
	right := ggwd.MouseButtonEvent{Button: ggwd.MouseButtonRight, Pressed: true, X: 100, Y: 100}
	a.onButton(right)
	left(true, own)
	left(false, own)
	right.Pressed = false
	a.onButton(right)
	if got := sent(); len(got) != 4 {
		t.Errorf("for two buttons, the guest got %v", got)
	}
	left(true, own)
	a.onFocus(ggwd.FocusEvent{})
	a.onMove(ggwd.MouseMoveEvent{X: 50, Y: 100})
	if got := sent(); len(got) != 1 {
		t.Errorf("after the window lost the focus, the guest got %v for a move", got)
	}
	// The button can also come up after the end of the connection.
	left(true, own)
	a.dead = true
	left(false, own)
	zoom := a.zoom
	a.onMove(ggwd.MouseMoveEvent{X: 90, Y: 90})
	if a.zoom != zoom {
		t.Errorf("after the button is up, a move changed the zoom from %v to %v", zoom, a.zoom)
	}
}

// A turn of the guest ends a move of the picture, and the guest gets the mouse again.
func TestAppTurnDuringMove(t *testing.T) {
	a, sent := zoomApp(t)
	a.onScroll(ggwd.ScrollEvent{Y: 4, Modifiers: own})
	a.onButton(ggwd.MouseButtonEvent{Button: ggwd.MouseButtonLeft, Pressed: true, X: 100, Y: 100, Modifiers: own})
	a.guest.rotation = 2
	a.layout(720, 1280, 2)
	a.onMove(ggwd.MouseMoveEvent{X: 50, Y: 100})
	if got := sent(); len(got) != 1 {
		t.Errorf("after a turn, the guest got %v for a move", got)
	}
}

// A turn of the guest shows the whole picture again.
func TestAppZoomAfterTurn(t *testing.T) {
	a, _ := zoomApp(t)
	a.onScroll(ggwd.ScrollEvent{Y: 2, Modifiers: own}) // the mouse was never on the window
	if left, right := pixels(a, 130, 320); left != 296 || right != 424 {
		t.Errorf("without a mouse, the picture has the pixels %d to %d on 100 DIP, want 296 to 424", left, right)
	}
	a.guest.rotation = 2
	a.layout(720, 1280, 2)
	if left, right := pixels(a, 100, 200); left != 519 || right != 319 {
		t.Errorf("after the turn, the picture has the pixels %d to %d on 100 DIP, want 519 to 319", left, right)
	}
	// The title of a connection that ended stays.
	a.onScroll(ggwd.ScrollEvent{Y: 2, Modifiers: own})
	a.dead, a.guest.rotation = true, 0
	titles := len(a.win.(*fakeWindow).titles)
	a.layout(720, 1280, 2)
	if got := a.win.(*fakeWindow).titles[titles:]; len(got) != 0 || a.zoom != (screen.Zoom{}) {
		t.Errorf("after a turn without a connection, the titles are %q and the zoom is %v", got, a.zoom)
	}
}
