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
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// framePixels names the frame pixel that the user sees at a pixel of the picture. The
// frame has 720 x 1280 pixels, and each value comes from a comparison of the frame
// with a screenshot of Android. The first four points of a rotation are the corners.
var framePixels = []struct {
	rotation, w, h int      // the rotation and the size of the picture
	points         [][4]int // a pixel of the picture, and its frame pixel
}{
	{0, 720, 1280, [][4]int{{0, 0, 0, 0}, {719, 0, 719, 0}, {0, 1279, 0, 1279}, {719, 1279, 719, 1279}, {200, 900, 200, 900}}},
	{1, 1280, 720, [][4]int{{0, 0, 719, 0}, {1279, 0, 719, 1279}, {0, 719, 0, 0}, {1279, 719, 0, 1279}, {900, 200, 519, 900}}},
	{2, 720, 1280, [][4]int{{0, 0, 719, 1279}, {719, 0, 0, 1279}, {0, 1279, 719, 0}, {719, 1279, 0, 0}, {200, 900, 519, 379}}},
	{3, 1280, 720, [][4]int{{0, 0, 0, 1279}, {1279, 0, 0, 0}, {0, 719, 719, 1279}, {1279, 719, 719, 0}, {900, 200, 200, 379}}},
}

// axis returns the position of the pixel p of a side of n pixels on the touch screen.
func axis(p, n int) int32 {
	return int32(math.Round(float64(p) * ctrl.MaxCoordinate / float64(n-1)))
}

// TestAppRotationInput starts touches and presses the mouse on a picture in each
// rotation. The window has a border of 100 pixels, first on the left and the right,
// and then above and below.
func TestAppRotationInput(t *testing.T) {
	const border = 100
	for _, tt := range framePixels {
		for _, side := range []bool{true, false} {
			ww, wh, dx, dy := tt.w, tt.h+2*border, 0, border
			if side {
				ww, wh, dx, dy = tt.w+2*border, tt.h, border, 0
			}
			t.Run(fmt.Sprintf("rotation %d, window %d x %d", tt.rotation, ww, wh), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := &fakeToucher{}
					s, _, _ := connect(t, 720, 1280)
					a := &app{s: s, host: &fakeHost{}, win: &fakeWindow{}, iw: 720, ih: 1280, touchConn: f}
					a.startTouch()
					a.guest.rotation = tt.rotation
					a.layout(2*ww, 2*wh, 2)

					id := ggwd.TouchID(0)
					touch := func(x, y float64) []ctrl.Contact {
						id++
						a.HandleEvent(touchEvent(id, ggwd.TouchPhaseBegan, x, y))
						time.Sleep(time.Second)
						list := a.touches.list()
						a.HandleEvent(touchEvent(id, ggwd.TouchPhaseEnded, x, y))
						time.Sleep(time.Second)
						return list
					}
					for i, p := range tt.points {
						x, y := float64(dx+p[0])+0.5, float64(dy+p[1])+0.5
						wantList(t, fmt.Sprintf("contacts of a touch at the pixel %d, %d", p[0], p[1]), touch(x, y), one(uint32(i), axis(p[2], 720), axis(p[3], 1280)))
						a.HandleEvent(ggwd.MouseButtonEvent{X: x, Y: y, Button: ggwd.MouseButtonLeft, Pressed: true})
						a.HandleEvent(ggwd.MouseButtonEvent{X: x, Y: y, Button: ggwd.MouseButtonLeft})
						if m := <-s.out; m != ptrMsg(1, p[2], p[3]) {
							t.Errorf("mouse press at the pixel %d, %d = %+v, want the frame pixel %d, %d", p[0], p[1], m, p[2], p[3])
						}
						<-s.out // the release
					}
					outside := [][2]float64{{float64(dx) - 0.5, float64(wh) / 2}, {float64(ww-dx) + 0.5, float64(wh) / 2}}
					if !side {
						outside = [][2]float64{{float64(ww) / 2, float64(dy) - 0.5}, {float64(ww) / 2, float64(wh-dy) + 0.5}}
					}
					for _, p := range outside {
						wantList(t, fmt.Sprintf("contacts of a touch at %g, %g on the border", p[0], p[1]), touch(p[0], p[1]), none)
					}
					a.finish()
				})
			})
		}
	}
}

// guestApp returns an app with a window of 450 x 800 DIP, whose follower knows state. The
// follower does not run.
func guestApp(t *testing.T, state guestState) *app {
	t.Helper()
	s, _, _ := connect(t, 720, 1280)
	t.Cleanup(s.close)
	f := newFollower(guest{}, android.Ready, false)
	f.state = state
	return &app{s: s, host: &fakeHost{}, win: &fakeWindow{w: 450, h: 800}, winW: 450, winH: 800, follow: f}
}

// TestAppTurnsWindow covers the size of the window after each change of the rotation.
func TestAppTurnsWindow(t *testing.T) {
	for _, tt := range []struct {
		name     string
		from, to int
		set      func(w *fakeWindow)
		w, h     float64 // before the change
		wantW    float64
		wantH    float64
	}{
		{"portrait to landscape", 0, 1, nil, 450, 800, 800, 450},
		{"portrait to the other landscape", 2, 3, nil, 450, 800, 800, 450},
		{"landscape to portrait", 3, 0, nil, 800, 450, 450, 800},
		{"landscape to the other portrait", 1, 2, nil, 800, 450, 450, 800},
		{"portrait to the other portrait", 0, 2, nil, 450, 800, 450, 800},
		{"landscape to the other landscape", 1, 3, nil, 800, 450, 800, 450},
		{"no change", 1, 1, nil, 450, 800, 450, 800},
		{"the user gave the window the shape before", 0, 1, nil, 900, 700, 900, 700},
		{"the user gave the window another size", 0, 1, nil, 300, 700, 700, 300},
		{"higher than the monitor", 1, 0, nil, 1600, 900, 567, 1008}, // the work area has 1920 x 1040 DIP
		{"higher with its title bar", 1, 0, nil, 1020, 510, 504, 1008},
		{"wider than the monitor", 0, 1, nil, 1000, 2000, 1920, 960},
		{"no monitor", 1, 0, func(w *fakeWindow) { w.closed = true }, 1600, 900, 900, 1600},
		{"maximized", 0, 1, func(w *fakeWindow) { w.max = true }, 450, 800, 450, 800},
		{"full screen", 0, 1, func(w *fakeWindow) { w.full = true }, 450, 800, 450, 800},
		{"minimized", 0, 1, func(w *fakeWindow) { w.min = true }, 450, 800, 450, 800},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := guestApp(t, guestState{state: android.Ready, rotation: tt.to, found: true})
			a.guest.rotation, a.rotation, a.turned = tt.from, tt.from, tt.from%2 == 1
			w := a.win.(*fakeWindow)
			w.w, w.h, a.winW, a.winH = tt.w, tt.h, tt.w, tt.h
			if tt.set != nil {
				tt.set(w)
			}
			a.onWake()
			a.onWake()
			if w.w != tt.wantW || w.h != tt.wantH {
				t.Errorf("the window has %g x %g DIP, want %g x %g", w.w, w.h, tt.wantW, tt.wantH)
			}
			// The user still sees the old picture, so a click belongs to it.
			if r := a.view().Rotation; r != tt.from {
				t.Errorf("before the next frame, the rotation of the picture is %d, want %d", r, tt.from)
			}
			a.layout(1000, 1000, 1)
			if r := a.view().Rotation; r != tt.to {
				t.Errorf("in the next frame, the rotation of the picture is %d, want %d", r, tt.to)
			}
		})
	}
}

// TestAppPointerAfterTurn turns the guest while the mouse rests on the window with a button
// down. A wheel line and the release of the button then belong to the new picture below the
// mouse.
func TestAppPointerAfterTurn(t *testing.T) {
	a := guestApp(t, guestState{state: android.Ready, rotation: 1, found: true})
	a.iw, a.ih = 720, 1280
	sent := func() (out []message) {
		for len(a.s.out) > 0 {
			out = append(out, <-a.s.out)
		}
		return out
	}
	a.guest.rotation = 1
	a.layout(1280, 720, 1)
	a.onButton(ggwd.MouseButtonEvent{Button: ggwd.MouseButtonLeft, Pressed: true, X: 900, Y: 200})
	checkMessages(t, sent(), []message{ptrMsg(1, 519, 900)})
	a.guest.rotation = 3
	a.layout(1280, 720, 1)
	a.onScroll(ggwd.ScrollEvent{Y: 1})
	checkMessages(t, sent(), []message{ptrMsg(1|wheelUp, 200, 379), ptrMsg(1, 200, 379)})
	a.guest.rotation = 1
	a.layout(1280, 720, 1)
	a.onFocus(ggwd.FocusEvent{})
	checkMessages(t, sent(), []message{ptrMsg(0, 519, 900)})
}

// size is the size of a window in DIP.
type size struct{ w, h float64 }

var (
	portrait  = size{450, 800}
	landscape = size{800, 450}
	large     = size{2000, 1000} // the size of the desktop
)

// desktop is a window of ggwd on a system. It follows the rules of ggwd that matter for
// the size. The system changes the size and the state, and ggwd stores them later. A
// getter reads a copy of these values. The events wait in a queue.
type desktop struct {
	fakeHost
	a    *app
	busy bool // the screen of the guest changes, so the app wakes in each loop

	real           size // the size on the screen
	stored         size // the size that ggwd knows
	reported       size // the size of the last ResizeEvent
	max, full, min bool
	state          ggwd.WindowState // the state of the last WindowStateEvent
	inSize         func()           // runs one time during SetSize
	refuse         bool             // the system takes back each size of SetSize
	copied         fakeWindow       // the copy that the getters read

	mu     sync.Mutex
	events []ggwd.Event
}

func (d *desktop) SetTitle(string)    {}
func (d *desktop) RequestFrame()      {}
func (d *desktop) Close()             {}
func (d *desktop) IsMaximized() bool  { return d.copied.max }
func (d *desktop) IsFullscreen() bool { return d.copied.full }
func (d *desktop) IsMinimized() bool  { return d.copied.min }

func (d *desktop) Position() (x, y float64) { return d.copied.Position() }
func (d *desktop) Monitor() (monitor, bool) { return d.copied.Monitor() }

// Wake puts a WakeEvent into the queue.
func (d *desktop) Wake() { d.push(ggwd.WakeEvent{}) }

// push puts an event into the queue.
func (d *desktop) push(ev ggwd.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, ev)
}

// snapshot copies the values for the getters.
func (d *desktop) snapshot() {
	d.copied = fakeWindow{max: d.max, full: d.full, min: d.min}
}

// report queues a ResizeEvent for a new size.
func (d *desktop) report(s size) {
	if s != d.reported {
		d.reported = s
		d.push(ggwd.ResizeEvent{Width: s.w, Height: s.h})
	}
}

// SetSize does nothing for the size that ggwd knows already, and for a maximized window, as
// on Windows and Linux.
// After each call, ggwd copies the values for the getters.
func (d *desktop) SetSize(width, height float64) {
	defer d.snapshot()
	s := size{width, height}
	if s == d.stored || d.max {
		return
	}
	d.stored = s
	if f := d.inSize; f != nil {
		d.inSize = nil
		f()
	}
	if !d.full && !d.refuse {
		d.real = s
		d.report(s)
	}
}

// resize gives the window a size, as the system does. ggwd stores no size of a window
// that is full screen or minimized.
func (d *desktop) resize(s size) {
	d.real = s
	if !d.full && !d.min {
		d.stored = s
		d.report(s)
	}
}

// loop is one iteration of the loop of ggwd. It gives the events to the app.
func (d *desktop) loop() {
	if d.busy {
		d.a.wake()
	}
	d.report(d.real)
	d.reportState()
	d.snapshot()
	d.dispatch()
}

// reportState queues a WindowStateEvent for a new state.
func (d *desktop) reportState() {
	state := ggwd.WindowStateNormal
	switch {
	case d.full:
		state = ggwd.WindowStateFullscreen
	case d.min:
		state = ggwd.WindowStateMinimized
	case d.max:
		state = ggwd.WindowStateMaximized
	}
	if state != d.state {
		d.state = state
		d.push(ggwd.WindowStateEvent{State: state})
	}
}

// dispatch gives the events of the queue to the app.
func (d *desktop) dispatch() {
	for {
		d.mu.Lock()
		events := d.events
		d.events = nil
		d.mu.Unlock()
		if len(events) == 0 {
			return
		}
		for _, ev := range events {
			d.a.HandleEvent(ev)
		}
	}
}

// maximize changes the state and the size as Windows does. ggwd reports both in the message
// of Windows. It gives the events to the app at once, before it copies the values for the
// getters.
func (d *desktop) maximize(maximized bool, s size) {
	d.max = maximized
	d.reportState()
	d.resize(s)
	d.dispatch()
}

// grow gives the window the sizes of an animation to the size large, which takes 600 ms.
func (d *desktop) grow() {
	for i := range 41 {
		f := float64(i) / 40
		d.resize(size{portrait.w + (large.w-portrait.w)*f, portrait.h + (large.h-portrait.h)*f})
		d.wait(15 * time.Millisecond)
	}
}

// wait runs the loop for some time.
func (d *desktop) wait(limit time.Duration) {
	for end := time.Now().Add(limit); time.Now().Before(end); {
		d.loop()
		time.Sleep(5 * time.Millisecond)
	}
}

// run runs the loop until a change of the window is complete.
func (d *desktop) run() { d.wait(time.Second) }

// rotate gives the app a new rotation of the guest.
func (d *desktop) rotate(rotation int) {
	d.a.follow.state.rotation = rotation
	d.a.wake()
}

// want reports an error when the window has not the size s.
func (d *desktop) want(t *testing.T, when string, s size) {
	t.Helper()
	if d.real != s {
		t.Errorf("%s: the window has the size %v, want %v", when, d.real, s)
	}
}

// newDesktop returns the window of an app with the rotation 0.
func newDesktop(t *testing.T) *desktop {
	t.Helper()
	d := &desktop{a: guestApp(t, guestState{state: android.Ready, found: true})}
	d.a.win, d.a.host = d, d
	d.resize(portrait)
	d.run()
	return d
}

// TestAppTurnsWindowLater turns the picture while the window cannot take a new size, and
// after that. The window takes the shape of the picture when it is normal again, and a
// later rotation gives the first shape again. The systems report the end of a state in
// different orders.
func TestAppTurnsWindowLater(t *testing.T) {
	maximize := func(d *desktop) {
		d.max = true
		d.loop()
		d.resize(large)
	}
	fullScreen := func(d *desktop) {
		d.full = true
		d.loop()
		d.resize(large)
	}
	for _, tt := range []struct {
		name       string
		begin, end func(d *desktop)
	}{
		{"maximized", maximize, func(d *desktop) {
			d.max = false
			d.wait(35 * time.Millisecond)
			d.resize(portrait)
		}},
		{"maximized, size first", maximize, func(d *desktop) {
			d.resize(portrait)
			d.wait(35 * time.Millisecond)
			d.max = false
		}},
		{"maximized, many sizes", maximize, func(d *desktop) {
			d.max = false
			for i := range 40 {
				d.resize(size{large.w - 38*float64(i), large.h - 5*float64(i)})
				d.wait(15 * time.Millisecond)
			}
			d.resize(portrait)
		}},
		{"full screen", fullScreen, func(d *desktop) {
			d.full = false
			d.loop()
			d.resize(portrait)
		}},
		{"full screen, size first", fullScreen, func(d *desktop) {
			d.resize(portrait)
			d.loop()
			d.full = false
		}},
		{"full screen, size first at both ends", func(d *desktop) {
			d.resize(large)
			d.loop()
			d.full = true
		}, func(d *desktop) {
			d.resize(portrait)
			d.loop()
			d.full = false
		}},
		{"minimized", func(d *desktop) { d.min = true }, func(d *desktop) {
			// Windows gives the window its old size a moment after the end of the state.
			// If the app changes the size in between, ggwd does not see this old size.
			d.min = false
			d.loop()
			d.real = portrait
		}},
	} {
		for _, busy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, busy %t", tt.name, busy), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					turnLater(t, busy, tt.begin, tt.end)
				})
			})
		}
	}
}

// turnLater runs one case of TestAppTurnsWindowLater. The functions begin and end change
// the state of the window.
func turnLater(t *testing.T, busy bool, begin, end func(d *desktop)) {
	t.Helper()
	d := newDesktop(t)
	d.busy = busy
	begin(d)
	d.run()
	held := d.real
	d.rotate(1)
	d.run()
	d.want(t, "after the rotation 1", held)
	end(d)
	d.run()
	d.want(t, "after the window is normal again", landscape)
	d.rotate(0)
	d.loop()
	d.want(t, "after the rotation 0", portrait)
	d.run()

	begin(d)
	d.run()
	end(d)
	d.run()
	d.want(t, "after the state without a rotation", portrait)
	d.rotate(3)
	d.loop()
	d.want(t, "after the rotation 3", landscape)
}

// TestAppTurnsWindowDuringMaximize turns the picture at the moment at which the window
// becomes maximized. The window takes the new shape when it is normal again, also when the
// guest changes its screen all the time.
func TestAppTurnsWindowDuringMaximize(t *testing.T) {
	for _, tt := range []struct {
		name  string
		begin func(d *desktop)
	}{
		{"the user drags the window to the top edge", func(d *desktop) {
			time.Sleep(time.Second) // Windows holds the loop during the drag
			d.maximize(true, large)
		}},
		{"the size comes before the state", sizeFirst(large)},
		{"the size with the new width comes before the state", sizeFirst(size{landscape.w, large.h})},
		{"the size with the new height comes before the state", sizeFirst(size{large.w, landscape.h})},
		{"many sizes come before the state", func(d *desktop) {
			d.refuse = true // the system owns the size
			d.grow()
			d.max = true
			d.loop()
			d.refuse = false
		}},
		{"many sizes replace the size of the turn", func(d *desktop) {
			d.grow()
			d.max = true
			d.loop()
		}},
	} {
		for _, busy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, busy %t", tt.name, busy), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					turnDuringMaximize(t, busy, tt.begin)
				})
			})
		}
	}
}

// sizeFirst returns a function that maximizes a window to the size s. The new size comes
// before the new state.
func sizeFirst(s size) func(d *desktop) {
	return func(d *desktop) {
		d.refuse = true // the system owns the size
		d.resize(s)
		d.loop()
		d.max = true
		d.loop()
		d.refuse = false
	}
}

// turnDuringMaximize runs one case of TestAppTurnsWindowDuringMaximize. The function begin
// maximizes the window.
func turnDuringMaximize(t *testing.T, busy bool, begin func(d *desktop)) {
	t.Helper()
	d := newDesktop(t)
	d.busy = busy
	d.rotate(1)
	begin(d)
	held := d.real
	d.run()
	d.want(t, "while the window is maximized", held)
	d.maximize(false, portrait)
	d.run()
	d.want(t, "after the window is normal again", landscape)
	d.resize(portrait) // the user gives the window another shape
	d.run()
	d.want(t, "after the change of the user", portrait)
	d.maximize(true, large)
	d.run()
	d.maximize(false, portrait)
	d.run()
	d.want(t, "after the next maximized state", portrait)
}

// TestAppKeepsSizeOfUser maximizes the window directly after a turn. The turn was complete, so
// the app does not change the size that the user selects after that.
func TestAppKeepsSizeOfUser(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDesktop(t)
		d.rotate(1)
		d.wait(100 * time.Millisecond)
		d.want(t, "after the rotation 1", landscape)
		d.maximize(true, large)
		d.run()
		half := size{960, 1040}
		d.maximize(false, half)
		d.run()
		d.want(t, "after the user moved the window to one half of the screen", half)
	})
}

// TestAppTurnsWindowTwice covers a second rotation during the change of the size.
func TestAppTurnsWindowTwice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDesktop(t)
		d.min = true
		d.run()
		d.min = false
		d.run()
		d.inSize = func() { d.rotate(0) }
		d.rotate(1)
		d.run()
		d.want(t, "after the rotations 1 and 0", portrait)
		d.rotate(1)
		d.run()
		d.want(t, "after the next rotation 1", landscape)
	})
}

// TestAppTurnsWindowRefused covers a system that keeps the size of the window for some
// time. The shape is correct again after the next change that the system permits.
func TestAppTurnsWindowRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := newDesktop(t)
		d.refuse = true
		d.rotate(1)
		d.run()
		d.want(t, "after the refused rotation 1", portrait)
		d.refuse = false // ggwd still has the refused size
		d.rotate(0)
		d.run()
		d.want(t, "after the rotation 0", portrait)
		d.rotate(1)
		d.run()
		d.want(t, "after the rotation 1", landscape)
	})
}

// TestAppResize covers a new size of the window. The window draws at the new size. Only a
// window that follows a guest needs a wake later.
func TestAppResize(t *testing.T) {
	for _, follows := range []bool{false, true} {
		a := guestApp(t, guestState{})
		if !follows {
			a.follow = nil
		}
		a.HandleEvent(ggwd.ResizeEvent{Width: 500, Height: 600})
		if n := a.win.(*fakeWindow).frames; n != 1 {
			t.Errorf("follows %t: %d frames asked, want 1", follows, n)
		}
		if got := a.windowTimer != nil; got != follows {
			t.Errorf("follows %t: a timer runs = %t", follows, got)
		}
		a.HandleEvent(ggwd.ClosedEvent{})
	}
}

// TestAppWakesNoEndedLoop covers the end of the loop of ggwd, with and without a
// ClosedEvent. The app must not wake ggwd after that.
func TestAppWakesNoEndedLoop(t *testing.T) {
	for _, closed := range []bool{true, false} {
		t.Run(fmt.Sprintf("closed %t", closed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := guestApp(t, guestState{})
				h := a.host.(*fakeHost)
				a.controls = newControls(nil, io.Discard)
				a.awaitControls()
				a.HandleEvent(ggwd.ResizeEvent{Width: 450, Height: 800})
				if closed {
					a.HandleEvent(ggwd.ClosedEvent{})
					a.HandleEvent(ggwd.WakeEvent{})
					time.Sleep(time.Second) // ggwd stops its renderer
					a.wake()
				}
				a.finish()
				a.wake()      // an answer of the guest can come later
				a.clearWake() // expose any timer still calling the host
				time.Sleep(time.Minute)
				synctest.Wait()
				if n := h.wakes.Load(); n != 0 {
					t.Errorf("%d wakes after the end of the loop, want 0", n)
				}
			})
		})
	}
}

type monitorWindow struct {
	fakeWindow
	m monitor
}

func (w *monitorWindow) Monitor() (monitor, bool) { return w.m, true }

func TestUnavailableMonitorGeometry(t *testing.T) {
	a := guestApp(t, guestState{})
	w := &monitorWindow{}
	a.win = w
	started := false
	a.controls.start = func([]string, func(string)) (io.Closer, error) {
		started = true
		return nil, nil
	}
	for _, scale := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		w.m.scale = scale
		w.m.work.W, w.m.work.H = 1200, 800
		a.openControls()
		a.layout(320, 240, scale)
		if started || a.view().Scale != 1 {
			t.Fatalf("invalid scale %v: panel started=%t, frame scale=%v", scale, started, a.view().Scale)
		}
	}
	w.m.scale = 1
	for _, work := range [][2]float64{{0, 800}, {1200, 32}, {1200, 0}} {
		w.m.work.W, w.m.work.H = work[0], work[1]
		a.openControls()
		if width, height := a.fitMonitor(800, 450); started || width != 800 || height != 450 {
			t.Fatalf("work area %v: panel started=%t, window=%gx%g", work, started, width, height)
		}
	}
	w.m.work.W, w.m.work.H = 1200, 800
	a.openControls()
	if !started {
		t.Fatal("panel did not open after monitor geometry became available")
	}
}

// TestAppShow covers the geometry of a frame of the window. The draw and each later
// input use the newest rotation.
func TestAppShow(t *testing.T) {
	a := frameApp(t)
	for rotation := range 4 {
		a.guest.rotation = rotation
		want := screen.View{FrameW: 320, FrameH: 240, WindowW: 1000, WindowH: 500, Scale: 2, Rotation: rotation}
		var drawn []screen.View
		a.show(1000, 500, 2, func(v screen.View) { drawn = append(drawn, v) })
		if !slices.Equal(drawn, []screen.View{want}) {
			t.Errorf("the window drew %+v, want one time %+v", drawn, want)
		}
		if got := a.view(); got != want {
			t.Errorf("an input uses %+v, want %+v", got, want)
		}
	}
}

// snapshotApp returns an app that saves a snapshot of an Android guest after the delay
// after. The app starts now. Only the first pixel of its painted frame is not black.
func snapshotApp(t *testing.T, painted bool, after time.Duration) *app {
	t.Helper()
	a := frameApp(t)
	if painted {
		if err := (lockedSink{s: a.s}).SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
			t.Fatal(err)
		}
		a.s.finishUpdate()
	}
	a.cfg = config{snapshot: filepath.Join(t.TempDir(), "out.png"), snapshotAfter: after, android: true}
	a.started = time.Now()
	return a
}

// savedRotation returns the rotation of the picture in the snapshot of a, from the size of the
// picture and the place of the first pixel of the frame. It returns -1 without a snapshot.
func savedRotation(t *testing.T, a *app) int {
	t.Helper()
	f, err := os.Open(a.cfg.snapshot)
	if errors.Is(err, fs.ErrNotExist) {
		return -1
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	for rotation, want := range []struct{ w, h, x, y int }{
		{320, 240, 0, 0},
		{240, 320, 0, 319},
		{320, 240, 319, 239},
		{240, 320, 239, 0},
	} {
		pixel := color.NRGBAModel.Convert(img.At(want.x, want.y))
		if img.Bounds() == image.Rect(0, 0, want.w, want.h) && pixel == (color.NRGBA{1, 2, 3, 255}) {
			return rotation
		}
	}
	t.Fatalf("the snapshot of %v shows the frame in no known direction", img.Bounds())
	return -1
}

// TestAppStartsTouch covers the states of the guest that start the touch sender.
func TestAppStartsTouch(t *testing.T) {
	for _, tt := range []struct {
		name  string
		state android.State
		dead  bool // the session ended before
		want  bool
	}{
		{"Android starts", android.Starting, false, false},
		{"paused", android.Paused, false, false},
		{"ready", android.Ready, false, true},
		{"not Android", android.NotAndroid, false, true},
		{"ready after the end of the session", android.Ready, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := guestApp(t, guestState{state: tt.state})
				a.follow = newFollower(guest{}, tt.state, false)
				a.touchConn, a.dead = &fakeToucher{}, tt.dead
				a.onWake()
				if got := a.touch != nil; got != tt.want {
					t.Errorf("the touch sender runs: %v, want %v", got, tt.want)
				}
				a.finish()
			})
		})
	}
}

// TestAppGuestTitle covers the message of the guest in the title of the window.
func TestAppGuestTitle(t *testing.T) {
	a := guestApp(t, guestState{})
	w := a.win.(*fakeWindow)
	say := func(message string) {
		a.follow.state.message = message
		a.onWake()
		a.onWake()
	}
	say("")
	say("Android starts")
	say("Pa\x00used\n" + strings.Repeat("x", 200))
	say("")
	want := []string{"gvx-viewer: test: Android starts", "gvx-viewer: test: Paused" + strings.Repeat("x", 94), "gvx-viewer: test"}
	if !slices.Equal(w.titles, want) {
		t.Errorf("titles = %q, want %q", w.titles, want)
	}

	// The text of the end of the session stays.
	a.s.wake = func() {}
	a.s.fail(errors.New("rfb: read a message: EOF"))
	w.titles = nil
	say("Paused")
	say("")
	if want := []string{"gvx-viewer: disconnected: rfb: read a message: EOF"}; !slices.Equal(w.titles, want) {
		t.Errorf("titles after the end of the session = %q, want %q", w.titles, want)
	}
}

// TestSnapshotRotationWhenDue turns the guest between the start and the snapshot. The
// snapshot has the rotation at its own time, also when that time is late.
func TestSnapshotRotationWhenDue(t *testing.T) {
	for _, after := range []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute} {
		t.Run(after.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := snapshotApp(t, true, after)
				g := &fakeGuest{start: a.started}
				g.dumpsys = func() (string, error) {
					if time.Since(a.started) < after-time.Second {
						return "    mRotation=0 a\n", nil
					}
					return "    mRotation=1 a\n", nil
				}
				wakes := make(chan struct{}, 1)
				a.host = &fakeHost{onWake: func() { wakes <- struct{}{} }}
				a.startTimers()
				a.follow = newFollower(g.guest(), android.Starting, true)
				a.follow.wait = after
				defer a.follow.close()
				a.follow.start(a.wake)
				a.wake()
				for w := a.win.(*fakeWindow); w.closes == 0; {
					<-wakes
					a.onWake()
				}
				rotation, at := savedRotation(t, a), time.Since(a.started)
				a.onClosed()
				a.finish()
				if code, line := exitStatus(a.end()); rotation != 1 || at != after || code != 0 {
					t.Errorf("a snapshot with the rotation %d at %v, the code %d, and %q; want the rotation 1 at %v and the code 0", rotation, at, code, line, after)
				}
			})
		})
	}
}

// TestSnapshotRotation covers the wait of a snapshot run for the rotation. The log of
// Android has two old events, and the display has the rotation of the second one.
func TestSnapshotRotation(t *testing.T) {
	for _, tt := range []struct {
		name     string
		getprop  func() (string, error)
		dumpsys  string
		fails    int // the first answers without a rotation
		rotation int // of the snapshot
		at       time.Duration
		none     bool // no snapshot in 60 s
		reads    []time.Duration
	}{
		{"the present rotation", nil, "    mRotation=2 a\n", 0, 2, time.Second, false, each(0, 0)},
		{"three answers without a rotation", nil, "    mRotation=2 a\n", 3, 2, 7 * time.Second, false, []time.Duration{0, 2 * time.Second, 4 * time.Second, 6 * time.Second}},
		{"not Android", func() (string, error) { return "", errNotFound }, "", 0, 0, 0, false, nil},
		{"no answer with a rotation", nil, "    mFocus=null\n", 0, 0, 0, true, nil},
		{"Android starts for a minute", func() (string, error) { return "\n", nil }, "", 0, 0, 0, true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeGuest{getprop: tt.getprop, start: time.Now()}
				var answers int
				g.dumpsys = func() (string, error) {
					time.Sleep(time.Second)
					if answers++; answers <= tt.fails {
						return "    mFocus=null\n", nil
					}
					return tt.dumpsys, nil
				}
				g.logcat = func(_ int, out io.Writer, end <-chan struct{}) int {
					io.WriteString(out, eventTo1)
					time.Sleep(10 * time.Millisecond)
					io.WriteString(out, eventTo2)
					<-end
					return 0
				}
				a := snapshotApp(t, true, 0)
				wakes := make(chan struct{}, 1)
				a.host = &fakeHost{onWake: func() { wakes <- struct{}{} }}
				a.startTimers()
				a.follow = newFollower(g.guest(), android.Starting, true)
				defer a.follow.close()
				a.follow.start(a.wake)
				a.wake()

				w := a.win.(*fakeWindow)
				for w.closes == 0 {
					<-wakes
					a.onWake()
				}
				defer time.Sleep(time.Second) // the end of an answer that still comes
				rotation, end := savedRotation(t, a), time.Since(a.started)
				a.onClosed()
				a.finish()
				code, line := exitStatus(a.end())
				if tt.none {
					if rotation != -1 || end != time.Minute || code != 3 || line != "no rotation in 60s" {
						t.Errorf("a snapshot with the rotation %d, the end after %v with the code %d and %q; want none, 1m0s, 3, and no rotation in 60s", rotation, end, code, line)
					}
				} else if rotation != tt.rotation || end != tt.at || code != 0 {
					t.Errorf("a snapshot with the rotation %d at %v and the code %d; want the rotation %d at %v and the code 0", rotation, end, code, tt.rotation, tt.at)
				}
				g.wantTimes(t, "logcat", nil)
				if tt.reads != nil {
					g.wantTimes(t, "dumpsys", tt.reads)
				}
			})
		})
	}
}

// TestSnapshotRunEnds covers the end of a snapshot run of an Android guest that never gives a
// rotation, with and without pixels on the screen.
func TestSnapshotRunEnds(t *testing.T) {
	for _, tt := range []struct {
		name  string
		after time.Duration
		boot  string // the answer of getprop
		blank bool   // no pixels come
		end   time.Duration
		line  string
	}{
		{"no rotation, short delay", 50 * time.Second, "1\n", false, 60 * time.Second, "no rotation in 60s"},
		{"no rotation, delay near the limit", 55 * time.Second, "1\n", false, 65 * time.Second, "no rotation in 65s"},
		{"no rotation, long delay", 2 * time.Minute, "1\n", false, 130 * time.Second, "no rotation in 130s"},
		{"slow answers while Android starts", 2 * time.Minute, "\n", false, 130 * time.Second, "no rotation in 130s"},
		{"no pixels, delay near the limit", 55 * time.Second, "1\n", true, 60 * time.Second, "no pixels in 60s"},
		{"no pixels, long delay", 10 * time.Minute, "1\n", true, 60 * time.Second, "no pixels in 60s"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := snapshotApp(t, !tt.blank, tt.after)
				g := &fakeGuest{
					getprop: func() (string, error) {
						if tt.boot == "\n" {
							time.Sleep(answerLimit - time.Second)
						}
						return tt.boot, nil
					},
					dumpsys: func() (string, error) { return "    mFocus=null\n", nil },
				}
				wakes := make(chan struct{}, 1)
				a.host = &fakeHost{onWake: func() { wakes <- struct{}{} }}
				a.startTimers()
				a.follow = newFollower(g.guest(), android.Starting, true)
				a.follow.wait = tt.after
				defer a.follow.close()
				a.follow.start(a.wake)
				a.wake()
				for w := a.win.(*fakeWindow); w.closes == 0; {
					<-wakes
					a.onWake()
				}
				defer time.Sleep(answerLimit) // the end of an answer that still comes
				end := time.Since(a.started)
				a.onClosed()
				a.finish()
				if code, line := exitStatus(a.end()); end != tt.end || code != 3 || line != tt.line {
					t.Errorf("the run ended after %v with the code %d and %q; want %v, 3, and %q", end, code, line, tt.end, tt.line)
				}
			})
		})
	}
}
