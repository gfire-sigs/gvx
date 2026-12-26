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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
)

// fakeWindow records the calls of a window.
type fakeWindow struct {
	titles []string
	frames int                // calls of RequestFrame
	closes int                // calls of Close
	w, h   float64            // the size
	max    bool               // the window is maximized
	full   bool               // the window is full screen
	min    bool               // the window is minimized
	x, y   float64            // the position
	closed bool               // the window has no monitor
	onSize func(w, h float64) // runs after a change of the size; nil for none
}

// SetTitle records the title.
func (w *fakeWindow) SetTitle(title string) { w.titles = append(w.titles, title) }

// RequestFrame counts the request.
func (w *fakeWindow) RequestFrame() { w.frames++ }

// Close counts the call.
func (w *fakeWindow) Close() { w.closes++ }

// SetSize stores the size.
func (w *fakeWindow) SetSize(width, height float64) {
	changed := width != w.w || height != w.h
	w.w, w.h = width, height
	if changed && w.onSize != nil {
		w.onSize(width, height)
	}
}

// IsMaximized returns the fake state.
func (w *fakeWindow) IsMaximized() bool { return w.max }

// IsFullscreen returns the fake state.
func (w *fakeWindow) IsFullscreen() bool { return w.full }

// IsMinimized returns the fake state.
func (w *fakeWindow) IsMinimized() bool { return w.min }

// Position returns the fake position.
func (w *fakeWindow) Position() (x, y float64) { return w.x, w.y }

// Monitor returns the monitor of the test.
func (w *fakeWindow) Monitor() (m monitor, ok bool) {
	return monitor{x: -1920, y: 100, work: panel.Rect{X: 0, Y: 0, W: 1920, H: 1040}, scale: 1.25}, !w.closed
}

// fakeHost records the calls of the ggwd functions of an app. onWake runs on each
// call of Wake, which the timers of a snapshot run make from other goroutines.
type fakeHost struct {
	wakes    atomic.Int32
	onWake   func()
	bgFrames int    // calls of RequestBackgroundFrame
	clip     string // the clipboard text
	clipErr  error  // the error of ClipboardText
	reads    int    // calls of ClipboardText
	writes   []string
	win      *fakeWindow // the window that NewWindow returned
}

var (
	_ window = (*fakeWindow)(nil)
	_ host   = (*fakeHost)(nil)
)

// Wake counts the call and runs onWake.
func (h *fakeHost) Wake() {
	h.wakes.Add(1)
	if h.onWake != nil {
		h.onWake()
	}
}

// ClipboardText counts the call and returns the fake text.
func (h *fakeHost) ClipboardText() (string, error) {
	h.reads++
	return h.clip, h.clipErr
}

// SetClipboardText records the text.
func (h *fakeHost) SetClipboardText(text string) error {
	h.writes = append(h.writes, text)
	return nil
}

// RequestBackgroundFrame counts the request.
func (h *fakeHost) RequestBackgroundFrame() { h.bgFrames++ }

// NewWindow returns a fake window with the title and the size of o.
func (h *fakeHost) NewWindow(o *ggwd.WindowOptions) (window, error) {
	h.win = &fakeWindow{titles: []string{o.Title}, w: o.Width, h: o.Height}
	return h.win, nil
}

func TestFrameFits(t *testing.T) {
	tests := []struct {
		name   string
		fw, fh int
		limit  int
		fail   bool
	}{
		{"inside the limit", 320, 240, 4096, false},
		{"at the limit", 4096, 4096, 4096, false},
		{"width above the limit", 4097, 1, 4096, true},
		{"height above the limit", 1, 4097, 4096, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := frameFits(tt.fw, tt.fh, tt.limit)
			if (err != nil) != tt.fail {
				t.Fatalf("frameFits(%d, %d, %d) = %v, want an error: %v", tt.fw, tt.fh, tt.limit, err, tt.fail)
			}
			if err == nil {
				return
			}
			for _, want := range []string{fmt.Sprintf("%d x %d", tt.fw, tt.fh), fmt.Sprint(tt.limit)} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

func TestScrollLines(t *testing.T) {
	t.Run("lines are sent as they are", func(t *testing.T) {
		dx, dy := scrollLines(ggwd.ScrollEvent{X: 10, Y: -20})
		if dx != 10 || dy != -20 {
			t.Errorf("scrollLines = %g, %g; want 10, -20", dx, dy)
		}
	})
	t.Run("precise values are divided by PreciseLine", func(t *testing.T) {
		dx, dy := scrollLines(ggwd.ScrollEvent{X: 10, Y: -20, Precise: true})
		if dx != 1 || dy != -2 {
			t.Errorf("scrollLines of a precise event = %g, %g; want 1, -2", dx, dy)
		}
	})
}

func TestAppFramePos(t *testing.T) {
	// A frame of 100 x 50 pixels is drawn at scale 3 in a window of 300 x 200 pixels,
	// so it has bars of 25 pixels above and below. The app scale is 1.5 pixels per DIP.
	a := &app{iw: 100, ih: 50, pw: 300, ph: 200, scale: 1.5}
	tests := []struct {
		name   string
		x, y   float64
		fx, fy int
	}{
		{"center", 50, 50, 25, 16},
		{"bar above the frame", 10, 2, 5, 0},
		{"past the far corner", 200, 133, 99, 49},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx, fy, ok := a.framePos(tt.x, tt.y)
			if !ok || fx != tt.fx || fy != tt.fy {
				t.Errorf("framePos(%g, %g) = %d, %d, %v; want %d, %d, true", tt.x, tt.y, fx, fy, ok, tt.fx, tt.fy)
			}
		})
	}
	t.Run("before the first frame", func(t *testing.T) {
		b := &app{pw: 300, ph: 200, scale: 1.5}
		if _, _, ok := b.framePos(50, 50); ok {
			t.Errorf("framePos before the first frame reported a position")
		}
	})
	t.Run("after the end", func(t *testing.T) {
		b := &app{iw: 100, ih: 50, pw: 300, ph: 200, scale: 1.5, dead: true}
		if _, _, ok := b.framePos(50, 50); ok {
			t.Errorf("framePos after the end reported a position")
		}
	})
}

func TestAppWake(t *testing.T) {
	h := &fakeHost{}
	a := &app{host: h}
	a.wake()
	a.wake()
	if n := h.wakes.Load(); n != 1 {
		t.Errorf("two wakes before the event gave %d calls of Wake, want 1", n)
	}
	a.clearWake()
	a.wake()
	if n := h.wakes.Load(); n != 2 {
		t.Errorf("wake after the event gave %d calls of Wake, want 2", n)
	}
}

func TestAppDeadSendsNothing(t *testing.T) {
	s, _, _ := connect(t, 320, 240)
	t.Cleanup(s.close)
	a := &app{
		cfg:   config{clipboard: true},
		s:     s,
		host:  &fakeHost{clip: "text"},
		dead:  true,
		iw:    1,
		ih:    1,
		pw:    1,
		ph:    1,
		scale: 1,
	}
	a.onKey(kd(ggwd.KeyArrowLeft, mNone))
	a.onText(ggwd.TextEvent{Text: "a"})
	a.onFocus(ggwd.FocusEvent{Focused: true})
	a.onFocus(ggwd.FocusEvent{Focused: false})
	if n := len(s.out); n != 0 {
		t.Errorf("messages queued after the end = %d, want 0", n)
	}
}

// liveSession returns a started session that has read n frame updates. Each update
// has no rectangles. The session ends when the test ends.
func liveSession(t *testing.T, n int) *session {
	t.Helper()
	s, server, _ := connect(t, 320, 240)
	s.start(func() {}, nil)
	t.Cleanup(func() {
		s.close()
		s.wg.Wait()
		server.Close()
	})
	expectBytes(t, server, requestBytes(false, 320, 240))
	for range n {
		writeAll(t, server, update())
		expectBytes(t, server, requestBytes(true, 320, 240))
	}
	return s
}

func TestAppSnapshotOnce(t *testing.T) {
	t.Run("taken one time when due", func(t *testing.T) {
		h := &fakeHost{}
		a := &app{
			cfg:     config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
			s:       liveSession(t, 1),
			host:    h,
			painted: true,
			started: time.Now().Add(-time.Minute),
		}
		if got := a.snapNow(a.painted); got != snapTake {
			t.Fatalf("snapAction = %d, want snapTake", got)
		}
		a.askSnapshot()
		a.askSnapshot()
		if h.bgFrames != 1 {
			t.Errorf("background frames asked %d times, want 1", h.bgFrames)
		}
		if !a.claimSnapshot() {
			t.Fatal("first claimSnapshot = false, want true")
		}
		if a.claimSnapshot() {
			t.Error("second claimSnapshot = true, want false: the snapshot is taken one time")
		}
		if got := a.snapNow(a.painted); got != snapWait {
			t.Errorf("snapAction after the snapshot = %d, want snapWait", got)
		}
	})
	t.Run("asked again after a background frame without painted pixels", func(t *testing.T) {
		h := &fakeHost{}
		s := liveSession(t, 1)
		a := &app{
			cfg:     config{snapshot: "out.png"},
			s:       s,
			win:     &fakeWindow{},
			host:    h,
			iw:      320,
			ih:      240,
			started: time.Now(),
		}
		sink := lockedSink{s: s}
		for want := 1; want <= 2; want++ {
			if err := sink.SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
				t.Fatal(err)
			}
			s.endUpdate()
			a.onWake()
			if h.bgFrames != want {
				t.Errorf("background frames asked %d times, want %d", h.bgFrames, want)
			}
			// The server clears the frame before the background frame comes.
			if err := sink.Resize(320, 240); err != nil {
				t.Fatal(err)
			}
			s.take(320, 240)
			a.onBackground()
		}
	})
	t.Run("not taken after the session ended", func(t *testing.T) {
		s := liveSession(t, 1)
		s.fail(errors.New("rfb: read a message: EOF"))
		a := &app{
			cfg:     config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
			s:       s,
			painted: true,
			started: time.Now().Add(-time.Minute),
		}
		if a.claimSnapshot() {
			t.Error("claimSnapshot after the session ended = true, want false")
		}
	})
	t.Run("not taken without -snapshot", func(t *testing.T) {
		a := &app{started: time.Now().Add(-time.Minute)}
		if a.claimSnapshot() {
			t.Error("claimSnapshot without -snapshot = true, want false")
		}
		if got := a.snapNow(a.painted); got != snapWait {
			t.Errorf("snapAction without -snapshot = %d, want snapWait", got)
		}
	})
}

func TestAppSnapshotTimers(t *testing.T) {
	t.Run("the end after a resize that comes behind both timers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, win := liveSession(t, 1), &fakeWindow{}
			wakes := make(chan struct{}, 1)
			a := &app{
				cfg:     config{snapshot: "out.png", snapshotAfter: 90 * time.Second},
				s:       s,
				win:     win,
				host:    &fakeHost{onWake: func() { wakes <- struct{}{} }},
				iw:      320,
				ih:      240,
				started: time.Now(),
			}
			sink := lockedSink{s: s}
			if err := sink.SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
				t.Fatal(err)
			}
			s.endUpdate()
			a.startTimers()
			for range 2 {
				<-wakes
				a.onWake()
			}
			// The server clears the frame before the background frame, and then it stops.
			if err := sink.Resize(320, 240); err != nil {
				t.Fatal(err)
			}
			s.take(320, 240)
			a.onBackground()
			select {
			case <-wakes:
				a.onWake()
			case <-time.After(time.Hour):
			}
			if win.closes != 1 || !a.timedOut {
				t.Errorf("the window closed %d times, timedOut = %t; want 1 and true", win.closes, a.timedOut)
			}
		})
	})
	t.Run("wake at the delay and at 60s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var woke []time.Duration
			start := time.Now()
			a := &app{
				cfg: config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
				host: &fakeHost{onWake: func() {
					mu.Lock()
					defer mu.Unlock()
					woke = append(woke, time.Since(start))
				}},
			}
			a.startTimers()
			time.Sleep(5 * time.Second)
			synctest.Wait()
			a.clearWake() // The event loop clears a pending wake, so the next timer wakes again.
			time.Sleep(55 * time.Second)
			synctest.Wait()
			a.stopTimers()

			mu.Lock()
			defer mu.Unlock()
			want := []time.Duration{5 * time.Second, 60 * time.Second}
			if !slices.Equal(woke, want) {
				t.Errorf("wake calls at %v, want %v", woke, want)
			}
		})
	})
	t.Run("no wake after the window closes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, server, _ := connect(t, 320, 240)
			defer server.Close()
			h := &fakeHost{}
			a := &app{
				cfg:  config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
				s:    s,
				host: h,
			}
			a.started = time.Now()
			a.startTimers()
			a.onClosed()
			a.clearWake()
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			if n := h.wakes.Load(); n != 0 {
				t.Errorf("wake calls after the window closed = %d, want 0", n)
			}
		})
	})
}

// sizeSession returns a started session that has read two updates. Each update has
// one DesktopSize rectangle and no pixels. The frame ends at 320 x 240 pixels, black
// and not painted. The session ends when the test ends.
func sizeSession(t *testing.T) *session {
	t.Helper()
	s, server, _ := connect(t, 320, 240)
	s.start(func() {}, nil)
	t.Cleanup(func() {
		s.close()
		s.wg.Wait()
		server.Close()
	})
	expectBytes(t, server, requestBytes(false, 320, 240))
	for _, sz := range [][2]int{{160, 120}, {320, 240}} {
		writeAll(t, server, update(rectHeader(0, 0, sz[0], sz[1], -223)))
		expectBytes(t, server, requestBytes(false, sz[0], sz[1]))
	}
	return s
}

// snapApp returns an app of a snapshot run whose session has read n updates. The run
// started elapsed ago. The window is a fake, and the host is a fake too.
func snapApp(t *testing.T, n int, elapsed time.Duration) (*app, *fakeWindow) {
	t.Helper()
	w := &fakeWindow{}
	a := &app{
		cfg:     config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
		s:       liveSession(t, n),
		win:     w,
		host:    &fakeHost{},
		started: time.Now().Add(-elapsed),
	}
	return a, w
}

// checkWindow reports an error unless the fake window got closes calls of Close and
// frames calls of RequestFrame.
func checkWindow(t *testing.T, w *fakeWindow, closes, frames int) {
	t.Helper()
	if w.closes != closes || w.frames != frames {
		t.Errorf("window: %d closes and %d frame requests, want %d and %d", w.closes, w.frames, closes, frames)
	}
}

// TestAppEndStates runs each end of the viewer through onWake and onClosed, the calls
// that ggwd makes, and it verifies the exit status that main reads.
func TestAppEndStates(t *testing.T) {
	errSession := errors.New("rfb: read a message: EOF")

	t.Run("no pixels in 60s closes the window and gives exit 3", func(t *testing.T) {
		a, w := snapApp(t, 0, 61*time.Second)
		a.onWake()
		if !a.timedOut {
			t.Error("timedOut = false, want true")
		}
		checkWindow(t, w, 1, 0)
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 3 || line != "no pixels in 60s" {
			t.Errorf("exit status = %d, %q; want 3, no pixels in 60s", code, line)
		}
	})
	t.Run("only DesktopSize updates end with exit 3", func(t *testing.T) {
		// The updates read the frame size, but no pixel came in. The run ends at 60s from
		// its start, and it does not wait for an update that never paints.
		w := &fakeWindow{}
		a := &app{
			cfg:     config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
			s:       sizeSession(t),
			win:     w,
			host:    &fakeHost{},
			started: time.Now().Add(-61 * time.Second),
		}
		a.onWake()
		if err := a.s.ended(); err != nil {
			t.Fatalf("ended() = %v, want nil: the session is alive", err)
		}
		checkWindow(t, w, 1, 0)
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 3 || line != "no pixels in 60s" {
			t.Errorf("exit status = %d, %q; want 3, no pixels in 60s", code, line)
		}
	})
	t.Run("a resize that clears the frame starts no new 60s", func(t *testing.T) {
		// The frame was painted, and the last upload saw the paint. The 60 seconds count from
		// the start of the session, so the clear at 61s ends the run at the next wake.
		s := liveSession(t, 1)
		sink := lockedSink{s: s}
		if err := sink.SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
			t.Fatal(err)
		}
		s.endUpdate()
		w := &fakeWindow{}
		a := &app{
			cfg:     config{snapshot: "out.png", snapshotAfter: 90 * time.Second},
			s:       s,
			win:     w,
			host:    &fakeHost{},
			painted: true,
			started: time.Now().Add(-61 * time.Second),
		}
		a.onWake()
		if a.timedOut {
			t.Fatal("timedOut = true while the frame is painted, want false")
		}
		checkWindow(t, w, 0, 1)
		if err := sink.Resize(320, 240); err != nil {
			t.Fatal(err)
		}
		a.onWake()
		if !a.timedOut {
			t.Error("timedOut = false after the clear at 61s, want true")
		}
		checkWindow(t, w, 1, 1)
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 3 || line != "no pixels in 60s" {
			t.Errorf("exit status = %d, %q; want 3, no pixels in 60s", code, line)
		}
	})
	t.Run("session error closes the window of a snapshot run and gives exit 1", func(t *testing.T) {
		a, w := snapApp(t, 1, time.Second)
		a.s.fail(errSession)
		a.onWake()
		if want := []string{"gvx-viewer: disconnected: " + errSession.Error()}; !slices.Equal(w.titles, want) {
			t.Errorf("titles = %q, want %q", w.titles, want)
		}
		checkWindow(t, w, 1, 0)
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 1 || line != "disconnected: "+errSession.Error() {
			t.Errorf("exit status = %d, %q; want 1, disconnected", code, line)
		}
	})
	t.Run("normal run stays open with the disconnect title", func(t *testing.T) {
		w := &fakeWindow{}
		a := &app{s: liveSession(t, 1), win: w, host: &fakeHost{}}
		a.s.fail(errSession)
		a.onWake()
		a.onWake()
		if want := []string{"gvx-viewer: disconnected: " + errSession.Error()}; !slices.Equal(w.titles, want) {
			t.Errorf("titles = %q, want the disconnect title one time: %q", w.titles, want)
		}
		checkWindow(t, w, 0, 2)
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 1 || line != "disconnected: "+errSession.Error() {
			t.Errorf("exit status after the window closed = %d, %q; want 1, disconnected", code, line)
		}
	})
	t.Run("normal run without an error exits 0", func(t *testing.T) {
		a := &app{s: liveSession(t, 1), win: &fakeWindow{}, host: &fakeHost{}}
		a.onClosed()
		if code, line := exitStatus(a.end()); code != 0 || line != "" {
			t.Errorf("exit status = %d, %q; want 0, empty", code, line)
		}
	})
	t.Run("a window that is closing gets no frame request", func(t *testing.T) {
		a, w := snapApp(t, 1, time.Second)
		a.closeWindow()
		a.onWake()
		checkWindow(t, w, 1, 0)
	})
	t.Run("closeWindow closes the window one time and stops the timers", func(t *testing.T) {
		a, w := snapApp(t, 1, time.Second)
		a.startTimers()
		a.closeWindow()
		a.closeWindow()
		checkWindow(t, w, 1, 0)
		if a.timers != nil {
			t.Errorf("timers = %d after closeWindow, want none", len(a.timers))
		}
	})
}

// frameApp returns an app whose frame of 320 x 240 pixels was uploaded before. The
// session has read one update, and the run started a minute ago with a delay of 5
// seconds. A snapshot is due once the frame holds painted pixels. Nothing is damaged,
// so the upload needs no GPU.
func frameApp(t *testing.T, painted bool) *app {
	t.Helper()
	s := liveSession(t, 1)
	s.take(320, 240) // drop the damage of the new frame
	if painted {
		if err := (lockedSink{s: s}).SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
			t.Fatal(err)
		}
		s.endUpdate()
	}
	return &app{
		cfg:     config{snapshot: "out.png", snapshotAfter: 5 * time.Second},
		s:       s,
		win:     &fakeWindow{},
		host:    &fakeHost{},
		iw:      320,
		ih:      240,
		started: time.Now().Add(-time.Minute),
	}
}

// TestAppFrameWithoutSurface sends a frame event that no ggfx renderer prepared. The
// app must return an error, so that ggwd.Run ends and the viewer reports the reason.
func TestAppFrameWithoutSurface(t *testing.T) {
	a := &app{}
	if err := a.HandleEvent(ggwd.FrameEvent{}); !errors.Is(err, errNoSurface) {
		t.Fatalf("HandleEvent(FrameEvent without a surface) = %v, want %v", err, errNoSurface)
	}
}

// TestAppPresent covers the frame path of onFrame and onBackground. Both call present.
func TestAppPresent(t *testing.T) {
	t.Run("snapshot after the draw", func(t *testing.T) {
		a := frameApp(t, true)
		var calls []string
		a.present(func() { calls = append(calls, "draw") }, func() { calls = append(calls, "save") })
		if want := []string{"draw", "save"}; !slices.Equal(calls, want) {
			t.Errorf("calls %q, want %q", calls, want)
		}
	})
	t.Run("one snapshot for all frames", func(t *testing.T) {
		a := frameApp(t, true)
		var saves int
		save := func() { saves++ }
		a.present(nil, save)
		a.present(nil, save)
		if saves != 1 {
			t.Errorf("snapshots = %d, want 1", saves)
		}
	})
	t.Run("no painted pixels, no snapshot", func(t *testing.T) {
		a := frameApp(t, false)
		var saves int
		a.present(nil, func() { saves++ })
		if saves != 0 {
			t.Errorf("snapshots = %d, want 0", saves)
		}
		if a.s.ended() != nil {
			t.Errorf("ended() = %v, want nil", a.s.ended())
		}
	})
	t.Run("failed upload ends the session and takes no snapshot", func(t *testing.T) {
		a := frameApp(t, true)
		a.iw, a.ih = 0, 0 // the frame looks new, so the upload compares it with the GPU limit
		var saves int
		var drawn bool
		a.present(func() { drawn = true }, func() { saves++ })
		if a.s.ended() == nil {
			t.Error("ended() = nil after a failed upload, want an error")
		}
		if !drawn {
			t.Error("draw did not run, want the old image drawn after a failed upload")
		}
		if saves != 0 {
			t.Errorf("snapshots = %d, want 0", saves)
		}
	})
}

// TestAppTextLimit verifies that a long text event does not end a session whose server reads.
func TestAppTextLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		// 1024 runes give a press and a release each: 2048 messages of 8 bytes.
		a := &app{s: s}
		a.onText(ggwd.TextEvent{Text: strings.Repeat("a", 1024)})
		var want []byte
		for range 1024 {
			want = append(want, keyBytes(0x61, true)...)
			want = append(want, keyBytes(0x61, false)...)
		}
		expectBytes(t, server, want)
		if err := s.ended(); err != nil {
			t.Errorf("ended() = %v after 1024 runes, want nil", err)
		}
		s.close()
		s.wg.Wait()
	})
}

// newClipApp returns an app with the clipboard host h, and its session, which is not started.
func newClipApp(t *testing.T, shared bool, h *fakeHost) (*app, *session) {
	t.Helper()
	s, _, _ := connect(t, 320, 240)
	t.Cleanup(s.close)
	return &app{cfg: config{clipboard: shared}, s: s, host: h}, s
}

func TestAppClipboard(t *testing.T) {
	t.Run("not read without the flag", func(t *testing.T) {
		h := &fakeHost{clip: "abc"}
		a, s := newClipApp(t, false, h)
		a.onFocus(ggwd.FocusEvent{Focused: true})
		if h.reads != 0 || len(s.out) != 0 {
			t.Errorf("reads = %d, queued = %d; want no read and nothing sent", h.reads, len(s.out))
		}
	})
	t.Run("sent once for the same text", func(t *testing.T) {
		h := &fakeHost{clip: "abc"}
		a, s := newClipApp(t, true, h)
		a.onFocus(ggwd.FocusEvent{Focused: true})
		a.onFocus(ggwd.FocusEvent{Focused: true})
		if len(s.out) != 1 {
			t.Fatalf("queued = %d messages, want 1", len(s.out))
		}
		if m := <-s.out; m.kind != msgText || m.text != "abc" {
			t.Errorf("message = %+v, want the clipboard text abc", m)
		}
	})
	t.Run("not sent back after it was received", func(t *testing.T) {
		h := &fakeHost{clip: "xyz"}
		a, s := newClipApp(t, true, h)
		a.receiveClipboard("xyz")
		if len(h.writes) != 1 || h.writes[0] != "xyz" {
			t.Errorf("writes = %q, want the received text", h.writes)
		}
		a.onFocus(ggwd.FocusEvent{Focused: true})
		if len(s.out) != 0 {
			t.Errorf("queued = %d messages, want 0", len(s.out))
		}
	})
	t.Run("empty text sends nothing", func(t *testing.T) {
		h := &fakeHost{clip: ""}
		a, s := newClipApp(t, true, h)
		a.onFocus(ggwd.FocusEvent{Focused: true})
		if len(s.out) != 0 {
			t.Errorf("queued = %d messages, want 0", len(s.out))
		}
	})
	t.Run("error sends nothing", func(t *testing.T) {
		h := &fakeHost{clip: "abc", clipErr: errors.New("no clipboard")}
		a, s := newClipApp(t, true, h)
		a.onFocus(ggwd.FocusEvent{Focused: true})
		if len(s.out) != 0 {
			t.Errorf("queued = %d messages, want 0", len(s.out))
		}
	})
}
