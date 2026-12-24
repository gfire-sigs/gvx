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
	"sync"
	"sync/atomic"
	"time"

	"github.com/ironpark/ggfx"
	"github.com/ironpark/ggui/wdfx"
	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// window is the part of a ggwd window that the app uses. *ggwd.Window satisfies it.
type window interface {
	SetTitle(title string)
	RequestFrame()
	Close()
}

// host is the part of ggwd that the app calls. ggwdHost is the production value.
type host interface {
	Wake()
	ClipboardText() (string, error)
	SetClipboardText(text string) error
	RequestBackgroundFrame()
}

var (
	_ window = (*ggwd.Window)(nil)
	_ host   = ggwdHost{}
)

// errNoSurface ends the viewer when a frame has no image of the ggfx renderer.
var errNoSurface = errors.New("the window has no surface of the ggfx renderer")

// ggwdHost calls the ggwd functions.
type ggwdHost struct{}

// Wake calls ggwd.Wake.
func (ggwdHost) Wake() { ggwd.Wake() }

// ClipboardText calls ggwd.ClipboardText.
func (ggwdHost) ClipboardText() (string, error) { return ggwd.ClipboardText() }

// SetClipboardText calls ggwd.SetClipboardText.
func (ggwdHost) SetClipboardText(text string) error { return ggwd.SetClipboardText(text) }

// RequestBackgroundFrame calls ggwd.RequestBackgroundFrame.
func (ggwdHost) RequestBackgroundFrame() { ggwd.RequestBackgroundFrame() }

// app is the ggwd handler of the viewer. ggwd calls it on its event goroutine,
// which never reads or writes the network and never waits for the server.
type app struct {
	cfg     config
	s       *session
	win     window
	host    host
	img     *ggfx.Image
	iw, ih  int     // size of img; zero before the first frame
	pw, ph  int     // size of the screen in pixels
	scale   float64 // pixels for each DIP
	painted bool    // img holds painted pixels, as of the last upload
	in      input
	woken   atomic.Bool
	dead    bool  // the title shows the end of the session
	err     error // the error of the session when the window closed
	clipMu  sync.Mutex
	clip    string // last clipboard text that was sent or received

	// The touch input, see touch.go. touch is nil without -control.
	touch   *touchSender
	touches touchState

	// The snapshot run, see snapshot.go. started is the start of the session.
	started  time.Time
	timers   []*time.Timer
	asked    bool  // a background frame for the snapshot is on its way
	snapped  bool  // the snapshot is claimed; it is taken one time
	closing  bool  // the window is closing
	saved    bool  // the snapshot file was written
	snapErr  error // the snapshot file or its PNG failed
	timedOut bool  // no pixels came in time
}

// HandleEvent calls the method of the app for the kind of the event ev.
func (a *app) HandleEvent(ev ggwd.Event) error {
	switch ev := ev.(type) {
	case ggwd.StartEvent:
		return a.onStart()
	case ggwd.WakeEvent:
		a.onWake()
	case ggwd.FrameEvent:
		return a.onFrame(ev)
	case ggwd.BackgroundFrameEvent:
		a.onBackground()
	case ggwd.ResizeEvent:
		a.onResize()
	case ggwd.KeyEvent:
		a.onKey(ev)
	case ggwd.TextEvent:
		a.onText(ev)
	case ggwd.MouseMoveEvent:
		a.onMove(ev)
	case ggwd.MouseButtonEvent:
		a.onButton(ev)
	case ggwd.ScrollEvent:
		a.onScroll(ev)
	case ggwd.TouchEvent:
		a.onTouch(ev)
	case ggwd.FocusEvent:
		a.onFocus(ev)
	case ggwd.ClosedEvent:
		a.onClosed()
	}
	return nil
}

// onStart creates the window for the size of the frame and starts the session. A
// snapshot run also starts its timers.
func (a *app) onStart() error {
	fw, fh := a.s.conn.Size()
	w, h := windowSize(fw, fh)
	win, err := ggwd.NewWindow(&ggwd.WindowOptions{
		Title:     windowTitle(a.cfg, a.s.conn.Name),
		Width:     w,
		Height:    h,
		Resizable: true,
	})
	if err != nil {
		return err
	}
	a.win = win
	var cut func(string)
	if a.cfg.clipboard {
		cut = a.receiveClipboard
	}
	if a.snapshotOn() {
		a.started = time.Now()
		a.startTimers()
	}
	a.s.start(a.wake, cut)
	win.RequestFrame()
	return nil
}

// windowSize returns the size of the window for a frame of fw x fh pixels. The
// frame is shown at scale 1 at most, within 1280 x 800, and the window is at
// least 160 x 120 DIP.
func windowSize(fw, fh int) (w, h float64) {
	scale, _, _ := screen.Fit(fw, fh, 1280, 800)
	scale = min(scale, 1)
	return max(float64(fw)*scale, 160), max(float64(fh)*scale, 120)
}

// windowTitle returns the title of a live window. It is the flag title, or the
// name of the desktop when the flag is empty.
func windowTitle(cfg config, desktop string) string {
	if cfg.title != "" {
		return cleanTitle(cfg.title)
	}
	return cleanTitle("gvx-viewer: " + desktop)
}

// frameFits returns an error when a frame of fw x fh pixels is above the limit on
// one side. The limit is ggfx.MaxImageSize, which is zero before the graphics
// backend starts. The app uploads a frame only in a frame or a background frame
// event, and both come after the start event.
func frameFits(fw, fh, limit int) error {
	if fw <= limit && fh <= limit {
		return nil
	}
	return fmt.Errorf("the frame of %d x %d pixels is above the GPU limit of %d pixels", fw, fh, limit)
}

// scrollLines returns the lines of a scroll event. A precise event counts points,
// so the values are divided by ggwd.PreciseLine.
func scrollLines(ev ggwd.ScrollEvent) (dx, dy float64) {
	if !ev.Precise {
		return ev.X, ev.Y
	}
	return ev.X / ggwd.PreciseLine, ev.Y / ggwd.PreciseLine
}

// wake asks ggwd for a WakeEvent. It calls the host only when no wake is
// pending. It is safe from any goroutine.
func (a *app) wake() {
	if !a.woken.Swap(true) {
		a.host.Wake()
	}
}

// clearWake clears the pending wake, so that the next wake calls the host again.
func (a *app) clearWake() {
	a.woken.Store(false)
}

// onWake clears the pending wake. It sets the title to the end of the session, once,
// unless the window is closing. A snapshot run applies its rules. A window that is
// closing gets no frame request.
func (a *app) onWake() {
	a.clearWake()
	if err := a.s.ended(); err != nil && !a.dead && !a.closing {
		a.dead = true
		a.win.SetTitle(cleanTitle("gvx-viewer: disconnected: " + err.Error()))
	}
	if a.snapshotOn() {
		a.snapshotWake()
	}
	if !a.closing {
		a.win.RequestFrame()
	}
}

// onFrame uploads the changed parts of the frame, draws the image in the window, and
// takes the snapshot when it is due. A frame that the GPU cannot hold ends the
// session, and the old image stays on the screen. A frame without a surface of the
// ggfx renderer gives errNoSurface.
func (a *app) onFrame(ev ggwd.FrameEvent) error {
	view, ok := wdfx.Frame(ev)
	if !ok {
		return errNoSurface
	}
	b := view.Screen.Bounds()
	a.pw, a.ph = b.Dx(), b.Dy()
	a.scale = ev.Scale
	a.present(func() { a.draw(view.Screen) }, a.saveSnapshot)
	return nil
}

// onBackground uploads the changed parts of the frame and takes the snapshot when it
// is due. A background frame runs when the window draws no frame, so it has no screen.
func (a *app) onBackground() {
	a.asked = false
	a.present(nil, a.saveSnapshot)
	if a.snapshotOn() && !a.snapped {
		a.wake() // a resize cleared the pixels, and the timers can have ended
	}
}

// snapshotter takes the snapshot of the image. present calls it, and a test passes a fake.
type snapshotter func()

// present uploads the changed parts of the frame, calls draw when it is not nil, and
// takes the snapshot when it is due. The snapshot comes after the draw, and only
// after a good upload. An upload that fails ends the session and takes no snapshot.
func (a *app) present(draw func(), save snapshotter) {
	err := a.upload()
	if err != nil {
		a.s.fail(err)
	}
	if draw != nil {
		draw()
	}
	if err == nil && a.claimSnapshot() {
		save()
	}
}

// upload copies the changed parts of the frame into the image. A frame of another
// size makes a new image. It returns an error when the GPU cannot hold the frame,
// and then the old image stays.
func (a *app) upload() error {
	fw, fh, parts, painted := a.s.take(a.iw, a.ih)
	if fw != a.iw || fh != a.ih {
		if err := frameFits(fw, fh, ggfx.MaxImageSize()); err != nil {
			return err
		}
		if a.img != nil {
			a.img.Deallocate()
		}
		a.img = ggfx.NewImageWithOptions(image.Rect(0, 0, fw, fh), &ggfx.NewImageOptions{Unmanaged: true})
		a.iw, a.ih = fw, fh
	}
	for _, p := range parts {
		a.img.SubImage(p.rect).(*ggfx.Image).WritePixels(p.pix)
	}
	a.painted = painted
	return nil
}

// draw fills dst with black and draws the image of the frame in it, scaled to fit
// the screen. It draws nothing when there is no image yet.
func (a *app) draw(dst *ggfx.Image) {
	dst.Fill(color.Black)
	if a.img == nil {
		return
	}
	scale, dx, dy := screen.Fit(a.iw, a.ih, a.pw, a.ph)
	var geo ggfx.GeoM
	geo.Scale(scale, scale)
	geo.Translate(dx, dy)
	dst.DrawImage(a.img, &ggfx.DrawImageOptions{GeoM: geo, Filter: ggfx.FilterLinear})
}

// onResize asks for a frame, so that the window draws at its new size.
func (a *app) onResize() {
	a.win.RequestFrame()
}

// onKey sends a key press or release to the server.
func (a *app) onKey(ev ggwd.KeyEvent) {
	if a.dead {
		return
	}
	a.s.send(a.in.key(ev))
}

// onText sends the typed text to the server.
func (a *app) onText(ev ggwd.TextEvent) {
	if a.dead {
		return
	}
	a.s.send(a.in.text(ev.Text))
}

// onMove sends the pointer position to the server.
func (a *app) onMove(ev ggwd.MouseMoveEvent) {
	fx, fy, ok := a.framePos(ev.X, ev.Y)
	if !ok {
		return
	}
	a.s.send(a.in.move(fx, fy))
}

// onButton sends a mouse button press or release to the server.
func (a *app) onButton(ev ggwd.MouseButtonEvent) {
	fx, fy, ok := a.framePos(ev.X, ev.Y)
	if !ok {
		return
	}
	a.s.send(a.in.button(ev.Button, ev.Pressed, fx, fy, ev.Modifiers))
}

// onScroll sends the wheel lines of a scroll event to the server.
func (a *app) onScroll(ev ggwd.ScrollEvent) {
	if !a.mouseReady() {
		return
	}
	dx, dy := scrollLines(ev)
	a.s.send(a.in.scroll(dx, dy, ev.Modifiers))
}

// onTouch updates the touches that are down, and it sends the full list of
// contacts when the list changed. A touch goes only to the control socket, never
// to the RFB server. Without -control, it does nothing.
func (a *app) onTouch(ev ggwd.TouchEvent) {
	if a.touch == nil {
		return
	}
	var changed bool
	switch ev.Phase {
	case ggwd.TouchPhaseBegan, ggwd.TouchPhaseMoved:
		// A touch that starts on the black border has no contact. A contact
		// that moves onto the border stays at the nearest edge.
		if ev.Phase == ggwd.TouchPhaseBegan && !a.inFrame(ev.X, ev.Y) {
			return
		}
		x, y, ok := a.touchPos(ev.X, ev.Y)
		if !ok {
			return
		}
		if ev.Phase == ggwd.TouchPhaseBegan {
			changed = a.touches.begin(ev.ID, x, y)
		} else {
			changed = a.touches.move(ev.ID, x, y)
		}
	case ggwd.TouchPhaseEnded:
		changed = a.touches.end(ev.ID)
	}
	if changed {
		a.touch.push(a.touches.list())
	}
}

// liftTouches lifts every touch that is down and sends the empty list. It runs
// when the window loses the focus or closes.
func (a *app) liftTouches() {
	if a.touch != nil && a.touches.clear() {
		a.touch.push(a.touches.list())
	}
}

// onFocus releases the input when the window loses the focus. The touches lift
// also after the end of the RFB session, because the touch input does not use
// that session. When the window gains the focus, it sends the clipboard text of
// the desktop, if the clipboard is shared.
func (a *app) onFocus(ev ggwd.FocusEvent) {
	if !ev.Focused {
		a.liftTouches()
	}
	if a.dead {
		return
	}
	if !ev.Focused {
		a.s.send(a.in.blur())
		return
	}
	if a.cfg.clipboard {
		a.sendClipboard()
	}
}

// sendClipboard sends the clipboard text of the desktop when it differs from the
// last text that was sent or received.
func (a *app) sendClipboard() {
	text, err := a.host.ClipboardText()
	if err != nil || text == "" {
		return
	}
	a.clipMu.Lock()
	changed := text != a.clip
	a.clip = text
	a.clipMu.Unlock()
	if changed {
		a.s.send([]message{{kind: msgText, text: text}})
	}
}

// receiveClipboard stores the clipboard text of the server and puts it on the
// clipboard of the desktop. It runs on the reader goroutine of the session.
func (a *app) receiveClipboard(text string) {
	a.clipMu.Lock()
	a.clip = text
	a.clipMu.Unlock()
	// The desktop refuses some text, such as text with a NUL character on Windows.
	// The session continues without the text.
	_ = a.host.SetClipboardText(text)
}

// onClosed records that the window closed. It lifts the touches, stops the snapshot
// timers, keeps the error of the session, and then it closes the session. The
// sender sends the last touch list after ggwd.Run returns.
func (a *app) onClosed() {
	a.liftTouches()
	a.closing = true
	a.stopTimers()
	a.err = a.s.ended()
	a.s.close()
}

// mouseReady reports whether the app sends mouse events: a frame has arrived and
// the session is alive.
func (a *app) mouseReady() bool {
	return a.iw > 0 && !a.dead
}

// framePos converts a position in DIP of the window to a pixel of the frame. It
// reports false when the app sends no mouse events.
func (a *app) framePos(x, y float64) (int, int, bool) {
	if !a.mouseReady() {
		return 0, 0, false
	}
	fx, fy := screen.ToFrame(x*a.scale, y*a.scale, a.iw, a.ih, a.pw, a.ph)
	return fx, fy, true
}

// inFrame reports whether the position in DIP of the window lies on the frame,
// not on the black border around it. It reports false when framePos does.
func (a *app) inFrame(x, y float64) bool {
	if !a.mouseReady() {
		return false
	}
	scale, dx, dy := screen.Fit(a.iw, a.ih, a.pw, a.ph)
	if scale == 0 {
		return false
	}
	fx, fy := (x*a.scale-dx)/scale, (y*a.scale-dy)/scale
	return fx >= 0 && fx < float64(a.iw) && fy >= 0 && fy < float64(a.ih)
}

// touchPos converts a position in DIP of the window to a position of the touch
// screen, from 0 to ctrl.MaxCoordinate on each axis. It finds the frame pixel with
// framePos, the rule of the mouse, so a position on the black border maps to the
// nearest edge. It reports false when framePos does.
func (a *app) touchPos(x, y float64) (int32, int32, bool) {
	fx, fy, ok := a.framePos(x, y)
	if !ok {
		return 0, 0, false
	}
	return touchCoord(fx, a.iw), touchCoord(fy, a.ih), true
}
