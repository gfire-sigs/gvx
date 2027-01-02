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
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ironpark/ggfx"
	"github.com/ironpark/ggui/wdfx"
	"github.com/ironpark/ggwd"
	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/drop"
	"z.gfire.dev/gvx/cmd/gvx-viewer/panel"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// window is the part of a window that the app uses. ggwdWindow is the production value.
type window interface {
	SetTitle(title string)
	RequestFrame()
	Close()
	SetSize(width, height float64)
	IsMaximized() bool
	IsFullscreen() bool
	IsMinimized() bool
	// Position returns the place of the top-left corner of the content on the monitor.
	Position() (x, y float64)
	// Monitor returns the monitor that the window is on. It reports false when the window is
	// closed.
	Monitor() (m monitor, ok bool)
}

// monitor is a monitor of the desktop in device-independent pixels.
type monitor struct {
	x, y  float64    // the top-left corner on the desktop
	work  panel.Rect // the part for windows, from the top-left corner
	scale float64    // pixels for each device-independent pixel
}

// host is the part of ggwd that the app calls. ggwdHost is the production value.
type host interface {
	Wake()
	ClipboardText() (string, error)
	SetClipboardText(text string) error
	NewWindow(o *ggwd.WindowOptions) (window, error)
}

// windowQuiet is the time without a change of the window after which its size and its
// state belong together. ggwd reports a new state and the new size at different moments.
// In trials on Windows, the size came up to 52 ms after the state.
const windowQuiet = 300 * time.Millisecond

var (
	_ window = ggwdWindow{}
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

// NewWindow calls ggwd.NewWindow.
func (ggwdHost) NewWindow(o *ggwd.WindowOptions) (window, error) {
	w, err := ggwd.NewWindow(o)
	if err != nil {
		return nil, err
	}
	return ggwdWindow{w}, nil
}

// ggwdWindow is a ggwd window.
type ggwdWindow struct{ *ggwd.Window }

// Monitor returns the monitor of the window.
func (w ggwdWindow) Monitor() (m monitor, ok bool) {
	now := w.Window.Monitor()
	if now == nil {
		return monitor{}, false
	}
	m.x, m.y = now.Position()
	m.work.X, m.work.Y, m.work.W, m.work.H = now.WorkArea()
	m.scale = now.DeviceScaleFactor()
	return m, true
}

// app is the ggwd handler of the viewer. ggwd calls it on its event goroutine,
// which never reads or writes the network and never waits for the server.
type app struct {
	cfg    config
	s      *session
	win    window
	host   host
	img    *ggfx.Image
	iw, ih int // size of img; zero before the first frame
	// The geometry of the last frame of the window, so the picture that the user sees.
	pw, ph   int     // size of the screen in pixels
	scale    float64 // pixels for each DIP
	rotation int     // rotation of the picture, 0 to 3
	zoom     screen.Zoom
	drag     *ggwd.MouseMoveEvent // the last position of the mouse while it moves the zoomed picture, or nil
	in       input
	mouse    *ggwd.MouseMoveEvent // the last position of the mouse on the window, or nil
	woken    atomic.Bool
	dead     bool   // the title shows the end of the session
	notes    []note // the messages of the title; it shows the last one
	err      error  // the error of the session when the window closed

	clipMu         sync.Mutex
	clipPending    string // guest clipboard text waiting for the event goroutine
	hasClipPending bool   // whether clipPending is waiting to be applied
	clip           string // last clipboard text sent or applied on the event goroutine

	// The touch input, see touch.go. touch is nil until the sender starts.
	touchConn toucher // the connection of the sender; nil without -control
	touchLog  func(line string)
	touch     *touchSender
	touches   touchState

	// The Android guest, see follow.go. follow is nil without -android.
	follow *follower
	guest  guestState // the last state from follow
	turned bool       // the window got the shape for a guest that is turned to one side
	// The size that the last turn asked for, until the window is quiet, and zero after that.
	// The shape is unsure when a new state comes while the window has another size.
	askW, askH float64
	unsure     bool
	// The last reported state and size of the window, the time of that report, and the
	// timer that wakes the app windowQuiet later.
	state       ggwd.WindowState
	winW, winH  float64
	windowEvent time.Time
	windowTimer *time.Timer

	// The control panel, see controls.go.
	controls controls

	focused bool // the window has the focus

	// The sound and the clipboard of an Android guest, see sharing.go.
	sharing sharing

	// The dropped files, see package drop. drops is nil when the viewer takes no files.
	drops   *drop.Sender
	dropped int // the number of the last message of drops

	// The snapshot run, see snapshot.go. started is the start of the session.
	started        time.Time
	timers         []*time.Timer
	updateDeadline time.Time     // bounds the wait for a partial update to finish
	snapped        bool          // the snapshot is taken one time
	closing        bool          // the window is closing
	stopped        atomic.Bool   // the program must end, so the window closes at the next wake
	saved          bool          // the snapshot file was written
	snapErr        error         // the snapshot file or its PNG failed
	timedOut       bool          // no pixels came in time
	noRotation     time.Duration // the time that ended without a rotation of the guest, or 0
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
	case ggwd.ResizeEvent:
		a.winW, a.winH = ev.Width, ev.Height
		a.win.RequestFrame() // the window draws at the new size
		a.windowChanged()
	case ggwd.WindowStateEvent:
		a.state = ev.State
		if a.askW != 0 && (a.winW != a.askW || a.winH != a.askH) {
			a.unsure = true
		}
		a.windowChanged()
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
	case ggwd.DropEvent:
		a.onDrop(ev)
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
	win, err := a.host.NewWindow(&ggwd.WindowOptions{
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
	if a.cfg.clipboard && !a.cfg.android {
		cut = a.receiveClipboard
	}
	if a.snapshotOn() {
		a.started = time.Now()
		a.startTimers()
	}
	a.s.start(a.wake, cut)
	if a.follow != nil {
		a.follow.start(a.wake)
		a.awaitControls()
	}
	win.RequestFrame()
	if a.stopped.Load() {
		a.closeWindow()
	}
	return nil
}

// interrupt closes the window from another goroutine.
func (a *app) interrupt() {
	a.stopped.Store(true)
	a.wake()
}

// windowSize returns the size of the window for a frame of fw x fh pixels. The
// frame is shown at scale 1 at most, within 1280 x 800, and the window is at
// least 160 x 120 DIP.
func windowSize(fw, fh int) (w, h float64) {
	scale, _, _ := screen.Fit(fw, fh, 1280, 800, 0)
	scale = min(scale, 1)
	return max(float64(fw)*scale, 160), max(float64(fh)*scale, 120)
}

// windowTitle returns the title of a live window. It is the flag title, or the
// name of the desktop when the flag is empty.
func windowTitle(cfg config, desktop string) string {
	if cfg.title != "" {
		return android.CleanText(cfg.title)
	}
	return android.CleanText("gvx-viewer: " + desktop)
}

// frameFits returns an error when a frame of fw x fh pixels is above the limit on
// one side. The limit is ggfx.MaxImageSize, which is zero before the graphics
// backend starts. The app uploads a frame only in a frame event, which comes
// after the start event.
func frameFits(fw, fh, limit int) error {
	if fw <= limit && fh <= limit {
		return nil
	}
	return fmt.Errorf("the frame of %d x %d pixels is above the GPU limit of %d pixels", fw, fh, limit)
}

// scrollLines returns the scroll of an event in notches of a wheel. A precise event counts parts of
// ggwd.PreciseLine points, which is 10. A notch moves 100 points on Windows, so it has 10 of them.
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

// onWake applies the queued clipboard text of the guest, shows the end of the session in the
// title, one time, and applies the state of the guest. A snapshot run applies its rules. While
// the window is closing, only these rules apply, and the wake stays pending, so no later wake
// calls the host.
func (a *app) onWake() {
	if !a.closing {
		a.clearWake() // first, so an interrupt after the next lines gives one more wake
		if a.cfg.clipboard {
			a.applyPendingClipboard()
		}
		if a.stopped.Load() {
			a.closeWindow()
		}
	}
	if err := a.s.ended(); err != nil && !a.dead && !a.closing {
		a.dead = true
		a.sharing.stop()
		a.win.SetTitle(android.CleanText("gvx-viewer: disconnected: " + err.Error()))
	}
	if a.follow != nil && !a.closing {
		a.applyGuest(a.follow.now())
		if !a.dead {
			a.showControls()
			a.showDrop()
		}
	}
	if a.snapshotOn() {
		a.snapshotWake()
	}
	if !a.closing {
		a.win.RequestFrame()
	}
}

// note is the message of one part of the viewer for the title.
type note struct {
	from noteSource
	text string // safe for a title, see android.CleanText
}

// noteSource is a part of the viewer that has a message.
type noteSource int

const (
	fromGuest noteSource = iota
	fromPanel
	fromDrop
	fromZoom
)

// showMessage replaces the message of n.from, and an empty text removes it. The title shows
// the newest message after the name of the window.
func (a *app) showMessage(n note) {
	a.notes = slices.DeleteFunc(a.notes, func(old note) bool { return old.from == n.from })
	if n.text != "" {
		a.notes = append(a.notes, n)
	}
	title := windowTitle(a.cfg, a.s.conn.Name)
	if len(a.notes) > 0 {
		title += ": " + a.notes[len(a.notes)-1].text
	}
	a.win.SetTitle(title)
}

// onDrop sends the dropped files to an Android guest.
func (a *app) onDrop(ev ggwd.DropEvent) {
	if a.drops != nil && !a.dead && a.follow.now().state != android.NotAndroid {
		a.drops.Drop(ev.Files)
	}
}

// showDrop shows a new message of the dropped files.
func (a *app) showDrop() {
	if a.drops == nil {
		return
	}
	if text, number := a.drops.Message(); number != a.dropped {
		a.dropped = number
		a.showMessage(note{fromDrop, text})
	}
}

// applyGuest stores what the follower knows about the guest and shows it. The title shows
// a new message, unless it shows the end of the session. The window turns before the control
// panel starts, because the panel takes its place beside the window.
func (a *app) applyGuest(g guestState) {
	old := a.guest
	a.guest = g
	if g.message != old.message && !a.dead {
		a.showMessage(note{fromGuest, android.CleanText(g.message)})
	}
	if (g.state == android.Ready || g.state == android.NotAndroid) && !a.snapshotOn() && !a.dead {
		a.startTouch()
	}
	if g.state == android.Ready {
		a.startSharing()
	}
	a.turnWindow()
	a.openControls()
}

// turnWindow exchanges the two sides of the window after a change between portrait and
// landscape, unless the window has the shape of the picture already. A window that is
// maximized, full screen, or minimized keeps its size, and it turns when it is normal
// again. A window that changed a moment ago also waits, see windowQuiet. The window can
// give its new state before the event for that state, so both must be normal. The system
// can also change the state during the turn and keep its own size. The shape is then unsure,
// and turnWindow compares it again. The new size with the title bar is not above the work
// area of the monitor.
func (a *app) turnWindow() {
	if a.winW <= 0 || a.winH <= 0 || time.Since(a.windowEvent) < windowQuiet {
		return
	}
	a.askW, a.askH = 0, 0
	turned := a.guest.rotation%2 == 1
	if (turned == a.turned && !a.unsure) || a.state != ggwd.WindowStateNormal ||
		a.win.IsMaximized() || a.win.IsFullscreen() || a.win.IsMinimized() {
		return
	}
	a.turned, a.unsure = turned, false
	fw, fh := a.s.conn.Size()
	pw, ph := screen.Size(fw, fh, a.guest.rotation)
	if w, h := a.winW, a.winH; (w > h && pw < ph) || (w < h && pw > ph) {
		// ggwd ignores a size that is equal to its own value. That value can be wrong
		// after a full screen, and the first call corrects it.
		a.win.SetSize(w, h)
		w, h = a.fitMonitor(h, w)
		a.win.SetSize(w, h)
		a.askW, a.askH = w, h
		a.windowChanged()
	}
}

// fitMonitor returns the size w x h, or the largest size with the same shape that the work
// area of the monitor holds together with a title bar.
func (a *app) fitMonitor(w, h float64) (float64, float64) {
	m, ok := a.win.Monitor()
	high := m.work.H - panel.TitleBar
	if !ok || m.work.W < 1 || high < 1 || (w <= m.work.W && h <= high) {
		return w, h
	}
	scale := min(m.work.W/w, high/h)
	return max(1, math.Floor(w*scale)), max(1, math.Floor(h*scale))
}

// windowChanged notes a change of the window. It wakes the app when the window is quiet
// again, because a turn can wait for that.
func (a *app) windowChanged() {
	if a.follow == nil || a.closing {
		return
	}
	a.windowEvent = time.Now()
	if a.windowTimer == nil {
		a.windowTimer = time.AfterFunc(windowQuiet, a.wake)
		return
	}
	a.windowTimer.Reset(windowQuiet)
}

// onFrame uploads the changed parts of the frame and draws the image in the window.
// A frame that the GPU cannot hold ends the session, and the old image stays on the
// screen. A frame without a surface of the ggfx renderer gives errNoSurface.
func (a *app) onFrame(ev ggwd.FrameEvent) error {
	view, ok := wdfx.Frame(ev)
	if !ok {
		return errNoSurface
	}
	b := view.Screen.Bounds()
	a.show(b.Dx(), b.Dy(), ev.Scale, func(v screen.View) { a.draw(view.Screen, v) })
	return nil
}

// show uploads the changed parts of the frame and calls draw with the geometry of the
// picture. The screen has pw x ph pixels, and scale pixels for each DIP.
func (a *app) show(pw, ph int, scale float64, draw func(v screen.View)) {
	a.layout(pw, ph, scale)
	a.present(func() { draw(a.view()) })
}

// layout stores the geometry of the frame that the window draws now: a screen of
// pw x ph pixels with scale pixels for each DIP. The picture takes the newest
// rotation here, so an input always belongs to the picture that the user sees.
func (a *app) layout(pw, ph int, scale float64) {
	if !(scale > 0) || math.IsInf(scale, 1) {
		scale = 1
	}
	a.pw, a.ph, a.scale = pw, ph, scale
	if a.rotation != a.guest.rotation {
		a.rotation = a.guest.rotation
		a.drag = nil
		a.setZoom(screen.Zoom{}) // its center belongs to the old picture
	}
}

// present uploads the changed parts of the frame and calls draw when it is not nil.
// An upload that fails ends the session and keeps drawing the previous image.
func (a *app) present(draw func()) {
	if err := a.upload(); err != nil {
		a.s.fail(err)
	}
	if draw != nil {
		draw()
	}
}

// upload copies the changed parts of the frame into the image. A frame of another
// size makes a new image. It returns an error when the GPU cannot hold the frame,
// and then the old image stays.
func (a *app) upload() error {
	fw, fh, parts := a.s.take(a.iw, a.ih)
	if fw != a.iw || fh != a.ih {
		if err := frameFits(fw, fh, ggfx.MaxImageSize()); err != nil {
			return err
		}
		if a.img != nil {
			a.img.Deallocate()
		}
		a.img = newImage(fw, fh)
		a.iw, a.ih = fw, fh
	}
	for _, p := range parts {
		a.img.SubImage(p.rect).(*ggfx.Image).WritePixels(p.pix)
	}
	return nil
}

// newImage returns an image of w x h pixels that shares no texture.
func newImage(w, h int) *ggfx.Image {
	return ggfx.NewImageWithOptions(image.Rect(0, 0, w, h), &ggfx.NewImageOptions{Unmanaged: true})
}

// draw fills dst with black and draws the image of the frame in it with the geometry
// v. It draws nothing when there is no image yet.
func (a *app) draw(dst *ggfx.Image, v screen.View) {
	dst.Fill(color.Black)
	if a.img == nil {
		return
	}
	var geo ggfx.GeoM
	for i, row := range v.Matrix() {
		for j, e := range row {
			geo.SetElement(i, j, e)
		}
	}
	dst.DrawImage(a.img, &ggfx.DrawImageOptions{GeoM: geo, Filter: ggfx.FilterLinear})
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

// onMove sends the pointer position to the server, or it moves the zoomed picture.
func (a *app) onMove(ev ggwd.MouseMoveEvent) {
	if a.drag != nil {
		a.setZoom(a.view().Pan(ev.X-a.drag.X, ev.Y-a.drag.Y))
		a.drag, a.mouse = &ev, &ev
		return
	}
	fx, fy, ok := a.framePos(ev.X, ev.Y)
	if !ok {
		return
	}
	a.mouse = &ev
	a.s.send(a.in.move(fx, fy))
}

// onButton sends a mouse button press or release to the server. The left button with the keys of the
// viewer moves the zoomed picture.
func (a *app) onButton(ev ggwd.MouseButtonEvent) {
	if a.drag != nil && ev.Button == ggwd.MouseButtonLeft && !ev.Pressed {
		a.drag = nil // also after the end of the connection
		return
	}
	fx, fy, ok := a.framePos(ev.X, ev.Y)
	if !ok {
		return
	}
	if ev.Button == ggwd.MouseButtonLeft && ev.Pressed && ownKeys(ev.Modifiers) && a.zoom != (screen.Zoom{}) && a.in.mask == 0 {
		a.drag = &ggwd.MouseMoveEvent{X: ev.X, Y: ev.Y}
		return
	}
	a.mouse = &ggwd.MouseMoveEvent{X: ev.X, Y: ev.Y}
	a.s.send(a.in.button(ev.Button, ev.Pressed, fx, fy, ev.Modifiers))
}

// aim gives the pointer the place of the mouse on the picture that the user sees now. The
// picture can turn or change its size while the mouse rests, and an event of the wheel or of
// the focus has no position.
func (a *app) aim() {
	if a.mouse == nil {
		return
	}
	if fx, fy, ok := a.framePos(a.mouse.X, a.mouse.Y); ok {
		a.in.x, a.in.y = fx, fy
	}
}

// ownKeys reports whether the keys Ctrl and Alt are down. The wheel then belongs to the viewer and not
// to the guest. The left button also belongs to the viewer while the picture is larger.
func ownKeys(m ggwd.Mods) bool { return m.Ctrl && m.Alt }

// zoomStep is the change of the size of the picture for one notch of the wheel.
const zoomStep = 1.25

// setZoom changes the zoom. The title gives it.
func (a *app) setZoom(z screen.Zoom) {
	if z == a.zoom {
		return
	}
	news := z.Factor != a.zoom.Factor
	a.zoom = z
	if news && !a.dead {
		text := ""
		if z.Factor != 0 {
			text = fmt.Sprintf("zoom %.0f %%", 100*z.Factor)
		}
		a.showMessage(note{fromZoom, text})
	}
	a.win.RequestFrame()
}

// onScroll sends the wheel lines of a scroll event to the server. With the keys of the viewer, it
// changes the zoom at the position of the mouse.
func (a *app) onScroll(ev ggwd.ScrollEvent) {
	if !a.mouseReady() {
		return
	}
	dx, dy := scrollLines(ev)
	if ownKeys(ev.Modifiers) {
		x, y := float64(a.pw)/a.scale/2, float64(a.ph)/a.scale/2
		if a.mouse != nil {
			x, y = a.mouse.X, a.mouse.Y
		}
		a.setZoom(a.view().ZoomAt(x, y, math.Pow(zoomStep, finite(dy))))
		return
	}
	a.aim()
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
	a.focused = ev.Focused
	if !ev.Focused {
		a.liftTouches()
		a.drag = nil
	}
	if a.dead {
		return
	}
	if !ev.Focused {
		a.aim()
		a.s.send(a.in.blur())
		return
	}
	if a.cfg.clipboard {
		a.sendClipboard()
	}
}

// sendClipboard applies any queued guest clipboard text first, then sends the
// clipboard text of the desktop when it differs from the last text sent or applied.
// Android gets no text before its program starts. It runs only on the event goroutine.
func (a *app) sendClipboard() {
	a.applyPendingClipboard()
	if a.cfg.android && a.sharing.helper == nil {
		return
	}
	text, err := a.host.ClipboardText()
	if err != nil || text == "" {
		return
	}
	if text == a.clip {
		return
	}
	a.clip = text
	if a.cfg.android {
		a.sharing.helper.SetText(strings.ReplaceAll(text, "\r\n", "\n")) // the end of a line in Android
		return
	}
	a.s.send([]message{{kind: msgText, text: text}})
}

// receiveClipboard queues the clipboard text of the guest for the event goroutine
// and wakes the app. It runs on the reader goroutine of the session or on a goroutine
// of the helper.
func (a *app) receiveClipboard(text string) {
	a.clipMu.Lock()
	a.clipPending = text
	a.hasClipPending = true
	a.clipMu.Unlock()
	a.wake()
}

// applyPendingClipboard writes any queued server clipboard text to the desktop
// clipboard and records it in a.clip. It runs only on the event goroutine.
func (a *app) applyPendingClipboard() {
	a.clipMu.Lock()
	if !a.hasClipPending {
		a.clipMu.Unlock()
		return
	}
	text := a.clipPending
	a.clipPending = ""
	a.hasClipPending = false
	a.clipMu.Unlock()
	// The desktop refuses some text, such as text with a NUL character on Windows.
	// Keep a.clip unchanged on failure so focus does not echo stale text.
	if err := a.host.SetClipboardText(text); err == nil {
		a.clip = text
	}
}

// onClosed records that the window closed. The loop of ggwd ends after this event, so no
// later wake calls it. onClosed lifts the touches, and it stops the follower, the drop, the
// sound, and the snapshot timers. It keeps the error of the session, and then it closes the session.
// The sender sends the last touch list after ggwd.Run returns.
func (a *app) onClosed() {
	a.liftTouches()
	if a.follow != nil {
		a.follow.stop()
	}
	if a.drops != nil {
		a.drops.Stop()
	}
	a.sharing.stop()
	a.closing = true
	a.woken.Store(true)
	a.stopTimers()
	a.err = a.s.ended()
	a.s.close()
}

// mouseReady reports whether the app sends mouse events: a frame has arrived and
// the session is alive.
func (a *app) mouseReady() bool {
	return a.iw > 0 && !a.dead
}

// view returns the geometry of the picture that the window shows.
func (a *app) view() screen.View {
	return screen.View{FrameW: a.iw, FrameH: a.ih, WindowW: a.pw, WindowH: a.ph, Scale: a.scale, Rotation: a.rotation, Zoom: a.zoom}
}

// framePos converts a position in DIP of the window to a pixel of the frame. It
// reports false when the app sends no mouse events.
func (a *app) framePos(x, y float64) (int, int, bool) {
	if !a.mouseReady() {
		return 0, 0, false
	}
	fx, fy := a.view().Frame(x, y)
	return fx, fy, true
}

// inFrame reports whether the position in DIP of the window lies on the picture,
// not on the black border around it. It reports false when framePos does.
func (a *app) inFrame(x, y float64) bool {
	return a.mouseReady() && a.view().Inside(x, y)
}

// touchPos converts a position in DIP of the window to a position of the touch
// screen, from 0 to ctrl.MaxCoordinate on each axis. A position on the black
// border maps to the nearest edge, as for the mouse. It reports false when
// framePos does.
func (a *app) touchPos(x, y float64) (int32, int32, bool) {
	if !a.mouseReady() {
		return 0, 0, false
	}
	tx, ty := a.view().Touch(x, y, ctrl.MaxCoordinate)
	return tx, ty, true
}

// startTouch starts the touch sender. It does nothing without -control, and after
// the first call.
func (a *app) startTouch() {
	if a.touchConn != nil && a.touch == nil {
		a.touch = newTouchSender(a.touchConn, a.touchLog)
	}
}

// finish ends the control panel, the follower, and the connections of the app after its
// window closed. The touch sender sends its last list. Without a sender, the touch
// connection only closes. A drop that ran at the close removes its temporary file, and
// finish returns a line about it.
func (a *app) finish() (line string) {
	a.woken.Store(true) // the loop of ggwd can also end without a ClosedEvent
	a.stopTimers()
	a.closeControls()
	a.sharing.close()
	if a.follow != nil {
		a.follow.close()
	}
	if a.touch != nil {
		a.touch.close()
	} else if a.touchConn != nil {
		a.touchConn.Close()
	}
	if a.s != nil {
		a.s.close()
		a.s.wg.Wait()
	}
	if a.drops != nil {
		line = a.drops.Close()
	}
	return line
}
