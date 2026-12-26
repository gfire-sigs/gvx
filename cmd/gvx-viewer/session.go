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
	"net"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/rfb"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

// dialTimeout limits the connection, and then the handshake, to this long.
const dialTimeout = 10 * time.Second

// outCap is the number of messages that can wait for the writer. It holds the
// messages of one text event of 1024 runes, which are 2048, with room to spare.
const outCap = 4096

// errStalled ends a session whose server does not read the input.
var errStalled = errors.New("the server does not read the input")

// messageKind tells which fields of a message hold its data.
type messageKind int

const (
	msgKey     messageKind = iota + 1 // KeyEvent: keysym and down
	msgPointer                        // PointerEvent: mask, x, and y
	msgText                           // ClientCutText: text
)

// message is one client message. The writer sends it to the server.
type message struct {
	kind   messageKind
	keysym uint32
	down   bool
	mask   uint8
	x, y   int
	text   string
}

// part is a rectangle of the frame with a packed copy of its pixels.
type part struct {
	rect image.Rectangle
	pix  []byte
}

// session is one connection to a server, with its frame. A reader goroutine and
// a writer goroutine serve it. The app never waits for either of them.
type session struct {
	nc   net.Conn
	conn *rfb.Conn
	out  chan message   // messages that wait for the writer
	done chan struct{}  // closed at the end of the session
	wake func()         // wakes the app; set by start
	cut  func(string)   // receives the clipboard text of the server; may be nil
	wg   sync.WaitGroup // reader and writer

	mu      sync.Mutex    // protects the fields below
	frame   *screen.Frame // replaced by Resize
	closed  bool
	err     error
	resized bool // the frame was resized since the last update was read
	drawn   bool // a pixel was drawn since the frame was last resized
	painted bool // an update with drawn pixels ended since the frame was last resized
}

// connectFunc connects to an address within a time limit. net.DialTimeout is the
// production value.
type connectFunc func(network, addr string, limit time.Duration) (net.Conn, error)

// dial connects to the RFB server at addr with connect and runs the handshake.
// Each of the two steps must finish within limit.
func dial(connect connectFunc, addr string, limit time.Duration) (*session, error) {
	nc, err := connect("tcp", dialAddr(addr), limit)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	s, err := handshake(nc, limit)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return s, nil
}

// dialAddr returns the address that dial connects to. The host localhost becomes
// 127.0.0.1, so that the dial makes no name lookup. Other addresses stay as they are.
func dialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "localhost" {
		return addr
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// handshake runs the RFB handshake on nc. The handshake must finish within limit.
// The deadline is removed after a success. The caller closes nc after an error.
func handshake(nc net.Conn, limit time.Duration) (*session, error) {
	if err := nc.SetDeadline(time.Now().Add(limit)); err != nil {
		return nil, err
	}
	conn, err := rfb.Handshake(nc)
	if err != nil {
		return nil, err
	}
	if err := nc.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return newSession(nc, conn)
}

// newSession returns a session with a frame of the size of conn. It does not
// start the goroutines.
func newSession(nc net.Conn, conn *rfb.Conn) (*session, error) {
	w, h := conn.Size()
	frame, err := screen.NewFrame(w, h)
	if err != nil {
		return nil, err
	}
	return &session{
		nc:    nc,
		conn:  conn,
		out:   make(chan message, outCap),
		done:  make(chan struct{}),
		frame: frame,
	}, nil
}

// start runs the reader and the writer. The reader calls wake after each frame
// update and cut for each clipboard text of the server. cut may be nil.
func (s *session) start(wake func(), cut func(string)) {
	s.wake = wake
	s.cut = cut
	s.wg.Add(2)
	go s.read()
	go s.write()
}

// send queues the messages for the writer. It never waits. When the queue is
// full, the session ends with errStalled. It does nothing after the end.
func (s *session) send(ms []message) {
	for _, m := range ms {
		select {
		case <-s.done:
			return
		default:
		}
		select {
		case s.out <- m:
		default:
			s.fail(errStalled)
			return
		}
	}
}

// fail ends the session with err. The first error of a session is kept. A later
// call does nothing. fail closes the connection and wakes the app.
func (s *session) fail(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.err = err
	close(s.done)
	s.mu.Unlock()
	s.nc.Close()
	s.wake()
}

// close ends the session without an error and closes the connection. It does
// not wake the app.
func (s *session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.done)
	s.mu.Unlock()
	s.nc.Close()
}

// ended returns the error that ended the session, or nil.
func (s *session) ended() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// take returns the size of the frame, the parts that changed since the last call,
// and whether the frame holds painted pixels. When the size of the frame differs
// from w x h, the whole frame is the one part. Each part holds a copy of its pixels.
func (s *session) take(w, h int) (fw, fh int, parts []part, painted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rects := s.frame.TakeDamage()
	fw, fh = s.frame.Bounds().Dx(), s.frame.Bounds().Dy()
	if fw != w || fh != h {
		rects = []image.Rectangle{s.frame.Bounds()}
	}
	for _, r := range rects {
		parts = append(parts, part{rect: r, pix: s.frame.Read(r)})
	}
	return fw, fh, parts, s.painted
}

// read reads the server messages until the session ends. It asks for the frame
// after each update. The request is full after an update that resized the frame,
// because Resize clears the frame. Otherwise the request is incremental.
func (s *session) read() {
	defer s.wg.Done()
	if err := s.requestFrame(false); err != nil {
		s.fail(err)
		return
	}
	sink := lockedSink{s: s}
	for {
		ev, text, err := s.conn.ReadMessage(sink)
		if err != nil {
			s.fail(err)
			return
		}
		switch ev {
		case rfb.EventUpdate:
			resized := s.endUpdate()
			s.wakeApp()
			if err := s.requestFrame(!resized); err != nil {
				s.fail(err)
				return
			}
		case rfb.EventCutText:
			if s.cut != nil {
				s.cut(text)
			}
		}
	}
}

// wakeApp wakes the app unless the session has ended. The test of done and the wake
// are not one step, so a wake can still come after close. The app ignores that wake.
func (s *session) wakeApp() {
	select {
	case <-s.done:
	default:
		s.wake()
	}
}

// endUpdate records the end of an update, which makes its pixels painted. It reports
// whether the update resized the frame.
func (s *session) endUpdate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.painted = s.drawn
	resized := s.resized
	s.resized = false
	return resized
}

// paintedNow reports whether the frame holds painted pixels at the time of the call. The
// pixels of an update that is not complete do not count.
func (s *session) paintedNow() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.painted
}

// requestFrame asks the server for the whole frame.
func (s *session) requestFrame(incremental bool) error {
	w, h := s.conn.Size()
	return s.conn.RequestUpdate(incremental, image.Rect(0, 0, w, h))
}

// write sends the queued messages until the session ends.
func (s *session) write() {
	defer s.wg.Done()
	for {
		// Test done first, so that a queued message cannot win over the end.
		select {
		case <-s.done:
			return
		default:
		}
		select {
		case <-s.done:
			return
		case m := <-s.out:
			if err := s.sendMessage(m); err != nil && !errors.Is(err, rfb.ErrTextTooLong) {
				s.fail(err)
				return
			}
		}
	}
}

// sendMessage writes one message to the server.
func (s *session) sendMessage(m message) error {
	switch m.kind {
	case msgKey:
		return s.conn.SendKey(m.keysym, m.down)
	case msgPointer:
		return s.conn.SendPointer(m.mask, m.x, m.y)
	case msgText:
		return s.conn.SendCutText(m.text)
	}
	return fmt.Errorf("the message kind %d is not known", m.kind)
}

// lockedSink is an rfb.Sink that draws on the frame of a session. Each call takes
// the mutex of the session, except Resize, which allocates the frame before it.
type lockedSink struct{ s *session }

// SetRow stores the pixels of one row of the frame.
func (k lockedSink) SetRow(x, y int, rgba []byte) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if err := k.s.frame.SetRow(x, y, rgba); err != nil {
		return err
	}
	k.s.drawn = true
	return nil
}

// Fill paints a rectangle of the frame with one colour.
func (k lockedSink) Fill(r image.Rectangle, c [4]byte) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if err := k.s.frame.Fill(r, c); err != nil {
		return err
	}
	k.s.drawn = true
	return nil
}

// Copy moves pixels inside the frame.
func (k lockedSink) Copy(dst image.Rectangle, src image.Point) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if err := k.s.frame.Copy(dst, src); err != nil {
		return err
	}
	k.s.drawn = true
	return nil
}

// Resize replaces the frame with a black frame of w x h pixels. The new frame is
// allocated before the lock is taken, so the allocation does not hold the lock.
func (k lockedSink) Resize(w, h int) error {
	f, err := screen.NewFrame(w, h)
	if err != nil {
		return err
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	k.s.frame = f
	k.s.resized = true
	k.s.drawn, k.s.painted = false, false
	return nil
}

// MarkDamage records that a rectangle of the frame changed.
func (k lockedSink) MarkDamage(r image.Rectangle) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	k.s.frame.MarkDamage(r)
}
