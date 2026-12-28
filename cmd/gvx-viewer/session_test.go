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
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/rfb"
)

// The client bytes of the handshake. The fake server verifies them exactly.
var (
	clientPixelFormat = []byte{
		0, 0, 0, 0, // SetPixelFormat and 3 padding bytes
		0x20, 0x18, 0x00, 0x01, // 32 bits per pixel, depth 24, big-endian 0, true colour
		0x00, 0xff, 0x00, 0xff, 0x00, 0xff, // maximum red, green, and blue
		0x00, 0x08, 0x10, // shifts of red, green, and blue
		0, 0, 0, // padding
	}
	clientEncodings = []byte{
		2, 0, 0, 4, // SetEncodings, 1 padding byte, count 4
		0, 0, 0, 16, // ZRLE
		0, 0, 0, 1, // CopyRect
		0, 0, 0, 0, // Raw
		0xff, 0xff, 0xff, 0x21, // DesktopSize, -223
	}
)

// countConn counts the calls of Close.
type countConn struct {
	net.Conn
	closes atomic.Int32
}

// Close counts the call and closes the connection.
func (c *countConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// writeAll writes b to w and reports an error when the write fails.
func writeAll(t testing.TB, w io.Writer, b []byte) {
	t.Helper()
	if _, err := w.Write(b); err != nil {
		t.Errorf("write %d bytes: %v", len(b), err)
	}
}

// expectBytes reads len(want) bytes from r and reports an error when they differ.
func expectBytes(t testing.TB, r io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		t.Errorf("read %d bytes: %v", len(want), err)
		return
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}

// serverInit returns the ServerInit message of a desktop of w x h pixels.
func serverInit(w, h int, name string) []byte {
	b := []byte{byte(w >> 8), byte(w), byte(h >> 8), byte(h)}
	b = append(b, make([]byte, 16)...) // the server pixel format, which the client does not use
	b = binary.BigEndian.AppendUint32(b, uint32(len(name)))
	return append(b, name...)
}

// fakeHandshake runs the server side of the RFB 3.8 handshake on nc. The desktop
// has w x h pixels. It verifies each byte of the client and returns after the last one.
func fakeHandshake(t testing.TB, nc net.Conn, w, h int) {
	writeAll(t, nc, []byte("RFB 003.008\n"))
	expectBytes(t, nc, []byte("RFB 003.008\n"))
	writeAll(t, nc, []byte{1, 1}) // one security type: 1
	expectBytes(t, nc, []byte{1})
	writeAll(t, nc, []byte{0, 0, 0, 0}) // SecurityResult: OK
	expectBytes(t, nc, []byte{1})       // ClientInit: shared
	writeAll(t, nc, serverInit(w, h, "test"))
	expectBytes(t, nc, clientPixelFormat)
	expectBytes(t, nc, clientEncodings)
}

// update returns a FramebufferUpdate with the rectangles rects.
func update(rects ...[]byte) []byte {
	b := []byte{0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(len(rects)))
	for _, r := range rects {
		b = append(b, r...)
	}
	return b
}

// rectHeader returns the header of a rectangle with the encoding enc.
func rectHeader(x, y, w, h int, enc int32) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(x))
	b = binary.BigEndian.AppendUint16(b, uint16(y))
	b = binary.BigEndian.AppendUint16(b, uint16(w))
	b = binary.BigEndian.AppendUint16(b, uint16(h))
	return binary.BigEndian.AppendUint32(b, uint32(enc))
}

// pixelUpdate returns a FramebufferUpdate with one Raw rectangle of one pixel at (x, y).
func pixelUpdate(x, y int, r, g, b byte) []byte {
	return update(append(rectHeader(x, y, 1, 1, 0), r, g, b, 0))
}

// cutText returns a ServerCutText message with the text s.
func cutText(s string) []byte {
	b := []byte{3, 0, 0, 0}
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// requestBytes returns a FramebufferUpdateRequest for the whole w x h frame.
func requestBytes(incremental bool, w, h int) []byte {
	b := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if incremental {
		b[1] = 1
	}
	binary.BigEndian.PutUint16(b[6:], uint16(w))
	binary.BigEndian.PutUint16(b[8:], uint16(h))
	return b
}

// keyBytes returns a KeyEvent of the symbol sym.
func keyBytes(sym byte, down bool) []byte {
	b := []byte{4, 0, 0, 0, 0, 0, 0, sym}
	if down {
		b[1] = 1
	}
	return b
}

// connect runs the handshake with a fake server that has a w x h desktop. It returns the
// session, the server end of the pipe, and the connection that counts the calls of Close.
// The caller owns the server end after the handshake.
func connect(t *testing.T, w, h int) (*session, net.Conn, *countConn) {
	t.Helper()
	client, server := net.Pipe()
	cc := &countConn{Conn: client}
	go fakeHandshake(t, server, w, h)
	s, err := handshake(cc, time.Now().Add(dialTimeout))
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return s, server, cc
}

func TestSessionFirstRequestIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 100, 50)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 100, 50))
		s.close()
		s.wg.Wait()
	})
}

func TestSessionIncrementalRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		var wakes atomic.Int32
		s.start(func() { wakes.Add(1) }, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))
		s.take(320, 240) // the new frame is damaged as a whole; clear it

		writeAll(t, server, pixelUpdate(0, 0, 10, 20, 30))
		expectBytes(t, server, requestBytes(true, 320, 240))
		fw, fh, parts := s.take(320, 240)
		if fw != 320 || fh != 240 || len(parts) != 1 {
			t.Fatalf("take after an update = %d x %d with %d parts, want 320 x 240 with 1 part", fw, fh, len(parts))
		}
		if parts[0].rect != image.Rect(0, 0, 1, 1) || !bytes.Equal(parts[0].pix, []byte{10, 20, 30, 255}) {
			t.Errorf("part = %v %x, want the pixel at (0, 0)", parts[0].rect, parts[0].pix)
		}

		writeAll(t, server, pixelUpdate(1, 0, 40, 50, 60))
		expectBytes(t, server, requestBytes(true, 320, 240))
		if got := wakes.Load(); got != 2 {
			t.Errorf("wake count = %d, want 2", got)
		}
		s.close()
		s.wg.Wait()
	})
}

func TestSessionFullRequestAfterDesktopSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		var wakes atomic.Int32
		s.start(func() { wakes.Add(1) }, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		writeAll(t, server, update(rectHeader(0, 0, 160, 120, -223)))
		expectBytes(t, server, requestBytes(false, 160, 120))
		if got := wakes.Load(); got != 1 {
			t.Errorf("wake count = %d, want 1", got)
		}
		fw, fh, parts := s.take(160, 120)
		whole := image.Rect(0, 0, 160, 120)
		if fw != 160 || fh != 120 || len(parts) != 1 || parts[0].rect != whole || len(parts[0].pix) != 160*120*4 {
			t.Errorf("take after a size change = %d x %d, %d parts; want the whole 160 x 120 frame", fw, fh, len(parts))
		}
		s.close()
		s.wg.Wait()
	})
}

func TestSessionSameSizeDesktopSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		// The server sends a DesktopSize of the size that the frame already has. Resize
		// still clears the frame, so the request must be full.
		writeAll(t, server, update(rectHeader(0, 0, 320, 240, -223)))
		expectBytes(t, server, requestBytes(false, 320, 240))
		s.close()
		s.wg.Wait()
	})
}

func TestSessionTwoDesktopSizesEndSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		// A to B to A in one update is an error. The reader ends the session, and it sends
		// no request for the update.
		writeAll(t, server, update(
			rectHeader(0, 0, 160, 120, -223),
			rectHeader(0, 0, 320, 240, -223),
		))
		synctest.Wait()
		if got := s.ended(); got == nil || got.Error() != "rfb: two DesktopSize rectangles in one update" {
			t.Errorf("ended() = %v, want rfb: two DesktopSize rectangles in one update", got)
		}
		// Close ends a session whose reader still waits, so that the wait below returns.
		s.close()
		s.wg.Wait()
	})
}

func TestSessionCutText(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		clips := make(chan string, 1)
		s.start(func() {}, func(text string) { clips <- text })
		expectBytes(t, server, requestBytes(false, 320, 240))

		writeAll(t, server, cutText("clip"))
		if got := <-clips; got != "clip" {
			t.Errorf("cut text = %q, want %q", got, "clip")
		}
		s.close()
		s.wg.Wait()
	})
}

func TestSessionNilCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		var wakes atomic.Int32
		s.start(func() { wakes.Add(1) }, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		writeAll(t, server, cutText("clip"))
		writeAll(t, server, pixelUpdate(0, 0, 1, 2, 3))
		expectBytes(t, server, requestBytes(true, 320, 240))
		if got := wakes.Load(); got != 1 {
			t.Errorf("wake count = %d, want 1", got)
		}
		s.close()
		s.wg.Wait()
	})
}

func TestSessionSendsInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		s.send([]message{
			{kind: msgKey, keysym: 0x61, down: true},
			{kind: msgPointer, mask: 1, x: 5, y: 6},
			{kind: msgKey, keysym: 0x61, down: false},
			{kind: msgText, text: "a\r\nb"},
		})
		expectBytes(t, server, []byte{4, 1, 0, 0, 0, 0, 0, 0x61})
		expectBytes(t, server, []byte{5, 1, 0, 5, 0, 6})
		expectBytes(t, server, []byte{4, 0, 0, 0, 0, 0, 0, 0x61})
		expectBytes(t, server, []byte{6, 0, 0, 0, 0, 0, 0, 3, 'a', '\n', 'b'})
		s.close()
		s.wg.Wait()
	})
}

func TestSessionStalledServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, cc := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		// The server reads nothing after the first request, so the queue fills up. The
		// writer holds one message, so outCap+2 messages overflow the queue.
		msgs := make([]message, outCap+2)
		for i := range msgs {
			msgs[i] = message{kind: msgKey, keysym: 0x61, down: true}
		}
		start := time.Now()
		s.send(msgs)
		if d := time.Since(start); d != 0 {
			t.Errorf("send took %v, want no wait", d)
		}
		if err := s.ended(); !errors.Is(err, errStalled) {
			t.Errorf("ended() = %v, want %v", err, errStalled)
		}
		s.wg.Wait()
		if n := cc.closes.Load(); n != 1 {
			t.Errorf("Close was called %d times, want 1", n)
		}
	})
}

func TestSessionSendAfterEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		s.close()
		s.send([]message{
			{kind: msgKey, keysym: 0x61, down: true},
			{kind: msgKey, keysym: 0x61, down: false},
		})
		if n := len(s.out); n != 0 {
			t.Errorf("queued messages after the end = %d, want 0", n)
		}
		if err := s.ended(); err != nil {
			t.Errorf("ended() = %v, want nil", err)
		}
		s.wg.Wait()
	})
}

func TestSessionFirstErrorKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		// The server closes the connection. The reader fails with the end of the stream.
		server.Close()
		synctest.Wait()
		first := s.ended()
		if first == nil {
			t.Fatal("ended() = nil after the server closed, want an error")
		}

		s.send([]message{{kind: msgKey, keysym: 0x61, down: true}})
		s.fail(errStalled)
		if got := s.ended(); got != first {
			t.Errorf("ended() = %v, want the first error %v", got, first)
		}
		s.wg.Wait()
	})
}

func TestSessionCloseKeepsNoError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, cc := connect(t, 320, 240)
		var wakes atomic.Int32
		s.start(func() { wakes.Add(1) }, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		s.close()
		synctest.Wait()
		if err := s.ended(); err != nil {
			t.Errorf("ended() = %v, want nil", err)
		}
		if got := wakes.Load(); got != 0 {
			t.Errorf("wake count after close = %d, want 0", got)
		}
		if n := cc.closes.Load(); n != 1 {
			t.Errorf("Close was called %d times, want 1", n)
		}
		s.wg.Wait()
	})
}

func TestSessionLargeTextKeepsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 320, 240)
		s.start(func() {}, nil)
		expectBytes(t, server, requestBytes(false, 320, 240))

		s.send([]message{
			{kind: msgText, text: strings.Repeat("a", 1<<20+1)},
			{kind: msgKey, keysym: 0x61, down: true},
		})
		expectBytes(t, server, keyBytes(0x61, true))
		if err := s.ended(); err != nil {
			t.Errorf("ended() = %v after a text above 1 MiB, want nil", err)
		}
		s.close()
		s.wg.Wait()
	})
}

// checkWholeTake takes the frame for a window of w x h pixels. It ends the test
// unless the result is one part with the whole frame of 320 x 240 pixels.
func checkWholeTake(t *testing.T, s *session, w, h int) {
	t.Helper()
	whole := image.Rect(0, 0, 320, 240)
	fw, fh, parts := s.take(w, h)
	if fw != 320 || fh != 240 || len(parts) != 1 || parts[0].rect != whole || len(parts[0].pix) != 320*240*4 {
		t.Fatalf("take(%d, %d) = %d x %d, %d parts; want the whole frame", w, h, fw, fh, len(parts))
	}
}

func TestSessionTake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _ := connect(t, 320, 240)

		// The new frame is damaged as a whole.
		checkWholeTake(t, s, 320, 240)
		if _, _, parts := s.take(320, 240); len(parts) != 0 {
			t.Errorf("take without damage gave %d parts, want 0", len(parts))
		}

		// A size that differs from the frame gives the whole frame.
		checkWholeTake(t, s, 100, 100)
		checkWholeTake(t, s, 0, 0)

		// With the same size, only the damage counts.
		sink := lockedSink{s: s}
		rect := image.Rect(1, 1, 3, 2)
		want := []byte{1, 2, 3, 255, 4, 5, 6, 255}
		if err := sink.SetRow(1, 1, want); err != nil {
			t.Fatal(err)
		}
		sink.MarkDamage(rect)
		_, _, parts := s.take(320, 240)
		if len(parts) != 1 || parts[0].rect != rect || !bytes.Equal(parts[0].pix, want) {
			t.Fatalf("damage take = %d parts, want the one part %v %x", len(parts), rect, want)
		}

		// A part is a copy: a later change of the frame does not reach it.
		if err := sink.SetRow(1, 1, []byte{9, 9, 9, 9, 9, 9, 9, 9}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(parts[0].pix, want) {
			t.Errorf("part changed to %x after the frame changed, want %x", parts[0].pix, want)
		}
		s.wg.Wait()
	})
}

// closeCase starts a session on a fake server. It returns the session, the counter of
// the connection, and the counter of the wake calls.
func closeCase(t *testing.T) (*session, *countConn, *atomic.Int32) {
	t.Helper()
	s, server, cc := connect(t, 320, 240)
	var wakes atomic.Int32
	s.start(func() { wakes.Add(1) }, nil)
	expectBytes(t, server, requestBytes(false, 320, 240))
	return s, cc, &wakes
}

// checkEnded reports an error unless the kept error of s is want.
func checkEnded(t testing.TB, s *session, want error) {
	t.Helper()
	if got := s.ended(); got != want {
		t.Errorf("ended() = %v, want %v", got, want)
	}
}

// checkCount reports an error unless the counter n holds want.
func checkCount(t testing.TB, name string, n *atomic.Int32, want int32) {
	t.Helper()
	if got := n.Load(); got != want {
		t.Errorf("%s = %d, want %d", name, got, want)
	}
}

// TestSessionCloseTwice calls close and fail twice, in each order, and from many
// goroutines together. A second call must not panic, must not close the connection
// again, and must not change the kept error. The synctest.Wait calls let the reader
// finish before the second call, so a failing run does not block on the mutex.
func TestSessionCloseTwice(t *testing.T) {
	errFirst := errors.New("first error")
	errSecond := errors.New("second error")

	t.Run("close_then_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cc, wakes := closeCase(t)
			s.close()
			synctest.Wait()
			s.close()
			s.wg.Wait()
			checkEnded(t, s, nil)
			checkCount(t, "wake calls", wakes, 0)
			checkCount(t, "Close calls", &cc.closes, 1)
		})
	})
	t.Run("fail_then_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cc, wakes := closeCase(t)
			s.fail(errFirst)
			synctest.Wait()
			s.close()
			s.wg.Wait()
			checkEnded(t, s, errFirst)
			checkCount(t, "wake calls", wakes, 1)
			checkCount(t, "Close calls", &cc.closes, 1)
		})
	})
	t.Run("close_then_fail", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cc, wakes := closeCase(t)
			s.close()
			synctest.Wait()
			s.fail(errFirst)
			s.wg.Wait()
			checkEnded(t, s, nil)
			checkCount(t, "wake calls", wakes, 0)
			checkCount(t, "Close calls", &cc.closes, 1)
		})
	})
	t.Run("fail_then_fail", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cc, wakes := closeCase(t)
			s.fail(errFirst)
			synctest.Wait()
			s.fail(errSecond)
			s.wg.Wait()
			checkEnded(t, s, errFirst)
			checkCount(t, "wake calls", wakes, 1)
			checkCount(t, "Close calls", &cc.closes, 1)
		})
	})
	t.Run("concurrent_close_and_fail", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cc, wakes := closeCase(t)
			gate := make(chan struct{})
			var calls sync.WaitGroup
			for range 8 {
				calls.Add(2)
				go func() {
					defer calls.Done()
					<-gate
					s.close()
				}()
				go func() {
					defer calls.Done()
					<-gate
					s.fail(errFirst)
				}()
			}
			close(gate)
			calls.Wait()
			s.wg.Wait()
			// Either close or fail ends the session first. Only a fail keeps its error
			// and wakes the app.
			switch got := s.ended(); got {
			case nil:
				checkCount(t, "wake calls", wakes, 0)
			case errFirst:
				checkCount(t, "wake calls", wakes, 1)
			default:
				t.Errorf("ended() = %v, want nil or %v", got, errFirst)
			}
			checkCount(t, "Close calls", &cc.closes, 1)
		})
	})
}

func TestHandshakeDeadline(t *testing.T) {
	t.Run("connection consumes most of the budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			start := time.Now()
			_, err := dial(func(_, _ string, limit time.Duration) (net.Conn, error) {
				time.Sleep(limit - time.Second)
				return client, nil
			}, testLocal, start.Add(dialTimeout))
			if err == nil || time.Since(start) != dialTimeout {
				t.Fatalf("dial took %v, error %v; want timeout at %v", time.Since(start), err, dialTimeout)
			}
		})
	})
	t.Run("silent server", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			start := time.Now()
			if _, err := handshake(client, time.Now().Add(dialTimeout)); err == nil {
				t.Fatal("handshake with a silent server succeeded")
			}
			if d := time.Since(start); d != dialTimeout {
				t.Errorf("handshake returned after %v, want %v", d, dialTimeout)
			}
			client.Close()
		})
	})
	t.Run("deadline is removed after success", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			go func() {
				fakeHandshake(t, server, 320, 240)
				time.Sleep(time.Minute)
				writeAll(t, server, []byte{2}) // Bell, one minute after the handshake
			}()
			s, err := handshake(client, time.Now().Add(dialTimeout))
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			ev, _, err := s.conn.ReadMessage(lockedSink{s: s})
			if err != nil {
				t.Fatalf("read one minute after the handshake: %v", err)
			}
			if ev != rfb.EventBell {
				t.Errorf("event = %v, want rfb.EventBell", ev)
			}
			client.Close()
		})
	})
}

// TestSnapshotDuringUpdate asks for the pixels of a snapshot while an update arrives. The
// session gives them only after the end of the update, and the wake comes after that.
func TestSnapshotDuringUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, server, _ := connect(t, 2, 2)
		var ready atomic.Bool // the last wake of the reader found painted pixels
		s.start(func() { ready.Store(s.paintedNow()) }, nil)
		expectBytes(t, server, requestBytes(false, 2, 2))

		b := update(append(rectHeader(0, 0, 2, 2, 0), bytes.Repeat([]byte{10, 20, 30, 0}, 4)...))
		writeAll(t, server, b[:len(b)-8]) // the second row stays away
		synctest.Wait()
		if s.paintedNow() {
			t.Error("paintedNow = true before the end of the update, want false")
		}
		if _, _, _, ok := s.snapshotFrame(); ok {
			t.Error("the snapshot came before the end of the update")
		}

		writeAll(t, server, b[len(b)-8:])
		expectBytes(t, server, requestBytes(true, 2, 2))
		if !s.paintedNow() {
			t.Error("paintedNow = false after the update, want true")
		}
		if !ready.Load() {
			t.Error("the wake came before the pixels were painted")
		}
		want := bytes.Repeat([]byte{10, 20, 30, 255}, 4)
		if pix, w, h, ok := s.snapshotFrame(); !ok || w != 2 || h != 2 || !bytes.Equal(pix, want) {
			t.Errorf("snapshotFrame after the update = %v, %d x %d, %t; want %v, 2 x 2, true", pix, w, h, ok, want)
		}
		s.close()
		s.wg.Wait()
	})
}

func TestSessionEmptyDraws(t *testing.T) {
	s, _, _ := connect(t, 320, 240)
	defer s.close()
	sink := lockedSink{s: s}

	if s.paintedNow() {
		t.Fatal("the new frame is painted, want black and not painted")
	}
	if _, _, _, ok := s.snapshotFrame(); ok {
		t.Fatal("snapshotFrame succeeded before any update painted pixels")
	}

	// Empty draws must not set painted even after finishUpdate.
	if err := sink.SetRow(0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := sink.Fill(image.Rect(0, 0, 0, 5), [4]byte{1, 2, 3, 255}); err != nil {
		t.Fatal(err)
	}
	if err := sink.Copy(image.Rect(0, 0, 5, 0), image.Pt(0, 0)); err != nil {
		t.Fatal(err)
	}
	s.finishUpdate()
	if s.paintedNow() {
		t.Error("painted = true after empty SetRow/Fill/Copy, want false")
	}
}

func TestSessionPainted(t *testing.T) {
	s, _, _ := connect(t, 320, 240)
	defer s.close()
	sink := lockedSink{s: s}
	if err := sink.SetRow(0, 0, []byte{1, 2, 3, 255}); err != nil {
		t.Fatal(err)
	}
	if s.paintedNow() {
		t.Error("painted = true mid-update before finishUpdate, want false")
	}
	if _, _, _, ok := s.snapshotFrame(); ok {
		t.Error("snapshotFrame succeeded mid-update before finishUpdate")
	}
	s.finishUpdate()
	if !s.paintedNow() {
		t.Error("painted = false after SetRow + finishUpdate, want true")
	}
	pix, w, h, ok := s.snapshotFrame()
	if !ok || w != 320 || h != 240 || !bytes.Equal(pix[:4], []byte{1, 2, 3, 255}) {
		t.Errorf("snapshotFrame = %dx%d ok=%v pix0=%x, want 320x240 ok=true 010203ff", w, h, ok, pix[:min(4, len(pix))])
	}

	// Resize clears painted and any pending paint from earlier in the same update.
	if err := sink.SetRow(1, 0, []byte{4, 5, 6, 255}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := s.snapshotFrame(); ok {
		t.Error("snapshotFrame mixed the previous frame with a partial update")
	}
	if err := sink.Resize(160, 120); err != nil {
		t.Fatal(err)
	}
	if s.paintedNow() {
		t.Error("painted = true after Resize, want false")
	}
	s.finishUpdate()
	if s.paintedNow() {
		t.Error("painted = true after SetRow then Resize in the same update, want false")
	}
}

func TestSessionPaintAfterResize(t *testing.T) {
	s, _, _ := connect(t, 160, 120)
	defer s.close()
	sink := lockedSink{s: s}
	if err := sink.Fill(image.Rect(0, 0, 2, 2), [4]byte{9, 9, 9, 255}); err != nil {
		t.Fatal(err)
	}
	s.finishUpdate()
	if !s.paintedNow() {
		t.Error("painted = false after Fill + finishUpdate, want true")
	}
	if err := sink.Resize(160, 120); err != nil {
		t.Fatal(err)
	}
	if err := sink.Copy(image.Rect(0, 0, 1, 1), image.Pt(1, 1)); err != nil {
		t.Fatal(err)
	}
	s.finishUpdate()
	if !s.paintedNow() {
		t.Error("painted = false after Copy + finishUpdate, want true")
	}
	if err := sink.Resize(160, 120); err != nil {
		t.Fatal(err)
	}
	if err := sink.SetRow(-1, 0, []byte{1, 2, 3, 255}); err == nil {
		t.Fatal("SetRow outside the frame succeeded")
	}
	s.finishUpdate()
	if s.paintedNow() {
		t.Error("painted = true after a SetRow that failed, want false")
	}
}

func TestSessionFailBeforeStart(t *testing.T) {
	s, _, cc := connect(t, 320, 240)
	errBoom := errors.New("early failure")
	s.fail(errBoom)
	if got := s.ended(); !errors.Is(got, errBoom) {
		t.Errorf("ended() = %v, want %v", got, errBoom)
	}
	if n := cc.closes.Load(); n != 1 {
		t.Errorf("Close calls = %d, want 1", n)
	}
}

// TestSessionResizeOutsideLock verifies that Resize validates the size before it takes the
// lock of the session. A size that is not valid returns while another holder keeps the lock.
func TestSessionResizeOutsideLock(t *testing.T) {
	s, _, _ := connect(t, 320, 240)
	defer s.close()

	s.mu.Lock()
	errc := make(chan error, 1)
	go func() { errc <- lockedSink{s: s}.Resize(0, 0) }()
	select {
	case err := <-errc:
		s.mu.Unlock()
		if err == nil {
			t.Error("Resize(0, 0) succeeded, want an error")
		}
	case <-time.After(5 * time.Second):
		s.mu.Unlock()
		<-errc
		t.Fatal("Resize waited for the lock before it validated the size")
	}
}

// TestDialAddr verifies that dial connects to 127.0.0.1 for the host localhost, so that the
// dial makes no name lookup. Other addresses stay as they are.
func TestDialAddr(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"localhost:5901", "127.0.0.1:5901"},
		{"127.0.0.1:5901", "127.0.0.1:5901"},
		{"[::1]:5901", "[::1]:5901"},
		{"example.com:5901", "example.com:5901"},
		{"LOCALHOST:5901", "LOCALHOST:5901"},
		{"localhost", "localhost"},
	}
	for _, tt := range tests {
		if got := dialAddr(tt.in); got != tt.want {
			t.Errorf("dialAddr(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
