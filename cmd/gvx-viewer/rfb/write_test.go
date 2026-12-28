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

package rfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"io"
	"math"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// recorder is a ReadWriter for the write tests. Write appends the bytes of
// each call to buf and counts the calls. It holds its own lock during a call,
// and it yields in the middle of the copy. It counts in overlaps each call that
// starts while another call still runs.
type recorder struct {
	mu       sync.Mutex
	buf      []byte
	calls    int
	overlaps atomic.Int64
}

// Read reports the end of the input. The write tests never read.
func (r *recorder) Read(p []byte) (int, error) {
	return 0, io.EOF
}

// Write appends p to buf in two parts and yields between the parts.
func (r *recorder) Write(p []byte) (int, error) {
	if !r.mu.TryLock() {
		r.overlaps.Add(1)
		r.mu.Lock()
	}
	defer r.mu.Unlock()
	r.calls++
	mid := len(p) / 2
	r.buf = append(r.buf, p[:mid]...)
	runtime.Gosched()
	r.buf = append(r.buf, p[mid:]...)
	return len(p), nil
}

// newWriteConn returns a Conn that records its writes. The frame is w x h pixels.
func newWriteConn(w, h int) (*Conn, *recorder) {
	rec := &recorder{}
	return &Conn{rw: rec, w: w, h: h}, rec
}

// setSize sets the frame size of c under smu, as the reader of a connection does.
func setSize(c *Conn, w, h int) {
	c.smu.Lock()
	defer c.smu.Unlock()
	c.w, c.h = w, h
}

// wantBytes verifies that got equals want. A large value prints only the first difference.
func wantBytes(t *testing.T, got, want []byte) {
	t.Helper()
	if bytes.Equal(got, want) {
		return
	}
	if len(got) <= 64 && len(want) <= 64 {
		t.Errorf("bytes are % x, want % x", got, want)
		return
	}
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	t.Errorf("bytes differ at index %d: got %d bytes, want %d bytes", i, len(got), len(want))
}

// wantWrites verifies the writes of rec. A nil want means that no call is made.
// Any other want is one Write call with exactly those bytes.
func wantWrites(t *testing.T, rec *recorder, want []byte) {
	t.Helper()
	calls := 1
	if want == nil {
		calls = 0
	}
	if rec.calls != calls {
		t.Errorf("Write calls = %d, want %d", rec.calls, calls)
	}
	wantBytes(t, rec.buf, want)
}

// cutMsg returns the ClientCutText message that carries the Latin-1 bytes body.
func cutMsg(body []byte) []byte {
	return concat([]byte{6, 0, 0, 0}, be32(uint32(len(body))), body)
}

// writeCalls holds one call of each client message. The tests of all four functions use it.
var writeCalls = []struct {
	name string
	call func(c *Conn) error
}{
	{"RequestUpdate", func(c *Conn) error { return c.RequestUpdate(true, image.Rect(0, 0, 10, 10)) }},
	{"SendKey", func(c *Conn) error { return c.SendKey(0x61, true) }},
	{"SendPointer", func(c *Conn) error { return c.SendPointer(1, 2, 3) }},
	{"SendCutText", func(c *Conn) error { return c.SendCutText("hello, one message") }},
}

func TestWriteRequestUpdate(t *testing.T) {
	for _, tc := range []struct {
		name        string
		w, h        int
		incremental bool
		r           image.Rectangle
		want        []byte // nil means that nothing is sent
	}{
		{
			"full frame", 640, 480, false, image.Rect(0, 0, 640, 480),
			[]byte{3, 0, 0, 0, 0, 0, 0x02, 0x80, 0x01, 0xe0},
		},
		{
			"incremental part", 640, 480, true, image.Rect(10, 20, 40, 60),
			[]byte{3, 1, 0, 10, 0, 20, 0, 30, 0, 40},
		},
		{
			"part outside right and bottom is cut", 640, 480, false, image.Rect(600, 400, 700, 500),
			[]byte{3, 0, 0x02, 0x58, 0x01, 0x90, 0x00, 0x28, 0x00, 0x50},
		},
		{
			"negative minimum is cut", 640, 480, true, image.Rect(-10, -20, 20, 20),
			[]byte{3, 1, 0, 0, 0, 0, 0, 20, 0, 20},
		},
		{"outside right", 640, 480, false, image.Rect(700, 0, 710, 10), nil},
		{"outside bottom", 640, 480, false, image.Rect(0, 500, 10, 510), nil},
		{"outside negative", 640, 480, false, image.Rect(-20, -20, -10, -10), nil},
		{"empty", 640, 480, false, image.Rect(5, 5, 5, 20), nil},
		{"not canonical", 640, 480, false, image.Rectangle{Min: image.Pt(5, 5), Max: image.Pt(2, 2)}, nil},
		{"no frame yet", 0, 0, false, image.Rect(0, 0, 1, 1), nil},
		{
			"8192 full frame", 8192, 8192, false, image.Rect(0, 0, 8192, 8192),
			[]byte{3, 0, 0, 0, 0, 0, 0x20, 0x00, 0x20, 0x00},
		},
		{
			"8192 corner pixel", 8192, 8192, true, image.Rect(8191, 8191, 8192, 8192),
			[]byte{3, 1, 0x1f, 0xff, 0x1f, 0xff, 0, 1, 0, 1},
		},
		{
			"8192 part outside", 8192, 8192, false, image.Rect(8190, 8190, 8200, 8200),
			[]byte{3, 0, 0x1f, 0xfe, 0x1f, 0xfe, 0, 2, 0, 2},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newWriteConn(tc.w, tc.h)
			if err := c.RequestUpdate(tc.incremental, tc.r); err != nil {
				t.Fatalf("RequestUpdate: %v", err)
			}
			wantWrites(t, rec, tc.want)
		})
	}
}

func TestWriteKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keysym uint32
		down   bool
		want   []byte
	}{
		{"a down", 0x61, true, []byte{4, 1, 0, 0, 0, 0, 0, 0x61}},
		{"Korean rune symbol up", 0x0100ac00, false, []byte{4, 0, 0, 0, 0x01, 0x00, 0xac, 0x00}},
		{"all ones down", 0xffffffff, true, []byte{4, 1, 0, 0, 0xff, 0xff, 0xff, 0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newWriteConn(640, 480)
			if err := c.SendKey(tc.keysym, tc.down); err != nil {
				t.Fatalf("SendKey: %v", err)
			}
			wantWrites(t, rec, tc.want)
		})
	}
}

func TestWritePointer(t *testing.T) {
	same := []byte{5, 0, 0x02, 0x7f, 0x01, 0xdf} // x 639 and y 479, the last pixel of 640 x 480
	zero := []byte{5, 0, 0, 0, 0, 0}
	for _, tc := range []struct {
		name string
		mask uint8
		x, y int
		want []byte
	}{
		{"zero", 0, 0, 0, zero},
		{"inside", 4, 100, 200, []byte{5, 4, 0, 100, 0, 200}},
		{"last pixel", 1, 639, 479, []byte{5, 1, 0x02, 0x7f, 0x01, 0xdf}},
		{"mask 255 inside", 255, 100, 200, []byte{5, 255, 0, 100, 0, 200}},
		{"mask 255 negative", 255, -5, -1, []byte{5, 255, 0, 0, 0, 0}},
		{"negative", 0, -5, -1, zero},
		{"x negative, y inside", 0, -5, 200, []byte{5, 0, 0, 0, 0, 200}},
		{"x inside, y negative", 0, 100, -1, []byte{5, 0, 0, 100, 0, 0}},
		{"above the frame", 0, 640, 480, same},
		{"x above, y inside", 0, 1000, 200, []byte{5, 0, 0x02, 0x7f, 0, 200}},
		{"x inside, y above", 0, 100, 1000, []byte{5, 0, 0, 100, 0x01, 0xdf}},
		{"far above the frame", 0, 1000, 1000, same},
		{"max int", 0, math.MaxInt, math.MaxInt, same},
		{"min int", 0, math.MinInt, math.MinInt, zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newWriteConn(640, 480)
			if err := c.SendPointer(tc.mask, tc.x, tc.y); err != nil {
				t.Fatalf("SendPointer: %v", err)
			}
			wantWrites(t, rec, tc.want)
		})
	}
}

func TestWriteCutText(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		want []byte
	}{
		{"hello", "hello", []byte{6, 0, 0, 0, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'}},
		{"empty", "", []byte{6, 0, 0, 0, 0, 0, 0, 0}},
		{"e acute is 0xe9", "é", []byte{6, 0, 0, 0, 0, 0, 0, 1, 0xe9}},
		{"two Korean runes are question marks", "한글", []byte{6, 0, 0, 0, 0, 0, 0, 2, '?', '?'}},
		{"U+0100 is a question mark", "Ā", []byte{6, 0, 0, 0, 0, 0, 0, 1, '?'}},
		{"U+00FF is 0xff", "ÿ", []byte{6, 0, 0, 0, 0, 0, 0, 1, 0xff}},
		{
			"CRLF becomes LF and a lone CR stays", "a\r\nb\rc\n",
			[]byte{6, 0, 0, 0, 0, 0, 0, 6, 'a', '\n', 'b', '\r', 'c', '\n'},
		},
		{
			"double CR before LF keeps the first CR", "\r\r\n",
			[]byte{6, 0, 0, 0, 0, 0, 0, 2, '\r', '\n'},
		},
		{"invalid UTF-8 is a question mark", "\xc3", []byte{6, 0, 0, 0, 0, 0, 0, 1, '?'}},
		{"rune above U+FFFF is a question mark", "\U0001F600", []byte{6, 0, 0, 0, 0, 0, 0, 1, '?'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newWriteConn(640, 480)
			if err := c.SendCutText(tc.text); err != nil {
				t.Fatalf("SendCutText: %v", err)
			}
			wantWrites(t, rec, tc.want)
		})
	}

	// The limit is 1 MiB, which is 1048576 bytes.
	t.Run("1 MiB of x", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		if err := c.SendCutText(strings.Repeat("x", 1048576)); err != nil {
			t.Fatalf("SendCutText: %v", err)
		}
		wantWrites(t, rec, cutMsg(bytes.Repeat([]byte{'x'}, 1048576)))
	})
	t.Run("1 MiB plus 1 byte", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		err := c.SendCutText(strings.Repeat("x", 1048577))
		if !errors.Is(err, ErrTextTooLong) {
			t.Errorf("error = %v, want ErrTextTooLong", err)
		}
		wantWrites(t, rec, nil)
	})
	t.Run("1048576 e acute is 2 MiB of UTF-8", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		if err := c.SendCutText(strings.Repeat("é", 1048576)); err != nil {
			t.Fatalf("SendCutText: %v", err)
		}
		wantWrites(t, rec, cutMsg(bytes.Repeat([]byte{0xe9}, 1048576)))
	})
	t.Run("CRLF brings 1048577 bytes to the limit", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		if err := c.SendCutText(strings.Repeat("x", 1048575) + "\r\n"); err != nil {
			t.Fatalf("SendCutText: %v", err)
		}
		wantWrites(t, rec, cutMsg(append(bytes.Repeat([]byte{'x'}, 1048575), '\n')))
	})
	t.Run("CRLF past the limit fails", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		if err := c.SendCutText(strings.Repeat("x", 1048576) + "\r\n"); !errors.Is(err, ErrTextTooLong) {
			t.Errorf("error = %v, want ErrTextTooLong", err)
		}
		wantWrites(t, rec, nil)
	})
	t.Run("5 MiB input is rejected without allocating output buffer", func(t *testing.T) {
		c, rec := newWriteConn(640, 480)
		huge := strings.Repeat("x", 5<<20)
		allocs := testing.AllocsPerRun(5, func() {
			if err := c.SendCutText(huge); !errors.Is(err, ErrTextTooLong) {
				t.Errorf("error = %v, want ErrTextTooLong", err)
			}
		})
		if allocs != 0 {
			t.Errorf("SendCutText(5 MiB) made %v allocs, want 0", allocs)
		}
		wantWrites(t, rec, nil)
	})
}

func TestWriteOnce(t *testing.T) {
	for _, tc := range writeCalls {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := newWriteConn(640, 480)
			if err := tc.call(c); err != nil {
				t.Fatalf("call: %v", err)
			}
			if rec.calls != 1 {
				t.Errorf("Write calls = %d, want 1", rec.calls)
			}
		})
	}
}

func TestWriteError(t *testing.T) {
	cause := errors.New("write cause")
	for _, tc := range writeCalls {
		t.Run(tc.name, func(t *testing.T) {
			w := &failWriter{r: bytes.NewReader(nil), fail: 1, err: cause}
			c := &Conn{rw: w, w: 640, h: 480}
			err := tc.call(c)
			if err == nil || !strings.HasPrefix(err.Error(), "rfb: write: ") || !errors.Is(err, cause) {
				t.Errorf("error = %v, want an error that starts with %q and wraps the cause", err, "rfb: write: ")
			}
		})
	}
}

// verifyConcurrentStream parses b as client messages and verifies each one. It
// returns the number of messages of each type. It also returns the sum of the
// flag byte of the type 3 and type 4 messages.
func verifyConcurrentStream(t *testing.T, b []byte) (counts, flags map[byte]int) {
	t.Helper()
	counts, flags = map[byte]int{}, map[byte]int{}
	off := 0
	for off < len(b) {
		size := clientMessageSize(t, b, off)
		if len(b)-off < size {
			t.Fatalf("the message of type %d at byte %d is cut short", b[off], off)
		}
		m := b[off : off+size]
		off += size
		counts[m[0]]++
		if m[0] == 3 || m[0] == 4 {
			flags[m[0]] += int(m[1])
		}
		verifyConcurrentMessage(t, m)
	}
	return counts, flags
}

// clientMessageSize returns the size of the client message that starts at byte off of b.
func clientMessageSize(t *testing.T, b []byte, off int) int {
	t.Helper()
	switch b[off] {
	case 3:
		return 10
	case 4:
		return 8
	case 5:
		return 6
	case 6:
		if len(b)-off < 8 {
			t.Fatalf("the stream ends inside a ClientCutText header at byte %d", off)
		}
		return 8 + int(binary.BigEndian.Uint32(b[off+4:off+8]))
	default:
		t.Fatalf("unknown message type %d at byte %d", b[off], off)
		return 0
	}
}

// verifyConcurrentMessage reports an error unless m is a message that TestWriteConcurrent sends.
func verifyConcurrentMessage(t *testing.T, m []byte) {
	t.Helper()
	switch m[0] {
	case 3: // FramebufferUpdateRequest for the rectangle 1, 2, 3, 4
		if m[1] > 1 || !bytes.Equal(m[2:], []byte{0, 1, 0, 2, 0, 3, 0, 4}) {
			t.Errorf("bad FramebufferUpdateRequest % x", m)
		}
	case 4: // KeyEvent for keysym 0x61
		if m[1] > 1 || !bytes.Equal(m[2:], []byte{0, 0, 0, 0, 0, 0x61}) {
			t.Errorf("bad KeyEvent % x", m)
		}
	case 5: // PointerEvent at 100, 200 with mask 1
		if !bytes.Equal(m, []byte{5, 1, 0, 100, 0, 200}) {
			t.Errorf("bad PointerEvent % x", m)
		}
	case 6: // ClientCutText of letters c
		body := m[8:]
		if !bytes.Equal(m[1:4], []byte{0, 0, 0}) || !bytes.Equal(body, bytes.Repeat([]byte{'c'}, len(body))) {
			t.Errorf("bad ClientCutText of %d bytes", len(body))
		}
	}
}

func TestWriteConcurrent(t *testing.T) {
	const perFunc = 500
	c, rec := newWriteConn(640, 480)
	calls := []func(i int) error{
		func(i int) error { return c.RequestUpdate(i%2 == 0, image.Rect(1, 2, 4, 6)) },
		func(i int) error { return c.SendKey(0x61, i%2 == 0) },
		func(i int) error { return c.SendPointer(1, 100, 200) },
		func(i int) error { return c.SendCutText(strings.Repeat("c", i%50)) },
	}
	var wg sync.WaitGroup
	for _, call := range calls {
		wg.Go(func() {
			for i := range perFunc {
				if err := call(i); err != nil {
					t.Errorf("call %d: %v", i, err)
					return
				}
			}
		})
	}
	// The size changes between two sizes that both contain every rectangle and pointer position.
	wg.Go(func() {
		for i := range perFunc {
			if i%2 == 0 {
				setSize(c, 800, 600)
			} else {
				setSize(c, 640, 480)
			}
			runtime.Gosched()
		}
	})
	wg.Wait()

	if rec.calls != 4*perFunc {
		t.Errorf("Write calls = %d, want %d", rec.calls, 4*perFunc)
	}
	// The recorder lock hides an overlap in the bytes, so count the overlaps of the calls.
	if n := rec.overlaps.Load(); n != 0 {
		t.Errorf("%d Write calls overlapped, want none: c.write must hold wmu", n)
	}
	counts, flags := verifyConcurrentStream(t, rec.buf)
	for _, typ := range []byte{3, 4, 5, 6} {
		if counts[typ] != perFunc {
			t.Errorf("type %d: %d messages, want %d", typ, counts[typ], perFunc)
		}
	}
	if flags[3] != perFunc/2 || flags[4] != perFunc/2 {
		t.Errorf("incremental = %d and down = %d, want %d each", flags[3], flags[4], perFunc/2)
	}
}
