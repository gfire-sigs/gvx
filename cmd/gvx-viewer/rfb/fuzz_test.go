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
	"image"
	"io"
	"testing"
	"time"
	"unicode/utf8"
)

// fuzzConn is the connection of FuzzServer. Reads come from the fuzz input.
// Writes go to io.Discard.
type fuzzConn struct {
	r *bytes.Reader
}

// Read returns the server bytes of the fuzz input.
func (f *fuzzConn) Read(p []byte) (int, error) {
	return f.r.Read(p)
}

// Write discards the client bytes.
func (f *fuzzConn) Write(p []byte) (int, error) {
	return io.Discard.Write(p)
}

// fuzzSink is a Sink that stores no pixels. It verifies the arguments of each
// call. It stops the test with t.Fatalf at the first violation.
type fuzzSink struct {
	t    *testing.T
	w, h int
}

var _ Sink = (*fuzzSink)(nil)

// within reports whether r lies inside the frame of s.
func (s *fuzzSink) within(r image.Rectangle) bool {
	return r.Min.X >= 0 && r.Min.Y >= 0 && r.Max.X <= s.w && r.Max.Y <= s.h
}

// SetRow verifies one row of whole pixels that lies inside the frame, with alpha 255.
func (s *fuzzSink) SetRow(x, y int, rgba []byte) error {
	if len(rgba) == 0 || len(rgba)%4 != 0 {
		s.t.Fatalf("SetRow got %d bytes, want a positive multiple of 4", len(rgba))
	}
	if x < 0 || y < 0 || y >= s.h || x+len(rgba)/4 > s.w {
		s.t.Fatalf("SetRow of %d pixels at (%d,%d) is outside the frame of %dx%d", len(rgba)/4, x, y, s.w, s.h)
	}
	for i := 3; i < len(rgba); i += 4 {
		if rgba[i] != 255 {
			s.t.Fatalf("SetRow pixel %d has alpha %d, want 255", i/4, rgba[i])
		}
	}
	return nil
}

// Fill verifies a non-empty rectangle inside the frame, and a colour with alpha 255.
func (s *fuzzSink) Fill(r image.Rectangle, c [4]byte) error {
	if r.Empty() || !s.within(r) {
		s.t.Fatalf("Fill of %v is empty or outside the frame of %dx%d", r, s.w, s.h)
	}
	if c[3] != 255 {
		s.t.Fatalf("Fill colour has alpha %d, want 255", c[3])
	}
	return nil
}

// Copy verifies that dst lies inside the frame, and that the source of the same
// size lies inside the frame too. An empty dst is allowed.
func (s *fuzzSink) Copy(dst image.Rectangle, src image.Point) error {
	if !dst.Empty() && !s.within(dst) {
		s.t.Fatalf("Copy target %v is outside the frame of %dx%d", dst, s.w, s.h)
	}
	from := image.Rectangle{Min: src, Max: src.Add(dst.Size())}
	if !s.within(from) {
		s.t.Fatalf("Copy source %v is outside the frame of %dx%d", from, s.w, s.h)
	}
	return nil
}

// Resize verifies a size from 1 to 8192 on each side, and stores it.
func (s *fuzzSink) Resize(w, h int) error {
	if w < 1 || w > 8192 || h < 1 || h > 8192 {
		s.t.Fatalf("Resize to %dx%d, want 1 to 8192 on each side", w, h)
	}
	s.w, s.h = w, h
	return nil
}

// MarkDamage verifies that the rectangle lies inside the frame. An empty rectangle is allowed.
func (s *fuzzSink) MarkDamage(r image.Rectangle) {
	if !s.within(r) {
		s.t.Fatalf("MarkDamage of %v is outside the frame of %dx%d", r, s.w, s.h)
	}
}

// verifyEvent verifies the event and the text that ReadMessage returned without an error.
func verifyEvent(t *testing.T, ev Event, text string) {
	t.Helper()
	if ev < EventUpdate || ev > EventOther {
		t.Fatalf("ReadMessage returned event %d, want 1 to 4", ev)
	}
	if ev != EventCutText && text != "" {
		t.Fatalf("event %d has text %q, want no text", ev, text)
	}
	if !utf8.ValidString(text) {
		t.Fatalf("text %q is not valid UTF-8", text)
	}
}

// verifyElapsed stops the test when one input has taken more than 10 seconds since start.
func verifyElapsed(t *testing.T, start time.Time) {
	t.Helper()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("one input took %v, want at most 10s", d)
	}
}

// readVerified calls ReadMessage once and verifies the result of the call. It returns
// the event and whether the call succeeded. An error must have event 0, no text, and
// the prefix "rfb: ". A success must have a valid event and the size of the sink.
func readVerified(t *testing.T, c *Conn, s *fuzzSink, start time.Time) (Event, bool) {
	t.Helper()
	ev, text, err := c.ReadMessage(s)
	verifyElapsed(t, start)
	if err != nil {
		if ev != 0 || text != "" {
			t.Fatalf("error with event %d and text %q, want event 0 and no text", ev, text)
		}
		wantError(t, err)
		return 0, false
	}
	verifyEvent(t, ev, text)
	if cw, ch := c.Size(); cw != s.w || ch != s.h {
		t.Fatalf("Size() = %dx%d, but the sink has %dx%d", cw, ch, s.w, s.h)
	}
	return ev, true
}

// FuzzServer feeds the fuzz input to Handshake and then to ReadMessage, as server bytes.
// It verifies the size of the frame, the events, and the errors of each call.
func FuzzServer(f *testing.F) {
	for _, seed := range fuzzSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			t.Skip()
		}
		start := time.Now()
		c, err := Handshake(&fuzzConn{r: bytes.NewReader(data)})
		if err != nil {
			if c != nil {
				t.Fatal("Handshake returned a connection and an error")
			}
			wantError(t, err)
			return
		}
		w, h := c.Size()
		if w < 1 || w > 8192 || h < 1 || h > 8192 {
			t.Fatalf("Size() = %dx%d, want 1 to 8192 on each side", w, h)
		}
		if len(c.Name) > 1<<20 {
			t.Fatalf("Name has %d bytes, want at most 1048576", len(c.Name))
		}
		sink := &fuzzSink{t: t, w: w, h: h}
		for range 64 {
			if _, ok := readVerified(t, c, sink, start); !ok {
				return
			}
		}
	})
}

// FuzzZRLE feeds the fuzz input as the decompressed tile data of one ZRLE rectangle.
// The rectangle has 1 to 130 pixels on each side, so it has up to 9 tiles. A second
// rectangle of one pixel and a Bell follow in the same zlib stream.
func FuzzZRLE(f *testing.F) {
	for _, seed := range zrleSeeds() {
		f.Add(seed.data, seed.w, seed.h, seed.level)
	}
	f.Fuzz(func(t *testing.T, data []byte, w, h uint8, level int8) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		start := time.Now()
		rw, rh := int(w)%130+1, int(h)%130+1
		enc := newZRLEEnc((int(level)%10 + 10) % 10)
		stream := concat(
			zrleMsg(image.Rect(3, 5, 3+rw, 5+rh), enc.block(data)),
			zrleMsg(image.Rect(0, 0, 1, 1), enc.block([]byte{1, 0xaa, 0xbb, 0xcc})),
			[]byte{2},
		)
		c := updateConn(stream, 200, 200)
		s := &fuzzSink{t: t, w: 200, h: 200}
		for i := range 3 {
			ev, ok := readVerified(t, c, s, start)
			if !ok {
				return
			}
			if i == 2 && ev != EventBell {
				t.Fatalf("message 3 is event %d, want EventBell", ev)
			}
		}
	})
}

// zrleSeed is one seed of FuzzZRLE.
type zrleSeed struct {
	data  []byte
	w, h  uint8
	level int8
}

// zrleSeeds returns the seeds of FuzzZRLE. The rectangles are 64 x 64 (w and h 63)
// and 130 x 130 (w and h 129), and each seed holds the tile data of one of them.
func zrleSeeds() []zrleSeed {
	kinds := []func(tw, th int) []byte{
		zSeedRaw,
		func(tw, th int) []byte { return zSolidTile(zrgb{9, 8, 7}) },
		func(tw, th int) []byte { return zSeedPacked(2, tw, th) },
		func(tw, th int) []byte { return zSeedPacked(3, tw, th) },
		func(tw, th int) []byte { return zSeedPacked(5, tw, th) },
		func(tw, th int) []byte { return zSeedPacked(16, tw, th) },
		zSeedPlainOneRun,
		zSeedPlainUnit,
		func(tw, th int) []byte { return zSeedPaletteRLE(2, 1, tw, th) },
		func(tw, th int) []byte { return zSeedPaletteRLE(2, 7, tw, th) },
		func(tw, th int) []byte { return zSeedPaletteRLE(72, 1, tw, th) },
		func(tw, th int) []byte { return zSeedPaletteRLE(72, 7, tw, th) },
		func(tw, th int) []byte { return zSeedPaletteRLE(127, 1, tw, th) },
		func(tw, th int) []byte { return zSeedPaletteRLE(127, 7, tw, th) },
	}
	var seeds []zrleSeed
	for _, side := range []zrleSeed{{w: 63, h: 63, level: 6}, {w: 129, h: 129, level: 1}} {
		for _, kind := range kinds {
			data := zSeedTiles(int(side.w)+1, kind)
			if len(data) > 64<<10 {
				// The fuzz body skips such inputs. A 130 x 130 tile of single runs is one example.
				continue
			}
			seeds = append(seeds, zrleSeed{data: data, w: side.w, h: side.h, level: side.level})
		}
	}
	tooLong := zPlainRLETile([]zColourRun{{c: zrgb{1, 2, 3}, n: 4097}})
	return append(
		seeds,
		zrleSeed{data: tooLong, w: 63, h: 63, level: 6},
		zrleSeed{data: []byte{}, w: 63, h: 63, level: 0},
	)
}

// zSeedTiles returns the tile data of a square of side pixels. The tile function
// encodes one tile of the given width and height.
func zSeedTiles(side int, tile func(tw, th int) []byte) []byte {
	var b []byte
	for _, tr := range splitTiles(image.Rect(0, 0, side, side)) {
		b = append(b, tile(tr.Dx(), tr.Dy())...)
	}
	return b
}

// zSeedPalette returns n colours for the seeds.
func zSeedPalette(n int) []zrgb {
	pal := make([]zrgb, n)
	for i := range pal {
		pal[i] = zrgb{byte(i * 17), byte(i * 5), byte(255 - i)}
	}
	return pal
}

// zSeedRaw returns a raw tile of tw x th pixels with a gradient.
func zSeedRaw(tw, th int) []byte {
	px := make([]zrgb, tw*th)
	for i := range px {
		px[i] = zrgb{byte(i), byte(3 * i), byte(7 * i)}
	}
	return zRawTile(px)
}

// zSeedPacked returns a packed tile of tw x th pixels with n colours. The indexes repeat in turn.
func zSeedPacked(n, tw, th int) []byte {
	idx := make([]int, tw*th)
	for i := range idx {
		idx[i] = i % n
	}
	return zPackedTile(zSeedPalette(n), idx, tw)
}

// zSeedPlainOneRun returns a plain RLE tile of tw x th pixels with one run of all pixels.
func zSeedPlainOneRun(tw, th int) []byte {
	return zPlainRLETile([]zColourRun{{c: zrgb{1, 2, 3}, n: tw * th}}) // one run of 4096 for 64 x 64
}

// zSeedPlainUnit returns a plain RLE tile of tw x th pixels with a run of one pixel for each pixel.
func zSeedPlainUnit(tw, th int) []byte {
	runs := make([]zColourRun, tw*th)
	for i := range runs {
		runs[i] = zColourRun{c: zrgb{byte(i), byte(i >> 8), 5}, n: 1}
	}
	return zPlainRLETile(runs)
}

// zSeedPaletteRLE returns a palette RLE tile of tw x th pixels with n colours. Each run
// has step pixels, and the runs use the palette indexes in turn. A step of 1 gives
// single pixels.
func zSeedPaletteRLE(n, step, tw, th int) []byte {
	total := tw * th
	var runs []zIndexRun
	for pos := 0; pos < total; pos += step {
		runs = append(runs, zIndexRun{i: (pos / step) % n, n: min(step, total-pos)})
	}
	return zPaletteRLETile(zSeedPalette(n), runs)
}

// fuzzSeeds returns the seeds of FuzzServer. Each seed is a server stream.
func fuzzSeeds() [][]byte {
	var seeds [][]byte
	for _, minor := range []int{3, 7, 8} {
		hs := fuzzHandshake(minor)
		for _, msg := range fuzzMessages() {
			seeds = append(seeds, concat(hs, msg))
		}
		// Every prefix of the handshake, as TestHandshakeTruncated cuts it.
		full := serverBytes(minor)
		for n := range len(full) + 1 {
			seeds = append(seeds, full[:n])
		}
	}
	// Every prefix of the stream of TestUpdateTruncated, after a 3.8 handshake.
	stream := truncationStream()
	for n := range len(stream) + 1 {
		seeds = append(seeds, concat(fuzzHandshake(8), stream[:n]))
	}
	// A 64 x 64 frame with one plain RLE tile of 4096 pixels in one run.
	big := zrleMsg(image.Rect(0, 0, 64, 64), newZRLEEnc(0).block(zSeedPlainOneRun(64, 64)))
	seeds = append(seeds, concat(fuzzHandshakeSize(8, 64, 64), big))
	return append(
		seeds,
		[]byte{},
		[]byte("RFB 003.008\n"),
		concat([]byte("RFB 003.008\n"), []byte{0}, lenText("busy")),
	)
}

// fuzzHandshake returns the server bytes of a successful handshake of the minor
// version, for a frame of 16 x 16 pixels.
func fuzzHandshake(minor int) []byte {
	return fuzzHandshakeSize(minor, 16, 16)
}

// fuzzHandshakeSize returns the server bytes of a successful handshake of the minor
// version, for a frame of w x h pixels. It replaces the ServerInit of serverBytes.
func fuzzHandshakeSize(minor, w, h int) []byte {
	b := serverBytes(minor)
	head := b[:len(b)-len(serverInitBytes(640, 480, "desk"))]
	return concat(head, serverInitBytes(w, h, "desk"))
}

// fuzzMessages returns one server message after the handshake for each kind of seed.
// The messages fit a frame of 16 x 16 pixels.
func fuzzMessages() [][]byte {
	raw := []byte{1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0}
	area := image.Rect(0, 0, 10, 7)
	px := make([]zrgb, area.Dx()*area.Dy())
	for i := range px {
		px[i] = zrgb{byte(i), byte(3 * i), byte(7 * i)}
	}
	pal2 := []zrgb{{1, 1, 1}, {2, 2, 2}}
	pal3 := []zrgb{{10, 0, 0}, {0, 20, 0}, {0, 0, 30}}
	pal5 := []zrgb{{10, 0, 0}, {0, 20, 0}, {0, 0, 30}, {40, 40, 40}, {50, 0, 50}}
	idx2 := make([]int, len(px))
	idx5 := make([]int, len(px))
	for i := range px {
		idx2[i] = i % 2
		idx5[i] = i * 3 % 5
	}
	// The blocks use stored zlib blocks, so the fuzz engine changes the tile bytes directly.
	zrle := func(tile []byte) []byte {
		return zrleMsg(area, newZRLEEnc(0).block(tile))
	}
	palette := func(n int) []byte {
		return zrleMsg(image.Rect(0, 0, 16, 16), newZRLEEnc(0).block(zSeedPaletteRLE(n, 7, 16, 16)))
	}
	cut := zrle(zRawTile(px))
	return [][]byte{
		concat(updateHead(1), rectHeader(0, 0, 2, 2, encRaw), raw),
		concat(updateHead(1), rectHeader(4, 4, 2, 2, encCopyRect), be16(0), be16(0)),
		concat(updateHead(1), rectHeader(0, 0, 8, 8, encDesktopSize)),
		zrle(zRawTile(px)),
		zrle(zSolidTile(zrgb{9, 8, 7})),
		zrle(zPackedTile(pal2, idx2, area.Dx())),
		zrle(zPackedTile(pal5, idx5, area.Dx())),
		zrle(zPlainRLETile([]zColourRun{{c: zrgb{1, 2, 3}, n: 30}, {c: zrgb{4, 5, 6}, n: 1}, {c: zrgb{7, 8, 9}, n: 39}})),
		zrle(zPaletteRLETile(pal3, []zIndexRun{{i: 0, n: 1}, {i: 1, n: 1, long: true}, {i: 2, n: 68}})),
		palette(2),
		palette(72),
		palette(127),
		concat([]byte{1, 0}, be16(0), be16(2), make([]byte, 12)),
		{2},
		concat([]byte{3, 0, 0, 0}, lenText("hi")),
		concat(
			updateHead(3),
			rectHeader(0, 0, 2, 2, encRaw), raw,
			rectHeader(4, 0, 2, 2, encCopyRect), be16(0), be16(0),
			rectHeader(0, 4, area.Dx(), area.Dy(), encZRLE), newZRLEEnc(0).block(zSolidTile(zrgb{1, 2, 3})),
		),
		cut[:len(cut)-5], // the block is 5 bytes shorter than its length
	}
}
