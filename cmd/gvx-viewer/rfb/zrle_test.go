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
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"image"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// zrgb is a colour of the test model: R, G, and B.
type zrgb [3]byte

// zTile is one tile of a test: its rectangle, its pixels in row order, and its encoded bytes.
type zTile struct {
	tr   image.Rectangle
	px   []zrgb
	data []byte
}

// zColourRun is a run of n pixels in the colour c.
type zColourRun struct {
	c zrgb
	n int
}

// zIndexRun is a run of n pixels with the palette index i. A run of one pixel uses the
// single-pixel form unless long is set.
type zIndexRun struct {
	i, n int
	long bool
}

// zrleEnc writes ZRLE blocks. One zlib writer lives for the whole stream.
type zrleEnc struct {
	out bytes.Buffer
	zw  *zlib.Writer
}

// newZRLEEnc returns an encoder whose zlib writer uses level.
func newZRLEEnc(level int) *zrleEnc {
	e := &zrleEnc{}
	zw, err := zlib.NewWriterLevel(&e.out, level)
	if err != nil {
		panic(err) // the levels of the tests are valid
	}
	e.zw = zw
	return e
}

// block writes tileData, flushes the writer, and returns a u32 length and the new bytes.
func (e *zrleEnc) block(tileData []byte) []byte {
	if _, err := e.zw.Write(tileData); err != nil {
		panic(err)
	}
	if err := e.zw.Flush(); err != nil {
		panic(err)
	}
	return e.take()
}

// finish writes tileData, closes the writer, and returns a u32 length and the new bytes.
// The stream accepts no more blocks after it.
func (e *zrleEnc) finish(tileData []byte) []byte {
	if _, err := e.zw.Write(tileData); err != nil {
		panic(err)
	}
	if err := e.zw.Close(); err != nil {
		panic(err)
	}
	return e.take()
}

// take returns the new bytes of the writer with a u32 length in front.
func (e *zrleEnc) take() []byte {
	b := bytes.Clone(e.out.Bytes())
	e.out.Reset()
	return concat(be32(uint32(len(b))), b)
}

// zSolidTile returns the subencoding 1 and the colour of a solid tile.
func zSolidTile(c zrgb) []byte {
	return append([]byte{1}, c[:]...)
}

// zRawTile returns the subencoding 0 and the CPIXELs of a raw tile.
func zRawTile(px []zrgb) []byte {
	return append([]byte{0}, zFlatten(px)...)
}

// zFlatten returns the 3 bytes of each colour, in order.
func zFlatten(cols []zrgb) []byte {
	var b []byte
	for _, c := range cols {
		b = append(b, c[:]...)
	}
	return b
}

// zPackedTile returns the subencoding and the packed tile of the palette pal. Each row has tw
// pixels, and idx holds one palette index for each pixel, row after row.
func zPackedTile(pal []zrgb, idx []int, tw int) []byte {
	bits := 4
	switch {
	case len(pal) == 2:
		bits = 1
	case len(pal) <= 4:
		bits = 2
	}
	b := append([]byte{byte(len(pal))}, zFlatten(pal)...)
	for row := range len(idx) / tw {
		var cur, used int
		for x := range tw {
			cur = cur<<bits | idx[row*tw+x]
			used += bits
			if used == 8 {
				b = append(b, byte(cur))
				cur, used = 0, 0
			}
		}
		if used > 0 {
			b = append(b, byte(cur<<(8-used)))
		}
	}
	return b
}

// zLength returns the bytes of a run length of n pixels. The length is 1 plus the sum of the bytes.
func zLength(n int) []byte {
	var b []byte
	for n-1 >= 255 {
		b = append(b, 255)
		n -= 255
	}
	return append(b, byte(n-1))
}

// zPlainRLETile returns the subencoding 128 and the runs of a plain RLE tile.
func zPlainRLETile(runs []zColourRun) []byte {
	b := []byte{128}
	for _, r := range runs {
		b = append(b, r.c[:]...)
		b = append(b, zLength(r.n)...)
	}
	return b
}

// zPaletteRLETile returns the subencoding of a palette RLE with the palette pal, and the runs.
func zPaletteRLETile(pal []zrgb, runs []zIndexRun) []byte {
	b := append([]byte{byte(128 + len(pal))}, zFlatten(pal)...)
	for _, r := range runs {
		if r.n == 1 && !r.long {
			b = append(b, byte(r.i))
			continue
		}
		b = append(b, byte(128+r.i))
		b = append(b, zLength(r.n)...)
	}
	return b
}

// expandColourRuns returns the pixels of the runs in order.
func expandColourRuns(runs []zColourRun) []zrgb {
	var px []zrgb
	for _, r := range runs {
		for range r.n {
			px = append(px, r.c)
		}
	}
	return px
}

// expandIndexRuns returns the pixels of the runs in order, with the colours of the palette pal.
func expandIndexRuns(pal []zrgb, runs []zIndexRun) []zrgb {
	var px []zrgb
	for _, r := range runs {
		for range r.n {
			px = append(px, pal[r.i])
		}
	}
	return px
}

// paletteOf returns the colour of each index of idx.
func paletteOf(pal []zrgb, idx []int) []zrgb {
	px := make([]zrgb, len(idx))
	for i, k := range idx {
		px[i] = pal[k]
	}
	return px
}

// paint sets the pixel (x, y) of the model m to the colour c, with alpha 255.
func paint(m *memSink, x, y int, c zrgb) {
	o := (y*m.w + x) * 4
	copy(m.pix[o:o+4], []byte{c[0], c[1], c[2], 255})
}

// paintTile sets the pixels of the tile t in the model m.
func paintTile(m *memSink, t zTile) {
	i := 0
	for y := t.tr.Min.Y; y < t.tr.Max.Y; y++ {
		for x := t.tr.Min.X; x < t.tr.Max.X; x++ {
			paint(m, x, y, t.px[i])
			i++
		}
	}
}

// randColour returns a random colour.
func randColour(rng *rand.Rand) zrgb {
	return zrgb{byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))}
}

// randColours returns n random colours.
func randColours(rng *rand.Rand, n int) []zrgb {
	cols := make([]zrgb, n)
	for i := range cols {
		cols[i] = randColour(rng)
	}
	return cols
}

// randBytes returns n random bytes.
func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	return b
}

// randIndexes returns total palette indexes below n. When total is at least n, every index occurs.
func randIndexes(rng *rand.Rand, n, total int) []int {
	idx := make([]int, total)
	for i := range idx {
		if i < n {
			idx[i] = i
		} else {
			idx[i] = rng.IntN(n)
		}
	}
	rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
	return idx
}

// randRunLength returns a random run length from 1 to left. It often picks a length that
// is at the edge of the run lengths of the encoding.
func randRunLength(rng *rand.Rand, left int) int {
	lengths := []int{1, 2, 255, 256, 257, 511}
	n := rng.IntN(left) + 1
	if rng.IntN(2) == 0 {
		n = lengths[rng.IntN(len(lengths))]
	}
	return min(n, left)
}

// randColourRuns returns runs of random colours that together hold total pixels.
func randColourRuns(rng *rand.Rand, total int) []zColourRun {
	var runs []zColourRun
	for left := total; left > 0; {
		n := randRunLength(rng, left)
		runs = append(runs, zColourRun{c: randColour(rng), n: n})
		left -= n
	}
	return runs
}

// randIndexRuns returns runs of random palette indexes below n that together hold total pixels.
func randIndexRuns(rng *rand.Rand, n, total int) []zIndexRun {
	var runs []zIndexRun
	for left := total; left > 0; {
		k := randRunLength(rng, left)
		runs = append(runs, zIndexRun{i: rng.IntN(n), n: k, long: rng.IntN(4) == 0})
		left -= k
	}
	return runs
}

// makeTile returns a tile of the rectangle tr with random pixels and the subencoding kind.
// The kinds are 0 raw, 1 solid, 2 packed with n colours, 3 plain RLE, and 4 palette RLE with n colours.
func makeTile(rng *rand.Rand, tr image.Rectangle, kind, n int) zTile {
	total := tr.Dx() * tr.Dy()
	t := zTile{tr: tr}
	switch kind {
	case 0:
		t.px = randColours(rng, total)
		t.data = zRawTile(t.px)
	case 1:
		c := randColour(rng)
		t.px = slices.Repeat([]zrgb{c}, total)
		t.data = zSolidTile(c)
	case 2:
		pal := randColours(rng, n)
		idx := randIndexes(rng, n, total)
		t.px = paletteOf(pal, idx)
		t.data = zPackedTile(pal, idx, tr.Dx())
	case 3:
		runs := randColourRuns(rng, total)
		t.px = expandColourRuns(runs)
		t.data = zPlainRLETile(runs)
	case 4:
		pal := randColours(rng, n)
		runs := randIndexRuns(rng, n, total)
		t.px = expandIndexRuns(pal, runs)
		t.data = zPaletteRLETile(pal, runs)
	}
	return t
}

// randRect returns a random rectangle inside a frame of w x h pixels.
func randRect(rng *rand.Rand, w, h int) image.Rectangle {
	rw, rh := 1+rng.IntN(w), 1+rng.IntN(h)
	x, y := rng.IntN(w-rw+1), rng.IntN(h-rh+1)
	return image.Rect(x, y, x+rw, y+rh)
}

// splitTiles returns the tiles of r. The tiles go from left to right and from top to bottom,
// and each tile has 64 pixels on a side, except at the right and the bottom edge of r.
func splitTiles(r image.Rectangle) []image.Rectangle {
	var tiles []image.Rectangle
	for y := r.Min.Y; y < r.Max.Y; y += 64 {
		for x := r.Min.X; x < r.Max.X; x += 64 {
			tiles = append(tiles, image.Rect(x, y, min(x+64, r.Max.X), min(y+64, r.Max.Y)))
		}
	}
	return tiles
}

// pixelDiff returns a message that names the first pixel of got that differs from want.
// It returns an empty string when the two frames are equal.
func pixelDiff(got, want []byte, w int) string {
	if len(got) != len(want) {
		return fmt.Sprintf("frame of %d bytes, want %d bytes", len(got), len(want))
	}
	for i := range len(got) / 4 {
		g, v := got[4*i:4*i+4], want[4*i:4*i+4]
		if !bytes.Equal(g, v) {
			return fmt.Sprintf("pixel (%d,%d) is % x, want % x", i%w, i/w, g, v)
		}
	}
	return ""
}

// zrleMsg returns a FramebufferUpdate with one ZRLE rectangle r. block holds the u32 length and the bytes.
func zrleMsg(r image.Rectangle, block []byte) []byte {
	return concat(updateHead(1), rectHeader(r.Min.X, r.Min.Y, r.Dx(), r.Dy(), encZRLE), block)
}

// verifyZRLE sends the tiles ts as one ZRLE rectangle r of a frame of w x h pixels. It verifies
// the pixels of the frame, the one message, and the end of the stream.
func verifyZRLE(t *testing.T, w, h int, r image.Rectangle, ts ...zTile) {
	t.Helper()
	m := newMemSink(w, h)
	var data []byte
	for _, tl := range ts {
		paintTile(m, tl)
		data = append(data, tl.data...)
	}
	c := updateConn(zrleMsg(r, newZRLEEnc(6).block(data)), w, h)
	s := newMemSink(w, h)
	if _, _, err := c.ReadMessage(s); err != nil {
		t.Fatal(err)
	}
	if d := pixelDiff(s.pix, m.pix, w); d != "" {
		t.Error(d)
	}
	expectEnd(t, c, s)
}

// pipeConn returns a Conn that reads the bytes of r. Its writes go nowhere.
func pipeConn(r io.Reader, w, h int) *Conn {
	rw := struct {
		io.Reader
		io.Writer
	}{r, io.Discard}
	return &Conn{rw: rw, br: bufio.NewReader(rw), version: 8, w: w, h: h}
}

// wantZRLEError verifies that err is an error that starts with "rfb: " and contains sub.
func wantZRLEError(t *testing.T, err error, sub string) {
	t.Helper()
	wantError(t, err)
	if !strings.Contains(err.Error(), sub) {
		t.Errorf("error %q does not contain %q", err, sub)
	}
}

// wantTileEOF verifies that err reports an end of the stream inside a tile. The error must
// wrap io.ErrUnexpectedEOF and must not wrap io.EOF, which is the clean end of the connection.
func wantTileEOF(t *testing.T, err error) {
	t.Helper()
	wantZRLEError(t, err, "rfb: read a ZRLE tile: unexpected EOF")
	if errors.Is(err, io.EOF) {
		t.Errorf("error %v wraps io.EOF, want io.ErrUnexpectedEOF", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error %v does not wrap io.ErrUnexpectedEOF", err)
	}
}

// fillFailSink is a memSink whose Fill always fails with errSink.
type fillFailSink struct{ *memSink }

// Fill returns errSink without a change.
func (f fillFailSink) Fill(image.Rectangle, [4]byte) error {
	return errSink
}

// TestZRLERaw draws a raw tile of 3 x 2 pixels at (0, 0) of a 4 x 3 frame.
func TestZRLERaw(t *testing.T) {
	px := []zrgb{{1, 2, 3}, {4, 5, 6}, {7, 8, 9}, {10, 11, 12}, {13, 14, 15}, {16, 17, 18}}
	r := image.Rect(0, 0, 3, 2)
	c := updateConn(zrleMsg(r, newZRLEEnc(6).block(zRawTile(px))), 4, 3)
	s := newMemSink(4, 3)
	ev, _, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate {
		t.Errorf("ReadMessage = %v, want EventUpdate", ev)
	}
	m := newMemSink(4, 3)
	paintTile(m, zTile{tr: r, px: px})
	if d := pixelDiff(s.pix, m.pix, 4); d != "" {
		t.Error(d)
	}
	wantCalls := []string{"row 0,0", "row 0,1", "damage (0,0)-(3,2)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	if !slices.Equal(s.damage, []image.Rectangle{r}) {
		t.Errorf("damage %v, want %v", s.damage, []image.Rectangle{r})
	}
	expectEnd(t, c, s)
}

// TestZRLESolid fills a solid tile of 5 x 3 pixels at (1, 1) of an 8 x 6 frame.
// The tile uses one Fill call and no SetRow call.
func TestZRLESolid(t *testing.T) {
	r := image.Rect(1, 1, 6, 4)
	col := zrgb{9, 8, 7}
	c := updateConn(zrleMsg(r, newZRLEEnc(6).block(zSolidTile(col))), 8, 6)
	s := newMemSink(8, 6)
	ev, _, err := c.ReadMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	if ev != EventUpdate {
		t.Errorf("ReadMessage = %v, want EventUpdate", ev)
	}
	m := newMemSink(8, 6)
	paintTile(m, zTile{tr: r, px: slices.Repeat([]zrgb{col}, 15)})
	if d := pixelDiff(s.pix, m.pix, 8); d != "" {
		t.Error(d)
	}
	wantCalls := []string{"fill (1,1)-(6,4)", "damage (1,1)-(6,4)"}
	if !slices.Equal(s.calls, wantCalls) {
		t.Errorf("calls %q, want %q", s.calls, wantCalls)
	}
	if !slices.Equal(s.damage, []image.Rectangle{r}) {
		t.Errorf("damage %v, want %v", s.damage, []image.Rectangle{r})
	}
	expectEnd(t, c, s)
}

// TestZRLEPacked draws a tile of 10 x 7 pixels with palettes of 2, 3, 4, 5, and 16 colours.
// The rows of the tile end inside a byte, so the test verifies the byte alignment of the rows.
func TestZRLEPacked(t *testing.T) {
	for _, n := range []int{2, 3, 4, 5, 16} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(41, uint64(n)))
			pal := randColours(rng, n)
			idx := randIndexes(rng, n, 70)
			for k := range n {
				if !slices.Contains(idx, k) {
					t.Fatalf("the test indexes miss the index %d", k)
				}
			}
			r := image.Rect(0, 0, 10, 7)
			verifyZRLE(t, 10, 7, r, zTile{tr: r, px: paletteOf(pal, idx), data: zPackedTile(pal, idx, 10)})
		})
	}
}

// TestZRLEPlainRLE draws a 64 x 64 tile of plain runs. The runs have the lengths 1, 2, 255,
// 256, 257, and 511, and one run of 100 pixels that crosses a row end. The last run fills the rest.
func TestZRLEPlainRLE(t *testing.T) {
	r := image.Rect(0, 0, 64, 64)
	t.Run("mixed lengths", func(t *testing.T) {
		var runs []zColourRun
		left := 4096
		for i, n := range []int{1, 2, 255, 256, 257, 511, 100} {
			runs = append(runs, zColourRun{c: zrgb{byte(i + 1), byte(2 * i), byte(3*i + 1)}, n: n})
			left -= n
		}
		runs = append(runs, zColourRun{c: zrgb{200, 201, 202}, n: left})
		verifyZRLE(t, 64, 64, r, zTile{tr: r, px: expandColourRuns(runs), data: zPlainRLETile(runs)})
	})
	t.Run("one run of the whole tile", func(t *testing.T) {
		runs := []zColourRun{{c: zrgb{5, 6, 7}, n: 4096}}
		verifyZRLE(t, 64, 64, r, zTile{tr: r, px: expandColourRuns(runs), data: zPlainRLETile(runs)})
	})
}

// TestZRLEPaletteRLE draws a 64 x 64 tile with palette RLE. The palettes have 2 and 127
// colours. The runs start with single pixels and runs of 1, 2, 255, 256, and 257 pixels.
func TestZRLEPaletteRLE(t *testing.T) {
	for _, n := range []int{2, 127} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(31, uint64(n)))
			pal := randColours(rng, n)
			runs := []zIndexRun{
				{i: 0, n: 1},
				{i: 1, n: 1, long: true},
				{i: 0, n: 2},
				{i: n - 1, n: 255},
				{i: 1, n: 256},
				{i: n - 1, n: 257},
			}
			runs = append(runs, randIndexRuns(rng, n, 4096-772)...)
			r := image.Rect(0, 0, 64, 64)
			verifyZRLE(t, 64, 64, r, zTile{tr: r, px: expandIndexRuns(pal, runs), data: zPaletteRLETile(pal, runs)})
		})
	}
}

// zrleTilesStream returns the stream of TestZRLETiles and the frame after each message.
// The first message holds 6 tiles of 130 x 70 pixels at (3, 5). The second holds one tile of
// 10 x 64 pixels at the right edge.
func zrleTilesStream() ([]byte, [][]byte) {
	rng := rand.New(rand.NewPCG(5, 6))
	enc := newZRLEEnc(6)
	m := newMemSink(140, 80)
	var stream []byte
	var frames [][]byte

	big := image.Rect(3, 5, 133, 75)
	kinds := [6][2]int{{0, 0}, {1, 0}, {2, 2}, {2, 16}, {3, 0}, {4, 5}}
	tiles := splitTiles(big)
	if len(tiles) != 6 {
		panic(fmt.Sprintf("the rectangle has %d tiles, want 6", len(tiles)))
	}
	var data []byte
	for i, tr := range tiles {
		tl := makeTile(rng, tr, kinds[i][0], kinds[i][1])
		paintTile(m, tl)
		data = append(data, tl.data...)
	}
	stream = append(stream, zrleMsg(big, enc.block(data))...)
	frames = append(frames, bytes.Clone(m.pix))

	edge := image.Rect(130, 0, 140, 64)
	tl := makeTile(rng, edge, 2, 4)
	paintTile(m, tl)
	stream = append(stream, zrleMsg(edge, enc.block(tl.data))...)
	frames = append(frames, bytes.Clone(m.pix))
	return stream, frames
}

// TestZRLETiles draws the tiles of zrleTilesStream. The tiles use the raw, solid, packed,
// plain RLE, and palette RLE subencodings. Each frame is compared with the model.
func TestZRLETiles(t *testing.T) {
	stream, frames := zrleTilesStream()
	c := updateConn(stream, 140, 80)
	s := newMemSink(140, 80)
	for i := range frames {
		if _, _, err := c.ReadMessage(s); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if d := pixelDiff(s.pix, frames[i], 140); d != "" {
			t.Errorf("message %d: %s", i, d)
		}
	}
	expectEnd(t, c, s)
}

// TestZRLEStream sends 50 ZRLE rectangles of random sizes and subencodings in one stream.
// Each rectangle has the random tiles of its area, and each frame is compared with the model.
func TestZRLEStream(t *testing.T) {
	const w, h = 200, 150
	rng := rand.New(rand.NewPCG(7, 11))
	enc := newZRLEEnc(1)
	m := newMemSink(w, h)
	var stream []byte
	var frames [][]byte
	for range 50 {
		r := randRect(rng, w, h)
		if rng.IntN(10) == 0 {
			x := rng.IntN(w + 1)
			r = image.Rect(x, 0, x, 1+rng.IntN(h))
		}
		var data []byte
		for _, tr := range splitTiles(r) {
			kind := rng.IntN(5)
			n := 2 + rng.IntN(15)
			if kind == 4 {
				n = 2 + rng.IntN(126)
			}
			tl := makeTile(rng, tr, kind, n)
			paintTile(m, tl)
			data = append(data, tl.data...)
		}
		stream = append(stream, zrleMsg(r, enc.block(data))...)
		frames = append(frames, bytes.Clone(m.pix))
	}

	c := updateConn(stream, w, h)
	s := newMemSink(w, h)
	for i := range frames {
		if _, _, err := c.ReadMessage(s); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if d := pixelDiff(s.pix, frames[i], w); d != "" {
			t.Fatalf("message %d: %s", i, d)
		}
	}
	expectEnd(t, c, s)
}

// TestZRLEWindow sends four rectangles of 24 x 455 raw pixels and one solid rectangle in one
// stream. Each rectangle has 8 + 24*455*3 = 32768 decompressed bytes, which is the window of
// compress/flate. The pixels come from a set of 7 colours, so the blocks use back references.
func TestZRLEWindow(t *testing.T) {
	colours := []zrgb{{0, 0, 0}, {255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {255, 255, 0}, {0, 255, 255}, {255, 0, 255}}
	whole := image.Rect(0, 0, 24, 455)
	for _, level := range []int{0, 1, 6, 9, zlib.HuffmanOnly} {
		t.Run(fmt.Sprint(level), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(51, 52))
			enc := newZRLEEnc(level)
			m := newMemSink(24, 455)
			var stream []byte
			var frames [][]byte
			for range 4 {
				var data []byte
				for _, tr := range splitTiles(whole) {
					tl := zTile{tr: tr, px: make([]zrgb, tr.Dx()*tr.Dy())}
					for i := range tl.px {
						tl.px[i] = colours[rng.IntN(len(colours))]
					}
					tl.data = zRawTile(tl.px)
					paintTile(m, tl)
					data = append(data, tl.data...)
				}
				if len(data) != 32768 {
					t.Fatalf("the rectangle has %d decompressed bytes, want 32768", len(data))
				}
				stream = append(stream, zrleMsg(whole, enc.block(data))...)
				frames = append(frames, bytes.Clone(m.pix))
			}
			solid := makeTile(rng, image.Rect(5, 5, 8, 8), 1, 0)
			paintTile(m, solid)
			stream = append(stream, zrleMsg(solid.tr, enc.block(solid.data))...)
			frames = append(frames, bytes.Clone(m.pix))

			c := updateConn(stream, 24, 455)
			s := newMemSink(24, 455)
			for i := range frames {
				if _, _, err := c.ReadMessage(s); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				if d := pixelDiff(s.pix, frames[i], 24); d != "" {
					t.Fatalf("message %d: %s", i, d)
				}
			}
			expectEnd(t, c, s)
		})
	}
}

// TestZRLEUnread verifies the limit of unread compressed bytes after a rectangle.
func TestZRLEUnread(t *testing.T) {
	// The extra bytes end past the 32 KiB window of compress/flate, so some stay unread.
	t.Run("40000 extra bytes at level 0 give an error", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(23, 24))
		data := concat([]byte{0, 1, 2, 3}, randBytes(rng, 40000))
		c := updateConn(zrleMsg(image.Rect(0, 0, 1, 1), newZRLEEnc(0).block(data)), 1, 1)
		_, _, err := c.ReadMessage(newMemSink(1, 1))
		wantZRLEError(t, err, "unread")
	})

	// The tile ends exactly on the 32 KiB window, so a few bytes stay unread. They are accepted.
	t.Run("unread bytes at the window are accepted", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(25, 26))
		data := concat([]byte{0, 1, 2, 3}, randBytes(rng, 32764))
		c := updateConn(zrleMsg(image.Rect(0, 0, 1, 1), newZRLEEnc(-1).block(data)), 1, 1)
		s := newMemSink(1, 1)
		if _, _, err := c.ReadMessage(s); err != nil {
			t.Fatal(err)
		}
		if got := s.pixel(0, 0); got != [4]byte{1, 2, 3, 255} {
			t.Errorf("pixel (0,0) = % x, want 01 02 03 ff", got)
		}
	})

	// A rectangle of 0 x 5 pixels has a block with no tile. The next rectangle decodes right.
	t.Run("empty rectangle with an empty flush block", func(t *testing.T) {
		enc := newZRLEEnc(-1)
		empty := enc.block(nil)
		one := enc.block([]byte{0, 7, 8, 9})
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 0, 5, encZRLE), empty,
			rectHeader(1, 1, 1, 1, encZRLE), one,
		)
		c := updateConn(msg, 4, 6)
		s := newMemSink(4, 6)
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventUpdate {
			t.Errorf("ReadMessage = %v, want EventUpdate", ev)
		}
		if got := s.pixel(1, 1); got != [4]byte{7, 8, 9, 255} {
			t.Errorf("pixel (1,1) = % x, want 07 08 09 ff", got)
		}
		expectEnd(t, c, s)
	})

	// The first block holds a raw tile and 4 extra decompressed bytes, 01 AA BB CC. The Go reader
	// keeps that output inside the stream, so the next rectangle, which has an empty flush block,
	// draws it. This is the known limit of the unread check: output below the window is not counted.
	t.Run("extra output moves to the next rectangle", func(t *testing.T) {
		enc := newZRLEEnc(-1)
		first := enc.block([]byte{0, 1, 2, 3, 1, 0xaa, 0xbb, 0xcc})
		second := enc.block(nil)
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 1, 1, encZRLE), first,
			rectHeader(1, 0, 1, 1, encZRLE), second,
		)
		c := updateConn(msg, 2, 1)
		s := newMemSink(2, 1)
		ev, _, err := c.ReadMessage(s)
		if err != nil {
			t.Fatal(err)
		}
		if ev != EventUpdate {
			t.Errorf("ReadMessage = %v, want EventUpdate", ev)
		}
		if got := s.pixel(0, 0); got != [4]byte{1, 2, 3, 255} {
			t.Errorf("pixel (0,0) = % x, want 01 02 03 ff", got)
		}
		if got := s.pixel(1, 0); got != [4]byte{0xaa, 0xbb, 0xcc, 255} {
			t.Errorf("pixel (1,0) = % x, want aa bb cc ff", got)
		}
		if !slices.Contains(s.calls, "fill (1,0)-(2,1)") {
			t.Errorf("calls %q do not hold the solid fill of the second rectangle", s.calls)
		}
		expectEnd(t, c, s)
	})
}

// TestZRLEErrors sends ZRLE data that the decoder must refuse. Each error starts with "rfb: ".
func TestZRLEErrors(t *testing.T) {
	pal2 := zFlatten([]zrgb{{1, 1, 1}, {2, 2, 2}})
	three := []zrgb{{1, 1, 1}, {2, 2, 2}, {3, 3, 3}}
	cases := []struct {
		name string
		r    image.Rectangle
		data []byte
		want string
	}{
		{"subencoding 17", image.Rect(0, 0, 1, 1), []byte{17, 0, 0, 0}, "subencoding 17 is not supported"},
		{"subencoding 127", image.Rect(0, 0, 1, 1), []byte{127, 0, 0, 0}, "subencoding 127 is not supported"},
		{"subencoding 129", image.Rect(0, 0, 1, 1), []byte{129, 1, 2, 3}, "subencoding 129 is not supported"},
		{
			"plain run one pixel too long", image.Rect(0, 0, 4, 4),
			concat([]byte{128, 1, 2, 3}, zLength(17)), "16 pixels left",
		},
		{
			"palette run one pixel too long", image.Rect(0, 0, 4, 4),
			concat([]byte{130}, pal2, []byte{128}, zLength(17)), "16 pixels left",
		},
		{
			"plain run of 10000 bytes of 255", image.Rect(0, 0, 8, 8),
			concat([]byte{128, 1, 2, 3}, bytes.Repeat([]byte{255}, 10000)), "64 pixels left",
		},
		{
			"packed index 3 of 3 colours", image.Rect(0, 0, 2, 2),
			concat([]byte{3}, zFlatten(three), []byte{0x30, 0x60}), "palette index 3 is outside the palette of 3 colours",
		},
		{
			"palette RLE single index 3 of 2 colours", image.Rect(0, 0, 2, 2),
			concat([]byte{130}, pal2, []byte{3}), "palette index 3 is outside the palette of 2 colours",
		},
		{
			"palette RLE run of index 3 of 2 colours", image.Rect(0, 0, 2, 2),
			concat([]byte{130}, pal2, []byte{131}, zLength(1)), "palette index 3 is outside the palette of 2 colours",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := updateConn(zrleMsg(tc.r, newZRLEEnc(-1).block(tc.data)), 8, 8)
			_, _, err := c.ReadMessage(newMemSink(8, 8))
			wantZRLEError(t, err, tc.want)
		})
	}

	t.Run("plain run one pixel past a 64 x 64 tile", func(t *testing.T) {
		// The run is terminated, so a decoder without the limit writes past the tile.
		data := concat([]byte{128, 1, 2, 3}, zLength(4097))
		c := updateConn(zrleMsg(image.Rect(0, 0, 64, 64), newZRLEEnc(-1).block(data)), 64, 64)
		_, _, err := c.ReadMessage(newMemSink(64, 64))
		wantZRLEError(t, err, "4096 pixels left")
	})

	t.Run("block above 64 MiB waits for no byte", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		// The header declares 67108865 bytes, which is 64 MiB + 1. No block byte follows.
		head := concat(updateHead(1), rectHeader(0, 0, 1, 1, encZRLE), be32(67108865))
		go func() {
			_, _ = pw.Write(head)
		}()
		c := pipeConn(pr, 4, 3)
		done := make(chan error, 1)
		go func() {
			_, _, err := c.ReadMessage(newMemSink(4, 3))
			done <- err
		}()
		select {
		case err := <-done:
			wantZRLEError(t, err, "above the limit")
		case <-time.After(2 * time.Second):
			t.Fatal("ReadMessage waits for the bytes of a block above 64 MiB")
		}
	})

	t.Run("zero-byte first block wraps unexpected EOF", func(t *testing.T) {
		msg := concat(updateHead(1), rectHeader(0, 0, 1, 1, encZRLE), be32(0))
		c := updateConn(msg, 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		wantZRLEError(t, err, "open the ZRLE zlib stream")
		if errors.Is(err, io.EOF) {
			t.Errorf("error %q wraps io.EOF, want io.ErrUnexpectedEOF", err)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("error %q does not wrap io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("block of random bytes that is not zlib", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(61, 62))
		raw := randBytes(rng, 32)
		raw[0] = 0x12 // the compression method is not 8, so the zlib header is invalid
		msg := concat(updateHead(1), rectHeader(0, 0, 1, 1, encZRLE), be32(32), raw)
		c := updateConn(msg, 4, 3)
		_, _, err := c.ReadMessage(newMemSink(4, 3))
		wantZRLEError(t, err, "open the ZRLE zlib stream")
	})

	t.Run("truncated block", func(t *testing.T) {
		px := []zrgb{{1, 2, 3}, {4, 5, 6}, {7, 8, 9}, {10, 11, 12}}
		blk := newZRLEEnc(-1).block(zRawTile(px))[4:]
		for n := range len(blk) {
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				msg := concat(updateHead(1), rectHeader(0, 0, 2, 2, encZRLE), be32(uint32(len(blk))), blk[:n])
				c := updateConn(msg, 2, 2)
				_, _, err := c.ReadMessage(newMemSink(2, 2))
				wantZRLEError(t, err, "")
			})
		}
	})

	t.Run("writer closed before the tile is full", func(t *testing.T) {
		// The stream holds 3 pixel bytes, but the 2 x 2 raw tile needs 12.
		enc := newZRLEEnc(-1)
		block := enc.finish([]byte{0, 1, 2, 3})
		c := updateConn(zrleMsg(image.Rect(0, 0, 2, 2), block), 2, 2)
		_, _, err := c.ReadMessage(newMemSink(2, 2))
		wantTileEOF(t, err)
	})

	t.Run("writer closed before the first tile byte", func(t *testing.T) {
		block := newZRLEEnc(-1).finish(nil)
		c := updateConn(zrleMsg(image.Rect(0, 0, 1, 1), block), 1, 1)
		_, _, err := c.ReadMessage(newMemSink(1, 1))
		wantTileEOF(t, err)
	})

	t.Run("stream closed, then one more rectangle", func(t *testing.T) {
		first := newZRLEEnc(-1).finish([]byte{0, 1, 2, 3})
		second := newZRLEEnc(-1).block([]byte{0, 4, 5, 6})
		msg := concat(
			updateHead(2),
			rectHeader(0, 0, 1, 1, encZRLE), first,
			rectHeader(1, 0, 1, 1, encZRLE), second,
		)
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		_, _, err := c.ReadMessage(s)
		wantTileEOF(t, err)
		if got := s.pixel(0, 0); got != [4]byte{1, 2, 3, 255} {
			t.Errorf("pixel (0,0) = % x, want 01 02 03 ff before the error", got)
		}
	})

	t.Run("rectangle outside the frame", func(t *testing.T) {
		// Only the header follows. The error must come before any block byte is read.
		msg := concat(updateHead(1), rectHeader(3, 0, 2, 2, encZRLE))
		c := updateConn(msg, 4, 3)
		s := newMemSink(4, 3)
		_, _, err := c.ReadMessage(s)
		wantZRLEError(t, err, "outside the frame")
		if len(s.calls) != 0 {
			t.Errorf("the sink got calls %q, want none", s.calls)
		}
	})
}

// TestZRLEBufferShrinksAfterLargeBlock verifies that a transient ZRLE block
// larger than keepBufCap is released once decoded and does not break later blocks.
func TestZRLEBufferShrinksAfterLargeBlock(t *testing.T) {
	// A 1024 x 512 rectangle of raw tiles is 1024*512*3 = 1.5 MiB uncompressed;
	// stored zlib blocks (level 0) keep the compressed block above keepBufCap (1 MiB).
	enc := newZRLEEnc(0)
	rect := image.Rect(0, 0, 1024, 512)
	tiles := splitTiles(rect)
	var bigTiles []byte
	for _, tr := range tiles {
		raw := make([]byte, 1+tr.Dx()*tr.Dy()*3)
		raw[0] = zrleRaw
		raw[1], raw[2], raw[3] = 0x11, 0x22, 0x33
		bigTiles = append(bigTiles, raw...)
	}
	bigBlock := enc.block(bigTiles)
	if len(bigBlock)-4 <= keepBufCap {
		t.Fatalf("test block is %d bytes, want > %d", len(bigBlock)-4, keepBufCap)
	}
	smallBlock := enc.block(zSolidTile(zrgb{0xaa, 0xbb, 0xcc}))

	msg := concat(
		zrleMsg(rect, bigBlock),
		zrleMsg(image.Rect(0, 0, 2, 2), smallBlock),
	)
	c := updateConn(msg, 1024, 512)
	s := newMemSink(1024, 512)

	if _, _, err := c.ReadMessage(s); err != nil {
		t.Fatalf("first ReadMessage: %v", err)
	}
	if cap(c.z.buf) > keepBufCap {
		t.Errorf("cap(c.z.buf) = %d after large block, want <= %d", cap(c.z.buf), keepBufCap)
	}
	if got := s.pixel(0, 0); got != [4]byte{0x11, 0x22, 0x33, 255} {
		t.Errorf("pixel (0,0) = % x, want 11 22 33 ff", got)
	}

	if _, _, err := c.ReadMessage(s); err != nil {
		t.Fatalf("second ReadMessage: %v", err)
	}
	if got := s.pixel(0, 0); got != [4]byte{0xaa, 0xbb, 0xcc, 255} {
		t.Errorf("pixel (0,0) after second block = % x, want aa bb cc ff", got)
	}
	expectEnd(t, c, s)
}

// TestZRLESinkError verifies that an error of the sink is wrapped with "rfb: draw: ".
func TestZRLESinkError(t *testing.T) {
	cases := []struct {
		name string
		msg  []byte
		sink Sink
	}{
		{
			"raw row", zrleMsg(image.Rect(0, 0, 1, 1), newZRLEEnc(-1).block(zRawTile([]zrgb{{1, 2, 3}}))),
			failSink{newMemSink(4, 3), "row"},
		},
		{
			"packed row", zrleMsg(image.Rect(0, 0, 2, 1), newZRLEEnc(-1).block(
				zPackedTile([]zrgb{{1, 2, 3}, {4, 5, 6}}, []int{0, 1}, 2),
			)),
			failSink{newMemSink(4, 3), "row"},
		},
		{
			"solid fill", zrleMsg(image.Rect(0, 0, 2, 2), newZRLEEnc(-1).block(zSolidTile(zrgb{1, 2, 3}))),
			fillFailSink{newMemSink(4, 3)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := updateConn(tc.msg, 4, 3)
			_, _, err := c.ReadMessage(tc.sink)
			wantZRLEError(t, err, "rfb: draw: ")
			if !errors.Is(err, errSink) {
				t.Errorf("error %v does not wrap the sink error", err)
			}
		})
	}
}

// TestZRLETruncated cuts the stream of TestZRLETiles at every 7th byte. Each cut must give an
// error, and no cut may panic.
func TestZRLETruncated(t *testing.T) {
	stream, _ := zrleTilesStream()
	for k := 0; k < len(stream); k += 7 {
		c := updateConn(stream[:k], 140, 80)
		s := newMemSink(140, 80)
		var err error
		for range 3 {
			if _, _, err = c.ReadMessage(s); err != nil {
				break
			}
		}
		if err == nil {
			t.Errorf("cut at %d bytes: no error", k)
			continue
		}
		if !strings.HasPrefix(err.Error(), "rfb: ") {
			t.Errorf("cut at %d bytes: error %q does not start with %q", k, err, "rfb: ")
		}
		if errors.Is(err, io.EOF) && strings.Contains(err.Error(), "ZRLE") {
			t.Errorf("cut at %d bytes: the ZRLE error %q wraps io.EOF", k, err)
		}
	}
}
