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
	"compress/zlib"
	"fmt"
	"image"
	"io"
)

const (
	// maxBlock is the largest ZRLE block, in bytes.
	maxBlock = 64 << 20
	// keepBufCap is the largest retained ZRLE input buffer capacity across rectangles.
	keepBufCap = 1 << 20
	// maxUnread is the largest number of compressed bytes that may stay unread after a rectangle.
	maxUnread = 1024
	// tileSide is the width and the height of a full ZRLE tile, in pixels.
	tileSide = 64
	// maxPalette is the largest palette of a ZRLE tile.
	maxPalette = 127
)

// Subencodings of a ZRLE tile. The subencodings 2 to 16 hold a packed palette. The
// subencodings 130 to 255 hold a palette RLE, and its palette has the size of the
// subencoding minus 128.
const (
	zrleRaw        = 0
	zrleSolid      = 1
	zrlePackedMax  = 16
	zrlePlainRLE   = 128
	zrlePaletteRLE = 130
)

// zsource is the compressed input of the ZRLE zlib reader. It holds the bytes that the
// reader has not read yet. It implements io.ByteReader, so compress/flate reads no byte ahead.
type zsource struct{ b []byte }

// Read copies unread bytes to p. It returns io.EOF when no byte is unread.
func (z *zsource) Read(p []byte) (int, error) {
	if len(z.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, z.b)
	z.b = z.b[n:]
	return n, nil
}

// ReadByte returns the next unread byte. It returns io.EOF when no byte is unread.
func (z *zsource) ReadByte() (byte, error) {
	if len(z.b) == 0 {
		return 0, io.EOF
	}
	b := z.b[0]
	z.b = z.b[1:]
	return b, nil
}

// zrle is the ZRLE state of a connection. Only ReadMessage uses it.
type zrle struct {
	src  zsource                       // compressed bytes that the zlib reader has not read
	br   *bufio.Reader                 // reads the zlib reader of the connection; nil before the first tile
	buf  []byte                        // backing array of src.b
	tile [tileSide * tileSide * 4]byte // one tile of R, G, B, and A
}

// readZRLE reads the ZRLE rectangle r and draws it on s.
func (c *Conn) readZRLE(s Sink, r image.Rectangle) error {
	if err := c.appendZRLEBlock(); err != nil {
		return err
	}
	if !r.Empty() {
		if err := c.readZRLETiles(s, r); err != nil {
			return err
		}
	}
	if n := len(c.z.src.b); n > maxUnread {
		return fmt.Errorf("rfb: %d unread ZRLE bytes after a rectangle, above the limit of %d bytes", n, maxUnread)
	}
	c.shrinkZRLEBuf()
	return nil
}

// shrinkZRLEBuf releases a large ZRLE backing buffer after a rectangle finishes,
// copying any unread tail bytes into a small slice so a transient multi-megabyte
// block is not retained across subsequent frames.
func (c *Conn) shrinkZRLEBuf() {
	if cap(c.z.buf) <= keepBufCap {
		return
	}
	if len(c.z.src.b) == 0 {
		c.z.buf = nil
		c.z.src.b = nil
		return
	}
	small := make([]byte, len(c.z.src.b))
	copy(small, c.z.src.b)
	c.z.buf = small
	c.z.src.b = small
}

// appendZRLEBlock reads the length and the bytes of one ZRLE block, and appends them to the
// unread bytes of the last block. A block can leave 4 to 6 unread bytes when its output ends
// exactly on the 32 KiB window of compress/flate. Dropping those bytes breaks the next block.
func (c *Conn) appendZRLEBlock() error {
	n, err := readU32(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the length of a ZRLE block: %w", unexpectedEOF(err))
	}
	if n > maxBlock {
		return fmt.Errorf("rfb: the ZRLE block has %d bytes, above the limit of %d bytes", n, maxBlock)
	}
	left := len(c.z.src.b)
	need := left + int(n)
	buf := c.z.buf
	if cap(buf) < need || (cap(buf) > keepBufCap && need <= keepBufCap) {
		buf = make([]byte, need)
	} else {
		buf = buf[:need]
	}
	copy(buf, c.z.src.b) // copy moves the unread bytes correctly when the arrays overlap
	if _, err := io.ReadFull(c.br, buf[left:]); err != nil {
		return fmt.Errorf("rfb: read a ZRLE block: %w", unexpectedEOF(err))
	}
	c.z.buf = buf
	c.z.src.b = buf
	return nil
}

// readZRLETiles draws the tiles of r. The tiles go from left to right and from top to bottom.
// The first call creates the zlib reader and a bufio.Reader above it. Both live for the whole
// connection. The bufio.Reader calls the zlib reader only when it is empty, so it never reads
// past the end of the source.
func (c *Conn) readZRLETiles(s Sink, r image.Rectangle) error {
	if c.z.br == nil {
		zr, err := zlib.NewReader(&c.z.src)
		if err != nil {
			return fmt.Errorf("rfb: open the ZRLE zlib stream: %w", unexpectedEOF(err))
		}
		c.z.br = bufio.NewReader(zr)
	}
	for ty := r.Min.Y; ty < r.Max.Y; ty += tileSide {
		for tx := r.Min.X; tx < r.Max.X; tx += tileSide {
			tile := image.Rect(tx, ty, min(tx+tileSide, r.Max.X), min(ty+tileSide, r.Max.Y))
			if err := c.readZRLETile(s, tile); err != nil {
				return err
			}
		}
	}
	return nil
}

// readZRLETile reads the subencoding and the data of the tile tr, and draws the tile.
func (c *Conn) readZRLETile(s Sink, tr image.Rectangle) error {
	sub, err := c.readZByte()
	if err != nil {
		return err
	}
	switch t := int(sub); {
	case t == zrleRaw:
		return c.readZRLERaw(s, tr)
	case t == zrleSolid:
		return c.readZRLESolid(s, tr)
	case t >= 2 && t <= zrlePackedMax:
		return c.readZRLEPacked(s, tr, t)
	case t == zrlePlainRLE:
		return c.readZRLEPlainRLE(s, tr)
	case t >= zrlePaletteRLE:
		return c.readZRLEPaletteRLE(s, tr, t-zrlePlainRLE)
	}
	return fmt.Errorf("rfb: the ZRLE subencoding %d is not supported", sub)
}

// readZRLERaw reads the pixels of a raw tile. Each pixel has 3 bytes in the stream.
func (c *Conn) readZRLERaw(s Sink, tr image.Rectangle) error {
	n := tr.Dx() * tr.Dy()
	if err := c.readZ(c.z.tile[:3*n]); err != nil {
		return err
	}
	// The pixels expand from the last one to the first. Each pixel is read before its four
	// bytes are written, and the write of a pixel never reaches the bytes of an earlier pixel.
	for p := n - 1; p >= 0; p-- {
		rgb := [3]byte(c.z.tile[3*p : 3*p+3])
		c.putPixel(p, [4]byte{rgb[0], rgb[1], rgb[2], 255})
	}
	return c.drawTile(s, tr)
}

// readZRLESolid reads the colour of a solid tile and fills the tile with one Fill call.
func (c *Conn) readZRLESolid(s Sink, tr image.Rectangle) error {
	col, err := c.readCPixel()
	if err != nil {
		return err
	}
	if err := s.Fill(tr, col); err != nil {
		return fmt.Errorf("rfb: draw: %w", err)
	}
	return nil
}

// readZRLEPacked reads a tile with a palette of n colours and packed indexes. Each row starts
// at a new byte. The high bits of a byte come first.
func (c *Conn) readZRLEPacked(s Sink, tr image.Rectangle, n int) error {
	var pal [maxPalette][4]byte
	if err := c.readPalette(&pal, n); err != nil {
		return err
	}
	bits := packedBits(n)
	per := 8 / bits // the number of indexes in one byte
	tw, th := tr.Dx(), tr.Dy()
	var rowBuf [tileSide / 2]byte // max packed row: 64 pixels * 4 bits / 8 = 32 bytes
	row := rowBuf[:(tw*bits+7)/8]
	for y := range th {
		if err := c.readZ(row); err != nil {
			return err
		}
		for x := range tw {
			idx := int(row[x/per]>>(8-bits*(x%per+1))) & (1<<bits - 1)
			if idx >= n {
				return fmt.Errorf("rfb: the ZRLE palette index %d is outside the palette of %d colours", idx, n)
			}
			c.putPixel(y*tw+x, pal[idx])
		}
	}
	return c.drawTile(s, tr)
}

// packedBits returns the number of bits of one index in a packed palette of n colours.
func packedBits(n int) int {
	switch {
	case n <= 2:
		return 1
	case n <= 4:
		return 2
	}
	return 4
}

// readZRLEPlainRLE reads runs of one colour each, until the tile is full.
func (c *Conn) readZRLEPlainRLE(s Sink, tr image.Rectangle) error {
	total := tr.Dx() * tr.Dy()
	for pos := 0; pos < total; {
		col, err := c.readCPixel()
		if err != nil {
			return err
		}
		length, err := c.readRunLength(total - pos)
		if err != nil {
			return err
		}
		c.putRun(pos, length, col)
		pos += length
	}
	return c.drawTile(s, tr)
}

// readZRLEPaletteRLE reads a tile with a palette of n colours and runs of palette indexes.
// A byte below 128 is one pixel of that index. A byte from 128 starts a run of the index
// b-128, and the length of the run follows.
func (c *Conn) readZRLEPaletteRLE(s Sink, tr image.Rectangle, n int) error {
	var pal [maxPalette][4]byte
	if err := c.readPalette(&pal, n); err != nil {
		return err
	}
	total := tr.Dx() * tr.Dy()
	for pos := 0; pos < total; {
		b, err := c.readZByte()
		if err != nil {
			return err
		}
		idx, run := int(b), false
		if b >= 128 {
			idx, run = int(b)-128, true
		}
		if idx >= n {
			return fmt.Errorf("rfb: the ZRLE palette index %d is outside the palette of %d colours", idx, n)
		}
		length := 1
		if run {
			if length, err = c.readRunLength(total - pos); err != nil {
				return err
			}
		}
		c.putRun(pos, length, pal[idx])
		pos += length
	}
	return c.drawTile(s, tr)
}

// readPalette reads n colours into pal. Each colour has 3 bytes in the stream, and its alpha is 255.
// The tile holds the bytes until the colours are copied, so it runs before any pixel is written.
func (c *Conn) readPalette(pal *[maxPalette][4]byte, n int) error {
	raw := c.z.tile[:3*n]
	if err := c.readZ(raw); err != nil {
		return err
	}
	for i := range n {
		pal[i] = [4]byte{raw[3*i], raw[3*i+1], raw[3*i+2], 255}
	}
	return nil
}

// readRunLength reads the length of a run and returns it. The length is 1 plus the sum of the
// bytes that follow, and a byte of 255 means that more bytes follow. The length is validated
// after each byte, so an endless run of 255 bytes stops at once.
func (c *Conn) readRunLength(left int) (int, error) {
	n := 1
	for {
		b, err := c.readZByte()
		if err != nil {
			return 0, err
		}
		n += int(b)
		if n > left {
			return 0, fmt.Errorf("rfb: a ZRLE run is longer than the %d pixels left in the tile", left)
		}
		if b != 255 {
			return n, nil
		}
	}
}

// readCPixel reads one CPIXEL, which has 3 bytes. It returns the colour with alpha 255.
func (c *Conn) readCPixel() ([4]byte, error) {
	var b [3]byte
	if err := c.readZ(b[:]); err != nil {
		return [4]byte{}, err
	}
	return [4]byte{b[0], b[1], b[2], 255}, nil
}

// readZByte reads one byte of the zlib stream through the bufio.Reader.
func (c *Conn) readZByte() (byte, error) {
	b, err := c.z.br.ReadByte()
	if err != nil {
		return 0, tileReadError(err)
	}
	return b, nil
}

// readZ fills p with the next bytes of the zlib stream through the bufio.Reader. An error names
// the tile read that failed.
func (c *Conn) readZ(p []byte) error {
	if _, err := io.ReadFull(c.z.br, p); err != nil {
		return tileReadError(err)
	}
	return nil
}

// tileReadError wraps an error of a tile read. The end of the stream inside a tile is
// io.ErrUnexpectedEOF, so the caller never sees a clean io.EOF there.
func tileReadError(err error) error {
	return fmt.Errorf("rfb: read a ZRLE tile: %w", unexpectedEOF(err))
}

// unexpectedEOF returns io.ErrUnexpectedEOF for io.EOF, and err for any other error. An end of
// the stream inside a ZRLE rectangle is never a clean end of the connection.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// putPixel stores the colour col at pixel i of the tile. The pixels run row after row.
func (c *Conn) putPixel(i int, col [4]byte) {
	copy(c.z.tile[4*i:4*i+4], col[:])
}

// putRun stores the colour col at the length pixels that start at pixel pos of the tile.
func (c *Conn) putRun(pos, length int, col [4]byte) {
	for i := pos; i < pos+length; i++ {
		c.putPixel(i, col)
	}
}

// drawTile sends the rows of the tile to the sink. Each row has tr.Dx() pixels of 4 bytes.
func (c *Conn) drawTile(s Sink, tr image.Rectangle) error {
	stride := tr.Dx() * 4
	for i := range tr.Dy() {
		if err := s.SetRow(tr.Min.X, tr.Min.Y+i, c.z.tile[i*stride:(i+1)*stride]); err != nil {
			return fmt.Errorf("rfb: draw: %w", err)
		}
	}
	return nil
}
