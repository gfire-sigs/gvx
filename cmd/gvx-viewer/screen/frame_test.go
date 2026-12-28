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

package screen

import (
	"bytes"
	"fmt"
	"image"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// newClean returns a w x h frame with its initial damage removed.
func newClean(t *testing.T, w, h int) *Frame {
	t.Helper()
	f, err := NewFrame(w, h)
	if err != nil {
		t.Fatalf("NewFrame(%d, %d): %v", w, h, err)
	}
	f.TakeDamage()
	return f
}

// wantScreenError fails the test unless err is non-nil and starts with "screen: ".
func wantScreenError(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: got nil error, want an error", what)
	}
	if !strings.HasPrefix(err.Error(), "screen: ") {
		t.Errorf("%s: error %q does not start with \"screen: \"", what, err.Error())
	}
}

// wantBlackFrame fails the test unless f is w x h, black with alpha 255,
// and its only damage is its bounds.
func wantBlackFrame(t *testing.T, f *Frame, w, h int) {
	t.Helper()
	if got, want := f.Bounds(), image.Rect(0, 0, w, h); got != want {
		t.Fatalf("bounds = %v, want %v", got, want)
	}
	if want := bytes.Repeat([]byte{0, 0, 0, 255}, w*h); !bytes.Equal(f.pix, want) {
		t.Errorf("pixels are not black with alpha 255")
	}
	if want := []image.Rectangle{f.Bounds()}; !slices.Equal(f.damage, want) {
		t.Errorf("damage = %v, want %v", f.damage, want)
	}
}

// copyModel returns the pixels of a frame of width w after the copy of the
// rectangle at src to dst. It reads the whole source before it writes.
func copyModel(pix []byte, w int, dst image.Rectangle, src image.Point) []byte {
	rowLen := dst.Dx() * 4
	tmp := make([]byte, 0, rowLen*dst.Dy())
	for j := 0; j < dst.Dy(); j++ {
		s := ((src.Y+j)*w + src.X) * 4
		tmp = append(tmp, pix[s:s+rowLen]...)
	}
	out := slices.Clone(pix)
	for j := 0; j < dst.Dy(); j++ {
		d := ((dst.Min.Y+j)*w + dst.Min.X) * 4
		copy(out[d:d+rowLen], tmp[j*rowLen:(j+1)*rowLen])
	}
	return out
}

// fillModel returns a copy of pix in which every pixel of r is c.
func fillModel(pix []byte, w int, r image.Rectangle, c [4]byte) []byte {
	out := slices.Clone(pix)
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			i := (y*w + x) * 4
			copy(out[i:i+4], c[:])
		}
	}
	return out
}

// sameRects reports whether a and b hold the same rectangles in any order.
func sameRects(a, b []image.Rectangle) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, r := range a {
		found := false
		for j, s := range b {
			if !used[j] && r == s {
				used[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// markSeparate marks n one pixel rectangles in row 0, with one free pixel
// between each pair, and returns them.
func markSeparate(f *Frame, n int) []image.Rectangle {
	rs := make([]image.Rectangle, n)
	for k := range n {
		rs[k] = image.Rect(2*k, 0, 2*k+1, 1)
		f.MarkDamage(rs[k])
	}
	return rs
}

func TestFrameNew(t *testing.T) {
	for _, s := range [][2]int{{1, 1}, {8192, 1}, {1, 8192}} {
		f, err := NewFrame(s[0], s[1])
		if err != nil {
			t.Fatalf("NewFrame(%d, %d): %v", s[0], s[1], err)
		}
		if got, want := f.Bounds(), image.Rect(0, 0, s[0], s[1]); got != want {
			t.Errorf("NewFrame(%d, %d) bounds = %v, want %v", s[0], s[1], got, want)
		}
	}
	for _, s := range [][2]int{{0, 1}, {1, 0}, {-1, 5}, {8193, 1}, {1, 8193}} {
		f, err := NewFrame(s[0], s[1])
		if f != nil {
			t.Errorf("NewFrame(%d, %d) returned a frame, want nil", s[0], s[1])
		}
		wantScreenError(t, fmt.Sprintf("NewFrame(%d, %d)", s[0], s[1]), err)
	}
	f, err := NewFrame(3, 2)
	if err != nil {
		t.Fatalf("NewFrame(3, 2): %v", err)
	}
	wantBlackFrame(t, f, 3, 2)
}

func TestFrameSetRow(t *testing.T) {
	f := newClean(t, 4, 3)
	before := slices.Clone(f.pix)
	row := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := f.SetRow(1, 1, row); err != nil {
		t.Fatalf("SetRow(1, 1, 8 bytes): %v", err)
	}
	// Pixel (1, 1) starts at byte (1*4+1)*4 = 20. Only bytes 20 to 27 change.
	want := slices.Clone(before)
	copy(want[20:28], row)
	if !bytes.Equal(f.pix, want) {
		t.Errorf("SetRow(1, 1) pixels = %v, want %v", f.pix, want)
	}

	cases := []struct {
		name string
		x, y int
		rgba []byte
	}{
		{"length not a multiple of 4", 0, 0, []byte{1, 2, 3}},
		{"x -1", -1, 0, make([]byte, 4)},
		{"y -1", 0, -1, make([]byte, 4)},
		{"y equal to h", 0, 3, make([]byte, 4)},
		{"x equal to w with one pixel", 4, 0, make([]byte, 4)},
		{"x w+1 with zero pixels", 5, 0, nil},
		{"one pixel too long", 1, 0, make([]byte, 16)},
	}
	for _, c := range cases {
		snap := slices.Clone(f.pix)
		wantScreenError(t, c.name, f.SetRow(c.x, c.y, c.rgba))
		if !bytes.Equal(f.pix, snap) {
			t.Errorf("%s: pixels changed", c.name)
		}
	}

	// A row with no bytes at x = w is valid and changes nothing.
	snap := slices.Clone(f.pix)
	if err := f.SetRow(4, 0, nil); err != nil {
		t.Errorf("SetRow(4, 0, no bytes): %v, want nil", err)
	}
	if !bytes.Equal(f.pix, snap) {
		t.Errorf("SetRow(4, 0, no bytes) changed the pixels")
	}
}

func TestFrameFill(t *testing.T) {
	c := [4]byte{9, 8, 7, 6}
	for _, r := range []image.Rectangle{
		image.Rect(1, 1, 3, 3), // inside, away from the edges
		image.Rect(2, 0, 3, 3), // one pixel wide
		image.Rect(0, 2, 4, 3), // one pixel high
	} {
		f := newClean(t, 4, 3)
		before := slices.Clone(f.pix)
		if err := f.Fill(r, c); err != nil {
			t.Fatalf("Fill(%v): %v", r, err)
		}
		if want := fillModel(before, 4, r, c); !bytes.Equal(f.pix, want) {
			t.Errorf("Fill(%v) pixels = %v, want %v", r, f.pix, want)
		}
	}

	// Pixel (1, 1) starts at byte 20. Pixel (0, 1) starts at byte 16 and keeps its color.
	f := newClean(t, 4, 3)
	if err := f.Fill(image.Rect(1, 1, 3, 3), c); err != nil {
		t.Fatalf("Fill(1, 1, 3, 3): %v", err)
	}
	if !bytes.Equal(f.pix[20:24], c[:]) {
		t.Errorf("pixel (1, 1) = %v, want %v", f.pix[20:24], c[:])
	}
	if want := []byte{0, 0, 0, 255}; !bytes.Equal(f.pix[16:20], want) {
		t.Errorf("pixel (0, 1) = %v, want %v", f.pix[16:20], want)
	}

	for _, r := range []image.Rectangle{
		image.Rect(-1, 0, 2, 2), // left side
		image.Rect(0, -1, 2, 2), // top side
		image.Rect(3, 0, 5, 2),  // right side
		image.Rect(0, 2, 2, 4),  // bottom side
	} {
		f := newClean(t, 4, 3)
		snap := slices.Clone(f.pix)
		wantScreenError(t, fmt.Sprintf("Fill(%v)", r), f.Fill(r, c))
		if !bytes.Equal(f.pix, snap) {
			t.Errorf("Fill(%v) changed the pixels", r)
		}
	}

	f = newClean(t, 4, 3)
	snap := slices.Clone(f.pix)
	for _, r := range []image.Rectangle{
		image.Rect(2, 2, 2, 3),
		{Min: image.Pt(5, 5), Max: image.Pt(2, 2)},
	} {
		if err := f.Fill(r, c); err != nil {
			t.Errorf("Fill(%v) of an empty rectangle: %v, want nil", r, err)
		}
	}
	if !bytes.Equal(f.pix, snap) {
		t.Errorf("Fill of an empty rectangle changed the pixels")
	}
}

// copyDirections counts the directions of the random copies.
type copyDirections struct {
	up, down, left, right, overlap, overlapUp, overlapDown int
}

// add counts a copy from src to dst.
func (c *copyDirections) add(dst image.Rectangle, src image.Point) {
	srcRect := image.Rectangle{Min: src, Max: src.Add(dst.Size())}
	overlapping := dst.Overlaps(srcRect)

	// Up means the target starts above the source.
	switch {
	case dst.Min.Y < src.Y:
		c.up++
		if overlapping {
			c.overlapUp++
		}
	case dst.Min.Y > src.Y:
		c.down++
		if overlapping {
			c.overlapDown++
		}
	}
	switch {
	case dst.Min.X < src.X:
		c.left++
	case dst.Min.X > src.X:
		c.right++
	}
	if overlapping {
		c.overlap++
	}
}

// verify reports an error for each direction that no copy had.
func (c *copyDirections) verify(t *testing.T) {
	t.Helper()
	counts := []struct {
		name string
		n    int
	}{
		{"up", c.up},
		{"down", c.down},
		{"left", c.left},
		{"right", c.right},
		{"overlapping", c.overlap},
		{"overlapping up", c.overlapUp},
		{"overlapping down", c.overlapDown},
	}
	for _, d := range counts {
		if d.n == 0 {
			t.Errorf("no random copy was %s", d.name)
		}
	}
}

func TestFrameCopy(t *testing.T) {
	const w, h = 37, 23
	f := newClean(t, w, h)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range f.pix {
		f.pix[i] = byte(rng.IntN(256))
	}
	model := slices.Clone(f.pix)

	var seen copyDirections
	for n := range 2000 {
		dw, dh := 1+rng.IntN(w), 1+rng.IntN(h)
		dst := image.Rect(0, 0, dw, dh).Add(image.Pt(rng.IntN(w-dw+1), rng.IntN(h-dh+1)))
		src := image.Pt(rng.IntN(w-dw+1), rng.IntN(h-dh+1))
		seen.add(dst, src)

		model = copyModel(model, w, dst, src)
		if err := f.Copy(dst, src); err != nil {
			t.Fatalf("copy %d: Copy(%v, %v): %v", n, dst, src, err)
		}
		if !bytes.Equal(f.pix, model) {
			t.Fatalf("copy %d: Copy(%v, %v) differs from the model", n, dst, src)
		}
	}
	seen.verify(t)

	bad := []struct {
		name string
		dst  image.Rectangle
		src  image.Point
	}{
		{"dst left of the frame", image.Rect(-1, 0, 2, 2), image.Pt(0, 0)},
		{"dst right of the frame", image.Rect(36, 0, 38, 2), image.Pt(0, 0)},
		{"dst below the frame", image.Rect(0, 22, 2, 24), image.Pt(0, 0)},
		{"src x -1", image.Rect(0, 0, 5, 5), image.Pt(-1, 0)},
		{"src y -1", image.Rect(0, 0, 5, 5), image.Pt(0, -1)},
		{"src one too far right", image.Rect(0, 0, 5, 5), image.Pt(w-5+1, 0)},
		{"src one too far down", image.Rect(0, 0, 5, 5), image.Pt(0, h-5+1)},
		{"src x MaxInt", image.Rect(0, 0, 5, 5), image.Pt(math.MaxInt, 0)},
		{"src y MaxInt", image.Rect(0, 0, 5, 5), image.Pt(0, math.MaxInt)},
		{"src x MinInt", image.Rect(0, 0, 5, 5), image.Pt(math.MinInt, 0)},
	}
	for _, c := range bad {
		snap := slices.Clone(f.pix)
		wantScreenError(t, c.name, f.Copy(c.dst, c.src))
		if !bytes.Equal(f.pix, snap) {
			t.Errorf("%s: pixels changed", c.name)
		}
	}

	// An empty target does nothing, even when the source is far outside.
	snap := slices.Clone(f.pix)
	if err := f.Copy(image.Rect(3, 3, 3, 5), image.Pt(-100, 100)); err != nil {
		t.Errorf("Copy into an empty target: %v, want nil", err)
	}
	if !bytes.Equal(f.pix, snap) {
		t.Errorf("Copy into an empty target changed the pixels")
	}
}

func TestFrameRead(t *testing.T) {
	f := newClean(t, 4, 3)
	for i := range f.pix {
		f.pix[i] = byte(i)
	}
	// Columns 1 and 2 of rows 1 and 2: bytes 20 to 27 and 36 to 43.
	want := slices.Concat(f.pix[20:28], f.pix[36:44])
	got := f.Read(image.Rect(1, 1, 3, 3))
	if !bytes.Equal(got, want) {
		t.Errorf("Read(1, 1, 3, 3) = %v, want %v", got, want)
	}

	// The result is a copy. A change to it does not reach the frame.
	got[0] ^= 0xff
	if again := f.Read(image.Rect(1, 1, 3, 3)); !bytes.Equal(again, want) {
		t.Errorf("Read after a change = %v, want %v", again, want)
	}

	for _, r := range []image.Rectangle{
		image.Rect(-1, 0, 2, 2),
		image.Rect(0, 0, 5, 1),
		image.Rect(0, 2, 1, 4),
	} {
		if got := f.Read(r); got != nil {
			t.Errorf("Read(%v) = %v, want nil", r, got)
		}
	}
	for _, r := range []image.Rectangle{
		image.Rect(1, 1, 1, 3),
		{Min: image.Pt(3, 3), Max: image.Pt(1, 1)},
	} {
		if got := f.Read(r); got != nil {
			t.Errorf("Read(%v) of an empty rectangle = %v, want nil", r, got)
		}
	}
}

func TestFrameResize(t *testing.T) {
	f := newClean(t, 2, 2)
	if err := f.Fill(f.Bounds(), [4]byte{1, 2, 3, 4}); err != nil {
		t.Fatalf("Fill: %v", err)
	}

	// Grow. The old pixels are gone, and the damage is the new bounds.
	if err := f.Resize(4, 3); err != nil {
		t.Fatalf("Resize(4, 3): %v", err)
	}
	wantBlackFrame(t, f, 4, 3)

	// Shrink, with damage that existed before the resize.
	f.MarkDamage(image.Rect(0, 0, 1, 1))
	if err := f.Resize(1, 2); err != nil {
		t.Fatalf("Resize(1, 2): %v", err)
	}
	wantBlackFrame(t, f, 1, 2)

	// The same size clears the pixels.
	if err := f.Fill(f.Bounds(), [4]byte{5, 6, 7, 8}); err != nil {
		t.Fatalf("Fill: %v", err)
	}
	if err := f.Resize(1, 2); err != nil {
		t.Fatalf("Resize(1, 2) to the same size: %v", err)
	}
	wantBlackFrame(t, f, 1, 2)

	// A bad size changes the bounds, the pixels, and the damage of nothing.
	if err := f.Fill(f.Bounds(), [4]byte{5, 6, 7, 8}); err != nil {
		t.Fatalf("Fill: %v", err)
	}
	f.MarkDamage(image.Rect(0, 0, 1, 1))
	pix := slices.Clone(f.pix)
	damage := slices.Clone(f.damage)
	for _, s := range [][2]int{{0, 3}, {-1, 5}, {5, 0}, {3, 8193}, {8193, 3}} {
		wantScreenError(t, fmt.Sprintf("Resize(%d, %d)", s[0], s[1]), f.Resize(s[0], s[1]))
		if got, want := f.Bounds(), image.Rect(0, 0, 1, 2); got != want {
			t.Errorf("after Resize(%d, %d) bounds = %v, want %v", s[0], s[1], got, want)
		}
		if !bytes.Equal(f.pix, pix) {
			t.Errorf("after Resize(%d, %d) pixels changed", s[0], s[1])
		}
		if !slices.Equal(f.damage, damage) {
			t.Errorf("after Resize(%d, %d) damage = %v, want %v", s[0], s[1], f.damage, damage)
		}
	}
}

func TestFrameDamage(t *testing.T) {
	t.Run("cut to the frame", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(-5, -5, 3, 3))
		want := []image.Rectangle{image.Rect(0, 0, 3, 3)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("outside is ignored", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(20, 20, 30, 30))
		f.MarkDamage(image.Rect(2, 2, 2, 5))
		if got := f.TakeDamage(); got != nil {
			t.Errorf("TakeDamage() = %v, want nil", got)
		}
	})

	t.Run("touching become one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		f.MarkDamage(image.Rect(2, 0, 4, 2))
		want := []image.Rectangle{image.Rect(0, 0, 4, 2)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("overlapping become one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 4, 4))
		f.MarkDamage(image.Rect(2, 2, 6, 6))
		want := []image.Rectangle{image.Rect(0, 0, 6, 6)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("same rows, gap of one column stays two", func(t *testing.T) {
		f := newClean(t, 10, 10)
		a, b := image.Rect(0, 0, 2, 2), image.Rect(3, 0, 5, 2)
		f.MarkDamage(a)
		f.MarkDamage(b)
		if got := f.TakeDamage(); !sameRects(got, []image.Rectangle{a, b}) {
			t.Errorf("TakeDamage() = %v, want %v and %v", got, a, b)
		}
	})

	t.Run("same columns, gap of one row stays two", func(t *testing.T) {
		f := newClean(t, 10, 10)
		a, b := image.Rect(0, 0, 2, 2), image.Rect(0, 3, 2, 5)
		f.MarkDamage(a)
		f.MarkDamage(b)
		if got := f.TakeDamage(); !sameRects(got, []image.Rectangle{a, b}) {
			t.Errorf("TakeDamage() = %v, want %v and %v", got, a, b)
		}
	})

	t.Run("corner point only becomes one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		f.MarkDamage(image.Rect(2, 2, 4, 4))
		want := []image.Rectangle{image.Rect(0, 0, 4, 4)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("horizontal edge only becomes one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		f.MarkDamage(image.Rect(0, 2, 2, 4))
		want := []image.Rectangle{image.Rect(0, 0, 2, 4)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("vertical edge only becomes one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 3))
		f.MarkDamage(image.Rect(2, 1, 4, 5))
		want := []image.Rectangle{image.Rect(0, 0, 4, 5)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("chain becomes one", func(t *testing.T) {
		f := newClean(t, 10, 10)
		// A and C do not touch. B touches both, so it joins them.
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		f.MarkDamage(image.Rect(4, 0, 6, 2))
		f.MarkDamage(image.Rect(2, 0, 4, 2))
		want := []image.Rectangle{image.Rect(0, 0, 6, 2)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("17 separate become their union", func(t *testing.T) {
		f := newClean(t, 200, 10)
		markSeparate(f, 17)
		want := []image.Rectangle{image.Rect(0, 0, 33, 1)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("16 separate stay 16", func(t *testing.T) {
		f := newClean(t, 200, 10)
		rs := markSeparate(f, 16)
		if got := f.TakeDamage(); !sameRects(got, rs) {
			t.Errorf("TakeDamage() = %v, want the 16 marks %v", got, rs)
		}
	})

	t.Run("65 marks become their union", func(t *testing.T) {
		// MarkDamage merges above 64 rectangles, so this runs the merge inside MarkDamage.
		f := newClean(t, 200, 10)
		markSeparate(f, 65)
		want := []image.Rectangle{image.Rect(0, 0, 129, 1)}
		if got := f.TakeDamage(); !slices.Equal(got, want) {
			t.Errorf("TakeDamage() = %v, want %v", got, want)
		}
	})

	t.Run("64 separate marks are not merged early", func(t *testing.T) {
		f := newClean(t, 200, 10)
		markSeparate(f, 64)
		if n := len(f.damage); n != 64 {
			t.Fatalf("after 64 marks: %d entries, want 64", n)
		}
		f.MarkDamage(image.Rect(128, 0, 129, 1))
		if n := len(f.damage); n > 16 {
			t.Errorf("after the 65th mark: %d entries, want at most 16", n)
		}
	})

	t.Run("second take is nil", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		f.TakeDamage()
		if got := f.TakeDamage(); got != nil {
			t.Errorf("second TakeDamage() = %v, want nil", got)
		}
	})

	t.Run("returned slice does not change the frame", func(t *testing.T) {
		f := newClean(t, 10, 10)
		f.MarkDamage(image.Rect(0, 0, 2, 2))
		got := f.TakeDamage()
		got[0] = image.Rect(5, 5, 6, 6)
		f.MarkDamage(image.Rect(7, 7, 9, 9))
		want := []image.Rectangle{image.Rect(7, 7, 9, 9)}
		if again := f.TakeDamage(); !slices.Equal(again, want) {
			t.Errorf("TakeDamage() after a change = %v, want %v", again, want)
		}
	})
}

// setPixels sets the entry of each pixel of r in set, which has w entries for each row.
func setPixels(set []bool, w int, r image.Rectangle) {
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			set[y*w+x] = true
		}
	}
}

func TestFrameDamageRandom(t *testing.T) {
	const w, h = 500, 400
	bounds := image.Rect(0, 0, w, h)
	for round := range 200 {
		rng := rand.New(rand.NewPCG(uint64(round), 7))
		f := newClean(t, w, h)
		marked := make([]bool, w*h)
		for range 100 {
			x := rng.IntN(w+40) - 20
			y := rng.IntN(h+40) - 20
			r := image.Rect(x, y, x+rng.IntN(80), y+rng.IntN(80))
			f.MarkDamage(r)
			if n := len(f.damage); n > 64 {
				t.Fatalf("round %d: %d rectangles after MarkDamage, want at most 64", round, n)
			}
			setPixels(marked, w, r.Intersect(bounds))
		}

		got := f.TakeDamage()
		if len(got) > 16 {
			t.Fatalf("round %d: %d rectangles, want at most 16", round, len(got))
		}
		covered := make([]bool, w*h)
		for _, r := range got {
			if r.Empty() || !r.In(bounds) {
				t.Fatalf("round %d: rectangle %v is empty or outside the frame", round, r)
			}
			setPixels(covered, w, r)
		}
		for i, m := range marked {
			if m && !covered[i] {
				t.Fatalf("round %d: marked pixel (%d, %d) is in no damage rectangle", round, i%w, i/w)
			}
		}
	}
}

func TestFrameDamageBound(t *testing.T) {
	const side = 200
	f := newClean(t, side, side)
	start := time.Now()
	for i := range 100000 {
		// Steps of 2 leave one free pixel between neighbors. The grid wraps around.
		x := (2 * i) % side
		y := (2 * (i / (side / 2))) % side
		f.MarkDamage(image.Rect(x, y, x+1, y+1))
		if n := len(f.damage); n > 64 {
			t.Fatalf("after mark %d: %d rectangles, want at most 64", i, n)
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("100000 marks took %v, want under 5s", elapsed)
	}
	if n := len(f.damage); n > 64 {
		t.Errorf("%d rectangles after 100000 marks, want at most 64", n)
	}
	if got := f.TakeDamage(); len(got) > 16 {
		t.Errorf("TakeDamage() returned %d rectangles, want at most 16", len(got))
	}
}
