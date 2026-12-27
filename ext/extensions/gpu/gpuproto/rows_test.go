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

package gpuproto_test

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
	"slices"
	"testing"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// layout builds a Layout from its five numbers: stride, layer stride, bytes of
// a block, block width, and block height.
func layout(stride, layer, blockBytes, blockW, blockH uint32) gpuproto.Layout {
	return gpuproto.Layout{Stride: stride, LayerStride: layer, BlockBytes: blockBytes, BlockW: blockW, BlockH: blockH}
}

// resource builds the request of a resource with the given extent and size.
func resource(w, h, d, a uint32, size uint64) gpuproto.ResourceCreate {
	return gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Width: w, Height: h, Depth: d, ArraySize: a, Size: size}
}

func mustShape(t *testing.T, r gpuproto.ResourceCreate, l gpuproto.Layout) gpuproto.Shape {
	t.Helper()
	s, err := gpuproto.NewShape(r, l)
	if err != nil {
		t.Fatalf("NewShape(%+v, %+v): %v", r, l, err)
	}
	return s
}

func TestResCreateLayoutRoundTrip(t *testing.T) {
	reply := gpuproto.ResCreateReply{HostSize: 0x4000, FDType: gpuproto.FDTypeShm}
	want := layout(256, 8192, 4, 1, 1)
	raw := gpuproto.AppendResCreateLayout(nil, reply, want)
	if got := gpuproto.PayloadSize[gpuproto.ResCreateReply]() + 20; len(raw) != got {
		t.Fatalf("length = %d, want %d", len(raw), got)
	}
	gotReply, gotLayout, err := gpuproto.DecodeResCreateLayout(raw)
	if err != nil || gotReply != reply || gotLayout != want {
		t.Fatalf("DecodeResCreateLayout = %+v, %+v, %v", gotReply, gotLayout, err)
	}
	// The five numbers are little-endian words in the order of the fields.
	tail := raw[len(raw)-20:]
	wantTail := []byte{0, 1, 0, 0, 0, 0x20, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}
	if !slices.Equal(tail, wantTail) {
		t.Fatalf("layout bytes = % x, want % x", tail, wantTail)
	}
	for _, n := range []int{0, 16, 35, 37, 40} {
		b := make([]byte, n)
		copy(b, raw)
		if _, _, err := gpuproto.DecodeResCreateLayout(b); !errors.Is(err, gpuproto.ErrMalformed) {
			t.Errorf("DecodeResCreateLayout(%d bytes) = %v, want ErrMalformed", n, err)
		}
	}
}

func TestShapeAcceptsLayoutsThatFit(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    gpuproto.ResourceCreate
		l    gpuproto.Layout
	}{
		{"buffer", resource(4000, 1, 1, 1, 8192), layout(4032, 4096, 1, 1, 1)},
		{"2D with row padding", resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 1, 1)},
		{"last row has no padding", resource(50, 32, 1, 1, 8192), layout(522, 0, 4, 1, 1)}, // 31*522+200 = 16382
		{"zero extent counts as one", resource(0, 0, 0, 0, 1), layout(64, 0, 1, 1, 1)},
		{"compressed blocks", resource(16, 16, 1, 1, 4096), layout(64, 256, 8, 4, 4)},
		{"width that is no multiple of a block", resource(18, 16, 1, 1, 4096), layout(64, 256, 8, 4, 4)},
		{"two layers", resource(50, 8, 2, 1, 4096), layout(256, 2048, 4, 1, 1)},
		{"array layers", resource(50, 8, 1, 3, 8192), layout(256, 2048, 4, 1, 1)},
		{"layer stride at the layer extent", resource(50, 8, 2, 1, 4096), layout(256, 1992, 4, 1, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mustShape(t, tc.r, tc.l)
			if got, want := s.BackingSize(), gpuproto.BackingSize(tc.r.Size); got != want {
				t.Fatalf("BackingSize = %d, want %d", got, want)
			}
		})
	}
}

func TestShapeRefusesLayoutsThatDoNotFit(t *testing.T) {
	max := uint32(math.MaxUint32)
	for _, tc := range []struct {
		name string
		r    gpuproto.ResourceCreate
		l    gpuproto.Layout
	}{
		{"zero bytes of a block", resource(50, 32, 1, 1, 8192), layout(256, 8192, 0, 1, 1)},
		{"zero block width", resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 0, 1)},
		{"zero block height", resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 1, 0)},
		{"zero stride", resource(50, 32, 1, 1, 8192), layout(0, 8192, 4, 1, 1)},
		{"stride below a full row", resource(50, 32, 1, 1, 8192), layout(199, 8192, 4, 1, 1)},
		{"stride below a full row of blocks", resource(18, 16, 1, 1, 4096), layout(39, 256, 8, 4, 4)},
		{"rows above the backing", resource(50, 32, 1, 1, 8192), layout(4096, 8192, 4, 1, 1)},
		{"one byte above the backing", resource(50, 32, 1, 1, 8192), layout(523, 0, 4, 1, 1)}, // 31*523+200 = 16413
		{"layer stride below a layer", resource(50, 8, 2, 1, 4096), layout(256, 1991, 4, 1, 1)},
		{"layers above the backing", resource(50, 8, 2, 1, 4096), layout(256, 1<<20, 4, 1, 1)},
		{"array layers above the backing", resource(50, 8, 1, 9, 8192), layout(256, 2048, 4, 1, 1)},
		{"stride that overflows", resource(1, max, 1, 1, 1<<30), layout(max, max, 1, 1, 1)},
		{"layers that overflow", resource(1, 1, max, max, 1<<30), layout(max, max, 1, 1, 1)},
		{"row of blocks that overflows", resource(max, 1, 1, 1, 1<<30), layout(max, max, max, 1, 1)},
		{"no backing", resource(50, 32, 1, 1, 0), layout(256, 8192, 4, 1, 1)},
		{"size that has no backing", resource(50, 32, 1, 1, math.MaxUint64), layout(256, 8192, 4, 1, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gpuproto.NewShape(tc.r, tc.l)
			wantInvalid(t, err, gpuproto.OpResCreate)
		})
	}
}

// rowList expands rows into the offset of each row, with loops that do not use
// the helpers of the package.
func rowList(r gpuproto.Rows) []uint64 {
	var out []uint64
	for layer := range r.Layers {
		for row := range r.PerLayer {
			out = append(out, r.First+layer*r.LayerStride+row*r.Stride)
		}
	}
	return out
}

func TestTransferRowsOfABox(t *testing.T) {
	toHost := uint32(gpuproto.TransferToHost)
	box := func(x, y, z, w, h, d uint32) gpuproto.Box { return gpuproto.Box{X: x, Y: y, Z: z, W: w, H: h, D: d} }
	buffer := mustShape(t, resource(4000, 1, 1, 1, 8192), layout(4032, 4096, 1, 1, 1))
	rgba := mustShape(t, resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 1, 1))
	vol := mustShape(t, resource(50, 8, 2, 1, 4096), layout(256, 2048, 4, 1, 1))
	bc := mustShape(t, resource(16, 16, 1, 1, 4096), layout(64, 256, 8, 4, 4))
	big := mustShape(t, resource(4096, 4097, 1, 1, 70<<20), layout(16384, 16384*4097, 4, 1, 1))

	for _, tc := range []struct {
		name     string
		s        gpuproto.Shape
		t        gpuproto.Transfer
		rowBytes uint64
		offsets  []uint64
	}{
		{
			name: "buffer", s: buffer,
			t:        gpuproto.Transfer{Offset: 100, Box: box(100, 0, 0, 300, 1, 1)},
			rowBytes: 300, offsets: []uint64{100},
		},
		{
			name: "2D box", s: rgba,
			t:        gpuproto.Transfer{Offset: 788, Box: box(5, 3, 0, 10, 4, 1)}, // 3*256 + 5*4
			rowBytes: 40, offsets: []uint64{788, 1044, 1300, 1556},
		},
		{
			name: "full width rows", s: rgba,
			t:        gpuproto.Transfer{Offset: 0, Box: box(0, 0, 0, 50, 3, 1)},
			rowBytes: 200, offsets: []uint64{0, 256, 512},
		},
		{
			name: "3D box with two layers", s: vol,
			t:        gpuproto.Transfer{Offset: 264, Box: box(2, 1, 0, 6, 3, 2)}, // 1*256 + 2*4
			rowBytes: 24, offsets: []uint64{264, 520, 776, 2312, 2568, 2824},
		},
		{
			name: "3D box with the second layer only", s: vol,
			t:        gpuproto.Transfer{Offset: 2312, Box: box(2, 1, 1, 6, 3, 1)},
			rowBytes: 24, offsets: []uint64{2312, 2568, 2824},
		},
		{
			name: "compressed blocks", s: bc,
			t:        gpuproto.Transfer{Offset: 72, Box: box(4, 4, 0, 8, 8, 1)}, // block row 1, block column 1
			rowBytes: 16, offsets: []uint64{72, 136},
		},
		{
			name: "box that starts inside a block", s: bc,
			t:        gpuproto.Transfer{Offset: 8, Box: box(5, 0, 0, 7, 3, 1)}, // blocks 1 to 2 of block row 0
			rowBytes: 16, offsets: []uint64{8},
		},
		{
			name: "largest rows", s: big,
			t:        gpuproto.Transfer{Offset: 0, Box: box(0, 0, 0, 4096, 4096, 1)},
			rowBytes: 16384, offsets: nil, // the assertions below give the rows
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.t.CtxID, tc.t.ResID, tc.t.Direction = 1, 2, toHost
			rows, err := tc.s.TransferRows(tc.t)
			if err != nil {
				t.Fatalf("TransferRows: %v", err)
			}
			if rows.RowBytes != tc.rowBytes {
				t.Fatalf("RowBytes = %d, want %d", rows.RowBytes, tc.rowBytes)
			}
			if tc.offsets == nil {
				if rows.Count() != 4096 || rows.Total() != gpuproto.MaxTransferBytes || rows.Offset(4095) != 4095*16384 {
					t.Fatalf("rows = %+v, Count %d, Total %d", rows, rows.Count(), rows.Total())
				}
				return
			}
			if got := rowList(rows); !slices.Equal(got, tc.offsets) {
				t.Fatalf("row offsets = %v, want %v", got, tc.offsets)
			}
			if rows.Count() != uint64(len(tc.offsets)) || rows.Total() != uint64(len(tc.offsets))*tc.rowBytes {
				t.Fatalf("Count, Total = %d, %d", rows.Count(), rows.Total())
			}
			for i, want := range tc.offsets {
				if got := rows.Offset(uint64(i)); got != want {
					t.Fatalf("Offset(%d) = %d, want %d", i, got, want)
				}
			}
		})
	}
}

func TestTransferRowsOfAnEmptyBox(t *testing.T) {
	rgba := mustShape(t, resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 1, 1))
	for _, b := range []gpuproto.Box{
		{W: 0, H: 4, D: 1},
		{W: 10, H: 0, D: 1},
		{W: 10, H: 4, D: 0},
	} {
		rows, err := rgba.TransferRows(gpuproto.Transfer{CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost, Offset: 8, Box: b})
		if err != nil || rows.Count() != 0 || rows.Total() != 0 {
			t.Errorf("TransferRows(%+v) = %+v, %v, want no rows", b, rows, err)
		}
	}
}

func TestTransferRowsRefusals(t *testing.T) {
	const backing = 16384
	rgba := mustShape(t, resource(50, 32, 1, 1, 8192), layout(256, 8192, 4, 1, 1))
	vol := mustShape(t, resource(50, 8, 2, 1, 4096), layout(256, 2048, 4, 1, 1))
	big := mustShape(t, resource(4096, 4097, 1, 1, 70<<20), layout(16384, 16384*4097, 4, 1, 1))
	box := gpuproto.Box{W: 10, H: 4, D: 1}

	for _, tc := range []struct {
		name string
		s    gpuproto.Shape
		t    gpuproto.Transfer
	}{
		{"level above 0", rgba, gpuproto.Transfer{Level: 1, Box: box}},
		{"stride from the guest", rgba, gpuproto.Transfer{Stride: 256, Box: box}},
		{"layer stride from the guest", rgba, gpuproto.Transfer{LayerStride: 8192, Box: box}},
		{"box wider than the resource", rgba, gpuproto.Transfer{Box: gpuproto.Box{X: 45, W: 10, H: 4, D: 1}}},
		{"box taller than the resource", rgba, gpuproto.Transfer{Box: gpuproto.Box{Y: 30, W: 10, H: 4, D: 1}}},
		{"box with more layers than the resource", vol, gpuproto.Transfer{Box: gpuproto.Box{Z: 1, W: 10, H: 4, D: 2}}},
		{"box origin of 2^32-1", rgba, gpuproto.Transfer{Box: gpuproto.Box{X: math.MaxUint32, W: math.MaxUint32, H: 1, D: 1}}},
		{"offset at the end of the backing", rgba, gpuproto.Transfer{Offset: backing, Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
		{"offset of 2^64-1", rgba, gpuproto.Transfer{Offset: math.MaxUint64, Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
		{"one row past the end", rgba, gpuproto.Transfer{Offset: backing - 100, Box: gpuproto.Box{W: 26, H: 1, D: 1}}},
		{"last row past the end", rgba, gpuproto.Transfer{Offset: backing - (3*256 + 40) + 1, Box: box}},
		{"last layer past the end", vol, gpuproto.Transfer{Offset: backing - 2048 - 100, Box: gpuproto.Box{W: 26, H: 1, D: 2}}},
		{"rows above 64 MiB", big, gpuproto.Transfer{Box: gpuproto.Box{W: 4096, H: 4097, D: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.t.CtxID, tc.t.ResID, tc.t.Direction = 1, 2, gpuproto.TransferToHost
			rows, err := tc.s.TransferRows(tc.t)
			wantInvalid(t, err, gpuproto.OpTransfer)
			if rows.Count() != 0 || rows.Total() != 0 {
				t.Fatalf("rows = %+v with an error, want none", rows)
			}
		})
	}

	// The same boxes at the largest start that fits are accepted.
	fit := []gpuproto.Transfer{
		{Offset: backing - (3*256 + 40), Box: box},
		{Offset: backing - 2048 - 100, Box: gpuproto.Box{W: 25, H: 1, D: 2}},
	}
	for i, tr := range fit {
		s := rgba
		if i == 1 {
			s = vol
		}
		tr.CtxID, tr.ResID, tr.Direction = 1, 2, gpuproto.TransferFromHost
		if _, err := s.TransferRows(tr); err != nil {
			t.Errorf("TransferRows(fit %d): %v", i, err)
		}
	}
}

// addCarries reports whether a + b overflows 64 bits.
func addCarries(a, b uint64) bool {
	_, carry := bits.Add64(a, b, 0)
	return carry != 0
}

// edgeNumber returns a random number that is often at an edge of 32 bits.
func edgeNumber(rng *rand.Rand) uint32 {
	switch rng.IntN(6) {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return math.MaxUint32 - uint32(rng.IntN(3))
	case 3:
		return uint32(rng.IntN(70000))
	case 4:
		return 1 << uint(rng.IntN(32))
	default:
		return uint32(rng.IntN(300))
	}
}

// randomShape returns the request and the layout of a random shape.
func randomShape(rng *rand.Rand) (gpuproto.ResourceCreate, gpuproto.Layout) {
	pick := func() uint32 { return edgeNumber(rng) }
	r := resource(pick(), pick(), pick(), pick(), uint64(rng.IntN(1<<30))+1)
	if rng.IntN(3) == 0 {
		return r, layout(pick(), pick(), pick(), pick(), pick())
	}
	// A plausible layout, so that many of them are accepted.
	bb, bw, bh := uint32(1+rng.IntN(16)), uint32(1+rng.IntN(4)), uint32(1+rng.IntN(4))
	blocksX := (uint64(max(r.Width, 1)) + uint64(bw) - 1) / uint64(bw)
	stride := uint32(min(blocksX*uint64(bb)+uint64(rng.IntN(64)), math.MaxUint32))
	return r, layout(stride, uint32(rng.IntN(1<<20)), bb, bw, bh)
}

// randomTransfer returns a random transfer in a backing of backing bytes.
func randomTransfer(rng *rand.Rand, backing uint64) gpuproto.Transfer {
	pick := func() uint32 { return edgeNumber(rng) }
	tr := gpuproto.Transfer{
		CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost,
		Offset: uint64(rng.IntN(1 << 24)),
		Box:    gpuproto.Box{X: pick(), Y: pick(), Z: pick(), W: pick(), H: pick(), D: pick()},
	}
	if rng.IntN(4) == 0 {
		tr.Offset = rng.Uint64()
	}
	if rng.IntN(8) == 0 {
		tr.Offset = backing - uint64(rng.IntN(300))
	}
	if rng.IntN(8) == 0 {
		tr.Box = gpuproto.Box{W: uint32(rng.IntN(100)), H: uint32(rng.IntN(100)), D: uint32(rng.IntN(3))}
	}
	return tr
}

// verifyRows returns an error unless rows holds at most MaxTransferBytes, starts
// at offset, and lies in a backing of backing bytes.
func verifyRows(rows gpuproto.Rows, offset, backing uint64) error {
	if rows.Total() > gpuproto.MaxTransferBytes {
		return fmt.Errorf("rows of %d bytes in %+v", rows.Total(), rows)
	}
	if rows.Count() == 0 {
		return nil
	}
	// Rows only move forward, so the first and the last row bound all rows.
	first, last := rows.Offset(0), rows.Offset(rows.Count()-1)
	if first != offset || last < first {
		return fmt.Errorf("rows start at %d and end at %d for offset %d", first, last, offset)
	}
	if addCarries(last, rows.RowBytes) || last+rows.RowBytes > backing {
		return fmt.Errorf("last row [%d,+%d) is outside the backing of %d bytes", last, rows.RowBytes, backing)
	}
	for _, i := range []uint64{0, rows.Count() / 2, rows.Count() - 1} {
		off := rows.Offset(i)
		if addCarries(off, rows.RowBytes) || off+rows.RowBytes > backing {
			return fmt.Errorf("row %d [%d,+%d) is outside the backing of %d bytes", i, off, rows.RowBytes, backing)
		}
	}
	return nil
}

// TestTransferRowsStayInTheBacking tries many layouts, resources, and boxes, and
// most of them are hostile. Whatever the layout says, a row that a transfer
// accepts lies in the backing, and the rows are at most 64 MiB.
func TestTransferRowsStayInTheBacking(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	accepted, transfers, moved := 0, 0, 0
	for range 300000 {
		r, l := randomShape(rng)
		s, err := gpuproto.NewShape(r, l)
		if err != nil {
			continue
		}
		accepted++
		for range 20 {
			tr := randomTransfer(rng, s.BackingSize())
			rows, err := s.TransferRows(tr)
			if err != nil {
				continue
			}
			transfers++
			if err := verifyRows(rows, tr.Offset, s.BackingSize()); err != nil {
				t.Fatalf("%v: %+v %+v %+v", err, r, l, tr)
			}
			if rows.Count() != 0 {
				moved++
			}
		}
	}
	// The run must reach accepted layouts and accepted transfers, or it proves nothing.
	if accepted < 1000 || transfers < 1000 || moved < 1000 {
		t.Fatalf("accepted %d layouts, %d transfers, %d with rows; want at least 1000 of each", accepted, transfers, moved)
	}
}
