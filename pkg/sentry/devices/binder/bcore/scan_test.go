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

package bcore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// scanSample is one hand-encoded object. The test encodes every field at a
// fixed byte position, so the decoder is checked against the layout.
type scanSample struct {
	name string
	raw  []byte // exactly the bytes of the object
	want Object // Index 0 and Off 0
}

// scanSamples returns one object of each of the seven types. Each object
// has distinct values in its fields. The padding bytes hold 0xAA.
func scanSamples() []scanSample {
	le := binary.LittleEndian
	var out []scanSample

	bin := make([]byte, 24)
	le.PutUint32(bin[0:], linux.BINDER_TYPE_BINDER)
	le.PutUint32(bin[4:], 0x11223344)
	le.PutUint64(bin[8:], 0x0102030405060708)
	le.PutUint64(bin[16:], 0x1112131415161718)
	out = append(out, scanSample{
		name: "BINDER",
		raw:  bin,
		want: Object{Type: linux.BINDER_TYPE_BINDER, Flags: 0x11223344, Binder: 0x0102030405060708, Cookie: 0x1112131415161718},
	})

	wbin := make([]byte, 24)
	le.PutUint32(wbin[0:], linux.BINDER_TYPE_WEAK_BINDER)
	le.PutUint32(wbin[4:], 0x21324354)
	le.PutUint64(wbin[8:], 0x0a0b0c0d0e0f1011)
	le.PutUint64(wbin[16:], 0x2122232425262728)
	out = append(out, scanSample{
		name: "WEAK_BINDER",
		raw:  wbin,
		want: Object{Type: linux.BINDER_TYPE_WEAK_BINDER, Flags: 0x21324354, Binder: 0x0a0b0c0d0e0f1011, Cookie: 0x2122232425262728},
	})

	hnd := make([]byte, 24)
	le.PutUint32(hnd[0:], linux.BINDER_TYPE_HANDLE)
	le.PutUint32(hnd[4:], 0x31425364)
	le.PutUint64(hnd[8:], 0x0000000700000003) // the whole 8 bytes are the handle
	le.PutUint64(hnd[16:], 0x4142434445464748)
	out = append(out, scanSample{
		name: "HANDLE",
		raw:  hnd,
		want: Object{Type: linux.BINDER_TYPE_HANDLE, Flags: 0x31425364, Binder: 0x0000000700000003, Cookie: 0x4142434445464748},
	})

	whnd := make([]byte, 24)
	le.PutUint32(whnd[0:], linux.BINDER_TYPE_WEAK_HANDLE)
	le.PutUint32(whnd[4:], 0x51627384)
	le.PutUint64(whnd[8:], 0x0000000900000005)
	le.PutUint64(whnd[16:], 0x5152535455565758)
	out = append(out, scanSample{
		name: "WEAK_HANDLE",
		raw:  whnd,
		want: Object{Type: linux.BINDER_TYPE_WEAK_HANDLE, Flags: 0x51627384, Binder: 0x0000000900000005, Cookie: 0x5152535455565758},
	})

	// Bytes 4 to 8 and 12 to 16 are padding. They hold 0xAA, so a decoder
	// that reads them gets a wrong Flags value.
	fd := bytes.Repeat([]byte{0xaa}, 24)
	le.PutUint32(fd[0:], linux.BINDER_TYPE_FD)
	le.PutUint32(fd[8:], 0x0b)
	le.PutUint64(fd[16:], 0x6162636465666768)
	out = append(out, scanSample{
		name: "FD",
		raw:  fd,
		want: Object{Type: linux.BINDER_TYPE_FD, FD: 0x0b, Cookie: 0x6162636465666768},
	})

	ptr := make([]byte, 40)
	le.PutUint32(ptr[0:], linux.BINDER_TYPE_PTR)
	le.PutUint32(ptr[4:], linux.BINDER_BUFFER_FLAG_HAS_PARENT)
	le.PutUint64(ptr[8:], 0x7071727374757677)
	le.PutUint64(ptr[16:], 0x20)
	le.PutUint64(ptr[24:], 0x03)
	le.PutUint64(ptr[32:], 0x10)
	out = append(out, scanSample{
		name: "PTR",
		raw:  ptr,
		want: Object{Type: linux.BINDER_TYPE_PTR, Flags: linux.BINDER_BUFFER_FLAG_HAS_PARENT, Buf: 0x7071727374757677, Len: 0x20, Parent: 0x03, ParentOffset: 0x10},
	})

	// Bytes 4 to 8 are padding. They hold 0xAA.
	fda := bytes.Repeat([]byte{0xaa}, 32)
	le.PutUint32(fda[0:], linux.BINDER_TYPE_FDA)
	le.PutUint64(fda[8:], 0x03)
	le.PutUint64(fda[16:], 0x01)
	le.PutUint64(fda[24:], 0x18)
	out = append(out, scanSample{
		name: "FDA",
		raw:  fda,
		want: Object{Type: linux.BINDER_TYPE_FDA, NumFDs: 0x03, Parent: 0x01, ParentOffset: 0x18},
	})

	return out
}

// scanTyped returns size zero bytes with the type word at offset 0.
func scanTyped(typ uint32, size int) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b, typ)
	return b
}

// scanSize gives the size of each object type. It is a second copy of the
// table for the fuzz oracle, so the oracle does not call the code under test.
func scanSize(typ uint32) (uint64, bool) {
	switch typ {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER,
		linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE,
		linux.BINDER_TYPE_FD:
		return 24, true
	case linux.BINDER_TYPE_PTR:
		return 40, true
	case linux.BINDER_TYPE_FDA:
		return 32, true
	}
	return 0, false
}

// scanSeedInput returns one buffer that holds every type, and the offsets
// of its objects. Each object is valid.
func scanSeedInput() ([]byte, []uint64) {
	var data []byte
	var offsets []uint64
	for _, s := range scanSamples() {
		offsets = append(offsets, uint64(len(data)))
		data = append(data, s.raw...)
	}
	return data, offsets
}

// scanPackOffsets encodes each offset as 8 little-endian bytes.
func scanPackOffsets(offs []uint64) []byte {
	b := make([]byte, 8*len(offs))
	for i, v := range offs {
		binary.LittleEndian.PutUint64(b[8*i:], v)
	}
	return b
}

// scanUnpackOffsets reads at most 64 offsets of 8 bytes each from raw.
func scanUnpackOffsets(raw []byte) []uint64 {
	n := min(len(raw)/8, 64)
	offs := make([]uint64, n)
	for i := range offs {
		offs[i] = binary.LittleEndian.Uint64(raw[8*i:])
	}
	return offs
}

func TestScanEachType(t *testing.T) {
	for _, s := range scanSamples() {
		t.Run(s.name, func(t *testing.T) {
			// A BINDER object comes first. The sample is the second object,
			// so Index is 1 and Off is 32, both non-zero.
			data := scanTyped(linux.BINDER_TYPE_BINDER, 24)
			data = append(data, make([]byte, 8)...)
			data = append(data, s.raw...)
			got, err := ScanObjects(data, []uint64{0, 32})
			if err != nil {
				t.Fatalf("ScanObjects() error = %v, want nil", err)
			}
			want := s.want
			want.Index = 1
			want.Off = 32
			if len(got) != 2 || got[1] != want {
				t.Fatalf("ScanObjects() = %+v, want second object %+v", got, want)
			}
		})
	}
}

func TestScanSequence(t *testing.T) {
	// Layout: BINDER at 0, PTR at 32 (gap of 8), FDA at 72 (no gap),
	// FD at 112 (gap of 8), WEAK_BINDER at 140 (gap of 4). The data ends at 164.
	steps := []struct {
		off int
		typ uint32
	}{
		{0, linux.BINDER_TYPE_BINDER},
		{32, linux.BINDER_TYPE_PTR},
		{72, linux.BINDER_TYPE_FDA},
		{112, linux.BINDER_TYPE_FD},
		{140, linux.BINDER_TYPE_WEAK_BINDER},
	}
	data := make([]byte, 164)
	offsets := make([]uint64, 0, len(steps))
	for _, s := range steps {
		binary.LittleEndian.PutUint32(data[s.off:], s.typ)
		offsets = append(offsets, uint64(s.off))
	}

	got, err := ScanObjects(data, offsets)
	if err != nil {
		t.Fatalf("ScanObjects() error = %v, want nil", err)
	}
	if len(got) != len(steps) {
		t.Fatalf("ScanObjects() returned %d objects, want %d", len(got), len(steps))
	}
	for i, s := range steps {
		if got[i].Index != i || got[i].Off != uint64(s.off) || got[i].Type != s.typ {
			t.Errorf("object %d: Index %d, Off %d, Type %#x; want Index %d, Off %d, Type %#x",
				i, got[i].Index, got[i].Off, got[i].Type, i, s.off, s.typ)
		}
	}
}

// scanRefusedRow is one input that ScanObjects must refuse. Each row is valid
// except for the named rule, so that the rule alone refuses it. want is the
// error of that rule: EFAULT for an offset past the data or below the end of the
// previous object, and EINVAL for the other rules.
type scanRefusedRow struct {
	name    string
	data    []byte
	offsets []uint64
	want    error
}

func scanRefusedRows() []scanRefusedRow {
	// pre returns 8 zero bytes followed by the first n bytes of obj.
	pre := func(obj []byte, n int) []byte {
		return append(make([]byte, 8), obj[:n]...)
	}
	// Two objects: a BINDER at 0 and an FD at 20. The FD starts below the end of the BINDER.
	binderThenFDAt20 := make([]byte, 48)
	binary.LittleEndian.PutUint32(binderThenFDAt20[0:], linux.BINDER_TYPE_BINDER)
	binary.LittleEndian.PutUint32(binderThenFDAt20[20:], linux.BINDER_TYPE_FD)

	return []scanRefusedRow{
		// EFAULT rows: the offset is past the data, or below the previous end.
		{
			name:    "EFAULT: offset len(data)+4",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{28},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: offset 0xfffffffffffffffc",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{0xfffffffffffffffc},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: offset 0xfffffffffffffff0",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{0xfffffffffffffff0},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: offset 16 with 8 bytes of data",
			data:    make([]byte, 8),
			offsets: []uint64{16},
			want:    linuxerr.EFAULT,
		},
		{
			// A valid object at 0 ends at 24, so the second offset 0 is below that end.
			name:    "EFAULT: [0,0] with 24 bytes, the second offset is below the first end",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{0, 0},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: misaligned and past the data (EFAULT first)",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{26},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: offset equal to the previous offset",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 48),
			offsets: []uint64{0, 0},
			want:    linuxerr.EFAULT,
		},
		{
			name:    "EFAULT: offset 20 below the previous end 24",
			data:    binderThenFDAt20,
			offsets: []uint64{0, 20},
			want:    linuxerr.EFAULT,
		},
		// EINVAL rows: the offset is misaligned, the type bytes are missing, or the object
		// is too long or unknown.
		{
			name:    "EINVAL: offset 2, misaligned inside the data",
			data:    append(make([]byte, 2), scanTyped(linux.BINDER_TYPE_BINDER, 24)...),
			offsets: []uint64{2},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: offset 1, misaligned inside the data",
			data:    append(make([]byte, 1), scanTyped(linux.BINDER_TYPE_BINDER, 24)...),
			offsets: []uint64{1},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: BINDER ends 1 byte past the data",
			data:    pre(scanTyped(linux.BINDER_TYPE_BINDER, 24), 23),
			offsets: []uint64{8},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: FD ends 1 byte past the data",
			data:    pre(scanTyped(linux.BINDER_TYPE_FD, 24), 23),
			offsets: []uint64{8},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: PTR ends 1 byte past the data",
			data:    pre(scanTyped(linux.BINDER_TYPE_PTR, 40), 39),
			offsets: []uint64{8},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: FDA ends 1 byte past the data",
			data:    pre(scanTyped(linux.BINDER_TYPE_FDA, 32), 31),
			offsets: []uint64{8},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: offset == len(data), the type bytes are missing",
			data:    scanTyped(linux.BINDER_TYPE_BINDER, 24),
			offsets: []uint64{24},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: type bytes past the data (offset == len-3, length 27)",
			data:    append(scanTyped(linux.BINDER_TYPE_BINDER, 24), 0, 0, 0),
			offsets: []uint64{24},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: unknown type 0",
			data:    scanTyped(0, 24),
			offsets: []uint64{0},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: unknown type 0x73622a84",
			data:    scanTyped(0x73622a84, 24),
			offsets: []uint64{0},
			want:    linuxerr.EINVAL,
		},
		{
			// 47 bytes hold one object. The second offset reads type 0, which is unknown.
			name:    "EINVAL: second offset reads type 0 in 47 bytes",
			data:    append(scanTyped(linux.BINDER_TYPE_BINDER, 24), make([]byte, 23)...),
			offsets: []uint64{0, 24},
			want:    linuxerr.EINVAL,
		},
		{
			name:    "EINVAL: offset in an empty data",
			data:    []byte{},
			offsets: []uint64{0},
			want:    linuxerr.EINVAL,
		},
	}
}

func TestScanRefused(t *testing.T) {
	for _, r := range scanRefusedRows() {
		t.Run(r.name, func(t *testing.T) {
			got, err := ScanObjects(r.data, r.offsets)
			if !errors.Is(err, r.want) || got != nil {
				t.Fatalf("ScanObjects() = %+v, %v; want nil, %v", got, err, r.want)
			}
		})
	}
}

func TestScanCountEqualAccepted(t *testing.T) {
	// n BINDER objects take 24*n bytes, so n offsets is the limit len(data)/24.
	for n := 1; n <= 4; n++ {
		var data []byte
		var offsets []uint64
		for range n {
			offsets = append(offsets, uint64(len(data)))
			data = append(data, scanTyped(linux.BINDER_TYPE_BINDER, 24)...)
		}
		got, err := ScanObjects(data, offsets)
		if err != nil || len(got) != n {
			t.Errorf("%d objects in %d bytes: ScanObjects() = %d objects, %v; want %d, nil",
				n, len(data), len(got), err, n)
		}
	}
}

func TestScanCountBeforeAllocation(t *testing.T) {
	// 2^20 offsets with no data. The result of 2^20 objects would take about 90 MiB,
	// so the refusal must come before that allocation.
	offsets := make([]uint64, 1<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := ScanObjects(nil, offsets)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, linuxerr.EINVAL) || got != nil {
		t.Fatalf("ScanObjects() = %d objects, %v; want nil, EINVAL", len(got), err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Errorf("ScanObjects allocated %d bytes for a refused count, want at most 1 MiB", n)
	}
}

func TestScanExactEnd(t *testing.T) {
	for _, s := range scanSamples() {
		t.Run(s.name, func(t *testing.T) {
			// The object is the whole data, so it ends at the end of the data.
			got, err := ScanObjects(s.raw, []uint64{0})
			if err != nil {
				t.Fatalf("ScanObjects() error = %v, want nil", err)
			}
			if len(got) != 1 || got[0] != s.want {
				t.Fatalf("ScanObjects() = %+v, want [%+v]", got, s.want)
			}
		})
	}
}

func TestScanEmpty(t *testing.T) {
	obj := scanTyped(linux.BINDER_TYPE_BINDER, 24)
	cases := []struct {
		name    string
		data    []byte
		offsets []uint64
	}{
		{name: "nil data, nil offsets", data: nil, offsets: nil},
		{name: "nil data, empty offsets", data: nil, offsets: []uint64{}},
		{name: "data, nil offsets", data: obj, offsets: nil},
		{name: "data, empty offsets", data: obj, offsets: []uint64{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ScanObjects(c.data, c.offsets)
			if err != nil || got == nil || len(got) != 0 {
				t.Fatalf("ScanObjects() = %+v, %v; want an empty slice and nil", got, err)
			}
		})
	}
}

func TestScanAligned(t *testing.T) {
	// The offset 4 is a multiple of 4, but not of 8.
	data := append(make([]byte, 4), scanTyped(linux.BINDER_TYPE_FD, 24)...)
	got, err := ScanObjects(data, []uint64{4})
	if err != nil {
		t.Fatalf("ScanObjects() error = %v, want nil", err)
	}
	if len(got) != 1 || got[0].Off != 4 || got[0].Type != linux.BINDER_TYPE_FD {
		t.Fatalf("ScanObjects() = %+v, want one FD object at offset 4", got)
	}
}

func TestScanNoChange(t *testing.T) {
	data, offsets := scanSeedInput()
	dataCopy := append([]byte(nil), data...)
	offsetsCopy := append([]uint64(nil), offsets...)

	got, err := ScanObjects(data, offsets)
	if err != nil || len(got) != len(offsets) {
		t.Fatalf("ScanObjects() = %d objects, %v; want %d objects and nil", len(got), err, len(offsets))
	}
	if !bytes.Equal(data, dataCopy) {
		t.Error("ScanObjects() changed data")
	}
	for i := range offsets {
		if offsets[i] != offsetsCopy[i] {
			t.Errorf("ScanObjects() changed offsets[%d] from %d to %d", i, offsetsCopy[i], offsets[i])
		}
	}
}

func FuzzScanObjects(f *testing.F) {
	seedData, seedOffsets := scanSeedInput()
	f.Add(seedData, scanPackOffsets(seedOffsets))
	f.Add([]byte{}, []byte{})
	f.Add(scanTyped(linux.BINDER_TYPE_BINDER, 24), scanPackOffsets([]uint64{0}))
	f.Add(append(make([]byte, 2), scanTyped(linux.BINDER_TYPE_BINDER, 24)...), scanPackOffsets([]uint64{2}))
	f.Add(scanTyped(linux.BINDER_TYPE_FDA, 32), scanPackOffsets([]uint64{0xfffffffffffffffc}))

	f.Fuzz(func(t *testing.T, data, raw []byte) {
		offsets := scanUnpackOffsets(raw)
		got, err := ScanObjects(data, offsets)
		if err != nil {
			if got != nil {
				t.Fatalf("ScanObjects() returned %d objects with error %v; want nil", len(got), err)
			}
			return
		}
		if len(got) != len(offsets) {
			t.Fatalf("ScanObjects() returned %d objects, want %d", len(got), len(offsets))
		}
		var prevEnd uint64
		for i, o := range got {
			size, ok := scanSize(o.Type)
			if !ok {
				t.Fatalf("object %d: unknown type %#x", i, o.Type)
			}
			if o.Index != i || o.Off != offsets[i] {
				t.Fatalf("object %d: Index %d, Off %d; want Index %d, Off %d", i, o.Index, o.Off, i, offsets[i])
			}
			if o.Off%4 != 0 || o.Off < prevEnd {
				t.Fatalf("object %d: Off %d breaks the alignment or the order (previous end %d)", i, o.Off, prevEnd)
			}
			if o.Off > uint64(len(data)) || uint64(len(data))-o.Off < size {
				t.Fatalf("object %d: Off %d and size %d end after the data of length %d", i, o.Off, size, len(data))
			}
			if typ := binary.LittleEndian.Uint32(data[o.Off:]); typ != o.Type {
				t.Fatalf("object %d: Type %#x, but the data holds %#x", i, o.Type, typ)
			}
			prevEnd = o.Off + size
		}
	})
}
