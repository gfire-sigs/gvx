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

import "testing"

func TestInteriorHugeBoundary(t *testing.T) {
	const base uintptr = 0x4000_0000

	// Test every 4 KiB alignment in one 2 MiB stride for hugeSize and 2*pageSize margins.
	for _, margin := range []uintptr{hugeSize, 2 * pageSize} {
		for off := uintptr(0); off < hugeSize; off += pageSize {
			start := base + off
			regionLen := uintptr(4 * hugeSize)
			boundary, err := interiorHugeBoundary(start, regionLen, margin)
			if err != nil {
				t.Fatalf("interiorHugeBoundary(%#x, %#x, %#x) failed: %v", start, regionLen, margin, err)
			}
			if boundary%hugeSize != 0 {
				t.Fatalf("boundary %#x is not %#x-aligned (start=%#x, margin=%#x)", boundary, hugeSize, start, margin)
			}
			if boundary-margin < start {
				t.Fatalf("lower window [%#x, %#x) escapes region start %#x", boundary-margin, boundary, start)
			}
			if boundary+margin > start+regionLen {
				t.Fatalf("upper window [%#x, %#x) escapes region end %#x", boundary, boundary+margin, start+regionLen)
			}
			if boundary-2*pageSize < start || boundary+2*pageSize > start+regionLen {
				t.Fatalf("probe window [%#x, %#x) escapes region [%#x, %#x)", boundary-2*pageSize, boundary+2*pageSize, start, start+regionLen)
			}
		}
	}

	// Verify that a 2 MiB-aligned start advances to the first interior boundary.
	got, err := interiorHugeBoundary(base, 4*hugeSize, hugeSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary aligned start failed: %v", err)
	}
	if want := base + hugeSize; got != want {
		t.Fatalf("interiorHugeBoundary(%#x, 4*hugeSize, hugeSize) = %#x, want %#x", base, got, want)
	}

	// Verify that a start one page below a 2 MiB boundary skips that boundary.
	nearBoundary := base + hugeSize - pageSize
	got, err = interiorHugeBoundary(nearBoundary, 4*hugeSize, 2*pageSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary near boundary failed: %v", err)
	}
	if want := base + 2*hugeSize; got != want {
		t.Fatalf("interiorHugeBoundary(%#x, 4*hugeSize, 2*pageSize) = %#x, want %#x", nearBoundary, got, want)
	}

	// Verify exact-fit regions where margin == regionLen/2 and boundary == maxAddr.
	exactHuge, err := interiorHugeBoundary(base, 2*hugeSize, hugeSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary exact huge fit failed: %v", err)
	}
	if want := base + hugeSize; exactHuge != want {
		t.Fatalf("interiorHugeBoundary(%#x, 2*hugeSize, hugeSize) = %#x, want %#x", base, exactHuge, want)
	}

	exactWindow, err := interiorHugeBoundary(base+hugeSize-2*pageSize, 4*pageSize, 2*pageSize)
	if err != nil {
		t.Fatalf("interiorHugeBoundary exact window fit failed: %v", err)
	}
	if want := base + hugeSize; exactWindow != want {
		t.Fatalf("interiorHugeBoundary exact window = %#x, want %#x", exactWindow, want)
	}
}

func TestInteriorHugeBoundaryErrors(t *testing.T) {
	const base uintptr = 0x4000_0000
	cases := []struct {
		name      string
		start     uintptr
		regionLen uintptr
		margin    uintptr
	}{
		{name: "zero region", start: base, regionLen: 0, margin: pageSize},
		{name: "zero margin", start: base, regionLen: 4 * hugeSize, margin: 0},
		{name: "margin exceeds half", start: base, regionLen: 2 * hugeSize, margin: hugeSize + pageSize},
		{name: "margin underflows end", start: pageSize, regionLen: 2 * hugeSize, margin: 2*hugeSize + 2*pageSize},
		{name: "no huge boundary fits", start: base + pageSize, regionLen: hugeSize, margin: 2 * pageSize},
		{name: "region end overflow", start: ^uintptr(0) - pageSize + 1, regionLen: 4 * hugeSize, margin: hugeSize},
		{name: "boundary round-up overflow", start: ^uintptr(0) - hugeSize + 1, regionLen: hugeSize - 1, margin: pageSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if boundary, err := interiorHugeBoundary(tc.start, tc.regionLen, tc.margin); err == nil {
				t.Fatalf("interiorHugeBoundary(%#x, %#x, %#x) = %#x, want error", tc.start, tc.regionLen, tc.margin, boundary)
			}
		})
	}
}

func TestFirstDiff(t *testing.T) {
	cases := []struct {
		name     string
		a, b     []byte
		wantOff  int
		wantGot  byte
		wantExp  byte
		wantDiff bool
	}{
		{name: "equal", a: []byte("abcd"), b: []byte("abcd"), wantOff: -1},
		{name: "nil slices", a: nil, b: nil, wantOff: -1},
		{name: "index 0", a: []byte("xbcd"), b: []byte("abcd"), wantOff: 0, wantGot: 'x', wantExp: 'a', wantDiff: true},
		{name: "middle", a: []byte("abxd"), b: []byte("abcd"), wantOff: 2, wantGot: 'x', wantExp: 'c', wantDiff: true},
		{name: "last byte", a: []byte("abcx"), b: []byte("abcd"), wantOff: 3, wantGot: 'x', wantExp: 'd', wantDiff: true},
		{name: "shorter first", a: []byte("abc"), b: []byte("abcd"), wantOff: 3, wantDiff: true},
		{name: "shorter second", a: []byte("abcd"), b: []byte("abc"), wantOff: 3, wantDiff: true},
		{name: "nil vs nonempty", a: nil, b: []byte{1}, wantOff: 0, wantDiff: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			off, got, want, diff := firstDiff(tc.a, tc.b)
			if off != tc.wantOff || got != tc.wantGot || want != tc.wantExp || diff != tc.wantDiff {
				t.Fatalf("firstDiff(%q, %q) = (%d, %#02x, %#02x, %v), want (%d, %#02x, %#02x, %v)",
					tc.a, tc.b, off, got, want, diff, tc.wantOff, tc.wantGot, tc.wantExp, tc.wantDiff)
			}
		})
	}
}
