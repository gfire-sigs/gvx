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

import "fmt"

const (
	pageSize  = 4096
	chunkSize = 64 << 10
	hugeSize  = 2 << 20
)

// interiorHugeBoundary returns a 2 MiB-aligned address whose
// [boundary-margin, boundary+margin) window stays inside [start, start+regionLen).
func interiorHugeBoundary(start, regionLen, margin uintptr) (uintptr, error) {
	if regionLen == 0 {
		return 0, fmt.Errorf("region length must be positive")
	}
	if margin == 0 {
		return 0, fmt.Errorf("margin must be positive")
	}
	end := start + regionLen
	if end < start {
		return 0, fmt.Errorf("region [%#x, +%#x) overflows address space", start, regionLen)
	}
	if margin > regionLen/2 {
		return 0, fmt.Errorf("margin %#x exceeds half of region %#x", margin, regionLen)
	}
	minAddr := start + margin
	maxAddr := end - margin
	rem := minAddr % hugeSize
	boundary := minAddr
	if rem != 0 {
		delta := hugeSize - rem
		if boundary > ^uintptr(0)-delta {
			return 0, fmt.Errorf("aligned boundary above %#x overflows address space", minAddr)
		}
		boundary += delta
	}
	if boundary > maxAddr {
		return 0, fmt.Errorf("no %#x-aligned boundary with margin %#x inside [%#x, %#x)", hugeSize, margin, start, end)
	}
	return boundary, nil
}

// firstDiff returns the first offset and bytes where a and b differ.
// When a and b match, diff is false and off is -1.
func firstDiff(a, b []byte) (off int, got, want byte, diff bool) {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		av, bv := a[i], b[i]
		if av != bv {
			return i, av, bv, true
		}
	}
	if len(a) != len(b) {
		return n, 0, 0, true
	}
	return -1, 0, 0, false
}
