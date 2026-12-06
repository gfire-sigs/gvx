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

//go:build darwin && !race

package unix

import (
	"testing"
	"unsafe"
)

// TestDarwinMincorePoolZeroAllocs verifies that the pooled darwinMincore path
// makes zero heap allocations in steady state. Excluded under -race because
// Go's sync.Pool.Put intentionally drops 25% of returned objects when the race
// detector is active.
func TestDarwinMincorePoolZeroAllocs(t *testing.T) {
	hostPage := Getpagesize()
	smallLen := uintptr(64 * hostPage)
	mem, err := Mmap(-1, 0, int(smallLen), PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE)
	if err != nil {
		t.Fatalf("Mmap(%d): %v", smallLen, err)
	}
	defer Munmap(mem)
	mem[0] = 1

	smallVec := make([]byte, smallLen/MincorePageSize)
	addr := uintptr(unsafe.Pointer(&mem[0]))
	allocs := testing.AllocsPerRun(50, func() {
		if errno := darwinMincore(addr, smallLen, uintptr(unsafe.Pointer(&smallVec[0]))); errno != 0 {
			t.Fatalf("darwinMincore: %v", errno)
		}
	})
	if allocs != 0 {
		t.Errorf("darwinMincore(64 host pages) allocs = %.1f, want 0", allocs)
	}
}
