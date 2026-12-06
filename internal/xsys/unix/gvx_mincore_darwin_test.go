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

//go:build darwin

package unix

import (
	"sync"
	"testing"
	"unsafe"
)

func TestDarwinMincorePoolAndHeapFallback(t *testing.T) {
	hostPage := Getpagesize()
	// Allocate > 1024 host pages so we exercise both the pooled buffer fast path
	// (<= 1024 host pages) and the heap fallback path (> 1024 host pages).
	const totalHostPages = 1040
	totalSize := totalHostPages * hostPage
	mem, err := Mmap(-1, 0, totalSize, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE)
	if err != nil {
		t.Fatalf("Mmap(%d): %v", totalSize, err)
	}
	defer Munmap(mem)

	// Touch first and last host pages.
	mem[0] = 1
	mem[(totalHostPages-1)*hostPage] = 1

	// Pooled fast path: 64 host pages.
	smallLen := uintptr(64 * hostPage)
	smallVec := make([]byte, smallLen/MincorePageSize)
	addr := uintptr(unsafe.Pointer(&mem[0]))
	if errno := darwinMincore(addr, smallLen, uintptr(unsafe.Pointer(&smallVec[0]))); errno != 0 {
		t.Fatalf("darwinMincore(small): %v", errno)
	}
	if smallVec[0]&MINCORE_INCORE == 0 {
		t.Fatalf("smallVec[0] = %#x, want resident", smallVec[0])
	}
	if smallVec[len(smallVec)-1]&MINCORE_INCORE != 0 {
		t.Fatalf("smallVec[last] = %#x, want non-resident", smallVec[len(smallVec)-1])
	}

	// Overflowing length must fail with ENOMEM instead of wrapping span to 0.
	if errno := darwinMincore(addr, ^uintptr(0)-addr+MincorePageSize, uintptr(unsafe.Pointer(&smallVec[0]))); errno != ENOMEM {
		t.Errorf("darwinMincore(overflow) = %v, want ENOMEM", errno)
	}
	if errno := darwinMincore(addr, ^uintptr(0), uintptr(unsafe.Pointer(&smallVec[0]))); errno != ENOMEM {
		t.Errorf("darwinMincore(max uintptr) = %v, want ENOMEM", errno)
	}

	// Concurrent callers exercise mincoreBufPool under -race without aliasing.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			vec := make([]byte, smallLen/MincorePageSize)
			for range 32 {
				if errno := darwinMincore(addr, smallLen, uintptr(unsafe.Pointer(&vec[0]))); errno != 0 {
					t.Errorf("concurrent darwinMincore: %v", errno)
					return
				}
				if vec[0]&MINCORE_INCORE == 0 || vec[len(vec)-1]&MINCORE_INCORE != 0 {
					t.Errorf("concurrent darwinMincore unexpected residency: first=%#x last=%#x", vec[0], vec[len(vec)-1])
					return
				}
			}
		}()
	}
	wg.Wait()

	// Heap fallback path: > 1024 host pages.
	largeVec := make([]byte, uintptr(totalSize)/MincorePageSize)
	if errno := darwinMincore(addr, uintptr(totalSize), uintptr(unsafe.Pointer(&largeVec[0]))); errno != 0 {
		t.Fatalf("darwinMincore(large): %v", errno)
	}
	if largeVec[0]&MINCORE_INCORE == 0 {
		t.Fatalf("largeVec[0] = %#x, want resident", largeVec[0])
	}
	if largeVec[len(largeVec)-1]&MINCORE_INCORE == 0 {
		t.Fatalf("largeVec[last] = %#x, want resident", largeVec[len(largeVec)-1])
	}
	midIdx := len(largeVec) / 2
	if largeVec[midIdx]&MINCORE_INCORE != 0 {
		t.Fatalf("largeVec[%d] = %#x, want non-resident", midIdx, largeVec[midIdx])
	}
}

// TestSyscallMincoreEscapesCallerBuffer verifies that passing a small local
// output buffer through unix.Syscall(SYS_MINCORE, ...) stays valid even when
// a fresh goroutine stack grows during the call (requires //go:uintptrescapes).
func TestSyscallMincoreEscapesCallerBuffer(t *testing.T) {
	hostPage := Getpagesize()
	mem, err := Mmap(-1, 0, hostPage, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE)
	if err != nil {
		t.Fatalf("Mmap: %v", err)
	}
	defer Munmap(mem)
	mem[0] = 0x5a
	addr := uintptr(unsafe.Pointer(&mem[0]))

	n := uintptr(hostPage) / MincorePageSize
	if n > 16 {
		t.Fatalf("hostPage/MincorePageSize = %d exceeds test buffer size 16", n)
	}

	const runs = 32
	errs := make(chan error, runs)
	for i := range runs {
		go func(useRaw bool) {
			// Fresh minimal goroutine stack forces stack growth inside Syscall.
			var vec [16]byte
			var errno Errno
			if useRaw {
				_, _, errno = RawSyscall(SYS_MINCORE, addr, uintptr(hostPage), uintptr(unsafe.Pointer(&vec[0])))
			} else {
				_, _, errno = Syscall(SYS_MINCORE, addr, uintptr(hostPage), uintptr(unsafe.Pointer(&vec[0])))
			}
			if errno != 0 {
				errs <- errno
				return
			}
			for j := range n {
				if vec[j]&MINCORE_INCORE == 0 {
					errs <- EINVAL
					return
				}
			}
			errs <- nil
		}(i%2 == 1)
	}
	var firstErr error
	for range runs {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		t.Fatalf("Syscall/RawSyscall(SYS_MINCORE) with fresh goroutine stack: %v", firstErr)
	}
}
