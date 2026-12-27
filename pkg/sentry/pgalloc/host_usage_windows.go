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

//go:build windows

package pgalloc

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// HostCommittedBytes returns the bytes of the chunk mappings of f that
// Windows reports as MEM_COMMIT. The value includes pages that Decommit reset
// with DiscardVirtualMemory, because those pages keep their commit charge. In
// the shared-section mode of systrap, freed pages keep their commit charge too,
// so the value does not drop after a release. It returns an error that wraps
// ErrMemoryFileDestroyed after Destroy.
//
// The lock is held for one chunk at a time. Mappings stay valid until Destroy,
// and a walk is a snapshot that a concurrent release can change.
func (f *MemoryFile) HostCommittedBytes() (uint64, error) {
	var total uint64
	for i := 0; ; i++ {
		f.mu.Lock()
		if f.destroyed {
			f.mu.Unlock()
			return 0, fmt.Errorf("HostCommittedBytes: %w", ErrMemoryFileDestroyed)
		}
		chunks := f.chunksLoad()
		if i >= len(chunks) {
			f.mu.Unlock()
			return total, nil
		}
		var committed uint64
		var err error
		if mapping := chunks[i].mapping; mapping != 0 {
			committed, err = committedBytesIn(mapping, chunkSize)
		}
		f.mu.Unlock()
		if err != nil {
			return 0, fmt.Errorf("HostCommittedBytes: chunk %d: %w", i, err)
		}
		total += committed
	}
}

// committedBytesIn returns the bytes in [addr, addr+length) that VirtualQuery
// reports as MEM_COMMIT.
func committedBytesIn(addr, length uintptr) (uint64, error) {
	end := addr + length
	var committed uint64
	for cur := addr; cur < end; {
		var info windows.MemoryBasicInformation
		if err := windows.VirtualQuery(cur, &info, unsafe.Sizeof(info)); err != nil {
			return 0, fmt.Errorf("VirtualQuery at %#x: %w", cur, err)
		}
		if info.RegionSize == 0 {
			return 0, fmt.Errorf("VirtualQuery at %#x: region size is 0", cur)
		}
		regionEnd := info.BaseAddress + info.RegionSize
		segEnd := min(regionEnd, end)
		if segEnd <= cur {
			return 0, fmt.Errorf("VirtualQuery at %#x: region ends at %#x", cur, regionEnd)
		}
		if info.State == windows.MEM_COMMIT {
			committed += uint64(segEnd - cur)
		}
		cur = segEnd
	}
	return committed, nil
}
