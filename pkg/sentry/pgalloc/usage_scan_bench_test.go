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

package pgalloc

import (
	"fmt"
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// newBenchMemoryFile returns an empty memory file.
func newBenchMemoryFile(tb testing.TB) *MemoryFile {
	tb.Helper()
	fd, err := memutil.CreateMemFD("pgalloc-bench", 0)
	if err != nil {
		tb.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := NewMemoryFile(os.NewFile(uintptr(fd), "pgalloc-bench"), MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		tb.Fatalf("NewMemoryFile: %v", err)
	}
	tb.Cleanup(mf.Destroy)
	return mf
}

// fragmentedFile allocates n regions of 64 KiB for cgroups 1..cgroups, and
// writes the first page of each region, so the host commits one page of 16
// and the other 15 stay allocated but untouched. Sparse commitment of this
// kind splits memAcct into about 2n segments.
func fragmentedFile(tb testing.TB, n, cgroups int) *MemoryFile {
	tb.Helper()
	mf := newBenchMemoryFile(tb)
	for i := range n {
		fr, err := mf.Allocate(64<<10, AllocOpts{Kind: usage.Anonymous, MemCgID: uint32(i%cgroups + 1)})
		if err != nil {
			tb.Fatalf("Allocate: %v", err)
		}
		bs, err := mf.MapInternal(memmap.FileRange{Start: fr.Start, End: fr.Start + uint64(hostarch.PageSize)}, hostarch.ReadWrite)
		if err != nil {
			tb.Fatalf("MapInternal: %v", err)
		}
		bs.Head().ToSlice()[0] = 1
	}
	return mf
}

// BenchmarkUpdateUsageOneCgroup measures what a read of memory.current or of
// memory.stat of one cgroup costs the memory file: a scan that holds f.mu.
func BenchmarkUpdateUsageOneCgroup(b *testing.B) {
	for _, n := range []int{1000, 10000, 40000} {
		b.Run(fmt.Sprintf("regions=%d", n), func(b *testing.B) {
			mf := fragmentedFile(b, n, 50)
			if err := mf.UpdateUsage(nil); err != nil {
				b.Fatal(err)
			}
			cg := map[uint32]struct{}{7: {}}
			b.ResetTimer()
			for range b.N {
				if err := mf.UpdateUsage(cg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestPerCgroupScanAccountsLikeFullScan checks, for 200 sparse regions in 7
// cgroups, that a scan restricted to one cgroup charges that cgroup the same
// bytes as a full scan, and that it charges no other cgroup.
func TestPerCgroupScanAccountsLikeFullScan(t *testing.T) {
	const regions, cgroups = 200, 7
	full := fragmentedFile(t, regions, cgroups)
	if err := full.UpdateUsage(nil); err != nil {
		t.Fatal(err)
	}
	for cg := uint32(1); cg <= cgroups; cg++ {
		part := fragmentedFile(t, regions, cgroups)
		if err := part.UpdateUsage(map[uint32]struct{}{cg: {}}); err != nil {
			t.Fatal(err)
		}
		for id := uint32(1); id <= cgroups; id++ {
			_, want := full.Accounting().CopyPerCg(id)
			_, got := part.Accounting().CopyPerCg(id)
			if id == cg && got != want {
				t.Errorf("scan of cgroup %d charged it %d bytes, a full scan %d", cg, got, want)
			}
			if id != cg && got > want {
				t.Errorf("scan of cgroup %d charged cgroup %d %d bytes, a full scan %d", cg, id, got, want)
			}
		}
	}
}
