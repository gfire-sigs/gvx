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

package hvcommon

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

var errTestRefused = errors.New("test: refused")

type copyBackend struct {
	mu        sync.Mutex
	refuse    func(host uintptr) bool
	failAt    uintptr
	failUnmap bool
	maps      int
	unmaps    int
	allocs    int
	frees     int
	liveGPAs  map[uint64]uintptr
}

func newCopyBackend() *copyBackend {
	return &copyBackend{liveGPAs: make(map[uint64]uintptr)}
}

func (b *copyBackend) MapHost(host uintptr, gpa uint64, size uintptr, _ bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maps++
	if b.failAt != 0 && host == b.failAt {
		return errTestExhausted
	}
	if b.refuse != nil && b.refuse(host) {
		return errTestRefused
	}
	b.liveGPAs[gpa] = size
	return nil
}

func (b *copyBackend) UnmapGPA(gpa uint64, _ uintptr) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unmaps++
	if b.failUnmap {
		return errors.New("test: unmap failed")
	}
	delete(b.liveGPAs, gpa)
	return nil
}

func (*copyBackend) RefusedMemory(err error) bool { return errors.Is(err, errTestRefused) }

func (b *copyBackend) AllocCopy(size uintptr) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.allocs++
	return make([]byte, size), nil
}

func (b *copyBackend) FreeCopy([]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.frees++
	return nil
}

type immutableROFile struct {
	memmap.File
	mem []byte
}

func (*immutableROFile) ImmutableReadOnly() bool { return true }

type mutableROFile struct {
	memmap.File
	mem []byte
}

type dummyChunkFile struct {
	memmap.File
	mem []byte
}

func (f *dummyChunkFile) TotalSize() uint64 { return uint64(len(f.mem)) }

func (f *dummyChunkFile) MapInternal(fr memmap.FileRange, _ hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

func alignedBytes(size, align int) []byte {
	raw := make([]byte, size+align)
	skip := int(-uintptr(unsafe.Pointer(&raw[0])) & uintptr(align-1))
	out := raw[skip : skip+size : skip+size]
	for i := range out {
		out[i] = byte(i%251 + 1)
	}
	return out
}

func blockOf(mem []byte) HostBlock {
	return HostBlock{
		Addr:  uintptr(unsafe.Pointer(&mem[0])),
		Len:   uintptr(len(mem)),
		Slice: mem,
	}
}

func TestImmutableReadOnlyCopyCachesAcrossReleaseAndEvictsLRU(t *testing.T) {
	const granule = 16 << 10
	mem := alignedBytes(4*granule, granule)
	base := uintptr(unsafe.Pointer(&mem[0]))

	be := newCopyBackend()
	be.refuse = func(host uintptr) bool { return host >= base && host < base+uintptr(len(mem)) }

	m := NewRegionMap(be, RegionMapConfig{
		Granule:          granule,
		Base:             testGPABase,
		Limit:            testGPABase + (1 << 30),
		MaxIdleCopyBytes: 2 * granule,
		LogPrefix:        "test",
		ErrClosed:        errTestClosed,
		ErrExhausted:     errTestExhausted,
	})

	file := &immutableROFile{mem: mem}
	chunk := func(idx int) []byte { return mem[idx*granule : (idx+1)*granule] }

	// Map chunk 0, release it: it must stay cached in the idle LRU list.
	var u1 RegionUser
	runs0, err := m.ResolvePinnedBlocks(&u1, file, []HostBlock{blockOf(chunk(0))}, false)
	if err != nil {
		t.Fatalf("resolve chunk 0: %v", err)
	}
	acq0, drop0 := u1.RecordRuns(0x100000, runs0)
	m.FinishPin(runs0, acq0, drop0)
	gpa0 := runs0[0].GPA
	m.Release(&u1)

	if be.allocs != 1 || be.frees != 0 || be.unmaps != 0 {
		t.Fatalf("after release chunk 0: allocs=%d frees=%d unmaps=%d, want 1/0/0", be.allocs, be.frees, be.unmaps)
	}
	if got := m.IdleCopyBytes(); got != granule {
		t.Fatalf("IdleCopyBytes = %d, want %d", got, granule)
	}

	// Re-resolve chunk 0 from a fresh AddressSpace: must hit the cached copy
	// with zero new allocations or MapHost calls.
	mapsBefore := be.maps
	var u2 RegionUser
	runs0Again, err := m.ResolvePinnedBlocks(&u2, file, []HostBlock{blockOf(chunk(0))}, false)
	if err != nil {
		t.Fatalf("re-resolve chunk 0: %v", err)
	}
	acq0Again, drop0Again := u2.RecordRuns(0x200000, runs0Again)
	m.FinishPin(runs0Again, acq0Again, drop0Again)
	if runs0Again[0].GPA != gpa0 || be.maps != mapsBefore || be.allocs != 1 {
		t.Fatalf("cache miss on chunk 0: gpa=%#x want=%#x maps=%d want=%d allocs=%d",
			runs0Again[0].GPA, gpa0, be.maps, mapsBefore, be.allocs)
	}
	if got := m.IdleCopyBytes(); got != 0 {
		t.Fatalf("IdleCopyBytes while chunk 0 active = %d, want 0", got)
	}
	m.Release(&u2)

	// Add chunk 1 and release it: idle list now holds [0 (LRU), 1 (MRU)].
	var u3 RegionUser
	runs1, err := m.ResolvePinnedBlocks(&u3, file, []HostBlock{blockOf(chunk(1))}, false)
	if err != nil {
		t.Fatalf("resolve chunk 1: %v", err)
	}
	acq1, drop1 := u3.RecordRuns(0x300000, runs1)
	m.FinishPin(runs1, acq1, drop1)
	m.Release(&u3)
	if got := m.IdleCopyBytes(); got != 2*granule {
		t.Fatalf("IdleCopyBytes with 0 and 1 idle = %d, want %d", got, 2*granule)
	}

	// Touch chunk 0 via non-pinned Resolve so idle order becomes [1 (LRU), 0 (MRU)].
	var uTouch RegionUser
	if _, err := m.ResolveBlocks(&uTouch, file, []HostBlock{blockOf(chunk(0))}, false); err != nil {
		t.Fatalf("touch chunk 0: %v", err)
	}
	m.Release(&uTouch)

	// Map and release chunk 2: budget is 2*granule, so chunk 1 (LRU) must evict,
	// while chunk 0 and chunk 2 remain cached.
	var u4 RegionUser
	runs2, err := m.ResolvePinnedBlocks(&u4, file, []HostBlock{blockOf(chunk(2))}, false)
	if err != nil {
		t.Fatalf("resolve chunk 2: %v", err)
	}
	acq2, drop2 := u4.RecordRuns(0x400000, runs2)
	m.FinishPin(runs2, acq2, drop2)
	m.Release(&u4)

	if be.frees != 1 || be.unmaps != 1 {
		t.Fatalf("after chunk 2 eviction: frees=%d unmaps=%d, want 1/1", be.frees, be.unmaps)
	}
	if got := m.IdleCopyBytes(); got != 2*granule {
		t.Fatalf("IdleCopyBytes after eviction = %d, want %d", got, 2*granule)
	}

	// Verify chunk 0 is still cached and holds exact bytes.
	mapsBefore = be.maps
	var uCheck RegionUser
	runsCheck, err := m.ResolveBlocks(&uCheck, file, []HostBlock{blockOf(chunk(0))}, false)
	if err != nil {
		t.Fatalf("re-resolve chunk 0 after eviction of chunk 1: %v", err)
	}
	if be.maps != mapsBefore || runsCheck[0].GPA != gpa0 {
		t.Fatalf("chunk 0 was evicted instead of LRU chunk 1: maps=%d want=%d", be.maps, mapsBefore)
	}
	rs := m.RegionsOfForTest(file)
	found0 := false
	for _, r := range rs {
		if r.GPA() == gpa0 {
			found0 = true
			if !bytes.Equal(r.Copied(), chunk(0)) {
				t.Fatal("cached copy bytes for chunk 0 changed")
			}
		}
	}
	if !found0 {
		t.Fatal("chunk 0 region missing")
	}
	m.Release(&uCheck)

	// A non-immutable read-only file must still drop immediately on Release.
	mutMem := alignedBytes(granule, granule)
	mutBase := uintptr(unsafe.Pointer(&mutMem[0]))
	be.refuse = func(host uintptr) bool {
		return (host >= base && host < base+uintptr(len(mem))) ||
			(host >= mutBase && host < mutBase+uintptr(len(mutMem)))
	}
	mutFile := &mutableROFile{mem: mutMem}
	freesBefore := be.frees
	var uMut RegionUser
	if _, err := m.ResolveBlocks(&uMut, mutFile, []HostBlock{blockOf(mutMem)}, false); err != nil {
		t.Fatalf("resolve mutable RO file: %v", err)
	}
	m.Release(&uMut)
	if be.frees != freesBefore+1 {
		t.Fatalf("mutable RO file was not freed on Release: frees=%d want=%d", be.frees, freesBefore+1)
	}

	// Registering a new ChunkedFile calls evictIdleLocked and drains idle copies.
	cf := &dummyChunkFile{mem: alignedBytes(granule, granule)}
	var uChunk RegionUser
	if _, err := m.ResolveBlocks(&uChunk, cf, []HostBlock{blockOf(cf.mem)}, true); err != nil {
		t.Fatalf("resolve ChunkedFile: %v", err)
	}
	if got := m.IdleCopyBytes(); got != 0 {
		t.Fatalf("IdleCopyBytes after new ChunkedFile = %d, want 0", got)
	}
	m.Release(&uChunk)
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestResolvePinnedPartialErrorRollsBackFreshRegions(t *testing.T) {
	const granule = 16 << 10
	memA := alignedBytes(granule, granule)
	memB := alignedBytes(granule, granule)

	be := newCopyBackend()
	be.failAt = uintptr(unsafe.Pointer(&memB[0]))

	m := NewRegionMap(be, RegionMapConfig{
		Granule:      granule,
		Base:         testGPABase,
		Limit:        testGPABase + (1 << 30),
		LogPrefix:    "test",
		ErrClosed:    errTestClosed,
		ErrExhausted: errTestExhausted,
	})

	file := &mutableROFile{mem: memA}
	var u RegionUser
	_, err := m.ResolvePinnedBlocks(&u, file, []HostBlock{blockOf(memA), blockOf(memB)}, true)
	if err == nil {
		t.Fatal("ResolvePinnedBlocks unexpectedly succeeded")
	}
	if got := m.RegionCount(); got != 0 {
		t.Fatalf("RegionCount after partial ResolvePinned error = %d, want 0", got)
	}
	if be.unmaps != 1 {
		t.Fatalf("unmaps after partial ResolvePinned error = %d, want 1", be.unmaps)
	}
}

func TestCoverLockedMultiGapExhaustionDoesNotDoubleDropOrCorruptGPA(t *testing.T) {
	const granule = 16 << 10
	mem := alignedBytes(3*granule, granule)
	be := newCopyBackend()

	// Exactly two granules of GPA space: chunk 1 stays busy (1 granule), leaving
	// 1 granule free. Resolving [0, 3*granule) creates two gaps: [0, granule)
	// and [2*granule, 3*granule). Gap 0 takes the last granule and gap 1 must
	// fail with errTestExhausted without double-dropping gap 0.
	m := NewRegionMap(be, RegionMapConfig{
		Granule:      granule,
		Base:         testGPABase,
		Limit:        testGPABase + 2*granule,
		LogPrefix:    "test",
		ErrClosed:    errTestClosed,
		ErrExhausted: errTestExhausted,
	})

	file := &mutableROFile{mem: mem}
	var uBusy RegionUser
	runsBusy, err := m.ResolvePinnedBlocks(&uBusy, file, []HostBlock{blockOf(mem[granule : 2*granule])}, true)
	if err != nil {
		t.Fatalf("map busy middle granule: %v", err)
	}
	acqBusy, dropBusy := uBusy.RecordRuns(0x100000, runsBusy)
	m.FinishPin(runsBusy, acqBusy, dropBusy)

	var uFail RegionUser
	_, err = m.ResolvePinnedBlocks(&uFail, file, []HostBlock{blockOf(mem)}, true)
	if !errors.Is(err, errTestExhausted) {
		t.Fatalf("multi-gap resolve = %v, want errTestExhausted", err)
	}
	if got := m.RegionCount(); got != 1 {
		t.Fatalf("RegionCount after multi-gap exhaustion = %d, want 1 (busy middle only)", got)
	}
	if be.unmaps != 1 {
		t.Fatalf("unmaps after multi-gap exhaustion = %d, want 1 (no double drop)", be.unmaps)
	}

	// Freeing the busy region must return the GPA allocator to a single clean empty free list.
	m.Release(&uBusy)
	free, next := m.AllocatorStateForTest()
	if len(free) != 0 || next != testGPABase {
		t.Fatalf("GPA allocator corrupted after rollback: free=%+v next=%#x want empty/%#x", free, next, testGPABase)
	}
}

func TestTightGPADoesNotDetachActiveIdleOwner(t *testing.T) {
	const granule = 16 << 10
	mem := alignedBytes(3*granule, granule)
	base := uintptr(unsafe.Pointer(&mem[0]))
	be := newCopyBackend()
	be.refuse = func(host uintptr) bool { return host >= base && host < base+uintptr(len(mem)) }

	// Tight GPA space: room for only 1 granule at a time.
	m := NewRegionMap(be, RegionMapConfig{
		Granule:          granule,
		Base:             testGPABase,
		Limit:            testGPABase + granule,
		MaxIdleCopyBytes: 2 * granule,
		LogPrefix:        "test",
		ErrClosed:        errTestClosed,
		ErrExhausted:     errTestExhausted,
	})

	file := &immutableROFile{mem: mem}
	var u1 RegionUser
	if _, err := m.ResolveBlocks(&u1, file, []HostBlock{blockOf(mem[:granule])}, false); err != nil {
		t.Fatalf("resolve chunk 0: %v", err)
	}
	m.Release(&u1)
	if got := m.IdleCopyBytes(); got != granule {
		t.Fatalf("IdleCopyBytes = %d, want %d", got, granule)
	}

	// Resolving chunk 2 on the same owner evicts chunk 0; the owner must remain
	// attached in m.owners so chunk 2 is tracked and freed on Close.
	var u2 RegionUser
	runs2, err := m.ResolveBlocks(&u2, file, []HostBlock{blockOf(mem[2*granule : 3*granule])}, false)
	if err != nil {
		t.Fatalf("resolve chunk 2 under tight GPA: %v", err)
	}
	if rs := m.RegionsOfForTest(file); len(rs) != 1 || rs[0].GPA() != runs2[0].GPA {
		t.Fatalf("owner detached or missing chunk 2: regions=%+v", rs)
	}
	m.Release(&u2)
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if be.frees != be.allocs {
		t.Fatalf("leaked private copies after Close: allocs=%d frees=%d", be.allocs, be.frees)
	}
}

func TestIdleCopyBoundaryCasesAndUnmapFailure(t *testing.T) {
	const granule = 16 << 10

	t.Run("zero_budget_disables_caching", func(t *testing.T) {
		mem := alignedBytes(granule, granule)
		base := uintptr(unsafe.Pointer(&mem[0]))
		be := newCopyBackend()
		be.refuse = func(host uintptr) bool { return host >= base && host < base+uintptr(len(mem)) }
		m := NewRegionMap(be, RegionMapConfig{
			Granule:          granule,
			Base:             testGPABase,
			Limit:            testGPABase + (1 << 20),
			MaxIdleCopyBytes: 0,
		})
		file := &immutableROFile{mem: mem}
		var u RegionUser
		if _, err := m.ResolveBlocks(&u, file, []HostBlock{blockOf(mem)}, false); err != nil {
			t.Fatal(err)
		}
		m.Release(&u)
		if be.frees != 1 || m.IdleCopyBytes() != 0 {
			t.Fatalf("with zero budget: frees=%d idleBytes=%d, want 1 and 0", be.frees, m.IdleCopyBytes())
		}
	})

	t.Run("region_larger_than_budget_drops_immediately", func(t *testing.T) {
		mem := alignedBytes(2*granule, granule)
		base := uintptr(unsafe.Pointer(&mem[0]))
		be := newCopyBackend()
		be.refuse = func(host uintptr) bool { return host >= base && host < base+uintptr(len(mem)) }
		m := NewRegionMap(be, RegionMapConfig{
			Granule:          granule,
			Base:             testGPABase,
			Limit:            testGPABase + (1 << 20),
			MaxIdleCopyBytes: granule,
		})
		file := &immutableROFile{mem: mem}
		var u RegionUser
		if _, err := m.ResolveBlocks(&u, file, []HostBlock{blockOf(mem)}, false); err != nil {
			t.Fatal(err)
		}
		m.Release(&u)
		if be.frees != 1 || m.IdleCopyBytes() != 0 {
			t.Fatalf("oversized region: frees=%d idleBytes=%d, want 1 and 0", be.frees, m.IdleCopyBytes())
		}
	})

	t.Run("unmap_error_during_lru_eviction_terminates", func(t *testing.T) {
		mem := alignedBytes(2*granule, granule)
		base := uintptr(unsafe.Pointer(&mem[0]))
		be := newCopyBackend()
		be.refuse = func(host uintptr) bool { return host >= base && host < base+uintptr(len(mem)) }
		m := NewRegionMap(be, RegionMapConfig{
			Granule:          granule,
			Base:             testGPABase,
			Limit:            testGPABase + (1 << 20),
			MaxIdleCopyBytes: granule,
		})
		file := &immutableROFile{mem: mem}
		var u1, u2 RegionUser
		if _, err := m.ResolveBlocks(&u1, file, []HostBlock{blockOf(mem[:granule])}, false); err != nil {
			t.Fatal(err)
		}
		m.Release(&u1)
		if _, err := m.ResolveBlocks(&u2, file, []HostBlock{blockOf(mem[granule:])}, false); err != nil {
			t.Fatal(err)
		}
		be.failUnmap = true
		m.Release(&u2)
		if got := m.IdleCopyBytes(); got != granule {
			t.Fatalf("IdleCopyBytes after eviction with UnmapGPA error = %d, want %d", got, granule)
		}
	})
}
