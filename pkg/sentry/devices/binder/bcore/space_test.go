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
	"errors"
	"maps"
	"math"
	"math/rand"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// FreeBytes returns the sum of the sizes of the free blocks. Only the tests use
// it, so it lives in this file.
func (s *Space) FreeBytes() uint64 {
	var sum uint64
	for _, b := range s.free {
		sum += b.size
	}
	return sum
}

// mustAlloc returns the offset of a successful Alloc call.
func mustAlloc(t *testing.T, s *Space, size uint64, async bool) uint64 {
	t.Helper()
	off, err := s.Alloc(size, async)
	if err != nil {
		t.Fatalf("Alloc(%d, %v) error = %v, want nil", size, async, err)
	}
	return off
}

func TestSpaceBestFit(t *testing.T) {
	s := NewSpace(4096)
	mustAlloc(t, s, 100, false) // rounds to 104 bytes at offset 0
	b := mustAlloc(t, s, 200, false)
	mustAlloc(t, s, 300, false)
	d := mustAlloc(t, s, 400, false)
	if !s.Free(b) || !s.Free(d) {
		t.Fatal("Free of an allocated block returned false")
	}
	// The 200-byte free block is the smallest block that fits 150 bytes.
	if got := mustAlloc(t, s, 150, false); got != b {
		t.Errorf("Alloc(150) = %d, want %d, the offset of the 200-byte block", got, b)
	}
}

func TestSpaceLowestOnTie(t *testing.T) {
	s := NewSpace(64)
	for range 8 {
		mustAlloc(t, s, 8, false) // fills offsets 0, 8, ..., 56
	}
	// Both free blocks have 8 bytes and stay apart from each other.
	if !s.Free(40) || !s.Free(16) {
		t.Fatal("Free of an allocated block returned false")
	}
	if got := mustAlloc(t, s, 8, false); got != 16 {
		t.Errorf("first Alloc(8) = %d, want 16, the lower of two equal blocks", got)
	}
	if got := mustAlloc(t, s, 8, false); got != 40 {
		t.Errorf("second Alloc(8) = %d, want 40", got)
	}
}

func TestSpaceMerge(t *testing.T) {
	orders := [][3]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	for _, order := range orders {
		s := NewSpace(24)
		var offs [3]uint64
		for i := range offs {
			offs[i] = mustAlloc(t, s, 8, false)
		}
		for _, i := range order {
			if !s.Free(offs[i]) {
				t.Fatalf("order %v: Free(%d) returned false", order, offs[i])
			}
		}
		if got, err := s.Alloc(24, false); err != nil || got != 0 {
			t.Errorf("order %v: Alloc(24) = (%d, %v), want (0, nil)", order, got, err)
		}
	}
}

func TestSpaceRounding(t *testing.T) {
	s := NewSpace(4096)
	first := mustAlloc(t, s, 0, false)
	second := mustAlloc(t, s, 1, false)
	if second != first+8 {
		t.Errorf("Alloc(1) = %d, want %d: Alloc(0) must use 8 bytes", second, first+8)
	}
	if got, want := s.FreeBytes(), uint64(4096-16); got != want {
		t.Errorf("FreeBytes() = %d, want %d", got, want)
	}

	// A size near the top of uint64 must fail without wrapping around.
	big := NewSpace(math.MaxUint64)
	for _, size := range []uint64{math.MaxUint64, math.MaxUint64 - 6, math.MaxUint64 - 2} {
		if _, err := big.Alloc(size, false); !errors.Is(err, linuxerr.ENOSPC) {
			t.Errorf("Alloc(%#x, false) error = %v, want ENOSPC", size, err)
		}
	}
}

func TestSpaceZeroSize(t *testing.T) {
	s := NewSpace(0)
	for _, size := range []uint64{0, 1, 8} {
		for _, async := range []bool{false, true} {
			if _, err := s.Alloc(size, async); !errors.Is(err, linuxerr.ENOSPC) {
				t.Errorf("Alloc(%d, %v) error = %v, want ENOSPC", size, async, err)
			}
		}
	}
	if s.FreeBytes() != 0 || s.FreeAsync() != 0 {
		t.Errorf("NewSpace(0) has FreeBytes() = %d and FreeAsync() = %d, want 0 and 0", s.FreeBytes(), s.FreeAsync())
	}
}

func TestSpaceAsyncQuota(t *testing.T) {
	s := NewSpace(1024)
	if got := s.FreeAsync(); got != 512 {
		t.Fatalf("FreeAsync() = %d, want 512", got)
	}
	asyncOff := mustAlloc(t, s, 512, true)
	if _, err := s.Alloc(8, true); !errors.Is(err, linuxerr.ENOSPC) {
		t.Errorf("Alloc(8, true) error = %v, want ENOSPC", err)
	}
	if got := s.FreeAsync(); got != 0 {
		t.Errorf("FreeAsync() after the refused allocation = %d, want 0", got)
	}
	mustAlloc(t, s, 8, false)
	if !s.Free(asyncOff) {
		t.Fatal("Free of the async block returned false")
	}
	if got := s.FreeAsync(); got != 512 {
		t.Errorf("FreeAsync() after Free = %d, want 512", got)
	}
}

func TestSpaceDoubleFree(t *testing.T) {
	s := NewSpace(1024)
	off := mustAlloc(t, s, 64, true)
	inside := mustAlloc(t, s, 64, false)
	if !s.Free(off) {
		t.Fatal("first Free returned false")
	}
	freeBytes, freeQuota := s.FreeBytes(), s.FreeAsync()
	if s.Free(off) {
		t.Error("second Free of the same offset returned true")
	}
	if s.Free(inside + 8) {
		t.Error("Free of an offset inside an allocated block returned true")
	}
	if s.FreeBytes() != freeBytes || s.FreeAsync() != freeQuota {
		t.Errorf("refused Free changed state: FreeBytes %d to %d, FreeAsync %d to %d",
			freeBytes, s.FreeBytes(), freeQuota, s.FreeAsync())
	}
}

// modelRound is the rounding rule of the design, written apart from Space.
func modelRound(size uint64) uint64 {
	if size < 8 {
		return 8
	}
	return (size + 7) / 8 * 8
}

// longestFree returns the length of the longest run of unused bytes.
func longestFree(used []bool) uint64 {
	var best, run uint64
	for _, u := range used {
		if u {
			run = 0
			continue
		}
		run++
		best = max(best, run)
	}
	return best
}

// spaceModel is the model of a Space: the live blocks and a map of the used bytes.
type spaceModel struct {
	total uint64
	sizes map[uint64]uint64 // key: offset, value: rounded size
	async map[uint64]bool   // key: offset of an async block
	used  []bool            // byte map: true when a block covers the byte
}

// newSpaceModel returns the model of an empty Space of total bytes.
func newSpaceModel(total uint64) *spaceModel {
	return &spaceModel{
		total: total,
		sizes: make(map[uint64]uint64),
		async: make(map[uint64]bool),
		used:  make([]bool, total),
	}
}

// add records the block of n bytes at off.
func (m *spaceModel) add(off, n uint64, async bool) {
	for b := off; b < off+n; b++ {
		m.used[b] = true
	}
	m.sizes[off] = n
	m.async[off] = async
}

// release removes the block at off.
func (m *spaceModel) release(off uint64) {
	for b := off; b < off+m.sizes[off]; b++ {
		m.used[b] = false
	}
	delete(m.sizes, off)
	delete(m.async, off)
}

// randomBlock returns the offset of a random live block. At least one block must
// be live.
func (m *spaceModel) randomBlock(rng *rand.Rand) uint64 {
	keys := slices.Sorted(maps.Keys(m.sizes))
	return keys[rng.Intn(len(keys))]
}

// free frees off in s. It fails the test unless s frees exactly the start of a
// live block. It reports whether s freed a block.
func (m *spaceModel) free(t *testing.T, op int, s *Space, off uint64) bool {
	t.Helper()
	_, isStart := m.sizes[off]
	if got := s.Free(off); got != isStart {
		t.Fatalf("op %d: Free(%d) = %v, want %v", op, off, got, isStart)
	}
	if isStart {
		m.release(off)
	}
	return isStart
}

// check compares s with the model after operation op.
func (m *spaceModel) check(t *testing.T, op int, s *Space) {
	t.Helper()
	var allocated uint64
	for off, n := range m.sizes {
		if n == 0 || off > m.total || n > m.total-off {
			t.Fatalf("op %d: allocated block [%d, %d) is outside the space", op, off, off+n)
		}
		allocated += n
	}
	var usedBytes uint64
	for _, u := range m.used {
		if u {
			usedBytes++
		}
	}
	if usedBytes != allocated {
		t.Fatalf("op %d: byte map has %d used bytes, model has %d", op, usedBytes, allocated)
	}
	m.checkTotals(t, op, s)
	m.checkFreeBlocks(t, op, s)
}

// checkTotals compares the free bytes and the async quota of s with the model.
func (m *spaceModel) checkTotals(t *testing.T, op int, s *Space) {
	t.Helper()
	var allocated, asyncBytes uint64
	for off, n := range m.sizes {
		allocated += n
		if m.async[off] {
			asyncBytes += n
		}
	}
	if got, want := s.FreeBytes(), m.total-allocated; got != want {
		t.Fatalf("op %d: FreeBytes() = %d, want %d", op, got, want)
	}
	if got, want := s.FreeAsync(), m.total/2-asyncBytes; got != want {
		t.Fatalf("op %d: FreeAsync() = %d, want %d", op, got, want)
	}
}

// checkFreeBlocks verifies both lists of free blocks of s. The blocks are sorted
// and apart, and they cover no used byte of the model.
func (m *spaceModel) checkFreeBlocks(t *testing.T, op int, s *Space) {
	t.Helper()
	for i, b := range s.free {
		if b.size == 0 || b.off > m.total || b.size > m.total-b.off {
			t.Fatalf("op %d: free block [%d, %d) is outside the space", op, b.off, b.off+b.size)
		}
		if i > 0 {
			prev := s.free[i-1]
			if prev.off+prev.size >= b.off {
				t.Fatalf("op %d: free blocks [%d, %d) and [%d, %d) overlap, touch, or are unsorted",
					op, prev.off, prev.off+prev.size, b.off, b.off+b.size)
			}
		}
		for x := b.off; x < b.off+b.size; x++ {
			if m.used[x] {
				t.Fatalf("op %d: free block [%d, %d) covers allocated byte %d", op, b.off, b.off+b.size, x)
			}
		}
	}
	// bySize must hold the same blocks as free, in the order of compareBlocks.
	want := slices.Clone(s.free)
	slices.SortFunc(want, compareBlocks)
	if !slices.Equal(s.bySize, want) {
		t.Fatalf("op %d: bySize = %v, want %v", op, s.bySize, want)
	}
}

// fillHoles allocates blocks of size bytes until s is full, and then frees every
// other block. The holes are isolated, so each one is a free block of size bytes.
// It returns the number of holes.
func fillHoles(tb testing.TB, s *Space, size uint64) int {
	tb.Helper()
	var offs []uint64
	for {
		off, err := s.Alloc(size, false)
		if err != nil {
			break
		}
		offs = append(offs, off)
	}
	holes := 0
	for i := 0; i < len(offs); i += 2 {
		if !s.Free(offs[i]) {
			tb.Fatalf("Free(%d) = false, want true", offs[i])
		}
		holes++
	}
	return holes
}

// refusedCases are the spaces of the refused-allocation tests and the benchmark.
// AllBlocks is a 4 MiB space full of 8-byte blocks, so it has 262144 holes. PendingCap
// is a space of maxPendingTxns live blocks, which is the most that one target allows,
// with one hole between each pair of them.
var refusedCases = []struct {
	name string
	size uint64
}{
	{"AllBlocks", 4 << 20},
	{"PendingCap", 2 * maxPendingTxns * blockAlign},
}

// TestSpaceRefusedAllocCost verifies a refused Alloc in a space with many holes. A
// refused call must not scan the holes. In the best of three batches of 2000 calls,
// each refused call must take less than 10 microseconds.
func TestSpaceRefusedAllocCost(t *testing.T) {
	for _, tc := range refusedCases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSpace(tc.size)
			holes := fillHoles(t, s, blockAlign)
			const batch = 2000
			best := time.Duration(math.MaxInt64)
			for range 3 {
				start := time.Now()
				for range batch {
					if _, err := s.Alloc(2*blockAlign, false); err == nil {
						t.Fatal("Alloc of 16 bytes succeeded without a hole of 16 bytes")
					}
				}
				best = min(best, time.Since(start)/batch)
			}
			t.Logf("%d holes, refused Alloc takes %v per call", holes, best)
			if best > 10*time.Microsecond {
				t.Errorf("refused Alloc takes %v per call with %d holes, want less than 10 microseconds", best, holes)
			}
		})
	}
}

// BenchmarkSpaceRefusedAlloc measures a refused Alloc in each space of refusedCases.
func BenchmarkSpaceRefusedAlloc(b *testing.B) {
	for _, tc := range refusedCases {
		b.Run(tc.name, func(b *testing.B) {
			s := NewSpace(tc.size)
			fillHoles(b, s, blockAlign)
			b.ResetTimer()
			for range b.N {
				if _, err := s.Alloc(2*blockAlign, false); err == nil {
					b.Fatal("Alloc of 16 bytes succeeded without a hole of 16 bytes")
				}
			}
		})
	}
}

// alloc runs one Alloc of size bytes on s and adds the block to the model. A
// refused call must have no room in the model. The block must lie inside the
// space, and it must not overlap a live block. It reports whether Alloc succeeded.
func (m *spaceModel) alloc(t *testing.T, op int, s *Space, size uint64, isAsync bool) bool {
	t.Helper()
	want := modelRound(size)
	quota := s.FreeAsync()
	off, err := s.Alloc(size, isAsync)
	if err != nil {
		if !errors.Is(err, linuxerr.ENOSPC) {
			t.Fatalf("op %d: Alloc(%d) error = %v, want ENOSPC", op, size, err)
		}
		if longestFree(m.used) >= want && (!isAsync || quota >= want) {
			t.Fatalf("op %d: Alloc(%d, %v) returned ENOSPC with a free run of %d bytes and quota %d",
				op, size, isAsync, longestFree(m.used), quota)
		}
		return false
	}
	if off > m.total || want > m.total-off {
		t.Fatalf("op %d: Alloc(%d) = %d puts [%d, %d) outside the space", op, size, off, off, off+want)
	}
	for b := off; b < off+want; b++ {
		if m.used[b] {
			t.Fatalf("op %d: Alloc(%d) = %d overlaps an allocated block at byte %d", op, size, off, b)
		}
	}
	m.add(off, want, isAsync)
	return true
}

func TestSpaceModel(t *testing.T) {
	const total uint64 = 4096
	const ops = 10000
	rng := rand.New(rand.NewSource(1))
	s := NewSpace(total)
	m := newSpaceModel(total)
	var allocOK, allocFull, freeOK, freeNo int

	for op := range ops {
		switch r := rng.Intn(10); {
		case r < 6:
			size := uint64(rng.Intn(700))
			isAsync := rng.Intn(4) == 0
			if m.alloc(t, op, s, size, isAsync) {
				allocOK++
			} else {
				allocFull++
			}
		case r < 9 && len(m.sizes) > 0:
			off := m.randomBlock(rng)
			if !s.Free(off) {
				t.Fatalf("op %d: Free(%d) returned false for an allocated block", op, off)
			}
			m.release(off)
			freeOK++
		default:
			if m.free(t, op, s, uint64(rng.Intn(int(total)))) {
				freeOK++
			} else {
				freeNo++
			}
		}
		m.check(t, op, s)
	}

	t.Logf("alloc ok %d, alloc ENOSPC %d, free ok %d, free refused %d", allocOK, allocFull, freeOK, freeNo)
	if allocOK == 0 || allocFull == 0 || freeOK == 0 || freeNo == 0 {
		t.Fatalf("model test skipped a path: alloc ok %d, alloc ENOSPC %d, free ok %d, free refused %d",
			allocOK, allocFull, freeOK, freeNo)
	}
}

// refRun is a run of unused bytes of the byte map of the reference.
type refRun struct{ off, size uint64 }

// refRuns returns the runs of unused bytes in used, in order of offset.
func refRuns(used []bool) []refRun {
	var runs []refRun
	for i := 0; i < len(used); {
		if used[i] {
			i++
			continue
		}
		start := i
		for i < len(used) && !used[i] {
			i++
		}
		runs = append(runs, refRun{off: uint64(start), size: uint64(i - start)})
	}
	return runs
}

// refBestFit returns the offset of the smallest run that holds n bytes. Among
// equal runs it returns the lowest offset. It returns false when no run fits.
func refBestFit(runs []refRun, n uint64) (uint64, bool) {
	var best refRun
	found := false
	for _, r := range runs {
		if r.size >= n && (!found || r.size < best.size) {
			best, found = r, true
		}
	}
	return best.off, found
}

// refFirstFit returns the offset of the first run in offset order that holds n
// bytes. It returns false when no run fits.
func refFirstFit(runs []refRun, n uint64) (uint64, bool) {
	for _, r := range runs {
		if r.size >= n {
			return r.off, true
		}
	}
	return 0, false
}

// refCounts counts the results of the Alloc and Free calls of
// TestSpaceMatchesReference.
type refCounts struct {
	allocOK, allocFull, freeOK, freeNo int
	exact                              int // a run had the exact size of the block
	notFirst                           int // the best fit was not the first fit
}

// refAlloc runs one Alloc of size bytes on s. The byte map of m picks the block
// with the best-fit rule over all free runs. Alloc must return the same offset, or
// ENOSPC when no run fits or the async quota is too small.
func (m *spaceModel) refAlloc(t *testing.T, op int, s *Space, size uint64, isAsync bool, c *refCounts) {
	t.Helper()
	n := modelRound(size)
	runs := refRuns(m.used)
	quota := s.FreeAsync()
	want, fits := refBestFit(runs, n)
	if isAsync && quota < n {
		fits = false
	}
	got, err := s.Alloc(size, isAsync)
	if !fits {
		if !errors.Is(err, linuxerr.ENOSPC) {
			t.Fatalf("op %d: Alloc(%d, %v) = %d, %v; want ENOSPC", op, size, isAsync, got, err)
		}
		c.allocFull++
		return
	}
	if err != nil {
		t.Fatalf("op %d: Alloc(%d, %v) error = %v, want offset %d", op, size, isAsync, err, want)
	}
	if got != want {
		t.Fatalf("op %d: Alloc(%d, %v) = %d, reference = %d", op, size, isAsync, got, want)
	}
	c.allocOK++
	if slices.ContainsFunc(runs, func(r refRun) bool { return r.size == n }) {
		c.exact++
	}
	if first, _ := refFirstFit(runs, n); first != want {
		c.notFirst++
	}
	m.add(got, n, isAsync)
}

// TestSpaceMatchesReference runs random Alloc and Free calls on a Space and on a
// byte map. The byte map picks each block with the best-fit rule over all free
// runs. Each offset that Alloc returns must match the reference.
func TestSpaceMatchesReference(t *testing.T) {
	const total uint64 = 4096
	const ops = 20000
	rng := rand.New(rand.NewSource(3))
	s := NewSpace(total)
	m := newSpaceModel(total)
	common := []uint64{8, 16, 24, 32, 48, 64, 96, 128, 256}
	var c refCounts

	for op := range ops {
		if rng.Intn(10) < 6 {
			size := uint64(1 + rng.Intn(700))
			if rng.Intn(2) == 0 {
				size = common[rng.Intn(len(common))]
			}
			isAsync := rng.Intn(4) == 0
			m.refAlloc(t, op, s, size, isAsync, &c)
		} else {
			var off uint64
			if len(m.sizes) > 0 && rng.Intn(4) != 0 {
				off = m.randomBlock(rng)
			} else {
				off = uint64(rng.Intn(int(total)))
			}
			if m.free(t, op, s, off) {
				c.freeOK++
			} else {
				c.freeNo++
			}
		}
		m.checkTotals(t, op, s)
	}

	t.Logf("alloc ok %d, alloc ENOSPC %d, free ok %d, free refused %d, exact fit %d, first fit not chosen %d",
		c.allocOK, c.allocFull, c.freeOK, c.freeNo, c.exact, c.notFirst)
	if slices.Contains([]int{c.allocOK, c.allocFull, c.freeOK, c.freeNo, c.exact, c.notFirst}, 0) {
		t.Fatalf("reference test skipped a path: alloc ok %d, alloc ENOSPC %d, free ok %d, free refused %d, exact fit %d, first fit not chosen %d",
			c.allocOK, c.allocFull, c.freeOK, c.freeNo, c.exact, c.notFirst)
	}
}
