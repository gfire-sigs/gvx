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
	"cmp"
	"math"
	"slices"
	"sort"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// blockAlign is the size unit of every allocated block.
const blockAlign = 8

// block is a free run of bytes that starts at off and has length size.
type block struct {
	off  uint64
	size uint64
}

// allocation records one allocated block. Its size is already rounded.
type allocation struct {
	size  uint64
	async bool
}

// Space allocates byte ranges inside one area of fixed size. It keeps the
// free blocks sorted by offset and merges neighbors on Free. It also keeps
// them sorted by size, so that Alloc finds the smallest fit by binary search.
// A Space has no lock. Its caller must serialize every call.
type Space struct {
	total      uint64
	free       []block               // sorted by offset; never adjacent
	bySize     []block               // the blocks of free, sorted by size and then by offset
	allocs     map[uint64]allocation // key: offset of an allocated block
	asyncQuota uint64
}

// NewSpace returns a Space of size bytes. The async quota starts at size/2.
func NewSpace(size uint64) *Space {
	s := &Space{
		total:      size,
		allocs:     make(map[uint64]allocation),
		asyncQuota: size / 2,
	}
	if size > 0 {
		s.free = []block{{off: 0, size: size}}
		s.bySize = []block{{off: 0, size: size}}
	}
	return s
}

// compareBlocks orders blocks by size, and then by offset. It is the order of bySize.
func compareBlocks(a, b block) int {
	if c := cmp.Compare(a.size, b.size); c != 0 {
		return c
	}
	return cmp.Compare(a.off, b.off)
}

// indexFree adds the free block b to bySize.
func (s *Space) indexFree(b block) {
	i, _ := slices.BinarySearchFunc(s.bySize, b, compareBlocks)
	s.bySize = slices.Insert(s.bySize, i, b)
}

// unindexFree removes the free block b from bySize. It does nothing when b is absent.
func (s *Space) unindexFree(b block) {
	if i, ok := slices.BinarySearchFunc(s.bySize, b, compareBlocks); ok {
		s.bySize = slices.Delete(s.bySize, i, i+1)
	}
}

// roundUp returns size rounded up to a multiple of blockAlign, with a
// minimum of blockAlign. It returns false when the result does not fit.
func roundUp(size uint64) (uint64, bool) {
	if size <= blockAlign {
		return blockAlign, true
	}
	if size > math.MaxUint64-(blockAlign-1) {
		return 0, false
	}
	return (size + blockAlign - 1) &^ (blockAlign - 1), true
}

// Alloc reserves size bytes, rounded up to a multiple of 8. An async
// allocation also spends the async quota. It takes the smallest free block
// that fits, and the lowest offset among equal blocks. It returns ENOSPC
// when no block fits or the async quota is too small.
func (s *Space) Alloc(size uint64, async bool) (off uint64, err error) {
	if size > s.total {
		return 0, linuxerr.ENOSPC
	}
	n, ok := roundUp(size)
	if !ok {
		return 0, linuxerr.ENOSPC
	}
	if async && s.asyncQuota < n {
		return 0, linuxerr.ENOSPC
	}
	// bySize sorts by size, then by offset. So the first block of at least n
	// bytes is the smallest fit, and it has the lowest offset among the blocks of
	// its size. The search takes O(log n) steps, even when no block fits.
	i := sort.Search(len(s.bySize), func(i int) bool { return s.bySize[i].size >= n })
	if i == len(s.bySize) {
		return 0, linuxerr.ENOSPC
	}
	b := s.bySize[i]
	s.bySize = slices.Delete(s.bySize, i, i+1)
	j := sort.Search(len(s.free), func(j int) bool { return s.free[j].off >= b.off })
	off = b.off
	if b.size == n {
		s.free = slices.Delete(s.free, j, j+1)
	} else {
		// The rest of b keeps its index in free, because no other block lies in b.
		rest := block{off: b.off + n, size: b.size - n}
		s.free[j] = rest
		s.indexFree(rest)
	}
	s.allocs[off] = allocation{size: n, async: async}
	if async {
		s.asyncQuota -= n
	}
	return off, nil
}

// Free releases the allocated block that starts at off. It returns false
// and changes nothing when no allocated block starts at off. Otherwise it
// merges the block with its free neighbors. It gives back the async quota
// when the block was async.
func (s *Space) Free(off uint64) bool {
	a, ok := s.allocs[off]
	if !ok {
		return false
	}
	delete(s.allocs, off)
	if a.async {
		s.asyncQuota += a.size
	}
	// j is the index of the first free block at or after off. The left neighbor
	// of the freed block is j-1, and the right neighbor is j.
	j := sort.Search(len(s.free), func(j int) bool { return s.free[j].off >= off })
	end := off + a.size
	left := j > 0 && s.free[j-1].off+s.free[j-1].size == off
	right := j < len(s.free) && s.free[j].off == end
	switch {
	case left && right:
		l, r := s.free[j-1], s.free[j]
		merged := block{off: l.off, size: l.size + a.size + r.size}
		s.unindexFree(l)
		s.unindexFree(r)
		s.free[j-1] = merged
		s.free = slices.Delete(s.free, j, j+1)
		s.indexFree(merged)
	case left:
		l := s.free[j-1]
		merged := block{off: l.off, size: l.size + a.size}
		s.unindexFree(l)
		s.free[j-1] = merged
		s.indexFree(merged)
	case right:
		r := s.free[j]
		merged := block{off: off, size: a.size + r.size}
		s.unindexFree(r)
		s.free[j] = merged
		s.indexFree(merged)
	default:
		b := block{off: off, size: a.size}
		s.free = slices.Insert(s.free, j, b)
		s.indexFree(b)
	}
	return true
}

// FreeAsync returns the async quota that is left.
func (s *Space) FreeAsync() uint64 {
	return s.asyncQuota
}

// Size returns the size of the space in bytes.
func (s *Space) Size() uint64 {
	return s.total
}
