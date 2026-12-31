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
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// Specification of coalesceScanRangeLocked(maseg, unscannedStart, memCgIDs).
// Call a page "wanted" when its segment is neither waste nor known committed
// and, when memCgIDs is set, belongs to one of its cgroups. Let S be
// max(maseg.Start, unscannedStart) and W the end of the window,
// min(end of the chunk of S, S + maxCoalescedScanWindow). The result [S, E)
// satisfies:
//
//	Soundness (S1): E <= W, or E is the end of maseg.
//	Soundness (S2): E is the end of a wanted page, clipped to W.
//	Completeness (C): every wanted page below W that a chain of gaps reaches
//	    lies in [S, E). A chain starts at the end of maseg, and a gap is the
//	    distance between the end of the range so far and the next wanted page.
//	Tightness (T): that distance is at most maxCoalescedScanBridge. The range
//	    never spans a run of unwanted pages that is longer than the bridge.
//
// S1, S2 and C protect the commit accounting, because they decide which pages
// the scan asks the host about. T bounds the number of pages that the scan
// asks about without need. The tests check these by enumeration of all
// sequences of at most scanSeqLen segments over a finite alphabet, which is the
// bound of the claim.

const (
	pg          = 4 << 10
	scanSeqLen  = 4
	scanSeqLenS = 3 // with -short
)

type segKind int

const (
	kindScan      segKind = iota // uncommitted, cgroup 1
	kindCommitted                // known committed, cgroup 1
	kindWaste                    // waste
	kindOther                    // uncommitted, cgroup 2
	numKinds
)

type segSpec struct {
	gapBefore uint64 // unallocated bytes before the segment
	length    uint64
	kind      segKind
}

func (s segSpec) String() string {
	return fmt.Sprintf("{gap %dK len %dK kind %d}", s.gapBefore>>10, s.length>>10, s.kind)
}

func (k segKind) info() memAcctInfo {
	switch k {
	case kindScan:
		return memAcctInfo{kind: usage.Anonymous, memCgID: 1}
	case kindCommitted:
		return memAcctInfo{kind: usage.Anonymous, memCgID: 1, knownCommitted: true}
	case kindWaste:
		return memAcctInfo{kind: usage.System, wasteOrReleasing: true}
	}
	return memAcctInfo{kind: usage.Anonymous, memCgID: 2}
}

func (k segKind) wanted(cgs map[uint32]struct{}) bool {
	in := k.info()
	if in.wasteOrReleasing || in.knownCommitted {
		return false
	}
	if cgs == nil {
		return true
	}
	_, ok := cgs[in.memCgID]
	return ok
}

// buildSegs inserts the segments from base on and returns the page bitmap of
// wanted pages, indexed from base.
func buildSegs(f *MemoryFile, base uint64, segs []segSpec, cgs map[uint32]struct{}) (wanted []bool, first memAcctIterator) {
	pos := base
	var firstStart uint64
	for i, s := range segs {
		pos += s.gapBefore
		r := memmap.FileRange{Start: pos, End: pos + s.length}
		f.memAcct.Insert(f.memAcct.FindGap(r.Start), r, s.kind.info())
		if i == 0 {
			firstStart = r.Start
		}
		pos = r.End
	}
	wanted = make([]bool, (pos-base)/pg+1)
	for _, seg := range allSegments(f) {
		w := seg.kind.wanted(cgs)
		for p := seg.r.Start; p < seg.r.End; p += pg {
			wanted[(p-base)/pg] = w
		}
	}
	return wanted, f.memAcct.LowerBoundSegment(firstStart)
}

type placedSeg struct {
	r    memmap.FileRange
	kind segKind
}

func allSegments(f *MemoryFile) []placedSeg {
	var out []placedSeg
	for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
		in := s.ValuePtr()
		k := kindOther
		switch {
		case in.wasteOrReleasing:
			k = kindWaste
		case in.knownCommitted:
			k = kindCommitted
		case in.memCgID == 1:
			k = kindScan
		}
		out = append(out, placedSeg{s.Range(), k})
	}
	return out
}

// checkCoalesce checks S1, S2 and C, and also T when tight is true.
func checkCoalesce(base uint64, segs []segSpec, cgs map[uint32]struct{}, tight bool) error {
	var f MemoryFile
	f.mu.Lock()
	defer f.mu.Unlock()
	wanted, maseg := buildSegs(&f, base, segs, cgs)
	if !maseg.Ok() || !maseg.ValuePtr().kindWanted(cgs) {
		return nil // the scan loop never starts a range at an unwanted segment
	}
	got := f.coalesceScanRangeLocked(maseg, 0, cgs)
	first := maseg.Range()
	if got.Start != first.Start {
		return fmt.Errorf("start %d, want %d", got.Start, first.Start)
	}
	maxEnd := min((got.Start&^chunkMask)+chunkSize, got.Start+maxCoalescedScanWindow)
	if got.End > maxEnd && got.End != first.End {
		return fmt.Errorf("S1: end %d passes the window %d", got.End, maxEnd)
	}
	// Model: greedy extension over the page bitmap.
	pageOf := func(a uint64) uint64 { return (a - base) / pg }
	end := min(first.End, maxEnd)
	if first.End < maxEnd {
		for {
			q := pageOf(end)
			var next uint64
			found := false
			for p := q; p < uint64(len(wanted)) && base+p*pg < maxEnd; p++ {
				if wanted[p] {
					next, found = p, true
					break
				}
			}
			if !found {
				break
			}
			if (next-q)*pg > maxCoalescedScanBridge {
				break
			}
			e := next
			for e < uint64(len(wanted)) && wanted[e] {
				e++
			}
			end = min(base+e*pg, maxEnd)
			if end >= maxEnd {
				break
			}
		}
	}
	if tight {
		if got.End != end {
			return fmt.Errorf("T: end %d, model %d", got.End, end)
		}
		return nil
	}
	// Without T the range may be longer, never shorter, than the tight model,
	// and it must still end at the end of a wanted page or at the window.
	if got.End < end {
		return fmt.Errorf("C: end %d is below the model %d", got.End, end)
	}
	if got.End != maxEnd && !(got.End > base && got.End <= base+uint64(len(wanted))*pg && wanted[pageOf(got.End)-1]) {
		return fmt.Errorf("S2: end %d is not the end of a wanted page", got.End)
	}
	return nil
}

func (in *memAcctInfo) kindWanted(cgs map[uint32]struct{}) bool {
	if in.wasteOrReleasing || in.knownCommitted {
		return false
	}
	if cgs == nil {
		return true
	}
	_, ok := cgs[in.memCgID]
	return ok
}

// forEachSeq calls fn for every sequence of 1..n segments over the alphabet.
func forEachSeq(n int, fn func([]segSpec) bool) bool {
	lengths := []uint64{pg, 4 * pg, maxCoalescedScanBridge, maxCoalescedScanBridge + 4*pg}
	gaps := []uint64{0, 2 * pg, maxCoalescedScanBridge + 4*pg}
	var alphabet []segSpec
	for _, g := range gaps {
		for _, l := range lengths {
			for k := range numKinds {
				alphabet = append(alphabet, segSpec{g, l, k})
			}
		}
	}
	var rec func(seq []segSpec) bool
	rec = func(seq []segSpec) bool {
		if len(seq) > 0 && !fn(seq) {
			return false
		}
		if len(seq) == n {
			return true
		}
		for _, a := range alphabet {
			if len(seq) == 0 && a.gapBefore != 0 {
				continue
			}
			if !rec(append(seq, a)) {
				return false
			}
		}
		return true
	}
	return rec(nil)
}

func runScanProof(t *testing.T, tight bool) {
	n := scanSeqLen
	if testing.Short() {
		n = scanSeqLenS
	}
	bases := []uint64{0, maxCoalescedScanWindow - 3*maxCoalescedScanBridge}
	count := 0
	for _, base := range bases {
		for _, cgs := range []map[uint32]struct{}{nil, {1: {}}} {
			ok := forEachSeq(n, func(seq []segSpec) bool {
				count++
				if err := checkCoalesce(base, seq, cgs, tight); err != nil {
					t.Errorf("base=%d cgs=%v seq=%v: %v", base, cgs, seq, err)
					return false
				}
				return true
			})
			if !ok {
				return
			}
		}
	}
	t.Logf("checked %d sequences of up to %d segments (bound of the claim)", count, n)
}

// TestCoalesceScanRangeSoundExhaustive checks S1, S2 and C.
func TestCoalesceScanRangeSoundExhaustive(t *testing.T) { runScanProof(t, false) }

// TestCoalesceScanRangeTightExhaustive checks T, the bridge limit that the
// comment of maxCoalescedScanBridge states.
func TestCoalesceScanRangeTightExhaustive(t *testing.T) { runScanProof(t, true) }
