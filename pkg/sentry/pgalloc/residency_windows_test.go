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
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func TestObserveResidencyUpdatesAccountingAndHonorsDecommit(t *testing.T) {
	acct := usage.NewMemoryLocked()
	mf, err := NewDefaultMemoryFile(MemoryFileOpts{
		SharedSection: true,
		Accounting:    acct,
	})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	const cgID = uint32(11)
	pageBytes := uint64(hostarch.PageSize)
	fr, err := mf.Allocate(2*pageBytes, AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer mf.DecRef(fr)

	markPage0 := true
	stop := mf.ObserveResidency(func(scanFR memmap.FileRange, resident []byte) {
		if !markPage0 {
			return
		}
		if scanFR.Start <= fr.Start && scanFR.End > fr.Start {
			idx := int((fr.Start - scanFR.Start) >> hostarch.PageShift)
			if idx < len(resident) {
				resident[idx] |= 1
			}
		}
	})

	mf.FlushCommitScan()
	if got := acct.TotalPerCg(cgID); got != pageBytes {
		t.Fatalf("TotalPerCg after first scan = %d, want %d", got, pageBytes)
	}

	ranges, seq := mf.UncommittedRanges(fr)
	wantPage1 := memmap.FileRange{Start: fr.Start + pageBytes, End: fr.End}
	if len(ranges) != 1 || ranges[0] != wantPage1 {
		t.Fatalf("UncommittedRanges(%v) = %v, want [%v]", fr, ranges, wantPage1)
	}

	// A concurrent Decommit before MarkCommittedPages must win via commitSeq.
	mf.Decommit(wantPage1)
	mf.MarkCommittedPages(wantPage1, []byte{1}, seq)
	if got := acct.TotalPerCg(cgID); got != pageBytes {
		t.Fatalf("TotalPerCg after raced Decommit + MarkCommittedPages = %d, want %d", got, pageBytes)
	}

	ranges2, seq2 := mf.UncommittedRanges(wantPage1)
	if len(ranges2) != 1 || ranges2[0] != wantPage1 {
		t.Fatalf("second UncommittedRanges(%v) = %v, want [%v]", wantPage1, ranges2, wantPage1)
	}
	mf.MarkCommittedPages(wantPage1, []byte{1}, seq2)
	if got := acct.TotalPerCg(cgID); got != 2*pageBytes {
		t.Fatalf("TotalPerCg after fresh MarkCommittedPages = %d, want %d", got, 2*pageBytes)
	}

	if none, _ := mf.UncommittedRanges(fr); len(none) != 0 {
		t.Fatalf("UncommittedRanges on fully committed range = %v, want empty", none)
	}

	stop()
	markPage0 = false
	fr2, err := mf.Allocate(pageBytes, AllocOpts{Kind: usage.Anonymous, MemCgID: cgID})
	if err != nil {
		t.Fatalf("second Allocate: %v", err)
	}
	defer mf.DecRef(fr2)
	mf.FlushCommitScan()
	if got := acct.TotalPerCg(cgID); got != 2*pageBytes {
		t.Fatalf("TotalPerCg after stop() = %d, want %d", got, 2*pageBytes)
	}
}

func TestMarkCommittedPagesWithoutAccountingSink(t *testing.T) {
	pageBytes := uint64(hostarch.PageSize)

	t.Run("nil_global_accounting_is_noop", func(t *testing.T) {
		if usage.MemoryAccounting != nil {
			t.Skip("usage.MemoryAccounting is already initialized in this test binary")
		}
		mf, err := NewDefaultMemoryFile(MemoryFileOpts{SharedSection: true})
		if err != nil {
			t.Fatalf("NewDefaultMemoryFile: %v", err)
		}
		defer mf.Destroy()

		fr, err := mf.Allocate(pageBytes, AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		defer mf.DecRef(fr)

		if ranges, _ := mf.UncommittedRanges(fr); len(ranges) != 0 {
			t.Fatalf("UncommittedRanges without accounting sink = %v, want empty", ranges)
		}
		mf.MarkCommittedPages(fr, []byte{1}, 0)
		total, err := mf.TotalUsage()
		if err != nil {
			t.Fatalf("TotalUsage: %v", err)
		}
		if total != 0 {
			t.Fatalf("TotalUsage after no-op MarkCommittedPages = %d, want 0", total)
		}
		mf.Decommit(fr)
	})

	t.Run("disabled_accounting_updates_total_usage", func(t *testing.T) {
		mf, err := NewDefaultMemoryFile(MemoryFileOpts{
			SharedSection:           true,
			DisableMemoryAccounting: true,
		})
		if err != nil {
			t.Fatalf("NewDefaultMemoryFile: %v", err)
		}
		defer mf.Destroy()

		fr, err := mf.Allocate(pageBytes, AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		released := false
		defer func() {
			if !released {
				mf.DecRef(fr)
			}
		}()

		ranges, seq := mf.UncommittedRanges(fr)
		if len(ranges) != 1 || ranges[0] != fr {
			t.Fatalf("UncommittedRanges(%v) = %v, want [%v]", fr, ranges, fr)
		}
		mf.MarkCommittedPages(fr, []byte{1}, seq)
		total, err := mf.TotalUsage()
		if err != nil {
			t.Fatalf("TotalUsage after MarkCommittedPages: %v", err)
		}
		if total != pageBytes {
			t.Fatalf("TotalUsage after MarkCommittedPages = %d, want %d", total, pageBytes)
		}

		mf.Decommit(fr)
		mf.DecRef(fr)
		released = true
		total, err = mf.TotalUsage()
		if err != nil {
			t.Fatalf("TotalUsage after Decommit+DecRef: %v", err)
		}
		if total != 0 {
			t.Fatalf("TotalUsage after Decommit+DecRef = %d, want 0", total)
		}
	})
}

func TestMarkCommittedPagesLocalMergePreservesNeighbors(t *testing.T) {
	acct := usage.NewMemoryLocked()
	mf, err := NewDefaultMemoryFile(MemoryFileOpts{
		SharedSection: true,
		Accounting:    acct,
	})
	if err != nil {
		t.Fatalf("NewDefaultMemoryFile: %v", err)
	}
	defer mf.Destroy()

	const (
		cgA = uint32(21)
		cgB = uint32(22)
	)
	pageBytes := uint64(hostarch.PageSize)
	frA, err := mf.Allocate(4*pageBytes, AllocOpts{Kind: usage.Anonymous, MemCgID: cgA})
	if err != nil {
		t.Fatalf("Allocate cgA: %v", err)
	}
	defer mf.DecRef(frA)
	frB, err := mf.Allocate(2*pageBytes, AllocOpts{Kind: usage.Anonymous, MemCgID: cgB})
	if err != nil {
		t.Fatalf("Allocate cgB: %v", err)
	}
	defer mf.DecRef(frB)

	// Commit pages 0 and 2 first (leaving 1 and 3 uncommitted).
	ranges, seq := mf.UncommittedRanges(frA)
	if len(ranges) != 1 || ranges[0] != frA {
		t.Fatalf("initial UncommittedRanges = %v, want [%v]", ranges, frA)
	}
	mf.MarkCommittedPages(frA, []byte{1, 0, 1, 0}, seq)
	if got := acct.TotalPerCg(cgA); got != 2*pageBytes {
		t.Fatalf("TotalPerCg(cgA) after odd commit = %d, want %d", got, 2*pageBytes)
	}
	if got := acct.TotalPerCg(cgB); got != 0 {
		t.Fatalf("TotalPerCg(cgB) = %d, want 0", got)
	}

	// Commit page 1 to bridge [0, 1) and [2, 3), leaving page 3 uncommitted.
	midFR := memmap.FileRange{Start: frA.Start + pageBytes, End: frA.Start + 2*pageBytes}
	_, seq2 := mf.UncommittedRanges(midFR)
	mf.MarkCommittedPages(midFR, []byte{1}, seq2)
	if got := acct.TotalPerCg(cgA); got != 3*pageBytes {
		t.Fatalf("TotalPerCg(cgA) after bridge commit = %d, want %d", got, 3*pageBytes)
	}

	// Only page 3 remains uncommitted in frA, and all of frB remains uncommitted.
	remA, _ := mf.UncommittedRanges(frA)
	wantRemA := memmap.FileRange{Start: frA.Start + 3*pageBytes, End: frA.End}
	if len(remA) != 1 || remA[0] != wantRemA {
		t.Fatalf("UncommittedRanges(frA) = %v, want [%v]", remA, wantRemA)
	}
	remB, seqB := mf.UncommittedRanges(frB)
	if len(remB) != 1 || remB[0] != frB {
		t.Fatalf("UncommittedRanges(frB) = %v, want [%v]", remB, frB)
	}

	// Verify local merge coalesced pages [0, 3) into a single committed segment.
	mf.mu.Lock()
	seg := mf.memAcct.FindSegment(frA.Start)
	var segRange memmap.FileRange
	segCommitted := seg.Ok() && seg.ValuePtr().knownCommitted
	if seg.Ok() {
		segRange = seg.Range()
	}
	mf.mu.Unlock()
	wantMerged := memmap.FileRange{Start: frA.Start, End: frA.Start + 3*pageBytes}
	if !segCommitted || segRange != wantMerged {
		t.Fatalf("merged segment = (committed=%v, range=%v), want (true, %v)", segCommitted, segRange, wantMerged)
	}

	// Commit frB and verify cgA accounting is unaffected.
	mf.MarkCommittedPages(frB, []byte{1, 1}, seqB)
	if got := acct.TotalPerCg(cgA); got != 3*pageBytes {
		t.Fatalf("TotalPerCg(cgA) after cgB commit = %d, want %d", got, 3*pageBytes)
	}
	if got := acct.TotalPerCg(cgB); got != 2*pageBytes {
		t.Fatalf("TotalPerCg(cgB) after cgB commit = %d, want %d", got, 2*pageBytes)
	}
}
