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

package tmpfs

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// ServesFallocateModes marks this description as supporting nonzero fallocate modes.
func (*regularFileFD) ServesFallocateModes() {}

// rollbackReservationLocked drops the pages just reserved by a failed Allocate
// that have not since been populated by a mapping fault.
//
// Preconditions: rf.inode.mu is locked.
func (rf *regularFile) rollbackReservationLocked(reserved []memmap.MappableRange) {
	if len(reserved) == 0 {
		return
	}
	rf.dataMu.Lock()
	defer rf.dataMu.Unlock()
	var released uint64
	for _, mr := range reserved {
		rf.unwritten.RemoveRangeWith(mr, func(seg fsutil.FileRangeIterator) {
			gr := seg.Range()
			rf.data.Drop(gr, rf.inode.fs.mf)
			released += gr.Length() >> hostarch.PageShift
		})
	}
	rf.subPagesLocked(released)
	rf.inode.fs.unaccountPages(released)
}

// Preconditions: rf.inode.mu is locked and start < end <= math.MaxInt64.
func (rf *regularFile) punchHoleLocked(start, end uint64) error {
	mf := rf.inode.fs.mf
	fullStart := offsetPageEnd(int64(start))
	fullEnd := hostarch.PageRoundDown(end)

	rf.mapsMu.Lock()
	defer rf.mapsMu.Unlock()
	rf.dataMu.Lock()
	if rf.seals&(linux.F_SEAL_WRITE|linux.F_SEAL_FUTURE_WRITE) != 0 {
		rf.dataMu.Unlock()
		return linuxerr.EPERM
	}

	// Zero partial edges in place, so shared and clean private mappings
	// observe them without invalidation. When both edges lie in the same
	// page, zero only their intersection with the punch range.
	if start < fullStart {
		if err := rf.data.ZeroPartialPage(memmap.MappableRange{Start: start, End: min(end, fullStart)}, mf); err != nil {
			rf.dataMu.Unlock()
			// A backing-store error may have left a partially zeroed page.
			rf.dropWritePrivilegesLocked()
			return err
		}
	}
	if end > fullEnd && fullEnd >= fullStart {
		if err := rf.data.ZeroPartialPage(memmap.MappableRange{Start: fullEnd, End: end}, mf); err != nil {
			rf.dataMu.Unlock()
			// A backing-store error may have left a partially zeroed page.
			rf.dropWritePrivilegesLocked()
			return err
		}
	}

	if fullStart >= fullEnd {
		rf.dataMu.Unlock()
		return nil
	}
	fullPages := memmap.MappableRange{Start: fullStart, End: fullEnd}
	mapped := !rf.mappings.IsEmpty()
	var inline [4]memmap.FileRange
	detached := inline[:0]
	var released uint64
	rf.data.RemoveRangeWith(fullPages, func(seg fsutil.FileRangeIterator) {
		fr := seg.FileRange()
		released += fr.Length() >> hostarch.PageShift
		if mapped {
			detached = append(detached, fr)
		} else {
			mf.DecRef(fr)
		}
	})
	if released != 0 {
		rf.unwritten.RemoveRange(fullPages)
		rf.subPagesLocked(released)
		rf.inode.fs.unaccountPages(released)
	}
	rf.dataMu.Unlock()

	if len(detached) != 0 {
		// Detach first, so new translations cannot see the old pages. Keep
		// the old references until invalidation has taken effect in every
		// mapping space, including faults already using an old translation.
		// Invalidation must run without dataMu, and must leave COW pages alone.
		rf.mappings.Invalidate(fullPages, memmap.InvalidateOpts{})
		for _, fr := range detached {
			mf.DecRef(fr)
		}
	}
	return nil
}
