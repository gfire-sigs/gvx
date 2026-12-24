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

package mm

import (
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// copyRangeLocked returns the range to copy when a write to ar breaks
// copy-on-write in pseg. hugeMaskAR is ar with hugepage alignment, and it is
// the largest range that the function returns.
//
// A platform without a copy unit copies all of hugeMaskAR. With a copy unit,
// the copy covers the units around ar. When these units continue a private pma,
// the copy grows to twice the length of that pma. A process that writes its
// memory in order then makes a small number of faults, and a process that
// writes single pages copies only those units.
//
// The copy never passes the end of pseg. Small copies split memory into more
// pmas, so a write of all of it after a later fork makes one fault for each pma.
//
// Preconditions: pseg.Range().Overlaps(ar).
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) copyRangeLocked(pseg pmaIterator, ar, hugeMaskAR hostarch.AddrRange) hostarch.AddrRange {
	pmaAR := pseg.Range()
	huge := pmaAR.Intersect(hugeMaskAR)
	cp, ok := mm.p.(platform.CopyUnitPlatform)
	if !ok || cp.CopyUnit() == 0 {
		return huge
	}
	mask := hostarch.Addr(cp.CopyUnit() - 1)
	need := pmaAR.Intersect(ar)
	out := hostarch.AddrRange{Start: need.Start &^ mask, End: roundUpToUnit(need.End, mask)}
	if out.Start <= pmaAR.Start {
		if prev := pseg.PrevSegment(); prev.Ok() && prev.End() == pmaAR.Start && isOwnedPMA(prev) {
			grown := pmaAR.Start + min(2*prev.Range().Length(), huge.End-pmaAR.Start)
			out.End = max(out.End, roundUpToUnit(grown, mask))
		}
	}
	if out.End >= pmaAR.End {
		if next := pseg.NextSegment(); next.Ok() && next.Start() == pmaAR.End && isOwnedPMA(next) {
			grown := pmaAR.End - min(2*next.Range().Length(), pmaAR.End-huge.Start)
			out.Start = min(out.Start, grown&^mask)
		}
	}
	return out.Intersect(huge)
}

// roundUpToUnit rounds addr up to a multiple of mask+1. It returns addr when
// the result does not fit.
func roundUpToUnit(addr, mask hostarch.Addr) hostarch.Addr {
	if end := (addr + mask) &^ mask; end >= addr {
		return end
	}
	return addr
}

// isOwnedPMA reports whether pseg maps private memory that no other memory
// manager shares.
func isOwnedPMA(pseg pmaIterator) bool {
	pma := pseg.ValuePtr()
	return pma.private && !pma.needCOW
}
