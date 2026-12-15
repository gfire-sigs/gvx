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

//go:build linux

package systrap

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/internal/xsys/unix"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

const (
	// usertrapRangeStart and usertrapRangeEnd match the amd64 usertrap
	// trapTableAddrRange ([0x60000, 0x70000)).
	usertrapRangeStart = uintptr(0x60000)
	usertrapRangeEnd   = uintptr(0x70000)
)

// sealedHoles lists the address ranges that the host kernel refuses to unmap.
// A host kernel can seal a mapping that its Sentry owns, such as the syscall
// patching table of a host Sentry. The Sentry process holds the mapping, and
// every stub process inherits it by fork. A stub that runs under such a kernel
// is the stub of a nested Sentry.
var sealedHoles struct {
	sync.Mutex
	ranges []mapsRegion
}

var (
	// sealedHolesSnapshot holds an immutable copy-on-write snapshot of
	// sealedHoles.ranges, or nil when no sealed pages have been discovered.
	// Readers check it lock-free on the hot path so non-nested hosts (and
	// nested unmaps outside the sealed span) incur zero mutex or heap cost.
	sealedHolesSnapshot atomic.Pointer[[]mapsRegion]

	// usertrapRangeSealed is set on amd64 once any host-sealed page overlaps
	// [usertrapRangeStart, usertrapRangeEnd). When set, subprocesses unpatch
	// any restored syscalls and disable usertrap before switching to the guest.
	usertrapRangeSealed atomic.Bool

	nestedUsertrapLogOnce sync.Once
)

func hasAnySealedHoles() bool {
	return sealedHolesSnapshot.Load() != nil
}

// sealedHolesOverlap reports whether [start, end) overlaps any recorded
// host-sealed range. It is lock-free and allocation-free on the hot path.
func sealedHolesOverlap(start, end uintptr) bool {
	snap := sealedHolesSnapshot.Load()
	if snap == nil || start >= end {
		return false
	}
	holes := *snap
	if len(holes) == 0 || end <= holes[0].start || start >= holes[len(holes)-1].end {
		return false
	}
	for _, h := range holes {
		if h.end > start && h.start < end {
			return true
		}
	}
	return false
}

func recordSealedHole(hole mapsRegion) {
	log.Debugf("The host kernel keeps the sealed page %x in the stub process.", hole.start)
	if runtime.GOARCH == "amd64" && hole.start < usertrapRangeEnd && hole.end > usertrapRangeStart {
		usertrapRangeSealed.Store(true)
	}
	sealedHoles.Lock()
	sealedHoles.ranges = addRange(sealedHoles.ranges, hole)
	snap := slices.Clone(sealedHoles.ranges)
	sealedHolesSnapshot.Store(&snap)
	sealedHoles.Unlock()
}

// ensureNestedUsertrapDisabled disables usertrap syscall patching in s when
// the host kernel seals pages in [usertrapRangeStart, usertrapRangeEnd).
// Running UnpatchSyscalls before the first guest switch also reverts any
// syscall patches carried over from a bare-metal checkpoint snapshot.
func (s *subprocess) ensureNestedUsertrapDisabled(ctx pkgcontext.Context, mm platform.MemoryManager) error {
	if !usertrapRangeSealed.Load() || s.nestedUsertrapHandled.Load() {
		return nil
	}
	return s.disableNestedUsertrapSlow(ctx, mm)
}

func (s *subprocess) disableNestedUsertrapSlow(ctx pkgcontext.Context, mm platform.MemoryManager) error {
	if s.usertrap != nil {
		if err := s.usertrap.UnpatchSyscalls(ctx, mm); err != nil {
			ctx.Warningf("Killing subprocess after failing to disable usertrap for host-sealed range: %v", err)
			s.kill()
			return err
		}
	}
	s.nestedUsertrapHandled.Store(true)
	nestedUsertrapLogOnce.Do(func() {
		log.Infof("systrap: host kernel seals pages in [%#x, %#x); disabling usertrap syscall patching", usertrapRangeStart, usertrapRangeEnd)
	})
	return nil
}

// unmapRange unmaps [addr, addr+length) in the stub process, except for the
// sealed ranges of the host kernel.
//
// This will panic on any failure other than a refusal with EPERM (which should
// never happen).
func (s *subprocess) unmapRange(addr, length uintptr) {
	if err := s.unmapRangeErr(addr, length); err != nil && !errors.Is(err, errDeadSubprocess) {
		panic(err.Error())
	}
}

// unmapRangeErr unmaps [addr, addr+length) in the stub process, skipping
// host-sealed ranges and recording any newly discovered sealed pages.
func (s *subprocess) unmapRangeErr(addr, length uintptr) error {
	if length == 0 {
		return nil
	}
	end := addr + length
	if end < addr {
		return fmt.Errorf("munmap(%x, %x) range overflow", addr, length)
	}
	var holes []mapsRegion
	if snap := sealedHolesSnapshot.Load(); snap != nil {
		holes = *snap
	}
	// Fast path: when [addr, end) lies completely outside the sealed span,
	// avoid slice allocation in subtractRanges.
	if len(holes) == 0 || end <= holes[0].start || addr >= holes[len(holes)-1].end {
		return s.unmapSegment(mapsRegion{start: addr, end: end})
	}
	for _, r := range subtractRanges(mapsRegion{start: addr, end: end}, holes) {
		if err := s.unmapSegment(r); err != nil {
			return err
		}
	}
	return nil
}

// unmapSegment unmaps r with one call. When the host kernel refuses with EPERM,
// it splits r in two halves until it finds the host pages that the host kernel
// seals, and it records them in sealedHoles.
func (s *subprocess) unmapSegment(r mapsRegion) error {
	return unmapSegmentWith(
		r,
		hostPageSize,
		func(start, length uintptr) error {
			_, err := s.syscall(
				unix.SYS_MUNMAP,
				arch.SyscallArgument{Value: start},
				arch.SyscallArgument{Value: length})
			return err
		},
		recordSealedHole,
	)
}

func unmapSegmentWith(r mapsRegion, unit uintptr, unmap func(start, length uintptr) error, recordHole func(mapsRegion)) error {
	err := unmap(r.start, r.end-r.start)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errDeadSubprocess):
		return err
	case errors.Is(err, unix.EPERM) && r.end-r.start > unit:
		half := ((r.end - r.start) / 2) &^ (unit - 1)
		if half == 0 {
			half = unit
		}
		mid := r.start + half
		if mid >= r.end {
			recordHole(r)
			return nil
		}
		if err := unmapSegmentWith(mapsRegion{start: r.start, end: mid}, unit, unmap, recordHole); err != nil {
			return err
		}
		return unmapSegmentWith(mapsRegion{start: mid, end: r.end}, unit, unmap, recordHole)
	case errors.Is(err, unix.EPERM):
		recordHole(r)
		return nil
	default:
		return fmt.Errorf("munmap(%x, %x) failed: %w", r.start, r.end-r.start, err)
	}
}

// isForkStubSealedSweep reports whether err is EPERM from forkStub's
// upper-range munmap sweep (stubROMapEnd..maximumUserAddress). The
// subsequent subprocess.unmap call isolates sealed pages page by page.
func isForkStubSealedSweep(args []arch.SyscallArgument, err error) bool {
	return errors.Is(err, unix.EPERM) &&
		len(args) >= 2 &&
		args[0].Value == stubROMapEnd &&
		args[1].Value == maximumUserAddress-stubROMapEnd
}

// subtractRanges returns the parts of r that no range of holes covers. holes
// is sorted and its ranges do not overlap.
func subtractRanges(r mapsRegion, holes []mapsRegion) []mapsRegion {
	var parts []mapsRegion
	for _, h := range holes {
		if h.end <= r.start || h.start >= r.end {
			continue
		}
		if h.start > r.start {
			parts = append(parts, mapsRegion{start: r.start, end: h.start})
		}
		r.start = max(r.start, h.end)
	}
	if r.start < r.end {
		parts = append(parts, r)
	}
	return parts
}

// addRange adds r to the sorted ranges, and joins the ranges that touch or
// overlap.
func addRange(ranges []mapsRegion, r mapsRegion) []mapsRegion {
	ranges = append(ranges, r)
	slices.SortFunc(ranges, func(a, b mapsRegion) int {
		switch {
		case a.start < b.start:
			return -1
		case a.start > b.start:
			return 1
		}
		return 0
	})
	joined := ranges[:1]
	for _, next := range ranges[1:] {
		last := &joined[len(joined)-1]
		if next.start <= last.end {
			last.end = max(last.end, next.end)
			continue
		}
		joined = append(joined, next)
	}
	return joined
}
