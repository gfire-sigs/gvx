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
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	pgallocpb "z.gfire.dev/gvx/pkg/sentry/pgalloc/pgalloc_metadata_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// saveRestoreXplat stores per-file save, restore, and destruction state.
type saveRestoreXplat struct {
	// seekFn overrides unix.Seek in hostFileDataSeeker during unit tests.
	seekFn func(fd int, offset int64, whence int) (int64, error)

	// destroyDone reports whether releaserDestroyLocked finished.
	// MemoryFile.mu protects destroyDone.
	destroyDone bool

	// destroyUnmapErr joins chunk unmap errors from releaserDestroyLocked.
	// MemoryFile.mu protects destroyUnmapErr.
	destroyUnmapErr error

	// winBacking holds Windows-only chunk backing state.
	winBacking windowsBacking
}

// isSeekDataUnsupported reports whether err indicates that the host kernel or
// backing filesystem rejects SEEK_DATA or SEEK_HOLE.
func isSeekDataUnsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP)
}

func (f *MemoryFile) seekFileData(fd int, offset int64, whence int) (int64, error) {
	if f.saveRestore.seekFn != nil {
		return f.saveRestore.seekFn(fd, offset, whence)
	}
	if f.usesAnonBacking() {
		return 0, unix.ENOTSUP
	}
	return unix.Seek(fd, offset, whence)
}

// commitLoadedRanges commits every allocated memAcct range after LoadFrom maps
// the backing chunks. Non-Windows hosts treat this as a no-op because mmap
// commits pages on demand.
func (f *MemoryFile) commitLoadedRanges() error {
	for maseg := f.memAcct.FirstSegment(); maseg.Ok(); maseg = maseg.NextSegment() {
		if err := f.commitRange(maseg.Range()); err != nil {
			return err
		}
	}
	return nil
}

// unmapChunksLocked unmaps every chunk during destruction and wakes waiters on
// f.releaseCond.
//
// Preconditions: caller holds f.mu.
func (f *MemoryFile) unmapChunksLocked(chunks []chunkInfo) {
	// Chunk slices are immutable, so publish a copy without mappings before
	// unmapping the chunks.
	unmapped := slices.Clone(chunks)
	for i := range unmapped {
		unmapped[i].mapping = 0
	}
	f.chunks.Store(&unmapped)
	f.saveRestore.destroyUnmapErr = f.unmapBackingChunks(chunks)
	f.saveRestore.destroyDone = true
	f.releaseCond.Broadcast()
}

const (
	// maxLoadMetadataBytes bounds the length of the serialized
	// MemoryFileMetadataProto that LoadFrom reads. A checkpoint that records
	// one range for each 4 KiB page of a 1 TiB file stays below it.
	maxLoadMetadataBytes = 256 << 20

	// maxLoadChunks bounds the chunk count in loaded metadata. It equals the
	// 47-bit user address space divided by chunkSize.
	maxLoadChunks = 1 << 17
)

// readBoundedBytes reads exactly n bytes from r. It grows the buffer as data
// arrives, so a corrupt length cannot allocate more than twice the number of
// bytes that r holds. It returns io.ErrUnexpectedEOF or io.EOF when r ends
// before n bytes.
func readBoundedBytes(r io.Reader, n uint64) ([]byte, error) {
	const firstChunk = 64 << 10
	if n <= firstChunk {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	buf := make([]byte, 0, firstChunk)
	for uint64(len(buf)) < n {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(uint64(cap(buf))*2, n))
			copy(grown, buf)
			buf = grown
		}
		end := min(uint64(cap(buf)), n)
		got, err := io.ReadFull(r, buf[len(buf):end])
		buf = buf[:len(buf)+got]
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// rangeProto is implemented by every generated range message of
// MemoryFileMetadataProto.
type rangeProto interface {
	GetStart() uint64
	GetEnd() uint64
}

// validateRangeProtos verifies that segs are non-empty, page-aligned, ordered,
// and disjoint. The segment sets of MemoryFile panic on other input. If limit
// is not math.MaxUint64, it also verifies that every range ends at or below
// limit. The free and waste sets that SaveTo writes end at math.MaxUint64, so
// only the accounting ranges have a limit.
func validateRangeProtos[T rangeProto](name string, segs []T, limit uint64) error {
	pageMask := uint64(hostarch.PageSize) - 1
	var prevEnd uint64
	for i, s := range segs {
		start, end := s.GetStart(), s.GetEnd()
		switch {
		case start >= end:
			return fmt.Errorf("%s[%d] has the empty or inverted range [%#x, %#x)", name, i, start, end)
		case start&pageMask != 0 || (end != math.MaxUint64 && end&pageMask != 0):
			return fmt.Errorf("%s[%d] range [%#x, %#x) is not page-aligned", name, i, start, end)
		case end > limit:
			return fmt.Errorf("%s[%d] range [%#x, %#x) exceeds the backing file size %#x", name, i, start, end, limit)
		case start < prevEnd:
			return fmt.Errorf("%s[%d] range [%#x, %#x) overlaps or precedes the previous range", name, i, start, end)
		}
		prevEnd = end
	}
	return nil
}

func validMemoryKind(kind usage.MemoryKind) bool {
	switch kind {
	case usage.System, usage.Anonymous, usage.PageCache, usage.Tmpfs, usage.Ramdiskfs, usage.Mapped:
		return true
	default:
		return false
	}
}

func validateMemAcctProtos(segs []*pgallocpb.MemAcctRangeProto, maxCommitted uint64) error {
	countUncommitted := runtime.GOOS == "windows"
	var total uint64
	for i, s := range segs {
		if !validMemoryKind(usage.MemoryKind(s.Kind)) {
			return fmt.Errorf("mem_acct[%d] has invalid memory kind %d", i, s.Kind)
		}
		if s.End > s.Start && (countUncommitted || s.KnownCommitted) {
			length := s.End - s.Start
			if length > math.MaxUint64-total {
				total = math.MaxUint64
			} else {
				total += length
			}
		}
	}
	if maxCommitted != 0 && total > maxCommitted {
		return fmt.Errorf("mem_acct spans %d bytes, above the committed limit of %d bytes", total, maxCommitted)
	}
	return nil
}

func validateUnfreeRefs(name string, segs []*pgallocpb.UnfreeRangeProto) error {
	for i, s := range segs {
		if s.Refs >= math.MaxInt64 {
			return fmt.Errorf("%s[%d] has refcount %d above limit", name, i, s.Refs)
		}
	}
	return nil
}

func validateVoidTailCoverage[T rangeProto](name string, segs []T, fileSize uint64) error {
	cur := fileSize
	for _, s := range segs {
		if s.GetEnd() <= cur {
			continue
		}
		if s.GetStart() > cur {
			return fmt.Errorf("%s does not cover void tail [%#x, %#x)", name, fileSize, uint64(math.MaxUint64))
		}
		cur = s.GetEnd()
		if cur == math.MaxUint64 {
			return nil
		}
	}
	if cur < math.MaxUint64 {
		return fmt.Errorf("%s does not cover void tail [%#x, %#x)", name, fileSize, uint64(math.MaxUint64))
	}
	return nil
}

// validateUnfreeCoverage verifies that segs covers every opposite-type chunk
// and the void tail [fileSize, math.MaxUint64) with zero refcount.
func validateUnfreeCoverage(name string, segs []*pgallocpb.UnfreeRangeProto, chunks []*pgallocpb.ChunkInfoProto, wantHuge bool) error {
	fileSize := uint64(len(chunks)) * chunkSize
	idx := 0
	coversZero := func(start, end uint64) bool {
		cur := start
		for idx < len(segs) && segs[idx].End <= cur {
			idx++
		}
		for i := idx; i < len(segs) && cur < end; i++ {
			if segs[i].Start > cur || segs[i].Refs != 0 {
				return false
			}
			cur = segs[i].End
			idx = i
		}
		return cur >= end
	}
	for i, c := range chunks {
		if c.Huge == wantHuge {
			continue
		}
		start := uint64(i) * chunkSize
		if !coversZero(start, start+chunkSize) {
			return fmt.Errorf("%s does not cover opposite-type chunk %d with zero refs", name, i)
		}
	}
	if !coversZero(fileSize, math.MaxUint64) {
		return fmt.Errorf("%s does not cover void tail [%#x, %#x) with zero refs", name, fileSize, uint64(math.MaxUint64))
	}
	return nil
}

func validateSubreleasedProto(subreleased map[uint64]uint64, chunks []*pgallocpb.ChunkInfoProto, fileSize uint64) error {
	hugeMask := uint64(hostarch.HugePageSize) - 1
	perHuge := pagesPerHugePage()
	for offset, count := range subreleased {
		if offset&hugeMask != 0 {
			return fmt.Errorf("subreleased offset %#x is not hugepage-aligned", offset)
		}
		if offset >= fileSize {
			return fmt.Errorf("subreleased offset %#x exceeds the backing file size %#x", offset, fileSize)
		}
		if !chunks[offset/chunkSize].Huge {
			return fmt.Errorf("subreleased offset %#x is not in a huge chunk", offset)
		}
		if count == 0 || count >= perHuge {
			return fmt.Errorf("subreleased[%#x] count %d is outside [1, %d)", offset, count, perHuge)
		}
	}
	return nil
}

// validateMetadataProto verifies saved metadata before importMetadataProto
// applies it: chunks, ranges, kinds, refcounts, and subreleased counts must be
// well-formed and within configured limits.
func (f *MemoryFile) validateMetadataProto(pb *pgallocpb.MemoryFileMetadataProto) error {
	nrChunks := uint64(len(pb.Chunks))
	if nrChunks > maxLoadChunks || nrChunks > maxChunks {
		return fmt.Errorf("%d chunks exceed the limit of %d", nrChunks, uint64(maxLoadChunks))
	}
	fileSize := nrChunks * chunkSize
	if limit := f.opts.MaxLoadBytes; limit != 0 && fileSize > limit {
		return fmt.Errorf("%d chunks need a %d byte file, above the limit of %d bytes", nrChunks, fileSize, limit)
	}
	return errors.Join(
		validateRangeProtos("mem_acct", pb.MemAcct, fileSize),
		validateMemAcctProtos(pb.MemAcct, f.opts.MaxCommittedBytes),
		validateRangeProtos("unfree_small", pb.UnfreeSmall, math.MaxUint64),
		validateUnfreeRefs("unfree_small", pb.UnfreeSmall),
		validateUnfreeCoverage("unfree_small", pb.UnfreeSmall, pb.Chunks, false),
		validateRangeProtos("unfree_huge", pb.UnfreeHuge, math.MaxUint64),
		validateUnfreeRefs("unfree_huge", pb.UnfreeHuge),
		validateUnfreeCoverage("unfree_huge", pb.UnfreeHuge, pb.Chunks, true),
		validateRangeProtos("unwaste_small", pb.UnwasteSmall, math.MaxUint64),
		validateVoidTailCoverage("unwaste_small", pb.UnwasteSmall, fileSize),
		validateRangeProtos("unwaste_huge", pb.UnwasteHuge, math.MaxUint64),
		validateVoidTailCoverage("unwaste_huge", pb.UnwasteHuge, fileSize),
		validateSubreleasedProto(pb.Subreleased, pb.Chunks, fileSize),
	)
}
