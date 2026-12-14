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
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	pgallocpb "z.gfire.dev/gvx/pkg/sentry/pgalloc/pgalloc_metadata_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// saveMultiChunkStream returns the stream that SaveTo writes for the real
// two-chunk fixture.
func saveMultiChunkStream(t *testing.T) []byte {
	t.Helper()
	fx := buildMultiChunkFixture(t)
	var buf bytes.Buffer
	if err := fx.mf.SaveTo(context.Background(), &buf, &SaveOpts{ExitAfterSaving: true}); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	fx.releaseAndDestroy(t, fx.mf)
	return buf.Bytes()
}

func loadStream(t *testing.T, stream []byte, opts MemoryFileOpts) error {
	t.Helper()
	mf := newTestMemoryFile(t, opts)
	err := mf.LoadFrom(context.Background(), bytes.NewReader(stream), &LoadOpts{})
	if err == nil {
		awaitDestroy(t, mf)
	}
	return err
}

func TestLoadFromRejectsOversizedMetadataLength(t *testing.T) {
	stream := saveMultiChunkStream(t)
	for _, length := range []uint64{maxLoadMetadataBytes + 1, 1 << 62, ^uint64(0)} {
		bad := bytes.Clone(stream)
		binary.LittleEndian.PutUint64(bad, length)
		err := loadStream(t, bad, MemoryFileOpts{ExpectHugepages: true})
		if err == nil || !strings.Contains(err.Error(), "exceeds the limit") {
			t.Fatalf("LoadFrom with metadata length %d = %v, want a limit error", length, err)
		}
	}
}

func TestLoadFromBoundsAllocationByStreamSize(t *testing.T) {
	stream := saveMultiChunkStream(t)
	const claimed = maxLoadMetadataBytes - 1
	bad := bytes.Clone(stream[:64])
	binary.LittleEndian.PutUint64(bad, claimed)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := loadStream(t, bad, MemoryFileOpts{ExpectHugepages: true})
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("LoadFrom with a truncated metadata stream succeeded, want an error")
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > claimed/4 {
		t.Fatalf("LoadFrom allocated %d bytes for a 56 byte stream that claims %d bytes", grew, uint64(claimed))
	}
}

func TestLoadFromEnforcesMaxLoadBytes(t *testing.T) {
	stream := saveMultiChunkStream(t)
	err := loadStream(t, stream, MemoryFileOpts{ExpectHugepages: true, MaxLoadBytes: chunkSize})
	if err == nil || !strings.Contains(err.Error(), "above the limit") {
		t.Fatalf("LoadFrom with MaxLoadBytes = one chunk = %v, want a limit error", err)
	}
	if err := loadStream(t, stream, MemoryFileOpts{ExpectHugepages: true, MaxLoadBytes: 2 * chunkSize}); err != nil {
		t.Fatalf("LoadFrom with MaxLoadBytes = two chunks: %v", err)
	}
}

// metadataStream hand-encodes a MemoryFileMetadataProto with nChunks small
// chunks, valid void-tail and opposite-type coverage, and memAcct ranges,
// behind the 8-byte length header. Field numbers match pgalloc.proto: version
// 1, chunks 2, mem_acct 3, unfree_small 4, unfree_huge 5, unwaste_small 6,
// unwaste_huge 7. Each range uses start 1 and end 2.
func metadataStream(nChunks int, memAcct [][2]uint64) []byte {
	field := func(dst []byte, num uint64, msg []byte) []byte {
		dst = binary.AppendUvarint(dst, num<<3|2)
		dst = binary.AppendUvarint(dst, uint64(len(msg)))
		return append(dst, msg...)
	}
	rangeMsg := func(start, end uint64) []byte {
		var rng []byte
		rng = binary.AppendUvarint(rng, 1<<3|0)
		rng = binary.AppendUvarint(rng, start)
		rng = binary.AppendUvarint(rng, 2<<3|0)
		rng = binary.AppendUvarint(rng, end)
		return rng
	}
	meta := []byte{1<<3 | 0, 1} // version = 1
	for range nChunks {
		meta = field(meta, 2, nil)
	}
	for _, r := range memAcct {
		meta = field(meta, 3, rangeMsg(r[0], r[1]))
	}
	fileSize := uint64(nChunks) * chunkSize
	voidTail := rangeMsg(fileSize, math.MaxUint64)
	fullVoid := rangeMsg(0, math.MaxUint64)
	meta = field(meta, 4, voidTail) // unfree_small void tail
	meta = field(meta, 5, fullVoid) // unfree_huge covers small chunks + void tail
	meta = field(meta, 6, voidTail) // unwaste_small void tail
	meta = field(meta, 7, voidTail) // unwaste_huge void tail
	return append(binary.LittleEndian.AppendUint64(nil, uint64(len(meta))), meta...)
}

func TestLoadFromRejectsMalformedRanges(t *testing.T) {
	cases := []struct {
		name   string
		stream []byte
		want   string
	}{
		{"range beyond file", metadataStream(1, [][2]uint64{{0, 2 * chunkSize}}), "exceeds the backing file size"},
		{"inverted range", metadataStream(1, [][2]uint64{{8192, 4096}}), "empty or inverted"},
		{"overlapping ranges", metadataStream(1, [][2]uint64{{0, 8192}, {4096, 12288}}), "overlaps or precedes"},
		{"too many chunks", metadataStream(maxLoadChunks+1, nil), "chunks exceed the limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := loadStream(t, tc.stream, MemoryFileOpts{ExpectHugepages: true})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadFrom = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadFromAcceptsWellFormedHandEncodedMetadata(t *testing.T) {
	// The encoder must produce what the real decoder accepts, or the cases
	// above prove nothing.
	if err := loadStream(t, metadataStream(1, [][2]uint64{{0, 8192}, {8192, 12288}}), MemoryFileOpts{ExpectHugepages: true}); err != nil {
		t.Fatalf("LoadFrom of valid hand-encoded metadata: %v", err)
	}
}

func validBaseMetadata(hugeChunk bool) *pgallocpb.MemoryFileMetadataProto {
	pb := &pgallocpb.MemoryFileMetadataProto{
		Version:      1,
		Chunks:       []*pgallocpb.ChunkInfoProto{{Huge: hugeChunk}},
		UnwasteSmall: []*pgallocpb.FileRangeProto{{Start: chunkSize, End: math.MaxUint64}},
		UnwasteHuge:  []*pgallocpb.FileRangeProto{{Start: chunkSize, End: math.MaxUint64}},
	}
	if hugeChunk {
		pb.UnfreeSmall = []*pgallocpb.UnfreeRangeProto{{Start: 0, End: math.MaxUint64}}
		pb.UnfreeHuge = []*pgallocpb.UnfreeRangeProto{{Start: chunkSize, End: math.MaxUint64}}
	} else {
		pb.UnfreeSmall = []*pgallocpb.UnfreeRangeProto{{Start: chunkSize, End: math.MaxUint64}}
		pb.UnfreeHuge = []*pgallocpb.UnfreeRangeProto{{Start: 0, End: math.MaxUint64}}
	}
	return pb
}

func TestValidateMetadataProtoEnforcesMaxCommittedBytes(t *testing.T) {
	page := uint64(hostarch.PageSize)
	committedPB := validBaseMetadata(false)
	committedPB.MemAcct = []*pgallocpb.MemAcctRangeProto{
		{Start: 0, End: 2 * page, Kind: uint32(usage.Anonymous), KnownCommitted: true},
		{Start: 2 * page, End: 4 * page, Kind: uint32(usage.Anonymous), KnownCommitted: true},
	}

	mfUnder := newTestMemoryFile(t, MemoryFileOpts{MaxCommittedBytes: 3 * page, DisableMemoryAccounting: true})
	defer awaitDestroy(t, mfUnder)
	if err := mfUnder.validateMetadataProto(committedPB); err == nil || !strings.Contains(err.Error(), "above the committed limit") {
		t.Fatalf("validateMetadataProto above MaxCommittedBytes = %v, want committed limit error", err)
	}

	mfExact := newTestMemoryFile(t, MemoryFileOpts{MaxCommittedBytes: 4 * page, DisableMemoryAccounting: true})
	defer awaitDestroy(t, mfExact)
	if err := mfExact.validateMetadataProto(committedPB); err != nil {
		t.Fatalf("validateMetadataProto at MaxCommittedBytes = %v, want nil", err)
	}

	// Sparse uncommitted ranges exceed MaxCommittedBytes on Unix without
	// failing restore, while Windows commits all mem_acct ranges on load.
	sparsePB := validBaseMetadata(false)
	sparsePB.MemAcct = []*pgallocpb.MemAcctRangeProto{
		{Start: 0, End: 8 * page, Kind: uint32(usage.Anonymous), KnownCommitted: false},
	}
	err := mfUnder.validateMetadataProto(sparsePB)
	if runtime.GOOS == "windows" {
		if err == nil || !strings.Contains(err.Error(), "above the committed limit") {
			t.Fatalf("Windows sparse validateMetadataProto = %v, want committed limit error", err)
		}
	} else if err != nil {
		t.Fatalf("Unix sparse validateMetadataProto = %v, want nil", err)
	}
}

func TestValidateMetadataProtoRejectsMalformedBounds(t *testing.T) {
	page := uint64(hostarch.PageSize)
	huge := uint64(hostarch.HugePageSize)
	perHuge := pagesPerHugePage()

	withMut := func(hugeChunk bool, mut func(*pgallocpb.MemoryFileMetadataProto)) *pgallocpb.MemoryFileMetadataProto {
		pb := validBaseMetadata(hugeChunk)
		mut(pb)
		return pb
	}

	cases := []struct {
		name string
		pb   *pgallocpb.MemoryFileMetadataProto
		want string
	}{
		{
			name: "invalid memory kind max uint32",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.MemAcct = []*pgallocpb.MemAcctRangeProto{{Start: 0, End: page, Kind: math.MaxUint32}}
			}),
			want: "invalid memory kind",
		},
		{
			name: "invalid memory kind out of range",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.MemAcct = []*pgallocpb.MemAcctRangeProto{{Start: 0, End: page, Kind: 99}}
			}),
			want: "invalid memory kind",
		},
		{
			name: "high unfree_small refcount",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.UnfreeSmall = []*pgallocpb.UnfreeRangeProto{
					{Start: 0, End: page, Refs: math.MaxInt64},
					{Start: chunkSize, End: math.MaxUint64},
				}
			}),
			want: "above limit",
		},
		{
			name: "high unfree_huge refcount",
			pb: withMut(true, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.UnfreeHuge = []*pgallocpb.UnfreeRangeProto{
					{Start: 0, End: huge, Refs: math.MaxUint64 - 1},
					{Start: chunkSize, End: math.MaxUint64},
				}
			}),
			want: "above limit",
		},
		{
			name: "missing unfree_small void tail",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.UnfreeSmall = nil
			}),
			want: "does not cover void tail",
		},
		{
			name: "missing unfree_huge opposite chunk coverage",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.UnfreeHuge = []*pgallocpb.UnfreeRangeProto{{Start: chunkSize, End: math.MaxUint64}}
			}),
			want: "does not cover opposite-type chunk",
		},
		{
			name: "missing unwaste_small void tail",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.UnwasteSmall = nil
			}),
			want: "does not cover void tail",
		},
		{
			name: "unaligned subreleased offset",
			pb: withMut(true, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.Subreleased = map[uint64]uint64{page: 1}
			}),
			want: "not hugepage-aligned",
		},
		{
			name: "subreleased offset beyond file",
			pb: withMut(true, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.Subreleased = map[uint64]uint64{chunkSize: 1}
			}),
			want: "exceeds the backing file size",
		},
		{
			name: "subreleased in non-huge chunk",
			pb: withMut(false, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.Subreleased = map[uint64]uint64{0: 1}
			}),
			want: "not in a huge chunk",
		},
		{
			name: "subreleased count zero",
			pb: withMut(true, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.Subreleased = map[uint64]uint64{0: 0}
			}),
			want: "is outside [1,",
		},
		{
			name: "subreleased count equals pagesPerHugePage",
			pb: withMut(true, func(pb *pgallocpb.MemoryFileMetadataProto) {
				pb.Subreleased = map[uint64]uint64{0: perHuge}
			}),
			want: "is outside [1,",
		},
	}

	mf := newTestMemoryFile(t, MemoryFileOpts{ExpectHugepages: true, DisableMemoryAccounting: true})
	defer awaitDestroy(t, mf)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mf.validateMetadataProto(tc.pb)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateMetadataProto = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestMultiHugepagePartialEdgeReleaseFreesHugepages(t *testing.T) {
	mf := newTestMemoryFile(t, MemoryFileOpts{
		ExpectHugepages:         true,
		DisableMemoryAccounting: true,
	})
	defer awaitDestroy(t, mf)

	page := uint64(hostarch.PageSize)
	huge := uint64(hostarch.HugePageSize)
	fr, err := mf.Allocate(2*huge, AllocOpts{Kind: usage.Anonymous, Huge: true})
	if err != nil {
		t.Fatalf("Allocate(2 hugepages): %v", err)
	}
	drainWaste := func() {
		mf.mu.Lock()
		for mf.haveWaste {
			mf.mu.Unlock()
			runtime.Gosched()
			mf.mu.Lock()
		}
		mf.mu.Unlock()
	}

	// Release the interior spanning both huge pages and drain waste before
	// freeing the edges so releaseLocked runs both partial-edge branches.
	mf.DecRef(memmap.FileRange{Start: fr.Start + page, End: fr.End - page})
	drainWaste()
	mf.mu.Lock()
	midSubrelLen := len(mf.subreleased)
	mf.mu.Unlock()
	if midSubrelLen != 2 {
		t.Fatalf("len(mf.subreleased) after interior release = %d, want 2", midSubrelLen)
	}

	mf.DecRef(memmap.FileRange{Start: fr.Start, End: fr.Start + page})
	mf.DecRef(memmap.FileRange{Start: fr.End - page, End: fr.End})
	drainWaste()

	mf.mu.Lock()
	subrelLen := len(mf.subreleased)
	stillUnfree := !mf.unfreeHuge.IsEmptyRange(fr)
	mf.mu.Unlock()

	if subrelLen != 0 {
		t.Fatalf("len(mf.subreleased) = %d, want 0 after releasing all pages", subrelLen)
	}
	if stillUnfree {
		t.Fatalf("mf.unfreeHuge still holds range %v after releasing all pages", fr)
	}
}
