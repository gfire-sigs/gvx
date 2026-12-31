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
	"archive/tar"
	"encoding/binary"
	"fmt"
	"io"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// MemoryFileOf returns the pgalloc.MemoryFile used by the given tmpfs
// filesystem. If vfsfs is not a tmpfs filesystem, MemoryFileOf returns nil.
func MemoryFileOf(vfsfs *vfs.Filesystem) *pgalloc.MemoryFile {
	if fs, _ := vfsfs.Impl().(*filesystem); fs != nil {
		return fs.mf
	}
	return nil
}

// FSCheckpointWrite serializes the given tmpfs filesystem to dst. The contents
// of its regular files are not written to dst; instead, callers must
// separately save and restore the contents of the filesystem's MemoryFile. If
// vfsfs is not a tmpfs filesystem, FSCheckpointWrite returns an error.
//
// Preconditions: The Kernel must be paused and quiesced.
func FSCheckpointWrite(ctx context.Context, vfsfs *vfs.Filesystem, dst io.Writer) error {
	fs, _ := vfsfs.Impl().(*filesystem)
	if fs == nil {
		return fmt.Errorf("non-tmpfs filesystem: %T", vfsfs.Impl())
	}
	return fs.tarWrite(ctx, dst, fsckptTarWriterCallbacks{})
}

// fsckptTarWriterCallbacks implements tarWriterCallbacks by storing MemoryFile
// offsets containing regular file data in the tar archive.
type fsckptTarWriterCallbacks struct{}

// fsckptUnwritten marks a reservation in the segment's backing offset.
// MemoryFile offsets fit in a signed file offset, so older checkpoints
// always have this bit clear.
const fsckptUnwritten = uint64(1) << 63

// fsckptRegularFileSegment describes a range and its MemoryFile backing.
// Value also carries the fsckptUnwritten flag.
//
// +marshal slice:CheckpointRegularFileSegmentSlice
type fsckptRegularFileSegment struct {
	Start uint64
	End   uint64
	Value uint64
}

// +checklocks:rf.inode.mu
func (fsckptTarWriterCallbacks) writeRegularFile(ctx context.Context, rf *regularFile, hdr *tar.Header, tw *tar.Writer, _ io.Writer) error {
	rf.dataMu.RLock()
	size := rf.size.RacyLoad()
	var data []fsckptRegularFileSegment
	unwritten := rf.unwritten.FirstSegment()
	for seg := rf.data.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		for start := seg.Start(); start < seg.End(); {
			for unwritten.Ok() && unwritten.End() <= start {
				unwritten = unwritten.NextSegment()
			}
			end := seg.End()
			value := seg.Value() + (start - seg.Start())
			if unwritten.Ok() {
				if start < unwritten.Start() {
					end = min(end, unwritten.Start())
				} else {
					end = min(end, unwritten.End())
					value |= fsckptUnwritten
				}
			}
			data = append(data, fsckptRegularFileSegment{Start: start, End: end, Value: value})
			start = end
		}
	}
	rf.dataMu.RUnlock()

	hdr.Size = 8 /* size */ + int64(len(data))*int64((*fsckptRegularFileSegment)(nil).SizeBytes())
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("failed to write tar header: %w", err)
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], size)
	if _, err := tw.Write(buf[:]); err != nil {
		return fmt.Errorf("failed to write file size to tar: %w", err)
	}
	if _, err := WriteCheckpointRegularFileSegmentSlice(tw, data); err != nil {
		return fmt.Errorf("failed to write file segments to tar: %w", err)
	}
	return nil
}

// fsckptTarReaderCallbacks implements tarReaderCallbacks by storing MemoryFile
// offsets containing regular file data in the tar archive.
type fsckptTarReaderCallbacks struct {
	fs *filesystem
}

func (cb *fsckptTarReaderCallbacks) regularFileRead(ctx context.Context, hdr *tar.Header, tr *tar.Reader, rf *regularFile) error {
	if hdr.Size < 8 {
		return fmt.Errorf("header size %d too small for regular file size", hdr.Size)
	}
	remSize := hdr.Size - 8
	segSize := int64((*fsckptRegularFileSegment)(nil).SizeBytes())
	if remSize%segSize != 0 {
		return fmt.Errorf("header size %d is not 8 + integer multiple of %d", hdr.Size, segSize)
	}
	var buf [8]byte
	if _, err := io.ReadFull(tr, buf[:]); err != nil {
		return fmt.Errorf("failed to read file size from tar: %w", err)
	}
	size := binary.LittleEndian.Uint64(buf[:])
	segs := make([]fsckptRegularFileSegment, remSize/segSize)
	if _, err := ReadCheckpointRegularFileSegmentSlice(tr, segs); err != nil {
		return fmt.Errorf("failed to read file segments from tar: %w", err)
	}
	rf.inode.mu.Lock()
	defer rf.inode.mu.Unlock()
	rf.dataMu.Lock()
	defer rf.dataMu.Unlock()
	n := uint64(0)
	for _, seg := range segs {
		n += (seg.End - seg.Start) >> hostarch.PageShift
	}
	if !cb.fs.accountPages(n) {
		return fmt.Errorf("restored filesystem would exceed size limit of %d pages", cb.fs.maxSizeInPages)
	}
	rf.size.Store(size)
	rf.pages.Store(n)
	gap := rf.data.FirstGap()
	for _, seg := range segs {
		mr := memmap.MappableRange{Start: seg.Start, End: seg.End}
		gap = rf.data.Insert(gap, mr, seg.Value&^fsckptUnwritten).NextGap()
		if seg.Value&fsckptUnwritten != 0 {
			rf.unwritten.InsertRange(mr, mr.Start)
		}
	}
	return nil
}
