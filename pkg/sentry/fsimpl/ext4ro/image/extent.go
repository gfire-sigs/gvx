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

package image

import (
	"fmt"
	"io"
)

// Extent tree layout.
const (
	extentMagic      = 0xF30A
	extentHeaderSize = 12
	extentEntrySize  = 12
	// extentMaxDepth is the deepest tree that the package reads.
	extentMaxDepth = 5
	// extentMaxInit is the largest length of a written extent. A larger length marks
	// an unwritten extent of length minus extentMaxInit.
	extentMaxInit = 32768
)

// runKind tells how a run of logical blocks maps to the image.
type runKind uint8

const (
	// runHole is a range without an extent. It reads as zero.
	runHole runKind = iota
	// runUnwritten is an unwritten extent. It reads as zero.
	runUnwritten
	// runData is a written extent. Its blocks follow in the image.
	runData
)

// extentRun is a run of logical blocks that map in the same way.
type extentRun struct {
	kind runKind
	// start is the first physical block of a runData run.
	start uint64
	// count is the number of logical blocks of the run. It is at least 1.
	count uint64
}

// noWindow is the window end of the root. The root has no parent index entry, so no
// window limits its entries.
const noWindow = ^uint64(0)

// validateNode validates the header and every entry of an extent node. The node is the
// i_block of an inode (60 bytes) or one block of the tree. The wantDepth argument is the
// depth that the parent requires, or -1 for the root. The minStart argument is the first
// logical block that the node may cover. The maxEnd argument is the end of the window of
// the node: the logical start of the next index entry of the parent, or noWindow. A leaf
// entry must end at or before maxEnd, and an index entry must start before it. It returns
// the depth of the node.
func (m *Image) validateNode(node []byte, wantDepth int, minStart, maxEnd uint64) (int, error) {
	entries, depth, err := validateNodeHeader(node, wantDepth)
	if err != nil {
		return 0, err
	}
	next := minStart
	for k := range entries {
		e := node[extentHeaderSize+k*extentEntrySize:]
		logical := uint64(le32(e[0:]))
		if k == 0 && logical < minStart {
			return 0, fmt.Errorf("child first block %d below the index start %d: %w", logical, minStart, ErrCorrupt)
		}
		if logical < next {
			return 0, fmt.Errorf("extent entry %d at logical block %d out of order: %w", k, logical, ErrCorrupt)
		}
		if depth == 0 {
			next, err = m.validateLeafEntry(e, k, logical, maxEnd)
		} else {
			next, err = m.validateIndexEntry(e, k, logical, maxEnd)
		}
		if err != nil {
			return 0, err
		}
	}
	return depth, nil
}

// validateNodeHeader validates the header of an extent node. The wantDepth argument is the
// depth that the parent requires, or -1 for the root. It returns the number of entries and
// the depth of the node. The entries lie inside the node.
func validateNodeHeader(node []byte, wantDepth int) (entries, depth int, err error) {
	// Unreachable: validateNode callers pass a 60-byte i_block or a block of at least 1024 bytes.
	if len(node) < extentHeaderSize {
		return 0, 0, fmt.Errorf("extent node of %d bytes: %w", len(node), ErrCorrupt)
	}
	if magic := le16(node[0:]); magic != extentMagic {
		return 0, 0, fmt.Errorf("extent magic %#x: %w", magic, ErrCorrupt)
	}
	entries = int(le16(node[2:]))
	maxEntries := int(le16(node[4:]))
	depth = int(le16(node[6:]))
	capacity := (len(node) - extentHeaderSize) / extentEntrySize
	if entries > maxEntries {
		return 0, 0, fmt.Errorf("%d extent entries above the maximum %d: %w", entries, maxEntries, ErrCorrupt)
	}
	if maxEntries > capacity {
		return 0, 0, fmt.Errorf("maximum %d above the capacity %d: %w", maxEntries, capacity, ErrCorrupt)
	}
	if depth > extentMaxDepth {
		return 0, 0, fmt.Errorf("extent depth %d above the limit %d: %w", depth, extentMaxDepth, ErrCorrupt)
	}
	if wantDepth >= 0 && depth != wantDepth {
		return 0, 0, fmt.Errorf("child extent node depth %d, want %d: %w", depth, wantDepth, ErrCorrupt)
	}
	if wantDepth >= 0 && entries == 0 {
		return 0, 0, fmt.Errorf("child extent node has zero entries: %w", ErrCorrupt)
	}
	return entries, depth, nil
}

// validateLeafEntry validates the extent e at index k of a leaf node. The extent starts at
// the logical block logical, and it must end at or before maxEnd. It returns the first
// logical block after the extent.
func (m *Image) validateLeafEntry(e []byte, k int, logical, maxEnd uint64) (uint64, error) {
	phys, length, _ := decodeExtent(e)
	if length == 0 {
		return 0, fmt.Errorf("extent entry %d has length zero: %w", k, ErrCorrupt)
	}
	if !m.blockRange(phys, length) {
		return 0, fmt.Errorf("extent entry %d at block %d for %d blocks beyond the image: %w",
			k, phys, length, ErrCorrupt)
	}
	if logical+length > maxEnd {
		return 0, fmt.Errorf("extent entry %d ends at logical block %d past the window end %d: %w",
			k, logical+length, maxEnd, ErrCorrupt)
	}
	return logical + length, nil
}

// validateIndexEntry validates the entry e at index k of an index node. The entry starts at
// the logical block logical, and it must start before maxEnd. It returns the first logical
// block where the next entry may start.
func (m *Image) validateIndexEntry(e []byte, k int, logical, maxEnd uint64) (uint64, error) {
	child := decodeIndex(e)
	if !m.blockRange(child, 1) {
		return 0, fmt.Errorf("index entry %d points to block %d past the block count: %w", k, child, ErrCorrupt)
	}
	if logical >= maxEnd {
		return 0, fmt.Errorf("index entry %d starts at logical block %d at or past the window end %d: %w",
			k, logical, maxEnd, ErrCorrupt)
	}
	return logical + 1, nil
}

// decodeExtent returns the first physical block, the number of blocks, and the kind of the
// extent e of a leaf node. The kind is runData or runUnwritten.
func decodeExtent(e []byte) (phys, length uint64, kind runKind) {
	raw := le16(e[4:])
	length, kind = uint64(raw), runData
	if raw > extentMaxInit {
		length, kind = uint64(raw-extentMaxInit), runUnwritten
	}
	phys = uint64(le32(e[8:])) | uint64(le16(e[6:]))<<32
	return phys, length, kind
}

// decodeIndex returns the block of the child that the entry e of an index node names.
func decodeIndex(e []byte) uint64 {
	return uint64(le32(e[4:])) | uint64(le16(e[8:]))<<32
}

// scanRuns calls emit for each run of the inode from logical block lb up to limit, in order.
// The runs cover the range without a gap. A node of the extent tree is read only when the range
// reaches it, and once for each index entry that names it. The scan keeps one buffer for each
// depth of the tree. A non-nil error from emit stops the scan, and scanRuns returns that error.
func (m *Image) scanRuns(i *Inode, lb, limit uint64, emit func(extentRun) error) error {
	depth, err := m.validateNode(i.block[:], -1, 0, noWindow)
	if err != nil {
		return err
	}
	s := runScanner{m: m, emit: emit}
	_, err = s.scan(i.block[:], depth, noWindow, lb, limit)
	return err
}

// runScanner holds the buffers of one scan.
type runScanner struct {
	m    *Image
	emit func(extentRun) error
	// bufs[d] holds a node of depth d. A buffer is allocated on its first use.
	bufs [extentMaxDepth][]byte
}

// buffer returns the buffer of depth d.
func (s *runScanner) buffer(d int) []byte {
	if s.bufs[d] == nil {
		s.bufs[d] = make([]byte, s.m.blockSize)
	}
	return s.bufs[d]
}

// scan emits the runs of node from logical block cur up to the lower of limit and window. The
// node is validated and has depth depth. Its window ends at window. The scan returns the first
// logical block that it did not emit.
func (s *runScanner) scan(node []byte, depth int, window, cur, limit uint64) (uint64, error) {
	entries := int(le16(node[2:]))
	for k := 0; k < entries && cur < limit; k++ {
		e := node[extentHeaderSize+k*extentEntrySize:]
		start := uint64(le32(e[0:]))
		next := window
		if k+1 < entries {
			next = uint64(le32(node[extentHeaderSize+(k+1)*extentEntrySize:]))
		}
		if cur >= next {
			continue
		}
		var err error
		if cur, err = s.emitHole(cur, min(start, limit)); err != nil {
			return cur, err
		}
		if cur >= limit {
			break
		}
		if depth == 0 {
			cur, err = s.emitExtent(e, start, cur, limit)
		} else {
			cur, err = s.scanChild(decodeIndex(e), depth-1, extentWindow{start: start, end: next}, cur, limit)
		}
		if err != nil {
			return cur, err
		}
	}
	return s.emitHole(cur, min(window, limit))
}

// emitHole emits the hole from logical block cur up to end. It emits nothing when cur is at
// or past end. It returns the first logical block that it did not emit.
func (s *runScanner) emitHole(cur, end uint64) (uint64, error) {
	if cur >= end {
		return cur, nil
	}
	if err := s.emit(extentRun{kind: runHole, count: end - cur}); err != nil {
		return cur, err
	}
	return end, nil
}

// emitExtent emits the part of the extent e from logical block cur up to limit. The extent
// starts at the logical block start, at or before cur. It emits nothing when the extent ends
// at or before cur. It returns the first logical block that it did not emit.
func (s *runScanner) emitExtent(e []byte, start, cur, limit uint64) (uint64, error) {
	phys, length, kind := decodeExtent(e)
	if cur >= start+length {
		return cur, nil
	}
	end := min(start+length, limit)
	if err := s.emit(extentRun{kind: kind, start: phys + (cur - start), count: end - cur}); err != nil {
		return cur, err
	}
	return end, nil
}

// extentWindow is the range of logical blocks that an index entry gives to its child node.
type extentWindow struct {
	// start is the first logical block of the window.
	start uint64
	// end is the first logical block after the window.
	end uint64
}

// scanChild reads and validates the node of depth depth at block. Then it emits the runs of
// the node from logical block cur up to the lower of limit and the end of the window w. It
// returns the first logical block that it did not emit.
func (s *runScanner) scanChild(block uint64, depth int, w extentWindow, cur, limit uint64) (uint64, error) {
	buf := s.buffer(depth)
	if err := s.m.readBlock(block, buf); err != nil {
		return cur, err
	}
	if _, err := s.m.validateNode(buf, depth, w.start, w.end); err != nil {
		return cur, err
	}
	return s.scan(buf, depth, w.end, cur, limit)
}

// readData fills p from offset off of the content of inode i. The caller keeps off plus
// len(p) inside the size of the inode.
func (m *Image) readData(i *Inode, p []byte, off uint64) error {
	if i.inline() {
		copy(p, i.block[off:off+uint64(len(p))])
		return nil
	}
	if len(p) == 0 {
		return nil
	}
	bs := uint64(m.blockSize)
	end := off + uint64(len(p))
	cur := off / bs
	// The last block of the range holds the byte end-1.
	limit := (end-1)/bs + 1
	return m.scanRuns(i, cur, limit, func(run extentRun) error {
		runStart := cur * bs
		from := max(off, runStart)
		to := min(end, (cur+run.count)*bs)
		chunk := p[from-off : to-off]
		if run.kind == runData {
			if err := m.readAt(chunk, int64(run.start*bs+(from-runStart))); err != nil {
				return err
			}
		} else {
			clear(chunk)
		}
		cur += run.count
		return nil
	})
}

// ReadAt reads the content of a regular file, a directory, or a symbolic link at offset
// off. Holes and unwritten extents read as zero. At the end of the content, it returns
// io.EOF with the bytes that it read.
func (m *Image) ReadAt(i *Inode, p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset %d", off)
	}
	switch i.Mode & modeTypeMask {
	case modeReg, modeDir, modeLnk:
	default:
		return 0, fmt.Errorf("inode %d has no data: %w", i.Number, ErrUnsupported)
	}
	if uint64(off) >= i.Size {
		return 0, io.EOF
	}
	n := len(p)
	atEnd := false
	if rest := i.Size - uint64(off); uint64(n) > rest {
		n = int(rest)
		atEnd = true
	}
	if err := m.readData(i, p[:n], uint64(off)); err != nil {
		return 0, err
	}
	if atEnd {
		return n, io.EOF
	}
	return n, nil
}

// DataRuns calls fn for each run of data blocks of the regular file i, in order. The
// run is given by its byte offset in the file and its length in bytes. A run ends at
// the size of the file. Holes and unwritten extents are skipped. An error of fn stops
// the walk, and DataRuns returns that error. The file has no runs when its size is zero.
//
// The runs of one file hold at most the size of the image in bytes. A valid image never
// maps one block twice, so a file that maps more gives ErrCorrupt. DataRuns gives that
// error before it calls fn for the run that passes the size.
func (m *Image) DataRuns(i *Inode, fn func(off, length uint64) error) error {
	if i.Mode&modeTypeMask != modeReg {
		return fmt.Errorf("inode %d is not a regular file: %w", i.Number, ErrUnsupported)
	}
	if i.Size == 0 {
		return nil
	}
	bs := uint64(m.blockSize)
	blocks := i.Size / bs
	if i.Size%bs != 0 {
		blocks++
	}
	var cur, mapped uint64
	return m.scanRuns(i, 0, blocks, func(run extentRun) error {
		start := cur
		cur += run.count
		if run.kind != runData {
			return nil
		}
		off := start * bs
		length := run.count * bs
		if off+length > i.Size {
			length = i.Size - off
		}
		// The bound keeps mapped at most the size of the image, so the subtraction stays positive.
		if length > uint64(m.size)-mapped {
			return fmt.Errorf("inode %d maps more than %d data bytes, the size of the image: %w",
				i.Number, m.size, ErrCorrupt)
		}
		mapped += length
		return fn(off, length)
	})
}
