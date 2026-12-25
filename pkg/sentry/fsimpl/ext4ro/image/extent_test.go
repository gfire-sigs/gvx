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
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// errStopScan stops the scan of mapLogical after its first run. It is not a failure.
var errStopScan = errors.New("stop the scan of extent runs")

// mapLogical returns the run that starts at logical block lb of the inode. The run ends before
// limit, which must be larger than lb.
func (m *Image) mapLogical(i *Inode, lb, limit uint64) (extentRun, error) {
	var first extentRun
	err := m.scanRuns(i, lb, limit, func(run extentRun) error {
		first = run
		return errStopScan
	})
	if err != nil && err != errStopScan {
		return extentRun{}, err
	}
	return first, nil
}

// testEntryPhys returns the first physical block of the extent entry at byte offset off.
func testEntryPhys(img []byte, off int) uint64 {
	return uint64(getU32(img, off+8)) | uint64(getU16(img, off+6))<<32
}

// testFreeBlocks returns n distinct blocks that the block bitmap of group 0 marks as free.
// The search starts at block 256 of group 0.
func testFreeBlocks(t *testing.T, img []byte, n int) []int {
	t.Helper()
	bs := testBlockSize(img)
	fdb := int(getU32(img, testSuperOff+20))
	bitmap := int(getU32(img, testDescOff(img))) * bs
	blocks := int(getU32(img, testSuperOff+4))
	var out []int
	for i := 256; i < blocks-fdb && len(out) < n; i++ {
		if img[bitmap+i/8]&(1<<(i%8)) == 0 {
			out = append(out, fdb+i)
		}
	}
	if len(out) < n {
		t.Fatalf("the block bitmap has %d free blocks from block 256, want %d", len(out), n)
	}
	return out
}

// testFreeBlock returns one block that the block bitmap of group 0 marks as free.
func testFreeBlock(t *testing.T, img []byte) int {
	t.Helper()
	return testFreeBlocks(t, img, 1)[0]
}

// testDepthOneImage returns a copy of default4k in which sparse.bin has an extent tree of
// depth 1 with two index entries. The first leaf starts at logical block 40. It holds the
// twelve extents of the original leaf, each shifted by 40 blocks. The second leaf starts at
// logical block 100. It is a new block from the block bitmap, and it maps the data block of
// "block 00". The first leaf keeps the data blocks of the original file.
func testDepthOneImage(t *testing.T) ([]byte, uint32) {
	t.Helper()
	img := loadImage(t, "default4k")
	sparse := testInodeNumber(t, img, "sparse.bin")
	bs := testBlockSize(img)
	leaf := testSparseLeaf(img, sparse)
	phys := testEntryPhys(img, leaf+12)
	free := testFreeBlock(t, img)
	for i := range 12 {
		putU32(img, leaf+12+12*i, uint32(40+5*i))
	}

	second := free * bs
	putU16(img, second, 0xF30A)
	putU16(img, second+2, 1)
	putU16(img, second+4, uint16((bs-12)/12))
	putU16(img, second+6, 0)
	putU32(img, second+12, 100)
	putU16(img, second+16, 1)
	putU16(img, second+18, uint16(phys>>32))
	putU32(img, second+20, uint32(phys))

	ino := testInodeOff(img, sparse)
	putU16(img, ino+42, 2)
	putU32(img, ino+52, 40)
	putU32(img, ino+64, 100)
	putU32(img, ino+68, uint32(free))
	putU16(img, ino+72, 0)
	return img, sparse
}

// TestImageDepthOneTreeReadsHolesAndData reads a depth-1 tree. The blocks before its first
// index entry and the hole between two extents read as zero. The data blocks read their
// content.
func TestImageDepthOneTreeReadsHolesAndData(t *testing.T) {
	img, sparse := testDepthOneImage(t)
	m := openImage(t, img)
	in, err := m.Inode(sparse)
	if err != nil {
		t.Fatalf("Inode(sparse.bin): %v", err)
	}
	bs := int64(m.BlockSize())

	head := make([]byte, 4096)
	if n, err := m.ReadAt(in, head, 0); n != len(head) || err != nil {
		t.Fatalf("ReadAt(0) = %d, %v; want %d, nil", n, err, len(head))
	}
	for i, b := range head {
		if b != 0 {
			t.Fatalf("byte %d of block 0 = %#x, want 0", i, b)
		}
	}
	read := func(off int64, n int) string {
		t.Helper()
		p := make([]byte, n)
		got, err := m.ReadAt(in, p, off)
		if got != n || err != nil {
			t.Fatalf("ReadAt(%d) = %d, %v; want %d, nil", off, got, err, n)
		}
		return string(p)
	}
	if got := read(40*bs, 8); got != "block 00" {
		t.Errorf("block 40 = %q, want \"block 00\"", got)
	}
	if got := read(41*bs, 8); got != strings.Repeat("\x00", 8) {
		t.Errorf("block 41 = %q, want zeros", got)
	}
	if got := read(45*bs, 8); got != "block 01" {
		t.Errorf("block 45 = %q, want \"block 01\"", got)
	}
}

// TestImageLookupBranches maps logical blocks of the depth-1 tree. Each case reaches one
// branch of the lookup, and the expected run shows the branch result.
func TestImageLookupBranches(t *testing.T) {
	img, sparse := testDepthOneImage(t)
	m := openImage(t, img)
	in, err := m.Inode(sparse)
	if err != nil {
		t.Fatalf("Inode(sparse.bin): %v", err)
	}
	base := loadImage(t, "default4k")
	phys := testEntryPhys(base, testSparseLeaf(base, sparse)+12)

	cases := []struct {
		name      string
		lb, limit uint64
		want      extentRun
	}{
		{
			// No index entry starts at or before block 0. The hole ends at the first index entry.
			name:  "hole before the first index entry",
			lb:    0,
			limit: 74,
			want:  extentRun{kind: runHole, count: 40},
		},
		{
			// The request ends before the first index entry, so the limit ends the hole.
			name:  "hole cut by the request limit",
			lb:    0,
			limit: 30,
			want:  extentRun{kind: runHole, count: 30},
		},
		{
			// The hole between two leaf entries ends at the next leaf entry.
			name:  "hole between two leaf entries",
			lb:    41,
			limit: 60,
			want:  extentRun{kind: runHole, count: 4},
		},
		{
			// The hole after the last extent of the first child ends at the second index entry.
			name:  "hole cut by the next index entry",
			lb:    96,
			limit: 105,
			want:  extentRun{kind: runHole, count: 4},
		},
		{
			name:  "data run of one block",
			lb:    40,
			limit: 41,
			want:  extentRun{kind: runData, start: phys, count: 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.mapLogical(in, tc.lb, tc.limit)
			if err != nil {
				t.Fatalf("mapLogical(%d, %d): %v", tc.lb, tc.limit, err)
			}
			if got != tc.want {
				t.Errorf("mapLogical(%d, %d) = %+v, want %+v", tc.lb, tc.limit, got, tc.want)
			}
		})
	}
}

// TestImageLookupClipsRunsAtLimit verifies that a data run ends at the limit of the request,
// even when its extent is longer.
func TestImageLookupClipsRunsAtLimit(t *testing.T) {
	m := openNamed(t, "default4k")
	long := lookupPath(t, m, "/dir/long.txt")
	run, err := m.mapLogical(long, 0, 100)
	if err != nil {
		t.Fatalf("mapLogical(0, 100): %v", err)
	}
	if run.kind != runData || run.count < 2 {
		t.Fatalf("/dir/long.txt maps %+v at block 0, want a data run of at least 2 blocks", run)
	}
	run, err = m.mapLogical(long, 0, 1)
	if err != nil {
		t.Fatalf("mapLogical(0, 1): %v", err)
	}
	if run.kind != runData || run.count != 1 {
		t.Errorf("mapLogical(0, 1) = %+v, want a data run of 1 block", run)
	}
}

// TestImageReadAtNegativeOffset verifies that ReadAt rejects a negative offset.
func TestImageReadAtNegativeOffset(t *testing.T) {
	m := openNamed(t, "default4k")
	in := lookupPath(t, m, "/hello.txt")
	n, err := m.ReadAt(in, make([]byte, 4), -1)
	if n != 0 || err == nil || err == io.EOF || !strings.Contains(err.Error(), "negative offset -1") {
		t.Errorf("ReadAt(-1) = %d, %v; want 0 and an error with \"negative offset -1\"", n, err)
	}
}

// TestImageReadAtEndOfFile verifies that ReadAt at the size and past it returns 0 and io.EOF,
// and that it does not change the buffer.
func TestImageReadAtEndOfFile(t *testing.T) {
	m := openNamed(t, "default4k")
	in := lookupPath(t, m, "/hello.txt")
	if in.Size != 11 {
		t.Fatalf("/hello.txt has size %d, want 11", in.Size)
	}
	for _, off := range []int64{11, 12, 1 << 20} {
		buf := bytes.Repeat([]byte{0xAA}, 16)
		n, err := m.ReadAt(in, buf, off)
		if n != 0 || err != io.EOF {
			t.Errorf("ReadAt(%d) = %d, %v; want 0, EOF", off, n, err)
		}
		if !bytes.Equal(buf, bytes.Repeat([]byte{0xAA}, 16)) {
			t.Errorf("ReadAt(%d) changed the buffer to % x", off, buf)
		}
	}
}

// TestValidateNodeHeaderRejectsEmptyChildNode verifies that non-root child
// extent blocks with zero entries are rejected as corrupt, preventing
// many-to-one index amplification against an empty leaf block.
func TestValidateNodeHeaderRejectsEmptyChildNode(t *testing.T) {
	node := make([]byte, 60)
	node[0] = byte(extentMagic & 0xff)
	node[1] = byte(extentMagic >> 8)
	// entries = 0, maxEntries = 4, depth = 0
	node[4] = 4

	if _, _, err := validateNodeHeader(node, -1); err != nil {
		t.Fatalf("root node with 0 entries failed: %v", err)
	}
	if _, _, err := validateNodeHeader(node, 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("child node with 0 entries err = %v, want ErrCorrupt", err)
	}
}
