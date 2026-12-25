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
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

// mustWalk runs the walk of src and fails the test when Open fails. It logs the cost of the
// walk.
func mustWalk(t *testing.T, src *countingSource) walkResult {
	t.Helper()
	res := runWalk(src)
	if res.openErr != nil {
		t.Fatalf("Open: %v", res.openErr)
	}
	t.Logf("visited %d inodes; %s", res.visited, res.mon.summary())
	return res
}

// hostileWalkBlocks is the number of blocks of the images of the walks that stop at the
// limit of inodes. The directories of an image hold at most its size, so the image holds
// one block for each read of a walk up to walkMaxInodes. The limit of inodes then stops
// the walk before the directory budget does.
const hostileWalkBlocks = 2100

// TestHostileDirectoryNamesItself walks a root directory whose entries name the root
// directory three times. The walk stops at the limit of inodes.
func TestHostileDirectoryNamesItself(t *testing.T) {
	b := newBldImage(hostileWalkBlocks)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{RootInode, "s1", bldFtypeDir},
		bldRec{RootInode, "s2", bldFtypeDir},
		bldRec{RootInode, "s3", bldFtypeDir},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)
	if res.visited != walkMaxInodes {
		t.Errorf("walk visited %d inodes, want the limit %d", res.visited, walkMaxInodes)
	}
}

// TestHostileDirectoriesNameEachOther walks two directories that name each other, and each
// of them names the other twice. The walk stops at the limit of inodes.
func TestHostileDirectoriesNameEachOther(t *testing.T) {
	b := newBldImage(hostileWalkBlocks)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "a", bldFtypeDir},
		bldRec{13, "b", bldFtypeDir},
	))
	b.setBlock(9, dirBlock(
		bldRec{12, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{13, "x", bldFtypeDir},
		bldRec{13, "y", bldFtypeDir},
	))
	b.setBlock(10, dirBlock(
		bldRec{13, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "p", bldFtypeDir},
		bldRec{12, "q", bldFtypeDir},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 4,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
	b.setInode(12, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 9))))
	b.setInode(13, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 10))))
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)
	if res.visited != walkMaxInodes {
		t.Errorf("walk visited %d inodes, want the limit %d", res.visited, walkMaxInodes)
	}
}

// TestHostileExtentTreePointsToItself gives an inode a depth-2 root whose index entry names
// block 8. Block 8 is an index node of depth 1 that names itself. The read must fail with
// a depth error, because block 8 has depth 1 where its child must have depth 0.
func TestHostileExtentTreePointsToItself(t *testing.T) {
	selfLoop := func(mode uint16) *bldImage {
		b := newBldImage(16)
		b.setBlock(bldRootBlock, dirBlock(
			bldRec{RootInode, ".", bldFtypeDir},
			bldRec{RootInode, "..", bldFtypeDir},
			bldRec{12, "f", bldFtypeReg},
		))
		b.setBlock(8, extentNode(1, bldExtentMax, extentIndex(0, 8)))
		b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
			inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
		b.setInode(12, mode, bldBlockSize, bldFlagExts, 1,
			inodeRoot(extentNode(2, 4, extentIndex(0, 8))))
		return b
	}
	t.Run("regular file", func(t *testing.T) {
		b := selfLoop(bldModeReg)
		mustWalk(t, newCountingSource(b.img)).assert(t)
		m := openImage(t, b.img)
		in, err := m.Inode(12)
		if err != nil {
			t.Fatalf("Inode(12): %v", err)
		}
		_, err = m.ReadAt(in, make([]byte, 16), 0)
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "want 0") {
			t.Errorf("ReadAt error %v, want ErrCorrupt with \"want 0\"", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		b := selfLoop(bldModeDir)
		mustWalk(t, newCountingSource(b.img)).assert(t)
		m := openImage(t, b.img)
		in, err := m.Inode(12)
		if err != nil {
			t.Fatalf("Inode(12): %v", err)
		}
		_, err = m.ReadDir(in)
		if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "want 0") {
			t.Errorf("ReadDir error %v, want ErrCorrupt with \"want 0\"", err)
		}
	})
}

// TestHostileRegularFileSizeHuge gives a regular file a size of 2^62 and of 2^64-1 bytes.
// Each read beyond the one extent reads zero. The walk stays inside its limits.
func TestHostileRegularFileSizeHuge(t *testing.T) {
	cases := []struct {
		size uint64
		offs []int64
	}{
		{size: 1 << 62, offs: []int64{1 << 40, 1<<62 - 4096}},
		{size: math.MaxUint64, offs: []int64{1 << 40, 1<<62 - 4096, math.MaxInt64 - 4095}},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("size %#x", tc.size), func(t *testing.T) {
			b := newBldImage(16)
			b.setBlock(bldRootBlock, dirBlock(
				bldRec{RootInode, ".", bldFtypeDir},
				bldRec{RootInode, "..", bldFtypeDir},
				bldRec{12, "f", bldFtypeReg},
			))
			b.setBlock(9, bytes.Repeat([]byte{'h'}, bldBlockSize))
			b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
				inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
			b.setInode(12, bldModeReg, tc.size, bldFlagExts, 1,
				inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 9))))

			mustWalk(t, newCountingSource(b.img)).assert(t)

			m := openImage(t, b.img)
			in, err := m.Inode(12)
			if err != nil {
				t.Fatalf("Inode(12): %v", err)
			}
			if in.Size != tc.size {
				t.Fatalf("Size = %#x, want %#x", in.Size, tc.size)
			}
			for _, off := range tc.offs {
				buf := make([]byte, 4096)
				n, err := m.ReadAt(in, buf, off)
				if n != len(buf) || err != nil {
					t.Errorf("ReadAt(%#x) = %d, %v; want 4096 and nil", off, n, err)
				}
				if !bytes.Equal(buf, make([]byte, len(buf))) {
					t.Errorf("ReadAt(%#x) returned data in a hole", off)
				}
			}
		})
	}
}

// TestHostileGroupCountDoesNotFit opens a 64-bit image whose blocks_count is 2^40. Its
// group descriptors would fill far more than 64 MiB. Open must fail before it reads them.
// The source is 2^50 bytes long and serves zero bytes beyond its buffer.
func TestHostileGroupCountDoesNotFit(t *testing.T) {
	img := bldMinimal()
	const sb = testSuperOff
	putU32(img, sb+96, 0x0002|0x0040|0x0080) // filetype, extents, 64-bit
	putU16(img, sb+254, 64)                  // descriptor size
	putU32(img, sb+4, 0)                     // blocks_count_lo
	putU32(img, sb+336, 256)                 // blocks_count_hi: 2^40 blocks
	src := newCountingSource(img)
	src.size = 1 << 50
	res := runWalk(src)
	if !errors.Is(res.openErr, ErrCorrupt) || res.openErr == nil || !strings.Contains(res.openErr.Error(), "descriptors exceed") {
		t.Fatalf("Open error %v, want ErrCorrupt with \"descriptors exceed\"", res.openErr)
	}
	t.Logf("Open error: %v; %s", res.openErr, res.mon.summary())
	res.assert(t)
	if calls := src.calls.Load(); calls != 1 {
		t.Errorf("Open made %d ReadAt calls, want 1: the superblock only", calls)
	}
}

// TestHostileManyOneBlockGroups opens images in which every group has one block. The group
// descriptors of 2000000 groups fill 61 MiB, which is below the limit of Open. The
// descriptors of 2200000 groups fill more than 64 MiB, so Open must fail before it reads them.
func TestHostileManyOneBlockGroups(t *testing.T) {
	cases := []struct {
		name    string
		groups  uint32
		wantErr bool
	}{
		{name: "2000000 groups", groups: 2000000},
		{name: "2200000 groups", groups: 2200000, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := newBldImage(bldRootBlock)
			const sb = testSuperOff
			blocks := tc.groups + 1
			putU32(hdr.img, sb+0, 8) // inodes_count
			putU32(hdr.img, sb+4, blocks)
			putU32(hdr.img, sb+32, 1) // blocks per group
			putU32(hdr.img, sb+40, 8) // inodes per group
			src := newCountingSource(hdr.img)
			src.size = int64(blocks) * bldBlockSize
			mon := &callMonitor{src: src}
			var m *Image
			err := mon.open(func() (err error) {
				m, err = Open(src, src.size)
				return err
			})
			if tc.wantErr {
				if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "descriptors exceed") {
					t.Fatalf("Open error %v, want ErrCorrupt with \"descriptors exceed\"", err)
				}
				mon.assert(t)
				return
			}
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if got := len(m.inodeTables); got != int(tc.groups) {
				t.Errorf("Open read %d group descriptors, want %d", got, tc.groups)
			}
			mon.assert(t)
			t.Logf("Open passes; %s", mon.summary())
		})
	}
}

// TestHostileInodeAboveCount names inode 17 in a directory of an image with 16 inodes. Both
// Inode(17) and the directory record must fail.
func TestHostileInodeAboveCount(t *testing.T) {
	b := newBldImage(8)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{17, "x", bldFtypeReg},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)
	if res.visited != 1 {
		t.Errorf("walk visited %d inodes, want 1: the root only", res.visited)
	}

	m := openImage(t, b.img)
	if _, err := m.Inode(m.Inodes() + 1); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "outside 1 to 16") {
		t.Errorf("Inode(17) error %v, want ErrCorrupt with \"outside 1 to 16\"", err)
	}
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	if _, err := m.ReadDir(root); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "names inode 17 of 16") {
		t.Errorf("ReadDir error %v, want ErrCorrupt with \"names inode 17 of 16\"", err)
	}
}

// TestHostileExtentDepthAboveLimit gives an inode an extent root of depth 6. The depth limit
// is 5. Inode must fail, even though a chain of nodes of depth 5 to 0 follows the root.
func TestHostileExtentDepthAboveLimit(t *testing.T) {
	b := newBldImage(16)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "f", bldFtypeReg},
	))
	b.setBlock(8, extentNode(5, bldExtentMax, extentIndex(0, 9)))
	b.setBlock(9, extentNode(4, bldExtentMax, extentIndex(0, 10)))
	b.setBlock(10, extentNode(3, bldExtentMax, extentIndex(0, 11)))
	b.setBlock(11, extentNode(2, bldExtentMax, extentIndex(0, 12)))
	b.setBlock(12, extentNode(1, bldExtentMax, extentIndex(0, 13)))
	b.setBlock(13, extentNode(0, bldExtentMax, extentLeaf(0, 1, 14)))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
	b.setInode(12, bldModeReg, bldBlockSize, bldFlagExts, 1,
		inodeRoot(extentNode(6, 4, extentIndex(0, 8))))
	m := openImage(t, b.img)
	if _, err := m.Inode(12); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "above the limit 5") {
		t.Errorf("Inode(12) error %v, want ErrCorrupt with \"above the limit 5\"", err)
	}
	mustWalk(t, newCountingSource(b.img)).assert(t)
}

// TestHostileDirectoryEntryLimit reads a directory of 65537 entries. The count includes "."
// and "..". ReadDir must reject it, because one call returns at most 65536 entries.
func TestHostileDirectoryEntryLimit(t *testing.T) {
	const entries = 65537
	const perBlock = bldBlockSize / 16
	const blocks = (entries + perBlock - 1) / perBlock
	b := newBldImage(bldRootBlock + blocks)
	for blk := range blocks {
		var recs []bldRec
		for k := 0; k < perBlock && blk*perBlock+k < entries; k++ {
			g := blk*perBlock + k
			switch g {
			case 0:
				recs = append(recs, bldRec{RootInode, ".", bldFtypeDir})
			case 1:
				recs = append(recs, bldRec{RootInode, "..", bldFtypeDir})
			default:
				recs = append(recs, bldRec{13, fmt.Sprintf("%08d", g), bldFtypeReg})
			}
		}
		b.setBlock(bldRootBlock+blk, dirBlock(recs...))
	}
	b.setInode(RootInode, bldModeDir, blocks*bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, blocks, bldRootBlock))))

	m := openImage(t, b.img)
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	if _, err := m.ReadDir(root); !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "has more than 65536 entries") {
		t.Errorf("ReadDir error %v, want ErrUnsupported with \"has more than 65536 entries\"", err)
	}
	mustWalk(t, newCountingSource(b.img)).assert(t)
}

// bldDeepRoot is the block of the root directory of the deep-tree images.
const bldDeepRoot = 41

// bldDeepDirBlocks is the number of blocks of the directory of the deep-tree tests.
const bldDeepDirBlocks = 16384

// bldDeepDir returns an image whose root directory holds "big". The directory "big" is 16 MiB
// long. Its extent tree has depth 5 and 1025 leaf entries. Its blocks map to 16 physical blocks
// that hold empty records, so that the directory reads without error. The image is larger than
// "big", so that the directory budget of the image admits one read of "big" and the root.
func bldDeepDir() *bldImage {
	const (
		firstLeaf = 24
		indexD    = 37
		indexC    = 38
		indexB    = 39
		indexA    = 40
	)
	b := newBldImage(bldDeepDirBlocks + bldDeepRoot + 1)
	// Logical block 0 of "big" holds ".", "..", and "x".
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{12, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{13, "x", bldFtypeReg},
	))
	// Blocks 8 to 23 hold one record without an inode each.
	for blk := 8; blk < 24; blk++ {
		b.setBlock(blk, dirBlock(bldRec{0, "", 0}))
	}

	var logicals []uint32
	var entries [][]byte
	logicals = append(logicals, 0)
	entries = append(entries, extentLeaf(0, 1, 7))
	for k := range 1023 {
		lb := uint32(1 + 16*k)
		logicals = append(logicals, lb)
		entries = append(entries, extentLeaf(lb, 16, 8))
	}
	logicals = append(logicals, 16369)
	entries = append(entries, extentLeaf(16369, 15, 8))

	var index [][]byte
	for j := 0; j*bldExtentMax < len(entries); j++ {
		lo := j * bldExtentMax
		hi := min(lo+bldExtentMax, len(entries))
		b.setBlock(firstLeaf+j, extentNode(0, bldExtentMax, entries[lo:hi]...))
		index = append(index, extentIndex(logicals[lo], uint64(firstLeaf+j)))
	}
	b.setBlock(indexD, extentNode(1, bldExtentMax, index...))
	b.setBlock(indexC, extentNode(2, bldExtentMax, extentIndex(0, indexD)))
	b.setBlock(indexB, extentNode(3, bldExtentMax, extentIndex(0, indexC)))
	b.setBlock(indexA, extentNode(4, bldExtentMax, extentIndex(0, indexB)))

	b.setBlock(bldDeepRoot, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "big", bldFtypeDir},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldDeepRoot))))
	b.setInode(12, bldModeDir, bldDeepDirBlocks*bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(5, 4, extentIndex(0, indexA))))
	b.setInode(13, bldModeReg, 0, bldFlagExts, 1, inodeRoot(extentNode(0, 4)))
	return b
}

// TestHostileDeepTreeDirectory reads a 16 MiB directory whose extent tree has depth 5. Each
// block of the directory must not cost a walk from the root of its tree, so the reads and the
// allocations of the call stay inside the limits of one call.
func TestHostileDeepTreeDirectory(t *testing.T) {
	b := bldDeepDir()
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)

	m := openImage(t, b.img)
	dir, err := m.Inode(12)
	if err != nil {
		t.Fatalf("Inode(12): %v", err)
	}
	ents, err := m.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(big): %v", err)
	}
	if len(ents) != 1 || ents[0].Name != "x" || ents[0].Inode != 13 {
		t.Errorf("ReadDir(big) = %+v, want one entry \"x\" of inode 13", ents)
	}
}

// TestHostileSharedLargeDirectory names the 16 MiB directory "big" in five entries of the
// root. The directory budget of the image admits one read of "big". The walk visits the root,
// the name a, and the file x of "big". Each of the four other names ends at its refused read.
func TestHostileSharedLargeDirectory(t *testing.T) {
	b := bldDeepDir()
	b.setBlock(bldDeepRoot, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "a", bldFtypeDir},
		bldRec{12, "b", bldFtypeDir},
		bldRec{12, "c", bldFtypeDir},
		bldRec{12, "d", bldFtypeDir},
		bldRec{12, "e", bldFtypeDir},
	))
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)
	if want := 7; res.visited != want {
		t.Errorf("walk visited %d inodes, want %d", res.visited, want)
	}
}

// TestHostileWalkStopsAtDirectoryBudget names the 16 MiB directory 20 times in the root. Each
// name asks for one read of the directory. The directory budget of the image admits the first
// read only, so the walk reads the directory once, and it reports no violation.
func TestHostileWalkStopsAtDirectoryBudget(t *testing.T) {
	b := bldDeepDir()
	recs := []bldRec{
		{RootInode, ".", bldFtypeDir},
		{RootInode, "..", bldFtypeDir},
	}
	for k := range 20 {
		recs = append(recs, bldRec{12, fmt.Sprintf("n%02d", k), bldFtypeDir})
	}
	b.setBlock(bldDeepRoot, dirBlock(recs...))
	src := newCountingSource(b.img)
	res := mustWalk(t, src)
	res.assert(t)
	const want = 1 + 20 + 1 // the root, the 20 names, and the file x of the first read
	if res.visited != want {
		t.Errorf("walk visited %d inodes, want %d", res.visited, want)
	}
	read := src.readBytes.Load()
	if read < bldDeepDirBlocks*bldBlockSize {
		t.Errorf("walk read %d bytes, want the one read of the 16 MiB directory", read)
	}
	if read >= 2*bldDeepDirBlocks*bldBlockSize {
		t.Errorf("walk read %d bytes, want fewer than two reads of the directory", read)
	}
}

// TestHostileDirectoryChainDepth walks a chain of 40 directories. Each directory names the next
// one. The walk visits the root and the next 31 directories, which is the deepest level of the
// walk.
func TestHostileDirectoryChainDepth(t *testing.T) {
	const first, last = 2, 41
	b := newBldImage(11 + last + 1)
	putU32(b.img, testSuperOff+0, 64)  // inodes_count
	putU32(b.img, testSuperOff+40, 64) // inodes per group
	for n := first; n <= last; n++ {
		parent := n - 1
		if n == first {
			parent = first
		}
		recs := []bldRec{
			{uint32(n), ".", bldFtypeDir},
			{uint32(parent), "..", bldFtypeDir},
		}
		if n < last {
			recs = append(recs, bldRec{uint32(n + 1), "c", bldFtypeDir})
		}
		blk := 11 + n
		b.setBlock(blk, dirBlock(recs...))
		b.setInode(uint32(n), bldModeDir, bldBlockSize, bldFlagExts, 2,
			inodeRoot(extentNode(0, 4, extentLeaf(0, 1, uint64(blk)))))
	}
	res := mustWalk(t, newCountingSource(b.img))
	res.assert(t)
	if res.visited != walkMaxDepth {
		t.Errorf("walk visited %d inodes, want %d: the walk stops at level %d", res.visited, walkMaxDepth, walkMaxDepth)
	}
}

// bldFourLeafFile returns an image with inode 12, a regular file of four blocks. Its extent
// tree has depth 1 and four index entries, and each index entry names a leaf of one extent.
// Block k of the file is at physical block 12+k, and it holds the byte 'a'+k.
func bldFourLeafFile() *bldImage {
	b := newBldImage(16)
	for k := range 4 {
		b.setBlock(12+k, bytes.Repeat([]byte{byte('a' + k)}, bldBlockSize))
		b.setBlock(8+k, extentNode(0, bldExtentMax, extentLeaf(uint32(k), 1, uint64(12+k))))
	}
	b.setInode(12, bldModeReg, 4*bldBlockSize, bldFlagExts, 1,
		inodeRoot(extentNode(1, 4, extentIndex(0, 8), extentIndex(1, 9), extentIndex(2, 10), extentIndex(3, 11))))
	return b
}

// TestHostileLastBlockReadsOneLeaf reads each block of a file whose depth-1 tree has four index
// entries. A read of one block must read only the leaf that holds the block and the data block.
// The leaves that come before the block must not be read.
func TestHostileLastBlockReadsOneLeaf(t *testing.T) {
	src := newCountingSource(bldFourLeafFile().img)
	m, err := Open(src, src.size)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	in, err := m.Inode(12)
	if err != nil {
		t.Fatalf("Inode(12): %v", err)
	}
	for blk := range 4 {
		buf := make([]byte, bldBlockSize)
		calls0, bytes0 := src.calls.Load(), src.readBytes.Load()
		n, err := m.ReadAt(in, buf, int64(blk*bldBlockSize))
		if n != bldBlockSize || err != nil {
			t.Fatalf("ReadAt(block %d) = %d, %v; want %d and nil", blk, n, err, bldBlockSize)
		}
		if buf[0] != byte('a'+blk) {
			t.Errorf("block %d starts with %q, want %q", blk, buf[0], byte('a'+blk))
		}
		if calls := src.calls.Load() - calls0; calls != 2 {
			t.Errorf("ReadAt(block %d) made %d source calls, want 2: one leaf and one data block", blk, calls)
		}
		if got := src.readBytes.Load() - bytes0; got != 2*bldBlockSize {
			t.Errorf("ReadAt(block %d) read %d bytes, want %d", blk, got, 2*bldBlockSize)
		}
	}
}

// TestHostileEmptyReadMakesNoSourceRead reads zero bytes at offset 0, in the middle of a
// file, and at the last block. Each read returns 0 and nil, and it makes no call of the source
// beyond the calls that Inode made.
func TestHostileEmptyReadMakesNoSourceRead(t *testing.T) {
	src := newCountingSource(bldFourLeafFile().img)
	m, err := Open(src, src.size)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	in, err := m.Inode(12)
	if err != nil {
		t.Fatalf("Inode(12): %v", err)
	}
	for _, off := range []int64{0, 2*bldBlockSize + 5, 3 * bldBlockSize} {
		calls0, bytes0 := src.calls.Load(), src.readBytes.Load()
		n, err := m.ReadAt(in, make([]byte, 0), off)
		if n != 0 || err != nil {
			t.Errorf("ReadAt(empty, %d) = %d, %v; want 0 and nil", off, n, err)
		}
		if calls := src.calls.Load() - calls0; calls != 0 {
			t.Errorf("ReadAt(empty, %d) made %d source calls, want 0", off, calls)
		}
		if got := src.readBytes.Load() - bytes0; got != 0 {
			t.Errorf("ReadAt(empty, %d) read %d bytes, want 0", off, got)
		}
	}
}

// Layout of the chain image, a generated image of a 16 MiB file of 16384 blocks of 1 KiB. Its
// extent tree has depth 5. The root holds four entries, and each entry covers 4096 blocks. Each
// root entry heads a subtree of 4148 blocks: a single-entry node of depth 4, a single-entry node
// of depth 3, a node of depth 2 with 49 entries, 49 nodes of depth 1 with up to 84 entries, and
// 4096 leaves of depth 0. Each leaf holds one entry for one data block. The data blocks follow the
// nodes.
const (
	chainFileBlocks = 16384
	chainSpan       = 4096
	chainSubtree    = 4148
	chainFirstNode  = 8
	chainData       = chainFirstNode + 4*chainSubtree
	chainTotal      = chainData + chainFileBlocks
)

// putNodeHeader writes the header of an extent node of depth depth with entries entries.
func putNodeHeader(buf []byte, entries, depth int) {
	binary.LittleEndian.PutUint16(buf[0:], bldMagic)
	binary.LittleEndian.PutUint16(buf[2:], uint16(entries))
	binary.LittleEndian.PutUint16(buf[4:], bldExtentMax)
	binary.LittleEndian.PutUint16(buf[6:], uint16(depth))
}

// putIndexEntry writes index entry i of a node. The entry starts at logical block lb and names
// block child.
func putIndexEntry(buf []byte, i int, lb uint32, child uint64) {
	e := buf[12+12*i:]
	binary.LittleEndian.PutUint32(e[0:], lb)
	binary.LittleEndian.PutUint32(e[4:], uint32(child))
	binary.LittleEndian.PutUint16(e[8:], uint16(child>>32))
}

// putLeafEntry writes the only entry of a leaf. The entry maps one block from logical block lb
// to physical block phys.
func putLeafEntry(buf []byte, lb uint32, phys uint64) {
	e := buf[12:]
	binary.LittleEndian.PutUint32(e[0:], lb)
	binary.LittleEndian.PutUint16(e[4:], 1)
	binary.LittleEndian.PutUint16(e[6:], uint16(phys>>32))
	binary.LittleEndian.PutUint32(e[8:], uint32(phys))
}

// chainBlock computes block blk of the chain image into buf. The source serves the blocks
// below chainFirstNode from its data, so this function leaves them zero.
func chainBlock(blk int64, buf []byte) {
	clear(buf)
	switch {
	case blk >= chainFirstNode && blk < chainData:
		off := blk - chainFirstNode
		chainNode(off/chainSubtree, off%chainSubtree, buf)
	case blk >= chainData && blk < chainTotal:
		for i := range buf {
			buf[i] = byte(blk)
		}
	}
}

// chainNode computes the extent node at block r of subtree s of the chain image into buf.
func chainNode(s, r int64, buf []byte) {
	base := chainFirstNode + s*chainSubtree
	lbBase := uint32(s * chainSpan)
	switch {
	case r == 0:
		putNodeHeader(buf, 1, 4)
		putIndexEntry(buf, 0, lbBase, uint64(base+1))
	case r == 1:
		putNodeHeader(buf, 1, 3)
		putIndexEntry(buf, 0, lbBase, uint64(base+2))
	case r == 2:
		putNodeHeader(buf, 49, 2)
		for j := range 49 {
			putIndexEntry(buf, j, lbBase+uint32(j*84), uint64(base+3+int64(j)))
		}
	case r < 52:
		j := r - 3
		n := min(84, chainSpan-j*84)
		putNodeHeader(buf, int(n), 1)
		for i := range int(n) {
			k := j*84 + int64(i)
			putIndexEntry(buf, i, lbBase+uint32(k), uint64(base+52+k))
		}
	default:
		k := r - 52
		putNodeHeader(buf, 1, 0)
		putLeafEntry(buf, lbBase+uint32(k), uint64(chainData+s*chainSpan+k))
	}
}

// newChainSource returns the generated image of the chain test. Its data holds the superblock,
// the group descriptor, and inode 12, which is the file.
func newChainSource() *countingSource {
	hdr := newBldImage(bldRootBlock)
	putU32(hdr.img, testSuperOff+4, chainTotal)
	hdr.setInode(12, bldModeReg, chainFileBlocks*bldBlockSize, bldFlagExts, 1,
		inodeRoot(extentNode(5, 4,
			extentIndex(0, chainFirstNode),
			extentIndex(chainSpan, chainFirstNode+chainSubtree),
			extentIndex(2*chainSpan, chainFirstNode+2*chainSubtree),
			extentIndex(3*chainSpan, chainFirstNode+3*chainSubtree))))
	return newGeneratedSource(hdr.img, int64(chainTotal)*bldBlockSize, chainBlock)
}

// TestHostileChainTreeLargeRead reads the whole 16 MiB file of the chain image in one call. Each
// data block has its own leaf, and the tree has depth 5. The read must stay inside the limits
// of one call.
func TestHostileChainTreeLargeRead(t *testing.T) {
	src := newChainSource()
	mon := &callMonitor{src: src}
	var m *Image
	if err := mon.open(func() (err error) {
		m, err = Open(src, src.size)
		return err
	}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	var in *Inode
	if err := mon.call("Inode", int64(m.inodeSize), func() (err error) {
		in, err = m.Inode(12)
		return err
	}); err != nil {
		t.Fatalf("Inode(12): %v", err)
	}
	if in.Size != chainFileBlocks*bldBlockSize {
		t.Fatalf("Size = %d, want %d", in.Size, chainFileBlocks*bldBlockSize)
	}
	buf := make([]byte, chainFileBlocks*bldBlockSize)
	var n int
	if err := mon.call("ReadAt", int64(len(buf)), func() (err error) {
		n, err = m.ReadAt(in, buf, 0)
		return err
	}); err != nil || n != len(buf) {
		t.Fatalf("ReadAt of the whole file = %d, %v; want %d and nil", n, err, len(buf))
	}
	for k := range chainFileBlocks {
		if got, want := buf[k*bldBlockSize], byte(chainData+k); got != want {
			t.Fatalf("data block %d starts with %#x, want %#x", k, got, want)
		}
	}
	mon.assert(t)
	last := mon.last
	t.Logf("whole-file ReadAt: %d bytes read, %d source calls, %d bytes allocated, limit %d bytes read; Open and Inode: %s",
		last.bytes, last.reads, last.alloc, last.budget, mon.summary())
}

// TestHostileDirectoryBudgetRefusesBeforeRead names 40 directories of 16 MiB in the root of a
// 64 KiB image. The directories of the image may hold 64 KiB in all, so each read of a 16 MiB
// directory gives ErrCorrupt before the source serves its blocks. The aliased blocks hold empty
// records, so each read would succeed without the budget.
func TestHostileDirectoryBudgetRefusesBeforeRead(t *testing.T) {
	const n = 40
	b := newBldImage(64)
	putU32(b.img, testSuperOff+0, 64)  // inodes_count
	putU32(b.img, testSuperOff+40, 64) // inodes per group
	for blk := 14; blk < 30; blk++ {
		b.setBlock(blk, dirBlock(bldRec{0, "", 0}))
	}
	aliasTree(b, 30, 43, 14, 1024)

	recs := []bldRec{
		{RootInode, ".", bldFtypeDir},
		{RootInode, "..", bldFtypeDir},
	}
	for k := range n {
		ino := uint32(12 + k)
		recs = append(recs, bldRec{ino, fmt.Sprintf("d%02d", k), bldFtypeDir})
		b.setInode(ino, bldModeDir, 16384*bldBlockSize, bldFlagExts, 2,
			inodeRoot(extentNode(2, 4, extentIndex(0, 43))))
	}
	b.setBlock(13, dirBlock(recs...))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 2+n,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 13))))

	src := newCountingSource(b.img)
	m, err := Open(src, int64(len(b.img)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(2): %v", err)
	}
	if _, err := m.ReadDir(root); err != nil {
		t.Fatalf("ReadDir(root): %v", err)
	}
	refused := 0
	for k := range n {
		in, err := m.Inode(uint32(12 + k))
		if err != nil {
			t.Fatalf("Inode(%d): %v", 12+k, err)
		}
		if _, err := m.ReadDir(in); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("ReadDir(%d): %v, want ErrCorrupt", 12+k, err)
		}
		refused++
	}
	if refused != n {
		t.Fatalf("refused %d reads, want %d", refused, n)
	}
	if read := src.readBytes.Load(); read >= int64(len(b.img)) {
		t.Fatalf("the source served %d bytes, want fewer than the image size %d", read, len(b.img))
	}
}
