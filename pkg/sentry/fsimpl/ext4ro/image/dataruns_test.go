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
	"errors"
	"testing"
)

// testExtent is one written extent of an inode, as the extent tree of the image holds it.
type testExtent struct {
	// logical is the first logical block of the extent.
	logical uint64
	// count is the number of blocks of the extent.
	count uint64
	// phys is the first physical block of the extent.
	phys uint64
}

// testInodeOffAny returns the byte offset of inode n in an image of any number of groups.
func testInodeOffAny(img []byte, n uint32) int {
	bs := uint64(testBlockSize(img))
	ipg := uint64(getU32(img, testSuperOff+40))
	isz := uint64(getU16(img, testSuperOff+88))
	first := uint64(getU32(img, testSuperOff+20))
	descSize := uint64(32)
	is64 := getU32(img, testSuperOff+96)&0x80 != 0
	if is64 {
		descSize = uint64(getU16(img, testSuperOff+254))
	}
	desc := int((first+1)*bs + uint64(n-1)/ipg*descSize)
	table := uint64(getU32(img, desc+8))
	if is64 {
		table |= uint64(getU32(img, desc+40)) << 32
	}
	return int(table*bs + uint64(n-1)%ipg*isz)
}

// testWrittenExtents walks the extent tree of inode n in img and returns its written
// extents in order. Unwritten extents are not returned. The walk has its own parser of
// the format, so it does not use the code under test.
func testWrittenExtents(t *testing.T, img []byte, n uint32) []testExtent {
	t.Helper()
	bs := testBlockSize(img)
	root := img[testInodeOffAny(img, n)+40 : testInodeOffAny(img, n)+100]
	var out []testExtent
	var walk func(node []byte, depth int)
	walk = func(node []byte, depth int) {
		entries := int(getU16(node, 2))
		for k := range entries {
			e := node[12+12*k:]
			if depth == 0 {
				count := uint64(getU16(e, 4))
				if count > 32768 {
					continue
				}
				phys := uint64(getU32(e, 8)) | uint64(getU16(e, 6))<<32
				out = append(out, testExtent{logical: uint64(getU32(e, 0)), count: count, phys: phys})
				continue
			}
			child := int(uint64(getU32(e, 4)) | uint64(getU16(e, 8))<<32)
			walk(img[child*bs:child*bs+bs], depth-1)
		}
	}
	walk(root, int(getU16(root, 6)))
	return out
}

// testRegularSize returns the size of regular file n of img, from its two size fields.
func testRegularSize(img []byte, n uint32) uint64 {
	ino := testInodeOffAny(img, n)
	return uint64(getU32(img, ino+4)) | uint64(getU32(img, ino+108))<<32
}

// testExpectedRuns returns the data runs of inode n that DataRuns must report: its
// written extents in order, cut at the size of the file.
func testExpectedRuns(t *testing.T, img []byte, n uint32) [][2]uint64 {
	t.Helper()
	bs := uint64(testBlockSize(img))
	size := testRegularSize(img, n)
	var out [][2]uint64
	for _, e := range testWrittenExtents(t, img, n) {
		off := e.logical * bs
		if off >= size {
			continue
		}
		length := e.count * bs
		if off+length > size {
			length = size - off
		}
		out = append(out, [2]uint64{off, length})
	}
	return out
}

// testDataRuns collects the runs that DataRuns reports for ino.
func testDataRuns(t *testing.T, m *Image, ino *Inode) [][2]uint64 {
	t.Helper()
	var got [][2]uint64
	err := m.DataRuns(ino, func(off, length uint64) error {
		got = append(got, [2]uint64{off, length})
		return nil
	})
	if err != nil {
		t.Fatalf("DataRuns of inode %d: %v", ino.Number, err)
	}
	return got
}

// TestDataRunsMatchExtents checks the runs of sparse.bin, hello.txt, and dir/long.txt
// in each test image. The runs must be the written extents, in order, cut at the size.
func TestImageDataRunsMatchExtents(t *testing.T) {
	for _, name := range listedImages {
		t.Run(name, func(t *testing.T) {
			img := loadImage(t, name)
			m := openImage(t, img)
			for _, path := range []string{"/sparse.bin", "/hello.txt", "/dir/long.txt"} {
				ino := lookupPath(t, m, path)
				got := testDataRuns(t, m, ino)
				want := testExpectedRuns(t, img, ino.Number)
				if len(want) == 0 {
					t.Fatalf("%s: the oracle finds no written extent", path)
				}
				if len(got) != len(want) {
					t.Fatalf("%s: %d runs %v, want %d runs %v", path, len(got), got, len(want), want)
				}
				for i := range want {
					if got[i] != want[i] {
						t.Errorf("%s: run %d is %v, want %v", path, i, got[i], want[i])
					}
				}
			}
		})
	}
}

// TestDataRunsSkipsUnwrittenExtent turns the only extent of hello.txt into an
// unwritten extent of one block. DataRuns reports no run, and the file reads as zeros.
func TestImageDataRunsSkipsUnwrittenExtent(t *testing.T) {
	img := loadImage(t, "default4k")
	helloNo := testInodeNumber(t, img, "hello.txt")
	// The root header of i_block is 12 bytes and starts at byte 40 of the inode. The
	// length of the first extent is at byte 4 of its entry.
	putU16(img, testInodeOff(img, helloNo)+40+12+4, 32768+1)
	m := openImage(t, img)
	ino := lookupPath(t, m, "/hello.txt")
	if got := testDataRuns(t, m, ino); len(got) != 0 {
		t.Fatalf("DataRuns reports %v for an unwritten extent, want none", got)
	}
	if got := testWrittenExtents(t, img, helloNo); len(got) != 0 {
		t.Fatalf("the oracle finds written extents %v, want none", got)
	}
	buf := make([]byte, 11)
	if n, err := m.ReadAt(ino, buf, 0); n != 11 {
		t.Fatalf("ReadAt: %d bytes %v, want 11", n, err)
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d of the unwritten extent is %#x, want zero", i, b)
		}
	}
}

// TestDataRunsStopsOnError checks that an error of the callback stops the walk, and
// that DataRuns returns that error.
func TestImageDataRunsStopsOnError(t *testing.T) {
	m := openImage(t, loadImage(t, "default4k"))
	ino := lookupPath(t, m, "/sparse.bin")
	stop := errors.New("stop the walk")
	calls := 0
	err := m.DataRuns(ino, func(off, length uint64) error {
		calls++
		return stop
	})
	if err != stop {
		t.Fatalf("DataRuns: %v, want the error of the callback", err)
	}
	if calls != 1 {
		t.Fatalf("callback calls: %d, want 1", calls)
	}
}

// TestDataRunsEmptyAndNonRegular checks that an empty file has no run, and that a
// directory is not a regular file.
func TestImageDataRunsEmptyAndNonRegular(t *testing.T) {
	img := loadImage(t, "default4k")
	m := openImage(t, img)
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	if err := m.DataRuns(root, func(off, length uint64) error { return nil }); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DataRuns of a directory: %v, want ErrUnsupported", err)
	}
	helloNo := testInodeNumber(t, img, "hello.txt")
	// The size of a regular file is the low word at byte 4 and the high word at byte 108.
	putU32(img, testInodeOff(img, helloNo)+4, 0)
	m = openImage(t, img)
	ino := lookupPath(t, m, "/hello.txt")
	if got := testDataRuns(t, m, ino); len(got) != 0 {
		t.Fatalf("DataRuns of an empty file: %v, want none", got)
	}
}

// aliasTree maps nExt extents of 16 blocks each onto the physical blocks [phys, phys+16). It
// writes the leaves from block leafBase, and the depth-1 index node at block idx. It returns the
// logical size in blocks of the mapped range.
func aliasTree(b *bldImage, leafBase, idx, phys, nExt int) uint64 {
	const ext = 16
	var ix [][]byte
	var lb uint32
	for done := 0; done < nExt; {
		n := min(bldExtentMax, nExt-done)
		start := lb
		var ents [][]byte
		for range n {
			ents = append(ents, extentLeaf(lb, ext, uint64(phys)))
			lb += ext
		}
		leaf := leafBase + len(ix)
		b.setBlock(leaf, extentNode(0, bldExtentMax, ents...))
		ix = append(ix, extentIndex(start, uint64(leaf)))
		done += n
	}
	b.setBlock(idx, extentNode(1, bldExtentMax, ix...))
	return uint64(lb)
}

// TestDataRunsRejectsAliasedExtents maps 7056 extents of 16 blocks onto the same 16 blocks of a
// 128 KiB image. The file maps 110 MiB of data bytes, which a valid image never does. DataRuns
// gives ErrCorrupt before it calls the callback for the run that passes the size of the image.
func TestDataRunsRejectsAliasedExtents(t *testing.T) {
	b := newBldImage(128)
	total := aliasTree(b, 30, 114, 14, 84*84)
	b.setInode(12, bldModeReg, total*bldBlockSize, bldFlagExts, 1,
		inodeRoot(extentNode(2, 4, extentIndex(0, 114))))
	b.setBlock(13, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "f", bldFtypeReg},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 13))))

	m := openImage(t, b.img)
	in, err := m.Inode(12)
	if err != nil {
		t.Fatalf("Inode(12): %v", err)
	}
	var reported uint64
	err = m.DataRuns(in, func(off, length uint64) error {
		reported += length
		return nil
	})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("DataRuns: %v, want ErrCorrupt", err)
	}
	if reported > uint64(len(b.img)) {
		t.Fatalf("DataRuns reported %d data bytes before the error, want at most the image size %d",
			reported, len(b.img))
	}
}
