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
	"strings"
	"testing"
)

// testDepthTwoImage returns a copy of default4k in which sparse.bin has an extent tree of
// depth 2. The root has two index entries, at logical blocks 40 and 100. The index block
// under the first entry has entries at logical blocks 40 and 110. Its window ends at
// logical block 100, so the entry at block 110 overlaps the next child and must be rejected.
func testDepthTwoImage(t *testing.T) ([]byte, uint32) {
	t.Helper()
	img := loadImage(t, "default4k")
	sparse := testInodeNumber(t, img, "sparse.bin")
	bs := testBlockSize(img)
	free := testFreeBlocks(t, img, 3)
	// The leaf under the second index entry of the index block is never read, because the
	// index block fails validation first. Any block number is valid there.
	leaf := testIndexChild(img, sparse)

	first := free[0] * bs
	putU16(img, first, 0xF30A)
	putU16(img, first+2, 2)
	putU16(img, first+4, uint16((bs-12)/12))
	putU16(img, first+6, 1)
	putU32(img, first+12, 40)
	putU32(img, first+16, uint32(leaf))
	putU16(img, first+20, 0)
	putU32(img, first+24, 110)
	putU32(img, first+28, uint32(free[1]))
	putU16(img, first+32, 0)

	ino := testInodeOff(img, sparse)
	putU16(img, ino+42, 2)
	putU16(img, ino+46, 2)
	putU32(img, ino+52, 40)
	putU32(img, ino+56, uint32(free[0]))
	putU16(img, ino+60, 0)
	putU32(img, ino+64, 100)
	putU32(img, ino+68, uint32(free[2]))
	putU16(img, ino+72, 0)
	return img, sparse
}

// TestImageOverlappingLeafRejected verifies the window end of the first child of
// testDepthOneImage. The window ends at logical block 100, where the second index entry starts.
// The last leaf entry of the child maps logical blocks 95 and up. A length of 5 ends at 100,
// and a length of 6 ends at 101.
func TestImageOverlappingLeafRejected(t *testing.T) {
	cases := []struct {
		name    string
		length  uint16
		wantErr bool
	}{
		{name: "leaf ends at the window end", length: 5},
		{name: "leaf runs past the window end", length: 6, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img, sparse := testDepthOneImage(t)
			leaf := testSparseLeaf(img, sparse)
			putU16(img, leaf+12+11*12+4, tc.length)
			m := openImage(t, img)
			in, err := m.Inode(sparse)
			if err != nil {
				t.Fatalf("Inode(sparse.bin): %v", err)
			}
			run, err := m.mapLogical(in, 95, 105)
			if tc.wantErr {
				if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "past the window end 100") {
					t.Errorf("mapLogical(95) error %v, want ErrCorrupt with \"past the window end 100\"", err)
				}
				return
			}
			if err != nil || run.kind != runData || run.count != 5 {
				t.Errorf("mapLogical(95) = %+v, %v; want a data run of 5 blocks, nil", run, err)
			}
		})
	}
}

// TestImageIndexWindowRejected verifies that an index entry of a child starts before the window
// end of the child. The index block under the first root entry has an entry at logical block
// 110, and the window of that block ends at 100.
func TestImageIndexWindowRejected(t *testing.T) {
	img, sparse := testDepthTwoImage(t)
	m := openImage(t, img)
	in, err := m.Inode(sparse)
	if err != nil {
		t.Fatalf("Inode(sparse.bin): %v", err)
	}
	_, err = m.ReadAt(in, make([]byte, 16), 40*4096)
	if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "at or past the window end 100") {
		t.Errorf("ReadAt(block 40) error %v, want ErrCorrupt with \"at or past the window end 100\"", err)
	}
}

// TestImageIndexEntriesOutOfOrder swaps the logical blocks of the two index entries of the
// root of testDepthOneImage. The second entry then starts before the first one ends.
func TestImageIndexEntriesOutOfOrder(t *testing.T) {
	img, sparse := testDepthOneImage(t)
	ino := testInodeOff(img, sparse)
	putU32(img, ino+52, 100)
	putU32(img, ino+64, 40)
	m := openImage(t, img)
	_, err := m.Inode(sparse)
	if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Errorf("Inode(sparse.bin) error %v, want ErrCorrupt with \"out of order\"", err)
	}
}
