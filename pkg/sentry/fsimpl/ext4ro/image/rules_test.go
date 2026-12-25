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
	"io"
	"strings"
	"testing"
)

// The helpers below change fields of a test image in place. They use the
// byte offsets of the ext4 format, not the code of this package.

const testSuperOff = 1024

func putU16(img []byte, off int, v uint16) { binary.LittleEndian.PutUint16(img[off:], v) }
func putU32(img []byte, off int, v uint32) { binary.LittleEndian.PutUint32(img[off:], v) }
func getU16(img []byte, off int) uint16    { return binary.LittleEndian.Uint16(img[off:]) }
func getU32(img []byte, off int) uint32    { return binary.LittleEndian.Uint32(img[off:]) }

// testBlockSize reads the block size from the superblock of an image.
func testBlockSize(img []byte) int { return 1024 << getU32(img, testSuperOff+24) }

// testInodeOff returns the byte offset of inode n. Each test image has one group, so the
// inode table of group 0 holds every inode.
func testInodeOff(img []byte, n uint32) int {
	bs := testBlockSize(img)
	descBlock := int(getU32(img, testSuperOff+20)) + 1
	table := int(getU32(img, descBlock*bs+8))
	isz := int(getU16(img, testSuperOff+88))
	return table*bs + int(n-1)*isz
}

// testLeafBlock returns the first physical block of an inode whose extent root is a leaf.
func testLeafBlock(img []byte, n uint32) int {
	ino := testInodeOff(img, n)
	return int(getU32(img, ino+60)) | int(getU16(img, ino+58))<<32
}

// testIndexChild returns the child block of the first index entry of an inode whose
// extent root is an index node.
func testIndexChild(img []byte, n uint32) int {
	ino := testInodeOff(img, n)
	return int(getU32(img, ino+56)) | int(getU16(img, ino+60))<<32
}

// testSparseLeaf returns the byte offset of the leaf block under the index root of inode n.
func testSparseLeaf(img []byte, n uint32) int {
	return testIndexChild(img, n) * testBlockSize(img)
}

// testRootDirOff returns the byte offset of the first block of the root directory.
func testRootDirOff(img []byte) int {
	return testLeafBlock(img, RootInode) * testBlockSize(img)
}

// testDescOff returns the byte offset of the first group descriptor of an image.
func testDescOff(img []byte) int {
	return (int(getU32(img, testSuperOff+20)) + 1) * testBlockSize(img)
}

// runChangedCase opens img and runs use. A panic becomes an error, so that a panic fails
// the case instead of ending the test binary.
func runChangedCase(img []byte, use func(*Image) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	m, err := Open(bytes.NewReader(img), int64(len(img)))
	if err == nil && use != nil {
		err = use(m)
	}
	return err
}

// testInodeNumber returns the number of a name in the root directory.
func testInodeNumber(t *testing.T, img []byte, name string) uint32 {
	t.Helper()
	m := openImage(t, img)
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	ents, err := m.ReadDir(root)
	if err != nil {
		t.Fatalf("ReadDir(root): %v", err)
	}
	for _, d := range ents {
		if d.Name == name {
			return d.Inode
		}
	}
	t.Fatalf("root has no entry %q", name)
	return 0
}

func useInode(n uint32) func(*Image) error {
	return func(m *Image) error {
		_, err := m.Inode(n)
		return err
	}
}

// useReadAt reads 4 KiB at off. The end of the file is not an error here.
func useReadAt(n uint32, off int64) func(*Image) error {
	return func(m *Image) error {
		in, err := m.Inode(n)
		if err != nil {
			return err
		}
		_, err = m.ReadAt(in, make([]byte, 4096), off)
		if err == io.EOF {
			return nil
		}
		return err
	}
}

func useReadDir(n uint32) func(*Image) error {
	return func(m *Image) error {
		in, err := m.Inode(n)
		if err != nil {
			return err
		}
		_, err = m.ReadDir(in)
		return err
	}
}

func useReadlink(n uint32) func(*Image) error {
	return func(m *Image) error {
		in, err := m.Inode(n)
		if err != nil {
			return err
		}
		_, err = m.Readlink(in)
		return err
	}
}

// TestImageRejectsChangedBytes changes one field or byte of a copy of a valid image.
// Open, and then the operation of the case, must return an error that wraps the expected
// error and whose text contains the phrase of the rule. A nil operation means that Open
// alone must fail. Each case breaks only the rule under test, so that rule is the first
// one to fire.
func TestImageRejectsChangedBytes(t *testing.T) {
	d4 := loadImage(t, "default4k")
	b1 := loadImage(t, "block1k")
	const root = RootInode
	hello := testInodeNumber(t, d4, "hello.txt")
	sparse := testInodeNumber(t, d4, "sparse.bin")
	short := testInodeNumber(t, d4, "short.lnk")
	long := testInodeNumber(t, d4, "long.lnk")

	s := testSuperOff
	ino := testInodeOff
	rootDir := testRootDirOff

	cases := []struct {
		name   string
		base   []byte
		edit   func(img []byte)
		use    func(m *Image) error
		want   error
		phrase string
	}{
		// Superblock fields. Open alone must fail.
		{
			name:   "magic",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+56, 0xEF54) },
			want:   ErrCorrupt,
			phrase: "superblock magic",
		},
		{
			name:   "rev_level zero",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+76, 0) },
			want:   ErrUnsupported,
			phrase: "revision level 0",
		},
		{
			name:   "block size log 3",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+24, 3) },
			want:   ErrUnsupported,
			phrase: "block size log 3",
		},
		{
			name:   "inode size 64",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+88, 64) },
			want:   ErrCorrupt,
			phrase: "inode size 64 below 128",
		},
		{
			name:   "inode size beyond block size",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+88, 8192) },
			want:   ErrCorrupt,
			phrase: "inode size 8192 beyond the block size 4096",
		},
		{
			name:   "inode size 2048 beyond 1 KiB block size",
			base:   b1,
			edit:   func(img []byte) { putU16(img, s+88, 2048) },
			want:   ErrCorrupt,
			phrase: "inode size 2048 beyond the block size 1024",
		},
		{
			name:   "inode size not a power of two",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+88, 384) },
			want:   ErrCorrupt,
			phrase: "inode size 384 is not a power of two",
		},
		{
			name:   "blocks per group zero",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+32, 0) },
			want:   ErrCorrupt,
			phrase: "blocks per group is zero",
		},
		{
			name:   "blocks per group above 8 times the block size",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+32, 32769) },
			want:   ErrCorrupt,
			phrase: "blocks per group 32769 exceeds one block bitmap",
		},
		{
			name:   "inodes per group zero",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+40, 0) },
			want:   ErrCorrupt,
			phrase: "inodes per group is zero",
		},
		{
			name:   "inodes per group above 8 times the block size",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+40, 32769) },
			want:   ErrCorrupt,
			phrase: "inodes per group 32769 exceeds one inode bitmap",
		},
		{
			name:   "first data block wrong for 4 KiB blocks",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+20, 1) },
			want:   ErrCorrupt,
			phrase: "first data block 1, want 0",
		},
		{
			name:   "first data block wrong for 1 KiB blocks",
			base:   b1,
			edit:   func(img []byte) { putU32(img, s+20, 0) },
			want:   ErrCorrupt,
			phrase: "first data block 0, want 1",
		},
		{
			name:   "recovery feature",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+96, getU32(img, s+96)|0x4) },
			want:   ErrUnsupported,
			phrase: "incompatible features 0x4",
		},
		{
			name:   "unknown incompatible feature",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+96, getU32(img, s+96)|0x1000) },
			want:   ErrUnsupported,
			phrase: "incompatible features 0x1000",
		},
		{
			name:   "filetype missing",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+96, getU32(img, s+96)&^0x2) },
			want:   ErrUnsupported,
			phrase: "filetype feature not set",
		},
		{
			name:   "desc_size 48 with 64-bit",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+254, 48) },
			want:   ErrCorrupt,
			phrase: "group descriptor size 48 outside 64 to 1024",
		},
		{
			name:   "desc_size 96 with 64-bit",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+254, 96) },
			want:   ErrCorrupt,
			phrase: "group descriptor size 96 is not a power of two",
		},
		{
			name:   "blocks_count above the size of the source",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+4, 1025) },
			want:   ErrCorrupt,
			phrase: "1025 blocks of 4096 bytes exceed an image",
		},
		{
			name:   "inodes_count above groups times inodes per group",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+0, 1025) },
			want:   ErrCorrupt,
			phrase: "1025 inodes exceed 1 groups",
		},

		// Inode numbers and inode fields.
		{
			name:   "inode number zero",
			base:   d4,
			edit:   func([]byte) {},
			use:    useInode(0),
			want:   ErrCorrupt,
			phrase: "inode 0 outside 1 to 1024",
		},
		{
			name:   "inode number above the count",
			base:   d4,
			edit:   func([]byte) {},
			use:    useInode(1025),
			want:   ErrCorrupt,
			phrase: "inode 1025 outside 1 to 1024",
		},
		{
			name:   "extra_isize beyond the inode size",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, root)+128, 200) },
			use:    useInode(root),
			want:   ErrCorrupt,
			phrase: "inode 2 extra size 200 beyond the inode size 256",
		},
		{
			name: "inline data",
			base: d4,
			edit: func(img []byte) {
				o := ino(img, root) + 32
				putU32(img, o, getU32(img, o)|0x10000000)
			},
			use:    useInode(root),
			want:   ErrUnsupported,
			phrase: "inode 2 uses inline data",
		},
		{
			name: "encrypt",
			base: d4,
			edit: func(img []byte) {
				o := ino(img, root) + 32
				putU32(img, o, getU32(img, o)|0x800)
			},
			use:    useInode(root),
			want:   ErrUnsupported,
			phrase: "inode 2 is encrypted",
		},
		{
			name: "regular file without extents",
			base: d4,
			edit: func(img []byte) {
				o := ino(img, hello) + 32
				putU32(img, o, getU32(img, o)&^0x80000)
			},
			use:    useInode(hello),
			want:   ErrUnsupported,
			phrase: "stores its blocks without extents",
		},
		{
			name: "directory without extents",
			base: d4,
			edit: func(img []byte) {
				o := ino(img, root) + 32
				putU32(img, o, getU32(img, o)&^0x80000)
			},
			use:    useInode(root),
			want:   ErrUnsupported,
			phrase: "stores its blocks without extents",
		},
		{
			// The symbolic link keeps its target in i_block. Sixty bytes need extents.
			name:   "symlink of 60 bytes without extents",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, short)+4, 60) },
			use:    useInode(short),
			want:   ErrUnsupported,
			phrase: "stores its blocks without extents",
		},

		// Extent headers and entries.
		{
			name:   "extent magic",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, root)+40, 0) },
			use:    useInode(root),
			want:   ErrCorrupt,
			phrase: "extent magic 0x0",
		},
		{
			// The leaf of sparse.bin holds 12 entries. Its maximum of 11 is within the
			// capacity of 340 entries, so only the entry count is wrong.
			name:   "entries above the maximum",
			base:   d4,
			edit:   func(img []byte) { putU16(img, testSparseLeaf(img, sparse)+4, 11) },
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "12 extent entries above the maximum 11",
		},
		{
			// The maximum of 5 is above the capacity of 4 of an inode. The one index
			// entry of sparse.bin is within the entry count.
			name:   "maximum above the capacity",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, sparse)+44, 5) },
			use:    useInode(sparse),
			want:   ErrCorrupt,
			phrase: "maximum 5 above the capacity 4",
		},
		{
			name:   "depth 6",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, root)+46, 6) },
			use:    useInode(root),
			want:   ErrCorrupt,
			phrase: "extent depth 6 above the limit 5",
		},
		{
			// The index entries of sparse.bin lead to valid blocks, so the depth alone
			// makes the inode invalid.
			name:   "depth 6 over valid index entries",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, sparse)+46, 6) },
			use:    useInode(sparse),
			want:   ErrCorrupt,
			phrase: "extent depth 6 above the limit 5",
		},
		{
			// The root of sparse.bin claims depth 2. Its child is a leaf of depth 0.
			name:   "child depth 0 under a parent of depth 2",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, sparse)+46, 2) },
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "child extent node depth 0, want 1",
		},
		{
			// The child of sparse.bin claims depth 1 under a parent of depth 1.
			name:   "child depth 1 under a parent of depth 1",
			base:   d4,
			edit:   func(img []byte) { putU16(img, testSparseLeaf(img, sparse)+6, 1) },
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "child extent node depth 1, want 0",
		},
		{
			name:   "extent length zero",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, hello)+56, 0) },
			use:    useInode(hello),
			want:   ErrCorrupt,
			phrase: "extent entry 0 has length zero",
		},
		{
			// An initialized extent of 32768 blocks cannot fit in a 1024-block image.
			name:   "extent length 32768 runs past the image",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, hello)+56, 32768) },
			use:    useInode(hello),
			want:   ErrCorrupt,
			phrase: "beyond the image",
		},
		{
			name:   "physical range past the block count in an inode",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, hello)+60, 0xFFFFFFF0) },
			use:    useInode(hello),
			want:   ErrCorrupt,
			phrase: "beyond the image",
		},
		{
			name:   "physical range past the block count in a leaf block",
			base:   d4,
			edit:   func(img []byte) { putU32(img, testSparseLeaf(img, sparse)+12+8, 0xFFFF0000) },
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "beyond the image",
		},
		{
			name: "extent entries out of order in a leaf block",
			base: d4,
			edit: func(img []byte) {
				leaf := testSparseLeaf(img, sparse)
				first := bytes.Clone(img[leaf+12 : leaf+24])
				copy(img[leaf+12:leaf+24], img[leaf+24:leaf+36])
				copy(img[leaf+24:leaf+36], first)
			},
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "out of order",
		},
		{
			name:   "first block of a child below its index entry",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, sparse)+52, 1) },
			use:    useReadAt(sparse, 4096),
			want:   ErrCorrupt,
			phrase: "child first block 0 below the index start 1",
		},
		{
			name:   "index child block past the block count",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, sparse)+56, 0xFFFFFFF0) },
			use:    useInode(sparse),
			want:   ErrCorrupt,
			phrase: "past the block count",
		},
		{
			name:   "symlink with a zero byte",
			base:   d4,
			edit:   func(img []byte) { img[ino(img, short)+40] = 0 },
			use:    useReadlink(short),
			want:   ErrCorrupt,
			phrase: "has a zero byte",
		},

		// Directory records of the root directory.
		{
			name:   "directory record length 6",
			base:   d4,
			edit:   func(img []byte) { putU16(img, rootDir(img)+4, 6) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "record length 6 below 8",
		},
		{
			name:   "directory record length 10",
			base:   d4,
			edit:   func(img []byte) { putU16(img, rootDir(img)+4, 10) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "record length 10 is not a multiple of 4",
		},
		{
			name:   "directory record length 14",
			base:   d4,
			edit:   func(img []byte) { putU16(img, rootDir(img)+4, 14) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "record length 14 is not a multiple of 4",
		},
		{
			// The record ".." ends 4 bytes past the end of the block.
			name:   "directory record runs past the block",
			base:   d4,
			edit:   func(img []byte) { putU16(img, rootDir(img)+12+4, uint16(testBlockSize(img)-8)) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "runs past the block",
		},
		{
			name: "directory name with a slash",
			base: d4,
			edit: func(img []byte) {
				img[rootDir(img)+8] = '/'
			},
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "contains a slash",
		},
		{
			name: "directory name with a zero byte",
			base: d4,
			edit: func(img []byte) {
				img[rootDir(img)+8] = 0
			},
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "contains a zero byte",
		},
		{
			name: "directory name length zero",
			base: d4,
			edit: func(img []byte) {
				img[rootDir(img)+6] = 0
			},
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "name length zero",
		},
		{
			// The name of "." becomes 5 bytes, but its record holds 12 bytes.
			name: "directory name longer than its record",
			base: d4,
			edit: func(img []byte) {
				img[rootDir(img)+6] = 5
			},
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "exceeds its record",
		},
		{
			name: "directory duplicate name",
			base: d4,
			edit: func(img []byte) {
				// The second record ".." becomes "." and repeats the first record.
				o := rootDir(img) + 12
				img[o+6] = 1
				img[o+8] = '.'
			},
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "duplicate directory name",
		},
		{
			// The record ".." names inode 1025 of 1024.
			name:   "directory record names an inode above the count",
			base:   d4,
			edit:   func(img []byte) { putU32(img, rootDir(img)+12, 1025) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "names inode 1025 of 1024",
		},
		{
			name:   "hole in a directory",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, root)+4, 8192) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "is a hole",
		},
		{
			name:   "inodes_count zero",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+0, 0) },
			want:   ErrCorrupt,
			phrase: "image has no inodes",
		},
		{
			name:   "blocks_count equal to first_data_block",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+4, 0) },
			want:   ErrCorrupt,
			phrase: "0 blocks hold no data",
		},
		{
			// One block holds the superblock and no group descriptor block.
			name:   "blocks_count one block past first_data_block",
			base:   d4,
			edit:   func(img []byte) { putU32(img, s+4, 1) },
			want:   ErrCorrupt,
			phrase: "block 1 beyond 1 blocks",
		},
		{
			name:   "desc_size 32 with 64-bit",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+254, 32) },
			want:   ErrCorrupt,
			phrase: "group descriptor size 32 outside 64 to 1024",
		},
		{
			name:   "desc_size 2048 with 64-bit",
			base:   d4,
			edit:   func(img []byte) { putU16(img, s+254, 2048) },
			want:   ErrCorrupt,
			phrase: "group descriptor size 2048 outside 64 to 1024",
		},
		{
			name:   "inode table of group 0 beyond the block count",
			base:   d4,
			edit:   func(img []byte) { putU32(img, testDescOff(img)+8, 0xFFFF0000) },
			want:   ErrCorrupt,
			phrase: "inode table of group 0 at block 4294901760 beyond 1024 blocks",
		},
		{
			// The table starts inside the image and runs 64 blocks past its end.
			name:   "inode table of group 0 runs past the block count",
			base:   d4,
			edit:   func(img []byte) { putU32(img, testDescOff(img)+8, 1000) },
			want:   ErrCorrupt,
			phrase: "inode table of group 0 at block 1000 beyond 1024 blocks",
		},
		{
			name:   "directory size not a multiple of the block size",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, root)+4, 4097) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "directory 2 of 4097 bytes",
		},
		{
			name:   "directory size above 16 MiB",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, root)+4, 16<<20+4096) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "directory 2 of 16781312 bytes",
		},
		{
			name:   "regular file is not a directory",
			base:   d4,
			edit:   func([]byte) {},
			use:    useReadDir(hello),
			want:   ErrUnsupported,
			phrase: "is not a directory",
		},
		{
			// The record "." spans the block size minus 4 bytes and leaves a 4-byte tail.
			name:   "directory record ends 4 bytes before the block end",
			base:   d4,
			edit:   func(img []byte) { putU16(img, rootDir(img)+4, uint16(testBlockSize(img)-4)) },
			use:    useReadDir(root),
			want:   ErrCorrupt,
			phrase: "ends inside the record at offset 4092",
		},
		{
			name:   "symbolic link of 4096 bytes",
			base:   d4,
			edit:   func(img []byte) { putU32(img, ino(img, long)+4, 4096) },
			use:    useReadlink(long),
			want:   ErrCorrupt,
			phrase: "of 4096 bytes",
		},
		{
			name:   "regular file is not a symbolic link",
			base:   d4,
			edit:   func([]byte) {},
			use:    useReadlink(hello),
			want:   ErrUnsupported,
			phrase: "is not a symbolic link",
		},
		{
			// bg_inode_table_hi (offset 40) holds bits 32 to 47 of the table address.
			name:   "inode table high word with 64-bit",
			base:   d4,
			edit:   func(img []byte) { putU32(img, testDescOff(img)+40, 1) },
			want:   ErrCorrupt,
			phrase: "inode table of group 0 at block 4294967330 beyond 1024 blocks",
		},
		{
			// start_hi (offset 6 of the entry) holds bits 32 to 47 of the physical block.
			name:   "leaf entry start_hi",
			base:   d4,
			edit:   func(img []byte) { putU16(img, testSparseLeaf(img, sparse)+12+6, 1) },
			use:    useReadAt(sparse, 0),
			want:   ErrCorrupt,
			phrase: "beyond the image",
		},
		{
			// leaf_hi (offset 8 of the index entry) holds bits 32 to 47 of the child block.
			name:   "index entry leaf_hi",
			base:   d4,
			edit:   func(img []byte) { putU16(img, ino(img, sparse)+60, 1) },
			use:    useInode(sparse),
			want:   ErrCorrupt,
			phrase: "past the block count",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img := bytes.Clone(tc.base)
			tc.edit(img)
			err := runChangedCase(img, tc.use)
			t.Logf("error: %v", err)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want an error that wraps %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.phrase) {
				t.Fatalf("error %q, want a message that contains %q", err, tc.phrase)
			}
		})
	}
}

// TestImageOpenRejectsShortSource gives Open a size below the 2048 bytes that the superblock needs.
func TestImageOpenRejectsShortSource(t *testing.T) {
	img := loadImage(t, "default4k")
	for _, size := range []int64{0, 1, 1500, 2047} {
		_, err := Open(bytes.NewReader(img), size)
		if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "has no superblock") {
			t.Errorf("size %d: error %v, want ErrCorrupt with \"has no superblock\"", size, err)
		}
	}
}

// TestImageUnwrittenExtentReadsZero changes the extent of /hello.txt to an unwritten
// extent of 1 block (ee_len 32769). The content must read as zero, with no error.
func TestImageUnwrittenExtentReadsZero(t *testing.T) {
	img := loadImage(t, "default4k")
	hello := testInodeNumber(t, img, "hello.txt")
	putU16(img, testInodeOff(img, hello)+56, 32769)
	m := openImage(t, img)
	in, err := m.Inode(hello)
	if err != nil {
		t.Fatalf("Inode(hello): %v", err)
	}
	buf := bytes.Repeat([]byte{0xAA}, int(in.Size))
	n, err := m.ReadAt(in, buf, 0)
	if err != nil || n != len(buf) {
		t.Fatalf("ReadAt = %d, %v; want %d, nil", n, err, len(buf))
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d = %#x, want 0", i, b)
		}
	}
}
