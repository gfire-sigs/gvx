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
	"testing"
	"time"
)

// wantTime is the expected seconds and nanoseconds of a time.
type wantTime struct {
	sec  int64
	nsec int
}

func checkTime(t *testing.T, field string, got time.Time, want wantTime) {
	t.Helper()
	if got.Unix() != want.sec || got.Nanosecond() != want.nsec {
		t.Errorf("%s = %d s and %d ns, want %d s and %d ns",
			field, got.Unix(), got.Nanosecond(), want.sec, want.nsec)
	}
}

// TestImageSizeHighCountsOnlyForRegularFiles sets size_high on the root directory and on
// /hello.txt. The size of a directory ignores size_high. The size of a regular file adds it.
func TestImageSizeHighCountsOnlyForRegularFiles(t *testing.T) {
	base := loadImage(t, "default4k")
	hello := testInodeNumber(t, base, "hello.txt")
	m := openImage(t, base)
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	file := lookupPath(t, m, "/hello.txt")
	if root.Size != 4096 || file.Size != 11 {
		t.Fatalf("base sizes %d and %d, want 4096 and 11", root.Size, file.Size)
	}

	img := bytes.Clone(base)
	putU32(img, testInodeOff(img, RootInode)+108, 1)
	putU32(img, testInodeOff(img, hello)+108, 1)
	m = openImage(t, img)
	root, err = m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	if root.Size != 4096 {
		t.Errorf("directory size %d with size_high set, want 4096", root.Size)
	}
	file, err = m.Inode(hello)
	if err != nil {
		t.Fatalf("Inode(hello): %v", err)
	}
	if want := uint64(11) + 1<<32; file.Size != want {
		t.Errorf("regular file size %d with size_high set, want %d", file.Size, want)
	}
}

// TestImageHugeFileBlocks verifies that Blocks counts units of the block size only when the
// superblock sets huge_file and the inode sets the flag 0x40000.
func TestImageHugeFileBlocks(t *testing.T) {
	base := loadImage(t, "default4k")
	hello := testInodeNumber(t, base, "hello.txt")
	ino := testInodeOff(base, hello)
	const hugeFlag = 0x40000
	blocksOf := func(img []byte) uint64 {
		t.Helper()
		m := openImage(t, img)
		in, err := m.Inode(hello)
		if err != nil {
			t.Fatalf("Inode(hello): %v", err)
		}
		return in.Blocks
	}
	if got := blocksOf(base); got != 8 {
		t.Fatalf("Blocks %d for a file of one 4 KiB block, want 8 sectors", got)
	}
	cases := []struct {
		name string
		edit func(img []byte)
		want uint64
	}{
		{
			name: "flag 0x40000 with huge_file",
			edit: func(img []byte) { putU32(img, ino+32, getU32(img, ino+32)|hugeFlag) },
			want: 64,
		},
		{
			name: "flag 0x40000 without huge_file",
			edit: func(img []byte) {
				putU32(img, ino+32, getU32(img, ino+32)|hugeFlag)
				putU32(img, testSuperOff+100, getU32(img, testSuperOff+100)&^0x8)
			},
			want: 8,
		},
		{
			name: "huge_file without the flag",
			edit: func([]byte) {},
			want: 8,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img := bytes.Clone(base)
			tc.edit(img)
			if got := blocksOf(img); got != tc.want {
				t.Errorf("Blocks %d, want %d", got, tc.want)
			}
		})
	}
}

// TestImageBlocksHighWord sets blocks_high (offset 116) of /hello.txt. Blocks must include
// it: the value is 8 sectors plus 2^32 sectors.
func TestImageBlocksHighWord(t *testing.T) {
	img := loadImage(t, "default4k")
	hello := testInodeNumber(t, img, "hello.txt")
	putU16(img, testInodeOff(img, hello)+116, 1)
	m := openImage(t, img)
	in, err := m.Inode(hello)
	if err != nil {
		t.Fatalf("Inode(hello): %v", err)
	}
	if want := uint64(8) + 1<<32; in.Blocks != want {
		t.Errorf("Blocks %d, want %d", in.Blocks, want)
	}
}

// TestImageExtraTimeWords verifies that the extra word of each time adds the epoch bits and
// the nanoseconds only when extra_isize reaches the word.
func TestImageExtraTimeWords(t *testing.T) {
	base := loadImage(t, "default4k")
	hello := testInodeNumber(t, base, "hello.txt")
	ino := testInodeOff(base, hello)
	// setWords writes the extra words of atime (offset 140), ctime (132), and mtime (136).
	// The low two bits are the epoch bits and the other bits are the nanoseconds.
	setWords := func(img []byte) {
		putU32(img, ino+140, 111<<2|1)
		putU32(img, ino+132, 222<<2|2)
		putU32(img, ino+136, 333<<2|3)
	}
	cases := []struct {
		name       string
		extraISize uint16
		atime      wantTime
		ctime      wantTime
		mtime      wantTime
	}{
		{
			name:       "extra_isize 32 adds the epoch bits and the nanoseconds",
			extraISize: 32,
			atime:      wantTime{1600000000 + 1<<32, 111},
			ctime:      wantTime{1700000000 + 2<<32, 222},
			mtime:      wantTime{1600000000 + 3<<32, 333},
		},
		{
			name:       "extra_isize 4 ignores the extra words",
			extraISize: 4,
			atime:      wantTime{1600000000, 0},
			ctime:      wantTime{1700000000, 0},
			mtime:      wantTime{1600000000, 0},
		},
		{
			name:       "extra_isize 0 ignores the extra words",
			extraISize: 0,
			atime:      wantTime{1600000000, 0},
			ctime:      wantTime{1700000000, 0},
			mtime:      wantTime{1600000000, 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img := bytes.Clone(base)
			setWords(img)
			putU16(img, ino+128, tc.extraISize)
			m := openImage(t, img)
			in, err := m.Inode(hello)
			if err != nil {
				t.Fatalf("Inode(hello): %v", err)
			}
			checkTime(t, "atime", in.Atime, tc.atime)
			checkTime(t, "ctime", in.Ctime, tc.ctime)
			checkTime(t, "mtime", in.Mtime, tc.mtime)
		})
	}
}
