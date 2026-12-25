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

// testExtendedImage returns a copy of img that is blocks blocks long. The blocks after the
// original image are zero, and blocks_count names all of them.
func testExtendedImage(img []byte, blocks int) []byte {
	out := make([]byte, blocks*testBlockSize(img))
	copy(out, img)
	putU32(out, testSuperOff+4, uint32(blocks))
	return out
}

// craftName returns the name of entry i. It is 4 bytes long, and each byte is one of 64
// characters, so the names of up to 2^24 entries are distinct.
func craftName(i int) string {
	b := make([]byte, 4)
	for k := range b {
		b[k] = byte(0x30 + (i>>(6*k))&0x3f)
	}
	return string(b)
}

// craftDirectory writes count entries into the blocks of img from block first. Entry 0 is "."
// and entry 1 is "..". Each record is 12 bytes long. Each block holds 340 records and then one
// record without an inode, which covers the rest of the block.
func craftDirectory(img []byte, first int, dirIno uint32, count int) {
	bs := testBlockSize(img)
	const perBlock = 340
	for b := 0; b*perBlock < count; b++ {
		base := (first + b) * bs
		off := 0
		for k := 0; k < perBlock && b*perBlock+k < count; k++ {
			i := b*perBlock + k
			var ino uint32
			var name string
			switch i {
			case 0:
				ino, name = dirIno, "."
			case 1:
				ino, name = RootInode, ".."
			default:
				ino, name = 13, craftName(i-2)
			}
			putU32(img, base+off, ino)
			putU16(img, base+off+4, 12)
			img[base+off+6] = byte(len(name))
			img[base+off+7] = 1
			copy(img[base+off+8:], name)
			off += 12
		}
		putU16(img, base+off+4, uint16(bs-off))
	}
}

// TestImageDirectoryEntryLimit reads a crafted directory with 65536 entries and one with 65537
// entries. The count includes "." and "..". The directory uses blocks 1024 to 1216 of an
// image extended to 1217 blocks. ReadDir accepts 65536 entries and rejects 65537.
func TestImageDirectoryEntryLimit(t *testing.T) {
	base := loadImage(t, "default4k")
	emptyIno := testInodeNumber(t, base, "empty")
	const first = 1024
	const dirBlocks = 193
	cases := []struct {
		name    string
		entries int
		wantErr bool
	}{
		{name: "65536 entries including . and ..", entries: 65536},
		{name: "65537 entries including . and ..", entries: 65537, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			img := testExtendedImage(base, first+dirBlocks)
			ino := testInodeOff(img, emptyIno)
			// One leaf entry maps dirBlocks blocks, starting at logical block 0 and physical block first.
			clear(img[ino+40 : ino+100])
			putU16(img, ino+40, 0xF30A)
			putU16(img, ino+42, 1)
			putU16(img, ino+44, 4)
			putU16(img, ino+46, 0)
			putU32(img, ino+52, 0)
			putU16(img, ino+56, dirBlocks)
			putU16(img, ino+58, 0)
			putU32(img, ino+60, first)
			putU32(img, ino+4, dirBlocks*4096)
			craftDirectory(img, first, emptyIno, tc.entries)

			m := openImage(t, img)
			in, err := m.Inode(emptyIno)
			if err != nil {
				t.Fatalf("Inode(empty): %v", err)
			}
			ents, err := m.ReadDir(in)
			if tc.wantErr {
				if !errors.Is(err, ErrUnsupported) || err == nil || !strings.Contains(err.Error(), "has more than 65536 entries") {
					t.Errorf("ReadDir error %v, want ErrUnsupported with \"has more than 65536 entries\"", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			if len(ents) != tc.entries-2 {
				t.Errorf("ReadDir returned %d entries, want %d", len(ents), tc.entries-2)
			}
			if len(ents) > 0 && ents[0].Name != craftName(0) {
				t.Errorf("first entry %q, want %q", ents[0].Name, craftName(0))
			}
		})
	}
}
