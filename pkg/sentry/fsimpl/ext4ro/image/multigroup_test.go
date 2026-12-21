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
	"testing"
)

// TestImageMultiGroupInodeAboveGroup31 reads an inode of group 40 of multigroup1k. Each
// 1 KiB block holds 32 group descriptors, so the descriptor of group 40 is in the second
// descriptor block, block 3. The test writes a regular file into the inode slot that that
// descriptor names, and it reads the slot back.
func TestImageMultiGroupInodeAboveGroup31(t *testing.T) {
	img := loadImage(t, multiGroupImage)
	const (
		group     = 40
		index     = 5
		inodeSize = 256
		regular   = 0x81A4
	)
	bs := testBlockSize(img)
	n := uint32(group*64 + index + 1)

	// Entry 8 of block 3 is group 40. The table address is at offset 8 of the descriptor.
	desc := 3*bs + (group-32)*32
	table := int(getU32(img, desc+8))
	// The first descriptor block describes group 8. The table of that group must differ, so
	// that a read of the wrong descriptor block changes the slot.
	if wrong := int(getU32(img, bs+8*32+8)); wrong == table {
		t.Fatalf("group 8 and group 40 have the same table %d; the test cannot tell them apart", table)
	}
	slot := table*bs + index*inodeSize
	putU16(img, slot, regular)
	putU16(img, slot+26, 1)

	m := openImage(t, img)
	in, err := m.Inode(n)
	if err != nil {
		t.Fatalf("Inode(%d): %v", n, err)
	}
	if in.Number != n || in.Mode != regular || in.Size != 0 || in.Links != 1 {
		t.Errorf("Inode(%d) = number %d, mode %#o, size %d, links %d; want number %d, mode %#o, size 0, links 1",
			n, in.Number, in.Mode, in.Size, in.Links, n, regular)
	}
}
