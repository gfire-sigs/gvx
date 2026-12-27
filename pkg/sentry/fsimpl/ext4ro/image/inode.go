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
	"fmt"
	"time"
)

// File type bits of Inode.Mode (S_IFMT).
const (
	modeTypeMask uint16 = 0xF000
	modeDir      uint16 = 0x4000
	modeReg      uint16 = 0x8000
	modeLnk      uint16 = 0xA000
)

// Inode flags.
const (
	inodeFlagHugeFile   uint32 = 0x40000
	inodeFlagExtents    uint32 = 0x80000
	inodeFlagEncrypt    uint32 = 0x800
	inodeFlagInlineData uint32 = 0x10000000
)

// Inode layout.
const (
	// inodeBlockBytes is the size of i_block.
	inodeBlockBytes = 60
	// inodeBaseSize is the size of the fields that every inode has.
	inodeBaseSize = 128
	// maxSymlinkBytes is the longest target of a symbolic link.
	maxSymlinkBytes = 4095
)

// Inode holds the metadata of one inode.
type Inode struct {
	Number uint32
	// Mode holds the file type bits and the permission bits.
	Mode     uint16
	UID, GID uint32
	Size     uint64
	Links    uint16
	// Blocks counts sectors of 512 bytes.
	Blocks              uint64
	Atime, Mtime, Ctime time.Time

	flags uint32
	// block holds the 60 bytes of i_block.
	block [inodeBlockBytes]byte
}

// Inode reads inode n. Inode numbers start at 1.
func (m *Image) Inode(n uint32) (*Inode, error) {
	if n == 0 || n > m.inodes {
		return nil, fmt.Errorf("inode %d outside 1 to %d: %w", n, m.inodes, ErrCorrupt)
	}
	group := uint64(n-1) / uint64(m.inodesPerGroup)
	index := uint64(n-1) % uint64(m.inodesPerGroup)
	raw := make([]byte, m.inodeSize)
	off := int64(m.inodeTables[group]*uint64(m.blockSize) + index*uint64(m.inodeSize))
	if err := m.readAt(raw, off); err != nil {
		return nil, err
	}
	return m.parseInode(n, raw)
}

// parseInode decodes the raw bytes of inode n and validates the layout of its data.
func (m *Image) parseInode(n uint32, raw []byte) (*Inode, error) {
	mode := le16(raw[0:])
	flags := le32(raw[32:])
	if flags&inodeFlagInlineData != 0 {
		return nil, fmt.Errorf("inode %d uses inline data: %w", n, ErrUnsupported)
	}
	if flags&inodeFlagEncrypt != 0 {
		return nil, fmt.Errorf("inode %d is encrypted: %w", n, ErrUnsupported)
	}
	// extraEnd is 128 plus i_extra_isize. An inode of 128 bytes has no extra part.
	extraEnd := inodeBaseSize
	if len(raw) > inodeBaseSize {
		extra := int(le16(raw[inodeBaseSize:]))
		if inodeBaseSize+extra > len(raw) {
			return nil, fmt.Errorf("inode %d extra size %d beyond the inode size %d: %w",
				n, extra, len(raw), ErrCorrupt)
		}
		extraEnd = inodeBaseSize + extra
	}

	in := &Inode{
		Number: n,
		Mode:   mode,
		UID:    uint32(le16(raw[2:])) | uint32(le16(raw[120:]))<<16,
		GID:    uint32(le16(raw[24:])) | uint32(le16(raw[122:]))<<16,
		Links:  le16(raw[26:]),
		flags:  flags,
	}
	size := uint64(le32(raw[4:]))
	if mode&modeTypeMask == modeReg {
		size |= uint64(le32(raw[108:])) << 32
	}
	in.Size = size
	blocks := uint64(le32(raw[28:])) | uint64(le16(raw[116:]))<<32
	if m.hugeFile && flags&inodeFlagHugeFile != 0 {
		blocks *= uint64(m.blockSize / 512)
	}
	in.Blocks = blocks
	in.Atime = decodeTime(raw, 8, 140, extraEnd)
	in.Ctime = decodeTime(raw, 12, 132, extraEnd)
	in.Mtime = decodeTime(raw, 16, 136, extraEnd)
	copy(in.block[:], raw[40:40+inodeBlockBytes])

	if err := m.validateInodeData(in); err != nil {
		return nil, err
	}
	return in, nil
}

// validateInodeData validates the root of the extent tree of a regular file, a directory, or
// a symbolic link. Data that lies outside the inode without an extent tree gives
// ErrUnsupported.
func (m *Image) validateInodeData(in *Inode) error {
	typ := in.Mode & modeTypeMask
	if typ != modeDir && typ != modeReg && typ != modeLnk {
		return nil
	}
	switch {
	case in.flags&inodeFlagExtents != 0:
		if _, err := m.validateNode(in.block[:], -1, 0, noWindow); err != nil {
			return fmt.Errorf("inode %d: %w", in.Number, err)
		}
	case typ == modeDir, typ == modeReg && in.Size > 0, typ == modeLnk && in.Size >= inodeBlockBytes:
		return fmt.Errorf("inode %d stores its blocks without extents: %w", in.Number, ErrUnsupported)
	}
	return nil
}

// decodeTime returns the time that the field at base holds. The extra word at extraOff
// adds the epoch bits and the nanoseconds. The word exists when extraEnd reaches past it.
func decodeTime(raw []byte, base, extraOff, extraEnd int) time.Time {
	sec := int64(int32(le32(raw[base:])))
	if extraEnd >= extraOff+4 {
		extra := le32(raw[extraOff:])
		sec += int64(extra&3) << 32
		// time.Unix normalizes nanoseconds of 1e9 or more into the seconds.
		return time.Unix(sec, int64(extra>>2))
	}
	return time.Unix(sec, 0)
}

// inline reports whether the target of a symbolic link lies in i_block.
func (i *Inode) inline() bool {
	return i.Mode&modeTypeMask == modeLnk && i.flags&inodeFlagExtents == 0 && i.Size < inodeBlockBytes
}

// Readlink returns the target of a symbolic link.
func (m *Image) Readlink(i *Inode) (string, error) {
	if i.Mode&modeTypeMask != modeLnk {
		return "", fmt.Errorf("inode %d is not a symbolic link: %w", i.Number, ErrUnsupported)
	}
	if i.Size > maxSymlinkBytes {
		return "", fmt.Errorf("symbolic link %d of %d bytes: %w", i.Number, i.Size, ErrCorrupt)
	}
	target := make([]byte, i.Size)
	if err := m.readData(i, target, 0); err != nil {
		return "", err
	}
	if bytes.IndexByte(target, 0) >= 0 {
		return "", fmt.Errorf("symbolic link %d has a zero byte: %w", i.Number, ErrCorrupt)
	}
	return string(target), nil
}
