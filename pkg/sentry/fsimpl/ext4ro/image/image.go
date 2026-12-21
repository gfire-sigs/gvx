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

// Package image reads an ext4 image without the Sentry. It parses the
// superblock, the group descriptors, the inodes, the extent trees, and the
// directories of a read-only image. It keeps no file content.
package image

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// ErrUnsupported reports a valid ext4 image that uses a feature that this package omits.
var ErrUnsupported = errors.New("unsupported ext4 feature")

// ErrCorrupt reports an image that breaks the on-disk format.
var ErrCorrupt = errors.New("corrupt ext4 image")

// Source is the byte source of an image. Source.ReadAt must be safe for concurrent use,
// because the methods of Image may call it from several goroutines at once.
type Source interface {
	ReadAt(p []byte, off int64) (int, error)
}

// RootInode is the inode number of the root directory.
const RootInode = 2

// Superblock fields. Each value is a byte offset from the start of the superblock.
const (
	sbInodesCount    = 0
	sbBlocksLo       = 4
	sbFirstDataBlock = 20
	sbLogBlockSize   = 24
	sbBlocksPerGroup = 32
	sbInodesPerGroup = 40
	sbMagic          = 56
	sbRevLevel       = 76
	sbInodeSize      = 88
	sbIncompat       = 96
	sbRoCompat       = 100
	sbDescSize       = 254
	sbBlocksHi       = 336
	superblockOffset = 1024
	superblockSize   = 1024
	superblockMagic  = 0xEF53
	dynamicRevLevel  = 1
	maxLogBlockSize  = 2
	minInodeSize     = 128
	// bitsPerByte bounds the per-group bitmaps. Each bit of a block or inode bitmap marks one
	// block or inode, so one bitmap of blockSize bytes covers bitsPerByte*blockSize of them.
	bitsPerByte = 8
)

// Feature bits that the package reads.
const (
	featureIncompatFiletype = 0x0002
	featureIncompatExtents  = 0x0040
	featureIncompat64Bit    = 0x0080
	featureIncompatFlexBG   = 0x0200
	featureIncompatCsumSeed = 0x2000
	featureIncompatAllowed  = featureIncompatFiletype | featureIncompatExtents |
		featureIncompat64Bit | featureIncompatFlexBG | featureIncompatCsumSeed
	featureRoCompatHugeFile = 0x0008
)

// Group descriptor fields and limits.
const (
	descSize32        = 32
	descSizeMin64     = 64
	descSizeMax       = 1024
	descInodeTableLo  = 8
	descInodeTableHi  = 40
	maxGroupDescBytes = 64 << 20
)

// Image is a read-only ext4 image. Its methods are safe for concurrent use. The fields
// of an Inode are read-only for callers.
type Image struct {
	src       Source
	size      int64
	blockSize uint32
	blocks    uint64
	inodes    uint32
	// inodesPerGroup and inodeSize describe the inode tables.
	inodesPerGroup uint32
	inodeSize      uint32
	// inodeTables holds the first block of the inode table of each group.
	inodeTables []uint64
	// hugeFile reports the read-only feature huge_file.
	hugeFile bool
	// dirBytes is the sum of the sizes of the directories that ReadDir reads. ReadDir
	// refuses a read that makes the sum pass size.
	dirBytes atomic.Int64
}

// Open reads the superblock and the group descriptors of an image of size bytes.
func Open(src Source, size int64) (*Image, error) {
	if size < superblockOffset+superblockSize {
		return nil, fmt.Errorf("image of %d bytes has no superblock: %w", size, ErrCorrupt)
	}
	var sb [superblockSize]byte
	if err := readExact(src, size, sb[:], superblockOffset); err != nil {
		return nil, err
	}
	l, err := parseLayout(sb[:], size)
	if err != nil {
		return nil, err
	}
	m := &Image{
		src:            src,
		size:           size,
		blockSize:      l.blockSize,
		blocks:         l.blocks,
		inodes:         l.inodes,
		inodesPerGroup: l.inodesPerGroup,
		inodeSize:      l.inodeSize,
		inodeTables:    make([]uint64, l.groups),
		hugeFile:       le32(sb[sbRoCompat:])&featureRoCompatHugeFile != 0,
	}
	if err := m.readInodeTables(uint64(l.firstDataBlock)+1, l.descSize, l.is64); err != nil {
		return nil, err
	}
	return m, nil
}

// layout holds the superblock fields that locate the blocks, the groups, and the inodes.
type layout struct {
	blockSize uint32
	// is64 reports the feature 64bit, which adds the high halves of the block numbers.
	is64           bool
	inodes         uint32
	blocks         uint64
	firstDataBlock uint32
	blocksPerGroup uint32
	inodesPerGroup uint32
	inodeSize      uint32
	// descSize is the size of one group descriptor in bytes.
	descSize uint64
	// groups is the number of block groups. The other fields determine it.
	groups uint64
}

// parseLayout decodes the superblock sb of an image of size bytes, and it validates every
// field of the layout. The steps keep their order, because each one relies on the earlier ones.
func parseLayout(sb []byte, size int64) (*layout, error) {
	l := &layout{}
	if err := l.parseFormat(sb); err != nil {
		return nil, err
	}
	l.inodes = le32(sb[sbInodesCount:])
	l.blocks = uint64(le32(sb[sbBlocksLo:]))
	if l.is64 {
		l.blocks |= uint64(le32(sb[sbBlocksHi:])) << 32
	}
	l.firstDataBlock = le32(sb[sbFirstDataBlock:])
	l.blocksPerGroup = le32(sb[sbBlocksPerGroup:])
	l.inodesPerGroup = le32(sb[sbInodesPerGroup:])
	l.inodeSize = uint32(le16(sb[sbInodeSize:]))
	l.descSize = descSize32
	if l.is64 {
		l.descSize = uint64(le16(sb[sbDescSize:]))
	}
	if err := l.validateGroupFields(); err != nil {
		return nil, err
	}
	if err := l.validateInodeSize(); err != nil {
		return nil, err
	}
	if err := l.validateBlocks(size); err != nil {
		return nil, err
	}
	if err := l.validateDescriptors(); err != nil {
		return nil, err
	}
	return l, nil
}

// parseFormat validates the magic, the revision, the block size, and the incompatible features
// of the superblock sb. It sets blockSize and is64.
func (l *layout) parseFormat(sb []byte) error {
	if magic := le16(sb[sbMagic:]); magic != superblockMagic {
		return fmt.Errorf("superblock magic %#x: %w", magic, ErrCorrupt)
	}
	if rev := le32(sb[sbRevLevel:]); rev != dynamicRevLevel {
		return fmt.Errorf("revision level %d: %w", rev, ErrUnsupported)
	}
	logSize := le32(sb[sbLogBlockSize:])
	if logSize > maxLogBlockSize {
		return fmt.Errorf("block size log %d: %w", logSize, ErrUnsupported)
	}
	l.blockSize = uint32(1024) << logSize

	incompat := le32(sb[sbIncompat:])
	if extra := incompat &^ featureIncompatAllowed; extra != 0 {
		return fmt.Errorf("incompatible features %#x: %w", extra, ErrUnsupported)
	}
	if incompat&featureIncompatFiletype == 0 {
		return fmt.Errorf("filetype feature not set: %w", ErrUnsupported)
	}
	l.is64 = incompat&featureIncompat64Bit != 0
	return nil
}

// validateGroupFields validates the inode count, the first data block, and the number of
// blocks and inodes of a group. A bitmap of one block covers each group.
func (l *layout) validateGroupFields() error {
	if l.inodes == 0 {
		return fmt.Errorf("image has no inodes: %w", ErrCorrupt)
	}
	wantFirst := uint32(0)
	if l.blockSize == 1024 {
		wantFirst = 1
	}
	if l.firstDataBlock != wantFirst {
		return fmt.Errorf("first data block %d, want %d: %w", l.firstDataBlock, wantFirst, ErrCorrupt)
	}
	bitmapBits := bitsPerByte * uint64(l.blockSize)
	if l.blocksPerGroup == 0 {
		return fmt.Errorf("blocks per group is zero: %w", ErrCorrupt)
	}
	if uint64(l.blocksPerGroup) > bitmapBits {
		return fmt.Errorf("blocks per group %d exceeds one block bitmap of %d bits: %w",
			l.blocksPerGroup, bitmapBits, ErrCorrupt)
	}
	if l.inodesPerGroup == 0 {
		return fmt.Errorf("inodes per group is zero: %w", ErrCorrupt)
	}
	if uint64(l.inodesPerGroup) > bitmapBits {
		return fmt.Errorf("inodes per group %d exceeds one inode bitmap of %d bits: %w",
			l.inodesPerGroup, bitmapBits, ErrCorrupt)
	}
	return nil
}

// validateInodeSize validates the size of an inode. It is a power of two from minInodeSize to
// the block size.
func (l *layout) validateInodeSize() error {
	if l.inodeSize < minInodeSize {
		return fmt.Errorf("inode size %d below %d: %w", l.inodeSize, minInodeSize, ErrCorrupt)
	}
	if l.inodeSize > l.blockSize {
		return fmt.Errorf("inode size %d beyond the block size %d: %w", l.inodeSize, l.blockSize, ErrCorrupt)
	}
	if l.inodeSize&(l.inodeSize-1) != 0 {
		return fmt.Errorf("inode size %d is not a power of two: %w", l.inodeSize, ErrCorrupt)
	}
	return nil
}

// validateBlocks validates the block count. The blocks hold data, and they fit in an image of
// size bytes.
func (l *layout) validateBlocks(size int64) error {
	if l.blocks <= uint64(l.firstDataBlock) {
		return fmt.Errorf("%d blocks hold no data: %w", l.blocks, ErrCorrupt)
	}
	if l.blocks > uint64(size)/uint64(l.blockSize) {
		return fmt.Errorf("%d blocks of %d bytes exceed an image of %d bytes: %w",
			l.blocks, l.blockSize, size, ErrCorrupt)
	}
	return nil
}

// validateDescriptors validates the size of a group descriptor, and it sets groups. The
// descriptor table is at most maxGroupDescBytes long, and the groups hold every inode.
func (l *layout) validateDescriptors() error {
	if l.is64 {
		if l.descSize < descSizeMin64 || l.descSize > descSizeMax {
			return fmt.Errorf("group descriptor size %d outside %d to %d: %w",
				l.descSize, descSizeMin64, descSizeMax, ErrCorrupt)
		}
		if l.descSize&(l.descSize-1) != 0 {
			return fmt.Errorf("group descriptor size %d is not a power of two: %w", l.descSize, ErrCorrupt)
		}
	}
	l.groups = (l.blocks-uint64(l.firstDataBlock)-1)/uint64(l.blocksPerGroup) + 1
	if l.groups > maxGroupDescBytes/l.descSize {
		return fmt.Errorf("%d groups of %d-byte descriptors exceed %d bytes: %w",
			l.groups, l.descSize, maxGroupDescBytes, ErrCorrupt)
	}
	if uint64(l.inodes) > l.groups*uint64(l.inodesPerGroup) {
		return fmt.Errorf("%d inodes exceed %d groups of %d inodes: %w",
			l.inodes, l.groups, l.inodesPerGroup, ErrCorrupt)
	}
	return nil
}

// readInodeTables reads the inode table of each group. The descriptor table starts at
// block first. It reads one block at a time.
func (m *Image) readInodeTables(first, descSize uint64, is64 bool) error {
	perBlock := uint64(m.blockSize) / descSize
	groups := uint64(len(m.inodeTables))
	buf := make([]byte, m.blockSize)
	for tb := uint64(0); tb*perBlock < groups; tb++ {
		if err := m.readBlock(first+tb, buf); err != nil {
			return err
		}
		for j := uint64(0); j < perBlock && tb*perBlock+j < groups; j++ {
			d := buf[j*descSize:]
			table := uint64(le32(d[descInodeTableLo:]))
			if is64 {
				table |= uint64(le32(d[descInodeTableHi:])) << 32
			}
			m.inodeTables[tb*perBlock+j] = table
		}
	}
	tableBytes := uint64(m.inodesPerGroup) * uint64(m.inodeSize)
	tableBlocks := (tableBytes + uint64(m.blockSize) - 1) / uint64(m.blockSize)
	for g, table := range m.inodeTables {
		if !m.blockRange(table, tableBlocks) {
			return fmt.Errorf("inode table of group %d at block %d beyond %d blocks: %w",
				g, table, m.blocks, ErrCorrupt)
		}
	}
	return nil
}

// BlockSize returns the block size of the image in bytes.
func (m *Image) BlockSize() uint32 {
	return m.blockSize
}

// Blocks returns the number of blocks of the image.
func (m *Image) Blocks() uint64 {
	return m.blocks
}

// Inodes returns the number of inodes of the image.
func (m *Image) Inodes() uint32 {
	return m.inodes
}

// blockRange reports whether n blocks from block b lie inside the image.
func (m *Image) blockRange(b, n uint64) bool {
	return b < m.blocks && n <= m.blocks-b
}

// readBlock reads block b into buf. The buffer holds one block.
func (m *Image) readBlock(b uint64, buf []byte) error {
	if !m.blockRange(b, 1) {
		return fmt.Errorf("block %d beyond %d blocks: %w", b, m.blocks, ErrCorrupt)
	}
	return m.readAt(buf, int64(b*uint64(m.blockSize)))
}

// readAt fills p from offset off of the image.
func (m *Image) readAt(p []byte, off int64) error {
	return readExact(m.src, m.size, p, off)
}

// readExact fills p from offset off of a source of size bytes. A short read is an
// error that wraps ErrCorrupt. A read error of the source is returned as it is.
func readExact(src Source, size int64, p []byte, off int64) error {
	// Unreachable: Open rejects images under 2048 bytes, and each read stays inside ranges that blockRange validated.
	if off < 0 || off > size || int64(len(p)) > size-off {
		return fmt.Errorf("read of %d bytes at %d beyond an image of %d bytes: %w",
			len(p), off, size, ErrCorrupt)
	}
	n, err := src.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		return fmt.Errorf("source ends at %d, image size is %d: %w", off+int64(n), size, ErrCorrupt)
	}
	return err
}

func le16(b []byte) uint16 {
	return binary.LittleEndian.Uint16(b)
}

func le32(b []byte) uint32 {
	return binary.LittleEndian.Uint32(b)
}
