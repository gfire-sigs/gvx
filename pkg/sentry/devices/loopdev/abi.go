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

// Package loopdev implements the loop devices of an Android guest.
//
// This file holds the binary layout of the loop structures. All numbers
// are little endian.
package loopdev

import (
	"bytes"
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// These ioctl numbers control the loop control device and the loop devices.
const (
	LOOP_SET_FD         uint32 = 0x4C00
	LOOP_CLR_FD         uint32 = 0x4C01
	LOOP_SET_STATUS64   uint32 = 0x4C04
	LOOP_GET_STATUS64   uint32 = 0x4C05
	LOOP_SET_CAPACITY   uint32 = 0x4C07
	LOOP_SET_DIRECT_IO  uint32 = 0x4C08
	LOOP_SET_BLOCK_SIZE uint32 = 0x4C09
	LOOP_CONFIGURE      uint32 = 0x4C0A
	LOOP_CTL_ADD        uint32 = 0x4C80
	LOOP_CTL_REMOVE     uint32 = 0x4C81
	LOOP_CTL_GET_FREE   uint32 = 0x4C82
)

// These ioctl numbers belong to the block device layer.
const (
	BLKROSET     uint32 = 0x125D
	BLKROGET     uint32 = 0x125E
	BLKGETSIZE   uint32 = 0x1260
	BLKFLSBUF    uint32 = 0x1261
	BLKRASET     uint32 = 0x1262
	BLKRAGET     uint32 = 0x1263
	BLKSSZGET    uint32 = 0x1268
	BLKPBSZGET   uint32 = 0x127B
	BLKGETSIZE64 uint32 = 0x80081272
)

// These flags belong to the flags field of loop_info64.
const (
	LO_FLAGS_READ_ONLY uint32 = 1
	LO_FLAGS_AUTOCLEAR uint32 = 4
	LO_FLAGS_PARTSCAN  uint32 = 8
	LO_FLAGS_DIRECT_IO uint32 = 16
)

// InfoSize is the size of loop_info64 in bytes.
const InfoSize = 232

// ConfigSize is the size of loop_config in bytes.
const ConfigSize = 304

// Byte offsets of the fields of loop_info64.
const (
	infoOffDevice         = 0
	infoOffInode          = 8
	infoOffRDevice        = 16
	infoOffOffset         = 24
	infoOffSizeLimit      = 32
	infoOffNumber         = 40
	infoOffEncryptType    = 44
	infoOffEncryptKeySize = 48
	infoOffFlags          = 52
	infoOffFileName       = 56
	infoOffCryptName      = 120
	infoOffEncryptKey     = 184
	infoOffInit           = 216
)

// Byte offsets of the fields of loop_config.
const (
	configOffFD        = 0
	configOffBlockSize = 4
	configOffInfo      = 8
	configOffReserved  = 240
)

// infoFileNameLen is the length of the file name field of loop_info64.
const infoFileNameLen = 64

// maxOffset is the largest offset or size limit that ParseInfo accepts.
const maxOffset = 1<<63 - 1

// sectorSize is the unit of the capacity of a loop device.
const sectorSize = 512

// Info is the part of loop_info64 that gvx uses.
type Info struct {
	Device, Inode, RDevice uint64
	Offset, SizeLimit      uint64
	Number, Flags          uint32
	FileName               [64]byte
}

// Config is loop_config. It holds the file descriptor, the block size, and the Info.
type Config struct {
	FD        int32
	BlockSize uint32
	Info      Info
}

// ParseInfo decodes the loop_info64 structure in b.
// ParseInfo returns EINVAL when b is shorter than InfoSize or when encrypt_type is not zero.
// ParseInfo returns EOVERFLOW when offset or sizelimit is above 1<<63-1.
// ParseInfo sets every byte after the first zero byte of the file name to zero.
func ParseInfo(b []byte) (Info, error) {
	if len(b) < InfoSize {
		return Info{}, linuxerr.EINVAL
	}
	if binary.LittleEndian.Uint32(b[infoOffEncryptType:]) != 0 {
		return Info{}, linuxerr.EINVAL
	}
	offset := binary.LittleEndian.Uint64(b[infoOffOffset:])
	sizeLimit := binary.LittleEndian.Uint64(b[infoOffSizeLimit:])
	if offset > maxOffset || sizeLimit > maxOffset {
		return Info{}, linuxerr.EOVERFLOW
	}
	info := Info{
		Device:    binary.LittleEndian.Uint64(b[infoOffDevice:]),
		Inode:     binary.LittleEndian.Uint64(b[infoOffInode:]),
		RDevice:   binary.LittleEndian.Uint64(b[infoOffRDevice:]),
		Offset:    offset,
		SizeLimit: sizeLimit,
		Number:    binary.LittleEndian.Uint32(b[infoOffNumber:]),
		Flags:     binary.LittleEndian.Uint32(b[infoOffFlags:]),
	}
	copy(info.FileName[:], b[infoOffFileName:infoOffFileName+infoFileNameLen])
	if i := bytes.IndexByte(info.FileName[:], 0); i >= 0 {
		clear(info.FileName[i+1:])
	}
	return info, nil
}

// Bytes returns the loop_info64 encoding of i.
// It writes zero to every byte that Info does not hold.
func (i Info) Bytes() [InfoSize]byte {
	var b [InfoSize]byte
	binary.LittleEndian.PutUint64(b[infoOffDevice:], i.Device)
	binary.LittleEndian.PutUint64(b[infoOffInode:], i.Inode)
	binary.LittleEndian.PutUint64(b[infoOffRDevice:], i.RDevice)
	binary.LittleEndian.PutUint64(b[infoOffOffset:], i.Offset)
	binary.LittleEndian.PutUint64(b[infoOffSizeLimit:], i.SizeLimit)
	binary.LittleEndian.PutUint32(b[infoOffNumber:], i.Number)
	binary.LittleEndian.PutUint32(b[infoOffFlags:], i.Flags)
	copy(b[infoOffFileName:infoOffFileName+infoFileNameLen], i.FileName[:])
	return b
}

// ParseConfig decodes the loop_config structure in b.
// ParseConfig returns EINVAL when b is shorter than ConfigSize or when a reserved byte is not zero.
// ParseConfig returns the error of ParseInfo when the info part is invalid.
func ParseConfig(b []byte) (Config, error) {
	if len(b) < ConfigSize {
		return Config{}, linuxerr.EINVAL
	}
	for _, v := range b[configOffReserved:ConfigSize] {
		if v != 0 {
			return Config{}, linuxerr.EINVAL
		}
	}
	info, err := ParseInfo(b[configOffInfo : configOffInfo+InfoSize])
	if err != nil {
		return Config{}, err
	}
	return Config{
		FD:        int32(binary.LittleEndian.Uint32(b[configOffFD:])),
		BlockSize: binary.LittleEndian.Uint32(b[configOffBlockSize:]),
		Info:      info,
	}, nil
}

// Capacity returns the size in bytes that a loop device shows.
// The size is a multiple of 512. The result is zero when offset is at or beyond fileSize.
// A sizeLimit of zero means that no limit applies.
func Capacity(fileSize, offset, sizeLimit uint64) uint64 {
	if offset >= fileSize {
		return 0
	}
	size := fileSize - offset
	if sizeLimit != 0 && sizeLimit < size {
		size = sizeLimit
	}
	return size - size%sectorSize
}

// ValidBlockSize reports whether n is 512, 1024, 2048, or 4096.
func ValidBlockSize(n uint32) bool {
	switch n {
	case 512, 1024, 2048, 4096:
		return true
	}
	return false
}
