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

package dmaheap

import (
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// The constants of this file are the ABI of the DMA heap. The guest reads and
// writes these layouts, so every test and every reader uses these names.
const (
	// heapMinor is the minor number of /dev/dma_heap/system.
	heapMinor = 0

	// heapPath is the path of the heap device under /dev.
	heapPath = "dma_heap/system"

	// heapGroupName is the device group that /proc/devices shows for the heap.
	heapGroupName = "dma_heap"

	// heapPerms is the mode of the device node.
	heapPerms = 0o444

	// ioctlHeapAlloc is DMA_HEAP_IOCTL_ALLOC. It takes a pointer to
	// struct dma_heap_allocation_data.
	ioctlHeapAlloc = 0xC0184800

	// ioctlBufSync is DMA_BUF_IOCTL_SYNC. It takes a pointer to struct
	// dma_buf_sync.
	ioctlBufSync = 0x40086200

	// ioctlBufSetName32 is DMA_BUF_SET_NAME for a 32-bit pointer argument.
	ioctlBufSetName32 = 0x40046201

	// ioctlBufSetName64 is DMA_BUF_SET_NAME for a 64-bit pointer argument.
	ioctlBufSetName64 = 0x40086201
)

// The layout of struct dma_heap_allocation_data, in bytes.
const (
	// allocLen is the size of the structure.
	allocLen = 24
	// allocLenOff is the offset of the len field. It is a 64-bit field.
	allocLenOff = 0
	// allocFDOff is the offset of the fd field. It is a 32-bit field that the
	// call writes.
	allocFDOff = 8
	// allocFDFlagsOff is the offset of the fd_flags field. It is a 32-bit field.
	allocFDFlagsOff = 12
	// allocHeapFlagsOff is the offset of the heap_flags field. It is a 64-bit field.
	allocHeapFlagsOff = 16
)

// allocFDFlagsMask holds the bits of fd_flags that ALLOC accepts.
const allocFDFlagsMask = linux.O_ACCMODE | linux.O_CLOEXEC

// The layout of struct dma_buf_sync. It holds one 64-bit flags field.
const syncLen = 8

// The bits of the flags of DMA_BUF_IOCTL_SYNC.
const (
	syncRead  = 1 << 0
	syncWrite = 1 << 1
	syncEnd   = 1 << 2
	syncMask  = syncRead | syncWrite | syncEnd
)

// maxNameBytes is the size of a name that SET_NAME reads, with the zero byte.
const maxNameBytes = 32

// allocation holds the fields of one ALLOC request.
type allocation struct {
	// len is the requested size in bytes.
	len uint64
	// fd is the descriptor number. ALLOC writes it.
	fd uint32
	// fdFlags holds the access mode and the close-on-exec flag of the descriptor.
	fdFlags uint32
	// heapFlags must be zero.
	heapFlags uint64
}

// unmarshal reads the fields of a from b. The caller passes at least allocLen
// bytes.
func (a *allocation) unmarshal(b []byte) {
	a.len = binary.LittleEndian.Uint64(b[allocLenOff:])
	a.fd = binary.LittleEndian.Uint32(b[allocFDOff:])
	a.fdFlags = binary.LittleEndian.Uint32(b[allocFDFlagsOff:])
	a.heapFlags = binary.LittleEndian.Uint64(b[allocHeapFlagsOff:])
}

// marshal writes the fields of a to b. The caller passes at least allocLen
// bytes.
func (a *allocation) marshal(b []byte) {
	binary.LittleEndian.PutUint64(b[allocLenOff:], a.len)
	binary.LittleEndian.PutUint32(b[allocFDOff:], a.fd)
	binary.LittleEndian.PutUint32(b[allocFDFlagsOff:], a.fdFlags)
	binary.LittleEndian.PutUint64(b[allocHeapFlagsOff:], a.heapFlags)
}

// validate verifies the fields of the request that the guest controls, except
// the length. It gives EINVAL for an unknown fd flag, a heap flag, or a zero
// length.
func (a *allocation) validate() error {
	if a.fdFlags&^allocFDFlagsMask != 0 {
		return linuxerr.EINVAL
	}
	if a.heapFlags != 0 {
		return linuxerr.EINVAL
	}
	if a.len == 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// validateSync verifies the flags of DMA_BUF_IOCTL_SYNC. An unknown bit gives EINVAL.
// Flags without a read bit and without a write bit give EINVAL.
func validateSync(flags uint64) error {
	if flags&^syncMask != 0 {
		return linuxerr.EINVAL
	}
	if flags&(syncRead|syncWrite) == 0 {
		return linuxerr.EINVAL
	}
	return nil
}
