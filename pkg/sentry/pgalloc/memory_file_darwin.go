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

//go:build darwin

package pgalloc

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// darwinAnonCommitMask matches the XNU mincore(2) dirty and paged-out bits
// that distinguish a committed anonymous page from an untouched (0x80),
// MADV_FREE_REUSABLE (0x81), or zero-read-only (0x83) page.
const darwinAnonCommitMask = unix.MINCORE_MODIFIED | unix.MINCORE_MODIFIED_OTHER | unix.MINCORE_PAGED_OUT

// The usage scan sizes its mincore vector with one byte per page. Keep the
// compile-time check against hostarch.MinPageSize and verify hostarch.PageSize
// at init time so host page size mismatches fail immediately.
var (
	_ [unix.MincorePageSize - hostarch.MinPageSize]struct{}
	_ [hostarch.MinPageSize - unix.MincorePageSize]struct{}
)

func init() {
	if uintptr(unix.MincorePageSize) != uintptr(hostarch.PageSize) {
		panic(fmt.Sprintf("darwin mincore page size %d != hostarch.PageSize %d", unix.MincorePageSize, hostarch.PageSize))
	}
}

// NewDefaultMemoryFile creates a macOS MemoryFile backed by anonymous virtual
// memory (MAP_ANON|MAP_PRIVATE) with a zero-byte unlinked placeholder handle.
// Whole-host-page decommit zeroes resident pages via MADV_ZERO and marks them
// reclaimable via MADV_FREE_REUSABLE without touching APFS.
func NewDefaultMemoryFile(opts MemoryFileOpts) (*MemoryFile, error) {
	fd, err := memutil.CreateMemFD("memfile", 0)
	if err != nil {
		return nil, fmt.Errorf("create darwin memory file: %w", err)
	}
	f := os.NewFile(uintptr(fd), "gvx-memfile")
	opts.DisableIMAWorkAround = true
	opts.UseHostMemcgPressure = false
	mf, err := NewMemoryFile(f, opts)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return mf, nil
}

// AllocateSharedPages allocates a 4KB-aligned anonymous shared region on macOS.
func AllocateSharedPages(size uint64) ([]byte, error) {
	aligned, ok := hostarch.Addr(size).RoundUp()
	if !ok || aligned == 0 {
		return nil, unix.EINVAL
	}
	return memutil.AllocateAnonymousArena(int(aligned))
}

// RemapSharedPages creates an alias view of src.
func RemapSharedPages(src []byte) ([]byte, error) {
	return memutil.RemapAnonymousView(src, 0, len(src))
}

// DecommitSharedPages zeroes region and lets the kernel reclaim its physical pages with madvise(MADV_FREE).
//
// MADV_FREE alone leaves stale bytes behind, so the function zeroes region first.
// The host page is 16KB, and MADV_FREE works on whole host pages. Only the
// host pages that region covers completely go to the kernel. Bytes that share
// a host page with live neighbours stay mapped. If madvise fails, region is
// still zeroed and the error reports the missed reclaim.
func DecommitSharedPages(region []byte) error {
	if len(region) == 0 {
		return unix.EINVAL
	}
	clear(region)

	hostPage := uintptr(unix.Getpagesize())
	start := uintptr(unsafe.Pointer(&region[0]))
	end := start + uintptr(len(region))
	alignedStart := (start + hostPage - 1) &^ (hostPage - 1)
	alignedEnd := end &^ (hostPage - 1)
	if alignedStart >= alignedEnd {
		return nil
	}
	whole := unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(&region[0]), alignedStart-start)), alignedEnd-alignedStart)
	if err := unix.Madvise(whole, unix.MADV_FREE); err != nil {
		return fmt.Errorf("madvise(MADV_FREE) %d bytes: %w", len(whole), err)
	}
	return nil
}

// ReleaseSharedPages unmaps a shared region allocated by AllocateSharedPages.
func ReleaseSharedPages(region []byte) error {
	return memutil.UnmapView(region)
}

// usesAnonBacking reports whether f backs its chunks with MAP_ANON|MAP_PRIVATE
// mappings on macOS instead of an APFS temp file. Explicit DiskBackedFile
// MemoryFiles keep file-backed MAP_SHARED mappings.
func (f *MemoryFile) usesAnonBacking() bool {
	return !f.opts.DiskBackedFile
}

// extendAnonChunksLocked maps len(newChunks) anonymous 1 GiB chunks on macOS.
func (f *MemoryFile) extendAnonChunksLocked(newChunks []chunkInfo) error {
	size := uintptr(uint64(len(newChunks)) * chunkSize)
	m, _, errno := unix.Syscall6(
		unix.SYS_MMAP,
		0,
		size,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_ANON|unix.MAP_PRIVATE,
		^uintptr(0),
		0)
	if errno != 0 {
		return errno
	}
	for i := range newChunks {
		newChunks[i].mapping = m
		m += chunkSize
	}
	return nil
}

// commitAnonFile faults one byte per host page in fr so AllocateAndCommit
// commits anonymous pages in RAM without growing the zero-byte placeholder fd.
func (f *MemoryFile) commitAnonFile(fr memmap.FileRange) error {
	hostPage := max(unix.Getpagesize(), int(hostarch.PageSize))
	f.forEachMappingSlice(fr, func(bs []byte) {
		if len(bs) == 0 {
			return
		}
		for off := 0; off < len(bs); off += hostPage {
			bs[off] = 0
		}
		// Touch the final byte when fr is not host-page-aligned so the last
		// straddling host page is also committed.
		bs[len(bs)-1] = 0
	})
	return nil
}

// madvZeroDisabled records that the active macOS kernel rejected MADV_ZERO
// with EINVAL or ENOTSUP (pre-macOS 15), avoiding repeated failing syscalls.
var madvZeroDisabled atomic.Bool

// decommitAnonWholeHostPages zeroes resident whole host pages in fr without
// faulting untouched holes, then marks them reusable via MADV_FREE_REUSABLE so
// XNU can reclaim their physical frames and clears their referenced/modified
// mincore bits.
func (f *MemoryFile) decommitAnonWholeHostPages(fr memmap.FileRange) {
	f.forEachMappingSlice(fr, func(bs []byte) {
		if len(bs) == 0 {
			return
		}
		if madvZeroDisabled.Load() {
			zeroResidentHostPages(bs)
		} else if err := unix.Madvise(bs, unix.MADV_ZERO); err != nil {
			if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP) {
				madvZeroDisabled.Store(true)
			} else {
				log.Warningf("Failed to madvise(MADV_ZERO) %v: %v", fr, err)
			}
			zeroResidentHostPages(bs)
		}
		if err := unix.Madvise(bs, unix.MADV_FREE_REUSABLE); err != nil {
			log.Warningf("Failed to madvise(MADV_FREE_REUSABLE) %v: %v", fr, err)
		}
	})
}

// zeroResidentHostPages zeroes only host pages that XNU reports as resident or
// paged out so pre-MADV_ZERO macOS hosts never fault untouched holes into RAM.
func zeroResidentHostPages(bs []byte) {
	hostPage := unix.Getpagesize()
	if hostPage <= 0 {
		clear(bs)
		return
	}
	const stepHostPages = 1024 // 16 MiB at 16 KiB host pages.
	stepBytes := min(len(bs), stepHostPages*hostPage)
	vec := make([]byte, stepBytes>>hostarch.PageShift)
	for off := 0; off < len(bs); off += stepBytes {
		end := min(off+stepBytes, len(bs))
		sub := bs[off:end]
		n := len(sub) >> hostarch.PageShift
		if n == 0 {
			clear(sub)
			continue
		}
		if err := mincore(sub, vec[:n]); err != nil {
			clear(sub)
			continue
		}
		for pgOff := 0; pgOff < len(sub); pgOff += hostPage {
			status := vec[pgOff>>hostarch.PageShift]
			if status&(unix.MINCORE_INCORE|unix.MINCORE_PAGED_OUT) != 0 {
				clear(sub[pgOff:min(pgOff+hostPage, len(sub))])
			}
		}
	}
}

// normalizeResidentBuf converts raw Darwin mincore status bytes on anonymous
// chunks into the 0/1 commitment indicator expected by updateUsageLocked.
func (f *MemoryFile) normalizeResidentBuf(buf []byte) {
	if !f.usesAnonBacking() {
		return
	}
	for i, b := range buf {
		if b&darwinAnonCommitMask != 0 {
			buf[i] = 1
		} else {
			buf[i] = 0
		}
	}
}
