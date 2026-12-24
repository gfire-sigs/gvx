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

//go:build windows

package gvx

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/internal/xsys/unix"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// imageReleaseMinBytes is the smallest amount of image pages that is worth
	// a release.
	imageReleaseMinBytes = 16 << 20
	// imageReleasePause is the shortest time between two releases for each page
	// that the second one removes. A page that comes back costs a guest on WHPX
	// about 14 us, and this pause is 100 times that cost. A guest that uses its
	// image all the time then loses at most 1% of its time.
	imageReleasePause = 1400 * time.Microsecond
	// imageReleasePiece is the length of one VirtualUnlock call. A call for a
	// large range stops the memory allocations of the other threads.
	imageReleasePiece = 4 << 20
	// imagePageShift is the page size of Windows as a power of two.
	imagePageShift = 12
)

// mappedImage is a file system that maps its image file.
type mappedImage interface {
	ImageBytes() ([]byte, error)
}

// startImagePageRelease starts the loop that takes the pages of the image files
// out of the working set. A guest reads most of its image one time, at
// the boot, and Windows keeps the pages in the working set until the host has
// little free memory. The result stops the loop and waits for its end.
func (s *Sandbox) startImagePageRelease(ctx context.Context, k *kernel.Kernel) func() {
	s.mu.Lock()
	interval := s.cfg.Tuning.Duration(tuning.MemoryImageReleaseInterval)
	s.mu.Unlock()
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var last time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
			// A checkpoint saves the reference counts of the file systems, and
			// the release takes references for a short time.
			if !s.ckptMu.TryLock() {
				continue
			}
			released, err := releaseImagePages(k.SupervisorContext(), k.VFS(), time.Since(last))
			s.ckptMu.Unlock() // +checklocksforce: TryLock succeeded
			if err != nil {
				log.Warningf("gvx: stop the release of image pages: %v", err)
				return
			}
			if released {
				last = time.Now()
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}

// imageReleaseDue reports whether a release of resident bytes is worth its
// cost. sinceLast is the time since the last release.
func imageReleaseDue(resident uint64, sinceLast time.Duration) bool {
	return resident >= imageReleaseMinBytes && sinceLast >= time.Duration(resident>>imagePageShift)*imageReleasePause
}

// releaseImagePages takes the pages of every image of the sandbox out of the
// working set when imageReleaseDue allows it. It reports whether it did.
func releaseImagePages(ctx gvcontext.Context, vfsObj *vfs.VirtualFilesystem, sinceLast time.Duration) (bool, error) {
	if !imageReleaseDue(imageReleaseMinBytes, sinceLast) {
		return false, nil // The query below costs about 60 ms for each GiB.
	}
	// An umount closes a volume only when nothing else holds it, so this takes
	// references on the images only.
	filesystems := vfsObj.GetFilesystemsFunc(func(impl vfs.FilesystemImpl) bool {
		_, ok := impl.(mappedImage)
		return ok
	})
	for _, fs := range filesystems {
		defer fs.DecRef(ctx)
	}
	var (
		images   [][]byte
		resident uint64
	)
	for _, fs := range filesystems {
		image, err := fs.Impl().(mappedImage).ImageBytes()
		if err != nil {
			return false, err
		}
		n, err := workingSetBytes(image)
		if err != nil {
			return false, err
		}
		resident += n
		images = append(images, image)
	}
	if !imageReleaseDue(resident, sinceLast) {
		return false, nil
	}
	for _, image := range images {
		if err := leaveWorkingSet(image); err != nil {
			return false, err
		}
	}
	return true, nil
}

// workingSetBytes returns the bytes of the mapping that are in the working set
// of the process. The mapping starts at a page boundary.
func workingSetBytes(mapping []byte) (uint64, error) {
	var (
		valid    [4096]byte
		resident uint64
	)
	for off := 0; off < len(mapping); off += len(valid) << imagePageShift {
		pages := valid[:min(len(valid), (len(mapping)-off+1<<imagePageShift-1)>>imagePageShift)]
		if errno := unix.QueryProcessWorkingSetRange(windows.CurrentProcess(), uintptr(unsafe.Pointer(&mapping[off])), pages); errno != 0 {
			return resident, fmt.Errorf("query the working set of an image: %w", errno)
		}
		for _, v := range pages {
			resident += uint64(v) << imagePageShift
		}
	}
	return resident, nil
}

// leaveWorkingSet removes the mapping from the working set of the process. The
// mapping stays valid. Windows keeps the pages in its file cache as free
// memory, so a later access takes them back without a disk read until another
// program needs the memory.
func leaveWorkingSet(mapping []byte) error {
	for off := 0; off < len(mapping); off += imageReleasePiece {
		// VirtualUnlock removes pages that are not locked from the working set,
		// and it reports ERROR_NOT_LOCKED for them.
		err := windows.VirtualUnlock(uintptr(unsafe.Pointer(&mapping[off])), uintptr(min(imageReleasePiece, len(mapping)-off)))
		if err != nil && err != windows.ERROR_NOT_LOCKED {
			return fmt.Errorf("release the pages of an image: %w", err)
		}
	}
	return nil
}
