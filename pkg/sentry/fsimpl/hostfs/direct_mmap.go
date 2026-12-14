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

package hostfs

import (
	"io"
	"os"
	"runtime"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// directMmapHostSupported reports whether the active host OS and page size
// support mapping host files directly for read-only mappings.
//
// On 4 KiB Linux hosts (excluding Android, where SELinux W^X rejects PROT_EXEC
// on app data files), read-only and private mappings map the host file through
// fsutil.MmapPreciseFile instead of the 64 KiB chunk cache. A page fault then
// maps the whole requested range at once, copies nothing, and keeps mapped file
// pages outside sandbox memory limits. In-place host overwrites appear without
// an inotify watch, while host size growth refreshes on a fault past EOF.
//
// A writable shared mapping switches the file back to the chunk cache so
// write-back, write-back errors, and inotify echo suppression keep their
// behavior. Mounts with MS_NOEXEC, non-Linux hosts, and 16 KiB hosts keep the
// chunk cache.
func directMmapHostSupported() bool {
	return runtime.GOOS == "linux" &&
		os.Getpagesize() == int(hostarch.PageSize)
}

// maxDirectTranslate caps optional readahead in Translate so a fault on a
// large sparse file does not map gigabytes at once.
const maxDirectTranslate = 4 << 20

func (c *fileData) hasDirect() bool {
	c.DataMu.Lock()
	defer c.DataMu.Unlock()
	return c.direct != nil
}

func fileSizePageEnd(size int64) (uint64, bool) {
	if size <= 0 {
		return 0, true
	}
	return hostarch.PageRoundUp(uint64(size))
}

func boundDirectRange(required, optional memmap.MappableRange, maxBytes uint64) memmap.MappableRange {
	if required.Length() >= maxBytes {
		return required
	}
	if optional.Length() <= maxBytes {
		return optional
	}
	optional.Start = required.Start
	if optional.Length() <= maxBytes {
		return optional
	}
	optional.End = optional.Start + maxBytes
	return optional
}

// attachDirectLocked attaches a host mapping file when c becomes active
// through a read-only handle (fresh). When a writable handle replaces it, c
// moves the host mapping file to staleDirect and uses the chunk cache.
// Callers invalidate translations before calling MappableRelease via
// takeStaleDirectLocked and releaseStaleDirect. A dup failure keeps chunks.
//
// Preconditions: c.DataMu is locked for writing.
func (c *fileData) attachDirectLocked(h *hostHandle, writable, fresh bool) {
	switch {
	case fresh && !writable && h.flags == os.O_RDONLY && c.ino.fs.ws.DirectMmap():
		fd, err := h.dupFD()
		if err != nil {
			log.Debugf("hostfs: direct mmap unavailable, using the chunk cache: %v", err)
			return
		}
		c.direct = new(fsutil.MmapPreciseFile)
		c.direct.SetFD(fd)
	case writable && c.direct != nil:
		c.staleDirect = append(c.staleDirect, c.direct)
		c.direct = nil
	}
}

// releaseDirectLocked drops c's host mapping file and any pending stale files.
// Pages still referenced by translations keep the host file open until their
// last reference drops.
//
// Preconditions: c.DataMu is locked for writing.
func (c *fileData) releaseDirectLocked() {
	if c.direct != nil {
		c.direct.MappableRelease()
		c.direct = nil
	}
	for _, f := range c.staleDirect {
		f.MappableRelease()
	}
	c.staleDirect = nil
}

// takeStaleDirectLocked detaches and returns any displaced host mapping files.
//
// Preconditions: c.DataMu is locked for writing.
func (c *fileData) takeStaleDirectLocked() []*fsutil.MmapPreciseFile {
	if len(c.staleDirect) == 0 {
		return nil
	}
	stale := c.staleDirect
	c.staleDirect = nil
	return stale
}

// releaseStaleDirect invalidates existing translations and then releases every
// displaced host mapping file. Callers must hold c.MapsMu without c.DataMu
// because mm.Invalidate acquires mm.activeMu, which Translate holds before
// DataMu.
//
// +checklocks:c.MapsMu
func (c *fileData) releaseStaleDirect(stale []*fsutil.MmapPreciseFile) {
	if len(stale) == 0 {
		return
	}
	c.Mappings.InvalidateAll(memmap.InvalidateOpts{})
	for _, f := range stale {
		f.MappableRelease()
	}
}

// Translate implements memmap.Mappable.Translate. It shadows the method of the
// embedded cache and maps the host file when c has a host mapping file.
func (c *fileData) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if !required.WellFormed() || required.Length() == 0 {
		return nil, &memmap.BusError{Err: linuxerr.EINVAL}
	}
	c.DataMu.Lock()
	if c.direct == nil {
		c.DataMu.Unlock()
		return c.Cache.Translate(ctx, required, optional, at)
	}
	defer c.DataMu.Unlock()
	if err := c.CanTranslateLocked(at.Write); err != nil {
		return nil, &memmap.BusError{Err: err}
	}
	if at.Write {
		return nil, &memmap.BusError{Err: linuxerr.EACCES}
	}
	pgend, ok := fileSizePageEnd(c.size)
	if !ok {
		return nil, &memmap.BusError{Err: linuxerr.EFBIG}
	}
	if required.End > pgend || optional.End > pgend {
		// Refresh cached size on demand so host-side appends do not produce a
		// spurious SIGBUS when no inotify watch is active.
		if info, err := c.mh.fstat(c.ino.fs.ws.host); err == nil {
			c.size = max(info.size, 0)
			pgend, ok = fileSizePageEnd(c.size)
			if !ok {
				return nil, &memmap.BusError{Err: linuxerr.EFBIG}
			}
		} else if required.End > pgend {
			return nil, &memmap.BusError{Err: translateHostError(err)}
		}
	}
	var beyondEOF bool
	if required.End > pgend {
		if required.Start >= pgend {
			return nil, &memmap.BusError{Err: io.EOF}
		}
		beyondEOF = true
		required.End = pgend
	}
	if optional.End > pgend {
		optional.End = pgend
	}
	mr := boundDirectRange(required, optional, maxDirectTranslate)
	ts := []memmap.Translation{{
		Source: mr,
		File:   c.direct,
		Offset: mr.Start,
		Perms:  hostarch.ReadExecute,
	}}
	if beyondEOF {
		return ts, &memmap.BusError{Err: io.EOF}
	}
	return ts, nil
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable. A host
// mapping file is not saved, so its translations are dropped first.
func (c *fileData) InvalidateUnsavable(ctx context.Context) error {
	err := c.Cache.InvalidateUnsavable(ctx)
	c.MapsMu.Lock()
	defer c.MapsMu.Unlock()
	c.DataMu.Lock()
	direct := c.direct != nil
	c.DataMu.Unlock()
	if direct {
		c.Mappings.InvalidateAll(memmap.InvalidateOpts{})
	}
	return err
}
