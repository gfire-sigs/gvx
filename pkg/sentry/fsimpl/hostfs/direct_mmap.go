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
	"runtime"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// DirectMmap makes read-only mappings of host files map the host file itself
// instead of the 64 KiB chunk cache, as the gofer and host filesystems do. A
// page fault then maps the whole requested range at once, nothing is copied,
// mapped file pages do not count as sandbox memory, and changes by host
// processes show without an inotify watch. Private mappings qualify, because
// mm translates them read-only and copies pages on write, so this covers
// executables and shared libraries.
//
// A file that gets a writable shared mapping goes back to the chunk cache, so
// write-back, write-back errors and inotify echo suppression stay as they are.
//
// Linux and Android (which runs the Linux code paths) enable it. Other hosts
// keep the chunk cache, because their platforms run guest code from copies of
// memory-file pages.
var DirectMmap = runtime.GOOS == "linux" || runtime.GOOS == "android"

// attachDirectLocked gives c a host mapping file when c becomes active through
// a read-only handle (fresh). When a writable handle replaces it, c drops the
// host mapping file and uses the chunk cache, which is always ready, and sets
// directStale so existing translations are invalidated; see
// invalidateStaleDirectLocked. A failure to get the file keeps the chunk cache.
//
// Preconditions: c.DataMu is locked for writing.
func (c *fileData) attachDirectLocked(h *hostHandle, writable, fresh bool) {
	switch {
	case fresh && !writable && DirectMmap:
		fd, err := h.dupFD()
		if err != nil {
			log.Debugf("hostfs: direct mmap unavailable, using the chunk cache: %v", err)
			return
		}
		c.direct = new(fsutil.MmapCachedFile)
		c.direct.SetFD(fd)
	case writable && c.direct != nil:
		c.direct.MappableRelease()
		c.direct = nil
		c.directStale = true
	}
}

// releaseDirectLocked drops c's host mapping file. Pages still referenced by
// translations keep the host file open until their last reference goes.
//
// Preconditions: c.DataMu is locked for writing.
func (c *fileData) releaseDirectLocked() {
	if c.direct != nil {
		c.direct.MappableRelease()
		c.direct = nil
	}
	c.directStale = false
}

// invalidateStaleDirectLocked invalidates every translation after the host
// mapping file changed. It drops DataMu around the invalidation, because
// mm.Invalidate takes mm.activeMu, which Translate callers hold before DataMu.
//
// +checklocks:c.MapsMu
// +checklocks:c.DataMu
func (c *fileData) invalidateStaleDirectLocked() {
	if !c.directStale {
		return
	}
	c.directStale = false
	c.DataMu.Unlock()
	c.Mappings.InvalidateAll(memmap.InvalidateOpts{})
	c.DataMu.Lock()
}

// Translate implements memmap.Mappable.Translate. It shadows the method of the
// embedded cache and maps the host file when c has a host mapping file.
func (c *fileData) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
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
	pgend, _ := hostarch.PageRoundUp(uint64(c.size))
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
	ts := []memmap.Translation{{
		Source: optional,
		File:   c.direct,
		Offset: optional.Start,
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
