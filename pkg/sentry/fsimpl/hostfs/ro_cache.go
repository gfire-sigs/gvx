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

import "sync"

const (
	// roCacheMaxFileBytes is the largest regular file stored in the read-only
	// workspace small-file content cache.
	roCacheMaxFileBytes = 64 << 10

	// roCacheMaxTotalBytes bounds total cached bytes per read-only Workspace.
	roCacheMaxTotalBytes = 32 << 20

	// roCacheEntryOverhead accounts for roCacheEntry struct, hostInfo, and map
	// bucket overhead so 0-byte and tiny files remain bounded by maxBytes.
	roCacheEntryOverhead = 256
)

type roCacheEntry struct {
	key       inodeKey
	size      int64
	mtimeNano int64
	ctimeNano int64
	info      hostInfo
	data      []byte // immutable once inserted

	prev, next *roCacheEntry
}

// roContentCache is a bounded per-Workspace LRU cache of small regular-file
// contents enabled strictly for read-only directory mounts. Entries are keyed by
// inodeKey (hostID plus fid when fidOK) and validated on every lookup against
// fresh host metadata (size, mtime, and ctime), so external host edits or
// reused inode numbers become visible as soon as the inode's cacheTTL expires
// or the host watcher invalidates it.
type roContentCache struct {
	mu         sync.Mutex
	maxBytes   int64
	totalBytes int64
	entries    map[inodeKey]*roCacheEntry
	head, tail *roCacheEntry
}

func newROContentCache(maxBytes int64) *roContentCache {
	return &roContentCache{
		maxBytes: maxBytes,
		entries:  make(map[inodeKey]*roCacheEntry),
	}
}

func (c *roContentCache) get(info hostInfo) ([]byte, hostInfo, bool) {
	if info.id == (hostID{}) {
		return nil, hostInfo{}, false
	}
	key := inodeKeyFor(info)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		return nil, hostInfo{}, false
	}
	if e.size != info.size || e.mtimeNano != info.mtime.UnixNano() || e.ctimeNano != info.ctime.UnixNano() {
		c.removeLocked(e)
		return nil, hostInfo{}, false
	}
	c.moveFrontLocked(e)
	return e.data, e.info, true
}

func roCacheEntrySize(data []byte) int64 {
	return int64(len(data)) + roCacheEntryOverhead
}

func (c *roContentCache) put(info hostInfo, data []byte) {
	entrySize := roCacheEntrySize(data)
	if info.id == (hostID{}) || entrySize > c.maxBytes {
		return
	}
	key := inodeKeyFor(info)
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.entries[key]; old != nil {
		c.removeLocked(old)
	}
	e := &roCacheEntry{
		key:       key,
		size:      info.size,
		mtimeNano: info.mtime.UnixNano(),
		ctimeNano: info.ctime.UnixNano(),
		info:      info,
		data:      data,
	}
	c.pushFrontLocked(e)
	c.entries[key] = e
	c.totalBytes += entrySize
	for c.totalBytes > c.maxBytes && c.tail != nil {
		c.removeLocked(c.tail)
	}
}

func (c *roContentCache) pushFrontLocked(e *roCacheEntry) {
	e.prev = nil
	e.next = c.head
	if c.head != nil {
		c.head.prev = e
	} else {
		c.tail = e
	}
	c.head = e
}

func (c *roContentCache) moveFrontLocked(e *roCacheEntry) {
	if c.head == e {
		return
	}
	c.unlinkLocked(e)
	c.pushFrontLocked(e)
}

func (c *roContentCache) unlinkLocked(e *roCacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		c.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		c.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (c *roContentCache) removeLocked(e *roCacheEntry) {
	c.unlinkLocked(e)
	delete(c.entries, e.key)
	c.totalBytes -= roCacheEntrySize(e.data)
}
