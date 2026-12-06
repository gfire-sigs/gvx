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

package overlay

import (
	"sync"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

// defaultMaxUnusedDentries is the default number of unreferenced dentries that
// a filesystem keeps for later lookups.
//
// WHY: overlay destroyed a dentry when its last reference dropped. Every path
// resolution then looked up each component again in each layer. Keeping a large
// cache avoids repeated layer lookups across container rootfs trees (such as Go
// or Python stdlib scans), and batching eviction amortizes exclusive renameMu
// acquisitions across many DecRef operations.
const (
	defaultMaxUnusedDentries = 32768
	unusedEvictBatch         = 64
)

// dentryCacheEntry links a dentry into a dentryCache.
type dentryCacheEntry struct {
	prev, next *dentry
	cached     bool
}

// dentryCache is a least recently used list of dentries that have no
// references. The most recently used dentry is at the head.
//
// Lock order: mu is a leaf lock ordered after filesystem.renameMu and all
// other overlay locks. No overlay or VFS lock may be acquired while mu is held.
type dentryCache struct {
	mu         sync.Mutex
	head, tail *dentry
	len        int
	// maxLen overrides defaultMaxUnusedDentries when positive (used by tests).
	maxLen int
	// closed is true after the filesystem started its release or PrepareSave
	// drain. A dentry that drops its last reference then is destroyed at once.
	closed bool
}

func (c *dentryCache) limit() int {
	if c.maxLen > 0 {
		return c.maxLen
	}
	return defaultMaxUnusedDentries
}

// pushFrontLocked inserts d at the head. d must not be in c.
//
// +checklocks:c.mu
func (c *dentryCache) pushFrontLocked(d *dentry) {
	e := &d.unusedEntry
	e.prev, e.next, e.cached = nil, c.head, true
	if c.head != nil {
		c.head.unusedEntry.prev = d
	} else {
		c.tail = d
	}
	c.head = d
	c.len++
}

// removeLocked takes d out of c. It does nothing when d is not in c.
//
// +checklocks:c.mu
func (c *dentryCache) removeLocked(d *dentry) {
	e := &d.unusedEntry
	if !e.cached {
		return
	}
	if e.prev != nil {
		e.prev.unusedEntry.next = e.next
	} else {
		c.head = e.next
	}
	if e.next != nil {
		e.next.unusedEntry.prev = e.prev
	} else {
		c.tail = e.prev
	}
	*e = dentryCacheEntry{}
	c.len--
}

// remove takes d out of c under c.mu.
func (c *dentryCache) remove(d *dentry) {
	c.mu.Lock()
	c.removeLocked(d)
	c.mu.Unlock()
}

// tryCacheUnused moves an unreferenced, live, unwatched non-root dentry to the
// head of fs.unused without taking fs.renameMu. It returns true when d is
// cached or already re-referenced/destroyed, and false when the caller must
// acquire fs.renameMu for writing (deleted, watched, root, closing, or over
// cache limit) so watch transitions, destruction, and eviction serialize under
// fs.renameMu.
func (fs *filesystem) tryCacheUnused(d *dentry) bool {
	if d.vfsd.IsDead() || d.watches.Size() > 0 || d.parent.Load() == nil {
		return false
	}

	fs.unused.mu.Lock()
	if d.refs.Load() != 0 {
		// Either a concurrent lookup re-referenced d, or destroyLocked already
		// transitioned d.refs to -1 while holding fs.unused.mu.
		fs.unused.mu.Unlock()
		return true
	}
	if fs.unused.closed {
		fs.unused.mu.Unlock()
		return false
	}
	if !d.unusedEntry.cached && fs.unused.len >= fs.unused.limit() {
		fs.unused.mu.Unlock()
		return false
	}
	fs.unused.removeLocked(d)
	fs.unused.pushFrontLocked(d)
	fs.unused.mu.Unlock()
	return true
}

// cacheOrDestroyLocked keeps d, which has no references, at the head of the
// unused list, and destroys a batch of least recently used dentries when the
// cache exceeds fs.unused.limit(). It destroys d at once when d is deleted,
// when d is the root, or when the filesystem is in release.
//
// Preconditions:
//   - fs.renameMu must be locked for writing.
//   - d.refs == 0.
func (fs *filesystem) cacheOrDestroyLocked(ctx context.Context, d *dentry) {
	if !d.vfsd.IsDead() && d.watches.Size() > 0 {
		fs.unused.remove(d)
		return
	}
	if d.vfsd.IsDead() || d.parent.Load() == nil {
		d.destroyLocked(ctx)
		return
	}

	var stackVictims [unusedEvictBatch]*dentry
	victims := stackVictims[:0]

	fs.unused.mu.Lock()
	if d.refs.Load() != 0 {
		fs.unused.mu.Unlock()
		return
	}
	if fs.unused.closed {
		fs.unused.mu.Unlock()
		d.destroyLocked(ctx)
		return
	}
	fs.unused.removeLocked(d)
	fs.unused.pushFrontLocked(d)
	limit := fs.unused.limit()
	if fs.unused.len > limit {
		batch := min(unusedEvictBatch, max(1, limit/4))
		target := max(fs.unused.len-limit, batch)
		for len(victims) < target && fs.unused.tail != nil && fs.unused.tail != d {
			victim := fs.unused.tail
			fs.unused.removeLocked(victim)
			victims = append(victims, victim)
		}
	}
	fs.unused.mu.Unlock()

	for _, victim := range victims {
		// A lookup can take a reference on a dentry in the list. Such a
		// dentry returns to the list when it loses that reference.
		if victim.refs.Load() == 0 && (victim.vfsd.IsDead() || victim.watches.Size() == 0) {
			victim.destroyLocked(ctx)
		}
	}
}

// evictUnusedDentries destroys every dentry in the unused list and stops
// further caching. The list holds references on the parents of its dentries,
// and through them on the layers, so the filesystem must empty it at release.
func (fs *filesystem) evictUnusedDentries(ctx context.Context) {
	fs.drainUnusedDentries(ctx, true)
}

func (fs *filesystem) drainUnusedDentries(ctx context.Context, closeCache bool) {
	renameIdx := fs.renameLockIndex()
	fs.renameMu.NestedLock(renameIdx)
	defer fs.renameMu.NestedUnlock(renameIdx)

	fs.unused.mu.Lock()
	wasClosed := fs.unused.closed
	fs.unused.closed = true
	for {
		victim := fs.unused.tail
		if victim == nil {
			break
		}
		fs.unused.removeLocked(victim)
		fs.unused.mu.Unlock()
		if victim.refs.Load() == 0 && (closeCache || victim.vfsd.IsDead() || victim.watches.Size() == 0) {
			victim.destroyLocked(ctx)
		}
		fs.unused.mu.Lock()
	}
	if !closeCache {
		fs.unused.closed = wasClosed
	}
	fs.unused.mu.Unlock()
}

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(ctx context.Context, _ vfs.PrepareSaveOptions) error {
	fs.drainUnusedDentries(ctx, false)
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(context.Context) {}

// CompleteRestore implements vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(context.Context, vfs.CompleteRestoreOptions) error {
	return nil
}
