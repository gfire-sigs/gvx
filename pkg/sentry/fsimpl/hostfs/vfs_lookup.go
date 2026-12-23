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
	"errors"
	iofs "io/fs"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// lookupChildLocked finds name in parent. The returned error is a Linux errno.
//
// Consistency contract: a result that this filesystem produced or confirmed
// stays valid for cacheTTL without a host call. A guest mutation of the entry,
// of a hard link to it, or of its parent drops the result at once. A listing
// of the parent drops the missing names and the entries that now name another
// host object. A change by a host process, or through another mount of the
// same host directory, shows up after cacheTTL at the latest.
func (fs *filesystem) lookupChildLocked(parent *dentry, name string) (*dentry, error) {
	d, _, err := fs.lookupChildStatLocked(parent, name, false)
	return d, err
}

// lookupChildStatLocked is lookupChildLocked that also returns the host entry
// when this call read it from the host, or nil when the result came from the
// cache. With cached set, a host lookup may answer from the client attribute
// cache of a network file system and never overwrites live synced attributes.
func (fs *filesystem) lookupChildStatLocked(parent *dentry, name string, cached bool) (*dentry, *entry, error) {
	now := fs.ws.nowNano()
	child := parent.children[name]
	if child != nil {
		if child.inode.metaFresh(now) {
			return child, nil, nil
		}
	} else if parent.inode.negHit(name, now) {
		return nil, nil, linuxerr.ENOENT
	}
	var seq uint64
	if child != nil && !cached {
		seq = child.inode.beginMeta()
	}
	e, err := fs.ws.lookupInStat(parent.relPath, name, cached)
	if err != nil {
		if errors.Is(err, iofs.ErrNotExist) {
			if child != nil {
				fs.dropLocked(child)
			}
			parent.inode.negAdd(name, now)
		}
		return nil, nil, translateLookupError(err)
	}
	until := now + int64(cacheTTL)
	if cached {
		// Do not mark unsynced NFS client-cache attributes fresh so a failed
		// unlink (EISDIR, EPERM, EROFS, EBUSY) never leaks stale metadata to
		// subsequent stat or open calls.
		until = 0
	}
	if child != nil {
		if child.inode.matches(e) {
			if !cached {
				child.inode.commitMeta(e, seq, until)
			}
			return child, &e, nil
		}
		fs.dropLocked(child)
	}
	return fs.attachChildLocked(parent, name, joinRelPath(parent.relPath, name), e, until), &e, nil
}

// refreshLocked revalidates d against the host. It makes no host call while
// the cached metadata of d is valid.
func (fs *filesystem) refreshLocked(d *dentry) error {
	if d.dead {
		return nil
	}
	now := fs.ws.nowNano()
	if d.inode.metaFresh(now) {
		return nil
	}
	seq := d.inode.beginMeta()
	e, err := fs.ws.lookupPath(d.relPath)
	if err != nil {
		if errors.Is(err, iofs.ErrNotExist) && d != fs.root {
			fs.dropLocked(d)
		}
		return translateLookupError(err)
	}
	if !d.inode.matches(e) {
		if d != fs.root {
			fs.dropLocked(d)
		}
		return linuxerr.ENOENT
	}
	d.inode.commitMeta(e, seq, now+int64(cacheTTL))
	return nil
}

// traverseChildLocked is lookupChildLocked for one step of a path walk. A
// cached directory that is not the last component only needs a valid
// identity, mode and owner to be walked through, so a guest change of its
// entries, which leaves its times stale, costs no host call here.
func (fs *filesystem) traverseChildLocked(rp *vfs.ResolvingPath, parent *dentry, name string) (*dentry, error) {
	if !rp.Final() {
		if child := parent.children[name]; child != nil && child.inode.isDir() && child.inode.identityFresh(fs.ws.nowNano()) {
			return child, nil
		}
	}
	return fs.lookupChildLocked(parent, name)
}

// stepLocked resolves rp.Component() below d. The Boolean result reports that
// a symbolic link was followed.
//
// Preconditions: fs.mu is held and !rp.Done().
func (fs *filesystem) stepLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry) (*dentry, bool, error) {
	if !d.inode.isDir() {
		return nil, false, linuxerr.ENOTDIR
	}
	if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		return d, false, nil
	}
	if name == ".." {
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, false, err
		} else if isRoot || d.parent == nil {
			rp.Advance()
			return d, false, nil
		}
		parent := d.parent
		if err := rp.CheckMount(ctx, &parent.vfsd); err != nil {
			return nil, false, err
		}
		rp.Advance()
		return parent, false, nil
	}
	if len(name) > maxFilenameLen {
		return nil, false, linuxerr.ENAMETOOLONG
	}
	child, err := fs.traverseChildLocked(rp, d, name)
	if err != nil {
		return nil, false, err
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		return nil, false, err
	}
	if child.inode.isSymlink() && rp.ShouldFollowSymlink() {
		followed, err := rp.HandleSymlink(child.inode.snapshot().attr.Symlink)
		return d, followed, err
	}
	rp.Advance()
	return child, false, nil
}

// walkParentDirLocked resolves all but the last component of rp to a
// directory. It does not check that the caller may search the result.
//
// Preconditions: fs.mu is held and !rp.Done().
func (fs *filesystem) walkParentDirLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry) (*dentry, error) {
	for !rp.Final() {
		next, _, err := fs.stepLocked(ctx, rp, d)
		if err != nil {
			return nil, err
		}
		d = next
	}
	if !d.inode.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// stepReadLocked resolves rp.Component() below d using only a shared read lock
// on fs.mu when the child is already cached and fresh (or a fresh negative
// cache hit). It returns hit=false when a cache miss or expired TTL requires
// upgrading fs.mu to a write lock.
//
// Preconditions: fs.mu is held for reading and !rp.Done().
func (fs *filesystem) stepReadLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry) (next *dentry, followed bool, hit bool, err error) {
	if !d.inode.isDir() {
		return nil, false, true, linuxerr.ENOTDIR
	}
	if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, true, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		return d, false, true, nil
	}
	if name == ".." {
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, false, true, err
		} else if isRoot || d.parent == nil {
			rp.Advance()
			return d, false, true, nil
		}
		parent := d.parent
		if err := rp.CheckMount(ctx, &parent.vfsd); err != nil {
			return nil, false, true, err
		}
		rp.Advance()
		return parent, false, true, nil
	}
	if len(name) > maxFilenameLen {
		return nil, false, true, linuxerr.ENAMETOOLONG
	}
	now := fs.ws.nowNano()
	child := d.children[name]
	if child == nil {
		if d.inode.negHitReadOnly(name, now) {
			return nil, false, true, linuxerr.ENOENT
		}
		return nil, false, false, nil
	}
	if !child.inode.metaFresh(now) {
		if rp.Final() || !child.inode.isDir() || !child.inode.identityFresh(now) {
			return nil, false, false, nil
		}
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		return nil, false, true, err
	}
	if child.inode.isSymlink() && rp.ShouldFollowSymlink() {
		followed, err := rp.HandleSymlink(child.inode.snapshot().attr.Symlink)
		return d, followed, true, err
	}
	rp.Advance()
	return child, false, true, nil
}

// resolveReadLocked resolves rp using only a shared read lock on fs.mu while
// every traversed dentry is cached and fresh. When a miss occurs, it returns
// (furthestReachedDentry, false, nil) so the caller can pin the directory,
// upgrade to a write lock, and finish via resolveFromLocked.
//
// Preconditions: fs.mu is held for reading.
func (fs *filesystem) resolveReadLocked(ctx context.Context, rp *vfs.ResolvingPath) (*dentry, bool, error) {
	start := rp.Start().Impl().(*dentry)
	d := start
	if d.inode.isSymlink() && rp.Done() && rp.ShouldFollowSymlink() {
		if _, err := rp.HandleSymlink(d.inode.snapshot().attr.Symlink); err != nil {
			return nil, true, err
		}
	} else {
		for !rp.Done() {
			next, _, hit, err := fs.stepReadLocked(ctx, rp, d)
			if !hit {
				return d, false, nil
			}
			if err != nil {
				return nil, true, err
			}
			d = next
		}
		if !d.dead && !d.inode.metaFresh(fs.ws.nowNano()) {
			return d, false, nil
		}
	}
	if rp.MustBeDir() && !d.inode.isDir() {
		return nil, true, linuxerr.ENOTDIR
	}
	return d, true, nil
}

// resolveFromLocked finishes resolving rp starting at cur under an exclusive
// write lock on fs.mu.
//
// Preconditions: fs.mu is held for writing.
func (fs *filesystem) resolveFromLocked(ctx context.Context, rp *vfs.ResolvingPath, cur *dentry) (*dentry, error) {
	d := cur
	if d.inode.isSymlink() && rp.Done() && rp.ShouldFollowSymlink() {
		if _, err := rp.HandleSymlink(d.inode.snapshot().attr.Symlink); err != nil {
			return nil, err
		}
	} else {
		for !rp.Done() {
			next, _, err := fs.stepLocked(ctx, rp, d)
			if err != nil {
				return nil, err
			}
			d = next
		}
		if err := fs.refreshLocked(d); err != nil {
			return nil, err
		}
	}
	if rp.MustBeDir() && !d.inode.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// resolveLocked resolves rp to an existing file.
//
// Preconditions: fs.mu is held for writing.
func (fs *filesystem) resolveLocked(ctx context.Context, rp *vfs.ResolvingPath) (*dentry, error) {
	return fs.resolveFromLocked(ctx, rp, rp.Start().Impl().(*dentry))
}

// resolveForRead resolves rp under a shared fs.mu read lock when warm, falling
// back to an exclusive write lock on a cache miss or expired TTL, and invokes
// fn while holding the lock that resolved d.
func (fs *filesystem) resolveForRead(ctx context.Context, rp *vfs.ResolvingPath, fn func(d *dentry) error) error {
	fs.rlock()
	d, hit, err := fs.resolveReadLocked(ctx, rp)
	if hit {
		if err == nil {
			err = fn(d)
		}
		fs.runlock()
		return err
	}
	d.IncRef()
	fs.runlock()
	defer d.DecRef(ctx)

	fs.lock()
	defer fs.unlock(ctx)
	if d.dead && !rp.Done() {
		return linuxerr.ENOENT
	}
	d, err = fs.resolveFromLocked(ctx, rp, d)
	if err != nil {
		return err
	}
	return fn(d)
}

// AccessAt implements vfs.FilesystemImpl.AccessAt.
func (fs *filesystem) AccessAt(ctx context.Context, rp *vfs.ResolvingPath, creds *auth.Credentials, ats vfs.AccessTypes) error {
	fs.ws.maybeRefreshMeta(false)
	return fs.resolveForRead(ctx, rp, func(d *dentry) error {
		if err := d.inode.checkPermissions(creds, ats); err != nil {
			return err
		}
		if ats.MayWrite() && fs.ws.ReadOnly() {
			return linuxerr.EROFS
		}
		return vfs.CheckMountAccess(rp, ats, d.inode.mode())
	})
}

// GetDentryAt implements vfs.FilesystemImpl.GetDentryAt.
func (fs *filesystem) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	fs.ws.maybeRefreshMeta(false)
	var vfsd *vfs.Dentry
	err := fs.resolveForRead(ctx, rp, func(d *dentry) error {
		if opts.CheckSearchable {
			if !d.inode.isDir() {
				return linuxerr.ENOTDIR
			}
			if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
				return err
			}
		}
		if opts.CheckReadable {
			if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayRead); err != nil {
				return err
			}
		}
		d.IncRef()
		vfsd = &d.vfsd
		return nil
	})
	return vfsd, err
}

// GetParentDentryAt implements vfs.FilesystemImpl.GetParentDentryAt.
func (fs *filesystem) GetParentDentryAt(ctx context.Context, rp *vfs.ResolvingPath) (*vfs.Dentry, error) {
	fs.lock()
	defer fs.unlock(ctx)
	d, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry))
	if err != nil {
		return nil, err
	}
	d.IncRef()
	return &d.vfsd, nil
}

// ReadlinkAt implements vfs.FilesystemImpl.ReadlinkAt.
func (fs *filesystem) ReadlinkAt(ctx context.Context, rp *vfs.ResolvingPath) (string, error) {
	fs.ws.maybeRefreshMeta(false)
	var target string
	err := fs.resolveForRead(ctx, rp, func(d *dentry) error {
		if !d.inode.isSymlink() {
			return linuxerr.EINVAL
		}
		target = d.inode.snapshot().attr.Symlink
		return nil
	})
	return target, err
}

// PrependPath implements vfs.FilesystemImpl.PrependPath.
//
// The VFS lock order puts the locks of PrependPath last, because callers such
// as FileDescription.MappedName hold other locks. So the walk takes
// ancestryMu and not mu. See filesystem.ancestryMu.
func (fs *filesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	fs.ancestryMu.RLock()
	defer fs.ancestryMu.RUnlock()
	mnt := vd.Mount()
	d := vd.Dentry().Impl().(*dentry)
	for {
		if mnt == vfsroot.Mount() && &d.vfsd == vfsroot.Dentry() {
			return vfs.PrependPathAtVFSRootError{}
		}
		if mnt != nil && &d.vfsd == mnt.Root() {
			return nil
		}
		if d.dead {
			return vfs.PrependPathSyntheticError{}
		}
		if d.parent == nil {
			return vfs.PrependPathAtNonMountRootError{}
		}
		b.PrependComponent(d.name)
		d = d.parent
	}
}

// IsDescendant implements vfs.FilesystemImpl.IsDescendant.
//
// The VFS holds its mount lock during the call, for example when it propagates
// a mount, so the walk takes ancestryMu and not mu. See filesystem.ancestryMu.
func (fs *filesystem) IsDescendant(vfsroot, vd vfs.VirtualDentry) bool {
	if vfsroot.Mount() != vd.Mount() {
		return false
	}
	fs.ancestryMu.RLock()
	defer fs.ancestryMu.RUnlock()
	return isAncestorLocked(vfsroot.Dentry().Impl().(*dentry), vd.Dentry().Impl().(*dentry))
}

// WalkAncestors implements vfs.FilesystemImpl.WalkAncestors.
func (fs *filesystem) WalkAncestors(d *vfs.Dentry, visit func(*vfs.Dentry) bool) {
	fs.ancestryMu.RLock()
	defer fs.ancestryMu.RUnlock()
	for cur := d.Impl().(*dentry); cur != nil; cur = cur.parent {
		if !visit(&cur.vfsd) {
			return
		}
	}
}

// CachedChild implements vfs.FilesystemImpl.CachedChild. It performs a lock-safe
// cache lookup without host I/O or metadata revalidation.
func (fs *filesystem) CachedChild(d *vfs.Dentry, name string) *vfs.Dentry {
	if d == nil || name == "" || name == "." || name == ".." {
		return nil
	}
	parent, ok := d.Impl().(*dentry)
	if !ok {
		return nil
	}
	fs.rlock()
	defer fs.runlock()
	if parent.dead || parent.children == nil {
		return nil
	}
	child := parent.children[name]
	if child == nil || child.dead || !child.TryIncRef() {
		return nil
	}
	return &child.vfsd
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	return ""
}

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if !d.fs.hasWatches.Load() {
		return
	}
	if parent, name := d.names(); parent != nil {
		parent.inode.watches.Notify(ctx, name, events, cookie, et, false)
	}
	d.inode.watches.Notify(ctx, "", events, cookie, et, false)
}

// AdmitInotifyWatch is called by inotify_add_watch(2) before a new guest watch
// joins d. It attaches the host watch and returns ENOSPC when the workspace
// already watches as many other objects as the cap allows (see watchlimit.go).
func (d *dentry) AdmitInotifyWatch() error {
	err := d.fs.ws.watchDentry(d)
	if err == nil {
		return nil
	}
	if linuxerr.Equals(linuxerr.ENOSPC, err) {
		return linuxerr.ENOSPC
	}
	d.fs.ws.logWatchRefusal(d, err)
	return nil
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches {
	d.fs.hasWatches.Store(true)
	if err := d.fs.ws.watchDentry(d); err != nil {
		d.fs.ws.logWatchRefusal(d, err)
	}
	return &d.inode.watches
}

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {
	d.fs.ws.unwatchDentry(d)
}

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
func (d *dentry) LandlockSlot() vfs.LandlockSlot {
	return &d.inode.landlock
}

// dropLocked removes d and its cached children from the tree after the host
// object they described changed or vanished.
func (fs *filesystem) dropLocked(d *dentry) {
	for _, c := range d.children {
		fs.dropLocked(c)
	}
	fs.detachLocked(d)
	deferDecRef(fs, fs.vfsfs.VirtualFilesystem().InvalidateDentry(context.Background(), &d.vfsd))
}

// detachLocked removes d from its parent's child map and drops the cache
// reference. Open files and mounts keep the dentry alive.
func (fs *filesystem) detachLocked(d *dentry) {
	if d.dead {
		return
	}
	fs.ancestryMu.Lock()
	d.dead = true
	fs.ancestryMu.Unlock()
	if d.parent != nil && d.parent.children[d.name] == d {
		delete(d.parent.children, d.name)
	}
	d.decRefLocked()
}

// pruneLocked drops dentries that only the cache references.
func (fs *filesystem) pruneLocked(d *dentry) {
	for _, c := range d.children {
		fs.pruneLocked(c)
	}
	if d != fs.root && len(d.children) == 0 && d.refs.Load() == 1 && !d.inode.pinnedLocked() {
		fs.detachLocked(d)
	}
}

func (fs *filesystem) maybePruneLocked() {
	if fs.dentryCount < fs.pruneAt {
		return
	}
	fs.pruneLocked(fs.root)
	if fs.dentryCount > fs.pruneAt/2 {
		fs.pruneAt *= 2
	}
}

// attachChildLocked creates the dentry for entry e below parent. A non-zero
// until marks the metadata of a new inode as valid up to that time and updates
// any existing live hard-link inode with e.
func (fs *filesystem) attachChildLocked(parent *dentry, name, rel string, e entry, until int64) *dentry {
	fs.maybePruneLocked()
	ino := fs.inodeForLocked(e, rel, until != 0)
	fresh := ino.refs == 0
	d := fs.newDentryLocked(parent, name, rel, ino)
	if fresh && until != 0 {
		ino.markValid(until)
	}
	return d
}
