// Copyright 2019 The gVisor Authors.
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

package kernfs

// This file implements vfs.FilesystemImpl for kernfs.

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// stepExistingLocked resolves rp.Component() in parent directory vfsd.
//
// stepExistingLocked is loosely analogous to fs/namei.c:walk_component().
//
// Preconditions:
//   - Filesystem.mu must be locked for at least reading.
//   - !rp.Done().
//
// Postcondition: Caller must call fs.processDeferredDecRefs*.
func (fs *Filesystem) stepExistingLocked(ctx context.Context, rp *vfs.ResolvingPath, d *Dentry) (*Dentry, bool, error) {
	if !d.isDir() {
		return nil, false, linuxerr.ENOTDIR
	}
	// Directory searchable?
	if err := d.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, err
	}
	name := rp.Component()
	// Revalidation must be skipped if name is "." or ".."; d or its parent
	// respectively can't be expected to transition from invalidated back to
	// valid, so detecting invalidation and retrying would loop forever. This
	// is consistent with Linux: fs/namei.c:walk_component() => lookup_fast()
	// calls d_revalidate(), but walk_component() => handle_dots() does not.
	if name == "." {
		rp.Advance()
		return d, false, nil
	}
	if name == ".." {
		parent := d.parent.Load()
		if isRoot, err := rp.CheckRoot(ctx, d.VFSDentry()); err != nil {
			return nil, false, err
		} else if isRoot || parent == nil {
			rp.Advance()
			return d, false, nil
		}
		if err := rp.CheckMount(ctx, parent.VFSDentry()); err != nil {
			return nil, false, err
		}
		rp.Advance()
		return parent, false, nil
	}
	if len(name) > linux.NAME_MAX && !fs.NoNegativeDentries {
		return nil, false, linuxerr.ENAMETOOLONG
	}
	next, err := fs.revalidateChildLocked(ctx, rp.VirtualFilesystem(), d, name)
	if err != nil {
		return nil, false, err
	}
	if err := rp.CheckMount(ctx, next.VFSDentry()); err != nil {
		return nil, false, err
	}
	// Resolve any symlink at current path component.
	if rp.ShouldFollowSymlink() && next.isSymlink() {
		targetVD, targetPathname, err := next.inode.Getlink(ctx, rp.Mount())
		if err != nil {
			return nil, false, err
		}
		if targetVD.Ok() {
			followedTarget, err := rp.HandleJump(targetVD)
			fs.deferDecRefVD(ctx, targetVD)
			return d, followedTarget, err
		}
		followedSymlink, err := rp.HandleSymlink(targetPathname)
		return d, followedSymlink, err
	}
	rp.Advance()
	return next, false, nil
}

// revalidateChildLocked is called to look up the child of parent named name,
// while verifying that any cached lookups are still correct.
//
// Preconditions:
//   - Filesystem.mu must be locked for at least reading.
//   - parent.isDir().
//   - name is not "." or "..".
//
// Postconditions: Caller must call fs.processDeferredDecRefs*.
func (fs *Filesystem) revalidateChildLocked(ctx context.Context, vfsObj *vfs.VirtualFilesystem, parent *Dentry, name string) (*Dentry, error) {
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock() // may be temporarily unlocked and re-locked below
	child := parent.children[name]
	for child != nil {
		// Cached dentry exists, revalidate.
		if child.inode.Valid(ctx, parent, name) {
			break
		}
		delete(parent.children, name)
		parent.dirMu.Unlock()
		fs.invalidateRemovedChildLocked(ctx, vfsObj, child)
		parent.dirMu.Lock()
		// Check for concurrent insertion of a new cached dentry.
		child = parent.children[name]
	}
	if child == nil {
		// Dentry isn't cached; it either doesn't exist or failed revalidation.
		// Attempt to resolve it via Lookup.
		childInode, err := parent.inode.Lookup(ctx, name)
		if err != nil {
			return nil, err
		}
		var newChild Dentry
		newChild.Init(fs, childInode) // childInode's ref is transferred to newChild.
		parent.insertChildLocked(name, &newChild)
		child = &newChild

		// Drop the ref on newChild. This will cause the dentry to get pruned
		// from the dentry tree by the end of current filesystem operation
		// (before returning to the VFS layer) if another ref is not picked on
		// this dentry.
		if !childInode.Keep() {
			fs.deferDecRef(&newChild)
		}
	}
	return child, nil
}

// Preconditions:
//   - Filesystem.mu must be locked for at least reading.
//   - d has been removed from its parent.children.
//
// Postconditions: Caller must call fs.processDeferredDecRefs*.
func (fs *Filesystem) invalidateRemovedChildLocked(ctx context.Context, vfsObj *vfs.VirtualFilesystem, d *Dentry) {
	toInvalidate := []*Dentry{d}
	for len(toInvalidate) != 0 {
		d := toInvalidate[len(toInvalidate)-1]
		toInvalidate = toInvalidate[:len(toInvalidate)-1]

		if d.cached {
			// The dentry is removed from the cache when its
			// reference counter drops to 0. It can't be removed
			// from the cache here, because fs.mu isn't locked for
			// write.
			d.IncRef()
			fs.deferDecRef(d)
		}
		if d.inode.Keep() {
			fs.deferDecRef(d)
		}
		rcs := vfsObj.InvalidateDentry(ctx, d.VFSDentry())
		for _, rc := range rcs {
			fs.deferDecRef(rc)
		}

		if d.isDir() {
			d.dirMu.Lock()
			for name, child := range d.children {
				toInvalidate = append(toInvalidate, child)
				delete(d.children, name)
			}
			d.dirMu.Unlock()
		}
	}
}

// walkExistingLocked resolves rp to an existing file.
//
// walkExistingLocked is loosely analogous to Linux's
// fs/namei.c:path_lookupat().
//
// Preconditions: Filesystem.mu must be locked for at least reading.
//
// Postconditions: Caller must call fs.processDeferredDecRefs*.
func (fs *Filesystem) walkExistingLocked(ctx context.Context, rp *vfs.ResolvingPath) (*Dentry, error) {
	d := rp.Start().Impl().(*Dentry)
	for !rp.Done() {
		var err error
		d, _, err = fs.stepExistingLocked(ctx, rp, d)
		if err != nil {
			return nil, err
		}
	}
	if rp.MustBeDir() && !d.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// walkParentDirLocked resolves all but the last path component of rp to an
// existing directory. It does not check that the returned directory is
// searchable by the provider of rp.
//
// walkParentDirLocked is loosely analogous to Linux's
// fs/namei.c:path_parentat().
//
// Preconditions:
//   - Filesystem.mu must be locked for at least reading.
//   - !rp.Done().
//
// Postconditions: Caller must call fs.processDeferredDecRefs*.
func (fs *Filesystem) walkParentDirLocked(ctx context.Context, rp *vfs.ResolvingPath, d *Dentry) (*Dentry, error) {
	for !rp.Final() {
		var err error
		d, _, err = fs.stepExistingLocked(ctx, rp, d)
		if err != nil {
			return nil, err
		}
	}
	if !d.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// A syntheticMountpointWriter checks whether a runtime mountpoint can be
// created under an inode without changing the underlying directory.
type syntheticMountpointWriter interface {
	CheckSyntheticMountpointWrite(context.Context, *auth.Credentials) error
}

// checkCreateOrFindExistingLocked checks whether a file named name may be
// created in parent, or returns the existing child dentry if name already
// exists. forSyntheticMountpoint permits creating a mountpoint even if the
// filesystem does not create negative dentries or the directory is immutable.
// It does not check write permission on parent; callers that create a file must
// check write permission before creating it.
//
// When name does not exist and may be created, it returns (nil, nil).
// When name exists, it returns (child, nil). Otherwise it returns (nil, err).
//
// The helper may temporarily release and reacquire parent.dirMu.
//
// Preconditions:
//   - Filesystem.mu must be locked for writing.
//   - parent.isDir().
//
// Postcondition: Caller must call fs.processDeferredDecRefs*.
//
// +checklocks:parent.dirMu
func checkCreateOrFindExistingLocked(ctx context.Context, creds *auth.Credentials, name string, parent *Dentry, forSyntheticMountpoint bool) (*Dentry, error) {
	// Check search permission on parent before checking whether name exists.
	if err := parent.inode.CheckPermissions(ctx, creds, vfs.MayExec); err != nil {
		return nil, err
	}
	if name == "." || name == ".." {
		return nil, linuxerr.EEXIST
	}
	if parent.fs.NoNegativeDentries && !forSyntheticMountpoint {
		// revalidateChildLocked takes dirMu. The caller holds fs.mu for writing,
		// so parent.children cannot change while dirMu is released.
		parent.dirMu.Unlock()
		defer parent.dirMu.Lock()
		child, err := parent.fs.revalidateChildLocked(ctx, parent.fs.vfsfs.VirtualFilesystem(), parent, name)
		if err != nil {
			return nil, err
		}
		return child, nil
	}
	if len(name) > linux.NAME_MAX {
		return nil, linuxerr.ENAMETOOLONG
	}
	if parent.fs.LookupBeforeCreate && !forSyntheticMountpoint {
		// The name may exist without a cached dentry, so ask the
		// filesystem.
		parent.dirMu.Unlock()
		child, err := parent.fs.revalidateChildLocked(ctx, parent.fs.vfsfs.VirtualFilesystem(), parent, name)
		parent.dirMu.Lock()
		if err == nil {
			return child, nil
		}
		if !linuxerr.Equals(linuxerr.ENOENT, err) {
			return nil, err
		}
	} else if child := parent.children[name]; child != nil {
		return child, nil
	}
	if parent.VFSDentry().IsDead() {
		return nil, linuxerr.ENOENT
	}
	return nil, nil
}

// checkCreateLocked checks that a file named name may be created in parent.
// forSyntheticMountpoint permits creating a mountpoint even if the filesystem
// does not create negative dentries or the directory is immutable. The caller
// still needs write permission on the directory.
//
// The helper may temporarily release and reacquire parent.dirMu.
//
// Preconditions:
//   - Filesystem.mu must be locked for writing.
//   - parent.isDir().
//
// Postcondition: Caller must call fs.processDeferredDecRefs*.
//
// +checklocks:parent.dirMu
func checkCreateLocked(ctx context.Context, creds *auth.Credentials, name string, parent *Dentry, forSyntheticMountpoint bool) error {
	existing, err := checkCreateOrFindExistingLocked(ctx, creds, name, parent, forSyntheticMountpoint)
	if err != nil {
		return err
	}
	if existing != nil {
		return linuxerr.EEXIST
	}
	if forSyntheticMountpoint {
		if inode, ok := parent.inode.(syntheticMountpointWriter); ok {
			return inode.CheckSyntheticMountpointWrite(ctx, creds)
		}
	}
	return parent.inode.CheckPermissions(ctx, creds, vfs.MayWrite)
}

// checkDeleteLocked checks that the file represented by d may be deleted. It
// makes the checks of checkDeletableLocked, then calls checkLandlock(parent),
// which makes the Landlock check of the removal, and then makes the checks of
// checkDeletePermissionsLocked.
//
// Preconditions: Filesystem.mu must be locked for at least reading.
func checkDeleteLocked(ctx context.Context, rp *vfs.ResolvingPath, d *Dentry, checkLandlock func(parent *Dentry) error) error {
	if err := checkDeletableLocked(d); err != nil {
		return err
	}
	if err := checkLandlock(d.parent.Load()); err != nil {
		return err
	}
	return checkDeletePermissionsLocked(ctx, rp.Credentials(), d)
}

// checkDeletableLocked checks that the file represented by d can be removed
// from its parent directory, without regard to permissions. For example, it
// returns EBUSY if d is the root of its filesystem.
//
// Preconditions: Filesystem.mu must be locked for at least reading.
func checkDeletableLocked(d *Dentry) error {
	parent := d.parent.Load()
	if parent == nil {
		return linuxerr.EBUSY
	}
	if parent.vfsd.IsDead() {
		return linuxerr.ENOENT
	}
	if d.vfsd.IsDead() {
		// This implies a duplicate unlink on an orphaned dentry, where the path
		// resolution was successful. This is possible when the orphan is
		// replaced by a new node of the same name (so the path resolution
		// succeeds), and the orphan is unlinked again through a dirfd using
		// unlinkat(2) (so the unlink refers to the orphan and not the new
		// node). See Linux, fs/namei.c:do_rmdir().
		return linuxerr.EINVAL
	}
	return nil
}

// checkDeletePermissionsLocked checks that creds may remove the file
// represented by d from its parent directory: creds needs write and search
// permission on the parent, and, if the parent is sticky, must own the parent
// or d. For example, it returns EPERM if another user's file is removed from
// /tmp.
//
// Preconditions:
//   - Filesystem.mu must be locked for at least reading.
//   - checkDeletableLocked(d) has succeeded.
func checkDeletePermissionsLocked(ctx context.Context, creds *auth.Credentials, d *Dentry) error {
	parent := d.parent.Load()
	if err := parent.inode.CheckPermissions(ctx, creds, vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	return vfs.CheckDeleteSticky(
		creds,
		linux.FileMode(parent.inode.Mode()),
		auth.KUID(parent.inode.UID()),
		auth.KUID(d.inode.UID()),
		auth.KGID(d.inode.GID()),
	)
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *Filesystem) Release(ctx context.Context) {
	root := fs.root
	if root == nil {
		return
	}
	fs.mu.Lock()
	root.releaseKeptDentriesLocked(ctx)
	fs.evictAllCachedDentriesLocked(ctx)
	fs.mu.Unlock()
	// Drop ref acquired in Dentry.InitRoot().
	root.DecRef(ctx)
}

// EvictCachedDentries evicts all dentries that are only kept alive by the
// dentry cache, except for dentries with inotify watches.
func (fs *Filesystem) EvictCachedDentries(ctx context.Context) {
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	// Inotify watches don't hold a reference on their target, so a watched
	// dentry can be cached with no references. Evicting it may destroy its
	// inode along with its watches, so set it aside and cache it again below.
	var watched dentryList
	for fs.cachedDentriesLen != 0 {
		d := fs.cachedDentries.Back()
		if d.refs.Load() == 0 && !d.VFSDentry().IsDead() && d.inode.Watches().Size() > 0 {
			fs.cachedDentries.Remove(d)
			fs.cachedDentriesLen--
			d.cached = false
			watched.PushBack(d)
			continue
		}
		d.evictLocked(ctx)
	}
	// Cache watched dentries as most recently used, so that they are the last
	// to be evicted if the cache overflows.
	for !watched.Empty() {
		d := watched.Front()
		watched.Remove(d)
		fs.cachedDentries.PushFront(d)
		fs.cachedDentriesLen++
		d.cached = true
	}
}

// Preconditions:
//   - fs.mu must be locked for writing.
func (fs *Filesystem) evictAllCachedDentriesLocked(ctx context.Context) {
	// Evicting a dentry can add its parent to the cache, so loop until the
	// cache is empty.
	for fs.cachedDentriesLen != 0 {
		fs.evictCachedDentryLocked(ctx)
	}
}

// releaseKeptDentriesLocked recursively drops all dentry references created by
// Lookup when Dentry.inode.Keep() is true.
//
// Precondition: Filesystem.mu is held.
func (d *Dentry) releaseKeptDentriesLocked(ctx context.Context) {
	if d.inode.Keep() && d != d.fs.root {
		d.decRefLocked(ctx)
	}

	if d.isDir() {
		var children []*Dentry
		d.dirMu.Lock()
		for _, child := range d.children {
			children = append(children, child)
		}
		d.dirMu.Unlock()
		for _, child := range children {
			child.releaseKeptDentriesLocked(ctx)
		}
	}
}

// DrainDentryCache implements vfs.FilesystemImpl.DrainDentryCache.
func (fs *Filesystem) DrainDentryCache(ctx context.Context) error {
	return linuxerr.EOPNOTSUPP
}

// Sync implements vfs.FilesystemImpl.Sync.
func (fs *Filesystem) Sync(ctx context.Context) error {
	// All filesystem state is in-memory.
	return nil
}

// AccessAt implements vfs.Filesystem.Impl.AccessAt.
func (fs *Filesystem) AccessAt(ctx context.Context, rp *vfs.ResolvingPath, creds *auth.Credentials, ats vfs.AccessTypes) error {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()

	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return err
	}
	if err := d.inode.CheckPermissions(ctx, creds, ats); err != nil {
		return err
	}
	return vfs.CheckMountAccess(rp, ats, d.inode.Mode())
}

// GetDentryAt implements vfs.FilesystemImpl.GetDentryAt.
func (fs *Filesystem) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return nil, err
	}

	if opts.CheckSearchable {
		if !d.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		if err := d.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
			return nil, err
		}
	}
	if opts.CheckReadable {
		if err := d.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayRead); err != nil {
			return nil, err
		}
	}
	vfsd := d.VFSDentry()
	vfsd.IncRef() // Ownership transferred to caller.
	return vfsd, nil
}

// GetParentDentryAt implements vfs.FilesystemImpl.GetParentDentryAt.
func (fs *Filesystem) GetParentDentryAt(ctx context.Context, rp *vfs.ResolvingPath) (*vfs.Dentry, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return nil, err
	}
	d.IncRef() // Ownership transferred to caller.
	return d.VFSDentry(), nil
}

// LinkAt implements vfs.FilesystemImpl.LinkAt.
func (fs *Filesystem) LinkAt(ctx context.Context, rp *vfs.ResolvingPath, vd vfs.VirtualDentry) error {
	if rp.Done() {
		return linuxerr.EEXIST
	}
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}

	if fs.NoNegativeDentries {
		// Linux looks up the destination before checking the mounts or source
		// inode. Here no lookup can leave a negative dentry.
		parent.dirMu.Lock()
		defer parent.dirMu.Unlock()
		return checkCreateLocked(ctx, rp.Credentials(), rp.Component(), parent, false)
	}
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()
	pc := rp.Component()
	// Write permission on parent is checked after the Landlock check, as on
	// Linux.
	existing, err := checkCreateOrFindExistingLocked(ctx, rp.Credentials(), pc, parent, false /* forSyntheticMountpoint */)
	if err != nil {
		return err
	}
	if existing != nil {
		return linuxerr.EEXIST
	}
	if rp.MustBeDir() {
		return linuxerr.ENOENT
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	if rp.Mount() != vd.Mount() {
		return linuxerr.EXDEV
	}
	d := vd.Dentry().Impl().(*Dentry)
	inode := d.Inode()
	if err := vfs.MayLink(rp.Credentials(), inode.Mode(), nil, inode.UID(), inode.GID()); err != nil {
		return err
	}
	if err := rp.CheckLandlockLink(ctx, parent.VFSDentry(), d.VFSDentry(), landlockFileType(inode)); err != nil {
		return err
	}
	if err := parent.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
		return err
	}
	if inode.Mode().IsDir() {
		return linuxerr.EPERM
	}

	childI, err := parent.inode.NewLink(ctx, pc, inode)
	if err != nil {
		return err
	}
	parent.inode.Watches().Notify(ctx, pc, linux.IN_CREATE, 0, vfs.InodeEvent, false /* unlinked */)
	inode.Watches().Notify(ctx, "", linux.IN_ATTRIB, 0, vfs.InodeEvent, false /* unlinked */)
	var child Dentry
	child.Init(fs, childI)
	parent.insertChildLocked(pc, &child)
	return nil
}

// MkdirAt implements vfs.FilesystemImpl.MkdirAt.
func (fs *Filesystem) MkdirAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MkdirOptions) error {
	if rp.Done() {
		return linuxerr.EEXIST
	}
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}

	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()
	pc := rp.Component()
	if err := checkCreateLocked(ctx, rp.Credentials(), pc, parent, opts.ForSyntheticMountpoint); err != nil {
		return err
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	if err := rp.CheckLandlockCreate(ctx, parent.VFSDentry(), linux.ModeDirectory); err != nil {
		return err
	}
	childI, err := parent.inode.NewDir(ctx, pc, opts)
	if err != nil {
		if !opts.ForSyntheticMountpoint || linuxerr.Equals(linuxerr.EEXIST, err) {
			return err
		}
		childI = newSyntheticDirectory(ctx, rp.Credentials(), opts.Mode)
	}
	var child Dentry
	child.Init(fs, childI)
	parent.inode.Watches().Notify(ctx, pc, linux.IN_CREATE|linux.IN_ISDIR, 0, vfs.InodeEvent, false /* unlinked */)
	parent.insertChildLocked(pc, &child)
	return nil
}

// MknodAt implements vfs.FilesystemImpl.MknodAt.
func (fs *Filesystem) MknodAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MknodOptions) error {
	if rp.Done() {
		return linuxerr.EEXIST
	}
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}

	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()
	pc := rp.Component()
	if err := checkCreateLocked(ctx, rp.Credentials(), pc, parent, false); err != nil {
		return err
	}
	if rp.MustBeDir() {
		return linuxerr.ENOENT
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	if err := rp.CheckLandlockMknod(ctx, parent.VFSDentry(), &opts); err != nil {
		return err
	}
	newI, err := parent.inode.NewNode(ctx, pc, opts)
	if err != nil {
		return err
	}
	parent.inode.Watches().Notify(ctx, pc, linux.IN_CREATE, 0, vfs.InodeEvent, false /* unlinked */)
	var newD Dentry
	newD.Init(fs, newI)
	parent.insertChildLocked(pc, &newD)
	return nil
}

func (d *Dentry) mayOpen(ctx context.Context, creds *auth.Credentials, opts vfs.OpenOptions) error {
	ats := vfs.AccessTypesForOpenFlags(&opts)
	// Linux rejects a writable open of a directory before checking inode
	// permissions. O_TMPFILE creates a file inside the directory instead.
	if d.isDir() && opts.Flags&linux.O_TMPFILE == 0 && (opts.Flags&linux.O_CREAT != 0 || ats.MayWrite()) {
		return linuxerr.EISDIR
	}
	if err := d.inode.CheckPermissions(ctx, creds, ats); err != nil {
		return err
	}
	// A non-regular inode's open handler may block or acquire a controlling
	// terminal. Let symlinks produce ELOOP, as in Linux's may_open().
	if opts.FileExec && !d.isRegular() && !d.isSymlink() {
		return linuxerr.EACCES
	}
	return nil
}

// OpenAt implements vfs.FilesystemImpl.OpenAt.
func (fs *Filesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	trunc := opts.Flags&linux.O_TRUNC != 0
	mnt := rp.Mount()

	// Do not create new file.
	if opts.Flags&linux.O_CREAT == 0 {
		fs.mu.RLock()
		defer fs.processDeferredDecRefs(ctx)
		d, err := fs.walkExistingLocked(ctx, rp)
		if err != nil {
			fs.mu.RUnlock()
			return nil, err
		}
		if err := d.mayOpen(ctx, rp.Credentials(), opts); err != nil {
			fs.mu.RUnlock()
			return nil, err
		}
		if err := rp.CheckOpenExistingFile(ctx, d.VFSDentry(), d.inode.Mode(), false /* copiesUpForWrite */, &opts); err != nil {
			fs.mu.RUnlock()
			return nil, err
		}
		if trunc && d.isRegular() {
			if err := mnt.CheckBeginWrite(); err != nil {
				fs.mu.RUnlock()
				return nil, err
			}
			defer mnt.EndWrite()
		}
		// Open may block so we need to unlock fs.mu. IncRef d to prevent
		// its destruction while fs.mu is unlocked.
		d.IncRef()
		fs.mu.RUnlock()
		fd, err := d.inode.Open(ctx, rp, d, opts)
		d.DecRef(ctx)
		return fd, err
	}

	// May create new file.
	mustCreate := opts.Flags&linux.O_EXCL != 0
	start := rp.Start().Impl().(*Dentry)
	fs.mu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			fs.mu.Unlock()
			unlocked = true
		}
	}
	// Process all to-be-decref'd dentries at the end at once.
	// Since we defer unlock() AFTER this, fs.mu is guaranteed to be unlocked
	// when this is executed.
	defer fs.processDeferredDecRefs(ctx)
	defer unlock()
	if rp.Done() {
		if rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		if err := start.mayOpen(ctx, rp.Credentials(), opts); err != nil {
			return nil, err
		}
		if err := rp.CheckOpenExistingFile(ctx, start.VFSDentry(), start.inode.Mode(), false /* copiesUpForWrite */, &opts); err != nil {
			return nil, err
		}
		if trunc && start.isRegular() {
			if err := mnt.CheckBeginWrite(); err != nil {
				return nil, err
			}
			defer mnt.EndWrite()
		}
		// Open may block so we need to unlock fs.mu. IncRef d to prevent
		// its destruction while fs.mu is unlocked.
		start.IncRef()
		unlock()
		fd, err := start.inode.Open(ctx, rp, start, opts)
		start.DecRef(ctx)
		return fd, err
	}
afterTrailingSymlink:
	parent, err := fs.walkParentDirLocked(ctx, rp, start)
	if err != nil {
		return nil, err
	}
	// Check for search permission in the parent directory.
	if err := parent.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
		return nil, err
	}
	// Reject attempts to open directories with O_CREAT.
	if rp.MustBeDir() {
		return nil, linuxerr.EISDIR
	}
	pc := rp.Component()
	if pc == "." || pc == ".." {
		return nil, linuxerr.EISDIR
	}
	if len(pc) > linux.NAME_MAX && !fs.NoNegativeDentries {
		return nil, linuxerr.ENAMETOOLONG
	}
	if parent.VFSDentry().IsDead() {
		return nil, linuxerr.ENOENT
	}
	// Determine whether or not we need to create a file.
	child, followedSymlink, err := fs.stepExistingLocked(ctx, rp, parent)
	if followedSymlink {
		if mustCreate {
			// EEXIST must be returned if an existing symlink is opened with O_EXCL.
			return nil, linuxerr.EEXIST
		}
		if err != nil {
			// If followedSymlink && err != nil, then this symlink resolution error
			// must be handled by the VFS layer.
			return nil, err
		}
		start = parent
		goto afterTrailingSymlink
	}
	if linuxerr.Equals(linuxerr.ENOENT, err) && !fs.NoNegativeDentries {
		// Already checked for searchability above; now check for writability.
		if err := parent.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
			return nil, err
		}
		if err := mnt.CheckBeginWrite(); err != nil {
			return nil, err
		}
		if err := rp.CheckLandlockCreateOpen(ctx, parent.VFSDentry(), &opts); err != nil {
			mnt.EndWrite()
			return nil, err
		}
		// Under a Landlock domain, on a mount that Landlock checks (not an
		// internal mount), create the child only if it does not exist yet,
		// and without O_TRUNC: a file of the same name can appear after the
		// lookup above (for example, on a FUSE server), and it needs the
		// checks of an existing file, not those of a new file.
		createOpts := opts
		exclusive := vfs.LandlockDomainOf(rp.Credentials()) != nil && !mnt.IsInternal()
		if exclusive {
			createOpts.Flags = (createOpts.Flags &^ linux.O_TRUNC) | linux.O_EXCL
		}
		// Create and open the child.
		childI, createErr := parent.inode.NewFile(ctx, pc, createOpts)
		if createErr != nil {
			mnt.EndWrite()
			if exclusive && !mustCreate && linuxerr.Equals(linuxerr.EEXIST, createErr) {
				// Open the file that exists now, with the checks of an
				// existing file.
				child, followedSymlink, err = fs.stepExistingLocked(ctx, rp, parent)
				if followedSymlink {
					if err != nil {
						return nil, err
					}
					start = parent
					goto afterTrailingSymlink
				}
				if err != nil {
					return nil, err
				}
				goto openExisting
			}
			return nil, createErr
		}
		var child Dentry
		child.Init(fs, childI)
		parent.insertChild(pc, &child)
		// Open may block so we need to unlock fs.mu. IncRef child to prevent
		// its destruction while fs.mu is unlocked.
		child.IncRef()
		unlock()
		if exclusive {
			// The new file is empty, so Open does not need to truncate it.
			opts.Flags &^= linux.O_TRUNC
		}
		fd, err := child.inode.Open(ctx, rp, &child, opts)
		mnt.EndWrite()
		child.DecRef(ctx)
		if err != nil {
			return nil, err
		}
		parent.inode.Watches().Notify(ctx, pc, linux.IN_CREATE, 0, vfs.PathEvent, false /* unlinked */)
		fd.SetCreated()
		return fd, nil
	}
	if err != nil {
		return nil, err
	}
openExisting:
	// Open existing file or follow symlink.
	if mustCreate {
		return nil, linuxerr.EEXIST
	}
	if rp.MustBeDir() && !child.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	if err := child.mayOpen(ctx, rp.Credentials(), opts); err != nil {
		return nil, err
	}
	if err := rp.CheckOpenExistingFile(ctx, child.VFSDentry(), child.inode.Mode(), false /* copiesUpForWrite */, &opts); err != nil {
		return nil, err
	}
	if trunc && child.isRegular() {
		if err := mnt.CheckBeginWrite(); err != nil {
			return nil, err
		}
		defer mnt.EndWrite()
	}
	// Open may block so we need to unlock fs.mu. IncRef child to prevent
	// its destruction while fs.mu is unlocked.
	child.IncRef()
	unlock()
	fd, err := child.inode.Open(ctx, rp, child, opts)
	child.DecRef(ctx)
	return fd, err
}

// ReadlinkAt implements vfs.FilesystemImpl.ReadlinkAt.
func (fs *Filesystem) ReadlinkAt(ctx context.Context, rp *vfs.ResolvingPath) (string, error) {
	defer fs.processDeferredDecRefs(ctx)

	fs.mu.RLock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		fs.mu.RUnlock()
		return "", err
	}
	if !d.isSymlink() {
		fs.mu.RUnlock()
		return "", linuxerr.EINVAL
	}

	// Inode.Readlink() cannot be called holding fs locks.
	d.IncRef()
	defer d.DecRef(ctx)
	fs.mu.RUnlock()

	return d.inode.Readlink(ctx, rp.Mount())
}

// RenameAt implements vfs.FilesystemImpl.RenameAt.
func (fs *Filesystem) RenameAt(ctx context.Context, rp *vfs.ResolvingPath, oldParentVD vfs.VirtualDentry, oldName string, opts vfs.RenameOptions) error {
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()

	// Resolve the destination directory first to verify that it's on this
	// Mount.
	dstDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}

	if err := vfs.CheckRenameFlags(opts.Flags); err != nil {
		return err
	}
	noReplace := opts.Flags&linux.RENAME_NOREPLACE != 0

	mnt := rp.Mount()
	if mnt != oldParentVD.Mount() {
		return linuxerr.EXDEV
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	srcDirVFSD := oldParentVD.Dentry()
	srcDir := srcDirVFSD.Impl().(*Dentry)
	// Look up both names, and make the Landlock check, before checking whether
	// either directory can be modified, as on Linux.
	if err := srcDir.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}
	// If NoNegativeDentries is true, checkCreateOrFindExistingLocked checks
	// search permission on dstDir when it looks up the destination.
	if !fs.NoNegativeDentries && srcDir != dstDir {
		if err := dstDir.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
			return err
		}
	}

	src, err := fs.revalidateChildLocked(ctx, rp.VirtualFilesystem(), srcDir, oldName)
	if err != nil {
		return err
	}
	exchange := opts.Flags&linux.RENAME_EXCHANGE != 0
	// Check how the two paths relate here rather than leaving it to the
	// filesystem implementation: moving a directory below itself would make the
	// dentry tree cyclic.
	if src.isDir() {
		if src == dstDir || genericIsAncestorDentry(fs, src, dstDir) {
			return linuxerr.EINVAL
		}
	} else if !exchange && (opts.MustBeDir || rp.MustBeDir()) {
		return linuxerr.ENOTDIR
	}

	if !fs.NoNegativeDentries {
		if err := checkDeletableLocked(src); err != nil {
			return err
		}
	}

	// Can we create the dst dentry?
	newName := rp.Component()
	if newName == "." || newName == ".." {
		if noReplace {
			return linuxerr.EEXIST
		}
		return linuxerr.EBUSY
	}
	if !fs.NoNegativeDentries && len(newName) > linux.NAME_MAX {
		return linuxerr.ENAMETOOLONG
	}

	dstDir.dirMu.Lock()
	dst, err := checkCreateOrFindExistingLocked(ctx, rp.Credentials(), newName, dstDir, false /* forSyntheticMountpoint */)
	dstDir.dirMu.Unlock()
	if err != nil {
		return err
	}
	var (
		dstVFSD *vfs.Dentry
		dstType linux.FileMode
	)
	if dst == nil {
		// Ok, continue with rename to a new name.
		if exchange {
			// RENAME_EXCHANGE requires that the target file exist.
			return linuxerr.ENOENT
		}
	} else {
		if noReplace {
			// Won't overwrite existing node since RENAME_NOREPLACE was requested.
			return linuxerr.EEXIST
		}
		// Exchanging a file with an ancestor directory would disconnect the
		// latter from the tree, and replacing an ancestor directory would
		// replace a directory that is not empty.
		if genericIsAncestorDentry(fs, dst, src) {
			if exchange {
				return linuxerr.EINVAL
			}
			return linuxerr.ENOTEMPTY
		}
		if exchange {
			// The exchanged files may differ in type, but a trailing slash
			// on either name requires a directory on that side.
			if rp.MustBeDir() && !dst.isDir() {
				return linuxerr.ENOTDIR
			}
			if opts.MustBeDir && !src.isDir() {
				return linuxerr.ENOTDIR
			}
		}
		dstVFSD = dst.VFSDentry()
		dstType = landlockFileType(dst.inode)
	}
	if err := rp.CheckLandlockRename(ctx, srcDirVFSD, dstDir.VFSDentry(), src.VFSDentry(), dstVFSD, landlockFileType(src.inode), dstType, opts.Flags); err != nil {
		return err
	}
	// Renaming a file over itself or over another hard link to the same file
	// does nothing. This succeeds without write permission on either parent
	// directory.
	if (srcDir == dstDir && oldName == newName) || (dst != nil && src.inode == dst.inode) {
		return nil
	}
	if fs.NoNegativeDentries {
		if err := checkDeletableLocked(src); err != nil {
			return err
		}
	}
	if err := checkDeletePermissionsLocked(ctx, rp.Credentials(), src); err != nil {
		return err
	}
	if src.isDir() && srcDir != dstDir {
		// Writability is needed to change src's "..".
		if err := src.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
			return err
		}
	}
	if srcDir != dstDir {
		if err := dstDir.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
			return err
		}
	}
	if dst != nil {
		if err := vfs.CheckDeleteSticky(
			rp.Credentials(),
			linux.FileMode(dstDir.inode.Mode()),
			auth.KUID(dstDir.inode.UID()),
			auth.KUID(dst.inode.UID()),
			auth.KGID(dst.inode.GID()),
		); err != nil {
			return err
		}
		if exchange {
			if srcDir != dstDir && dst.isDir() {
				// Writability is needed to change dst's "..".
				if err := dst.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
					return err
				}
			}
		} else if dst.isDir() {
			if !src.isDir() {
				return linuxerr.EISDIR
			}
		} else {
			if rp.MustBeDir() || src.isDir() {
				return linuxerr.ENOTDIR
			}
		}
	}

	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	virtfs := rp.VirtualFilesystem()

	// We can't deadlock here due to lock ordering because we're protected from
	// concurrent renames by fs.mu held for writing.
	srcDir.dirMu.Lock()
	defer srcDir.dirMu.Unlock()
	if srcDir != dstDir {
		dstDir.dirMu.Lock()
		defer dstDir.dirMu.Unlock()
	}

	srcVFSD := src.VFSDentry()
	handle, err := virtfs.PrepareRenameDentry(mntns, srcVFSD, dstVFSD)
	if err != nil {
		return err
	}
	// As on Linux, an unsupported flag is reported after permission, target
	// type, same-file and mount point checks, and before ENOTEMPTY.
	if opts.Flags&(linux.RENAME_EXCHANGE|linux.RENAME_WHITEOUT) != 0 {
		// Only RENAME_NOREPLACE is supported.
		virtfs.AbortRenameDentry(&handle, srcVFSD, dstVFSD)
		return linuxerr.EINVAL
	}
	err = srcDir.inode.Rename(ctx, oldName, newName, src.inode, dstDir.inode)
	if err != nil {
		virtfs.AbortRenameDentry(&handle, srcVFSD, dstVFSD)
		return err
	}
	virtfs.RenameBegin(&handle)
	delete(srcDir.children, oldName)
	if srcDir != dstDir {
		fs.deferDecRef(srcDir) // child (src) drops ref on old parent.
		dstDir.IncRef()        // child (src) takes a ref on the new parent.
	}
	genericSetParentAndName(fs, src, dstDir, newName)
	if dstDir.children == nil {
		dstDir.children = make(map[string]*Dentry)
	}
	replaced := dstDir.children[newName]
	dstDir.children[newName] = src
	var replaceVFSD *vfs.Dentry
	if replaced != nil {
		// deferDecRef so that fs.mu and dstDir.mu are unlocked by then.
		fs.deferDecRef(replaced)
		replaceVFSD = replaced.VFSDentry()
		replaced.setDeleted()
	}
	vfs.InotifyRename(ctx, src.inode.Watches(), srcDir.inode.Watches(), dstDir.inode.Watches(), oldName, newName, src.isDir())
	for _, rc := range virtfs.CommitRenameReplaceDentry(ctx, &handle, srcVFSD, replaceVFSD) { // +checklocksforce: to may be nil, that's okay.
		fs.deferDecRef(rc)
	}
	return nil
}

// RmdirAt implements vfs.FilesystemImpl.RmdirAt.
func (fs *Filesystem) RmdirAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	name := rp.Component()
	if name == "." {
		return linuxerr.EINVAL
	}
	if name == ".." {
		return linuxerr.ENOTEMPTY
	}
	child, err := fs.revalidateChildLocked(ctx, rp.VirtualFilesystem(), parent, name)
	if err != nil {
		return err
	}
	if err := checkDeleteLocked(ctx, rp, child, func(parent *Dentry) error {
		return rp.CheckLandlock(ctx, parent.VFSDentry(), linux.LANDLOCK_ACCESS_FS_REMOVE_DIR)
	}); err != nil {
		return err
	}
	if !child.isDir() {
		return linuxerr.ENOTDIR
	}
	if child.inode.HasChildren() {
		return linuxerr.ENOTEMPTY
	}
	virtfs := rp.VirtualFilesystem()
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()

	mntns := vfs.MountNamespaceFromContext(ctx)
	if mntns != nil {
		defer mntns.DecRef(ctx)
	}
	vfsd := child.VFSDentry()
	if err := virtfs.PrepareDeleteDentry(mntns, vfsd); err != nil {
		return err // +checklocksforce: vfsd is not locked.
	}

	if err := parent.inode.RmDir(ctx, name, child.inode); err != nil {
		virtfs.AbortDeleteDentry(vfsd)
		return err
	}
	delete(parent.children, name)
	// Linux sends the parent's IN_DELETE|IN_ISDIR at rmdir() time, but
	// defers the child's IN_DELETE_SELF/IN_IGNORED until the last ref is
	// dropped. A removed kernfs dentry keeps one tree ref until we drop it
	// below, so refs==1 means no external refs remain. Otherwise defer to
	// cacheLocked(). HandleDeletion() is idempotent.
	if child.refs.Load() == 1 {
		child.inode.Watches().HandleDeletion(ctx)
	}
	parent.inode.Watches().Notify(ctx, name, linux.IN_DELETE|linux.IN_ISDIR, 0, vfs.InodeEvent, true /* unlinked */)
	// Defer decref so that fs.mu and parentDentry.dirMu are unlocked by then.
	fs.deferDecRef(child)
	rcs := virtfs.CommitDeleteDentry(ctx, vfsd)
	for _, rc := range rcs {
		fs.deferDecRef(rc)
	}
	child.setDeleted()
	return nil
}

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *Filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		fs.mu.RUnlock()
		return err
	}
	if opts.Stat.Mask == 0 {
		fs.mu.RUnlock()
		return nil
	}
	var mnt *vfs.Mount
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		if d.isDir() {
			fs.mu.RUnlock()
			return linuxerr.EISDIR
		}
		if !d.isRegular() {
			fs.mu.RUnlock()
			return linuxerr.EINVAL
		}
		// truncate(2) checks write permission on the file (EACCES, or EPERM
		// for an immutable file), then that the mount is writable (EROFS),
		// then Landlock, and then the inode's own checks. The write
		// permission check uses cached attributes, so that it does not ask a
		// FUSE server.
		if opts.NeedWritePerm {
			if err := checkCachedPermissions(ctx, d.inode, rp.Credentials(), vfs.MayWrite); err != nil {
				fs.mu.RUnlock()
				return err
			}
		}
		mnt = rp.Mount()
		if err := mnt.CheckBeginWrite(); err != nil {
			fs.mu.RUnlock()
			return err
		}
		if err := rp.CheckLandlockSetStat(ctx, d.VFSDentry(), linux.ModeRegular, &opts); err != nil {
			mnt.EndWrite()
			fs.mu.RUnlock()
			return err
		}
	}
	err = d.inode.SetStat(ctx, fs.VFSFilesystem(), rp.Credentials(), opts)
	if mnt != nil {
		mnt.EndWrite()
	}
	fs.mu.RUnlock()
	if err != nil {
		return err
	}
	if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
		d.InotifyWithParent(ctx, ev, 0, vfs.InodeEvent)
	}
	return nil
}

// StatAt implements vfs.FilesystemImpl.StatAt.
func (fs *Filesystem) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	if rp.Done() && opts.Sync == linux.AT_STATX_DONT_SYNC {
		stat, err := rp.Start().Impl().(*Dentry).inode.Stat(ctx, fs.VFSFilesystem(), opts)
		if err != nil {
			return linux.Statx{}, err
		}
		rp.AddMountRootAttr(rp.Start(), &stat)
		return stat, nil
	}

	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return linux.Statx{}, err
	}
	stat, err := d.inode.Stat(ctx, fs.VFSFilesystem(), opts)
	if err != nil {
		return linux.Statx{}, err
	}
	rp.AddMountRootAttr(d.VFSDentry(), &stat)
	return stat, nil
}

// StatFSAt implements vfs.FilesystemImpl.StatFSAt.
func (fs *Filesystem) StatFSAt(ctx context.Context, rp *vfs.ResolvingPath) (linux.Statfs, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return linux.Statfs{}, err
	}
	return d.inode.StatFS(ctx, fs.VFSFilesystem())
}

// SymlinkAt implements vfs.FilesystemImpl.SymlinkAt.
func (fs *Filesystem) SymlinkAt(ctx context.Context, rp *vfs.ResolvingPath, target string) error {
	if rp.Done() {
		return linuxerr.EEXIST
	}
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()
	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()

	pc := rp.Component()
	if err := checkCreateLocked(ctx, rp.Credentials(), pc, parent, false); err != nil {
		return err
	}
	if rp.MustBeDir() {
		return linuxerr.ENOENT
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	if err := rp.CheckLandlockCreate(ctx, parent.VFSDentry(), linux.ModeSymlink); err != nil {
		return err
	}
	childI, err := parent.inode.NewSymlink(ctx, pc, target)
	if err != nil {
		return err
	}
	parent.inode.Watches().Notify(ctx, pc, linux.IN_CREATE, 0, vfs.InodeEvent, false /* unlinked */)
	var child Dentry
	child.Init(fs, childI)
	parent.insertChildLocked(pc, &child)
	return nil
}

// UnlinkAt implements vfs.FilesystemImpl.UnlinkAt.
func (fs *Filesystem) UnlinkAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	fs.mu.Lock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.Unlock()

	parent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*Dentry))
	if err != nil {
		return err
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	pc := rp.Component()
	if pc == "." || pc == ".." {
		return linuxerr.EISDIR
	}
	if err := parent.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}
	if len(pc) > linux.NAME_MAX && !fs.NoNegativeDentries {
		return linuxerr.ENAMETOOLONG
	}
	// Look the child up in parent, without crossing into a filesystem mounted
	// on it, so that a mount point fails with EBUSY below.
	d, err := fs.revalidateChildLocked(ctx, rp.VirtualFilesystem(), parent, pc)
	if err != nil {
		return err
	}
	if rp.MustBeDir() {
		// A trailing slash makes the unlink fail whatever the child is.
		if d.isDir() {
			return linuxerr.EISDIR
		}
		return linuxerr.ENOTDIR
	}
	if err := checkDeleteLocked(ctx, rp, d, func(parent *Dentry) error {
		return rp.CheckLandlock(ctx, parent.VFSDentry(), linux.LANDLOCK_ACCESS_FS_REMOVE_FILE)
	}); err != nil {
		return err
	}
	if d.isDir() {
		return linuxerr.EISDIR
	}
	virtfs := rp.VirtualFilesystem()
	parentDentry := d.parent.Load()
	parentDentry.dirMu.Lock()
	defer parentDentry.dirMu.Unlock()
	mntns := vfs.MountNamespaceFromContext(ctx)
	if mntns == nil {
		return linuxerr.EINVAL
	}
	defer mntns.DecRef(ctx)
	vfsd := d.VFSDentry()
	if err := virtfs.PrepareDeleteDentry(mntns, vfsd); err != nil {
		return err
	}
	name := d.name // +checklocksignore: d.fs == fs and fs.mu is held for writing.
	if err := parentDentry.inode.Unlink(ctx, name, d.inode); err != nil {
		virtfs.AbortDeleteDentry(vfsd)
		return err
	}
	delete(parentDentry.children, name)
	vfs.InotifyRemoveChild(ctx, d.inode.Watches(), parentDentry.inode.Watches(), name)
	// Defer decref so that fs.mu and parentDentry.dirMu are unlocked by then.
	fs.deferDecRef(d)
	rcs := virtfs.CommitDeleteDentry(ctx, vfsd)
	for _, rc := range rcs {
		fs.deferDecRef(rc)
	}
	d.setDeleted()
	return nil
}

// BoundEndpointAt implements vfs.FilesystemImpl.BoundEndpointAt.
func (fs *Filesystem) BoundEndpointAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.BoundEndpointOptions) (transport.BoundEndpoint, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return nil, err
	}
	if err := d.inode.CheckPermissions(ctx, rp.Credentials(), vfs.MayWrite); err != nil {
		return nil, err
	}
	return nil, linuxerr.ECONNREFUSED
}

// ListXattrAt implements vfs.FilesystemImpl.ListXattrAt.
func (fs *Filesystem) ListXattrAt(ctx context.Context, rp *vfs.ResolvingPath, size uint64) ([]string, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return nil, err
	}
	if xi, ok := d.inode.(InodeWithXattrs); ok {
		creds := rp.Credentials()
		mode := d.inode.Mode()
		kuid := d.inode.UID()
		names, err := xi.ListXattr(ctx, size)
		if err != nil {
			return nil, err
		}
		filtered := make([]string, 0, len(names))
		for _, name := range names {
			if err := vfs.CheckXattrPermissions(creds, vfs.MayRead, mode, kuid, name); err == nil {
				filtered = append(filtered, name)
			}
		}
		return filtered, nil
	}
	// kernfs currently does not support extended attributes.
	return nil, linuxerr.ENOTSUP
}

// GetXattrAt implements vfs.FilesystemImpl.GetXattrAt.
func (fs *Filesystem) GetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return "", err
	}
	if xi, ok := d.inode.(InodeWithXattrs); ok {
		creds := rp.Credentials()
		mode := d.inode.Mode()
		kuid := d.inode.UID()
		kgid := d.inode.GID()
		// Linux only skips the read permission check for reads of security.*,
		// system.*, and trusted.* xattrs, see fs/xattr.c:xattr_permission().
		if vfs.XattrReadNeedsFilePermission(opts.Name) {
			if err := vfs.GenericCheckPermissions(creds, vfs.MayRead, mode, nil, kuid, kgid); err != nil {
				return "", err
			}
		}
		if err := vfs.CheckXattrPermissions(creds, vfs.MayRead, mode, kuid, opts.Name); err != nil {
			return "", err
		}
		return xi.GetXattr(ctx, opts)
	}
	// kernfs currently does not support extended attributes.
	return "", linuxerr.ENOTSUP
}

// SetXattrAt implements vfs.FilesystemImpl.SetXattrAt.
func (fs *Filesystem) SetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetXattrOptions) error {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return err
	}
	if xi, ok := d.inode.(InodeWithXattrs); ok {
		creds := rp.Credentials()
		mode := d.inode.Mode()
		kuid := d.inode.UID()
		kgid := d.inode.GID()
		if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, mode, nil, kuid, kgid); err != nil {
			return err
		}
		if err := vfs.CheckXattrPermissions(creds, vfs.MayWrite, mode, kuid, opts.Name); err != nil {
			return err
		}
		return xi.SetXattr(ctx, opts)
	}
	// kernfs currently does not support extended attributes.
	return linuxerr.ENOTSUP
}

// RemoveXattrAt implements vfs.FilesystemImpl.RemoveXattrAt.
func (fs *Filesystem) RemoveXattrAt(ctx context.Context, rp *vfs.ResolvingPath, name string) error {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	d, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return err
	}
	if xi, ok := d.inode.(InodeWithXattrs); ok {
		creds := rp.Credentials()
		mode := d.inode.Mode()
		kuid := d.inode.UID()
		kgid := d.inode.GID()
		if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, mode, nil, kuid, kgid); err != nil {
			return err
		}
		if err := vfs.CheckXattrPermissions(creds, vfs.MayWrite, mode, kuid, name); err != nil {
			return err
		}
		return xi.RemoveXattr(ctx, name)
	}
	// kernfs currently does not support extended attributes.
	return linuxerr.ENOTSUP
}

// GetPosixACLAt implements vfs.FilesystemImpl.GetPosixACLAt.
func (fs *Filesystem) GetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	_, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return nil, err
	}
	// kernfs currently does not support POSIX ACLs.
	return nil, nil
}

// SetPosixACLAt implements vfs.FilesystemImpl.SetPosixACLAt.
func (fs *Filesystem) SetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	fs.mu.RLock()
	defer fs.processDeferredDecRefs(ctx)
	defer fs.mu.RUnlock()
	_, err := fs.walkExistingLocked(ctx, rp)
	if err != nil {
		return nil, 0, err
	}
	// kernfs currently does not support POSIX ACLs.
	return nil, 0, linuxerr.EOPNOTSUPP
}

// PrependPath implements vfs.FilesystemImpl.PrependPath.
func (fs *Filesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	return genericPrependPath(fs, vfsroot, vd.Mount(), vd.Dentry().Impl().(*Dentry), b)
}

// IsDescendant implements vfs.FilesystemImpl.IsDescendant.
func (fs *Filesystem) IsDescendant(vfsroot, vd vfs.VirtualDentry) bool {
	return genericIsDescendant(fs, vfsroot.Dentry(), vd.Dentry().Impl().(*Dentry))
}

// LandlockCheckedOps implements vfs.LandlockCheckingFilesystemImpl.LandlockCheckedOps.
func (*Filesystem) LandlockCheckedOps() vfs.LandlockOps {
	return vfs.LandlockOpOpen | vfs.LandlockOpMkdir | vfs.LandlockOpMknod | vfs.LandlockOpSymlink |
		vfs.LandlockOpUnlink | vfs.LandlockOpRmdir | vfs.LandlockOpLink | vfs.LandlockOpRename |
		vfs.LandlockOpTruncate
}

// WalkAncestors implements vfs.FilesystemImpl.WalkAncestors.
func (fs *Filesystem) WalkAncestors(d *vfs.Dentry, visit func(*vfs.Dentry) bool) {
	genericWalkAncestors(fs, d.Impl().(*Dentry), visit)
}

// CachedChild implements vfs.FilesystemImpl.CachedChild.
func (fs *Filesystem) CachedChild(d *vfs.Dentry, name string) *vfs.Dentry {
	parent := d.Impl().(*Dentry)
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()
	child := parent.children[name]
	if child == nil || !child.TryIncRef() {
		return nil
	}
	return &child.vfsd
}

func (fs *Filesystem) deferDecRefVD(ctx context.Context, vd vfs.VirtualDentry) {
	if d, ok := vd.Dentry().Impl().(*Dentry); ok && d.fs == fs {
		// The following is equivalent to vd.DecRef(ctx). This is needed
		// because if d belongs to this filesystem, we can not DecRef it right
		// away as we may be holding fs.mu. d.DecRef may acquire fs.mu. So we
		// defer the DecRef to when locks are dropped.
		vd.Mount().DecRef(ctx)
		fs.deferDecRef(d)
	} else {
		vd.DecRef(ctx)
	}
}
