// Copyright 2020 The gVisor Authors.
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
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func (d *dentry) isCopiedUp() bool {
	return d.copiedUp.Load() != 0
}

func (d *dentry) isOnLower() bool {
	return len(d.lowerVDs) > 0
}

func (d *dentry) canBeCopiedUp() bool {
	ftype := d.mode.Load() & linux.S_IFMT
	switch ftype {
	case linux.S_IFREG, linux.S_IFDIR, linux.S_IFLNK, linux.S_IFBLK, linux.S_IFCHR:
		// Can be copied-up.
		return true
	default:
		// Can't be copied-up.
		return false
	}
}

// copyUpLocked ensures that d exists on the upper layer, i.e. d.upperVD.Ok().
//
// Preconditions: filesystem.renameMu must be locked.
func (d *dentry) copyUpLocked(ctx context.Context) error {
	return d.copyUpMaybeSyntheticMountpointLocked(ctx, false /* forSyntheticMountpoint */, false /* skipData */, false /* mayUnlockRenameMu */)
}

// copyUpForTruncateLocked is copyUpLocked for an open with O_TRUNC, which
// truncates the upper file right after copy-up, so regular file data is not
// copied. Compare Linux's fs/overlayfs/copy_up.c:ovl_copy_up_flags().
//
// Preconditions: filesystem.renameMu must be locked.
func (d *dentry) copyUpForTruncateLocked(ctx context.Context) error {
	return d.copyUpMaybeSyntheticMountpointLocked(ctx, false /* forSyntheticMountpoint */, true /* skipData */, false /* mayUnlockRenameMu */)
}

// copyUpForWriteLocked is copyUpLocked for a write operation. It may
// temporarily unlock filesystem.renameMu while copying regular file data, but
// returns with filesystem.renameMu locked for reading.
//
// Preconditions: filesystem.renameMu must be locked for reading, and the
// caller must hold a reference on d.
func (d *dentry) copyUpForWriteLocked(ctx context.Context) error {
	return d.copyUpMaybeSyntheticMountpointLocked(ctx, false /* forSyntheticMountpoint */, false /* skipData */, true /* mayUnlockRenameMu */)
}

func (d *dentry) copyUpMaybeSyntheticMountpointLocked(ctx context.Context, forSyntheticMountpoint, skipData, mayUnlockRenameMu bool) error {
	// Fast path.
	if d.isCopiedUp() {
		return nil
	}

	// Attach our credentials to the context, as some VFS operations use
	// credentials from context rather an take an explicit creds parameter.
	ctx = auth.ContextWithCredentials(ctx, d.fs.creds)

	if !d.canBeCopiedUp() {
		return linuxerr.EPERM
	}

	// Ensure that our parent directory is copied-up.
	parent := d.parent.Load()
	if parent == nil {
		// d is a filesystem root with no upper layer.
		return linuxerr.EROFS
	}
	if err := parent.copyUpMaybeSyntheticMountpointLocked(ctx, forSyntheticMountpoint, false /* skipData */, false /* mayUnlockRenameMu */); err != nil {
		return err
	}

	d.copyMu.Lock()
	// Can free renameMu when copying data, but must reclaim it to exit cleanly.
	renameMuUnlocked := false
	defer func() {
		d.copyMu.Unlock()
		if renameMuUnlocked {
			d.fs.renameMu.NestedRLock(d.fs.renameLockIndex())
		}
	}()
	if d.upperVD.Ok() {
		// Raced with another call to d.copyUpLocked().
		return nil
	}
	if d.vfsd.IsDead() {
		// Raced with deletion of d.
		return linuxerr.ENOENT
	}

	// Obtain settable timestamps from the lower layer.
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	oldpop := vfs.PathOperation{
		Root:  d.lowerVDs[0],
		Start: d.lowerVDs[0],
	}
	const timestampsMask = linux.STATX_ATIME | linux.STATX_MTIME
	statMask := uint32(timestampsMask)
	if d.fs.creatorLandlock != nil {
		// checkCopyUpData needs the size of a regular file.
		statMask |= linux.STATX_SIZE
	}
	oldStat, err := vfsObj.StatAt(ctx, d.fs.creds, &oldpop, &vfs.StatOptions{
		Mask: statMask,
	})
	if err != nil {
		return err
	}

	// Perform copy-up.
	ftype := d.mode.Load() & linux.S_IFMT
	newpop := vfs.PathOperation{
		Root:  parent.upperVD,
		Start: parent.upperVD,
		Path:  fspath.Parse(d.name),
	}
	// Used during copy-up of memory-mapped regular files.
	var mmapOpts *memmap.MMapOpts
	cleanupUndoCopyUp := func() {
		var err error
		if ftype == linux.S_IFDIR {
			err = vfsObj.RmdirAt(ctx, d.fs.creds, &newpop)
		} else {
			err = vfsObj.UnlinkAt(ctx, d.fs.creds, &newpop)
		}
		if err != nil {
			panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to delete upper layer file after copy-up error: %v", err))
		}
		if d.upperVD.Ok() {
			d.upperVD.DecRef(ctx)
			d.upperVD = vfs.VirtualDentry{}
		}
	}
	switch ftype {
	case linux.S_IFREG:
		if !skipData && d.fs.creatorLandlock != nil {
			if err := d.checkCopyUpData(ctx, parent, &oldStat); err != nil {
				return err
			}
		}
		oldFD, err := vfsObj.OpenAt(ctx, d.fs.creds, &oldpop, &vfs.OpenOptions{
			Flags: linux.O_RDONLY,
		})
		if err != nil {
			return err
		}
		defer oldFD.DecRef(ctx)
		newFD, err := vfsObj.OpenAt(ctx, d.fs.creds, &newpop, &vfs.OpenOptions{
			// copy-up may need to migrate existing mappings. ConfigureMMap requests
			// a read-write mapping, so the FD must be readable as well as writable.
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			// d.mode can be read because d.copyMu is locked.
			Mode: linux.FileMode(d.mode.RacyLoad() &^ linux.S_IFMT),
		})
		if err != nil {
			return err
		}
		defer newFD.DecRef(ctx)
		if !skipData {
			// While copying data, free renameMu.
			if mayUnlockRenameMu {
				d.fs.renameMu.NestedRUnlock(d.fs.renameLockIndex())
				renameMuUnlocked = true
			}
			if _, err := vfs.CopyRegularFileData(ctx, newFD, oldFD); err != nil {
				cleanupUndoCopyUp()
				return err
			}
		}
		if d.wrappedMappable != nil {
			// We may have memory mappings of the file on the lower layer.
			// Switch to mapping the file on the upper layer instead.
			mmapOpts = &memmap.MMapOpts{
				Perms:    hostarch.ReadWrite,
				MaxPerms: hostarch.ReadWrite,
			}
			if err := newFD.ConfigureMMap(ctx, mmapOpts); err != nil {
				cleanupUndoCopyUp()
				return err
			}
			if mmapOpts.MappingIdentity != nil {
				mmapOpts.MappingIdentity.DecRef(ctx)
			}
			// Don't actually switch Mappables until the end of copy-up; see
			// below for why.
		}
		if err := newFD.SetStat(ctx, vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_UID | linux.STATX_GID | oldStat.Mask&timestampsMask | linux.STATX_MODE,
				// d.{uid,gid,mode} can be read because d.copyMu is locked.
				UID:   d.uid.RacyLoad(),
				GID:   d.gid.RacyLoad(),
				Atime: oldStat.Atime,
				Mtime: oldStat.Mtime,
				// Mode is specified again because the vfs.CopyRegularFileData() clears the setid bits.
				Mode: uint16(d.mode.RacyLoad() &^ linux.S_IFMT),
			},
		}); err != nil {
			cleanupUndoCopyUp()
			return err
		}
		acl := d.accessACL.Load()
		newACL, newMode, err := newFD.SetPosixACL(ctx, vfs.AccessACL, acl, false /* clearSGID */)
		if err == nil {
			d.accessACL.Store(newACL)
			d.mode.Store(uint32(newMode))
		} else if acl == nil && linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			// Tolerate EOPNOTSUPP for nil ACLs since if the upper filesystem
			// doesn't support ACLs, all files have an implicit nil ACL
		} else {
			cleanupUndoCopyUp()
			return err
		}
		d.upperVD = newFD.VirtualDentry()
		d.upperVD.IncRef()

	case linux.S_IFDIR:
		if err := vfsObj.MkdirAt(ctx, d.fs.creds, &newpop, &vfs.MkdirOptions{
			// d.mode can be read because d.copyMu is locked.
			Mode:                   linux.FileMode(d.mode.RacyLoad() &^ linux.S_IFMT),
			ForSyntheticMountpoint: forSyntheticMountpoint,
		}); err != nil {
			return err
		}
		if err := vfsObj.SetStatAt(ctx, d.fs.creds, &newpop, &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_UID | linux.STATX_GID | oldStat.Mask&timestampsMask | linux.STATX_MODE,
				// d.{uid,gid,mode} can be read because d.copyMu is locked.
				UID:   d.uid.RacyLoad(),
				GID:   d.gid.RacyLoad(),
				Atime: oldStat.Atime,
				Mtime: oldStat.Mtime,
				// Mode is specified again because vfs.MkdirAt() strips off the setgid bit.
				Mode: uint16(d.mode.RacyLoad() &^ linux.S_IFMT),
			},
		}); err != nil {
			cleanupUndoCopyUp()
			return err
		}
		acl := d.accessACL.Load()
		newACL, newMode, err := vfsObj.SetPosixACLAt(ctx, d.fs.creds, &newpop, vfs.AccessACL, acl, false /* clearSGID */)
		if err == nil {
			d.accessACL.Store(newACL)
			d.mode.Store(uint32(newMode))
		} else if acl == nil && linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			// Tolerate EOPNOTSUPP for nil ACLs since if the upper filesystem
			// doesn't support ACLs, all files have an implicit nil ACL
		} else {
			cleanupUndoCopyUp()
			return err
		}
		defaultACL := d.defaultACL.Load()
		newDefaultACL, _, err := vfsObj.SetPosixACLAt(ctx, d.fs.creds, &newpop, vfs.DefaultACL, defaultACL, false /* clearSGID */)
		if err == nil {
			d.defaultACL.Store(newDefaultACL)
		} else if defaultACL == nil && linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			// Tolerate EOPNOTSUPP for nil ACLs since if the upper filesystem
			// doesn't support ACLs, all files have an implicit nil ACL
		} else {
			cleanupUndoCopyUp()
			return err
		}
		upperVD, err := vfsObj.GetDentryAt(ctx, d.fs.creds, &newpop, &vfs.GetDentryOptions{})
		if err != nil {
			cleanupUndoCopyUp()
			return err
		}
		d.upperVD = upperVD

	case linux.S_IFLNK:
		target, err := vfsObj.ReadlinkAt(ctx, d.fs.creds, &oldpop)
		if err != nil {
			return err
		}
		if err := vfsObj.SymlinkAt(ctx, d.fs.creds, &newpop, target); err != nil {
			return err
		}
		if err := vfsObj.SetStatAt(ctx, d.fs.creds, &newpop, &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | oldStat.Mask&timestampsMask,
				// d.{uid,gid,mode} can be read because d.copyMu is locked.
				Mode:  uint16(d.mode.RacyLoad()),
				UID:   d.uid.RacyLoad(),
				GID:   d.gid.RacyLoad(),
				Atime: oldStat.Atime,
				Mtime: oldStat.Mtime,
			},
		}); err != nil {
			cleanupUndoCopyUp()
			return err
		}
		// Skip POSIX ACLs since symlinks cannot have them.
		upperVD, err := vfsObj.GetDentryAt(ctx, d.fs.creds, &newpop, &vfs.GetDentryOptions{})
		if err != nil {
			cleanupUndoCopyUp()
			return err
		}
		d.upperVD = upperVD

	case linux.S_IFBLK, linux.S_IFCHR:
		if err := vfsObj.MknodAt(ctx, d.fs.creds, &newpop, &vfs.MknodOptions{
			// d.mode can be read because d.copyMu is locked.
			Mode:     linux.FileMode(d.mode.RacyLoad()),
			DevMajor: oldStat.RdevMajor,
			DevMinor: oldStat.RdevMinor,
		}); err != nil {
			return err
		}
		if err := vfsObj.SetStatAt(ctx, d.fs.creds, &newpop, &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | oldStat.Mask&timestampsMask,
				// d.uid and d.gid can be read because d.copyMu is locked.
				Mode:  uint16(d.mode.RacyLoad()),
				UID:   d.uid.RacyLoad(),
				GID:   d.gid.RacyLoad(),
				Atime: oldStat.Atime,
				Mtime: oldStat.Mtime,
			},
		}); err != nil {
			cleanupUndoCopyUp()
			return err
		}
		acl := d.accessACL.Load()
		newACL, newMode, err := vfsObj.SetPosixACLAt(ctx, d.fs.creds, &newpop, vfs.AccessACL, acl, false /* clearSGID */)
		if err == nil {
			d.accessACL.Store(newACL)
			d.mode.Store(uint32(newMode))
		} else if acl == nil && linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			// Tolerate EOPNOTSUPP for nil ACLs since if the upper filesystem
			// doesn't support ACLs, all files have an implicit nil ACL
		} else {
			cleanupUndoCopyUp()
			return err
		}
		upperVD, err := vfsObj.GetDentryAt(ctx, d.fs.creds, &newpop, &vfs.GetDentryOptions{})
		if err != nil {
			cleanupUndoCopyUp()
			return err
		}
		d.upperVD = upperVD

	default:
		// Should have rejected this at the beginning of this function?
		panic(fmt.Sprintf("unexpected file type %o", ftype))
	}

	if err := d.copyXattrsLocked(ctx); err != nil {
		cleanupUndoCopyUp()
		return err
	}

	// Update the dentry's device and inode numbers (except for directories,
	// for which these remain overlay-assigned).
	if ftype != linux.S_IFDIR {
		upperStat, err := vfsObj.StatAt(ctx, d.fs.creds, &vfs.PathOperation{
			Root:  d.upperVD,
			Start: d.upperVD,
		}, &vfs.StatOptions{
			Mask: linux.STATX_INO,
		})
		if err != nil {
			cleanupUndoCopyUp()
			return err
		}
		if upperStat.Mask&linux.STATX_INO == 0 {
			cleanupUndoCopyUp()
			return linuxerr.EREMOTE
		}
		d.devMajor.Store(upperStat.DevMajor)
		d.devMinor.Store(upperStat.DevMinor)
		d.ino.Store(upperStat.Ino)

		// Lower level dentries for non-directories are no longer accessible from
		// the overlayfs anymore after copyup. Ask filesystems to release their
		// resources whenever possible.
		for _, lowerDentry := range d.lowerVDs {
			lowerDentry.Dentry().MarkEvictable()
		}
	}

	if mmapOpts != nil && mmapOpts.Mappable != nil {
		mapsIdx := d.mapsLockIndex()
		d.mapsMu.NestedLock(mapsIdx)
		defer d.mapsMu.NestedUnlock(mapsIdx)

		// Propagate mappings of d to the new Mappable. Remember which mappings
		// we added so we can remove them on failure.
		upperMappable := mmapOpts.Mappable
		allAdded := make(map[memmap.MappableRange]memmap.MappingsOfRange)
		for seg := d.lowerMappings.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
			added := make(memmap.MappingsOfRange)
			for m := range seg.Value() {
				if err := upperMappable.AddMapping(ctx, m.MappingSpace, m.AddrRange, seg.Start(), m.Writable); err != nil {
					for m := range added {
						upperMappable.RemoveMapping(ctx, m.MappingSpace, m.AddrRange, seg.Start(), m.Writable)
					}
					for mr, mappings := range allAdded {
						for m := range mappings {
							upperMappable.RemoveMapping(ctx, m.MappingSpace, m.AddrRange, mr.Start, m.Writable)
						}
					}
					return err
				}
				added[m] = struct{}{}
			}
			allAdded[seg.Range()] = added
		}

		// Switch to the new Mappable. We do this at the end of copy-up
		// because:
		//
		//	- We need to switch Mappables (by changing d.wrappedMappable) before
		//		invalidating Translations from the old Mappable (to pick up
		//		Translations from the new one).
		//
		//	- We need to lock d.dataMu while changing d.wrappedMappable, but
		//		must invalidate Translations with d.dataMu unlocked (due to lock
		//		ordering).
		//
		//	- Consequently, once we unlock d.dataMu, other threads may
		//		immediately observe the new (copied-up) Mappable, which we want to
		//		delay until copy-up is guaranteed to succeed.
		dataIdx := d.dataLockIndex()
		d.dataMu.NestedLock(dataIdx)
		lowerMappable := d.wrappedMappable
		d.wrappedMappable = upperMappable
		d.dataMu.NestedUnlock(dataIdx)
		// Without data, the upper file is already empty, so the open's
		// truncation won't invalidate private copies of lower pages.
		d.lowerMappings.InvalidateAll(memmap.InvalidateOpts{InvalidatePrivate: skipData})

		// Remove mappings from the old Mappable.
		for seg := d.lowerMappings.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
			for m := range seg.Value() {
				lowerMappable.RemoveMapping(ctx, m.MappingSpace, m.AddrRange, seg.Start(), m.Writable)
			}
		}
		d.lowerMappings.RemoveAll()
	}

	// Marking d copied up makes LandlockSlot return the upper file's slot.
	// The file keeps its Landlock object: the upper file's slot holds it
	// before d is marked copied up, atomically with object creation.
	lowerSlot := d.cachedLandlockSlot(&d.landlockLower, d.lowerVDs[0], d.landlockLinked)
	upperSlot := d.cachedLandlockSlot(&d.landlockUpper, d.upperVD, false /* byName */)
	d.fs.vfsfs.ShareLandlockObject(lowerSlot, upperSlot, func() {
		d.copiedUp.Store(1)
	})
	return nil
}

// checkCopyUpData checks a copy-up of regular file d into the copied-up
// directory parent that copies d's data, given oldStat, the stat of d's
// topmost lower file, against d.fs.creatorLandlock. The copy-up needs
// LANDLOCK_ACCESS_FS_READ_FILE on the lower file, then
// LANDLOCK_ACCESS_FS_WRITE_FILE on the new upper file, checked from
// d.fs.copyUpWriteDir(parent). A file whose size is known to be 0 has no data
// to copy, so it needs neither right; a file whose filesystem reports no size,
// as many synthetic files do, needs both. For example, chmod(2) of a non-empty
// lower file fails with EACCES if the creator's domain denies reading it.
//
// Preconditions: d.copyMu must be locked for writing. oldStat.Mask was
// requested with linux.STATX_SIZE.
func (d *dentry) checkCopyUpData(ctx context.Context, parent *dentry, oldStat *linux.Statx) error {
	if oldStat.Mask&linux.STATX_SIZE != 0 && oldStat.Size == 0 {
		return nil
	}
	if err := d.fs.checkLayerAccess(ctx, d.lowerVDs[0], linux.LANDLOCK_ACCESS_FS_READ_FILE); err != nil {
		return err
	}
	return d.fs.checkLayerAccess(ctx, d.fs.copyUpWriteDir(parent), linux.LANDLOCK_ACCESS_FS_WRITE_FILE)
}

// mustCopyXattr returns true if a copy-up failure on the given xattr must
// abort the copy-up. Loosely analogous to Linux's
// fs/overlayfs/util.c:ovl_must_copy_xattr(). Here are the differences:
//   - Linux includes "system.posix_acl_access" and "system.posix_acl_default".
//     In gVisor, we handle these separately.
//   - Linux includes all "security.*" xattrs. gVisor only supports
//     "security.capability" and so only that is included here.
func mustCopyXattr(name string) bool {
	return name == linux.XATTR_SECURITY_CAPABILITY
}

// copyXattrsLocked copies a subset of lower's extended attributes to upper.
// Attributes that configure an overlay in the lower are not copied up.
//
// Preconditions: d.copyMu must be locked for writing.
func (d *dentry) copyXattrsLocked(ctx context.Context) error {
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	lowerPop := &vfs.PathOperation{Root: d.lowerVDs[0], Start: d.lowerVDs[0]}
	upperPop := &vfs.PathOperation{Root: d.upperVD, Start: d.upperVD}

	lowerXattrs, err := vfsObj.ListXattrAt(ctx, d.fs.creds, lowerPop, 0)
	if err != nil {
		if linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			// There are no guarantees as to the contents of lowerXattrs.
			return nil
		}
		ctx.Infof("failed to copy up xattrs because ListXattrAt failed: %v", err)
		return err
	}

	for _, name := range lowerXattrs {
		// Do not copy up overlay attributes.
		if d.fs.isOverlayXattr(name) {
			continue
		}

		// Skip POSIX ACLs, which are handled separately.
		if name == linux.XATTR_NAME_POSIX_ACL_ACCESS || name == linux.XATTR_NAME_POSIX_ACL_DEFAULT {
			continue
		}

		value, err := vfsObj.GetXattrAt(ctx, d.fs.creds, lowerPop, &vfs.GetXattrOptions{Name: name, Size: 0})
		if err != nil {
			ctx.Infof("failed to copy up %q xattr because GetXattrAt failed: %v", name, err)
			return err
		}

		if err := vfsObj.SetXattrAt(ctx, d.fs.creds, upperPop, &vfs.SetXattrOptions{Name: name, Value: value}); err != nil {
			ctx.Infof("failed to copy up %q xattr because SetXattrAt failed: %v", name, err)
			if linuxerr.Equals(linuxerr.EOPNOTSUPP, err) && !mustCopyXattr(name) {
				continue
			}
			return err
		}
	}
	return nil
}

// copyUpDescendantsLocked ensures that all descendants of d are copied up.
//
// Preconditions:
//   - filesystem.renameMu must be locked.
//   - d.dirMu must be locked.
//   - d.isDir().
func (d *dentry) copyUpDescendantsLocked(ctx context.Context, ds **[]*dentry) error {
	return d.copyUpDescendantsAtDepthLocked(ctx, ds, 0)
}

// copyUpDescendantsAtDepthLocked implements copyUpDescendantsLocked. depth is
// the number of directories between d and the directory whose descendants are
// being copied up, so it is 0 for that directory itself.
//
// Preconditions: Same as copyUpDescendantsLocked.
func (d *dentry) copyUpDescendantsAtDepthLocked(ctx context.Context, ds **[]*dentry, depth int) error {
	dirents, err := d.getDirentsLocked(ctx)
	if err != nil {
		return err
	}
	for _, dirent := range dirents {
		if dirent.Name == "." || dirent.Name == ".." {
			continue
		}
		child, _, err := d.fs.getChildLocked(ctx, d, dirent.Name, ds)
		if err != nil {
			return err
		}
		if err := child.copyUpLocked(ctx); err != nil {
			return err
		}
		if child.isDir() {
			// Each level of the recursion holds the dirMu of a directory and
			// of its child directory, always parent before child, so this
			// locking cannot deadlock. lockdep has a single subclass for
			// child directories though, and a grandchild taking it while the
			// child still holds it looks like nested locking. So lockdep
			// checks the first level of children, which covers their order
			// against the locks held by the caller, and deeper levels bypass
			// it.
			if depth == 0 {
				dirIdx := child.dirLockIndex(dirLockD1Child)
				child.dirMu.NestedLock(dirIdx)
				err = child.copyUpDescendantsAtDepthLocked(ctx, ds, depth+1)
				child.dirMu.NestedUnlock(dirIdx)
			} else {
				child.dirMu.LockBypass()
				err = child.copyUpDescendantsAtDepthLocked(ctx, ds, depth+1)
				child.dirMu.UnlockBypass()
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}
