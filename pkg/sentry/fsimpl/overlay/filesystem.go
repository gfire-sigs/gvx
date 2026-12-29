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
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

func isWhiteout(stat *linux.Statx) bool {
	return stat.Mode&linux.S_IFMT == linux.S_IFCHR && stat.RdevMajor == 0 && stat.RdevMinor == 0
}

// noPosixACLFilesystem is implemented by layer filesystems (such as EROFS)
// that never store POSIX ACL extended attributes, allowing lookupLocked to
// avoid two redundant GetPosixACLAt calls per cold dentry lookup.
type noPosixACLFilesystem interface {
	NoPosixACL() bool
}

// immutableReadOnlyFilesystem is implemented by layer filesystems (such as
// EROFS) whose inode metadata never changes after mount, allowing overlayfs to
// serve StatAt for uncopied lower non-directory files from cached lookup data.
type immutableReadOnlyFilesystem interface {
	ImmutableReadOnly() bool
}

// DrainDentryCache implements vfs.FilesystemImpl.DrainDentryCache.
func (fs *filesystem) DrainDentryCache(ctx context.Context) error {
	return linuxerr.EOPNOTSUPP
}

// Sync implements vfs.FilesystemImpl.Sync.
func (fs *filesystem) Sync(ctx context.Context) error {
	if fs.opts.UpperRoot.Ok() {
		return fs.opts.UpperRoot.Mount().Filesystem().Impl().Sync(ctx)
	}
	return nil
}

var dentrySlicePool = sync.Pool{
	New: func() any {
		ds := make([]*dentry, 0, 4) // arbitrary non-zero initial capacity
		return &ds
	},
}

func appendDentry(ds *[]*dentry, d *dentry) *[]*dentry {
	if ds == nil {
		ds = dentrySlicePool.Get().(*[]*dentry)
	}
	*ds = append(*ds, d)
	return ds
}

// Preconditions: ds != nil.
func putDentrySlice(ds *[]*dentry) {
	// Allow dentries to be GC'd.
	for i := range *ds {
		(*ds)[i] = nil
	}
	*ds = (*ds)[:0]
	dentrySlicePool.Put(ds)
}

// renameMuRUnlockAndCheckDrop calls fs.renameMu.RUnlock(), then calls
// dentry.checkDropLocked on all dentries in *dsp with fs.renameMu locked for
// writing.
//
// dsp is a pointer-to-pointer since defer evaluates its arguments immediately,
// but dentry slices are allocated lazily, and it's much easier to say "defer
// fs.renameMuRUnlockAndCheckDrop(&ds)" than "defer func() {
// fs.renameMuRUnlockAndCheckDrop(ds) }()" to work around this.
//
// +checklocksreleaseread:fs.renameMu
func (fs *filesystem) renameMuRUnlockAndCheckDrop(ctx context.Context, dsp **[]*dentry) {
	idx := fs.renameLockIndex()
	fs.renameMu.NestedRUnlock(idx)
	if *dsp == nil {
		return
	}
	ds := **dsp
	// Only go through calling dentry.checkDropLocked() (which requires
	// re-locking renameMu) for dentries that tryCacheUnused could not cache
	// under the leaf dentryCache mutex.
	var needLock []*dentry
	for _, d := range ds {
		if d.refs.Load() == 0 && !fs.tryCacheUnused(d) {
			needLock = append(needLock, d)
		}
	}
	if len(needLock) > 0 {
		fs.renameMu.NestedLock(idx)
		for _, d := range needLock {
			d.checkDropLocked(ctx)
		}
		fs.renameMu.NestedUnlock(idx)
	}
	putDentrySlice(*dsp)
}

// +checklocksrelease:fs.renameMu
func (fs *filesystem) renameMuUnlockAndCheckDrop(ctx context.Context, ds **[]*dentry) {
	idx := fs.renameLockIndex()
	if *ds == nil {
		fs.renameMu.NestedUnlock(idx)
		return
	}
	for _, d := range **ds {
		d.checkDropLocked(ctx)
	}
	fs.renameMu.NestedUnlock(idx)
	putDentrySlice(*ds)
}

// stepReadLocked resolves rp.Component() using only a read lock on d.dirMu
// when the child is already cached in d.children (or is "." or ".."). It
// returns hit=false on a cache miss so the caller can upgrade to a write lock.
//
// Preconditions:
//   - fs.renameMu must be locked.
//   - d.dirMu must be locked for reading.
//   - !rp.Done().
func (fs *filesystem) stepReadLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry) (*dentry, lookupLayer, bool, bool, error) {
	if !d.isDir() {
		return nil, lookupLayerNone, false, true, linuxerr.ENOTDIR
	}
	if err := d.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, lookupLayerNone, false, true, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		return d, d.topLookupLayer(), false, true, nil
	}
	if name == ".." {
		parent := d.parent.Load()
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, lookupLayerNone, false, true, err
		} else if isRoot || parent == nil {
			rp.Advance()
			return d, d.topLookupLayer(), false, true, nil
		}
		if err := rp.CheckMount(ctx, &parent.vfsd); err != nil {
			return nil, lookupLayerNone, false, true, err
		}
		rp.Advance()
		return parent, parent.topLookupLayer(), false, true, nil
	}
	if uint64(len(name)) > fs.maxFilenameLen {
		return nil, lookupLayerNone, false, true, linuxerr.ENAMETOOLONG
	}
	child, ok := d.children[name]
	if !ok {
		return nil, lookupLayerNone, false, false, nil
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		return nil, lookupLayerNone, false, true, err
	}
	if child.isSymlink() && rp.ShouldFollowSymlink() {
		target, err := child.readlink(ctx)
		if err != nil {
			return nil, lookupLayerNone, false, true, err
		}
		followedSymlink, err := rp.HandleSymlink(target)
		return d, child.topLookupLayer(), followedSymlink, true, err
	}
	rp.Advance()
	return child, child.topLookupLayer(), false, true, nil
}

// stepLocked resolves rp.Component() to an existing file, starting from the
// given directory.
//
// Dentries which may have a reference count of zero, and which therefore
// should be dropped once traversal is complete, are appended to ds.
//
// Preconditions:
//   - fs.renameMu must be locked.
//   - d.dirMu must be locked.
//   - !rp.Done().
func (fs *filesystem) stepLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry, ds **[]*dentry) (*dentry, lookupLayer, bool, error) {
	if !d.isDir() {
		return nil, lookupLayerNone, false, linuxerr.ENOTDIR
	}
	if err := d.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, lookupLayerNone, false, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		return d, d.topLookupLayer(), false, nil
	}
	if name == ".." {
		parent := d.parent.Load()
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, lookupLayerNone, false, err
		} else if isRoot || parent == nil {
			rp.Advance()
			return d, d.topLookupLayer(), false, nil
		}
		if err := rp.CheckMount(ctx, &parent.vfsd); err != nil {
			return nil, lookupLayerNone, false, err
		}
		rp.Advance()
		return parent, parent.topLookupLayer(), false, nil
	}
	if uint64(len(name)) > fs.maxFilenameLen {
		return nil, lookupLayerNone, false, linuxerr.ENAMETOOLONG
	}
	child, topLookupLayer, err := fs.getChildLocked(ctx, d, name, ds)
	if err != nil {
		return nil, topLookupLayer, false, err
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		return nil, lookupLayerNone, false, err
	}
	if child.isSymlink() && rp.ShouldFollowSymlink() {
		target, err := child.readlink(ctx)
		if err != nil {
			return nil, lookupLayerNone, false, err
		}
		followedSymlink, err := rp.HandleSymlink(target)
		return d, topLookupLayer, followedSymlink, err
	}
	rp.Advance()
	return child, topLookupLayer, false, nil
}

// Preconditions:
//   - fs.renameMu must be locked.
//   - d.dirMu must be locked.
func (fs *filesystem) getChildLocked(ctx context.Context, parent *dentry, name string, ds **[]*dentry) (*dentry, lookupLayer, error) {
	if child, ok := parent.children[name]; ok {
		return child, child.topLookupLayer(), nil
	}
	child, topLookupLayer, err := fs.lookupLocked(ctx, parent, name)
	if err != nil {
		return nil, topLookupLayer, err
	}
	if parent.children == nil {
		parent.children = make(map[string]*dentry)
	}
	parent.children[name] = child
	// child's refcount is initially 0, so it may be dropped after traversal.
	*ds = appendDentry(*ds, child)
	return child, topLookupLayer, nil
}

// Preconditions:
//   - fs.renameMu must be locked.
//   - parent.dirMu must be locked.
func (fs *filesystem) lookupLocked(ctx context.Context, parent *dentry, name string) (*dentry, lookupLayer, error) {
	childPath := fspath.Parse(name)
	child := fs.newDentry()
	topLookupLayer := lookupLayerNone
	var lookupErr error

	vfsObj := fs.vfsfs.VirtualFilesystem()
	parent.iterLayers(func(parentVD vfs.VirtualDentry, isUpper bool) bool {
		childVD, err := vfsObj.GetDentryAt(ctx, fs.creds, &vfs.PathOperation{
			Root:  parentVD,
			Start: parentVD,
			Path:  childPath,
		}, &vfs.GetDentryOptions{})
		if linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
			// The file doesn't exist on this layer. Proceed to the next one.
			return true
		}
		if err != nil {
			lookupErr = err
			return false
		}
		defer childVD.DecRef(ctx)

		mask := uint32(linux.STATX_TYPE)
		if topLookupLayer == lookupLayerNone {
			// Mode, UID, GID, and (for non-directories) inode number come from
			// the topmost layer on which the file exists.
			mask |= linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO
		}
		childPop := &vfs.PathOperation{
			Root:  childVD,
			Start: childVD,
		}
		// Request STATX_INO on lower layers too because merged directories use
		// the bottommost directory layer's (dev, ino) to key fs.dirInoCache.
		// The link count of the topmost lower file decides
		// child.landlockLinked. Not all layers report it.
		layerImpl := childVD.Mount().Filesystem().Impl()
		statMask := mask | linux.STATX_INO
		immutableLower := false
		if topLookupLayer == lookupLayerNone && !isUpper {
			if fs.opts.UpperRoot.Ok() {
				statMask |= linux.STATX_NLINK
			}
			if imm, ok := layerImpl.(immutableReadOnlyFilesystem); ok && imm.ImmutableReadOnly() {
				immutableLower = true
				statMask |= linux.STATX_BASIC_STATS
			}
		}
		stat, err := vfsObj.StatAt(ctx, fs.creds, childPop, &vfs.StatOptions{
			Mask: statMask,
		})
		if err != nil {
			lookupErr = err
			return false
		}
		if stat.Mask&mask != mask {
			lookupErr = linuxerr.EREMOTE
			return false
		}

		if isWhiteout(&stat) {
			// This is a whiteout, so it "doesn't exist" on this layer, and
			// layers below this one are ignored.
			if isUpper {
				topLookupLayer = lookupLayerUpperWhiteout
			}
			return false
		}
		isDir := stat.Mode&linux.S_IFMT == linux.S_IFDIR
		if topLookupLayer != lookupLayerNone && !isDir {
			// Directories are not merged with non-directory files from lower
			// layers; instead, layers including and below the first
			// non-directory file are ignored. (This file must be a directory
			// on previous layers, since lower layers aren't searched for
			// non-directory files.)
			return false
		}
		if stat.Mask&linux.STATX_INO == 0 {
			lookupErr = linuxerr.EREMOTE
			return false
		}

		// Update child to include this layer.
		childVD.IncRef()
		if isUpper {
			child.upperVD = childVD
			child.copiedUp = atomicbitops.FromUint32(1)
		} else {
			child.lowerVDs = append(child.lowerVDs, childVD)
		}
		if topLookupLayer == lookupLayerNone {
			if isUpper {
				topLookupLayer = lookupLayerUpper
			} else {
				topLookupLayer = lookupLayerLower
			}

			// Fetch POSIX ACLs unless the topmost layer never carries them.
			var acl, defaultACL *vfs.PosixACL
			if noACL, ok := layerImpl.(noPosixACLFilesystem); !ok || !noACL.NoPosixACL() {
				acl, err = vfsObj.GetPosixACLAt(ctx, fs.creds, childPop, vfs.AccessACL)
				if err != nil {
					lookupErr = err
					return false
				}
				defaultACL, err = vfsObj.GetPosixACLAt(ctx, fs.creds, childPop, vfs.DefaultACL)
				if err != nil {
					lookupErr = err
					return false
				}
			}

			child.mode = atomicbitops.FromUint32(uint32(stat.Mode))
			child.accessACL.Store(acl)
			child.defaultACL.Store(defaultACL)
			child.uid = atomicbitops.FromUint32(stat.UID)
			child.gid = atomicbitops.FromUint32(stat.GID)
			child.devMajor = atomicbitops.FromUint32(stat.DevMajor)
			child.devMinor = atomicbitops.FromUint32(stat.DevMinor)
			child.ino = atomicbitops.FromUint64(stat.Ino)
			child.landlockLinked = statMask&linux.STATX_NLINK != 0 && !isDir && stat.Mask&linux.STATX_NLINK != 0 && stat.Nlink > 1
			if immutableLower && !isDir {
				cachedStat := stat
				cachedStat.Attributes &^= linux.STATX_ATTR_MOUNT_ROOT
				cachedStat.AttributesMask &^= linux.STATX_ATTR_MOUNT_ROOT
				child.lowerStat = cachedStat
				child.hasLowerStat = true
			}
		}

		// For non-directory files, only the topmost layer that contains a file
		// matters.
		if !isDir {
			return false
		}

		// Directories use the lowest layer inode and device numbers to generate a
		// filesystem local inode number. This way the inode number does not change
		// after copy ups.
		child.devMajor = atomicbitops.FromUint32(stat.DevMajor)
		child.devMinor = atomicbitops.FromUint32(stat.DevMinor)
		child.ino = atomicbitops.FromUint64(stat.Ino)

		// Directories are merged with directories from lower layers if they
		// are not explicitly opaque.
		opaqueVal, err := vfsObj.GetXattrAt(ctx, fs.creds, &vfs.PathOperation{
			Root:  childVD,
			Start: childVD,
		}, &vfs.GetXattrOptions{
			Name: fs.xattrOpaque,
			Size: 1,
		})
		return !(err == nil && opaqueVal == "y")
	})

	if lookupErr != nil {
		child.destroyLocked(ctx)
		return nil, topLookupLayer, lookupErr
	}
	if !topLookupLayer.existsInOverlay() {
		child.destroyLocked(ctx)
		return nil, topLookupLayer, linuxerr.ENOENT
	}

	// Device and inode numbers were copied from the topmost layer above for
	// non-directories. They were copied from the bottommost layer for
	// directories. Override them if necessary. We can use RacyLoad() because
	// child is still being initialized.
	if child.isDir() {
		orig := layerDevNoAndIno{
			layerDevNumber: layerDevNumber{child.devMajor.RacyLoad(), child.devMinor.RacyLoad()},
			ino:            child.ino.RacyLoad(),
		}
		child.ino.Store(fs.newDirIno(orig))
		child.dirInoHash = orig
		child.devMajor = atomicbitops.FromUint32(fs.dirDevMajor)
		child.devMinor = atomicbitops.FromUint32(fs.dirDevMinor)
	} else if !child.upperVD.Ok() {
		childDevMinor, err := fs.getLowerDevMinor(child.devMajor.RacyLoad(), child.devMinor.RacyLoad())
		if err != nil {
			ctx.Infof("overlay.filesystem.lookupLocked: failed to map lower layer device number (%d, %d) to an overlay-specific device number: %v", child.devMajor.RacyLoad(), child.devMinor.RacyLoad(), err)
			child.destroyLocked(ctx)
			return nil, topLookupLayer, err
		}
		child.devMajor = atomicbitops.FromUint32(linux.UNNAMED_MAJOR)
		child.devMinor = atomicbitops.FromUint32(childDevMinor)
	}

	parent.IncRef()
	child.parent.Store(parent)
	child.name = name
	return child, topLookupLayer, nil
}

// lookupLayerLocked is similar to lookupLocked, but only returns information
// about the file rather than a dentry.
//
// Preconditions:
//   - fs.renameMu must be locked.
//   - parent.dirMu must be locked.
func (fs *filesystem) lookupLayerLocked(ctx context.Context, parent *dentry, name string) (lookupLayer, error) {
	childPath := fspath.Parse(name)
	lookupLayer := lookupLayerNone
	var lookupErr error

	parent.iterLayers(func(parentVD vfs.VirtualDentry, isUpper bool) bool {
		stat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
			Root:  parentVD,
			Start: parentVD,
			Path:  childPath,
		}, &vfs.StatOptions{
			Mask: linux.STATX_TYPE,
		})
		if linuxerr.Equals(linuxerr.ENOENT, err) || linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
			// The file doesn't exist on this layer. Proceed to the next
			// one.
			return true
		}
		if err != nil {
			lookupErr = err
			return false
		}
		if stat.Mask&linux.STATX_TYPE == 0 {
			// Linux's overlayfs tends to return EREMOTE in cases where a file
			// is unusable for reasons that are not better captured by another
			// errno.
			lookupErr = linuxerr.EREMOTE
			return false
		}
		if isWhiteout(&stat) {
			// This is a whiteout, so it "doesn't exist" on this layer, and
			// layers below this one are ignored.
			if isUpper {
				lookupLayer = lookupLayerUpperWhiteout
			}
			return false
		}
		// The file exists; we can stop searching.
		if isUpper {
			lookupLayer = lookupLayerUpper
		} else {
			lookupLayer = lookupLayerLower
		}
		return false
	})

	return lookupLayer, lookupErr
}

type lookupLayer int

const (
	// lookupLayerNone indicates that no file exists at the given path on the
	// upper layer, and is either whited out or does not exist on lower layers.
	// Therefore, the file does not exist in the overlay filesystem, and file
	// creation may proceed normally (if an upper layer exists).
	lookupLayerNone lookupLayer = iota

	// lookupLayerLower indicates that no file exists at the given path on the
	// upper layer, but exists on a lower layer. Therefore, the file exists in
	// the overlay filesystem, but must be copied-up before mutation.
	lookupLayerLower

	// lookupLayerUpper indicates that a non-whiteout file exists at the given
	// path on the upper layer. Therefore, the file exists in the overlay
	// filesystem, and is already copied-up.
	lookupLayerUpper

	// lookupLayerUpperWhiteout indicates that a whiteout exists at the given
	// path on the upper layer. Therefore, the file does not exist in the
	// overlay filesystem, and file creation must remove the whiteout before
	// proceeding.
	lookupLayerUpperWhiteout
)

func (ll lookupLayer) existsInOverlay() bool {
	return ll == lookupLayerLower || ll == lookupLayerUpper
}

// walkParentDirLocked resolves all but the last path component of rp to an
// existing directory, starting from the given directory (which is usually
// rp.Start().Impl().(*dentry)). It does not check that the returned directory
// is searchable by the provider of rp.
//
// Preconditions:
//   - fs.renameMu must be locked.
//   - !rp.Done().
func (fs *filesystem) walkParentDirLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry, ds **[]*dentry) (*dentry, error) {
	dirIdx := d.dirLockIndex(dirLockD1)
	for !rp.Final() {
		d.dirMu.NestedRLock(dirIdx)
		next, _, _, hit, err := fs.stepReadLocked(ctx, rp, d)
		d.dirMu.NestedRUnlock(dirIdx)
		if !hit {
			d.dirMu.NestedLock(dirIdx)
			next, _, _, err = fs.stepLocked(ctx, rp, d, ds)
			d.dirMu.NestedUnlock(dirIdx)
		}
		if err != nil {
			return nil, err
		}
		d = next
	}
	if !d.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// resolveLocked resolves rp to an existing file.
//
// Preconditions: fs.renameMu must be locked.
func (fs *filesystem) resolveLocked(ctx context.Context, rp *vfs.ResolvingPath, ds **[]*dentry) (*dentry, error) {
	d := rp.Start().Impl().(*dentry)
	dirIdx := d.dirLockIndex(dirLockD1)
	for !rp.Done() {
		d.dirMu.NestedRLock(dirIdx)
		next, _, _, hit, err := fs.stepReadLocked(ctx, rp, d)
		d.dirMu.NestedRUnlock(dirIdx)
		if !hit {
			d.dirMu.NestedLock(dirIdx)
			next, _, _, err = fs.stepLocked(ctx, rp, d, ds)
			d.dirMu.NestedUnlock(dirIdx)
		}
		if err != nil {
			return nil, err
		}
		d = next
	}
	if rp.MustBeDir() && !d.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

type createType int

const (
	createNonDirectory createType = iota
	createDirectory
	createSyntheticMountpoint
)

// doCreateAt checks that creating a file at rp is permitted, then invokes
// create to do so. check is a non-nil callback that makes operation-specific
// checks (including the Landlock check) before the parent directory is copied
// up: if checkBeforeWrite is true, doCreateAt calls check before checking that
// the caller may write the parent directory (as link(2) does for its
// cross-mount, protected-hard-link, and Landlock checks); otherwise doCreateAt
// calls check after the write-permission check.
//
// Preconditions:
//   - !rp.Done().
//   - For the final path component in rp, !rp.ShouldFollowSymlink().
//   - check != nil.
func (fs *filesystem) doCreateAt(ctx context.Context, rp *vfs.ResolvingPath, ct createType, checkBeforeWrite bool, check func(parent *dentry) error, create func(parent *dentry, name string, haveUpperWhiteout bool, ds **[]*dentry) error) error {
	if check == nil {
		panic("overlay.filesystem.doCreateAt called with nil check")
	}
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	start := rp.Start().Impl().(*dentry)
	parent, err := fs.walkParentDirLocked(ctx, rp, start, &ds)
	if err != nil {
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		return linuxerr.EEXIST
	}
	if uint64(len(name)) > fs.maxFilenameLen {
		return linuxerr.ENAMETOOLONG
	}
	if parent.vfsd.IsDead() {
		return linuxerr.ENOENT
	}

	if err := parent.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}

	dirIdx := parent.dirLockIndex(dirLockD1)
	parent.dirMu.NestedLock(dirIdx)
	defer parent.dirMu.NestedUnlock(dirIdx)

	// Determine if a file already exists at name.
	if _, ok := parent.children[name]; ok {
		return linuxerr.EEXIST
	}
	childLayer, err := fs.lookupLayerLocked(ctx, parent, name)
	if err != nil {
		return err
	}
	if childLayer.existsInOverlay() {
		return linuxerr.EEXIST
	}

	if ct == createNonDirectory && rp.MustBeDir() {
		return linuxerr.ENOENT
	}

	mnt := rp.Mount()
	if ct == createSyntheticMountpoint {
		if err := mnt.CheckBeginWrite(); err != nil {
			return err
		}
	} else if err := fs.checkBeginWrite(mnt); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if checkBeforeWrite {
		if err := check(parent); err != nil {
			return err
		}
	}
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	if !checkBeforeWrite {
		if err := check(parent); err != nil {
			return err
		}
	}
	// Ensure that the parent directory is copied-up so that we can create the
	// new file in the upper layer.
	if err := parent.copyUpMaybeSyntheticMountpointLocked(ctx, ct == createSyntheticMountpoint, false /* skipData */, false /* mayUnlockRenameMu */); err != nil {
		return err
	}

	// Finally create the new file.
	if err := create(parent, name, childLayer == lookupLayerUpperWhiteout, &ds); err != nil {
		return err
	}

	parent.dirents = nil
	ev := linux.IN_CREATE
	if ct != createNonDirectory {
		ev |= linux.IN_ISDIR
	}
	parent.watches.Notify(withDropList(ctx, &ds), name, uint32(ev), 0 /* cookie */, vfs.InodeEvent, false /* unlinked */)
	return nil
}

// CreateWhiteout creates a whiteout at pop. Whiteouts are created with
// character devices with device ID = 0.
//
// Preconditions: pop's parent directory has been copied up.
func CreateWhiteout(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, pop *vfs.PathOperation) error {
	major, minor := linux.DecodeDeviceID(linux.WHITEOUT_DEV)
	return vfsObj.MknodAt(ctx, creds, pop, &vfs.MknodOptions{
		Mode:     linux.S_IFCHR | linux.WHITEOUT_MODE,
		DevMajor: uint32(major),
		DevMinor: minor,
	})
}

// checkBeginWrite returns EROFS if fs has no upper layer, as for a read-only
// filesystem. Otherwise, it calls mnt.CheckBeginWrite().
//
// If checkBeginWrite returns nil, the caller must call mnt.EndWrite().
func (fs *filesystem) checkBeginWrite(mnt *vfs.Mount) error {
	if !fs.opts.UpperRoot.Ok() {
		return linuxerr.EROFS
	}
	return mnt.CheckBeginWrite()
}

func (fs *filesystem) cleanupRecreateWhiteout(ctx context.Context, vfsObj *vfs.VirtualFilesystem, pop *vfs.PathOperation) {
	if err := CreateWhiteout(ctx, vfsObj, fs.creds, pop); err != nil {
		panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to recreate whiteout after failed file creation: %v", err))
	}
}

// AccessAt implements vfs.Filesystem.Impl.AccessAt.
func (fs *filesystem) AccessAt(ctx context.Context, rp *vfs.ResolvingPath, creds *auth.Credentials, ats vfs.AccessTypes) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return err
	}
	if err := d.checkPermissions(creds, ats); err != nil {
		return err
	}
	if err := vfs.CheckMountAccess(rp, ats, linux.FileMode(d.mode.Load())); err != nil {
		return err
	}
	if !ats.MayWrite() {
		// Not requesting write permission.  Allow it.
		return nil
	}
	// copyMu may not be held, so read the atomic copied-up flag rather than upperVD.
	if !d.isCopiedUp() && !d.canBeCopiedUp() {
		// A lower layer file that can not be copied up, can not be written to.
		// Error out here. Don't give the application false hopes.
		return linuxerr.EACCES
	}
	return nil
}

// BoundEndpointAt implements vfs.FilesystemImpl.BoundEndpointAt.
func (fs *filesystem) BoundEndpointAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.BoundEndpointOptions) (transport.BoundEndpoint, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return nil, err
	}
	if err := d.checkBoundEndpointPermissions(rp.Credentials()); err != nil {
		return nil, err
	}
	layerVD := d.topLayer()
	return fs.vfsfs.VirtualFilesystem().BoundEndpointAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  layerVD,
		Start: layerVD,
	}, &opts)
}

// GetDentryAt implements vfs.FilesystemImpl.GetDentryAt.
func (fs *filesystem) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return nil, err
	}
	if opts.CheckSearchable {
		if !d.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		if err := d.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
			return nil, err
		}
	}
	if opts.CheckReadable {
		if err := d.checkPermissions(rp.Credentials(), vfs.MayRead); err != nil {
			return nil, err
		}
	}
	d.IncRef()
	return &d.vfsd, nil
}

// GetParentDentryAt implements vfs.FilesystemImpl.GetParentDentryAt.
func (fs *filesystem) GetParentDentryAt(ctx context.Context, rp *vfs.ResolvingPath) (*vfs.Dentry, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	start := rp.Start().Impl().(*dentry)
	d, err := fs.walkParentDirLocked(ctx, rp, start, &ds)
	if err != nil {
		return nil, err
	}
	d.IncRef()
	return &d.vfsd, nil
}

// LinkAt implements vfs.FilesystemImpl.LinkAt.
func (fs *filesystem) LinkAt(ctx context.Context, rp *vfs.ResolvingPath, vd vfs.VirtualDentry) error {
	return fs.doCreateAt(ctx, rp, createNonDirectory, true /* checkBeforeWrite */, func(parent *dentry) error {
		if rp.Mount() != vd.Mount() {
			return linuxerr.EXDEV
		}
		old := vd.Dentry().Impl().(*dentry)
		// Make the protected-hard-link check on the overlay file with the
		// caller's credentials, before anything is copied up.
		mode := linux.FileMode(old.mode.Load())
		if err := old.checkLinkPermissions(rp.Credentials(), mode); err != nil {
			return err
		}
		return rp.CheckLandlockLink(ctx, &parent.vfsd, &old.vfsd, mode)
	}, func(parent *dentry, childName string, haveUpperWhiteout bool, ds **[]*dentry) error {
		old := vd.Dentry().Impl().(*dentry)
		if old.isDir() {
			return linuxerr.EPERM
		}
		if err := old.copyUpLocked(ctx); err != nil {
			return err
		}
		vfsObj := fs.vfsfs.VirtualFilesystem()
		newpop := vfs.PathOperation{
			Root:  parent.upperVD,
			Start: parent.upperVD,
			Path:  fspath.Parse(childName),
		}
		if haveUpperWhiteout {
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &newpop); err != nil {
				return err
			}
		}
		createCreds := parent.credsForCreate(rp.Credentials(), parent.isSGIDSet())
		if err := vfsObj.LinkAt(old.scratchUpperCtx(ctx), createCreds, &vfs.PathOperation{
			Root:  old.upperVD,
			Start: old.upperVD,
		}, &newpop); err != nil {
			if haveUpperWhiteout {
				fs.cleanupRecreateWhiteout(ctx, vfsObj, &newpop)
			}
			return err
		}
		old.watches.Notify(withDropList(ctx, ds), "", linux.IN_ATTRIB, 0 /* cookie */, vfs.InodeEvent, false /* unlinked */)
		return nil
	})
}

// MkdirAt implements vfs.FilesystemImpl.MkdirAt.
func (fs *filesystem) MkdirAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MkdirOptions) error {
	ct := createDirectory
	if opts.ForSyntheticMountpoint {
		ct = createSyntheticMountpoint
	}
	return fs.doCreateAt(ctx, rp, ct, false /* checkBeforeWrite */, func(parent *dentry) error {
		return rp.CheckLandlockCreate(ctx, &parent.vfsd, linux.ModeDirectory)
	}, func(parent *dentry, childName string, haveUpperWhiteout bool, ds **[]*dentry) error {
		vfsObj := fs.vfsfs.VirtualFilesystem()
		pop := vfs.PathOperation{
			Root:  parent.upperVD,
			Start: parent.upperVD,
			Path:  fspath.Parse(childName),
		}
		if haveUpperWhiteout {
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &pop); err != nil {
				return err
			}
		}
		sgidSet := parent.isSGIDSet()
		if sgidSet {
			// Directories inherit the SGID bit.
			opts.Mode |= linux.ModeSetGID
		}
		createCreds := parent.credsForCreate(rp.Credentials(), sgidSet)
		if err := vfsObj.MkdirAt(ctx, createCreds, &pop, &opts); err != nil {
			if haveUpperWhiteout {
				fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
			}
			return err
		}

		if haveUpperWhiteout {
			// A whiteout is being replaced with this new directory. There may be
			// directories on lower layers (previously hidden by the whiteout) that
			// the new directory should not be merged with, so mark as opaque.
			// See fs/overlayfs/dir.c:ovl_create_over_whiteout() -> ovl_set_opaque().
			if err := vfsObj.SetXattrAt(ctx, fs.creds, &pop, &vfs.SetXattrOptions{
				Name:  fs.xattrOpaque,
				Value: "y",
			}); err != nil {
				if cleanupErr := vfsObj.RmdirAt(ctx, fs.creds, &pop); cleanupErr != nil {
					panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to delete upper layer directory after MkdirAt set-opaque failure: %v", cleanupErr))
				} else {
					fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
				}
				return err
			}
		} else if len(parent.lowerVDs) > 0 {
			// If haveUpperWhiteout is false and the parent is merged, then we should
			// apply an optimization. We know that nothing exists on the parent's
			// lower layers. Otherwise doCreateAt() would have failed with EEXIST.
			// Mark the new directory opaque to avoid unnecessary lower lookups in
			// fs.lookupLocked(). Allow it to fail since this is an optimization.
			// See fs/overlayfs/dir.c:ovl_create_upper() -> ovl_set_opaque().
			_ = vfsObj.SetXattrAt(ctx, fs.creds, &pop, &vfs.SetXattrOptions{
				Name:  fs.xattrOpaque,
				Value: "y",
			})
		}
		return nil
	})
}

// MknodAt implements vfs.FilesystemImpl.MknodAt.
func (fs *filesystem) MknodAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MknodOptions) error {
	return fs.doCreateAt(ctx, rp, createNonDirectory, false /* checkBeforeWrite */, func(parent *dentry) error {
		return rp.CheckLandlockMknod(ctx, &parent.vfsd, &opts)
	}, func(parent *dentry, childName string, haveUpperWhiteout bool, ds **[]*dentry) error {
		// Disallow attempts to create whiteouts.
		if opts.Mode&linux.S_IFMT == linux.S_IFCHR && opts.DevMajor == 0 && opts.DevMinor == 0 {
			return linuxerr.EPERM
		}
		vfsObj := fs.vfsfs.VirtualFilesystem()
		pop := vfs.PathOperation{
			Root:  parent.upperVD,
			Start: parent.upperVD,
			Path:  fspath.Parse(childName),
		}
		if haveUpperWhiteout {
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &pop); err != nil {
				return err
			}
		}
		sgidSet := parent.isSGIDSet()
		createCreds := parent.credsForCreate(rp.Credentials(), sgidSet)
		opts.Mode = parent.scratchCreateMode(rp.Credentials(), opts.Mode, sgidSet)
		if err := vfsObj.MknodAt(ctx, createCreds, &pop, &opts); err != nil {
			if haveUpperWhiteout {
				fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
			}
			return err
		}
		return nil
	})
}

// OpenAt implements vfs.FilesystemImpl.OpenAt.
func (fs *filesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	mayCreate := opts.Flags&linux.O_CREAT != 0
	mustCreate := opts.Flags&(linux.O_CREAT|linux.O_EXCL) == (linux.O_CREAT | linux.O_EXCL)

	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	unlocked := false
	unlock := func() {
		if !unlocked {
			fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
			unlocked = true
		}
	}
	defer unlock()

	start := rp.Start().Impl().(*dentry)
	if rp.Done() {
		if mayCreate && rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		// The start is a file if the path ends at the root of a file bind
		// mount or at a magic link to a file.
		if rp.MustBeDir() && !start.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		// ensureOpenableLocked may release renameMu, so pin the dentry first.
		start.IncRef()
		err := start.ensureOpenableLocked(ctx, rp, &opts)
		unlock()
		defer start.DecRef(ctx)
		if err != nil {
			return nil, err
		}
		return start.openCopiedUp(ctx, rp, &opts)
	}

afterTrailingSymlink:
	parent, err := fs.walkParentDirLocked(ctx, rp, start, &ds)
	if err != nil {
		return nil, err
	}
	// Check for search permission in the parent directory.
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, err
	}
	// Reject attempts to open directories with O_CREAT.
	if mayCreate && rp.MustBeDir() {
		return nil, linuxerr.EISDIR
	}
	// Determine whether or not we need to create a file. Fast-path warm lookups
	// under a shared dirMu read lock before falling back to an exclusive write lock.
	dirIdx := parent.dirLockIndex(dirLockD1)
	parent.dirMu.NestedRLock(dirIdx)
	child, topLookupLayer, followedSymlink, hit, err := fs.stepReadLocked(ctx, rp, parent)
	parent.dirMu.NestedRUnlock(dirIdx)
	if !hit {
		parent.dirMu.NestedLock(dirIdx)
		child, topLookupLayer, followedSymlink, err = fs.stepLocked(ctx, rp, parent, &ds)
		if !followedSymlink && linuxerr.Equals(linuxerr.ENOENT, err) && mayCreate {
			fd, err := fs.createAndOpenLocked(ctx, rp, parent, &opts, &ds, topLookupLayer == lookupLayerUpperWhiteout)
			parent.dirMu.NestedUnlock(dirIdx)
			return fd, err
		}
		parent.dirMu.NestedUnlock(dirIdx)
	}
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
	if err != nil {
		return nil, err
	}
	if mustCreate {
		return nil, linuxerr.EEXIST
	}
	if rp.MustBeDir() && !child.isDir() {
		return nil, linuxerr.ENOTDIR
	}
	// ensureOpenableLocked may release renameMu, so pin the dentry first.
	child.IncRef()
	err = child.ensureOpenableLocked(ctx, rp, &opts)
	unlock()
	defer child.DecRef(ctx)
	if err != nil {
		return nil, err
	}
	return child.openCopiedUp(ctx, rp, &opts)
}

// ensureOpenableLocked may temporarily release filesystem.renameMu while
// copying d's data up; see copyUpForWriteLocked.
//
// Preconditions: filesystem.renameMu must be locked for reading, and the
// caller must hold a reference on d.
func (d *dentry) ensureOpenableLocked(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) error {
	ats := vfs.AccessTypesForOpenFlags(opts)
	mode := linux.FileMode(d.mode.Load())
	if err := vfs.CheckOpenFileType(mode, opts); err != nil {
		return err
	}
	if mode.FileType() == linux.ModeRegular && ats.MayWrite() && !d.fs.opts.UpperRoot.Ok() {
		// An overlay without an upper layer is a read-only filesystem.
		return linuxerr.EROFS
	}
	if err := d.checkPermissions(rp.Credentials(), ats); err != nil {
		return err
	}
	// CheckOpenExistingFile rejects writes to a file that is currently being
	// executed. This must happen before copy-up, since copying up would
	// otherwise create a fresh upper file with a zero write count and silently
	// bypass the check.
	if err := rp.CheckOpenExistingFile(ctx, &d.vfsd, mode, true /* copiesUpForWrite */, opts); err != nil {
		return err
	}
	if ftype := linux.FileMode(d.mode.Load()).FileType(); (ftype == linux.ModeCharacterDevice || ftype == linux.ModeBlockDevice) && rp.Mount().Options().Flags.NoDev {
		return linuxerr.EACCES
	}
	if d.isDir() {
		if opts.Flags&linux.O_DIRECT != 0 {
			return linuxerr.EINVAL
		}
		return nil
	}

	if !ats.MayWrite() {
		return nil
	}
	// copyMu may not be held, so read the atomic copied-up flag rather than upperVD.
	if !d.isCopiedUp() && !d.canBeCopiedUp() {
		return linuxerr.EPERM
	}
	if linux.FileMode(d.mode.Load()).IsSpecialFile() {
		return nil
	}

	// Copy up!
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	if opts.Flags&linux.O_TRUNC != 0 {
		if err := d.copyUpForTruncateLocked(ctx); err != nil {
			return err
		}
	} else if err := d.copyUpForWriteLocked(ctx); err != nil {
		return err
	}
	return d.scratchClearPrivsOnWriteOpen(ctx, rp.Credentials())
}

// Preconditions: If vfs.AccessTypesForOpenFlags(opts).MayWrite() and d is not a
// special file, then d has been copied up.
func (d *dentry) openCopiedUp(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	mnt := rp.Mount()

	// Directory FDs open FDs from each layer when directory entries are read,
	// so they don't require opening an FD from d.topLayer() up front. The
	// open still needs LANDLOCK_ACCESS_FS_READ_DIR on the topmost layer
	// directory, whatever its flags.
	ftype := d.mode.Load() & linux.S_IFMT
	if ftype == linux.S_IFDIR {
		if err := d.fs.checkLayerAccess(ctx, d.topLayer(), linux.LANDLOCK_ACCESS_FS_READ_DIR); err != nil {
			return nil, err
		}
		fd := &directoryFD{}
		fd.LockFD.Init(&d.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, &d.vfsd, &vfs.FileDescriptionOptions{
			UseDentryMetadata: true,
		}); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil
	}

	layerVD, isUpper := d.topLayerInfo()
	if ftype == linux.S_IFREG {
		if err := d.fs.checkLayerOpen(ctx, layerVD, opts); err != nil {
			return nil, err
		}
	}
	layerFD, err := rp.VirtualFilesystem().OpenAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  layerVD,
		Start: layerVD,
	}, opts)
	if err != nil {
		return nil, err
	}
	if ftype != linux.S_IFREG {
		return layerFD, nil
	}
	layerFlags := layerFD.StatusFlags()
	layerFDOpts := layerFD.Options()
	return d.fs.initRegularFileFD(ctx, rp, mnt, d, isUpper, layerFD, layerFlags, &layerFDOpts)
}

// Preconditions:
//   - parent.dirMu must be locked.
//   - parent does not already contain a child named rp.Component().
func (fs *filesystem) createAndOpenLocked(ctx context.Context, rp *vfs.ResolvingPath, parent *dentry, opts *vfs.OpenOptions, ds **[]*dentry, haveUpperWhiteout bool) (*vfs.FileDescription, error) {
	if !fs.opts.UpperRoot.Ok() {
		// An overlay without an upper layer is a read-only filesystem.
		return nil, linuxerr.EROFS
	}
	creds := rp.Credentials()
	if err := parent.checkPermissions(creds, vfs.MayWrite); err != nil {
		return nil, err
	}
	if parent.vfsd.IsDead() {
		return nil, linuxerr.ENOENT
	}
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return nil, err
	}
	defer mnt.EndWrite()
	if err := rp.CheckLandlockCreateOpen(ctx, &parent.vfsd, opts); err != nil {
		return nil, err
	}

	if err := parent.copyUpLocked(ctx); err != nil {
		return nil, err
	}

	vfsObj := fs.vfsfs.VirtualFilesystem()
	childName := rp.Component()
	pop := vfs.PathOperation{
		Root:  parent.upperVD,
		Start: parent.upperVD,
		Path:  fspath.Parse(childName),
	}
	// Unlink the whiteout if it exists.
	if haveUpperWhiteout {
		if err := vfsObj.UnlinkAt(ctx, fs.creds, &pop); err != nil {
			log.Warningf("overlay.filesystem.createAndOpenLocked: failed to unlink whiteout: %v", err)
			return nil, err
		}
	}
	// Create the file on the upper layer, and get an FD representing it.
	sgidSet := parent.isSGIDSet()
	createCreds := parent.credsForCreate(creds, sgidSet)
	upperFD, err := vfsObj.OpenAt(ctx, createCreds, &pop, &vfs.OpenOptions{
		Flags: opts.Flags&^vfs.FileCreationFlags | linux.O_CREAT | linux.O_EXCL,
		Mode:  parent.scratchCreateMode(creds, opts.Mode, sgidSet),
	})
	if err != nil {
		if haveUpperWhiteout {
			fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
		}
		return nil, err
	}

	// Re-lookup to get a dentry representing the new file, which is needed for
	// the returned FD.
	child, _, err := fs.getChildLocked(ctx, parent, childName, ds)
	if err != nil {
		if cleanupErr := vfsObj.UnlinkAt(ctx, fs.creds, &pop); cleanupErr != nil {
			panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to delete upper layer file after OpenAt(O_CREAT) dentry lookup failure: %v", cleanupErr))
		} else if haveUpperWhiteout {
			fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
		}
		return nil, err
	}
	// Finally construct the overlay FD. Below this point, we don't perform
	// cleanup (the file was created successfully even if we can no longer open
	// it for some reason).
	parent.dirents = nil
	// Like any layer open, the open of the new upper file needs the rights
	// that fs's creator's domain grants. A denied open leaves the new file in
	// place, so watchers are still told about it.
	if err := fs.checkLayerOpen(ctx, upperFD.VirtualDentry(), opts); err != nil {
		upperFD.DecRef(ctx)
		parent.watches.Notify(withDropList(ctx, ds), childName, linux.IN_CREATE, 0 /* cookie */, vfs.PathEvent, false /* unlinked */)
		return nil, err
	}
	upperFlags := upperFD.StatusFlags()
	upperFDOpts := upperFD.Options()
	vfsfd, err := fs.initRegularFileFD(ctx, rp, mnt, child, true, upperFD, upperFlags, &upperFDOpts)
	if err != nil {
		return nil, err
	}
	parent.watches.Notify(withDropList(ctx, ds), childName, linux.IN_CREATE, 0 /* cookie */, vfs.PathEvent, false /* unlinked */)
	vfsfd.SetCreated()
	return vfsfd, nil
}

// ReadlinkAt implements vfs.FilesystemImpl.ReadlinkAt.
func (fs *filesystem) ReadlinkAt(ctx context.Context, rp *vfs.ResolvingPath) (string, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return "", err
	}
	layerVD := d.topLayer()
	return fs.vfsfs.VirtualFilesystem().ReadlinkAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  layerVD,
		Start: layerVD,
	})
}

// RenameAt implements vfs.FilesystemImpl.RenameAt.
func (fs *filesystem) RenameAt(ctx context.Context, rp *vfs.ResolvingPath, oldParentVD vfs.VirtualDentry, oldName string, opts vfs.RenameOptions) error {
	// Resolve newParent first to verify that it's on this Mount.
	var ds *[]*dentry
	fs.renameMu.NestedLock(fs.renameLockIndex())
	// We need to DecRef outside of fs.mu because forgetting a dead mountpoint
	// could result in this filesystem being released which acquires fs.mu.
	var toDecRef []refs.RefCounter
	defer func() {
		for _, ref := range toDecRef {
			ref.DecRef(ctx)
		}
	}()
	defer fs.renameMuUnlockAndCheckDrop(ctx, &ds)
	newParent, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &ds)
	if err != nil {
		return err
	}

	if err := vfs.CheckRenameFlags(opts.Flags); err != nil {
		return err
	}
	exchange := opts.Flags&linux.RENAME_EXCHANGE != 0

	newName := rp.Component()
	if newName == "." || newName == ".." {
		if opts.Flags&linux.RENAME_NOREPLACE != 0 {
			return linuxerr.EEXIST
		}
		return linuxerr.EBUSY
	}
	if uint64(len(newName)) > fs.maxFilenameLen {
		return linuxerr.ENAMETOOLONG
	}
	// Do not check for newName length, since different filesystem
	// implementations impose different name limits. upperfs.RenameAt() will fail
	// appropriately if it has to.
	mnt := rp.Mount()
	if mnt != oldParentVD.Mount() {
		return linuxerr.EXDEV
	}
	if err := fs.checkBeginWrite(mnt); err != nil {
		return err
	}
	defer mnt.EndWrite()

	oldParent := oldParentVD.Dentry().Impl().(*dentry)
	creds := rp.Credentials()
	// Write permission on oldParent is checked after the Landlock check, as
	// on Linux.
	if err := oldParent.checkPermissions(creds, vfs.MayExec); err != nil {
		return err
	}
	if oldParent != newParent {
		// Check search permission before either name is looked up, so that a
		// rename into a directory that the caller cannot search reveals
		// nothing about the names in it.
		if err := newParent.checkPermissions(creds, vfs.MayExec); err != nil {
			return err
		}
	}
	// We need a dentry representing the renamed file since, if it's a
	// directory, we need to check for write permission on it.
	oldDirIdx := oldParent.dirLockIndex(dirLockD1)
	oldParent.dirMu.NestedLock(oldDirIdx)
	defer oldParent.dirMu.NestedUnlock(oldDirIdx)
	renamed, _, err := fs.getChildLocked(ctx, oldParent, oldName, &ds)
	if err != nil {
		return err
	}
	if renamed.isDir() {
		if renamed == newParent || genericIsAncestorDentry(fs, renamed, newParent) {
			return linuxerr.EINVAL
		}
	} else {
		if !exchange && (opts.MustBeDir || rp.MustBeDir()) {
			return linuxerr.ENOTDIR
		}
	}

	if oldParent != newParent {
		newDirIdx := newParent.dirLockIndex(dirLockD1New)
		newParent.dirMu.NestedLock(newDirIdx)
		defer newParent.dirMu.NestedUnlock(newDirIdx)
	}
	if oldParent.vfsd.IsDead() || newParent.vfsd.IsDead() {
		return linuxerr.ENOENT
	}
	var (
		replaced      *dentry
		replacedVFSD  *vfs.Dentry
		replacedLayer lookupLayer
		whiteouts     map[string]bool
	)
	replaced, replacedLayer, err = fs.getChildLocked(ctx, newParent, newName, &ds)
	if err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
		return err
	}
	if replaced != nil && opts.Flags&linux.RENAME_NOREPLACE != 0 {
		return linuxerr.EEXIST
	}
	if replaced == nil && exchange {
		// RENAME_EXCHANGE requires that the target file exist.
		return linuxerr.ENOENT
	}
	var replacedType linux.FileMode
	if replaced != nil {
		// Exchanging a file with an ancestor directory would disconnect the
		// latter from the tree, and replacing an ancestor directory would
		// replace a directory that is not empty.
		if genericIsAncestorDentry(fs, replaced, renamed) {
			if exchange {
				return linuxerr.EINVAL
			}
			return linuxerr.ENOTEMPTY
		}
		if exchange {
			// The exchanged files may differ in type, but a trailing slash
			// on either name requires a directory on that side.
			if rp.MustBeDir() && !replaced.isDir() {
				return linuxerr.ENOTDIR
			}
			if opts.MustBeDir && !renamed.isDir() {
				return linuxerr.ENOTDIR
			}
		}
		replacedVFSD = &replaced.vfsd
		replacedType = linux.FileMode(replaced.mode.Load())
	}
	if err := rp.CheckLandlockRename(ctx, &oldParent.vfsd, &newParent.vfsd, &renamed.vfsd, replacedVFSD, linux.FileMode(renamed.mode.Load()), replacedType, opts.Flags); err != nil {
		return err
	}
	// Renaming a file over itself or over another hard link to the same file
	// does nothing. This succeeds without write permission on either parent
	// directory.
	if oldParent == newParent && oldName == newName {
		return nil
	}
	if replaced != nil && !renamed.isDir() && renamed.isCopiedUp() && replaced.isCopiedUp() &&
		renamed.ino.Load() == replaced.ino.Load() && renamed.devMinor.Load() == replaced.devMinor.Load() && renamed.devMajor.Load() == replaced.devMajor.Load() {
		// renamed and replaced are hard links to the same upper layer file.
		// Hard links to the same lower layer file are distinct files in the
		// overlay.
		return nil
	}
	if err := oldParent.checkPermissions(creds, vfs.MayWrite); err != nil {
		return err
	}
	if err := oldParent.mayDelete(creds, renamed); err != nil {
		return err
	}
	if oldParent != newParent {
		if renamed.isDir() {
			// Writability is needed to change renamed's "..".
			if err := renamed.checkPermissions(creds, vfs.MayWrite); err != nil {
				return err
			}
		}
		if err := newParent.checkPermissions(creds, vfs.MayWrite); err != nil {
			return err
		}
	}
	if replaced != nil {
		if err := newParent.mayDelete(creds, replaced); err != nil {
			return err
		}
		if exchange {
			if oldParent != newParent && replaced.isDir() {
				// Writability is needed to change replaced's "..".
				if err := replaced.checkPermissions(creds, vfs.MayWrite); err != nil {
					return err
				}
			}
		} else if replaced.isDir() {
			if !renamed.isDir() {
				return linuxerr.EISDIR
			}
			// replaced must also be empty, which is checked below.
		} else {
			if rp.MustBeDir() || renamed.isDir() {
				return linuxerr.ENOTDIR
			}
		}
	}

	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)

	// Check for errors in the same order as Linux's
	// fs/overlayfs/dir.c:ovl_rename_start() and ovl_rename_upper(), and before
	// copying up any descendants.
	var earlyErr error
	if opts.Flags&linux.RENAME_WHITEOUT != 0 {
		// As on Linux, an unsupported flag is reported after permission,
		// target type, same-file and mount point checks, and before
		// ENOTEMPTY.
		earlyErr = linuxerr.EINVAL
	} else if !fs.canMove(renamed) || (exchange && !fs.canMove(replaced)) {
		earlyErr = linuxerr.EXDEV
	} else if !exchange && replaced != nil && replaced.isDir() {
		// replaced must be empty, apart from whiteouts.
		replacedDirIdx := replaced.dirLockIndex(dirLockD1Replaced)
		replaced.dirMu.NestedLock(replacedDirIdx)
		defer replaced.dirMu.NestedUnlock(replacedDirIdx)
		whiteouts, earlyErr = replaced.collectWhiteoutsForRmdirLocked(ctx)
	}
	// Fail if a moved directory can't be marked opaque. This comes after
	// the emptiness check, similar to Linux's ovl_rename_upper().
	if earlyErr == nil && (!fs.canMoveInto(renamed, newParent) || (exchange && !fs.canMoveInto(replaced, oldParent))) {
		earlyErr = linuxerr.EXDEV
	}
	if earlyErr != nil {
		// Return EBUSY for a mount point before any of these errors, similar
		// to Linux's vfs_rename(). PrepareRenameDentry() below checks again
		// for the rename itself.
		handle, err := vfsObj.PrepareRenameDentry(mntns, &renamed.vfsd, replacedVFSD)
		if err != nil {
			return err
		}
		vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
		return earlyErr
	}

	// renamed and oldParent need to be copied-up before they're renamed on the
	// upper layer.
	if err := renamed.copyUpLocked(ctx); err != nil {
		return err
	}
	// If renamed is a directory, all of its descendants need to be copied-up
	// before they're renamed on the upper layer.
	if renamed.isDir() {
		if err := renamed.copyUpDescendantsLocked(ctx, &ds); err != nil {
			return err
		}
	}
	// newParent must be copied-up before it can contain renamed on the upper
	// layer.
	if err := newParent.copyUpLocked(ctx); err != nil {
		return err
	}
	if exchange {
		// replaced is also renamed on the upper layer, so it (and all of its
		// descendants if it's a directory) must be copied-up too.
		if err := replaced.copyUpLocked(ctx); err != nil {
			return err
		}
		if replaced.isDir() {
			replacedDirIdx := replaced.dirLockIndex(dirLockD1Replaced)
			replaced.dirMu.NestedLock(replacedDirIdx)
			err := replaced.copyUpDescendantsLocked(ctx, &ds)
			replaced.dirMu.NestedUnlock(replacedDirIdx)
			if err != nil {
				return err
			}
		}
	} else if replaced != nil {
		// replaced doesn't need to be copied-up, but we do need to serialize
		// with copy-up. Holding renameMu for writing should be sufficient, but
		// out of an abundance of caution...
		replaced.copyMu.RLock()
		defer replaced.copyMu.RUnlock()
	}

	handle, err := vfsObj.PrepareRenameDentry(mntns, &renamed.vfsd, replacedVFSD)
	if err != nil {
		return err
	}

	newpop := vfs.PathOperation{
		Root:  newParent.upperVD,
		Start: newParent.upperVD,
		Path:  fspath.Parse(newName),
	}

	needRecreateWhiteouts := false
	cleanupRecreateWhiteouts := func() {
		if !needRecreateWhiteouts {
			return
		}
		for whiteoutName, whiteoutUpper := range whiteouts {
			if !whiteoutUpper {
				continue
			}
			if err := CreateWhiteout(ctx, vfsObj, fs.creds, &vfs.PathOperation{
				Root:  replaced.upperVD,
				Start: replaced.upperVD,
				Path:  fspath.Parse(whiteoutName),
			}); err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
				panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to recreate deleted whiteout after RenameAt failure: %v", err))
			}
		}
	}
	oldpop := vfs.PathOperation{
		Root:  oldParent.upperVD,
		Start: oldParent.upperVD,
		Path:  fspath.Parse(oldName),
	}
	// Set the opaque xattr on a pure upper directory before the rename,
	// as Linux does in fs/overlayfs/dir.c:ovl_rename_upper(). Merge
	// directories are handled after the rename below, since setting this on
	// the source before RenameAt would leave it opaque if RenameAt fails.
	if renamed.isDir() && len(renamed.lowerVDs) == 0 && len(newParent.lowerVDs) > 0 {
		if err := fs.checkSetOpaque(ctx, vfsObj, &oldpop); err != nil {
			vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
			return err
		}
	}
	// With RENAME_EXCHANGE, replaced moves into oldParent, so the same applies
	// to it. If this fails, renamed is left opaque, which is harmless since
	// it's pure upper. Linux does the same.
	if exchange && replaced.isDir() && len(replaced.lowerVDs) == 0 && len(oldParent.lowerVDs) > 0 {
		if err := fs.checkSetOpaque(ctx, vfsObj, &newpop); err != nil {
			vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
			return err
		}
	}

	if !exchange && renamed.isDir() {
		if replacedLayer == lookupLayerUpper {
			// Remove whiteouts from the directory being replaced.
			needRecreateWhiteouts = true
			for whiteoutName, whiteoutUpper := range whiteouts {
				if !whiteoutUpper {
					continue
				}
				if err := vfsObj.UnlinkAt(ctx, fs.creds, &vfs.PathOperation{
					Root:  replaced.upperVD,
					Start: replaced.upperVD,
					Path:  fspath.Parse(whiteoutName),
				}); err != nil {
					vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
					cleanupRecreateWhiteouts()
					return err
				}
			}
		} else if replacedLayer == lookupLayerUpperWhiteout {
			// We need to explicitly remove the whiteout since otherwise rename
			// on the upper layer will fail with ENOTDIR.
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &newpop); err != nil {
				vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
				return err
			}
		}
	}

	// Clear the RENAME_NOREPLACE flag. We already verified above that replaced
	// is nil if this flag is set. Other filesystem implementations are not aware
	// of whiteouts and may fail with EEXIST if a whiteout exists at newName.
	opts.Flags &^= linux.RENAME_NOREPLACE
	// Essentially no gVisor filesystem supports RENAME_WHITEOUT, so just do a
	// regular rename and create the whiteout at the origin manually. Unlike
	// RENAME_WHITEOUT, this isn't atomic with respect to other users of the
	// upper filesystem, but this is already the case for virtually all other
	// overlay filesystem operations too.
	// Caller permissions were checked above. Like Linux's ovl_rename(), use
	// fs.creds here so hidden upper objects (e.g. whiteouts) aren't checked.
	if err := vfsObj.RenameAt(ctx, fs.creds, &oldpop, &newpop, &opts); err != nil {
		vfsObj.AbortRenameDentry(&handle, &renamed.vfsd, replacedVFSD)
		cleanupRecreateWhiteouts()
		return err
	}

	if exchange {
		// Below this point, renamed is at newpop and replaced is at oldpop.
		// Commit the exchange, update the overlay filesystem tree, and abandon
		// attempts to recover from errors.
		vfsObj.RenameBegin(&handle)
		genericSetParentAndName(fs, renamed, newParent, newName)
		genericSetParentAndName(fs, replaced, oldParent, oldName)
		// References held by renamed and replaced on their parents are
		// exchanged as well; the counts on each parent are unchanged.
		oldParent.children[oldName] = replaced
		newParent.children[newName] = renamed
		oldParent.dirents = nil
		newParent.dirents = nil
		vfsObj.CommitRenameExchangeDentry(&handle, &renamed.vfsd, replacedVFSD)

		// gVisor does not support redirect_dir, so merge directories must be
		// made opaque after they are moved to prevent lower layers from being
		// merged into the destination. RenameAt has already succeeded, so a
		// failure here is an unrecoverable overlay inconsistency.
		if renamed.isDir() && len(renamed.lowerVDs) > 0 && len(newParent.lowerVDs) > 0 {
			if err := vfsObj.SetXattrAt(ctx, fs.creds, &newpop, &vfs.SetXattrOptions{
				Name:  fs.xattrOpaque,
				Value: "y",
			}); err != nil {
				panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to make exchanged directory opaque: %v", err))
			}
		}
		if replaced.isDir() && len(replaced.lowerVDs) > 0 && len(oldParent.lowerVDs) > 0 {
			if err := vfsObj.SetXattrAt(ctx, fs.creds, &oldpop, &vfs.SetXattrOptions{
				Name:  fs.xattrOpaque,
				Value: "y",
			}); err != nil {
				panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to make exchanged directory opaque: %v", err))
			}
		}

		nctx := withDropList(ctx, &ds)
		vfs.InotifyRename(nctx, &renamed.watches, &oldParent.watches, &newParent.watches, oldName, newName, renamed.isDir())
		vfs.InotifyRename(nctx, &replaced.watches, &newParent.watches, &oldParent.watches, newName, oldName, replaced.isDir())
		return nil
	}

	// Below this point, the renamed dentry is now at newpop, and anything we
	// replaced is gone forever. Commit the rename, update the overlay
	// filesystem tree, and abandon attempts to recover from errors.
	vfsObj.RenameBegin(&handle)
	delete(oldParent.children, oldName)
	if replaced != nil {
		// Lower dentries of replaced are not reachable from the overlay anymore.
		// NOTE(b/237573779): Ask lower filesystem to release resources for this
		// dentry whenever possible to reduce resource usage.
		for _, replaceLower := range replaced.lowerVDs {
			replaceLower.Dentry().MarkEvictable()
		}
		ds = appendDentry(ds, replaced)
	}
	if oldParent != newParent {
		newParent.dirents = nil
		// This can't drop the last reference on oldParent because one is held
		// by oldParentVD, so lock recursion is impossible.
		oldParent.DecRef(ctx)
		ds = appendDentry(ds, oldParent)
		newParent.IncRef()
	}
	genericSetParentAndName(fs, renamed, newParent, newName)
	if newParent.children == nil {
		newParent.children = make(map[string]*dentry)
	}
	newParent.children[newName] = renamed
	oldParent.dirents = nil
	toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, &handle, &renamed.vfsd, replacedVFSD)

	// Determine if the renamed file exists on any lower layers of oldParent;
	// if not, we can skip creating the whiteout.
	if newChildLayer, err := fs.lookupLayerLocked(ctx, oldParent, oldName); err != nil || newChildLayer != lookupLayerNone {
		if err := CreateWhiteout(ctx, vfsObj, fs.creds, &oldpop); err != nil {
			panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to create whiteout at origin after RenameAt: %v", err))
		}
	}
	// As with RENAME_EXCHANGE above, make a renamed merge directory opaque.
	if renamed.isDir() && len(renamed.lowerVDs) > 0 && len(newParent.lowerVDs) > 0 {
		if err := vfsObj.SetXattrAt(ctx, fs.creds, &newpop, &vfs.SetXattrOptions{
			Name:  fs.xattrOpaque,
			Value: "y",
		}); err != nil {
			panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to make renamed directory opaque: %v", err))
		}
	}

	vfs.InotifyRename(withDropList(ctx, &ds), &renamed.watches, &oldParent.watches, &newParent.watches, oldName, newName, renamed.isDir())
	return nil
}

// RmdirAt implements vfs.FilesystemImpl.RmdirAt.
func (fs *filesystem) RmdirAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	// We need to DecRef outside of fs.mu because forgetting a dead mountpoint
	// could result in this filesystem being released which acquires fs.mu.
	var toDecRef []refs.RefCounter
	defer func() {
		for _, ref := range toDecRef {
			ref.DecRef(ctx)
		}
	}()
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	start := rp.Start().Impl().(*dentry)
	parent, err := fs.walkParentDirLocked(ctx, rp, start, &ds)
	if err != nil {
		return err
	}
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}
	// The dot names give their errno before the read-only test, as rmdir(2) gives EINVAL.
	name := rp.Component()
	if name == "." {
		return linuxerr.EINVAL
	}
	if name == ".." {
		return linuxerr.ENOTEMPTY
	}
	if err := fs.checkBeginWrite(rp.Mount()); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	if mntns == nil {
		return linuxerr.EINVAL
	}
	defer mntns.DecRef(ctx)
	parentDirIdx := parent.dirLockIndex(dirLockD1)
	parent.dirMu.NestedLock(parentDirIdx)
	defer parent.dirMu.NestedUnlock(parentDirIdx)

	// We need a dentry representing the child directory being removed in order
	// to verify that it's empty. Look it up before copying the parent up, so
	// that a failed removal does not copy it up.
	child, _, err := fs.getChildLocked(ctx, parent, name, &ds)
	if err != nil {
		return err
	}
	if err := rp.CheckLandlock(ctx, &parent.vfsd, linux.LANDLOCK_ACCESS_FS_REMOVE_DIR); err != nil {
		return err
	}
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return err
	}
	if err := parent.mayDelete(rp.Credentials(), child); err != nil {
		return err
	}
	if !child.isDir() {
		return linuxerr.ENOTDIR
	}

	// Ensure that parent is copied-up before potentially holding child.copyMu
	// below.
	if err := parent.copyUpLocked(ctx); err != nil {
		return err
	}
	childDirIdx := child.dirLockIndex(dirLockD1Child)
	child.dirMu.NestedLock(childDirIdx)
	defer child.dirMu.NestedUnlock(childDirIdx)
	whiteouts, err := child.collectWhiteoutsForRmdirLocked(ctx)
	if err != nil {
		return err
	}
	child.copyMu.RLock()
	defer child.copyMu.RUnlock()
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		return err
	}

	pop := vfs.PathOperation{
		Root:  parent.upperVD,
		Start: parent.upperVD,
		Path:  fspath.Parse(name),
	}
	switch {
	case child.upperVD.Ok():
		cleanupRecreateWhiteouts := func() {
			if !child.upperVD.Ok() {
				return
			}
			for whiteoutName, whiteoutUpper := range whiteouts {
				if !whiteoutUpper {
					continue
				}
				if err := CreateWhiteout(ctx, vfsObj, fs.creds, &vfs.PathOperation{
					Root:  child.upperVD,
					Start: child.upperVD,
					Path:  fspath.Parse(whiteoutName),
				}); err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
					panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to recreate deleted whiteout after RmdirAt failure: %v", err))
				}
			}
		}
		// Remove existing whiteouts on the upper layer.
		for whiteoutName, whiteoutUpper := range whiteouts {
			if !whiteoutUpper {
				continue
			}
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &vfs.PathOperation{
				Root:  child.upperVD,
				Start: child.upperVD,
				Path:  fspath.Parse(whiteoutName),
			}); err != nil {
				vfsObj.AbortDeleteDentry(&child.vfsd)
				cleanupRecreateWhiteouts()
				return err
			}
		}
		// Remove the existing directory on the upper layer.
		if err := vfsObj.RmdirAt(ctx, fs.creds, &pop); err != nil {
			vfsObj.AbortDeleteDentry(&child.vfsd)
			cleanupRecreateWhiteouts()
			return err
		}
		// Determine if the directory exists on any lower layers; if not, we
		// can skip creating the whiteout.
		newChildLayer, err := fs.lookupLayerLocked(ctx, parent, name)
		if err == nil && newChildLayer == lookupLayerNone {
			break
		}
		fallthrough

	default:
		if err := CreateWhiteout(ctx, vfsObj, fs.creds, &pop); err != nil {
			vfsObj.AbortDeleteDentry(&child.vfsd)
			if child.upperVD.Ok() {
				// Don't attempt to recover from this: the original directory is
				// already gone, so any dentries representing it are invalid, and
				// creating a new directory won't undo that.
				panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to create whiteout after removing upper layer directory during RmdirAt: %v", err))
			}
			return err
		}
	}

	toDecRef = vfsObj.CommitDeleteDentry(ctx, &child.vfsd)
	delete(parent.children, name)
	fs.releaseDirIno(child.dirInoHash)
	ds = appendDentry(ds, child)
	parent.dirents = nil
	nctx := withDropList(ctx, &ds)
	// Linux sends the parent's IN_DELETE|IN_ISDIR at rmdir() time, but
	// defers the child's IN_DELETE_SELF/IN_IGNORED until the last ref is
	// dropped. Emit the child notifications now only when no extra refs
	// remain; otherwise defer to destroyLocked().
	if child.refs.Load() == 0 {
		child.watches.HandleDeletion(nctx)
	}
	parent.watches.Notify(nctx, name, linux.IN_DELETE|linux.IN_ISDIR, 0 /* cookie */, vfs.InodeEvent, true /* unlinked */)
	return nil
}

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
		return err
	}
	d.IncRef()
	defer d.DecRef(ctx)
	err = d.setStatLocked(ctx, rp, opts)
	if err == nil {
		if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
			d.InotifyWithParent(withDropList(ctx, &ds), ev, 0 /* cookie */, vfs.InodeEvent)
		}
	}
	fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	return err
}

// isNoopChown returns true if opts only sets d's owner to its current value
// and would not clear setid bits, which the gofer filesystem also skips.
func (d *dentry) isNoopChown(opts *vfs.SetStatOptions) bool {
	stat := &opts.Stat
	mode := d.mode.Load()
	setsMore := stat.Mask&^(linux.STATX_UID|linux.STATX_GID) != 0
	changesUID := stat.Mask&linux.STATX_UID != 0 && stat.UID != d.uid.Load()
	changesGID := stat.Mask&linux.STATX_GID != 0 && stat.GID != d.gid.Load()
	clearsSetid := opts.ClearPrivs && vfs.ClearSUIDAndSGID(mode) != mode
	if setsMore || changesUID || changesGID || clearsSetid {
		return false
	}
	return true
}

// Preconditions: d.fs.renameMu must be held for reading, and the caller must hold a reference on d.
func (d *dentry) setStatLocked(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	mode := linux.FileMode(d.mode.Load())
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		switch mode.FileType() {
		case linux.ModeRegular:
		case linux.ModeDirectory:
			return linuxerr.EISDIR
		default:
			return linuxerr.EINVAL
		}
	}
	if !d.fs.opts.UpperRoot.Ok() {
		// An overlay without an upper layer is a read-only filesystem.
		return linuxerr.EROFS
	}
	if err := d.checkSetStatPermissions(rp.Credentials(), &opts); err != nil {
		return err
	}
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if opts.NeedWritePerm {
		// truncate(2), unlike ftruncate(2), acquires write access to the file
		// and so fails with ETXTBSY if it is being executed.
		if err := d.writeCount.CheckWrite(); err != nil {
			return err
		}
	}
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		if err := rp.CheckLandlockSetStat(ctx, &d.vfsd, mode, &opts); err != nil {
			return err
		}
		if err := vfs.CheckSetStatSizeLimit(ctx, &opts); err != nil {
			return err
		}
	}
	if !d.isCopiedUp() && d.isNoopChown(&opts) {
		return nil
	}
	if err := d.copyUpForWriteLocked(ctx); err != nil {
		return err
	}
	// Changes to d's attributes are serialized by d.copyMu.
	d.copyMu.Lock()
	defer d.copyMu.Unlock()
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	upperPop := vfs.PathOperation{
		Root:  d.upperVD,
		Start: d.upperVD,
	}
	if err := vfsObj.SetStatAt(ctx, d.fs.creds, &upperPop, &opts); err != nil {
		return err
	}

	// Changing owners or truncating may clear one or both of the setuid and
	// setgid bits, so we may have to update opts before setting d.mode.
	hadSetid := d.mode.Load()&(linux.S_ISUID|linux.S_ISGID) != 0
	setsMode := opts.Stat.Mask&linux.STATX_MODE != 0
	mayClearSetid := opts.Stat.Mask&(linux.STATX_UID|linux.STATX_GID|linux.STATX_SIZE) != 0
	if (hadSetid || setsMode) && mayClearSetid {
		stat, err := vfsObj.StatAt(ctx, d.fs.creds, &upperPop, &vfs.StatOptions{
			Mask: linux.STATX_MODE,
		})
		if err != nil {
			return err
		}
		opts.Stat.Mode = stat.Mode
		opts.Stat.Mask |= linux.STATX_MODE
	}

	d.updateAfterSetStatLocked(&opts)
	return nil
}

// StatAt implements vfs.FilesystemImpl.StatAt.
func (fs *filesystem) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	var d *dentry
	if rp.Done() {
		d = rp.Start().Impl().(*dentry)
	} else {
		var ds *[]*dentry
		fs.renameMu.NestedRLock(fs.renameLockIndex())
		defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
		var err error
		d, err = fs.resolveLocked(ctx, rp, &ds)
		if err != nil {
			return linux.Statx{}, err
		}
	}

	var stat linux.Statx
	if layerMask := opts.Mask &^ statInternalMask; layerMask != 0 {
		if !d.isCopiedUp() && d.hasLowerStat && layerMask&^d.lowerStat.Mask == 0 {
			stat = d.lowerStat
		} else {
			layerVD := d.topLayer()
			var err error
			stat, err = fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
				Root:  layerVD,
				Start: layerVD,
			}, &vfs.StatOptions{
				Mask: layerMask,
				Sync: opts.Sync,
			})
			if err != nil {
				return linux.Statx{}, err
			}
			// The layer's STATX_ATTR_MOUNT_ROOT refers to the layer mount, not
			// the overlay mount.
			stat.Attributes &^= linux.STATX_ATTR_MOUNT_ROOT
			stat.AttributesMask &^= linux.STATX_ATTR_MOUNT_ROOT
		}
	}
	d.statInternalTo(ctx, &opts, &stat)
	rp.AddMountRootAttr(&d.vfsd, &stat)
	return stat, nil
}

// StatFSAt implements vfs.FilesystemImpl.StatFSAt.
func (fs *filesystem) StatFSAt(ctx context.Context, rp *vfs.ResolvingPath) (linux.Statfs, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	_, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return linux.Statfs{}, err
	}
	return fs.statFS(ctx)
}

// SymlinkAt implements vfs.FilesystemImpl.SymlinkAt.
func (fs *filesystem) SymlinkAt(ctx context.Context, rp *vfs.ResolvingPath, target string) error {
	return fs.doCreateAt(ctx, rp, createNonDirectory, false /* checkBeforeWrite */, func(parent *dentry) error {
		return rp.CheckLandlockCreate(ctx, &parent.vfsd, linux.ModeSymlink)
	}, func(parent *dentry, childName string, haveUpperWhiteout bool, ds **[]*dentry) error {
		vfsObj := fs.vfsfs.VirtualFilesystem()
		pop := vfs.PathOperation{
			Root:  parent.upperVD,
			Start: parent.upperVD,
			Path:  fspath.Parse(childName),
		}
		if haveUpperWhiteout {
			if err := vfsObj.UnlinkAt(ctx, fs.creds, &pop); err != nil {
				return err
			}
		}
		createCreds := parent.credsForCreate(rp.Credentials(), parent.isSGIDSet())
		if err := vfsObj.SymlinkAt(ctx, createCreds, &pop, target); err != nil {
			if haveUpperWhiteout {
				fs.cleanupRecreateWhiteout(ctx, vfsObj, &pop)
			}
			return err
		}
		return nil
	})
}

// UnlinkAt implements vfs.FilesystemImpl.UnlinkAt.
func (fs *filesystem) UnlinkAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	// We need to DecRef outside of fs.renameMu because forgetting a dead
	// mountpoint could result in this filesystem being released which acquires
	// fs.renameMu.
	var toDecRef []refs.RefCounter
	defer func() {
		for _, ref := range toDecRef {
			ref.DecRef(ctx)
		}
	}()
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	start := rp.Start().Impl().(*dentry)
	parent, err := fs.walkParentDirLocked(ctx, rp, start, &ds)
	if err != nil {
		return err
	}
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return err
	}
	// The dot names give EISDIR before the read-only test, as unlink(2) gives.
	name := rp.Component()
	if name == "." || name == ".." {
		return linuxerr.EISDIR
	}
	if err := fs.checkBeginWrite(rp.Mount()); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	if mntns == nil {
		return linuxerr.EINVAL
	}
	defer mntns.DecRef(ctx)
	dirIdx := parent.dirLockIndex(dirLockD1)
	parent.dirMu.NestedLock(dirIdx)
	defer parent.dirMu.NestedUnlock(dirIdx)

	if rp.MustBeDir() {
		// The trailing slash makes this fail regardless, but the error depends
		// on whether the child exists and is a directory. Check before copying
		// up the parent, so that a failing unlink doesn't copy it up.
		child, _, err := fs.getChildLocked(ctx, parent, name, &ds)
		if err != nil {
			return err
		}
		if child.isDir() {
			return linuxerr.EISDIR
		}
		return linuxerr.ENOTDIR
	}

	// We need a dentry representing the child being removed in order to verify
	// that it's not a directory. Look it up before copying the parent up, so
	// that a failed removal does not copy it up.
	child, _, err := fs.getChildLocked(ctx, parent, name, &ds)
	if err != nil {
		return err
	}
	if err := rp.CheckLandlock(ctx, &parent.vfsd, linux.LANDLOCK_ACCESS_FS_REMOVE_FILE); err != nil {
		return err
	}
	if err := parent.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return err
	}
	if err := parent.mayDelete(rp.Credentials(), child); err != nil {
		return err
	}
	if child.isDir() {
		return linuxerr.EISDIR
	}

	// Ensure that parent is copied-up before potentially holding child.copyMu
	// below.
	if err := parent.copyUpLocked(ctx); err != nil {
		return err
	}
	// Hold child.copyMu to prevent it from being copied-up during
	// deletion.
	child.copyMu.RLock()
	defer child.copyMu.RUnlock()
	// A copy-up running without renameMu may have finished just now, so read
	// the layer only under copyMu.
	childLayer := child.topLookupLayer()
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		return err
	}

	pop := vfs.PathOperation{
		Root:  parent.upperVD,
		Start: parent.upperVD,
		Path:  fspath.Parse(name),
	}
	switch childLayer {
	case lookupLayerUpper:
		// Remove the existing file on the upper layer.
		if err := vfsObj.UnlinkAt(ctx, fs.creds, &pop); err != nil {
			vfsObj.AbortDeleteDentry(&child.vfsd)
			return err
		}
		// Determine if the file exists on any lower layers; if not, we can
		// skip creating the whiteout.
		newChildLayer, err := fs.lookupLayerLocked(ctx, parent, name)
		if err == nil && newChildLayer == lookupLayerNone {
			break
		}
		fallthrough
	default:
		if err := CreateWhiteout(ctx, vfsObj, fs.creds, &pop); err != nil {
			vfsObj.AbortDeleteDentry(&child.vfsd)
			if childLayer == lookupLayerUpper {
				panic(fmt.Sprintf("unrecoverable overlayfs inconsistency: failed to create whiteout after unlinking upper layer file during UnlinkAt: %v", err))
			}
			return err
		}
	}

	toDecRef = vfsObj.CommitDeleteDentry(ctx, &child.vfsd)
	delete(parent.children, name)
	if !child.isDir() {
		// Once a whiteout is created, non-directory dentries on the lower layers
		// are no longer reachable from the overlayfs. Ask filesystems to release
		// their resources whenever possible.
		for _, lowerDentry := range child.lowerVDs {
			lowerDentry.Dentry().MarkEvictable()
		}
	}
	ds = appendDentry(ds, child)
	vfs.InotifyRemoveChild(withDropList(ctx, &ds), &child.watches, &parent.watches, name)
	parent.dirents = nil
	return nil
}

// isOverlayXattr returns whether the given extended attribute configures the
// overlay.
func (fs *filesystem) isOverlayXattr(name string) bool {
	return strings.HasPrefix(name, fs.xattrPrefix)
}

// ListXattrAt implements vfs.FilesystemImpl.ListXattrAt.
func (fs *filesystem) ListXattrAt(ctx context.Context, rp *vfs.ResolvingPath, size uint64) ([]string, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return nil, err
	}

	return fs.listXattr(ctx, d, rp.Credentials())
}

func (fs *filesystem) listXattr(ctx context.Context, d *dentry, creds *auth.Credentials) ([]string, error) {
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	top := d.topLayer()
	// A bounded size gets FUSE to return names; the syscall layer checks size.
	names, err := vfsObj.ListXattrAt(ctx, fs.creds, &vfs.PathOperation{Root: top, Start: top}, linux.XATTR_LIST_MAX)
	if err != nil {
		return nil, err
	}

	// Filter out overlay attributes and hidden trusted.* names.
	canListTrusted := creds.HasRootCapability(linux.CAP_SYS_ADMIN)
	n := 0
	for _, name := range names {
		if fs.isOverlayXattr(name) {
			continue
		}
		if !canListTrusted && strings.HasPrefix(name, linux.XATTR_TRUSTED_PREFIX) {
			continue
		}
		names[n] = name
		n++
	}
	return names[:n], err
}

// GetXattrAt implements vfs.FilesystemImpl.GetXattrAt.
func (fs *filesystem) GetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return "", err
	}

	return fs.getXattr(ctx, d, rp.Credentials(), &opts)
}

func (fs *filesystem) getXattr(ctx context.Context, d *dentry, creds *auth.Credentials, opts *vfs.GetXattrOptions) (string, error) {
	// Handle POSIX access ACL xattr
	if strings.HasPrefix(opts.Name, linux.XATTR_SYSTEM_PREFIX) {
		// Handle POSIX ACL xattrs
		xattr, err := vfs.ACLGetXattr(creds, opts, linux.FileMode(d.mode.Load()), d.accessACL.Load(), d.defaultACL.Load())
		return xattr, err
	}

	if err := d.checkXattrPermissions(creds, opts.Name, vfs.MayRead); err != nil {
		return "", err
	}

	// Return EOPNOTSUPP when fetching an overlay attribute.
	// See fs/overlayfs/super.c:ovl_own_xattr_get().
	if fs.isOverlayXattr(opts.Name) {
		return "", linuxerr.EOPNOTSUPP
	}

	// Analogous to fs/overlayfs/super.c:ovl_other_xattr_get().
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	top := d.topLayer()
	return vfsObj.GetXattrAt(ctx, creds, &vfs.PathOperation{Root: top, Start: top}, opts)
}

// SetXattrAt implements vfs.FilesystemImpl.SetXattrAt.
func (fs *filesystem) SetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetXattrOptions) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
		return err
	}

	err = fs.setXattrLocked(ctx, d, rp.Mount(), rp.Credentials(), &opts)
	if err == nil {
		d.InotifyWithParent(withDropList(ctx, &ds), linux.IN_ATTRIB, 0 /* cookie */, vfs.InodeEvent)
	}
	fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	return err
}

// Precondition: fs.renameMu must be locked, d.copyMu must be unlocked.
func (fs *filesystem) setXattrLocked(ctx context.Context, d *dentry, mnt *vfs.Mount, creds *auth.Credentials, opts *vfs.SetXattrOptions) error {
	// Handle POSIX ACLs separately
	if strings.HasPrefix(opts.Name, linux.XATTR_SYSTEM_PREFIX) {
		acl, aclType, err := vfs.ACLSetXattr(creds, opts, linux.FileMode(d.mode.Load()), auth.KUID(d.uid.Load()))
		if err != nil {
			return err
		}

		// Set the appropriate POSIX ACL
		_, _, err = fs.setPosixACLLocked(ctx, d, creds, mnt, aclType, acl, true /* clearSGID */)
		return err
	}

	if err := d.checkXattrPermissions(creds, opts.Name, vfs.MayWrite); err != nil {
		return err
	}

	// Return EOPNOTSUPP when setting an overlay attribute.
	// See fs/overlayfs/super.c:ovl_own_xattr_set().
	if fs.isOverlayXattr(opts.Name) {
		return linuxerr.EOPNOTSUPP
	}

	// Analogous to fs/overlayfs/super.c:ovl_other_xattr_set().
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := d.copyUpLocked(ctx); err != nil {
		return err
	}
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	// Notably, we use the caller's creds here rather than the filesystem's creds,
	// since setting some xattrs includes additional UID/GID and userns-related checks
	// and translations.
	return vfsObj.SetXattrAt(ctx, d.scratchXattrUpperCreds(creds, opts.Name), &vfs.PathOperation{Root: d.upperVD, Start: d.upperVD}, opts)
}

// RemoveXattrAt implements vfs.FilesystemImpl.RemoveXattrAt.
func (fs *filesystem) RemoveXattrAt(ctx context.Context, rp *vfs.ResolvingPath, name string) error {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
		return err
	}

	err = fs.removeXattrLocked(ctx, d, rp.Mount(), rp.Credentials(), name)
	if err == nil {
		d.InotifyWithParent(withDropList(ctx, &ds), linux.IN_ATTRIB, 0 /* cookie */, vfs.InodeEvent)
	}
	fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	return err
}

// Precondition: fs.renameMu must be locked, d.copyMu must be unlocked.
func (fs *filesystem) removeXattrLocked(ctx context.Context, d *dentry, mnt *vfs.Mount, creds *auth.Credentials, name string) error {
	if strings.HasPrefix(name, linux.XATTR_SYSTEM_PREFIX) {
		aclType, err := vfs.ACLRemoveXattr(creds, name, linux.FileMode(d.mode.Load()), auth.KUID(d.uid.Load()))
		if err != nil {
			return err
		}

		// Clear the appropriate POSIX ACL
		_, _, err = fs.setPosixACLLocked(ctx, d, creds, mnt, aclType, nil, true /* clearSGID */)
		return err
	}

	if err := d.checkXattrPermissions(creds, name, vfs.MayWrite); err != nil {
		return err
	}

	// Like SetXattrAt, return EOPNOTSUPP when removing an overlay attribute.
	// Linux passes the remove request to xattr_handler->set.
	// See fs/xattr.c:vfs_removexattr().
	if fs.isOverlayXattr(name) {
		return linuxerr.EOPNOTSUPP
	}

	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := d.copyUpLocked(ctx); err != nil {
		return err
	}
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	return vfsObj.RemoveXattrAt(ctx, d.scratchXattrUpperCreds(creds, name), &vfs.PathOperation{Root: d.upperVD, Start: d.upperVD}, name)
}

// GetPosixACLAt implements vfs.FilesystemImpl.GetPosixACLAt.
func (fs *filesystem) GetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return nil, err
	}
	return fs.getPosixACLLocked(ctx, d, t)
}

func (fs *filesystem) getPosixACLLocked(ctx context.Context, d *dentry, t vfs.ACLType) (*vfs.PosixACL, error) {
	switch t {
	case vfs.AccessACL:
		return d.accessACL.Load(), nil
	case vfs.DefaultACL:
		return d.defaultACL.Load(), nil
	default:
		return nil, linuxerr.EINVAL
	}
}

// SetPosixACLAt implements vfs.FilesystemImpl.SetPosixACLAt.
func (fs *filesystem) SetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	var ds *[]*dentry
	fs.renameMu.NestedRLock(fs.renameLockIndex())
	defer fs.renameMuRUnlockAndCheckDrop(ctx, &ds)
	d, err := fs.resolveLocked(ctx, rp, &ds)
	if err != nil {
		return nil, 0, err
	}
	newACL, mode, err := fs.setPosixACLLocked(ctx, d, rp.Credentials(), rp.Mount(), t, acl, clearSGID)
	return newACL, mode, err
}

// Precondition: fs.renameMu must be locked, d.copyMu must be unlocked.
func (fs *filesystem) setPosixACLLocked(ctx context.Context, d *dentry, creds *auth.Credentials, mnt *vfs.Mount, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	// Skip ACL update when clearing an already-missing ACL (to prevent unnecessary copy-up)
	oldACL, err := fs.getPosixACLLocked(ctx, d, t)
	if err != nil {
		return nil, 0, err
	}
	// Take copyMu to check d.upperVD. Technically d could be copied up between here and the later
	// call to d.copyUpLocked(), but this would have no effect.
	d.copyMu.RLock()
	copiedUp := d.upperVD.Ok()
	d.copyMu.RUnlock()
	if acl == nil && oldACL == nil && !copiedUp {
		mode := linux.FileMode(d.mode.Load())
		if t == vfs.DefaultACL && !mode.IsDir() {
			return nil, 0, nil
		}
		// ENODATA to match Linux.
		return nil, 0, linuxerr.ENODATA
	}

	if err := mnt.CheckBeginWrite(); err != nil {
		return nil, 0, err
	}
	defer mnt.EndWrite()
	if err := d.copyUpLocked(ctx); err != nil {
		return nil, 0, err
	}
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	upperPop := &vfs.PathOperation{Root: d.upperVD, Start: d.upperVD}

	// First, set the ACL on the underlying filesystem
	d.copyMu.Lock()
	defer d.copyMu.Unlock()
	newACL, mode, err := vfsObj.SetPosixACLAt(ctx, creds, upperPop, t, acl, clearSGID)
	if err != nil {
		return nil, 0, err
	}

	// Next, update the ACL in our dentry
	switch t {
	case vfs.AccessACL:
		d.accessACL.Store(newACL)
		d.mode.Store(uint32(mode))
	case vfs.DefaultACL:
		d.defaultACL.Store(newACL)
	}

	return newACL, mode, nil
}

// canMove returns false if d is a merge or lower directory in noxattr mode.
// gVisor moves those by copying up their descendants and marking them
// opaque, which needs xattrs; Linux needs redirect_dir instead. Like
// fs/overlayfs/dir.c:ovl_can_move().
//
// Preconditions: fs.renameMu must be locked.
func (fs *filesystem) canMove(d *dentry) bool {
	return !fs.noxattr || !d.isDir() || len(d.lowerVDs) == 0
}

// canMoveInto returns false if d is a directory that needs an opaque marker
// to move into newParent, and noxattr means the marker can't be set. If
// noxattrInconclusive, checkSetOpaque() decides instead.
//
// Preconditions: fs.renameMu must be locked.
func (fs *filesystem) canMoveInto(d, newParent *dentry) bool {
	return !fs.noxattr || fs.noxattrInconclusive || !d.isDir() || len(newParent.lowerVDs) == 0
}

// checkSetOpaque marks the directory at pop opaque before it's renamed, like
// Linux's fs/overlayfs/dir.c:ovl_set_opaque_xerr() with xerr = -EXDEV. If the
// upper layer doesn't support xattrs, it sets noxattr and returns EXDEV,
// similar to fs/overlayfs/util.c:ovl_check_setxattr(). It skips that
// function's noxattr check, since RenameAt() checks canMoveInto() first.
//
// Linux skips this for a directory that's already opaque, whereas gVisor
// doesn't track that, so it falls back to a marker that's already set if the
// write is denied. Permission to write user.* xattrs depends on the inode, but
// reading the marker is usually still allowed. Reading only after a denied
// write avoids extra I/O when the write succeeds.
//
// Preconditions: fs.renameMu must be locked for writing.
func (fs *filesystem) checkSetOpaque(ctx context.Context, vfsObj *vfs.VirtualFilesystem, pop *vfs.PathOperation) error {
	err := vfsObj.SetXattrAt(ctx, fs.creds, pop, &vfs.SetXattrOptions{
		Name:  fs.xattrOpaque,
		Value: "y",
	})
	if linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
		log.Warningf("cannot set %s xattr on upper", fs.xattrOpaque)
		fs.noxattr = true
		fs.noxattrInconclusive = false
		return linuxerr.EXDEV
	}
	if linuxerr.Equals(linuxerr.EPERM, err) || linuxerr.Equals(linuxerr.EACCES, err) {
		if val, getErr := vfsObj.GetXattrAt(ctx, fs.creds, pop, &vfs.GetXattrOptions{
			Name: fs.xattrOpaque,
			Size: 1,
		}); getErr == nil && val == "y" {
			return nil
		}
	}
	return err
}

// PrependPath implements vfs.FilesystemImpl.PrependPath.
func (fs *filesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	return genericPrependPath(fs, vfsroot, vd.Mount(), vd.Dentry().Impl().(*dentry), b)
}

// IsDescendant implements vfs.FilesystemImpl.IsDescendant.
func (fs *filesystem) IsDescendant(vfsroot, vd vfs.VirtualDentry) bool {
	return genericIsDescendant(fs, vfsroot.Dentry(), vd.Dentry().Impl().(*dentry))
}

// LandlockCheckedOps implements vfs.LandlockCheckingFilesystemImpl.LandlockCheckedOps.
func (*filesystem) LandlockCheckedOps() vfs.LandlockOps {
	return vfs.LandlockOpOpen | vfs.LandlockOpMkdir | vfs.LandlockOpMknod | vfs.LandlockOpSymlink |
		vfs.LandlockOpUnlink | vfs.LandlockOpRmdir | vfs.LandlockOpLink | vfs.LandlockOpRename |
		vfs.LandlockOpTruncate
}

// LandlockDetachDeletedOnSave implements
// vfs.LandlockDetachingFilesystemImpl.LandlockDetachDeletedOnSave. An overlay
// file keeps its layer files alive, so an overlay cannot save a deleted file
// if any of its layers cannot. For example, the root filesystem overlay of a
// container, whose lower layer is a gofer filesystem, returns true.
func (fs *filesystem) LandlockDetachDeletedOnSave() bool {
	return fs.landlockDetachDeleted
}

// LandlockFileDeletedOnSave implements
// vfs.LandlockDetachingFilesystemImpl.LandlockFileDeletedOnSave. An overlay
// file counts as deleted if it was deleted on the overlay, or if any of its
// layer files counts as deleted on its layer's filesystem, such as a lower
// layer file deleted directly on its gofer filesystem: the overlay file keeps
// its layer files alive, so the checkpoint would fail on them.
func (fs *filesystem) LandlockFileDeletedOnSave(vd *vfs.Dentry) bool {
	if vd.IsDead() {
		return true
	}
	d := vd.Impl().(*dentry)
	d.copyMu.RLock()
	upperVD := d.upperVD
	d.copyMu.RUnlock()
	if layerFileDeletedOnSave(upperVD) {
		return true
	}
	for _, lowerVD := range d.lowerVDs {
		if layerFileDeletedOnSave(lowerVD) {
			return true
		}
	}
	return false
}

// LandlockStackDepth implements
// vfs.LandlockDetachingFilesystemImpl.LandlockStackDepth.
func (fs *filesystem) LandlockStackDepth() int {
	return fs.stackDepth
}

// WalkAncestors implements vfs.FilesystemImpl.WalkAncestors.
func (fs *filesystem) WalkAncestors(d *vfs.Dentry, visit func(*vfs.Dentry) bool) {
	genericWalkAncestors(fs, d.Impl().(*dentry), visit)
}

// CachedChild implements vfs.FilesystemImpl.CachedChild.
func (fs *filesystem) CachedChild(d *vfs.Dentry, name string) *vfs.Dentry {
	parent := d.Impl().(*dentry)
	parent.dirMu.Lock()
	defer parent.dirMu.Unlock()
	child := parent.children[name]
	if child == nil || !child.TryIncRef() {
		return nil
	}
	return &child.vfsd
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	// Return the mount options from the topmost layer.
	var vd vfs.VirtualDentry
	if fs.opts.UpperRoot.Ok() {
		vd = fs.opts.UpperRoot
	} else {
		vd = fs.opts.LowerRoots[0]
	}
	return vd.Mount().Filesystem().Impl().MountOptions()
}
