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
	goContext "context"
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)
var _ vfs.FilesystemImplStackDepth = (*filesystem)(nil)

func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() != -1 {
		refs.Register(d)
		d.fs.restoredDentries = append(d.fs.restoredDentries, d)
	}
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// saveAccessACL is called by stateify.
func (d *dentry) saveAccessACL() *vfs.PosixACL {
	return d.accessACL.Load()
}

// loadAccessACL is called by stateify.
func (d *dentry) loadAccessACL(_ goContext.Context, accessACL *vfs.PosixACL) {
	d.accessACL.Store(accessACL)
}

// saveDefaultACL is called by stateify.
func (d *dentry) saveDefaultACL() *vfs.PosixACL {
	return d.defaultACL.Load()
}

// loadDefaultACL is called by stateify.
func (d *dentry) loadDefaultACL(_ goContext.Context, defaultACL *vfs.PosixACL) {
	d.defaultACL.Store(defaultACL)
}

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(ctx context.Context, opts vfs.PrepareSaveOptions) error {
	fs.prepareSaveUnusedDentries(ctx)
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(ctx context.Context) {
	fs.beforeResumeUnusedDentries()
}

// StackDepth implements vfs.FilesystemImplStackDepth.StackDepth.
func (fs *filesystem) StackDepth() int {
	return fs.stackDepth
}

// dirInoLayer returns the layer dentry whose (devMajor, devMinor, ino) keys
// d in fs.dirInoCache. For the filesystem root, GetFilesystem uses the
// topmost layer; for non-root directories, lookupLocked uses the bottommost
// layer.
func (d *dentry) dirInoLayer() vfs.VirtualDentry {
	if d.parent.Load() == nil {
		return d.topLayer()
	}
	if len(d.lowerVDs) > 0 {
		return d.lowerVDs[len(d.lowerVDs)-1]
	}
	return d.upperVD
}

// CompleteRestore implements
// vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(ctx context.Context, opts vfs.CompleteRestoreOptions) error {
	restoredDentries := fs.restoredDentries
	fs.restoredDentries = nil

	renameIdx := fs.renameLockIndex()
	fs.renameMu.NestedLock(renameIdx)
	defer fs.renameMu.NestedUnlock(renameIdx)

	// Attach fs.creds because some layer filesystems (e.g. fuse) read
	// credentials from ctx rather than the explicit creds parameter.
	ctx = auth.ContextWithCredentials(ctx, fs.creds)
	vfsObj := fs.vfsfs.VirtualFilesystem()
	// AT_STATX_DONT_SYNC reads cached layer metadata without issuing RPCs:
	// dependency filesystems have already refreshed their inodes, and
	// in-sandbox FUSE servers are not yet running (or have been aborted on
	// host transport).
	statOpts := vfs.StatOptions{
		Mask: linux.STATX_INO,
		Sync: linux.AT_STATX_DONT_SYNC,
	}

	type dirUpdate struct {
		d    *dentry
		orig layerDevNoAndIno
	}
	var dirUpdates []dirUpdate

	for _, d := range restoredDentries {
		isDir := d.isDir()
		if isDir && d.vfsd.IsDead() {
			continue
		}
		var (
			layerVD vfs.VirtualDentry
			isUpper bool
		)
		if isDir {
			layerVD = d.dirInoLayer()
		} else {
			layerVD, isUpper = d.topLayerInfo()
		}
		stat, err := vfsObj.StatAt(ctx, fs.creds, &vfs.PathOperation{
			Root:  layerVD,
			Start: layerVD,
		}, &statOpts)
		if err == nil && stat.Mask&linux.STATX_INO == 0 {
			err = linuxerr.EREMOTE
		}
		if err != nil {
			return fmt.Errorf("overlay.dentry(%q).CompleteRestore: %w", genericDebugPathname(fs, d), err)
		}
		if isDir {
			dirUpdates = append(dirUpdates, dirUpdate{
				d: d,
				orig: layerDevNoAndIno{
					layerDevNumber: layerDevNumber{stat.DevMajor, stat.DevMinor},
					ino:            stat.Ino,
				},
			})
			continue
		}

		devMajor, devMinor := stat.DevMajor, stat.DevMinor
		if !isUpper {
			devMinor, err = fs.getLowerDevMinor(devMajor, devMinor)
			if err != nil {
				return fmt.Errorf("overlay.dentry(%q).CompleteRestore: %w", genericDebugPathname(fs, d), err)
			}
			devMajor = linux.UNNAMED_MAJOR
		}
		d.copyMu.Lock()
		d.devMajor.Store(devMajor)
		d.devMinor.Store(devMinor)
		d.ino.Store(stat.Ino)
		d.copyMu.Unlock()
	}

	// Re-key live directories in two phases so a directory moving onto another
	// restored directory's old key cannot be deleted by the second. Checking
	// that the old key still maps to d.ino avoids removing a newer directory's
	// entry when a dead directory's key was reused, while still clearing
	// un-released dead entries (e.g. RenameAt-replaced directories) and
	// preserving closed directory entries on same-host restores.
	fs.dirInoCacheMu.Lock()
	for _, d := range restoredDentries {
		if d.isDir() && fs.dirInoCache[d.dirInoHash] == d.ino.Load() {
			delete(fs.dirInoCache, d.dirInoHash)
		}
	}
	for _, u := range dirUpdates {
		u.d.dirInoHash = u.orig
		fs.dirInoCache[u.orig] = u.d.ino.Load()
	}
	fs.dirInoCacheMu.Unlock()
	return nil
}
