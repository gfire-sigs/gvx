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

package vfs

import (
	"cmp"
	goContext "context"
	"fmt"
	"slices"
	"sort"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// ErrCorruption indicates a failed restore due to external file system state in
// corruption.
type ErrCorruption struct {
	// Err is the wrapped error.
	Err error
}

// Error returns a sensible description of the restore error.
func (e ErrCorruption) Error() string {
	return "restore failed due to external file system state in corruption: " + e.Err.Error()
}

// PrependErrMsg prepends the passed prefix to the error while preserving
// special vfs errors as the outer most error.
func PrependErrMsg(prefix string, err error) error {
	switch terr := err.(type) {
	case ErrCorruption:
		terr.Err = fmt.Errorf("%s: %w", prefix, terr.Err)
		return terr
	default:
		return fmt.Errorf("%s: %w", prefix, err)
	}
}

// FilesystemImplSaveRestoreExtension is an optional extension to
// FilesystemImpl.
type FilesystemImplSaveRestoreExtension interface {
	// PrepareSave prepares this filesystem for serialization.
	PrepareSave(ctx context.Context, opts PrepareSaveOptions) error

	// BeforeResume is called before the kernel is resumed after save. It can be
	// used to clean up any state that should be discarded after save.
	BeforeResume(ctx context.Context)

	// CompleteRestore completes restoration from checkpoint for this
	// filesystem after deserialization.
	CompleteRestore(ctx context.Context, opts CompleteRestoreOptions) error
}

// LandlockDetachingFilesystemImpl is an optional extension to FilesystemImpl
// for filesystems that cannot save a deleted file while only a LandlockObject
// keeps it alive.
type LandlockDetachingFilesystemImpl interface {
	// LandlockDetachDeletedOnSave returns true if VFS must detach the
	// LandlockObjects of the filesystem's deleted files before a checkpoint,
	// so that the checkpoint does not fail on them. The rules on such a file
	// then match nothing, also if the sandbox continues after the checkpoint.
	// For example, gofer filesystems return true: they can save a deleted
	// file only while an open file description keeps it alive.
	LandlockDetachDeletedOnSave() bool

	// LandlockFileDeletedOnSave returns true if the file that d, a dentry on
	// the filesystem, represents counts as deleted when the filesystem saves
	// it, so that VFS must detach the LandlockObject attached to d before a
	// checkpoint. A file counts as deleted once d is dead, even if another
	// hard link or an open file description keeps the file alive. A
	// filesystem built on others also counts a file as deleted if it keeps a
	// file of another filesystem alive that counts as deleted there; for
	// example, an overlay file whose lower layer file was deleted on the
	// layer's gofer filesystem. VFS calls LandlockFileDeletedOnSave only if
	// LandlockDetachDeletedOnSave returns true, while it holds a reference on
	// d.
	LandlockFileDeletedOnSave(d *Dentry) bool

	// LandlockStackDepth returns the number of filesystems stacked beneath
	// the filesystem: 0 for a filesystem not built on others, and one more
	// than the largest depth among its layers for an overlay.
	LandlockStackDepth() int
}

// FilesystemImplStackDepth is an optional extension to FilesystemImpl for
// stacked filesystems layered over other filesystems.
type FilesystemImplStackDepth interface {
	// StackDepth returns the stacking depth of this filesystem: 0 for
	// unstacked filesystems, and strictly greater than the StackDepth of each
	// underlying filesystem for stacked filesystems.
	StackDepth() int
}

// PrepareSave prepares all filesystems for serialization.
func (vfs *VirtualFilesystem) PrepareSave(ctx context.Context, opts PrepareSaveOptions) error {
	fss := vfs.GetFilesystems()
	defer func() {
		for _, fs := range fss {
			fs.DecRef(ctx)
		}
	}()
	vfs.detachDeletedLandlockObjects(ctx, fss)
	for _, fs := range fss {
		if ext, ok := fs.impl.(FilesystemImplSaveRestoreExtension); ok {
			if err := ext.PrepareSave(ctx, opts); err != nil {
				return err
			}
		}
	}
	return nil
}

// detachDeletedLandlockObjects detaches, on each filesystem in fss that asks
// for it, the LandlockObjects of deleted files; see
// LandlockDetachingFilesystemImpl.
//
// It runs before any filesystem prepares, so that no LandlockObject keeps a
// deleted file alive that a filesystem cannot save. It processes filesystems
// stacked on others before the filesystems they are built on, in decreasing
// LandlockStackDepth, so that an overlay drops the references that its
// detached objects hold on files of its layers before the layers'
// filesystems detach their own objects. Whether a file counts as deleted does
// not depend on this order, since an overlay asks its layers' filesystems
// about its layer files.
func (vfs *VirtualFilesystem) detachDeletedLandlockObjects(ctx context.Context, fss []*Filesystem) {
	type detaching struct {
		fs  *Filesystem
		ext LandlockDetachingFilesystemImpl
	}
	var ds []detaching
	for _, fs := range fss {
		if ext, ok := fs.impl.(LandlockDetachingFilesystemImpl); ok && ext.LandlockDetachDeletedOnSave() {
			ds = append(ds, detaching{fs, ext})
		}
	}
	sort.SliceStable(ds, func(i, j int) bool {
		return ds[i].ext.LandlockStackDepth() > ds[j].ext.LandlockStackDepth()
	})
	for _, d := range ds {
		d.fs.detachDeletedLandlockObjects(ctx, d.ext.LandlockFileDeletedOnSave)
	}
}

// PrepareSaveOptions contains options to
// VirtualFilesystem.PrepareSave() and
// FilesystemImplSaveRestoreExtension.PrepareSave().
type PrepareSaveOptions struct {
	// If ValidateMetadata is true, filesystem implementations backed by
	// remote filesystems should refresh metadata during save in case
	// metadata validation will be performed during restore.
	ValidateMetadata bool
}

// BeforeResume is called before the kernel is resumed after save and allows
// filesystems to clean up S/R state.
func (vfs *VirtualFilesystem) BeforeResume(ctx context.Context) {
	for _, fs := range vfs.GetFilesystems() {
		if ext, ok := fs.impl.(FilesystemImplSaveRestoreExtension); ok {
			ext.BeforeResume(ctx)
		}
		fs.DecRef(ctx)
	}
}

func filesystemStackDepth(fs *Filesystem) int {
	if sd, ok := fs.impl.(FilesystemImplStackDepth); ok {
		return sd.StackDepth()
	}
	return 0
}

// CompleteRestore completes restoration from checkpoint for all filesystems
// after deserialization.
func (vfs *VirtualFilesystem) CompleteRestore(ctx context.Context, opts *CompleteRestoreOptions) error {
	fss := vfs.GetFilesystems()
	defer func() {
		for _, fs := range fss {
			fs.DecRef(ctx)
		}
	}()
	// Restore filesystems in ascending stacking depth so lower-layer
	// filesystems complete restore before stacked filesystems (such as
	// overlayfs) layered over them.
	slices.SortFunc(fss, func(a, b *Filesystem) int {
		return cmp.Compare(filesystemStackDepth(a), filesystemStackDepth(b))
	})
	for _, fs := range fss {
		if ext, ok := fs.impl.(FilesystemImplSaveRestoreExtension); ok {
			if err := ext.CompleteRestore(ctx, *opts); err != nil {
				return PrependErrMsg(fmt.Sprintf("failed to complete restore for filesystem type %q", fs.fsType.Name()), err)
			}
		}
	}
	return nil
}

// CompleteRestoreOptions contains options to
// VirtualFilesystem.CompleteRestore() and
// FilesystemImplSaveRestoreExtension.CompleteRestore().
type CompleteRestoreOptions struct {
	// If ValidateFileSizes is true, filesystem implementations backed by
	// remote filesystems should verify that file sizes have not changed
	// between checkpoint and restore.
	ValidateFileSizes bool

	// If ValidateFileModificationTimestamps is true, filesystem
	// implementations backed by remote filesystems should validate that file
	// mtimes have not changed between checkpoint and restore.
	ValidateFileModificationTimestamps bool
}

// saveMounts is called by stateify.
func (vfs *VirtualFilesystem) saveMounts() []*Mount {
	if atomic.LoadPointer(&vfs.mounts.slots) == nil {
		// vfs.Init() was never called.
		return nil
	}
	mounts := make([]*Mount, 0, vfs.mounts.size.Load()>>mtSizeLenLSB)
	vfs.mounts.Range(func(mount *Mount) bool {
		mounts = append(mounts, mount)
		return true
	})
	return mounts
}

// saveKey is called by stateify.
func (mnt *Mount) saveKey() VirtualDentry { return mnt.getKey() }

// saveMountPromises is called by stateify.
func (vfs *VirtualFilesystem) saveMountPromises() map[VirtualDentry]*mountPromise {
	m := make(map[VirtualDentry]*mountPromise)
	vfs.mountPromises.Range(func(key any, val any) bool {
		m[key.(VirtualDentry)] = val.(*mountPromise)
		return true
	})
	return m
}

// loadMounts is called by stateify.
func (vfs *VirtualFilesystem) loadMounts(_ goContext.Context, mounts []*Mount) {
	if mounts == nil {
		return
	}
	vfs.mounts.Init()
	for _, mount := range mounts {
		vfs.mounts.Insert(mount)
	}
}

// loadKey is called by stateify.
func (mnt *Mount) loadKey(_ goContext.Context, vd VirtualDentry) { mnt.setKey(vd) }

// loadMountPromises is called by stateify.
func (vfs *VirtualFilesystem) loadMountPromises(_ goContext.Context, mps map[VirtualDentry]*mountPromise) {
	for vd, mp := range mps {
		vfs.mountPromises.Store(vd, mp)
	}
}

// saveAtt is called by stateify.
func (o *LandlockObject) saveAtt() *landlockAttachment {
	return o.att.Load()
}

// loadAtt is called by stateify.
func (o *LandlockObject) loadAtt(_ goContext.Context, att *landlockAttachment) {
	o.att.Store(att)
}

// savePtr is called by stateify.
func (s *LandlockFileSlot) savePtr() *LandlockObject {
	return s.ptr.Load()
}

// loadPtr is called by stateify.
func (s *LandlockFileSlot) loadPtr(_ goContext.Context, obj *LandlockObject) {
	s.ptr.Store(obj)
}

// saveObjs is called by stateify.
func (m *LandlockKeyMap) saveObjs() []landlockKeyEntry {
	var entries []landlockKeyEntry
	m.objs.Range(func(key any, obj *LandlockObject) bool {
		entries = append(entries, landlockKeyEntry{key: key, obj: obj})
		return true
	})
	return entries
}

// loadObjs is called by stateify.
func (m *LandlockKeyMap) loadObjs(_ goContext.Context, entries []landlockKeyEntry) {
	for _, e := range entries {
		m.objs.Store(e.key, e.obj)
	}
}

// afterLoad is called by stateify.
func (mnt *Mount) afterLoad(goContext.Context) {
	if mnt.refs.Load() != 0 {
		refs.Register(mnt)
	}
}

// afterLoad is called by stateify.
func (epi *epollInterest) afterLoad(goContext.Context) {
	// Mark all epollInterests as ready after restore so that the next call to
	// EpollInstance.ReadEvents() rechecks their readiness.
	if epi.mask != 0 {
		epi.waiter.NotifyEvent(waiter.EventMaskFromLinux(epi.mask))
	}
}

// afterLoad is called by stateify.
func (vfs *VirtualFilesystem) afterLoad(goContext.Context) {
	if vfs.dynCharDevMajorShared == nil {
		vfs.dynCharDevMajorShared = make(map[SharedDynamicCharDevMajorKey]uint32)
	}
}

// afterLoad is called by stateify.
func (fs *Filesystem) afterLoad(goContext.Context) {
	fs.initLandlockCheckedOps()
}

// afterLoad is called by stateify.
func (d *LandlockDomain) afterLoad(goContext.Context) {
	d.initDerived()
}
