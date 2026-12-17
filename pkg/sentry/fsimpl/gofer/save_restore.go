//go:build linux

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

package gofer

import (
	goContext "context"
	"encoding/hex"
	"fmt"
	"io"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/cleanup"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

// +stateify savable
type savedDentryRW struct {
	read  bool
	write bool
}

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(ctx context.Context, opts vfs.PrepareSaveOptions) error {
	if len(fs.iopts.UniqueID.Path) == 0 {
		return fmt.Errorf("gofer.filesystem with no UniqueID cannot be saved")
	}

	// Purge cached dentries, which may not be reopenable after restore due to
	// permission changes.
	fs.renameMu.Lock()
	fs.evictAllCachedDentriesLocked(ctx, false /* keepRenameMu */)
	fs.renameMu.Unlock()
	fs.savedDentryRW = make(map[*dentry]savedDentryRW)

	// Buffer pipe data so that it's available for reading after restore. (This
	// is a legacy VFS1 feature.)
	fs.syncMu.Lock()
	for sffd := fs.specialFileFDs.Front(); sffd != nil; sffd = sffd.Next() {
		if sffd.dentry().inode.fileType() == linux.S_IFIFO && sffd.vfsfd.IsReadable() {
			if err := sffd.savePipeData(ctx); err != nil {
				fs.syncMu.Unlock()
				return err
			}
		}
	}
	// Save file data for deleted regular files which are still accessible via
	// open application FDs.
	for sd := fs.syncableDentries.Front(); sd != nil; sd = sd.Next() {
		if sd.d.vfsd.IsDead() {
			if err := sd.d.prepareSaveDead(ctx); err != nil {
				fs.syncMu.Unlock()
				return err
			}
		}
	}
	fs.syncMu.Unlock()

	// Flush local state to the remote filesystem.
	if err := fs.Sync(ctx); err != nil {
		return err
	}

	return fs.root.prepareSaveRecursive(ctx, opts)
}

// Preconditions:
//   - fd represents a pipe.
//   - fd is readable.
func (fd *specialFileFD) savePipeData(ctx context.Context) error {
	fd.bufMu.Lock()
	defer fd.bufMu.Unlock()
	buf := make([]byte, hostarch.PageSize)
	for {
		n, err := fd.handle.readToBlocksAt(ctx, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:])), ^uint64(0))
		if n != 0 {
			fd.buf = append(fd.buf, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF || linuxerr.Equals(linuxerr.EAGAIN, err) {
				break
			}
			return err
		}
	}
	if len(fd.buf) != 0 {
		fd.haveBuf.Store(1)
	}
	return nil
}

func (d *dentry) prepareSaveDead(ctx context.Context) error {
	if !d.inode.isRegularFile() && !d.isDir() {
		return fmt.Errorf("gofer.dentry(%q).prepareSaveDead: only deleted dentries for regular files and directories can be saved, got %s", genericDebugPathname(d.inode.fs, d), linux.FileMode(d.inode.mode.Load()))
	}
	if !d.isDeleted() {
		return fmt.Errorf("gofer.dentry(%q).prepareSaveDead: invalidated dentries can't be saved", genericDebugPathname(d.inode.fs, d))
	}
	if d.inode.isRegularFile() {
		if !d.inode.cachedMetadataAuthoritative() {
			// Get updated metadata for d in case we need to perform metadata
			// validation during restore.
			if err := d.inode.updateMetadata(ctx); err != nil {
				return err
			}
		}
		if err := d.prepareSaveDeletedRegularFile(ctx); err != nil {
			return err
		}
	}
	if d.inode.isReadHandleOk() || d.inode.isWriteHandleOk() {
		d.inode.fs.savedDentryRW[d] = savedDentryRW{
			read:  d.inode.isReadHandleOk(),
			write: d.inode.isWriteHandleOk(),
		}
	}
	if d.inode.fs.savedDeletedOpenDentries == nil {
		d.inode.fs.savedDeletedOpenDentries = make(map[*dentry]struct{})
	}
	d.inode.fs.savedDeletedOpenDentries[d] = struct{}{}
	return nil
}

// Preconditions:
//   - d.inode.isRegularFile()
//   - d.isDeleted()
func (d *dentry) prepareSaveDeletedRegularFile(ctx context.Context) error {
	// Fetch an appropriate handle to read the deleted file.
	d.inode.handleMu.RLock()
	defer d.inode.handleMu.RUnlock()
	h, err := d.readHandleForDeleted(ctx)
	if err != nil {
		return fmt.Errorf("failed to open read handle for deleted file %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}
	// Read the file data and store it in d.inode.savedDeletedData.
	d.inode.dataMu.RLock()
	defer d.inode.dataMu.RUnlock()
	d.inode.savedDeletedData = make([]byte, d.inode.size.Load())
	done := uint64(0)
	for done < uint64(len(d.inode.savedDeletedData)) {
		n, err := h.readToBlocksAt(ctx, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(d.inode.savedDeletedData[done:])), done)
		done += n
		if err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("failed to read deleted file %q: %w", genericDebugPathname(d.inode.fs, d), err)
		}
	}
	if done < uint64(len(d.inode.savedDeletedData)) {
		return fmt.Errorf("failed to read all of deleted file %q: read %d bytes, expected %d", genericDebugPathname(d.inode.fs, d), done, len(d.inode.savedDeletedData))
	}
	return nil
}

func (d *dentry) prepareSaveRecursive(ctx context.Context, opts vfs.PrepareSaveOptions) error {
	if opts.ValidateMetadata && d.inode.isRegularFile() && !d.inode.cachedMetadataAuthoritative() {
		// Get updated metadata for d in case we need to perform metadata
		// validation during restore.
		if err := d.inode.updateMetadata(ctx); err != nil {
			return err
		}
	}
	if d.inode.isReadHandleOk() || d.inode.isWriteHandleOk() {
		d.inode.fs.savedDentryRW[d] = savedDentryRW{
			read:  d.inode.isReadHandleOk(),
			write: d.inode.isWriteHandleOk(),
		}
	}
	if hbep, ok := d.inode.endpoint.(transport.HostBoundEndpoint); ok && hbep.HasBoundSocketFD() {
		if !d.inode.cachedMetadataAuthoritative() {
			// The host file may have another mode or owner. Need to update.
			if err := d.inode.updateMetadata(ctx); err != nil {
				return fmt.Errorf("gofer.dentry(%q).prepareSaveRecursive: cannot stat sandbox-bound host socket file: %w", genericDebugPathname(d.inode.fs, d), err)
			}
			if nlink := d.inode.nlink.Load(); nlink > 1 {
				return fmt.Errorf("gofer.dentry(%q).prepareSaveRecursive: host-bound sockets with %d hard links can't be saved", genericDebugPathname(d.inode.fs, d), nlink)
			}
		}
		// Restore binds one path only.
		if _, ok := d.inode.fs.savedHostBoundSockets[d.inode]; ok {
			return fmt.Errorf("gofer.dentry(%q).prepareSaveRecursive: host-bound sockets reachable at several paths can't be saved", genericDebugPathname(d.inode.fs, d))
		}
		if d.inode.fs.savedHostBoundSockets == nil {
			d.inode.fs.savedHostBoundSockets = make(map[*inode]struct{})
		}
		d.inode.fs.savedHostBoundSockets[d.inode] = struct{}{}
	}
	d.childrenMu.Lock()
	defer d.childrenMu.Unlock()
	for childName, child := range d.children {
		if child == nil {
			// Unsaved filesystem state may change across save/restore. Remove
			// negative entries from d.children to ensure that files created
			// after save are visible after restore.
			delete(d.children, childName)
			continue
		}
		if err := child.prepareSaveRecursive(ctx, opts); err != nil {
			return err
		}
	}
	return nil
}

// beforeSave is invoked by stateify.
func (d *dentry) beforeSave() {
	if d.vfsd.IsDead() {
		if _, ok := d.inode.fs.savedDeletedOpenDentries[d]; !ok {
			panic(fmt.Sprintf("gofer.dentry(%q).beforeSave: dead dentry is not saved in fs.savedDeletedOpenDentries (deleted=%t, synthetic=%t)", genericDebugPathname(d.inode.fs, d), d.isDeleted(), d.inode.isSynthetic()))
		}
	}
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(ctx context.Context) {
	for d := range fs.savedDeletedOpenDentries {
		d.inode.savedDeletedData = nil
	}
	fs.savedDeletedOpenDentries = nil
	fs.savedDentryRW = nil
	fs.savedHostBoundSockets = nil
}

// afterLoad is invoked by stateify.
func (fs *filesystem) afterLoad(ctx goContext.Context) {
	fs.mf = pgalloc.MemoryFileFromContext(ctx)
}

// afterLoad is invoked by stateify.
func (i *inode) afterLoad(goContext.Context) {
	i.readFD = atomicbitops.FromInt32(-1)
	i.writeFD = atomicbitops.FromInt32(-1)
	i.mmapFD = atomicbitops.FromInt32(-1)
}

// afterLoad is invoked by stateify.
func (d *dentry) afterLoad(goContext.Context) {
	if d.refs.Load() != -1 {
		refs.Register(d)
	}
}

// afterLoad is invoked by stateify.
func (i *directfsInode) afterLoad(goContext.Context) {
	i.controlFD = -1
}

// afterLoad is invoked by stateify.
func (fd *specialFileFD) afterLoad(goContext.Context) {
	fd.handle.fd = -1
}

// saveParent is called by stateify.
func (d *dentry) saveParent() *dentry {
	return d.parent.Load()
}

// loadParent is called by stateify.
func (d *dentry) loadParent(_ goContext.Context, parent *dentry) {
	d.parent.Store(parent)
}

// CompleteRestore implements
// vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(ctx context.Context, opts vfs.CompleteRestoreOptions) error {
	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()
	if fs.opts.directfs.enabled && procSelfFD < 0 {
		return fmt.Errorf("directfs requires SetProcSelfFD()")
	}
	fdmap := vfs.RestoreFilesystemFDMapFromContext(ctx)
	if fdmap == nil {
		return fmt.Errorf("no server FD map available")
	}
	fd, ok := fdmap[fs.iopts.UniqueID]
	if !ok {
		return fmt.Errorf("no server FD available for filesystem with unique ID %q, map: %#v", fs.iopts.UniqueID, fdmap)
	}
	fs.opts.fd = fd
	fs.inoByKey = make(map[inoKey]uint64)
	fs.inodeByKey = make(map[inoKey]*inode)
	prevDevMinors := fs.devMinorByHostDev
	fs.devMinorByHostDev = make(map[uint64]uint32, len(prevDevMinors))

	if err := fs.restoreRoot(ctx, &opts); err != nil {
		return vfs.PrependErrMsg("failed to restore root", err)
	}

	// Restore remaining dentries.
	if err := fs.root.restoreDescendantsRecursive(ctx, &opts); err != nil { // +checklocksforce: fs.renameMu is locked; fs.root belongs to fs.
		return err
	}

	// Restore deleted files which are still accessible via open application FDs.
	filesToDelete := make(map[*dentry]string)
	dirsToDelete := make(map[*dentry]string)
	for d := range fs.savedDeletedOpenDentries {
		if err := d.restoreDeleted(ctx, &opts, filesToDelete, dirsToDelete); err != nil { // +checklocksforce: fs.renameMu is locked; d belongs to fs.
			return err
		}
	}

	// Re-open handles for specialFileFDs. Unlike the initial open
	// (dentry.openSpecialFile()), pipes are always opened without blocking;
	// non-readable pipe FDs are opened last to ensure that they don't get
	// ENXIO if another specialFileFD represents the read end of the same pipe.
	// This is consistent with VFS1.
	haveWriteOnlyPipes := false
	for fd := fs.specialFileFDs.Front(); fd != nil; fd = fd.Next() {
		if fd.dentry().inode.fileType() == linux.S_IFIFO && !fd.vfsfd.IsReadable() {
			haveWriteOnlyPipes = true
			continue
		}
		if err := fd.completeRestore(ctx); err != nil {
			return err
		}
	}
	if haveWriteOnlyPipes {
		for fd := fs.specialFileFDs.Front(); fd != nil; fd = fd.Next() {
			if fd.dentry().inode.fileType() == linux.S_IFIFO && !fd.vfsfd.IsReadable() {
				if err := fd.completeRestore(ctx); err != nil {
					return err
				}
			}
		}
	}

	for leafD, name := range filesToDelete {
		if err := leafD.parent.Load().inode.unlink(ctx, name, 0 /* flags */); err != nil {
			return fmt.Errorf("failed to clean up recreated deleted file %q: %v", genericDebugPathname(fs, leafD), err)
		}
	}

	for len(dirsToDelete) > 0 {
		// In case of nested deleted directories, only leaf directories can be
		// deleted. Then repeat as parent directories become leaves.
		leafDirectories := make(map[*dentry]struct{})
		for d := range dirsToDelete {
			leafDirectories[d] = struct{}{}
		}
		for d := range dirsToDelete {
			delete(leafDirectories, d.parent.Load())
		}
		for leafD := range leafDirectories {
			// Note that we use the name specified in dirsToDelete map, which is the
			// name used to create the temporary directory. This name may differ from
			// leafD.name if another non-deleted directory already exists there.
			if err := leafD.parent.Load().inode.unlink(ctx, dirsToDelete[leafD], linux.AT_REMOVEDIR); err != nil {
				return fmt.Errorf("failed to clean up recreated deleted directory %q: %v", genericDebugPathname(fs, leafD), err)
			}
			delete(dirsToDelete, leafD)
		}
	}

	fs.releaseDevMinors(prevDevMinors)

	// Discard state only required during restore.
	fs.savedDeletedOpenDentries = nil
	fs.savedDentryRW = nil
	fs.savedHostBoundSockets = nil

	return nil
}

// validateRestoredFileType returns an error if the remote file with the given
// mode and device number cannot be the file that i represented at checkpoint
// time. The remote filesystem may have changed between checkpoint and restore,
// so restore must not back i with a file of an unsupported or different type,
// or with a different device.
func (i *inode) validateRestoredFileType(mode, rdevMajor, rdevMinor uint32, d *dentry) error {
	if err := checkSupportedFileType(mode); err != nil {
		return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: file type validation failed: unsupported file type %#o", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, mode&linux.S_IFMT)}
	}
	if got, want := mode&linux.S_IFMT, i.fileType(); got != want {
		return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: file type validation failed: file type changed from %#o to %#o", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, want, got)}
	}
	if i.fileType() == linux.S_IFCHR && (rdevMajor != i.rdevMajor || rdevMinor != i.rdevMinor) {
		return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: device number validation failed: device number changed from %d:%d to %d:%d", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, i.rdevMajor, i.rdevMinor, rdevMajor, rdevMinor)}
	}
	return nil
}

// rebindHostSocket binds a new host socket at the path of `d` and gives it to
// the endpoint of `d`.
// Clobbers this path if there is already a socket here with the UID of `d`,
// no other hard link and no ACL.
// `dirFD` is the control FD of the parent of `d`.
// Returns the inode of the new socket file.
//
// Precondition: `d.inode` is in `fs.savedHostBoundSockets`.
//
// +checklocksread:d.inode.fs.renameMu
func (d *dentry) rebindHostSocket(ctx context.Context, dirFD lisafs.ClientFD) (lisafs.Inode, error) {
	fs := d.inode.fs
	bep := d.inode.boundEndpoint()
	ep, isEndpoint := bep.(transport.Endpoint)
	hbep, isHostBound := bep.(transport.HostBoundEndpoint)
	if !isEndpoint || !isHostBound || !d.inode.isSocket() {
		return lisafs.Inode{}, vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).rebindHostSocket: not a host-bound socket", genericDebugPathname(fs, d), fs.iopts.UniqueID)}
	}
	mode := linux.FileMode(d.inode.mode.Load())
	uid := lisafs.UID(d.inode.uid.Load())
	gid := lisafs.GID(d.inode.gid.Load())
	name := d.name
	// Bind first.
	// If we get an error other than `EADDRINUSE`, abort restore with the host file unchanged.
	childInode, boundSocketFD, err := dirFD.BindAt(ctx, ep.Type(), name, mode, uid, gid)
	if linuxerr.Equals(linuxerr.EADDRINUSE, err) {
		stat, statErr := d.statReplaceableHostSocket(ctx, dirFD)
		if statErr != nil {
			return lisafs.Inode{}, statErr
		}
		if !d.inode.cachedMetadataAuthoritative() {
			mode = linux.FileMode(stat.Mode)
			gid = lisafs.GID(stat.GID)
		}
		log.Infof("Replacing host socket file %q in mount %q", genericDebugPathname(fs, d), fs.iopts.UniqueID)
		if err := dirFD.UnlinkAt(ctx, name, 0 /* flags */); err != nil && !linuxerr.Equals(linuxerr.ENOENT, err) {
			return lisafs.Inode{}, fmt.Errorf("cannot unlink host socket file %q in mount %q: %w", genericDebugPathname(fs, d), fs.iopts.UniqueID, err)
		}
		childInode, boundSocketFD, err = dirFD.BindAt(ctx, ep.Type(), name, mode, uid, gid)
	}
	if err != nil {
		return lisafs.Inode{}, fmt.Errorf("cannot bind host socket %q in mount %q: %w", genericDebugPathname(fs, d), fs.iopts.UniqueID, err)
	}
	if err := hbep.RestoreBoundSocketFD(ctx, boundSocketFD); err != nil {
		fs.client.CloseFD(ctx, childInode.ControlFD, false /* flush */)
		if err := dirFD.UnlinkAt(ctx, name, 0 /* flags */); err != nil {
			log.Warningf("cannot unlink new host socket file %q in mount %q: %v", genericDebugPathname(fs, d), fs.iopts.UniqueID, err)
		}
		return lisafs.Inode{}, fmt.Errorf("cannot restore host socket %q in mount %q: %w", genericDebugPathname(fs, d), fs.iopts.UniqueID, err)
	}
	return childInode, nil
}

// statReplaceableHostSocket returns the stat of the file `d.name` in `dirFD`.
// Fails unless restore can replace this file with the socket of `d`.
//
// +checklocksread:d.inode.fs.renameMu
func (d *dentry) statReplaceableHostSocket(ctx context.Context, dirFD lisafs.ClientFD) (lisafs.Statx, error) {
	fs := d.inode.fs
	uid := lisafs.UID(d.inode.uid.Load())
	oldInode, walkErr := dirFD.Walk(ctx, d.name)
	if walkErr != nil {
		return lisafs.Statx{}, fmt.Errorf("cannot walk to host socket file %q in mount %q: %w", genericDebugPathname(fs, d), fs.iopts.UniqueID, walkErr)
	}
	oldFD := fs.client.NewFD(oldInode.ControlFD)
	defer oldFD.Close(ctx, false /* flush */)
	stat := oldInode.Stat
	const statMask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_NLINK | linux.STATX_UID | linux.STATX_GID
	if stat.Mask&statMask != statMask {
		return lisafs.Statx{}, vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).rebindHostSocket: file metadata not available", genericDebugPathname(fs, d), fs.iopts.UniqueID)}
	}
	if err := d.inode.validateRestoredFileType(uint32(stat.Mode), stat.RdevMajor, stat.RdevMinor, d); err != nil {
		return lisafs.Statx{}, err
	}
	if stat.Nlink > 1 {
		return lisafs.Statx{}, vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).rebindHostSocket: host socket file has %d hard links", genericDebugPathname(fs, d), fs.iopts.UniqueID, stat.Nlink)}
	}
	// Best-effort UID matching.
	if hostUID := lisafs.UID(stat.UID); hostUID != uid {
		return lisafs.Statx{}, vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).rebindHostSocket: owner validation failed: UID changed from %d to %d", genericDebugPathname(fs, d), fs.iopts.UniqueID, uid, hostUID)}
	}
	// We do not copy ACLs to the new socket file.
	// `EOPNOTSUPP` means no ACL support only when it comes from the host filesystem.
	if _, aclErr := oldFD.GetXattr(ctx, linux.XATTR_NAME_POSIX_ACL_ACCESS, 0 /* size */); aclErr == nil {
		return lisafs.Statx{}, vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).rebindHostSocket: host socket file has an ACL (remove the ACL)", genericDebugPathname(fs, d), fs.iopts.UniqueID)}
	} else if !fs.client.IsSupported(lisafs.FGetXattr) || (!linuxerr.Equals(linuxerr.ENODATA, aclErr) && !linuxerr.Equals(linuxerr.EOPNOTSUPP, aclErr)) {
		return lisafs.Statx{}, fmt.Errorf("cannot read ACL of host socket file %q in mount %q: %w", genericDebugPathname(fs, d), fs.iopts.UniqueID, aclErr)
	}
	return stat, nil
}

// Preconditions: d is not synthetic.
//
// +checklocksread:d.inode.fs.renameMu
func (d *dentry) restoreDescendantsRecursive(ctx context.Context, opts *vfs.CompleteRestoreOptions) error {
	d.childrenMu.Lock()
	defer d.childrenMu.Unlock()
	for _, child := range d.children {
		if child == nil {
			continue
		}
		if child.inode.isSynthetic() {
			continue
		}
		if err := child.restoreFile(ctx, opts); err != nil { // +checklocksforce: child shares fs.
			return err
		}
		if err := child.restoreDescendantsRecursive(ctx, opts); err != nil { // +checklocksforce: child shares fs.
			return err
		}
	}
	return nil
}

// restoreDeleted restores a deleted dentry for a directory or regular file.
//
// Preconditions:
//   - d.isRegularFile() || d.isDir()
//   - d.savedDeletedData != nil iff d.isRegularFile()
//
// +checklocks:d.inode.fs.renameMu
func (d *dentry) restoreDeleted(ctx context.Context, opts *vfs.CompleteRestoreOptions, filesToDelete, dirsToDelete map[*dentry]string) error {
	parent := d.parent.Load()
	if _, ok := d.inode.fs.savedDeletedOpenDentries[parent]; ok {
		// Recursively restore the parent first if the parent is also deleted.
		if err := parent.restoreDeleted(ctx, opts, filesToDelete, dirsToDelete); err != nil { // +checklocksforce: parent shares fs.
			return err
		}
	}
	switch {
	case d.inode.isRegularFile():
		return d.restoreDeletedRegularFile(ctx, opts, filesToDelete)
	case d.isDir():
		return d.restoreDeletedDirectory(ctx, opts, dirsToDelete)
	default:
		return fmt.Errorf("gofer.dentry(%q).restoreDeleted: invalid file type %s", genericDebugPathname(d.inode.fs, d), linux.FileMode(d.inode.mode.Load()))
	}
}

func randomNameForDeleted(name string) string {
	var randBuf [8]byte
	rand.Read(randBuf[:])
	return fmt.Sprintf("%s.tmp-gvisor-restore-%s", name, hex.EncodeToString(randBuf[:]))
}

// +checklocks:d.inode.fs.renameMu
func (d *dentry) restoreDeletedDirectory(ctx context.Context, opts *vfs.CompleteRestoreOptions, dirsToDelete map[*dentry]string) error {
	// Recreate the directory on the host filesystem. This will be deleted later.
	parent := d.parent.Load()
	_, err := parent.mkdir(ctx, d.name, linux.FileMode(d.inode.mode.Load()), auth.KUID(d.inode.uid.Load()), auth.KGID(d.inode.gid.Load()), false /* createDentry */)
	if linuxerr.Equals(linuxerr.EEXIST, err) {
		// Change d.name for the remainder of this function.
		origName := d.name
		genericSetParentAndName(d.inode.fs, d, parent, randomNameForDeleted(origName))
		defer genericSetParentAndName(d.inode.fs, d, parent, origName)
		log.Warningf("Deleted directory %q was replaced with a new directory at the same path, using new name %q", genericDebugPathname(d.inode.fs, d), d.name)
		_, err = parent.mkdir(ctx, d.name, linux.FileMode(d.inode.mode.Load()), auth.KUID(d.inode.uid.Load()), auth.KGID(d.inode.gid.Load()), false /* createDentry */)
	}
	if err != nil {
		return fmt.Errorf("failed to re-create deleted directory %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}
	// Restore the directory.
	if err := d.restoreFile(ctx, opts); err != nil {
		if err := parent.inode.unlink(ctx, d.name, linux.AT_REMOVEDIR); err != nil {
			log.Warningf("failed to clean up recreated deleted directory %q: %v", genericDebugPathname(d.inode.fs, d), err)
		}
		return fmt.Errorf("failed to restore deleted directory: %w", err)
	}
	// We will delete the directory later. We need to keep it around in case any
	// of its children need to be restored after this.
	dirsToDelete[d] = d.name
	delete(d.inode.fs.savedDeletedOpenDentries, d)
	return nil
}

// +checklocks:d.inode.fs.renameMu
func (d *dentry) restoreDeletedRegularFile(ctx context.Context, opts *vfs.CompleteRestoreOptions, filesToDelete map[*dentry]string) error {
	// Recreate the file on the host filesystem (this is temporary).
	parent := d.parent.Load()
	_, h, err := parent.openCreate(ctx, d.name, linux.O_WRONLY, linux.FileMode(d.inode.mode.Load()), auth.KUID(d.inode.uid.Load()), auth.KGID(d.inode.gid.Load()), false /* createDentry */)
	if linuxerr.Equals(linuxerr.EEXIST, err) {
		// Change d.name for the remainder of this function.
		origName := d.name
		genericSetParentAndName(d.inode.fs, d, parent, randomNameForDeleted(origName))
		defer genericSetParentAndName(d.inode.fs, d, parent, origName)
		log.Warningf("Deleted file %q was replaced with a new file at the same path, using new name %q", genericDebugPathname(d.inode.fs, d), d.name)
		_, h, err = parent.openCreate(ctx, d.name, linux.O_WRONLY, linux.FileMode(d.inode.mode.Load()), auth.KUID(d.inode.uid.Load()), auth.KGID(d.inode.gid.Load()), false /* createDentry */)
	}
	if err != nil {
		return fmt.Errorf("failed to re-create deleted file %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}
	defer h.close(ctx)
	// In case of errors, clean up the recreated file.
	name := d.name
	unlinkCU := cleanup.Make(func() {
		if err := parent.inode.unlink(ctx, name, 0 /* flags */); err != nil {
			log.Warningf("failed to clean up recreated deleted file %q: %v", genericDebugPathname(d.inode.fs, d), err)
		}
	})
	defer unlinkCU.Clean()
	// Write the file data to the recreated file.
	n, err := h.writeFromBlocksAt(ctx, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(d.inode.savedDeletedData)), 0)
	if err != nil {
		return fmt.Errorf("failed to write deleted file %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}
	if n != uint64(len(d.inode.savedDeletedData)) {
		return fmt.Errorf("failed to write all of deleted file %q: wrote %d bytes, expected %d", genericDebugPathname(d.inode.fs, d), n, len(d.inode.savedDeletedData))
	}
	d.inode.savedDeletedData = nil
	// Restore the file. Note that timestamps may not match since we re-created
	// the file on the host.
	recreateOpts := *opts
	recreateOpts.ValidateFileModificationTimestamps = false
	if err := d.restoreFile(ctx, &recreateOpts); err != nil {
		return fmt.Errorf("failed to restore deleted regular file: %w", err)
	}
	// We will delete the file later.
	unlinkCU.Release()
	filesToDelete[d] = name
	delete(d.inode.fs.savedDeletedOpenDentries, d)
	return nil
}

func (fd *specialFileFD) completeRestore(ctx context.Context) error {
	d := fd.dentry()
	h, err := d.openHandle(ctx, fd.vfsfd.IsReadable(), fd.vfsfd.IsWritable(), false /* trunc */)
	if err != nil {
		return fmt.Errorf("failed to open handle for specialFileFD for %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}
	fd.handle = h
	fd.mmapFile.SetFD(int(h.fd))

	if h.fd < 0 && !fd.queue.IsEmpty() {
		return fmt.Errorf("cannot restore waiters for %q: gofer did not donate a host file descriptor", genericDebugPathname(d.inode.fs, d))
	}
	if err := fd.initWaitQueue(d.inode.fileType()); err != nil {
		return fmt.Errorf("restoring wait queue for %q: %w", genericDebugPathname(d.inode.fs, d), err)
	}

	return nil
}
