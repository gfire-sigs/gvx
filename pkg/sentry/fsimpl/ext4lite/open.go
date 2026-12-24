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

package ext4lite

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// OpenAt implements vfs.FilesystemImpl.OpenAt.
func (fs *filesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if opts.Flags&linux.O_TMPFILE != 0 {
		return fs.openTmpfile(ctx, rp, opts)
	}

	fs.lock(ctx)
	d, created, err := fs.openTargetLocked(ctx, rp, &opts)
	var parent *dentry
	var name string
	if err == nil {
		d.IncRef()
		if created {
			// Capture the creation site before another operation can rename d.
			parent, name = d.parent, d.name
		}
	}
	fs.unlock(ctx)
	if err != nil {
		return nil, err
	}
	if created {
		defer rp.Mount().EndWrite()
	}
	defer d.DecRef(ctx)
	fd, err := d.open(ctx, rp, &opts, created)
	if err != nil {
		return nil, err
	}
	if created {
		fd.SetCreated()
		parent.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.PathEvent, false)
	}
	return fd, nil
}

// openTargetLocked resolves the target of OpenAt. If it creates a file, the
// caller must end the mount write after opening it.
//
// +checklocks:fs.mu
func (fs *filesystem) openTargetLocked(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*dentry, bool, error) {
	if opts.Flags&linux.O_CREAT == 0 {
		d, err := fs.resolveLocked(ctx, rp)
		return d, false, err
	}
	mustCreate := opts.Flags&linux.O_EXCL != 0
	start := rp.Start().Impl().(*dentry)
	if !rp.Done() {
		return fs.lookupOrCreateLocked(ctx, rp, start, opts, mustCreate)
	}
	// Reject attempts to open the mount root with O_CREAT.
	if rp.MustBeDir() {
		return nil, false, linuxerr.EISDIR
	}
	if mustCreate {
		return nil, false, linuxerr.EEXIST
	}
	return start, false, nil
}

// +checklocks:fs.mu
func (fs *filesystem) lookupOrCreateLocked(ctx context.Context, rp *vfs.ResolvingPath, start *dentry, opts *vfs.OpenOptions, mustCreate bool) (*dentry, bool, error) {
afterTrailingSymlink:
	parent, err := fs.walkParentDirLocked(ctx, rp, start)
	if err != nil {
		return nil, false, err
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, err
	}
	if rp.MustBeDir() {
		return nil, false, linuxerr.EISDIR
	}
	name := rp.Component()
	child, followed, err := fs.stepLocked(ctx, rp, parent)
	if followed {
		if mustCreate {
			return nil, false, linuxerr.EEXIST
		}
		if err != nil {
			return nil, false, err
		}
		start = parent
		goto afterTrailingSymlink
	}
	if linuxerr.Equals(linuxerr.ENOENT, err) {
		child, err := fs.createRegularLocked(rp, parent, name, opts.Mode)
		return child, err == nil, err
	}
	if err != nil {
		return nil, false, err
	}
	if mustCreate {
		return nil, false, linuxerr.EEXIST
	}
	if rp.MustBeDir() && !child.inode.isDir() {
		return nil, false, linuxerr.ENOTDIR
	}
	return child, false, nil
}

// createRegularLocked creates a missing regular file. On success it transfers
// the mount writer to the caller so the mount stays writable through FD init.
//
// +checklocks:fs.mu
func (fs *filesystem) createRegularLocked(rp *vfs.ResolvingPath, parent *dentry, name string, mode linux.FileMode) (*dentry, error) {
	if name == "." || name == ".." {
		return nil, linuxerr.EISDIR
	}
	if parent.dead {
		return nil, linuxerr.ENOENT
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return nil, err
	}
	// Keep the mount writable from inode creation through FD init.
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return nil, err
	}
	var ino *inode
	if err := fs.writeOp(mnt, func(policy allocPolicy) error {
		uid, gid, _ := parent.inode.newOwner(rp.Credentials())
		var err error
		ino, err = fs.newChildLocked(parent, name, modeRegular|uint16(mode&0o7777), uid, gid, 0, nil, policy)
		return err
	}); err != nil {
		mnt.EndWrite()
		return nil, err
	}
	return fs.newDentryLocked(parent, name, ino), nil
}

// open creates the file description of d. The afterCreate flag is set when
// OpenAt just created the file, which skips the permission checks as Linux does.
//
// Preconditions: no filesystem lock is held.
func (d *dentry) open(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions, afterCreate bool) (*vfs.FileDescription, error) {
	ats := vfs.AccessTypesForOpenFlags(opts)
	ino := d.inode
	if opts.FileExec && !ino.isRegular() && !ino.isSymlink() {
		// Only regular files execute. Reject before the open can block on a
		// FIFO, as fs/namei.c:may_open() does. A symlink gets ELOOP below.
		return nil, linuxerr.EACCES
	}
	if !afterCreate {
		if err := ino.checkPermissions(rp.Credentials(), ats); err != nil {
			return nil, err
		}
		if ats.MayWrite() && ino.isRegular() {
			if d.fs.readOnly {
				return nil, linuxerr.EROFS
			}
			// A file that a process executes rejects writers, and O_TRUNC
			// counts as a write.
			if err := ino.writeCount.CheckWrite(); err != nil {
				return nil, err
			}
		}
	}
	switch ino.kind {
	case modeRegular:
		if !afterCreate && opts.Flags&linux.O_TRUNC != 0 {
			return d.openTruncated(ctx, rp, opts)
		}
		return d.openRegular(ctx, rp, opts, afterCreate)
	case modeDir:
		return d.openDir(ctx, rp, opts, ats)
	case modeSymlink:
		// A symlink opens only with O_PATH, which the VFS handles.
		return nil, linuxerr.ELOOP
	default:
		return d.openSpecial(ctx, rp, opts)
	}
}

// openTruncated holds the mount writer count across both the truncate and
// privilege clearing, including when the resulting FD is read-only.
func (d *dentry) openTruncated(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	mnt := rp.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return nil, err
	}
	defer mnt.EndWrite()
	fd, err := d.openRegular(ctx, rp, opts, false)
	if err != nil {
		return nil, err
	}
	if err := d.clearPrivsAfterTruncate(mnt, rp.Credentials()); err != nil {
		fd.DecRef(ctx)
		return nil, err
	}
	return fd, nil
}

// clearSUIDAndSGID clears the set-user-ID and set-group-ID bits of a
// non-directory mode after a write, truncation, or ownership change.
func clearSUIDAndSGID(mode uint16) uint16 {
	return uint16(fsutilx.ClearSUIDAndSGID(uint32(mode)))
}

// clearPrivsMode returns mode without the set-user-ID and set-group-ID bits. A
// caller that holds CAP_FSETID for the file keeps the bits, as Linux allows.
func clearPrivsMode(creds *auth.Credentials, mode uint16, uid, gid uint32) uint16 {
	return uint16(fsutilx.ClearPrivsMode(creds, uint32(mode), uid, gid))
}

// clearPrivsAfterTruncate removes the set-user-ID and set-group-ID bits and the
// file capabilities after O_TRUNC, as Linux does when a truncate changes a
// file. It runs after the truncate, so the caller has the write permission.
func (d *dentry) clearPrivsAfterTruncate(mnt *vfs.Mount, creds *auth.Credentials) error {
	return d.fs.writeOp(mnt, func(policy allocPolicy) error {
		d.inode.mutate(func(n *node) {
			n.mode = clearPrivsMode(creds, n.mode, n.uid, n.gid)
		})
		return d.inode.killCapabilityPolicy(policy)
	})
}
