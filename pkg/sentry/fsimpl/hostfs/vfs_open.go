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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// OpenAt implements vfs.FilesystemImpl.OpenAt.
func (fs *filesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fs.ws.maybeRefreshMeta(false)
	if opts.Flags&(linux.O_CREAT|linux.O_TRUNC|linux.O_TMPFILE) != 0 {
		// The call can create or cut a host file.
		if err := fs.ws.beforeChange(ctx); err != nil {
			return nil, err
		}
	}
	if opts.Flags&linux.O_TMPFILE != 0 {
		return fs.openTmpfile(ctx, rp, opts)
	}
	if opts.Flags&linux.O_CREAT == 0 {
		return fs.openExistingAt(ctx, rp, &opts)
	}
	return fs.openCreateAt(ctx, rp, &opts)
}

func (fs *filesystem) openExistingAt(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	var d *dentry
	err := fs.resolveForRead(ctx, rp, func(found *dentry) error {
		found.IncRef()
		d = found
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer d.DecRef(ctx)
	return d.open(ctx, rp, opts, nil)
}

func (fs *filesystem) openCreateAt(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	mustCreate := opts.Flags&linux.O_EXCL != 0
	start := rp.Start().Impl().(*dentry)
	fs.lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			fs.unlock(ctx)
			unlocked = true
		}
	}
	defer unlock()

	if rp.Done() {
		if rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		if err := fs.refreshLocked(start); err != nil {
			return nil, err
		}
		start.IncRef()
		defer start.DecRef(ctx)
		unlock()
		return start.open(ctx, rp, opts, nil)
	}

	finishCreate := func(parent, child *dentry, h *hostHandle, name string) (*vfs.FileDescription, error) {
		defer child.DecRef(ctx)
		fd, err := child.open(ctx, rp, opts, h)
		if err != nil {
			return nil, err
		}
		fd.SetCreated()
		parent.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.PathEvent, false)
		return fd, nil
	}

	retriedExist := false
	triedFirst := false
	for {
		parent, err := fs.walkParentDirLocked(ctx, rp, start)
		if err != nil {
			return nil, err
		}
		if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
			return nil, err
		}
		if rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		name := rp.Component()
		if parent.dead && name != "." && name != ".." {
			return nil, linuxerr.ENOENT
		}
		if !triedFirst && fs.mayCreateFirstLocked(rp, parent, name, mustCreate) {
			triedFirst = true
			child, h, attempted, err := fs.createFirstForOpenLocked(rp, parent, name, opts.Mode)
			switch {
			case attempted && err == nil:
				unlock()
				return finishCreate(parent, child, h, name)
			case attempted && errors.Is(err, iofs.ErrExist):
				// The name is taken: stop creating first in this directory
				// and resolve the name as before.
				parent.inode.createFirst = false
				parent.inode.negDel(name)
				if mustCreate {
					return nil, linuxerr.EEXIST
				}
			case attempted:
				// Fall back to lookup so an existing uncached file still
				// opens (or reports EEXIST for O_EXCL) when create fails
				// before checking existence (for example errMetaFull).
				parent.inode.createFirst = false
			}
		}
		child, followed, err := fs.stepLocked(ctx, rp, parent)
		if followed {
			if mustCreate {
				return nil, linuxerr.EEXIST
			}
			if err != nil {
				return nil, err
			}
			start = parent
			continue
		}
		if linuxerr.Equals(linuxerr.ENOENT, err) {
			createdChild, createdHandle, retry, createErr := fs.createChildForOpenLocked(rp, parent, name, opts.Mode, mustCreate, retriedExist)
			if retry {
				retriedExist = true
				start = parent
				continue
			}
			if createErr != nil {
				return nil, createErr
			}
			unlock()
			return finishCreate(parent, createdChild, createdHandle, name)
		}
		if err != nil {
			return nil, err
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		if rp.MustBeDir() && !child.inode.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		child.IncRef()
		defer child.DecRef(ctx)
		unlock()
		return child.open(ctx, rp, opts, nil)
	}
}

func (fs *filesystem) createChildForOpenLocked(rp *vfs.ResolvingPath, parent *dentry, name string, mode linux.FileMode, mustCreate, retriedExist bool) (*dentry, *hostHandle, bool, error) {
	if name == "." || name == ".." {
		return nil, nil, false, linuxerr.EISDIR
	}
	if parent.dead {
		return nil, nil, false, linuxerr.ENOENT
	}
	if err := parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return nil, nil, false, err
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return nil, nil, false, err
	}
	defer rp.Mount().EndWrite()
	rel := joinRelPath(parent.relPath, name)
	uid, gid, _ := newOwner(parent.inode, rp.Credentials())
	f, e, err := fs.ws.createHandle(rel, uint32(mode)&0o7777, uint32(uid), uint32(gid))
	if errors.Is(err, iofs.ErrExist) && !mustCreate && !retriedExist {
		// A host process created the name after the negative entry. Drop
		// the entry and resolve the name again, once.
		parent.inode.negDel(name)
		return nil, nil, true, nil
	}
	if err != nil {
		return nil, nil, false, translateHostError(err)
	}
	return fs.attachCreatedLocked(parent, name, rel, e), f, false, nil
}

// attachCreatedLocked records a file that the guest just created in parent
// and returns its dentry with a reference for the caller.
func (fs *filesystem) attachCreatedLocked(parent *dentry, name, rel string, e entry) *dentry {
	parent.inode.negDel(name)
	parent.inode.noteChildrenChanged()
	parent.inode.createFirst = true
	child := fs.attachChildLocked(parent, name, rel, e, fs.ws.nowNano()+int64(cacheTTL))
	child.IncRef()
	return child
}

// mayCreateFirstLocked reports whether an O_CREAT open of name in parent may
// try the host create before it looks the name up. A cached dentry can be a
// link to follow, a mount point or an existing file, so it always takes the
// lookup path; so does a directory where the last attempt found the name
// taken, unless O_EXCL makes the create the answer either way.
func (fs *filesystem) mayCreateFirstLocked(rp *vfs.ResolvingPath, parent *dentry, name string, mustCreate bool) bool {
	if parent.dead || !fs.ws.plainNames() || fs.ws.ReadOnly() {
		return false
	}
	if name == "." || name == ".." || len(name) > maxFilenameLen {
		return false
	}
	if parent.children[name] != nil {
		return false
	}
	if !mustCreate && !parent.inode.createFirst {
		return false
	}
	// Without write permission an O_CREAT open of an existing file must
	// still succeed, so do not try.
	return parent.inode.checkPermissions(rp.Credentials(), vfs.MayWrite) == nil
}

// createFirstForOpenLocked creates name in parent without a lookup. attempted
// is false when the mount refused the write before any host call; the caller
// then takes the lookup path. Otherwise err is the untranslated host error.
func (fs *filesystem) createFirstForOpenLocked(rp *vfs.ResolvingPath, parent *dentry, name string, mode linux.FileMode) (*dentry, *hostHandle, bool, error) {
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return nil, nil, false, nil
	}
	defer rp.Mount().EndWrite()
	rel := joinRelPath(parent.relPath, name)
	uid, gid, _ := newOwner(parent.inode, rp.Credentials())
	f, e, err := fs.ws.createHandle(rel, uint32(mode)&0o7777, uint32(uid), uint32(gid))
	if err != nil {
		return nil, nil, true, err
	}
	return fs.attachCreatedLocked(parent, name, rel, e), f, true, nil
}

// open creates the file description for d. created is the host handle of a
// file that OpenAt just created, or nil.
//
// Preconditions: fs.mu is not held.
func (d *dentry) open(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions, created *hostHandle) (*vfs.FileDescription, error) {
	closeCreated := func() {
		if created != nil {
			_ = created.decRef()
		}
	}
	ats := vfs.AccessTypesForOpenFlags(opts)
	if opts.FileExec && !d.inode.isRegular() && !d.inode.isSymlink() {
		closeCreated()
		return nil, linuxerr.EACCES
	}
	if created == nil {
		if err := d.inode.checkPermissions(rp.Credentials(), ats); err != nil {
			return nil, err
		}
		// Linux rejects a write open of a running program. The check covers
		// O_TRUNC, which AccessTypesForOpenFlags folds into the write access.
		if ats.MayWrite() {
			if err := d.inode.checkWritable(); err != nil {
				return nil, err
			}
		}
	}
	switch {
	case d.inode.isRegular():
		return d.openRegular(ctx, rp, opts, created)
	case d.inode.isDir():
		closeCreated()
		if opts.Flags&linux.O_CREAT != 0 || ats&vfs.MayWrite != 0 {
			return nil, linuxerr.EISDIR
		}
		if opts.Flags&linux.O_DIRECT != 0 {
			return nil, linuxerr.EINVAL
		}
		fd := &dirFD{}
		fd.dentry = d
		fd.LockFD.Init(&d.inode.locks)
		if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), &d.vfsd, &vfs.FileDescriptionOptions{AllowDirectIO: true}); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil
	case d.inode.isSpecial():
		closeCreated()
		return d.openSpecial(ctx, rp, opts)
	default:
		closeCreated()
		// Symlinks open only with O_PATH, which the VFS layer handles.
		return nil, linuxerr.ELOOP
	}
}
