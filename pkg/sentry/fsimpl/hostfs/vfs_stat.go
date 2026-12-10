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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	if err := fs.ws.beforeChange(ctx); err != nil {
		return err
	}
	fs.ws.maybeRefreshMeta(false)
	fs.lock()
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		fs.unlock(ctx)
		return err
	}
	d.IncRef()
	fs.unlock(ctx)
	defer d.DecRef(ctx)
	if err := d.setStat(ctx, rp.Credentials(), rp.Mount(), &opts, nil); err != nil {
		return err
	}
	if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
		d.InotifyWithParent(ctx, ev, 0, vfs.InodeEvent)
	}
	return nil
}

// setStat applies opts to d. h is the open host handle when the caller is a
// file description, which lets truncation work on an unlinked file.
//
// Preconditions: fs.mu is not held.
func (d *dentry) setStat(ctx context.Context, creds *auth.Credentials, mnt *vfs.Mount, opts *vfs.SetStatOptions, h *hostHandle) error {
	e := d.inode.snapshot()
	if err := vfs.CheckSetStat(ctx, creds, opts, linux.FileMode(e.attr.Mode), nil, auth.KUID(e.attr.UID), auth.KGID(e.attr.GID)); err != nil {
		return err
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if d.fs.ws.ReadOnly() {
		return linuxerr.EROFS
	}
	if err := d.applyTruncateStat(opts, e, h); err != nil {
		return err
	}
	if err := d.applyModeAndOwnerStat(opts, e, h); err != nil {
		return err
	}
	if err := d.applyTimestampStat(&opts.Stat); err != nil {
		return err
	}
	d.inode.invalidateMeta()
	if d.fs.ws.permMode == PermHost && h != nil {
		if info, err := h.fstat(d.fs.ws.host); err == nil {
			d.inode.attrMu.Lock()
			d.inode.cur.info = info
			if !d.inode.tmpNamed.Load() {
				d.inode.cur.attr.Mode = d.inode.cur.attr.Mode&linux.S_IFMT | defaultPerm(info)
			}
			d.inode.cur.attr.UID = info.uid
			d.inode.cur.attr.GID = info.gid
			d.inode.cur.attr.Ctime = info.ctime.UnixNano()
			d.inode.attrMu.Unlock()
			return nil
		}
	}
	return d.refresh()
}

func (d *dentry) applyTruncateStat(opts *vfs.SetStatOptions, e entry, h *hostHandle) error {
	if opts.Stat.Mask&linux.STATX_SIZE == 0 {
		return nil
	}
	if err := fsutilx.CheckTruncateFileType(uint32(e.attr.Mode)); err != nil {
		return err
	}
	if opts.NeedWritePerm {
		// truncate(2), unlike ftruncate(2), needs write access to the
		// file and so fails while a process executes it.
		if err := d.inode.checkWritable(); err != nil {
			return err
		}
	}
	return d.inode.truncate(d, h, int64(opts.Stat.Size))
}

func (d *dentry) applyModeAndOwnerStat(opts *vfs.SetStatOptions, e entry, h *hostHandle) error {
	stat := &opts.Stat
	var mode, uid, gid *uint32
	if stat.Mask&linux.STATX_MODE != 0 {
		m := uint32(stat.Mode) & 0o7777
		mode = &m
	}
	if stat.Mask&linux.STATX_UID != 0 {
		uid = &stat.UID
	}
	if stat.Mask&linux.STATX_GID != 0 {
		gid = &stat.GID
	}
	if opts.ClearPrivs && !d.inode.isDir() {
		curMode := uint32(e.attr.Mode)
		if mode != nil {
			m := fsutilx.ClearSUIDAndSGID(*mode|curMode&linux.S_IFMT) & 0o7777
			mode = &m
		} else if cleared := fsutilx.ClearSUIDAndSGID(curMode); cleared != curMode {
			m := cleared & 0o7777
			mode = &m
		}
	}
	if mode == nil && uid == nil && gid == nil {
		return nil
	}
	return d.setAttr(mode, uid, gid, h)
}

func (d *dentry) applyTimestampStat(stat *linux.Statx) error {
	if stat.Mask&(linux.STATX_ATIME|linux.STATX_MTIME) == 0 {
		return nil
	}
	now := time.Now()
	var at, mt *time.Time
	if stat.Mask&linux.STATX_ATIME != 0 {
		t := fsutilx.ResolveStatxTime(stat.Atime, now)
		at = &t
	}
	if stat.Mask&linux.STATX_MTIME != 0 {
		t := fsutilx.ResolveStatxTime(stat.Mtime, now)
		mt = &t
	}
	if d.isDead() {
		return linuxerr.ENOENT
	}
	d.inode.guestBegin()
	err := d.fs.ws.chtimes(d.path(), at, mt)
	d.inode.guestEndPath(d.path())
	if err != nil {
		return translateHostError(err)
	}
	return nil
}

func (d *dentry) isDead() bool {
	d.fs.mu.RLock()
	defer d.fs.mu.RUnlock()
	return d.dead
}

// setAttr changes virtual attributes, or host attributes in PermHost mode. A
// dentry that no longer has a name updates the open handle (in PermHost mode)
// and the inode snapshot that open files see.
func (d *dentry) setAttr(mode, uid, gid *uint32, h *hostHandle) error {
	if d.fs.ws.permMode == PermHost && h != nil {
		if d.inode.tmpNamed.Load() {
			// Keep linkable O_TMPFILE (~gvx~tmp.*) at 0600 on disk until LinkAt;
			// apply owner changes to the open handle and track sanitized mode in
			// memory until linkTmp applies it before rename.
			var info *hostInfo
			if uid != nil || gid != nil {
				d.inode.guestBegin()
				st, err := d.fs.ws.setHandleAttr(h, nil, uid, gid)
				h.guestEnd(d.inode)
				if err != nil {
					return translateHostError(err)
				}
				info = &st
			}
			d.inode.attrMu.Lock()
			if info != nil {
				d.inode.cur.info = *info
				d.inode.cur.attr.UID = info.uid
				d.inode.cur.attr.GID = info.gid
				d.inode.cur.attr.Ctime = info.ctime.UnixNano()
			} else {
				d.inode.cur.attr.Ctime = time.Now().UnixNano()
			}
			stillTmp := d.inode.tmpNamed.Load()
			if mode != nil && stillTmp {
				d.inode.cur.attr.Mode = d.inode.cur.attr.Mode&linux.S_IFMT | sanitizeHostMode(*mode, false)
			}
			d.inode.attrMu.Unlock()
			if stillTmp || mode == nil {
				return nil
			}
			// linkTmpLocked finished concurrently before attrMu; apply mode to
			// the linked handle now without re-applying uid/gid.
			uid, gid = nil, nil
		}
		d.inode.guestBegin()
		info, err := d.fs.ws.setHandleAttr(h, mode, uid, gid)
		h.guestEnd(d.inode)
		if err != nil {
			return translateHostError(err)
		}
		d.inode.attrMu.Lock()
		d.inode.cur.info = info
		d.inode.cur.attr.Mode = d.inode.cur.attr.Mode&linux.S_IFMT | defaultPerm(info)
		d.inode.cur.attr.UID = info.uid
		d.inode.cur.attr.GID = info.gid
		d.inode.cur.attr.Ctime = info.ctime.UnixNano()
		d.inode.attrMu.Unlock()
		return nil
	}
	if !d.isDead() {
		rel := d.path()
		hostMut := d.fs.ws.permMode == PermHost
		if hostMut && !d.inode.isDir() {
			d.inode.guestBegin()
		}
		err := d.fs.ws.setAttrWithHandle(rel, mode, uid, gid, h)
		if hostMut {
			if d.inode.isDir() {
				d.fs.ws.watchNoteInode(d.inode)
			} else if h != nil {
				h.guestEnd(d.inode)
			} else {
				d.inode.guestEndPath(rel)
			}
		}
		if err != nil {
			return translateHostError(err)
		}
		d.inode.invalidateMeta()
		return nil
	}
	d.inode.attrMu.Lock()
	defer d.inode.attrMu.Unlock()
	a := &d.inode.cur.attr
	if mode != nil {
		a.Mode = a.Mode&linux.S_IFMT | *mode&0o7777
	}
	if uid != nil {
		a.UID = *uid
	}
	if gid != nil {
		a.GID = *gid
	}
	a.Ctime = time.Now().UnixNano()
	return nil
}

// refresh updates the inode snapshot from the host after a change. It makes
// no host call while the cached snapshot is valid.
func (d *dentry) refresh() error {
	return d.refreshAs(false)
}

// refreshIdentity is refresh for a caller that takes the size and the times
// from an open handle. A write leaves the cached snapshot valid for it.
func (d *dentry) refreshIdentity() error {
	return d.refreshAs(true)
}

func (d *dentry) refreshAs(identityOnly bool) error {
	d.fs.ws.maybeRefreshMeta(false)
	if d.isDead() {
		return nil
	}
	now := d.fs.ws.nowNano()
	if identityOnly && d.inode.identityFresh(now) || !identityOnly && d.inode.metaFresh(now) {
		return nil
	}
	seq := d.inode.beginMeta()
	e, err := d.fs.ws.lookupPath(d.path())
	if err != nil {
		return translateHostError(err)
	}
	if d.inode.matches(e) {
		d.inode.commitMeta(e, seq, now+int64(cacheTTL))
	}
	return nil
}

// StatAt implements vfs.FilesystemImpl.StatAt.
func (fs *filesystem) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	fs.ws.maybeRefreshMeta(false)
	var (
		stat linux.Statx
		d    *dentry
	)
	err := fs.resolveForRead(ctx, rp, func(found *dentry) error {
		d = found
		e := found.inode.snapshot()
		stat = found.inode.statxFor(e, fs.devMinor)
		if e.isDir() && fs.ws.countsDirLinks {
			if opts.Mask&linux.STATX_NLINK != 0 {
				stat.Nlink = found.dirLinks(e, stat.Nlink)
			} else {
				stat.Mask &^= linux.STATX_NLINK
			}
		}
		return nil
	})
	if err != nil {
		return linux.Statx{}, err
	}
	rp.AddMountRootAttr(&d.vfsd, &stat)
	return stat, nil
}

func (i *inode) statxFor(e entry, devMinor uint32) linux.Statx {
	info := e.info
	nlink := info.nlink
	switch {
	case i.unlinked.Load():
		// No name reaches the file. Linux and macOS report this through
		// fstat. A Windows file keeps a link count while a handle stays
		// open, and a named temporary file keeps its host name.
		nlink = 0
	case e.isDir() && nlink < 2:
		nlink = 2
	}
	btime := info.btime
	if btime.IsZero() {
		btime = info.mtime
	}
	mtime := info.mtime
	if e.attr.Mtime > mtime.UnixNano() {
		mtime = time.Unix(0, e.attr.Mtime)
	}
	ctime := info.ctime
	if e.attr.Ctime > ctime.UnixNano() {
		ctime = time.Unix(0, e.attr.Ctime)
	}
	blocks := uint64(info.blocks)
	if blocks == 0 && info.size > 0 {
		blocks = (uint64(info.size) + 511) / 512
	}
	rdevMajor, rdevMinor := unpackRdev(e.attr.Rdev)
	return fsutilx.NewStatx(fsutilx.StatxAttr{
		Blksize:   4096,
		Nlink:     nlink,
		UID:       e.attr.UID,
		GID:       e.attr.GID,
		Mode:      uint16(e.attr.Mode),
		Ino:       i.inoNum(),
		Size:      uint64(info.size),
		Blocks:    blocks,
		Atime:     fsutilx.StatxTimestampFromTime(info.atime),
		Mtime:     fsutilx.StatxTimestampFromTime(mtime),
		Ctime:     fsutilx.StatxTimestampFromTime(ctime),
		Btime:     fsutilx.StatxTimestampFromTime(btime),
		DevMajor:  0,
		DevMinor:  devMinor,
		RdevMajor: rdevMajor,
		RdevMinor: rdevMinor,
	})
}

// StatFSAt implements vfs.FilesystemImpl.StatFSAt. It reports the capacity of
// the host volume.
func (fs *filesystem) StatFSAt(ctx context.Context, rp *vfs.ResolvingPath) (linux.Statfs, error) {
	fs.lock()
	_, err := fs.resolveLocked(ctx, rp)
	fs.unlock(ctx)
	if err != nil {
		return linux.Statfs{}, err
	}
	return fs.statFS()
}

// GetPosixACLAt implements vfs.FilesystemImpl.GetPosixACLAt.
//
// hostfs does not enforce POSIX ACLs, so every file has none. The overlay
// filesystem reads the ACLs of each layer on every lookup and on mount. An
// error would make hostfs unusable as an overlay layer.
func (fs *filesystem) GetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	fs.lock()
	_, err := fs.resolveLocked(ctx, rp)
	fs.unlock(ctx)
	return nil, err
}

// SetPosixACLAt implements vfs.FilesystemImpl.SetPosixACLAt.
func (fs *filesystem) SetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	return nil, 0, linuxerr.EOPNOTSUPP
}
