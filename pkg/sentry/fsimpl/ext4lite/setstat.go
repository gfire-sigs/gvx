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

const (
	// minTimeSec and maxTimeSec bound the seconds that an inode stores. The
	// on-disk format holds a signed 32-bit value and two bits of epoch.
	minTimeSec = -(1 << 31)
	maxTimeSec = 3<<32 + 1<<31 - 1
)

func statxTimestamp(t tstamp) linux.StatxTimestamp {
	return linux.StatxTimestamp{Sec: t.sec, Nsec: t.nsec}
}

// timeFromStatx converts a timestamp of a set-time request. The value now
// replaces UTIME_NOW.
func timeFromStatx(ts linux.StatxTimestamp, now tstamp) tstamp {
	if ts.Nsec == linux.UTIME_NOW {
		return now
	}
	return tstamp{sec: min(max(ts.Sec, minTimeSec), maxTimeSec), nsec: ts.Nsec}
}

// statx builds the stat result of the inode.
func (i *inode) statx() linux.Statx {
	a := i.attr()
	var rdevMajor, rdevMinor uint32
	if i.kind == modeChar || i.kind == modeBlock {
		rdevMajor, rdevMinor = decodeRdev(a.rdev)
	}
	return fsutilx.NewStatx(fsutilx.StatxAttr{
		Blksize:   blockSize,
		Nlink:     a.links,
		UID:       a.uid,
		GID:       a.gid,
		Mode:      a.mode,
		Ino:       uint64(i.ino),
		Size:      a.size,
		Blocks:    a.nblocks * (blockSize / 512),
		Atime:     statxTimestamp(a.atime),
		Mtime:     statxTimestamp(a.mtime),
		Ctime:     statxTimestamp(a.ctime),
		Btime:     statxTimestamp(a.crtime),
		DevMajor:  i.fs.dev.Major,
		DevMinor:  i.fs.dev.Minor,
		RdevMajor: rdevMajor,
		RdevMinor: rdevMinor,
	})
}

// atimeOff reports that the mount keeps the old access time: the volume is
// read-only, or the mount has noatime. The call takes the mount lock of the
// VFS, so the caller MUST NOT hold fs.mu. A mount operation holds the mount lock
// while it asks the filesystem for fs.mu (IsDescendant). A caller that holds
// fs.mu here would deadlock with that operation.
func (fs *filesystem) atimeOff(mnt *vfs.Mount) bool {
	return fs.readOnly || mnt.Options().Flags.NoATime
}

// touchAtime sets the access time to now, unless atimeOff reports true. The
// caller MUST NOT hold fs.mu.
func (i *inode) touchAtime(mnt *vfs.Mount) {
	if i.fs.atimeOff(mnt) {
		return
	}
	i.setAtime(mnt)
}

// setAtime sets the access time to now. It does not take the mount lock of the
// VFS, so the caller can hold fs.mu.
func (i *inode) setAtime(mnt *vfs.Mount) {
	if err := mnt.CheckBeginWrite(); err != nil {
		return
	}
	defer mnt.EndWrite()
	i.n.touchAtime(i.fs.now())
}

// touchAtime records a read-side timestamp without enlarging an ordinary
// metadata transaction. A later ordinary change to the node includes atime.
func (n *node) touchAtime(now tstamp) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.deleted || n.atime == now {
		return
	}
	n.atime = now
	if n.dirtyInode {
		return
	}
	v := n.v
	v.nodeMu.Lock()
	defer v.nodeMu.Unlock()
	if _, queued := v.drainingAtimes[n]; queued {
		return
	}
	if v.pendingAtimes == nil {
		v.pendingAtimes = make(map[*node]struct{})
	}
	v.pendingAtimes[n] = struct{}{}
}

// truncate sets the size of a regular file and trims the mapped-page cache.
func (i *inode) truncate(size uint64) error {
	return toLinuxErr(i.truncatePolicy(size, allocReuseHeld))
}

func (i *inode) truncatePolicy(size uint64, policy allocPolicy) error {
	i.wmu.Lock()
	defer i.wmu.Unlock()
	return i.truncatePolicyLocked(size, policy)
}

// truncatePolicyLocked is truncatePolicy for a caller that holds i.wmu.
func (i *inode) truncatePolicyLocked(size uint64, policy allocPolicy) error {
	i.n.mu.RLock()
	old := i.n.size
	i.n.mu.RUnlock()
	if err := i.n.truncatePolicy(size, policy); err != nil {
		return toWriteOpErr(err)
	}
	i.data.truncated(old, size)
	i.touchMCtime()
	return nil
}

// setStat applies opts to the inode. The caller holds no filesystem lock,
// because a truncation calls into the memory manager.
func (i *inode) setStat(ctx context.Context, creds *auth.Credentials, mnt *vfs.Mount, opts *vfs.SetStatOptions) error {
	stat := &opts.Stat
	mask := stat.Mask
	if mask == 0 {
		return nil
	}
	mode, uid, gid, acl, err := i.ownerACL()
	if err != nil {
		return err
	}
	if err := fsutilx.CheckSetStatACL(ctx, creds, opts, fsutilx.FileAccess{Mode: mode, ACL: acl, UID: uid, GID: gid}); err != nil {
		return err
	}
	if opts.NeedWritePerm {
		// truncate(2) needs write access, so it fails on a file that a process
		// executes.
		if err := i.writeCount.CheckWrite(); err != nil {
			return err
		}
	}
	return i.fs.writeOp(mnt, func(policy allocPolicy) error {
		bumpC := false
		if mask&linux.STATX_SIZE != 0 {
			if err := fsutilx.CheckTruncateFileType(uint32(i.kind)); err != nil {
				return err
			}
			if err := i.truncatePolicy(stat.Size, policy); err != nil {
				return err
			}
		}
		// The permission bits of a chmod go to the access ACL only after the
		// truncate step. The ACL change and the mode change share one node lock,
		// so a failed step leaves the ACL and the mode as they were.
		perm := uint16(stat.Mode & 0o777)
		now := i.fs.now()
		clearPrivs := opts.ClearPrivs
		apply := func(n *node) {
			if mask&linux.STATX_UID != 0 {
				n.uid = stat.UID
				bumpC = true
			}
			if mask&linux.STATX_GID != 0 {
				n.gid = stat.GID
				bumpC = true
			}
			if mask&linux.STATX_MODE != 0 {
				m := (n.mode & modeTypeMask) | uint16(stat.Mode&0o7000) | perm
				if clearPrivs {
					m = clearSUIDAndSGID(m)
					clearPrivs = false
				}
				n.mode = m
				bumpC = true
			}
			if clearPrivs {
				n.mode = clearSUIDAndSGID(n.mode)
				bumpC = true
			}
			if mask&linux.STATX_ATIME != 0 {
				n.atime = timeFromStatx(stat.Atime, now)
				bumpC = true
			}
			if mask&linux.STATX_MTIME != 0 {
				n.mtime = timeFromStatx(stat.Mtime, now)
				bumpC = true
			}
			if mask&linux.STATX_CTIME != 0 {
				n.ctime = timeFromStatx(stat.Ctime, now)
				bumpC = false
			}
			if bumpC {
				n.ctime = now
			}
		}
		n := i.n
		n.mu.Lock()
		if mask&linux.STATX_MODE != 0 {
			// The mask of an ACL takes the group bits of the mode, as chmod does.
			newPerm, err := n.chmodACLLocked(perm, policy)
			if err != nil {
				n.mu.Unlock()
				return toWriteOpErr(err)
			}
			perm = newPerm
		}
		apply(n)
		n.markDirtyLocked()
		n.mu.Unlock()
		if opts.ClearPrivs {
			// A change of the content or the owner removes the file capabilities.
			if err := i.n.removeXattrPolicy(linux.XATTR_SECURITY_CAPABILITY, policy); err != nil && !linuxerr.Equals(linuxerr.ENODATA, err) {
				return toWriteOpErr(err)
			}
		}
		return nil
	})
}

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	fs.lock(ctx)
	d, err := fs.resolveLocked(ctx, rp)
	if err != nil {
		fs.unlock(ctx)
		return err
	}
	d.IncRef()
	fs.unlock(ctx)
	defer d.DecRef(ctx)
	if err := d.inode.setStat(ctx, rp.Credentials(), rp.Mount(), &opts); err != nil {
		return err
	}
	if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
		d.InotifyWithParent(ctx, ev, 0, vfs.InodeEvent)
	}
	return nil
}
