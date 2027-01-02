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
	"errors"
	"io"
	"math"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fileDescription holds the members that every file description of this
// filesystem shares. The nesting lets dirFD embed both default implementations
// without ambiguity.
//
// +stateify savable
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD

	dentry *dentry
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *fileDescription) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return fd.dentry.inode.statx(), nil
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (fd *fileDescription) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	d := fd.dentry
	if err := d.inode.setStat(ctx, auth.CredentialsFromContext(ctx), fd.vfsfd.Mount(), &opts); err != nil {
		return err
	}
	if ev := vfs.InotifyEventFromStatMask(opts.Stat.Mask); ev != 0 {
		d.InotifyWithParent(ctx, ev, 0, vfs.InodeEvent)
	}
	return nil
}

// StatFS implements vfs.FileDescriptionImpl.StatFS.
func (fd *fileDescription) StatFS(ctx context.Context) (linux.Statfs, error) {
	return fd.dentry.fs.statfs(), nil
}

// regularFD implements vfs.FileDescriptionImpl for regular files.
//
// +stateify savable
type regularFD struct {
	fileDescription

	// mu protects off.
	mu  sync.Mutex `state:"nosave"`
	off int64
}

// openRegular creates the file description of a regular file. The afterCreate
// flag is set when OpenAt just created the file.
func (d *dentry) openRegular(ctx context.Context, rp *vfs.ResolvingPath, opts *vfs.OpenOptions, afterCreate bool) (*vfs.FileDescription, error) {
	fd := &regularFD{}
	fd.dentry = d
	fd.LockFD.Init(&d.inode.locks)
	mnt := rp.Mount()
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, &d.vfsd, &vfs.FileDescriptionOptions{AllowDirectIO: true}); err != nil {
		return nil, err
	}
	if !afterCreate && opts.Flags&linux.O_TRUNC != 0 {
		err := d.fs.writeOp(mnt, func(policy allocPolicy) error { return d.inode.truncatePolicy(0, policy) })
		if err != nil {
			fd.vfsfd.DecRef(ctx)
			return nil, err
		}
	}
	return &fd.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *regularFD) Release(ctx context.Context) {}

// OnClose implements vfs.FileDescriptionImpl.OnClose. It reports the write-back
// failure of a memory mapping that ended before the file description closed.
func (fd *regularFD) OnClose(ctx context.Context) error {
	return toLinuxErr(fd.dentry.inode.data.TakeWritebackErr())
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *regularFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if err := fsutilx.CheckRWFlags(opts.Flags); err != nil {
		return 0, err
	}
	n := dst.NumBytes()
	if n == 0 {
		return 0, nil
	}
	ino := fd.dentry.inode
	// Mapped pages that a guest wrote must reach the engine before the read.
	end := uint64(offset) + uint64(n)
	if end < uint64(offset) {
		end = math.MaxUint64
	}
	if err := ino.flushMapped(uint64(offset), end); err != nil {
		return 0, toLinuxErr(err)
	}
	r := nodeReader{n: ino.n, off: offset}
	read, err := dst.CopyOutFrom(ctx, &r)
	if read > 0 {
		fd.dentry.fs.dev.AccountIO(ctx, blockdev.Read, uint64(read), 1)
		ino.touchAtime(fd.vfsfd.Mount())
	}
	switch {
	case err == nil:
		return read, nil
	case errors.Is(err, io.EOF):
		if read > 0 {
			return read, nil
		}
		return 0, io.EOF
	default:
		return read, toLinuxErr(err)
	}
}

// nodeReader reads a node at an offset straight into the blocks of a
// destination.
type nodeReader struct {
	n   *node
	off int64
}

// ReadToBlocks implements safemem.Reader.ReadToBlocks. A short read returns the
// error of the node, which is io.EOF at the end of the file.
func (r *nodeReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	done, off, err := chunkcache.ReadAtToBlocks(dsts, r.off, r.n.readAt)
	r.off = off
	return done, err
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *regularFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *regularFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	n, _, err := fd.pwrite(ctx, src, offset, opts)
	return n, err
}

// nodeWriter writes to a node and keeps the mapped-page cache coherent with
// what it wrote.
type nodeWriter struct {
	ino    *inode
	off    int64
	policy allocPolicy
}

func (w *nodeWriter) Write(p []byte) (int, error) {
	n := w.ino.n
	n.mu.RLock()
	oldSize := n.size
	n.mu.RUnlock()
	done, err := n.writeAtPolicy(p, w.off, w.policy)
	if done > 0 {
		w.ino.data.writeThrough(oldSize, w.off, p[:done])
		w.off += int64(done)
	}
	return done, err
}

func (fd *regularFD) pwrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (written, finalOff int64, err error) {
	if offset < 0 {
		return 0, offset, linuxerr.EINVAL
	}
	// RWF_DSYNC and RWF_SYNC behave as O_DSYNC and O_SYNC for this call.
	if err := fsutilx.CheckRWFlags(opts.Flags); err != nil {
		return 0, offset, err
	}
	d := fd.dentry
	if d.fs.readOnly {
		return 0, offset, linuxerr.EROFS
	}
	// Allocator-held space and journal admission have independent retries.
	// A journal retry does not change the allocator policy.
	durable := fd.vfsfd.StatusFlags()&(linux.O_DSYNC|linux.O_SYNC) != 0 || opts.Flags&(linux.RWF_DSYNC|linux.RWF_SYNC) != 0
	cur, pos := src, offset
	var total int64
	var werr error
	retryKillCap, retriedTree := false, false
	policy := allocReuseHeld
write:
	for {
		n, end, killCapFailed, err := fd.pwriteGated(ctx, cur, pos, opts, policy, retryKillCap)
		total += n
		finalOff, werr = end, err
		switch {
		case err == errTreeBudget && !retriedTree:
			retriedTree = true
		case errors.Is(err, errSpaceHeld) && policy == allocReuseHeld:
			policy = allocGrowHeld
		default:
			break write
		}
		if serr := d.fs.v.sync(); serr != nil {
			if total > 0 {
				d.fs.dev.AccountIO(ctx, blockdev.Write, uint64(total), 1)
			}
			if durable {
				return 0, offset, toLinuxErr(serr)
			}
			return total, finalOff, toLinuxErr(serr)
		}
		cur, pos = cur.DropFirst64(n), end
		retryKillCap = killCapFailed
	}
	if total > 0 {
		d.fs.dev.AccountIO(ctx, blockdev.Write, uint64(total), 1)
	}
	// The syscall reports a successful prefix even when the rest did not fit.
	if total > 0 && durable {
		// Without a durable write the call cannot honour the sync flag, so it
		// reports no progress, as Linux does for a failed generic_write_sync.
		if err := d.fs.syncInode(d.inode); err != nil {
			return 0, offset, err
		}
	}
	return total, finalOff, toLinuxErr(werr)
}

// pwriteGated writes in the operation gate. It returns the bytes that it wrote,
// the offset behind them, and the raw error of the engine, so that pwrite can
// recognize a request that waits for a flush. The gate comes before wmu, as in
// every other operation.
func (fd *regularFD) pwriteGated(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions, policy allocPolicy, retryKillCap bool) (written, finalOff int64, killCapFailed bool, err error) {
	d := fd.dentry
	ino := d.inode
	if err := d.fs.v.throttle(); err != nil {
		return 0, offset, false, err
	}
	if err := d.fs.v.enterWrite(); err != nil {
		return 0, offset, false, err
	}
	defer d.fs.v.gate.exitOp()
	ino.wmu.Lock()
	defer ino.wmu.Unlock()

	if retryKillCap {
		if kerr := ino.killCapabilityPolicy(policy); kerr != nil {
			return 0, offset, true, kerr
		}
		if src.NumBytes() == 0 {
			return 0, offset, false, nil
		}
	}
	if fsutilx.AppendsWrite(fd.vfsfd.StatusFlags(), opts.Flags) {
		ino.n.mu.RLock()
		offset = int64(ino.n.size)
		ino.n.mu.RUnlock()
	}
	if limits.FromContext(ctx) != nil {
		limit, err := vfs.CheckLimit(ctx, offset, src.NumBytes())
		if err != nil {
			return 0, offset, false, err
		}
		src = src.TakeFirst64(limit)
	}
	if src.NumBytes() == 0 {
		return 0, offset, false, nil
	}
	w := &nodeWriter{ino: ino, off: offset, policy: policy}
	n, err := src.CopyInTo(ctx, safemem.FromIOWriter{Writer: w})
	if n > 0 {
		// As with Linux, a write clears the set-user-ID and set-group-ID bits
		// and removes the file capabilities.
		now := d.fs.now()
		ino.mutate(func(nd *node) {
			nd.mtime, nd.ctime = now, now
			nd.mode = clearPrivsMode(auth.CredentialsFromContext(ctx), nd.mode, nd.uid, nd.gid)
		})
		if kerr := ino.killCapabilityPolicy(policy); kerr != nil {
			return n, offset + n, true, kerr
		}
	}
	return n, offset + n, false, err
}

// killCapability removes the file capabilities after a write. It reads the
// attributes only when the node has any.
func (i *inode) killCapability() error {
	return i.killCapabilityPolicy(allocReuseHeld)
}

func (i *inode) killCapabilityPolicy(policy allocPolicy) error {
	n := i.n
	n.mu.RLock()
	has := n.fileACL != 0 || (n.xa != nil && len(n.xa.entries) > 0)
	n.mu.RUnlock()
	if !has {
		return nil
	}
	if err := n.removeXattrPolicy(linux.XATTR_SECURITY_CAPABILITY, policy); err != nil && !linuxerr.Equals(linuxerr.ENODATA, err) {
		return toWriteOpErr(err)
	}
	return nil
}

// syncInode writes the dirty mapped data of ino to the engine and then flushes
// the volume in the strict order. It is the path of fsync, fdatasync, and of a
// write on an O_SYNC or O_DSYNC descriptor.
//
// The write-back of mapped data needs ino.wmu. The flush of the volume runs
// without it. The flush waits until no operation runs in the gate, and a write
// that already entered the gate waits for ino.wmu, so a flush under ino.wmu
// would wait for that write without end.
func (fs *filesystem) syncInode(ino *inode) error {
	var errs []error
	flushErr := fs.retryFlushHeld(func() error {
		return ino.flushMapped(0, math.MaxUint64)
	})
	ino.wmu.Lock()
	wbErr := ino.data.TakeWritebackErr()
	ino.wmu.Unlock()
	if err := errors.Join(wbErr, flushErr); err != nil {
		errs = append(errs, err)
	}
	if err := fs.v.sync(); err != nil {
		errs = append(errs, err)
	}
	return toLinuxErr(errors.Join(errs...))
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *regularFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, off, err := fd.pwrite(ctx, src, fd.off, opts)
	fd.off = off
	return n, err
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *regularFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	ino := fd.dentry.inode
	newOff, err := fsutilx.SeekOffset(fd.off, offset, whence, func() (int64, error) {
		return int64(ino.size()), nil
	}, func(off int64, seekData bool) (int64, error) {
		if off < 0 {
			return 0, linuxerr.ENXIO
		}
		// A dirty mapped page over a hole counts as data only after the
		// engine stores it.
		if err := ino.flushMapped(0, math.MaxUint64); err != nil {
			return 0, toLinuxErr(err)
		}
		if off >= int64(ino.size()) {
			return 0, linuxerr.ENXIO
		}
		if seekData {
			pos, ok := ino.n.seekData(uint64(off))
			if !ok {
				return 0, linuxerr.ENXIO
			}
			return int64(pos), nil
		}
		return int64(ino.n.seekHole(uint64(off))), nil
	})
	if err != nil {
		return 0, err
	}
	fd.off = newOff
	return newOff, nil
}

// Sync implements vfs.FileDescriptionImpl.Sync. Both fsync and fdatasync write
// the dirty mapped data first and then flush the volume in the strict order,
// so a directory entry never points to an inode that the host file lacks.
func (fd *regularFD) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	return fd.dentry.fs.syncInode(fd.dentry.inode)
}

// Allocate implements vfs.FileDescriptionImpl.Allocate. It serves the modes of
// ext4: a reservation (mode 0 and FALLOC_FL_KEEP_SIZE), FALLOC_FL_PUNCH_HOLE
// with FALLOC_FL_KEEP_SIZE, FALLOC_FL_ZERO_RANGE with or without
// FALLOC_FL_KEEP_SIZE, FALLOC_FL_COLLAPSE_RANGE, and FALLOC_FL_INSERT_RANGE.
// The checks and their order follow vfs_fallocate and ext4_fallocate.
func (fd *regularFD) Allocate(ctx context.Context, mode, offset, length uint64) error {
	op, keepSize, err := fsutilx.ParseFallocateMode(mode, fsutilx.Ext4FallocateModes)
	if err != nil {
		return err
	}
	if _, err := fsutilx.CheckFallocateRange(offset, length, maxFileSize); err != nil {
		return err
	}
	d := fd.dentry
	ino := d.inode
	checkLimit := !keepSize && (op == allocReserve || op == allocZero && offset+length > ino.size())
	if err := fsutilx.CheckFallocateLimit(ctx, offset, length, checkLimit); err != nil {
		return err
	}
	return d.fs.writeOp(fd.vfsfd.Mount(), func(policy allocPolicy) error { return fd.allocateLocked(ino, op, offset, length, keepSize, policy) })
}

// ServesFallocateModes marks the description for the fallocate system call. The
// call forwards a mode other than 0 only to a description with this method.
func (fd *regularFD) ServesFallocateModes() {}

func (i *inode) size() uint64 {
	i.n.mu.RLock()
	defer i.n.mu.RUnlock()
	return i.n.size
}

// allocateLocked runs a validated fallocate in the operation gate. The gate
// comes before wmu, as in every operation. Dirty mapped pages in the range reach
// the engine first, so the engine change covers them as well.
func (fd *regularFD) allocateLocked(ino *inode, op allocOp, offset, length uint64, keepSize bool, policy allocPolicy) error {
	ino.wmu.Lock()
	defer ino.wmu.Unlock()
	old := ino.size()
	switch op {
	case allocPunch:
		if err := ino.data.FlushRange(offset, offset+length); err != nil {
			return toWriteOpErr(err)
		}
		if err := ino.n.punchHolePolicy(offset, length, policy); err != nil {
			return toWriteOpErr(err)
		}
		ino.data.Punched(offset, length)
	case allocZero:
		if err := ino.data.FlushRange(offset, offset+length); err != nil {
			return toWriteOpErr(err)
		}
		if err := ino.n.zeroRangePolicy(offset, length, keepSize, policy); err != nil {
			return toWriteOpErr(err)
		}
		ino.data.Punched(offset, length)
		ino.data.truncated(old, ino.size())
	case allocCollapse, allocInsert:
		// Every byte from the offset on moves. The cache writes back, changes,
		// and reloads under its own locks, so a mapped store never falls between.
		change := ino.n.collapseRangePolicy
		if op == allocInsert {
			change = ino.n.insertRangePolicy
		}
		if err := ino.data.ShiftFrom(offset, func() error { return change(offset, length, policy) }); err != nil {
			return toWriteOpErr(err)
		}
	default:
		if err := ino.n.preallocatePolicy(offset, length, keepSize, policy); err != nil {
			return toWriteOpErr(err)
		}
		ino.data.truncated(old, ino.size())
	}
	ino.touchMCtime()
	return nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *regularFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if err := vfs.GenericConfigureMMap(&fd.vfsfd, &fd.dentry.inode.data, opts); err != nil {
		return err
	}
	opts.SentryOwnedContent = true
	return nil
}
