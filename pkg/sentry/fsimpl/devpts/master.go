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

package devpts

import (
	"strconv"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/unimpl"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// masterInode is the inode for the master end of the Terminal.
//
// +stateify savable
type masterInode struct {
	implStatFS
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeFSOwned
	kernfs.InodeWatches

	locks vfs.FileLocks

	// root is the devpts root inode.
	root *rootInode
}

var _ kernfs.Inode = (*masterInode)(nil)

// Open implements kernfs.Inode.Open.
func (mi *masterInode) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	t, err := mi.root.allocateTerminal(ctx, rp.Credentials())
	if err != nil {
		return nil, err
	}

	fd := &masterFileDescription{
		inode: mi,
		t:     t,
	}
	fd.LockFD.Init(&mi.locks)
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		DenyPRead:   true,
		DenyPWrite:  true,
		SpecialFile: true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// Stat implements kernfs.Inode.Stat.
func (mi *masterInode) Stat(ctx context.Context, vfsfs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	statx, err := mi.InodeAttrs.Stat(ctx, vfsfs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	statx.Blksize = 1024
	statx.RdevMajor = linux.TTYAUX_MAJOR
	statx.RdevMinor = linux.PTMX_MINOR
	return statx, nil
}

// SetStat implements kernfs.Inode.SetStat
func (mi *masterInode) SetStat(ctx context.Context, vfsfs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if opts.Stat.Mask&linux.STATX_SIZE != 0 {
		return linuxerr.EINVAL
	}
	return mi.InodeAttrs.SetStat(ctx, vfsfs, creds, opts)
}

// +stateify savable
type masterFileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD

	inode *masterInode
	t     *Terminal
}

var _ vfs.FileDescriptionImpl = (*masterFileDescription)(nil)

// Release implements vfs.FileDescriptionImpl.Release.
func (mfd *masterFileDescription) Release(ctx context.Context) {
	mfd.releaseMaster(ctx)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (mfd *masterFileDescription) EventRegister(e *waiter.Entry) error {
	mfd.t.ld.masterWaiter.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (mfd *masterFileDescription) EventUnregister(e *waiter.Entry) {
	mfd.t.ld.masterWaiter.EventUnregister(e)
}

// Readiness implements waiter.Waitable.Readiness.
func (mfd *masterFileDescription) Readiness(mask waiter.EventMask) waiter.EventMask {
	return mfd.t.ld.masterReadiness()
}

// Epollable implements FileDescriptionImpl.Epollable.
func (mfd *masterFileDescription) Epollable() bool {
	return true
}

// Read implements vfs.FileDescriptionImpl.Read.
func (mfd *masterFileDescription) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	return mfd.t.ld.outputQueueRead(ctx, dst)
}

// Write implements vfs.FileDescriptionImpl.Write.
func (mfd *masterFileDescription) Write(ctx context.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	return mfd.t.ld.inputQueueWrite(ctx, src)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (mfd *masterFileDescription) Ioctl(ctx context.Context, io usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		// ioctl(2) may only be called from a task goroutine.
		return 0, linuxerr.ENOTTY
	}

	switch cmd := args[1].Uint(); cmd {
	case linux.FIONREAD: // linux.FIONREAD == linux.TIOCINQ
		// Get the number of bytes in the output queue read buffer.
		return 0, mfd.t.ld.outputQueueReadSize(t, io, args)
	case linux.TCGETS:
		// N.B. TCGETS on the master actually returns the configuration
		// of the replica end.
		return mfd.t.ld.getTermios(t, args)
	case linux.TCGETS2:
		return mfd.t.ld.getTermios2(t, args)
	case linux.TCSETS,
		linux.TCSETSW:
		// N.B. TCSETS on the master actually affects the configuration
		// of the replica end.
		//
		// Draining output is a no-op for PTYs.
		return mfd.finishMasterTermios(mfd.t.ld.setTermios(t, args, false /* flushInput */))
	case linux.TCSETSF:
		// N.B. TCSETSF on the master actually affects the configuration
		// of the replica end and flushes the replica input queue.
		return mfd.finishMasterTermios(mfd.t.ld.setTermios(t, args, true /* flushInput */))
	case linux.TCSETS2,
		linux.TCSETSW2:
		// N.B. TCSETS2 on the master actually affects the configuration
		// of the replica end.
		//
		// Draining output is a no-op for PTYs.
		return mfd.finishMasterTermios(mfd.t.ld.setTermios2(t, args, false /* flushInput */))
	case linux.TCSETSF2:
		// N.B. TCSETSF2 on the master actually affects the configuration
		// of the replica end and flushes the replica input queue.
		return mfd.finishMasterTermios(mfd.t.ld.setTermios2(t, args, true /* flushInput */))
	case linux.TCSBRK:
		// TCSBRK with arg != 0 is tcdrain, which waits for output to
		// drain. For a pty with no real hardware, this is a no-op.
		// TCSBRK with arg == 0 sends a break, also a no-op for ptys.
		return 0, nil
	case linux.TCFLSH:
		return 0, mfd.t.ld.tcFlush(masterEndpoint, args[2].Uint())
	case linux.TIOCGPTN:
		nP := primitive.Uint32(mfd.t.n)
		_, err := nP.CopyOut(t, args[2].Pointer())
		return 0, err
	case linux.TIOCSPTLCK:
		// For now just pretend we implement pty locking.
		return 0, nil
	case linux.TIOCGWINSZ:
		return 0, mfd.t.ld.windowSize(t, args)
	case linux.TIOCSWINSZ:
		return 0, mfd.t.ld.setWindowSize(t, args)
	case linux.TIOCSCTTY:
		// Make the replica terminal the controlling terminal of the calling process.
		steal := args[2].Int() == 1
		return 0, mfd.masterSetControllingTTY(ctx, t.ThreadGroup(), steal)
	case linux.TIOCNOTTY:
		// Linux compares the caller controlling TTY with the master TTY struct, so
		// TIOCNOTTY on a master descriptor returns ENOTTY.
		return 0, linuxerr.ENOTTY
	case linux.TIOCGPGRP:
		ret := primitive.Int32(mfd.masterForegroundProcessGroupID(t))
		_, err := ret.CopyOut(t, args[2].Pointer())
		return 0, err
	case linux.TIOCSPGRP:
		var pgid primitive.Int32
		if _, err := pgid.CopyIn(t, args[2].Pointer()); err != nil {
			return 0, err
		}
		return 0, mfd.masterSetForegroundProcessGroupID(ctx, t.ThreadGroup(), kernel.ProcessGroupID(pgid))
	case linux.TIOCGSID:
		// Get the session id. N.B. TIOCGSID on the master returns the
		// session of the replica end, and does not require the caller
		// to be part of that session.
		sid, err := t.ThreadGroup().SessionID(mfd.t.replicaKTTY, false /* requireCtty */)
		if err != nil {
			return 0, err
		}
		ret := primitive.Int32(sid)
		_, err = ret.CopyOut(t, args[2].Pointer())
		return 0, err
	case linux.TIOCPKT:
		// Enable or disable packet mode.
		var mode primitive.Int32
		if _, err := mode.CopyIn(t, args[2].Pointer()); err != nil {
			return 0, err
		}
		mfd.t.ld.setPacketMode(int(mode))
		return 0, nil
	case linux.TIOCGPKT:
		// Get packet mode.
		mode := mfd.t.ld.getPacketMode()
		ret := primitive.Int32(mode)
		_, err := ret.CopyOut(t, args[2].Pointer())
		return 0, err
	case linux.TIOCGPTPEER:
		flags := args[2].Uint()
		masterMnt := mfd.vfsfd.Mount()

		// devpts files should always be in kernfs mounts on gVisor, but better safe than sorry.
		if _, ok := masterMnt.Root().Impl().(*kernfs.Dentry); !ok {
			return 0, linuxerr.EINVAL
		}

		// The replica is reached through the devpts mount that the master's
		// ptmx was opened through.
		ptsMnt, err := mfd.ptsMount(t, t.Credentials())
		if err != nil {
			return 0, err
		}
		defer ptsMnt.DecRef(t)
		ptsRoot, ok := ptsMnt.Root().Impl().(*kernfs.Dentry)
		if !ok || !ptsRoot.IsFilesystemRoot() {
			return 0, linuxerr.ENODEV
		}

		// Look up the replica's dentry in the devpts filesystem itself, so
		// that a mount stacked on the replica's path does not stand in for
		// it. Since devpts can't be written to, userspace shouldn't be able
		// to replace the file underneath us. We use a combination of this
		// lookup and OpenTTY(), rather than OpenAt(), to avoid DAC permission
		// checks, which TIOCGPTPEER exists in part to skip.
		replicaKD, err := ptsRoot.WalkDentryTree(t, t.Kernel().VFS(), fspath.Parse(strconv.FormatUint(uint64(mfd.t.n), 10)))
		if err != nil {
			return 0, err
		}
		defer replicaKD.DecRef(t)
		replicaD := vfs.MakeVirtualDentry(ptsMnt, replicaKD.VFSDentry())
		opts := vfs.OpenOptions{
			Flags: flags & ^uint32(linux.O_CLOEXEC),
		}
		var replica *vfs.FileDescription
		if dom := t.LandlockDomain(); dom == nil {
			replica, err = mfd.t.OpenTTY(t, ptsMnt, replicaD.Dentry(), opts)
		} else if flags&linux.O_PATH != 0 {
			// A task restricted by Landlock gets an ordinary O_PATH file for
			// the replica, as open(2) gives, which needs no Landlock right.
			// Only O_PATH and O_NOFOLLOW are kept: O_CLOEXEC applies to the
			// new descriptor below, and other flags, such as O_DIRECTORY, are
			// ignored.
			replica, err = t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{
				Root:  replicaD,
				Start: replicaD,
			}, &vfs.OpenOptions{
				Flags: flags & (linux.O_PATH | linux.O_NOFOLLOW),
			})
		} else {
			// The replica is checked as reached through the devpts mount.
			if err := dom.CheckOpenAccessFS(t, replicaD, false /* isDir */, &opts, nil /* deferred */); err != nil {
				return 0, err
			}
			replica, err = mfd.t.OpenTTY(t, ptsMnt, replicaD.Dentry(), opts)
		}
		if err != nil {
			return 0, err
		}
		defer replica.DecRef(t)
		fd, err := t.NewFDFrom(0, replica, kernel.FDFlags{
			CloseOnExec: flags&linux.O_CLOEXEC != 0,
		})
		if err != nil {
			return 0, err
		}
		return uintptr(fd), nil

	default:
		maybeEmitUnimplementedEvent(ctx, sysno, cmd)
		return 0, linuxerr.ENOTTY
	}
}

// ptsMount returns the devpts mount through which TIOCGPTPEER on mfd reaches
// the replica, and takes a reference on it. Starting from the path that the
// master's ptmx was opened through, ptsMount climbs out of mounts whose root
// is that path, such as a bind mount of ptmx. If the path is then on a mount
// of the master's devpts filesystem, that mount is the result. Otherwise, the
// result is the mount of the master's devpts filesystem at "pts" in the
// directory that holds the path, as for /dev/ptmx beside /dev/pts. If neither
// is found, ptsMount returns an error.
//
// This is analogous to Linux's fs/devpts/inode.c:devpts_mntget().
func (mfd *masterFileDescription) ptsMount(ctx context.Context, creds *auth.Credentials) (*vfs.Mount, error) {
	vfsObj := mfd.vfsfd.Mount().Filesystem().VirtualFilesystem()
	fs := mfd.vfsfd.Mount().Filesystem()
	vd := mfd.vfsfd.VirtualDentry()
	vd.IncRef()
	defer func() { vd.DecRef(ctx) }()
	for vd.Dentry() == vd.Mount().Root() {
		up, ok := vfsObj.FollowUp(ctx, vd.Mount())
		if !ok {
			break
		}
		vd.DecRef(ctx)
		vd = up
	}
	if vd.Mount().Filesystem() != fs {
		pts, err := vfsObj.PathPts(ctx, creds, vd)
		if err != nil {
			return nil, err
		}
		vd.DecRef(ctx)
		vd = pts
		if vd.Dentry() != vd.Mount().Root() {
			return nil, linuxerr.ENODEV
		}
	}
	if vd.Mount().Filesystem() != fs {
		return nil, linuxerr.ENODEV
	}
	mnt := vd.Mount()
	mnt.IncRef()
	return mnt, nil
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (mfd *masterFileDescription) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	creds := auth.CredentialsFromContext(ctx)
	fs := mfd.vfsfd.VirtualDentry().Mount().Filesystem()
	return mfd.inode.SetStat(ctx, fs, creds, opts)
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (mfd *masterFileDescription) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	fs := mfd.vfsfd.VirtualDentry().Mount().Filesystem()
	return mfd.inode.Stat(ctx, fs, opts)
}

// maybeEmitUnimplementedEvent emits unimplemented event if cmd is valid.
func maybeEmitUnimplementedEvent(ctx context.Context, sysno uintptr, cmd uint32) {
	switch cmd {
	case linux.TIOCSETD,
		linux.TIOCSBRK,
		linux.TIOCCBRK,
		linux.TCSBRKP,
		linux.TIOCSTI,
		linux.TIOCCONS,
		linux.FIONBIO,
		linux.TIOCEXCL,
		linux.TIOCNXCL,
		linux.TIOCGEXCL,
		linux.TIOCGETD,
		linux.TIOCVHANGUP,
		linux.TIOCGDEV,
		linux.TIOCMGET,
		linux.TIOCMSET,
		linux.TIOCMBIC,
		linux.TIOCMBIS,
		linux.TIOCGICOUNT,
		linux.TIOCSSERIAL:

		unimpl.EmitUnimplementedEvent(ctx, sysno)
	}
}
