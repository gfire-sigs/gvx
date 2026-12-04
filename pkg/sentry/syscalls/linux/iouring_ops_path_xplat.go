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

package linux

import (
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const validOpenat2ResolveFlags = linux.RESOLVE_BENEATH |
	linux.RESOLVE_IN_ROOT |
	linux.RESOLVE_CACHED |
	linux.RESOLVE_NO_MAGICLINKS |
	linux.RESOLVE_NO_SYMLINKS |
	linux.RESOLVE_NO_XDEV

// openatArgs stores submit-time copied arguments for IORING_OP_OPENAT and
// IORING_OP_OPENAT2.
//
// +stateify savable
type openatArgs struct {
	DirFD        int32
	Path         string
	Flags        uint32
	Mode         uint32
	ResolveFlags uint64
	FileIndex    uint32

	// existingFIFO is set by the running Issue attempt when it opens an
	// existing FIFO by dentry without O_CREAT and O_TRUNC (Section 9.2). Each
	// attempt resets it.
	existingFIFO atomic.Uint32 `state:"nosave"`
}

func (*openatArgs) Release(context.Context) {}

// statxArgs stores submit-time copied arguments for IORING_OP_STATX.
//
// +stateify savable
type statxArgs struct {
	DirFD     int32
	Path      string
	StatxAddr hostarch.Addr
	Flags     int32
	Mask      uint32
}

func (*statxArgs) Release(context.Context) {}

// renameatArgs stores submit-time copied arguments for IORING_OP_RENAMEAT.
//
// +stateify savable
type renameatArgs struct {
	OldDirFD int32
	OldPath  string
	NewDirFD int32
	NewPath  string
	Flags    uint32
}

func (*renameatArgs) Release(context.Context) {}

// unlinkatArgs stores submit-time copied arguments for IORING_OP_UNLINKAT.
//
// +stateify savable
type unlinkatArgs struct {
	DirFD int32
	Path  string
	Flags int32
}

func (*unlinkatArgs) Release(context.Context) {}

// mkdiratArgs stores submit-time copied arguments for IORING_OP_MKDIRAT.
//
// +stateify savable
type mkdiratArgs struct {
	DirFD int32
	Path  string
	Mode  uint32
}

func (*mkdiratArgs) Release(context.Context) {}

// symlinkatArgs stores submit-time copied arguments for IORING_OP_SYMLINKAT.
//
// +stateify savable
type symlinkatArgs struct {
	Target   string
	NewDirFD int32
	LinkPath string
}

func (*symlinkatArgs) Release(context.Context) {}

// linkatArgs stores submit-time copied arguments for IORING_OP_LINKAT.
//
// +stateify savable
type linkatArgs struct {
	OldDirFD int32
	OldPath  string
	NewDirFD int32
	NewPath  string
	Flags    int32
}

func (*linkatArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_OPENAT, iouring.OpDesc{
		Name:                  "OPENAT",
		Class:                 iouring.ClassWorker,
		Caps:                  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringOpenat,
		Issue:                 issueIOUringOpenat,
		CheckpointRestartable: openatCheckpointRestartable,
		QuiesceAbortable:      openatQuiesceAbortable,
	})
	iouring.RegisterOp(linux.IORING_OP_STATX, iouring.OpDesc{
		Name:  "STATX",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable | iouring.OpCapCheckpointRestartable,
		Prep:  prepIOUringStatx,
		Issue: issueIOUringStatx,
	})
	iouring.RegisterOp(linux.IORING_OP_OPENAT2, iouring.OpDesc{
		Name:                  "OPENAT2",
		Class:                 iouring.ClassWorker,
		Caps:                  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringOpenat2,
		Issue:                 issueIOUringOpenat,
		CheckpointRestartable: openatCheckpointRestartable,
		QuiesceAbortable:      openatQuiesceAbortable,
	})
	iouring.RegisterOp(linux.IORING_OP_RENAMEAT, iouring.OpDesc{
		Name:  "RENAMEAT",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringRenameat,
		Issue: issueIOUringRenameat,
	})
	iouring.RegisterOp(linux.IORING_OP_UNLINKAT, iouring.OpDesc{
		Name:  "UNLINKAT",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringUnlinkat,
		Issue: issueIOUringUnlinkat,
	})
	iouring.RegisterOp(linux.IORING_OP_MKDIRAT, iouring.OpDesc{
		Name:  "MKDIRAT",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringMkdirat,
		Issue: issueIOUringMkdirat,
	})
	iouring.RegisterOp(linux.IORING_OP_SYMLINKAT, iouring.OpDesc{
		Name:  "SYMLINKAT",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringSymlinkat,
		Issue: issueIOUringSymlinkat,
	})
	iouring.RegisterOp(linux.IORING_OP_LINKAT, iouring.OpDesc{
		Name:  "LINKAT",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedPath | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringLinkat,
		Issue: issueIOUringLinkat,
	})
}

func dropIOUringFile(ic *iouring.IssueContext, req *iouring.Request, f *vfs.FileDescription) {
	if f == nil {
		return
	}
	if ic.Task == nil {
		req.DeferFileDrop(f)
		return
	}
	f.DecRef(ic.Ctx)
}

func copyInIOUringPath(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr) (string, error) {
	if addr == 0 {
		return "", linuxerr.EFAULT
	}
	path, err := pc.CopyInString(addr, linux.PATH_MAX)
	if err != nil {
		return "", err
	}
	if err := req.ChargePrepBytes(uint64(len(path))); err != nil {
		return "", err
	}
	return path, nil
}

func copyInIOUringOpenHow(pc iouring.PrepContext, addr hostarch.Addr, size uint) (linux.OpenHow, error) {
	if size < linux.OPEN_HOW_SIZE_VER0 {
		return linux.OpenHow{}, linuxerr.EINVAL
	}
	if size > uint(hostarch.PageSize) {
		return linux.OpenHow{}, linuxerr.E2BIG
	}
	if addr == 0 {
		return linux.OpenHow{}, linuxerr.EFAULT
	}

	var raw [linux.OPEN_HOW_SIZE_LATEST]byte
	n := min(int(size), linux.OPEN_HOW_SIZE_LATEST)
	if _, err := pc.CopyInBytes(addr, raw[:n]); err != nil {
		return linux.OpenHow{}, err
	}
	var how linux.OpenHow
	how.UnmarshalBytes(raw[:])

	if size > linux.OPEN_HOW_SIZE_LATEST {
		extraAddr, ok := addr.AddLength(linux.OPEN_HOW_SIZE_LATEST)
		if !ok {
			return linux.OpenHow{}, linuxerr.EFAULT
		}
		buf := make([]byte, size-linux.OPEN_HOW_SIZE_LATEST)
		if _, err := pc.CopyInBytes(extraAddr, buf); err != nil {
			return linux.OpenHow{}, err
		}
		for _, b := range buf {
			if b != 0 {
				return linux.OpenHow{}, linuxerr.E2BIG
			}
		}
	}
	return how, nil
}

type ioUringPathOperation struct {
	pop          vfs.PathOperation
	haveStartRef bool
}

func (p *ioUringPathOperation) Release(ctx context.Context) {
	if p.pop.Root.Ok() {
		p.pop.Root.DecRef(ctx)
	}
	if p.haveStartRef && p.pop.Start.Ok() {
		p.pop.Start.DecRef(ctx)
		p.haveStartRef = false
	}
}

// getIOUringPathOperation builds a vfs.PathOperation from the request's
// captured filesystem context, credentials, and FDTable without reading
// kernel.Task directly.
func getIOUringPathOperation(
	ic *iouring.IssueContext,
	req *iouring.Request,
	dirfd int32,
	path fspath.Path,
	emptyPathCheck shouldAllowEmptyPathType,
	followFinal shouldFollowFinalSymlink,
	resolveFlags uint64,
) (ioUringPathOperation, error) {
	root := vfs.RootFromContext(ic.Ctx)
	if !root.Ok() {
		return ioUringPathOperation{}, linuxerr.ENOENT
	}
	releaseRoot := true
	defer func() {
		if releaseRoot {
			root.DecRef(ic.Ctx)
		}
	}()

	start := root
	haveStartRef := false

	if !path.Absolute && !path.HasComponents() && !emptyPathCheck.allow() {
		return ioUringPathOperation{}, linuxerr.ENOENT
	}
	if resolveFlags&linux.RESOLVE_BENEATH != 0 && path.Absolute {
		return ioUringPathOperation{}, linuxerr.EXDEV
	}

	if !path.Absolute || resolveFlags&linux.RESOLVE_IN_ROOT != 0 {
		if dirfd == linux.AT_FDCWD {
			start = vfs.WorkingDirectoryFromContext(ic.Ctx)
			if !start.Ok() {
				return ioUringPathOperation{}, linuxerr.ENOENT
			}
			haveStartRef = true
		} else {
			fdt := taskOrCapturedFDTable(ic, req)
			if fdt == nil {
				return ioUringPathOperation{}, linuxerr.EBADF
			}
			dirfile, _ := fdt.Get(dirfd)
			if dirfile == nil {
				return ioUringPathOperation{}, linuxerr.EBADF
			}
			defer dropIOUringFile(ic, req, dirfile)

			if emptyPathCheck == allowEmptyPathWithCredsCheck {
				creds := auth.CredentialsFromContext(ic.Ctx)
				if creds == nil || (dirfile.Credentials() != creds && !creds.HasCapabilityIn(linux.CAP_DAC_READ_SEARCH, dirfile.Credentials().UserNamespace)) {
					return ioUringPathOperation{}, linuxerr.ENOENT
				}
			}
			start = dirfile.VirtualDentry()
			start.IncRef()
			haveStartRef = true
		}
	}

	releaseRoot = false
	return ioUringPathOperation{
		pop: vfs.PathOperation{
			Root:               root,
			Start:              start,
			Path:               path,
			FollowFinalSymlink: bool(followFinal),
			ResolveFlags:       resolveFlags,
		},
		haveStartRef: haveStartRef,
	}, nil
}

// openatCheckpointRestartable permits checkpoint requeue only when OPENAT or
// OPENAT2 carries none of O_CREAT, O_TRUNC, or O_TMPFILE so interrupting an
// in-flight open cannot trigger duplicate creation, spurious EEXIST, or double
// truncation (Q-2). A requeued open resolves its path again. Such an open
// changes no inode state, so the inode that the path names at the requeue is
// an outcome that a later submission also produces.
func openatCheckpointRestartable(req *iouring.Request) bool {
	args, ok := req.Args().(*openatArgs)
	if !ok || args == nil {
		return false
	}
	return args.Flags&(linux.O_CREAT|linux.O_TRUNC|linux.O_TMPFILE) == 0
}

// openatQuiesceAbortable permits checkpoint quiesce to interrupt an OPENAT or
// OPENAT2 with O_CREAT or O_TRUNC while the running attempt waits in the open
// of an existing FIFO (see openIOUringExistingFIFO). That wait has no side
// effect, so the request completes with EINTR before the save. A requeue would
// be unsound: it resolves the path again, and if the FIFO was renamed and the
// name reused for a regular file, the requeued open truncates that file.
func openatQuiesceAbortable(req *iouring.Request) bool {
	args, ok := req.Args().(*openatArgs)
	if !ok || args == nil {
		return false
	}
	return args.existingFIFO.Load() != 0
}

// ioUringFIFOIgnoredOpenFlags are OPENAT flags that change nothing when the
// target is an existing FIFO: Linux applies O_TRUNC only to regular files
// (fs/namei.c:do_open), and O_CREAT without O_EXCL does not create an
// existing file.
const ioUringFIFOIgnoredOpenFlags = linux.O_CREAT | linux.O_TRUNC

// openIOUringExistingFIFO opens the target of pop when it is an existing FIFO
// and flags carry O_CREAT or O_TRUNC, so that checkpoint quiesce may interrupt
// a blocked FIFO open with no side effect (Section 9.2.2). It resolves the
// path once, opens the resolved dentry without ioUringFIFOIgnoredOpenFlags,
// and sets args.existingFIFO before the open can block. The open creates and
// truncates nothing, and the FIFO drops its reader or writer count on
// interruption. As in Linux, the open targets the inode found by the lookup
// even when a concurrent rename replaces the path. It returns ok == false,
// with no side effect, when the fast path does not apply; the caller then
// opens the path normally.
//
// The returned file is nil when ok is false.
func openIOUringExistingFIFO(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, pop *vfs.PathOperation, args *openatArgs) (*vfs.FileDescription, bool, error) {
	if args.Flags&ioUringFIFOIgnoredOpenFlags == 0 ||
		args.Flags&(linux.O_EXCL|linux.O_TMPFILE|linux.O_PATH|linux.O_DIRECTORY) != 0 {
		return nil, false, nil
	}
	vd, err := vfsObj.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		return nil, false, nil
	}
	defer vd.DecRef(ctx)
	targetPop := &vfs.PathOperation{Root: pop.Root, Start: vd}
	st, err := vfsObj.StatAt(ctx, creds, targetPop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil || st.Mask&linux.STATX_TYPE == 0 || st.Mode&linux.S_IFMT != linux.S_IFIFO {
		return nil, false, nil
	}
	args.existingFIFO.Store(1)
	file, err := vfsObj.OpenAt(ctx, creds, targetPop, &vfs.OpenOptions{
		Flags: (args.Flags &^ ioUringFIFOIgnoredOpenFlags) | linux.O_LARGEFILE,
	})
	return file, true, err
}

func prepIOUringOpenat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/openclose.c:56 (__io_openat_prep) rejects
	// IOSQE_FIXED_FILE with -EBADF and nonzero buf_index with -EINVAL.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	// Direct descriptors cannot carry O_CLOEXEC (Linux io_uring/openclose.c:__io_openat_prep).
	if fileIndex != 0 && flags&linux.O_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&openatArgs{
		DirFD:     sqe.Fd,
		Path:      path,
		Flags:     flags,
		Mode:      sqe.Len,
		FileIndex: fileIndex,
	})
	return nil
}

func prepIOUringOpenat2(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/openclose.c:56 (__io_openat_prep) rejects
	// IOSQE_FIXED_FILE with -EBADF and nonzero buf_index with -EINVAL.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	how, err := copyInIOUringOpenHow(pc, hostarch.Addr(sqe.OffOrAddrOrCmdOp), uint(sqe.Len))
	if err != nil {
		return err
	}
	if how.Resolve&^validOpenat2ResolveFlags != 0 {
		return linuxerr.EINVAL
	}
	if how.Resolve&linux.RESOLVE_BENEATH != 0 && how.Resolve&linux.RESOLVE_IN_ROOT != 0 {
		return linuxerr.EINVAL
	}
	if how.Flags&^linux.ValidOpenFlags != 0 {
		return linuxerr.EINVAL
	}
	if how.Flags&(linux.O_DIRECTORY|linux.O_CREAT) == (linux.O_DIRECTORY | linux.O_CREAT) {
		return linuxerr.EINVAL
	}
	if how.Flags&linux.O_PATH == linux.O_PATH && how.Flags&^linux.ValidOPathFlags != 0 {
		return linuxerr.EINVAL
	}
	if how.Flags&(linux.O_CREAT|linux.O_TMPFILE) == 0 && how.Mode != 0 {
		return linuxerr.EINVAL
	}
	if how.Mode&^0o7777 != 0 {
		return linuxerr.EINVAL
	}
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	// Direct descriptors cannot carry O_CLOEXEC (Linux io_uring/openclose.c:__io_openat_prep).
	if fileIndex != 0 && how.Flags&linux.O_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	// Reject RESOLVE_CACHED with creation or truncation flags (Linux fs/open.c:build_open_flags).
	if how.Resolve&linux.RESOLVE_CACHED != 0 && how.Flags&(linux.O_TRUNC|linux.O_CREAT|linux.O_TMPFILE) != 0 {
		return linuxerr.EAGAIN
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&openatArgs{
		DirFD:        sqe.Fd,
		Path:         path,
		Flags:        uint32(how.Flags),
		Mode:         uint32(how.Mode),
		ResolveFlags: how.Resolve,
		FileIndex:    fileIndex,
	})
	return nil
}

func issueIOUringOpenat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*openatArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	pop, err := getIOUringPathOperation(
		ic,
		req,
		args.DirFD,
		fspath.Parse(args.Path),
		disallowEmptyPath,
		shouldFollowFinalSymlink(args.Flags&linux.O_NOFOLLOW == 0),
		args.ResolveFlags,
	)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	args.existingFIFO.Store(0)
	file, ok, err := openIOUringExistingFIFO(ic.Ctx, k.VFS(), creds, &pop.pop, args)
	if !ok {
		umask := req.Umask()
		file, err = k.VFS().OpenAt(ic.Ctx, creds, &pop.pop, &vfs.OpenOptions{
			Flags: args.Flags | linux.O_LARGEFILE,
			Mode:  linux.FileMode(uint(args.Mode) & (0777 | linux.S_ISUID | linux.S_ISGID | linux.S_ISVTX) &^ umask),
		})
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer dropIOUringFile(ic, req, file)

	if args.FileIndex != 0 {
		slot, err := ic.Ring.InstallDirectFileForRequest(ic.Ctx, req, file, args.FileIndex)
		if err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: slot}
	}

	fdt := req.AcquireInstallFDTable(ic.Task)
	if fdt == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	fd, err := fdt.NewFD(ic.Ctx, 0, file, kernel.FDFlags{
		CloseOnExec: args.Flags&linux.O_CLOEXEC != 0,
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: fd}
}

func prepIOUringStatx(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/statx.c:io_statx_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := int32(sqe.OpFlags()) &^ linux.AT_NO_AUTOMOUNT
	if flags&^(linux.AT_EMPTY_PATH|linux.AT_SYMLINK_NOFOLLOW|linux.AT_STATX_SYNC_TYPE) != 0 {
		return linuxerr.EINVAL
	}
	syncType := uint32(flags & linux.AT_STATX_SYNC_TYPE)
	if syncType != 0 && syncType&(syncType-1) != 0 {
		return linuxerr.EINVAL
	}
	mask := sqe.Len
	if mask&linux.STATX__RESERVED != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&statxArgs{
		DirFD:     sqe.Fd,
		Path:      path,
		StatxAddr: hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		Flags:     flags,
		Mask:      mask,
	})
	return nil
}

func copyOutIOUringStatx(ic *iouring.IssueContext, req *iouring.Request, creds *auth.Credentials, statx *linux.Statx, addr hostarch.Addr) iouring.Result {
	userns := creds.UserNamespace
	statx.UID = uint32(auth.KUID(statx.UID).In(userns).OrOverflow())
	statx.GID = uint32(auth.KGID(statx.GID).In(userns).OrOverflow())

	uio := req.DataIO()
	if uio == nil || addr == 0 {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	buf := make([]byte, statx.SizeBytes())
	statx.MarshalBytes(buf)
	if _, err := uio.CopyOut(ic.Ctx, addr, buf, usermem.IOOpts{}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func issueIOUringStatx(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*statxArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	opts := vfs.StatOptions{
		Mask: args.Mask,
		Sync: uint32(args.Flags & linux.AT_STATX_SYNC_TYPE),
	}
	path := fspath.Parse(args.Path)
	if !path.Absolute && !path.HasComponents() {
		if args.Flags&linux.AT_EMPTY_PATH == 0 {
			return iouring.Result{Err: linuxerr.ENOENT}
		}
		if args.DirFD != linux.AT_FDCWD {
			fdt := taskOrCapturedFDTable(ic, req)
			if fdt == nil {
				return iouring.Result{Err: linuxerr.EBADF}
			}
			dirfile, _ := fdt.Get(args.DirFD)
			if dirfile == nil {
				return iouring.Result{Err: linuxerr.EBADF}
			}
			defer dropIOUringFile(ic, req, dirfile)
			statx, err := dirfile.Stat(ic.Ctx, opts)
			if err != nil {
				return iouring.Result{Err: err}
			}
			return copyOutIOUringStatx(ic, req, creds, &statx, args.StatxAddr)
		}
	}

	pop, err := getIOUringPathOperation(
		ic,
		req,
		args.DirFD,
		path,
		shouldAllowEmptyPath(args.Flags&linux.AT_EMPTY_PATH != 0),
		shouldFollowFinalSymlink(args.Flags&linux.AT_SYMLINK_NOFOLLOW == 0),
		0,
	)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	statx, err := k.VFS().StatAt(ic.Ctx, creds, &pop.pop, &opts)
	if err != nil {
		return iouring.Result{Err: err}
	}
	return copyOutIOUringStatx(ic, req, creds, &statx, args.StatxAddr)
}

func prepIOUringRenameat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/fs.c:io_renameat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	oldPath, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	newPath, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp))
	if err != nil {
		return err
	}
	req.SetArgs(&renameatArgs{
		OldDirFD: sqe.Fd,
		OldPath:  oldPath,
		NewDirFD: int32(sqe.Len),
		NewPath:  newPath,
		Flags:    sqe.OpFlags(),
	})
	return nil
}

func issueIOUringRenameat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*renameatArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	oldpop, err := getIOUringPathOperation(ic, req, args.OldDirFD, fspath.Parse(args.OldPath), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer oldpop.Release(ic.Ctx)

	newpop, err := getIOUringPathOperation(ic, req, args.NewDirFD, fspath.Parse(args.NewPath), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer newpop.Release(ic.Ctx)

	if err := k.VFS().RenameAt(ic.Ctx, creds, &oldpop.pop, &newpop.pop, &vfs.RenameOptions{
		Flags: args.Flags,
	}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringUnlinkat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/fs.c:io_unlinkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.Len != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := int32(sqe.OpFlags())
	if flags&^linux.AT_REMOVEDIR != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&unlinkatArgs{
		DirFD: sqe.Fd,
		Path:  path,
		Flags: flags,
	})
	return nil
}

func issueIOUringUnlinkat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*unlinkatArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	pop, err := getIOUringPathOperation(ic, req, args.DirFD, fspath.Parse(args.Path), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	if args.Flags&linux.AT_REMOVEDIR != 0 {
		err = k.VFS().RmdirAt(ic.Ctx, creds, &pop.pop)
	} else {
		err = k.VFS().UnlinkAt(ic.Ctx, creds, &pop.pop)
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringMkdirat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/fs.c:io_mkdirat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&mkdiratArgs{
		DirFD: sqe.Fd,
		Path:  path,
		Mode:  sqe.Len,
	})
	return nil
}

func issueIOUringMkdirat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*mkdiratArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	pop, err := getIOUringPathOperation(ic, req, args.DirFD, fspath.Parse(args.Path), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	umask := req.Umask()
	if err := k.VFS().MkdirAt(ic.Ctx, creds, &pop.pop, &vfs.MkdirOptions{
		Mode: linux.FileMode(uint(args.Mode) & (0777 | linux.S_ISVTX) &^ umask),
	}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringSymlinkat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/fs.c:io_symlinkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	target, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	if len(target) == 0 {
		return linuxerr.ENOENT
	}
	linkPath, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp))
	if err != nil {
		return err
	}
	req.SetArgs(&symlinkatArgs{
		Target:   target,
		NewDirFD: sqe.Fd,
		LinkPath: linkPath,
	})
	return nil
}

func issueIOUringSymlinkat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*symlinkatArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	pop, err := getIOUringPathOperation(ic, req, args.NewDirFD, fspath.Parse(args.LinkPath), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	if err := k.VFS().SymlinkAt(ic.Ctx, creds, &pop.pop, args.Target); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringLinkat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/fs.c:io_linkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := int32(sqe.OpFlags())
	if flags&^(linux.AT_EMPTY_PATH|linux.AT_SYMLINK_FOLLOW) != 0 {
		return linuxerr.EINVAL
	}
	oldPath, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	newPath, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp))
	if err != nil {
		return err
	}
	req.SetArgs(&linkatArgs{
		OldDirFD: sqe.Fd,
		OldPath:  oldPath,
		NewDirFD: int32(sqe.Len),
		NewPath:  newPath,
		Flags:    flags,
	})
	return nil
}

func issueIOUringLinkat(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*linkatArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	creds := auth.CredentialsFromContext(ic.Ctx)
	if k == nil || creds == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	emptyCheck := disallowEmptyPath
	if args.Flags&linux.AT_EMPTY_PATH != 0 {
		emptyCheck = allowEmptyPathWithCredsCheck
	}
	oldpop, err := getIOUringPathOperation(
		ic,
		req,
		args.OldDirFD,
		fspath.Parse(args.OldPath),
		emptyCheck,
		shouldFollowFinalSymlink(args.Flags&linux.AT_SYMLINK_FOLLOW != 0),
		0,
	)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer oldpop.Release(ic.Ctx)

	newpop, err := getIOUringPathOperation(ic, req, args.NewDirFD, fspath.Parse(args.NewPath), disallowEmptyPath, nofollowFinalSymlink, 0)
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer newpop.Release(ic.Ctx)

	if err := k.VFS().LinkAt(ic.Ctx, creds, &oldpop.pop, &newpop.pop); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}
