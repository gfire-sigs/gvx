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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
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
	Flags        uint64
	Mode         uint64
	ResolveFlags uint64
	FileIndex    uint32
	// Openat2 selects the stricter flag validation of OPENAT2.
	Openat2 bool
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
		QuiesceAbortableWait:  pipe.IsFIFOOpenWait,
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
		QuiesceAbortableWait:  pipe.IsFIFOOpenWait,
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

// copyInIOUringPath copies a path at submission. It refuses an empty path, as
// Linux getname does during prep.
func copyInIOUringPath(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr) (string, error) {
	path, err := copyInIOUringPathOrEmpty(pc, req, addr)
	if err == nil && path == "" {
		return "", linuxerr.ENOENT
	}
	return path, err
}

// copyInIOUringPathOrEmpty is copyInIOUringPath for a request with
// AT_EMPTY_PATH (Linux getname_uflags).
func copyInIOUringPathOrEmpty(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr) (string, error) {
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

// ioUringPathLookup names a path as an opcode receives it.
type ioUringPathLookup struct {
	dirFD        int32
	path         fspath.Path
	emptyPath    shouldAllowEmptyPathType
	followFinal  shouldFollowFinalSymlink
	resolveFlags uint64
}

// getIOUringPathOperation builds a vfs.PathOperation from the request's
// captured filesystem context, credentials, and FDTable without reading
// kernel.Task directly.
func getIOUringPathOperation(ic *iouring.IssueContext, req *iouring.Request, l ioUringPathLookup) (ioUringPathOperation, error) {
	if !l.path.Absolute && !l.path.HasComponents() && !l.emptyPath.allow() {
		return ioUringPathOperation{}, linuxerr.ENOENT
	}
	if l.resolveFlags&linux.RESOLVE_BENEATH != 0 && l.path.Absolute {
		return ioUringPathOperation{}, linuxerr.EXDEV
	}
	root := vfs.RootFromContext(ic.Ctx)
	if !root.Ok() {
		return ioUringPathOperation{}, linuxerr.ENOENT
	}
	op := ioUringPathOperation{
		pop: vfs.PathOperation{
			Root:               root,
			Start:              root,
			Path:               l.path,
			FollowFinalSymlink: bool(l.followFinal),
			ResolveFlags:       l.resolveFlags,
		},
	}
	if l.path.Absolute && l.resolveFlags&linux.RESOLVE_IN_ROOT == 0 {
		return op, nil
	}
	start, err := ioUringPathStart(ic, req, l)
	if err != nil {
		root.DecRef(ic.Ctx)
		return ioUringPathOperation{}, err
	}
	op.pop.Start = start
	op.haveStartRef = true
	return op, nil
}

// ioUringPathStart returns the directory that a relative lookup starts from. It
// takes a reference on the returned dentry.
func ioUringPathStart(ic *iouring.IssueContext, req *iouring.Request, l ioUringPathLookup) (vfs.VirtualDentry, error) {
	if l.dirFD == linux.AT_FDCWD {
		wd := vfs.WorkingDirectoryFromContext(ic.Ctx)
		if !wd.Ok() {
			return vfs.VirtualDentry{}, linuxerr.ENOENT
		}
		return wd, nil
	}
	fdt := taskOrCapturedFDTable(ic, req)
	if fdt == nil {
		return vfs.VirtualDentry{}, linuxerr.EBADF
	}
	dirfile, _ := fdt.Get(l.dirFD)
	if dirfile == nil {
		return vfs.VirtualDentry{}, linuxerr.EBADF
	}
	defer dropIOUringFile(ic, req, dirfile)

	if l.emptyPath == allowEmptyPathWithCredsCheck {
		creds := auth.CredentialsFromContext(ic.Ctx)
		if creds == nil || (dirfile.Credentials() != creds && !creds.HasCapabilityIn(linux.CAP_DAC_READ_SEARCH, dirfile.Credentials().UserNamespace)) {
			return vfs.VirtualDentry{}, linuxerr.ENOENT
		}
	}
	start := dirfile.VirtualDentry()
	start.IncRef()
	return start, nil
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

func prepIOUringOpenat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/openclose.c:__io_openat_prep rejects
	// IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	flags := sqe.OpFlags()
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	// Direct descriptors cannot carry O_CLOEXEC (Linux io_uring/openclose.c:__io_openat_prep).
	if fileIndex != 0 && flags&linux.O_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&openatArgs{
		DirFD:     sqe.Fd,
		Path:      path,
		Flags:     uint64(flags),
		Mode:      uint64(sqe.Len),
		FileIndex: fileIndex,
	})
	return nil
}

// validateIOUringOpenHow rejects the flag and mode combinations that Linux
// fs/open.c:build_open_flags rejects with -EINVAL.
func validateIOUringOpenHow(how linux.OpenHow) error {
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
	return nil
}

func prepIOUringOpenat2(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	how, err := copyInIOUringOpenHow(pc, hostarch.Addr(sqe.OffOrAddrOrCmdOp), uint(sqe.Len))
	if err != nil {
		return err
	}
	if sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/openclose.c:__io_openat_prep rejects
	// IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	path, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	// Direct descriptors cannot carry O_CLOEXEC (Linux io_uring/openclose.c:__io_openat_prep).
	if fileIndex != 0 && how.Flags&linux.O_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&openatArgs{
		DirFD:        sqe.Fd,
		Path:         path,
		Flags:        how.Flags,
		Mode:         how.Mode,
		ResolveFlags: how.Resolve,
		FileIndex:    fileIndex,
		Openat2:      true,
	})
	return nil
}

// validateIOUringOpen rejects flags at issue, as Linux io_openat2 does through
// build_open_flags. A request that fails here therefore does not stop the rest
// of its submission batch.
func validateIOUringOpen(args *openatArgs) error {
	if args.Openat2 {
		how := linux.OpenHow{Flags: args.Flags, Mode: args.Mode, Resolve: args.ResolveFlags}
		if err := validateIOUringOpenHow(how); err != nil {
			return err
		}
	}
	// openat(2) ignores O_CREAT when O_PATH is set.
	if args.Flags&(linux.O_DIRECTORY|linux.O_CREAT|linux.O_PATH) == linux.O_DIRECTORY|linux.O_CREAT {
		return linuxerr.EINVAL
	}
	if args.ResolveFlags&linux.RESOLVE_CACHED != 0 && args.Flags&(linux.O_TRUNC|linux.O_CREAT|linux.O_TMPFILE) != 0 {
		return linuxerr.EAGAIN
	}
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

	if err := validateIOUringOpen(args); err != nil {
		return iouring.Result{Err: err}
	}

	pop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{
		dirFD:        args.DirFD,
		path:         fspath.Parse(args.Path),
		followFinal:  shouldFollowFinalSymlink(args.Flags&linux.O_NOFOLLOW == 0),
		resolveFlags: args.ResolveFlags,
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	// A blocking FIFO open waits in pipe.VFSPipe.Open. Checkpoint quiesce may
	// soft-interrupt that wait (OpDesc.QuiesceAbortableWait, Section 9.2.2).
	umask := req.Umask()
	file, err := k.VFS().OpenAt(ic.Ctx, creds, &pop.pop, &vfs.OpenOptions{
		Flags: uint32(args.Flags) | linux.O_LARGEFILE,
		Mode:  linux.FileMode(uint(args.Mode) & (0o777 | linux.S_ISUID | linux.S_ISGID | linux.S_ISVTX) &^ umask),
	})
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

	fdt, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return iouring.Result{Err: err}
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
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/statx.c:io_statx_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	flags := int32(sqe.OpFlags())
	copyInPath := copyInIOUringPath
	if flags&linux.AT_EMPTY_PATH != 0 {
		copyInPath = copyInIOUringPathOrEmpty
	}
	path, err := copyInPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	req.SetArgs(&statxArgs{
		DirFD:     sqe.Fd,
		Path:      path,
		StatxAddr: hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		Flags:     flags,
		Mask:      sqe.Len,
	})
	return nil
}

// validateIOUringStatx rejects the flags and masks that Linux do_statx and
// vfs_statx reject at issue.
func validateIOUringStatx(args *statxArgs) error {
	const valid = linux.AT_EMPTY_PATH | linux.AT_SYMLINK_NOFOLLOW | linux.AT_NO_AUTOMOUNT | linux.AT_STATX_SYNC_TYPE
	if args.Flags&^valid != 0 || args.Mask&linux.STATX__RESERVED != 0 {
		return linuxerr.EINVAL
	}
	if args.Flags&linux.AT_STATX_SYNC_TYPE == linux.AT_STATX_SYNC_TYPE {
		return linuxerr.EINVAL
	}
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

	if err := validateIOUringStatx(args); err != nil {
		return iouring.Result{Err: err}
	}

	opts := vfs.StatOptions{
		Mask: args.Mask,
		Sync: uint32(args.Flags & linux.AT_STATX_SYNC_TYPE),
	}
	path := fspath.Parse(args.Path)
	if !path.Absolute && !path.HasComponents() {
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

	pop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{
		dirFD:       args.DirFD,
		path:        path,
		emptyPath:   shouldAllowEmptyPath(args.Flags&linux.AT_EMPTY_PATH != 0),
		followFinal: shouldFollowFinalSymlink(args.Flags&linux.AT_SYMLINK_NOFOLLOW == 0),
	})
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
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/fs.c:io_renameat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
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

	oldpop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.OldDirFD, path: fspath.Parse(args.OldPath)})
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer oldpop.Release(ic.Ctx)

	newpop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.NewDirFD, path: fspath.Parse(args.NewPath)})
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
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.Len != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/fs.c:io_unlinkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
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

	pop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.DirFD, path: fspath.Parse(args.Path)})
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
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/fs.c:io_mkdirat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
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

	pop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.DirFD, path: fspath.Parse(args.Path)})
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer pop.Release(ic.Ctx)

	umask := req.Umask()
	if err := k.VFS().MkdirAt(ic.Ctx, creds, &pop.pop, &vfs.MkdirOptions{
		Mode: linux.FileMode(uint(args.Mode) & (0o777 | linux.S_ISVTX) &^ umask),
	}); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringSymlinkat(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/fs.c:io_symlinkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	target, err := copyInIOUringPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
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

	pop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.NewDirFD, path: fspath.Parse(args.LinkPath)})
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
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/fs.c:io_linkat_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	flags := int32(sqe.OpFlags())
	copyInOldPath := copyInIOUringPath
	if flags&linux.AT_EMPTY_PATH != 0 {
		copyInOldPath = copyInIOUringPathOrEmpty
	}
	oldPath, err := copyInOldPath(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff))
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

	// Linux do_linkat rejects unknown flags at issue.
	if args.Flags&^(linux.AT_EMPTY_PATH|linux.AT_SYMLINK_FOLLOW) != 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	emptyCheck := disallowEmptyPath
	if args.Flags&linux.AT_EMPTY_PATH != 0 {
		emptyCheck = allowEmptyPathWithCredsCheck
	}
	oldpop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{
		dirFD:       args.OldDirFD,
		path:        fspath.Parse(args.OldPath),
		emptyPath:   emptyCheck,
		followFinal: shouldFollowFinalSymlink(args.Flags&linux.AT_SYMLINK_FOLLOW != 0),
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer oldpop.Release(ic.Ctx)

	newpop, err := getIOUringPathOperation(ic, req, ioUringPathLookup{dirFD: args.NewDirFD, path: fspath.Parse(args.NewPath)})
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer newpop.Release(ic.Ctx)

	if err := k.VFS().LinkAt(ic.Ctx, creds, &oldpop.pop, &newpop.pop); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}
