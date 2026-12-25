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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// closeArgs holds submit-time arguments for IORING_OP_CLOSE.
//
// +stateify savable
type closeArgs struct {
	FD       int32
	FileSlot uint32
}

func (*closeArgs) Release(context.Context) {}

// filesUpdateArgs holds submit-time arguments for IORING_OP_FILES_UPDATE.
//
// +stateify savable
type filesUpdateArgs struct {
	Addr   hostarch.Addr
	Offset uint32
	NrArgs uint32
	Alloc  bool
}

func (*filesUpdateArgs) Release(context.Context) {}

// fixedFDInstallArgs holds submit-time arguments for IORING_OP_FIXED_FD_INSTALL.
//
// +stateify savable
type fixedFDInstallArgs struct {
	NoCloexec bool
}

func (*fixedFDInstallArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_CLOSE, iouring.OpDesc{
		Name:  "CLOSE",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFDTable,
		Prep:  prepIOUringClose,
		Issue: issueIOUringClose,

		InlineMayBlock: closeMayFlush,
	})
	iouring.RegisterOp(linux.IORING_OP_FILES_UPDATE, iouring.OpDesc{
		Name:  "FILES_UPDATE",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringFilesUpdate,
		Issue: issueIOUringFilesUpdate,
	})
	iouring.RegisterOp(linux.IORING_OP_FIXED_FD_INSTALL, iouring.OpDesc{
		Name:  "FIXED_FD_INSTALL",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapNeedFDTable,
		Prep:  prepIOUringFixedFDInstall,
		Issue: issueIOUringFixedFDInstall,
	})
}

func taskOrCapturedFDTable(ic *iouring.IssueContext, req *iouring.Request) *kernel.FDTable {
	if fdt := req.FDTable(); fdt != nil {
		return fdt
	}
	if ic.Task != nil {
		return ic.Task.FDTable()
	}
	return nil
}

func prepIOUringClose(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 ||
		sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	// Linux io_uring/openclose.c:io_close_prep rejects IOSQE_FIXED_FILE with -EBADF.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EBADF
	}
	fileSlot := uint32(sqe.SpliceFDOrFileIndex())
	if fileSlot != 0 && sqe.Fd != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&closeArgs{
		FD:       sqe.Fd,
		FileSlot: fileSlot,
	})
	return nil
}

// closeMayFlush reports whether CLOSE targets a file with a flush operation.
// Linux v6.18 io_uring/openclose.c:io_close sends such a request to io-wq,
// because the flush can wait for a fuse daemon.
func closeMayFlush(t *kernel.Task, fdt *kernel.FDTable, req *iouring.Request) bool {
	args, ok := req.Args().(*closeArgs)
	if !ok || args == nil || args.FileSlot != 0 {
		return false
	}
	file, _ := fdt.Get(args.FD)
	if file == nil {
		return false
	}
	mayFlush := iouring.FileHasFlush(file)
	if t == nil {
		req.DeferFileDrop(file)
	} else {
		file.DecRef(t)
	}
	return mayFlush
}

func issueIOUringClose(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*closeArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.FileSlot != 0 {
		if err := ic.Ring.CloseDirectFile(ic.Ctx, args.FileSlot-1); err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: 0}
	}

	fdt := taskOrCapturedFDTable(ic, req)
	if fdt == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	file, _ := fdt.Get(args.FD)
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	_, isRing := iouring.FromFile(file)
	if ic.Task == nil {
		req.DeferFileDrop(file)
	} else {
		file.DecRef(ic.Ctx)
	}
	if isRing {
		return iouring.Result{Err: linuxerr.EBADF}
	}

	removed := fdt.Remove(ic.Ctx, args.FD)
	if removed == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	if ic.Task == nil {
		req.DeferFileDrop(removed)
	} else {
		defer removed.DecRef(ic.Ctx)
	}

	if err := removed.OnClose(ic.Ctx); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringFilesUpdate(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.OpFlags() != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Len == 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/rsrc.c:io_files_update_prep keeps the low 32 bits.
	offset := uint32(sqe.OffOrAddrOrCmdOp)
	req.SetArgs(&filesUpdateArgs{
		Addr:   hostarch.Addr(sqe.AddrOrSpliceOff),
		Offset: offset,
		NrArgs: sqe.Len,
		Alloc:  offset == linux.IORING_FILE_INDEX_ALLOC,
	})
	return nil
}

func issueIOUringFilesUpdate(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*filesUpdateArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	fdt := taskOrCapturedFDTable(ic, req)
	n, err := ic.Ring.UpdateFilesFromOp(ic.Ctx, fdt, req.DataIO(), args.Offset, args.Alloc, args.Addr, args.NrArgs)
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: int32(n)}
}

func prepIOUringFixedFDInstall(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Flags&linux.IOSQE_FIXED_FILE == 0 {
		return linuxerr.EBADF
	}
	flags := sqe.OpFlags()
	if flags&^uint32(linux.IORING_FIXED_FD_NO_CLOEXEC) != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.18 io_uring/openclose.c:io_install_fixed_fd_prep rejects registered
	// personalities when installing a fixed file descriptor.
	if sqe.Personality() != 0 {
		return linuxerr.EPERM
	}
	req.SetArgs(&fixedFDInstallArgs{
		NoCloexec: flags&linux.IORING_FIXED_FD_NO_CLOEXEC != 0,
	})
	return nil
}

func issueIOUringFixedFDInstall(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fixedFDInstallArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	fdt, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return iouring.Result{Err: err}
	}
	fd, err := fdt.NewFD(ic.Ctx, 0, file, kernel.FDFlags{
		CloseOnExec: !args.NoCloexec,
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: fd}
}
