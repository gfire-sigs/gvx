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
	"io"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	validSyncFileRangeFlags = linux.SYNC_FILE_RANGE_WAIT_BEFORE |
		linux.SYNC_FILE_RANGE_WRITE |
		linux.SYNC_FILE_RANGE_WAIT_AFTER

	validSpliceSyscallFlags = linux.SPLICE_F_MOVE |
		linux.SPLICE_F_NONBLOCK |
		linux.SPLICE_F_MORE |
		linux.SPLICE_F_GIFT

	validIOUringSpliceFlags = validSpliceSyscallFlags | linux.SPLICE_F_FD_IN_FIXED
)

// syncFileRangeArgs stores submit-time arguments for IORING_OP_SYNC_FILE_RANGE.
//
// +stateify savable
type syncFileRangeArgs struct {
	Offset int64
	NBytes int64
	Flags  uint32
}

func (*syncFileRangeArgs) Release(context.Context) {}

// fallocateArgs stores submit-time arguments for IORING_OP_FALLOCATE.
//
// +stateify savable
type fallocateArgs struct {
	Mode   uint64
	Offset int64
	Length int64
}

func (*fallocateArgs) Release(context.Context) {}

// ftruncateArgs stores submit-time arguments for IORING_OP_FTRUNCATE.
//
// +stateify savable
type ftruncateArgs struct {
	Length int64
}

func (*ftruncateArgs) Release(context.Context) {}

// fadviseArgs stores submit-time arguments for IORING_OP_FADVISE.
//
// +stateify savable
type fadviseArgs struct {
	Offset int64
	Length int64
	Advice int32
}

func (*fadviseArgs) Release(context.Context) {}

// madviseArgs stores submit-time arguments for IORING_OP_MADVISE.
//
// +stateify savable
type madviseArgs struct {
	Addr   hostarch.Addr
	Length uint64
	Advice int32
}

func (*madviseArgs) Release(context.Context) {}

// spliceArgs stores submit-time arguments and the resolved input file reference
// for IORING_OP_SPLICE and IORING_OP_TEE.
//
// +stateify savable
type spliceArgs struct {
	InFD        int32
	OffIn       int64
	OffOut      int64
	Count       int64
	Flags       uint32
	inFile      *vfs.FileDescription
	inFileOwned bool
}

// Release drops the resolved non-fixed input file reference owned by a.
// Fixed input files are owned by Request.extraRsrcNodes under Invariant B2.
func (a *spliceArgs) Release(ctx context.Context) {
	if a.inFile != nil && a.inFileOwned {
		a.inFile.DecRef(ctx)
	}
	a.inFile = nil
	a.inFileOwned = false
}

// HoldsFile implements iouring.FileHoldingArgs.HoldsFile.
func (a *spliceArgs) HoldsFile() bool {
	return a.inFile != nil && a.inFileOwned
}

// pipeArgs stores submit-time arguments for IORING_OP_PIPE.
//
// +stateify savable
type pipeArgs struct {
	Addr      hostarch.Addr
	Flags     int32
	FileIndex uint32
}

func (*pipeArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_SYNC_FILE_RANGE, iouring.OpDesc{
		Name:  "SYNC_FILE_RANGE",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapCheckpointRestartable,
		Prep:  prepIOUringSyncFileRange,
		Issue: issueIOUringSyncFileRange,
	})
	iouring.RegisterOp(linux.IORING_OP_FALLOCATE, iouring.OpDesc{
		Name:  "FALLOCATE",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile,
		Prep:  prepIOUringFallocate,
		Issue: issueIOUringFallocate,
	})
	iouring.RegisterOp(linux.IORING_OP_FADVISE, iouring.OpDesc{
		Name:  "FADVISE",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFile,
		Prep:  prepIOUringFadvise,
		Issue: issueIOUringFadvise,
	})
	iouring.RegisterOp(linux.IORING_OP_MADVISE, iouring.OpDesc{
		Name:  "MADVISE",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedDataIO,
		Prep:  prepIOUringMadvise,
		Issue: issueIOUringMadvise,
	})
	iouring.RegisterOp(linux.IORING_OP_SPLICE, iouring.OpDesc{
		Name:      "SPLICE",
		Class:     iouring.ClassPoll,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile | iouring.OpCapNeedFDTable,
		Prep:      prepIOUringSplice,
		Issue:     issueIOUringSplice,
	})
	iouring.RegisterOp(linux.IORING_OP_TEE, iouring.OpDesc{
		Name:      "TEE",
		Class:     iouring.ClassPoll,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile | iouring.OpCapNeedFDTable,
		Prep:      prepIOUringTee,
		Issue:     issueIOUringTee,
	})
	iouring.RegisterOp(linux.IORING_OP_FTRUNCATE, iouring.OpDesc{
		Name:  "FTRUNCATE",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile,
		Prep:  prepIOUringFtruncate,
		Issue: issueIOUringFtruncate,
	})
	iouring.RegisterOp(linux.IORING_OP_PIPE, iouring.OpDesc{
		Name:      "PIPE",
		Class:     iouring.ClassInline,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable,
		Prep:      prepIOUringPipe,
		Issue:     issueIOUringPipe,
	})
}

func prepIOUringSyncFileRange(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validSyncFileRangeFlags != 0 {
		return linuxerr.EINVAL
	}
	offset := int64(sqe.OffOrAddrOrCmdOp)
	nbytes := int64(sqe.Len)
	if offset < 0 || offset+nbytes < 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&syncFileRangeArgs{
		Offset: offset,
		NBytes: nbytes,
		Flags:  flags,
	})
	return nil
}

func issueIOUringSyncFileRange(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*syncFileRangeArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.Flags&linux.SYNC_FILE_RANGE_WAIT_BEFORE != 0 &&
		args.Flags&linux.SYNC_FILE_RANGE_WAIT_AFTER == 0 {
		return iouring.Result{Err: linuxerr.ENOSYS}
	}
	if args.Flags&linux.SYNC_FILE_RANGE_WAIT_AFTER != 0 {
		if err := file.Sync(ic.Ctx); err != nil {
			return iouring.Result{Err: err}
		}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringFallocate(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&fallocateArgs{
		Mode:   uint64(sqe.Len),
		Offset: int64(sqe.OffOrAddrOrCmdOp),
		Length: int64(sqe.AddrOrSpliceOff),
	})
	return nil
}

func issueIOUringFallocate(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || !file.IsWritable() {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fallocateArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if err := checkFallocateMode(file, args.Mode, args.Offset, args.Length); err != nil {
		return iouring.Result{Err: err}
	}
	if args.Offset < 0 || args.Length <= 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	size := args.Offset + args.Length
	if size < 0 {
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if args.Mode == 0 {
		// Linux v6.12 io_uring/sync.c:105 always runs io_fallocate on an io-wq
		// PF_IO_WORKER thread, so inode_newsize_ok's send_sig(SIGXFSZ, current)
		// targets the worker thread and never delivers SIGXFSZ to the user task.
		if limSet := limits.FromContext(ic.Ctx); limSet != nil && uint64(size) > limSet.Get(limits.FileSize).Cur {
			return iouring.Result{Err: linuxerr.EFBIG}
		}
	}
	err := file.Allocate(ic.Ctx, args.Mode, uint64(args.Offset), uint64(args.Length))
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringFtruncate(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 || sqe.OpFlags() != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&ftruncateArgs{
		Length: int64(sqe.OffOrAddrOrCmdOp),
	})
	return nil
}

func issueIOUringFtruncate(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*ftruncateArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.Length < 0 || !file.IsWritable() {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	err := file.SetStat(ic.Ctx, vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_SIZE,
			Size: uint64(args.Length),
		},
		ClearPrivs: true,
	})
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		// Linux v6.12 io_uring/truncate.c:33,42 sets REQ_F_FORCE_ASYNC on
		// io_ftruncate_prep so do_ftruncate runs on a PF_IO_WORKER thread
		// (kernel/fork.c:2215-2219). inode_newsize_ok (fs/attr.c:268) sends
		// SIGXFSZ to current (PIDTYPE_PID), where it is blocked and never
		// delivered to the user task.
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringFadvise(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.AddrOrSpliceOff != 0 && sqe.Len != 0 {
		return linuxerr.EINVAL
	}
	// Accept 64-bit length in sqe.addr (fadvise64) or 32-bit length in sqe.len.
	length := int64(sqe.AddrOrSpliceOff)
	if length == 0 {
		length = int64(sqe.Len)
	}
	req.SetArgs(&fadviseArgs{
		Offset: int64(sqe.OffOrAddrOrCmdOp),
		Length: length,
		Advice: int32(sqe.OpFlags()),
	})
	return nil
}

func issueIOUringFadvise(_ *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fadviseArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.Length < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if _, isPipe := file.Impl().(*pipe.VFSPipeFD); isPipe {
		return iouring.Result{Err: linuxerr.ESPIPE}
	}
	switch args.Advice {
	case linux.POSIX_FADV_NORMAL,
		linux.POSIX_FADV_RANDOM,
		linux.POSIX_FADV_SEQUENTIAL,
		linux.POSIX_FADV_WILLNEED,
		linux.POSIX_FADV_DONTNEED,
		linux.POSIX_FADV_NOREUSE:
		return iouring.Result{Res: 0}
	default:
		return iouring.Result{Err: linuxerr.EINVAL}
	}
}

func prepIOUringMadvise(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.OffOrAddrOrCmdOp != 0 && sqe.Len != 0 {
		return linuxerr.EINVAL
	}
	// Accept 64-bit length in sqe.off (madvise64) or 32-bit length in sqe.len.
	length := sqe.OffOrAddrOrCmdOp
	if length == 0 {
		length = uint64(sqe.Len)
	}
	req.SetArgs(&madviseArgs{
		Addr:   hostarch.Addr(sqe.AddrOrSpliceOff),
		Length: length,
		Advice: int32(sqe.OpFlags()),
	})
	return nil
}

func issueIOUringMadvise(_ *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*madviseArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Operate strictly on the submitter's captured MM while it remains active.
	m, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}
	switch args.Advice {
	case linux.MADV_DONTNEED:
		err = m.Decommit(args.Addr, args.Length)
	case linux.MADV_DOFORK:
		err = m.SetDontFork(args.Addr, args.Length, false)
	case linux.MADV_DONTFORK:
		err = m.SetDontFork(args.Addr, args.Length, true)
	case linux.MADV_DONTDUMP:
		err = m.SetDontDump(args.Addr, args.Length, true)
	case linux.MADV_DODUMP:
		err = m.SetDontDump(args.Addr, args.Length, false)
	case linux.MADV_HUGEPAGE, linux.MADV_NOHUGEPAGE,
		linux.MADV_MERGEABLE, linux.MADV_UNMERGEABLE,
		linux.MADV_NORMAL, linux.MADV_RANDOM, linux.MADV_SEQUENTIAL, linux.MADV_WILLNEED:
		err = nil
	case linux.MADV_REMOVE:
		err = linuxerr.ENOSYS
	case linux.MADV_HWPOISON:
		err = linuxerr.EPERM
	default:
		err = linuxerr.EINVAL
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringSpliceCommon(sqe *linux.IOUringSqe, isTee bool) (*spliceArgs, error) {
	if isTee && (sqe.OffOrAddrOrCmdOp != 0 || sqe.AddrOrSpliceOff != 0) {
		return nil, linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validIOUringSpliceFlags != 0 {
		return nil, linuxerr.EINVAL
	}
	count := min(int64(sqe.Len), maxIOUringRWCount)
	return &spliceArgs{
		InFD:   sqe.SpliceFDOrFileIndex(),
		OffIn:  int64(sqe.AddrOrSpliceOff),
		OffOut: int64(sqe.OffOrAddrOrCmdOp),
		Count:  count,
		Flags:  flags,
	}, nil
}

func prepIOUringSplice(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := prepIOUringSpliceCommon(sqe, false)
	if err != nil {
		return err
	}
	req.SetArgs(args)
	return nil
}

func prepIOUringTee(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := prepIOUringSpliceCommon(sqe, true)
	if err != nil {
		return err
	}
	req.SetArgs(args)
	return nil
}

func resolveSpliceInFile(ic *iouring.IssueContext, req *iouring.Request, args *spliceArgs) (*vfs.FileDescription, error) {
	if args.inFile != nil {
		return args.inFile, nil
	}
	if args.Flags&linux.SPLICE_F_FD_IN_FIXED != 0 {
		inFile, err := req.ResolveFixedFile(args.InFD)
		if err != nil {
			return nil, err
		}
		args.inFile = inFile
		args.inFileOwned = false
		return inFile, nil
	}
	var inFile *vfs.FileDescription
	if fdt := req.FDTable(); fdt != nil {
		inFile, _ = fdt.Get(args.InFD)
	} else if ic.Task != nil {
		inFile = ic.Task.GetFile(args.InFD)
	}
	if inFile == nil {
		return nil, linuxerr.EBADF
	}
	if _, isRing := iouring.FromFile(inFile); isRing {
		if ic.Task == nil {
			req.DeferFileDrop(inFile)
		} else {
			inFile.DecRef(ic.Ctx)
		}
		return nil, linuxerr.EINVAL
	}
	args.inFile = inFile
	args.inFileOwned = true
	return inFile, nil
}

func issueIOUringSplice(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	return issueIOUringSpliceOrTee(ic, req, false)
}

func issueIOUringTee(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	return issueIOUringSpliceOrTee(ic, req, true)
}

func issueIOUringSpliceOrTee(ic *iouring.IssueContext, req *iouring.Request, isTee bool) iouring.Result {
	outFile := req.File()
	if outFile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*spliceArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	inFile, err := resolveSpliceInFile(ic, req, args)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if !inFile.IsReadable() || !outFile.IsWritable() {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	if outFile.Options().DenySpliceIn {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	inPipeFD, inIsPipe := inFile.Impl().(*pipe.VFSPipeFD)
	outPipeFD, outIsPipe := outFile.Impl().(*pipe.VFSPipeFD)
	if isTee {
		if !inIsPipe || !outIsPipe {
			return iouring.Result{Err: linuxerr.EINVAL}
		}
	} else {
		if !inIsPipe && !outIsPipe {
			return iouring.Result{Err: linuxerr.EINVAL}
		}
		if args.OffIn != -1 {
			if inIsPipe {
				return iouring.Result{Err: linuxerr.ESPIPE}
			}
			if inFile.Options().DenyPRead || args.OffIn < 0 {
				return iouring.Result{Err: linuxerr.EINVAL}
			}
		}
		if args.OffOut != -1 {
			if outIsPipe {
				return iouring.Result{Err: linuxerr.ESPIPE}
			}
			if outFile.Options().DenyPWrite || args.OffOut < 0 {
				return iouring.Result{Err: linuxerr.EINVAL}
			}
		}
	}

	if args.Count == 0 {
		return iouring.Result{Res: 0}
	}

	attempt := func() (int64, error) {
		switch {
		case isTee:
			return pipe.Tee(ic.Ctx, outPipeFD, inPipeFD, args.Count)
		case inIsPipe && outIsPipe:
			return pipe.Splice(ic.Ctx, outPipeFD, inPipeFD, args.Count)
		case inIsPipe:
			return inPipeFD.SpliceToNonPipe(ic.Ctx, outFile, args.OffOut, args.Count)
		default:
			return outPipeFD.SpliceFromNonPipe(ic.Ctx, inFile, args.OffIn, args.Count)
		}
	}

	n, err := attempt()
	if n > 0 {
		return iouring.Result{Res: int32(n), ShortIO: args.Count > 0 && n < args.Count}
	}
	if err == nil || err == io.EOF {
		return iouring.Result{Res: 0, ShortIO: args.Count > 0}
	}
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		// Linux v6.12 io_uring/splice.c:37,97 sets REQ_F_FORCE_ASYNC on
		// io_splice_prep so splice runs on a PF_IO_WORKER thread where
		// SIGXFSZ is blocked (kernel/fork.c:2215-2219).
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return iouring.Result{Err: err}
	}

	nonBlock := (args.Flags&linux.SPLICE_F_NONBLOCK != 0) ||
		((inFile.StatusFlags()|outFile.StatusFlags())&linux.O_NONBLOCK != 0)
	if nonBlock {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}

	pollFile, pollMask, retryRes, done := selectSpliceWaitTarget(ic, inFile, outFile, args.Count, attempt)
	if done {
		return retryRes
	}
	return iouring.Result{
		Err:      linuxerr.ErrWouldBlock,
		PollFile: pollFile,
		PollMask: pollMask,
	}
}

// selectSpliceWaitTarget identifies the blocking end after ErrWouldBlock by
// checking readiness on both inFile and outFile (whether pipe, eventfd, socket,
// or tty). When both report readiness, it retries once to catch concurrent
// wakes or distinguish an atomic write blocked on outFile space (M-3).
func selectSpliceWaitTarget(
	ic *iouring.IssueContext,
	inFile, outFile *vfs.FileDescription,
	requested int64,
	attempt func() (int64, error),
) (*vfs.FileDescription, waiter.EventMask, iouring.Result, bool) {
	if inFile.Readiness(eventMaskRead)&eventMaskRead == 0 {
		return inFile, eventMaskRead, iouring.Result{}, false
	}
	if outFile.Readiness(eventMaskWrite)&eventMaskWrite == 0 {
		return outFile, eventMaskWrite, iouring.Result{}, false
	}
	// Both ends reported readiness; retry once before selecting a target.
	n, err := attempt()
	if n > 0 {
		return nil, 0, iouring.Result{Res: int32(n), ShortIO: requested > 0 && n < requested}, true
	}
	if err == nil || err == io.EOF {
		return nil, 0, iouring.Result{Res: 0, ShortIO: requested > 0}, true
	}
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		// Linux v6.12 io_uring/splice.c:37,97 sets REQ_F_FORCE_ASYNC so
		// SIGXFSZ targets the PF_IO_WORKER thread (kernel/fork.c:2215-2219).
		return nil, 0, iouring.Result{Err: linuxerr.EFBIG}, true
	}
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return nil, 0, iouring.Result{Err: err}, true
	}
	if inFile.Readiness(eventMaskRead)&eventMaskRead == 0 {
		return inFile, eventMaskRead, iouring.Result{}, false
	}
	return outFile, eventMaskWrite, iouring.Result{}, false
}

func prepIOUringPipe(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Fd != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.Len != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^(linux.O_NONBLOCK|linux.O_CLOEXEC) != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&pipeArgs{
		Addr:      hostarch.Addr(sqe.AddrOrSpliceOff),
		Flags:     int32(flags),
		FileIndex: uint32(sqe.SpliceFDOrFileIndex()),
	})
	return nil
}

func issueIOUringPipe(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	args, ok := req.Args().(*pipeArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	k := kernel.KernelFromContext(ic.Ctx)
	if k == nil {
		k = ic.Task.Kernel()
	}
	rFile, wFile, err := pipefs.NewConnectedPipeFDs(ic.Ctx, k.PipeMount(), uint32(args.Flags&linux.O_NONBLOCK))
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer rFile.DecRef(ic.Ctx)
	defer wFile.DecRef(ic.Ctx)

	if args.FileIndex != 0 {
		if err := ic.Ring.InstallDirectPipe(ic.Ctx, req.DataIO(), args.Addr, rFile, wFile, args.FileIndex); err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: 0}
	}

	fdt, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return iouring.Result{Err: err}
	}
	fds, err := fdt.NewFDs(ic.Task, 0, []*vfs.FileDescription{rFile, wFile}, kernel.FDFlags{
		CloseOnExec: args.Flags&linux.O_CLOEXEC != 0,
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	if _, err := primitive.CopyInt32SliceOut(ic.Task, args.Addr, fds); err != nil {
		for _, fd := range fds {
			if file := fdt.Remove(ic.Task, fd); file != nil {
				file.DecRef(ic.Task)
			}
		}
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}
