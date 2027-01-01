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
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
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

	// fallocFlWriteZeroes matches Linux v6.18 FALLOC_FL_WRITE_ZEROES. No
	// file system of the Sentry supports it.
	fallocFlWriteZeroes = 0x80

	// oNotificationPipe matches Linux O_NOTIFICATION_PIPE, which reuses the
	// value of O_EXCL.
	oNotificationPipe = linux.O_EXCL

	// pipeBuf matches Linux PIPE_BUF and atomicIOBytes of package pipe.
	pipeBuf = 4096

	validIOUringPipeFlags = linux.O_NONBLOCK | linux.O_CLOEXEC | linux.O_DIRECT | oNotificationPipe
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
		// As in io_madvise_prep, always use a worker. MADV_REMOVE can
		// block on backing storage, including in a deferred link chain.
		Name:  "MADVISE",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedDataIO,
		Prep:  prepIOUringMadvise,
		Issue: issueIOUringMadvise,
	})
	iouring.RegisterOp(linux.IORING_OP_SPLICE, iouring.OpDesc{
		Name:      "SPLICE",
		Class:     iouring.ClassPoll,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile | iouring.OpCapNeedFDTable | iouring.OpCapCheckpointRestartable,
		Prep:      prepIOUringSplice,
		Issue:     issueIOUringSplice,

		CheckpointRestartable: spliceCheckpointRestartable,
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

// prepIOUringSyncFileRange leaves the flags and the range to Issue, because
// Linux v6.18 io_sfr_prep passes them to sync_file_range unchecked.
func prepIOUringSyncFileRange(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&syncFileRangeArgs{
		Offset: int64(sqe.OffOrAddrOrCmdOp),
		NBytes: int64(sqe.Len),
		Flags:  sqe.OpFlags(),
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
	if args.Flags&^validSyncFileRangeFlags != 0 || args.Offset < 0 || args.Offset+args.NBytes < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if !ic.IsRegular && !isSyncableFileType(ic.Ctx, file) {
		return iouring.Result{Err: linuxerr.ESPIPE}
	}
	// WAIT_BEFORE alone returns ENOSYS, as sync_file_range(2) does in gVisor.
	const waits = linux.SYNC_FILE_RANGE_WAIT_BEFORE | linux.SYNC_FILE_RANGE_WAIT_AFTER
	if args.Flags&waits == linux.SYNC_FILE_RANGE_WAIT_BEFORE {
		return iouring.Result{Err: linuxerr.ENOSYS}
	}
	if args.Flags&linux.SYNC_FILE_RANGE_WAIT_AFTER != 0 {
		return iouring.Result{Err: file.Sync(ic.Ctx)}
	}
	return iouring.Result{Res: 0}
}

// isSyncableFileType reports whether file has a type that Linux v6.18
// sync_file_range accepts. Every other type fails with ESPIPE.
func isSyncableFileType(ctx context.Context, file *vfs.FileDescription) bool {
	st, err := file.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE, Sync: linux.AT_STATX_DONT_SYNC})
	if err != nil {
		return false
	}
	switch st.Mode & linux.S_IFMT {
	case linux.S_IFREG, linux.S_IFBLK, linux.S_IFDIR, linux.S_IFLNK:
		return true
	default:
		return false
	}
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
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fallocateArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if err := checkIOUringFallocate(ic, file, args); err != nil {
		return iouring.Result{Err: err}
	}
	size := args.Offset + args.Length
	// Linux v6.18 io_fallocate_prep forces io-wq, so inode_newsize_ok sends
	// SIGXFSZ to the worker thread and the user task never receives it.
	if limSet := limits.FromContext(ic.Ctx); args.Mode == 0 && limSet != nil && uint64(size) > limSet.Get(limits.FileSize).Cur {
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	err := file.Allocate(ic.Ctx, args.Mode, uint64(args.Offset), uint64(args.Length))
	return iouring.Result{Err: mapFileSizeLimit(err)}
}

// checkIOUringFallocate validates args in the order of Linux v6.18
// vfs_fallocate: the range, the mode, the file mode, the file type, the end of
// the range, and then the support of the file system.
func checkIOUringFallocate(ic *iouring.IssueContext, file *vfs.FileDescription, args *fallocateArgs) error {
	if args.Offset < 0 || args.Length <= 0 {
		return linuxerr.EINVAL
	}
	if !validFallocateMode(args.Mode) {
		return linuxerr.EOPNOTSUPP
	}
	if !file.IsWritable() {
		return linuxerr.EBADF
	}
	if err := checkFallocateType(ic, file); err != nil {
		return err
	}
	if args.Offset+args.Length < 0 {
		return linuxerr.EFBIG
	}
	return checkFallocateMode(file, args.Mode, args.Offset, args.Length)
}

// validFallocateMode reports whether mode is at most one operation of Linux
// v6.18 FALLOC_FL_MODE_MASK, with FALLOC_FL_KEEP_SIZE where vfs_fallocate
// requires or permits it.
func validFallocateMode(mode uint64) bool {
	keepSize := mode&linux.FALLOC_FL_KEEP_SIZE != 0
	switch mode &^ linux.FALLOC_FL_KEEP_SIZE {
	case 0, linux.FALLOC_FL_UNSHARE_RANGE, linux.FALLOC_FL_ZERO_RANGE:
		return true
	case linux.FALLOC_FL_PUNCH_HOLE:
		return keepSize
	case linux.FALLOC_FL_COLLAPSE_RANGE, linux.FALLOC_FL_INSERT_RANGE, fallocFlWriteZeroes:
		return !keepSize
	default:
		return false
	}
}

// checkFallocateType accepts a regular file and a block device. A directory
// cannot be open for writing, so it already failed with EBADF.
func checkFallocateType(ic *iouring.IssueContext, file *vfs.FileDescription) error {
	if ic.IsRegular {
		return nil
	}
	if _, isPipe := file.Impl().(*pipe.VFSPipeFD); isPipe {
		return linuxerr.ESPIPE
	}
	st, err := file.Stat(ic.Ctx, vfs.StatOptions{Mask: linux.STATX_TYPE, Sync: linux.AT_STATX_DONT_SYNC})
	if err != nil {
		return err
	}
	if st.Mode&linux.S_IFMT != linux.S_IFBLK {
		return linuxerr.ENODEV
	}
	return nil
}

// mapFileSizeLimit replaces the internal RLIMIT_FSIZE error with EFBIG and
// sends no SIGXFSZ. Its callers force io-wq in Linux, where the signal goes to
// the worker thread.
func mapFileSizeLimit(err error) error {
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		return linuxerr.EFBIG
	}
	return err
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
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*ftruncateArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.Length < 0 || !ic.IsRegular || !file.IsWritable() {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	err := file.SetStat(ic.Ctx, vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_SIZE,
			Size: uint64(args.Length),
		},
		ClearPrivs: true,
	})
	return iouring.Result{Err: mapFileSizeLimit(err)}
}

func prepIOUringFadvise(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	// As in Linux v6.18 io_fadvise_prep, a nonzero 64-bit length in sqe.addr
	// wins over the 32-bit sqe.len.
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
	// Linux v6.18 generic_fadvise refuses a FIFO before it checks the length.
	if _, isPipe := file.Impl().(*pipe.VFSPipeFD); isPipe {
		return iouring.Result{Err: linuxerr.ESPIPE}
	}
	if args.Length < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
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
	// As in Linux v6.18 io_madvise_prep, a nonzero 64-bit length in sqe.off
	// wins over the 32-bit sqe.len.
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

func issueIOUringMadvise(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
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
		err = m.MadviseRemove(ic.Ctx, args.Addr, args.Length)
	case linux.MADV_HWPOISON:
		err = linuxerr.EPERM
	default:
		err = linuxerr.EINVAL
	}
	return iouring.Result{Err: err}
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
		if inFile == nil || inFile.StatusFlags()&linux.O_PATH != 0 {
			return nil, linuxerr.EBADF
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
	if inFile.StatusFlags()&linux.O_PATH != 0 {
		dropIOUringFile(ic, req, inFile)
		return nil, linuxerr.EBADF
	}
	if _, isRing := iouring.FromFile(inFile); isRing {
		dropIOUringFile(ic, req, inFile)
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
	if outFile == nil || outFile.StatusFlags()&linux.O_PATH != 0 {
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
	// Linux v6.18 io_splice and io_tee inspect the files only for a nonzero
	// length.
	if args.Count == 0 {
		return iouring.Result{Res: 0}
	}
	op, err := newSpliceOp(ic.Ctx, inFile, outFile, args, isTee)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if ic.Task != nil && op.needsWorker() {
		return iouring.Result{Offload: true}
	}
	return op.run(req)
}

// spliceOp is one validated SPLICE or TEE transfer.
type spliceOp struct {
	ctx             context.Context
	in, out         *vfs.FileDescription
	inPipe, outPipe *pipe.VFSPipeFD
	offIn, offOut   int64
	count           int64
	isTee, nonBlock bool
}

// newSpliceOp validates the files and offsets in the order of Linux v6.18
// do_splice and do_tee.
func newSpliceOp(ctx context.Context, in, out *vfs.FileDescription, args *spliceArgs, isTee bool) (*spliceOp, error) {
	if !in.IsReadable() || !out.IsWritable() {
		return nil, linuxerr.EBADF
	}
	op := &spliceOp{
		ctx:      ctx,
		in:       in,
		out:      out,
		offIn:    args.OffIn,
		offOut:   args.OffOut,
		count:    args.Count,
		isTee:    isTee,
		nonBlock: args.Flags&linux.SPLICE_F_NONBLOCK != 0,
	}
	op.inPipe, _ = in.Impl().(*pipe.VFSPipeFD)
	op.outPipe, _ = out.Impl().(*pipe.VFSPipeFD)
	if out.Options().DenySpliceIn || (op.inPipe == nil && op.outPipe == nil) {
		return nil, linuxerr.EINVAL
	}
	if isTee {
		if op.inPipe == nil || op.outPipe == nil {
			return nil, linuxerr.EINVAL
		}
		return op, nil
	}
	if err := checkSpliceOffset(args.OffIn, args.Count, op.inPipe != nil, in.Options().DenyPRead); err != nil {
		return nil, err
	}
	if err := checkSpliceOffset(args.OffOut, args.Count, op.outPipe != nil, out.Options().DenyPWrite); err != nil {
		return nil, err
	}
	if op.outPipe == nil && out.StatusFlags()&linux.O_APPEND != 0 {
		return nil, linuxerr.EINVAL
	}
	return op, nil
}

// checkSpliceOffset validates the offset of one end. An offset of -1 selects
// the file position. A pipe has no offset.
func checkSpliceOffset(offset, count int64, isPipe, denyPositional bool) error {
	switch {
	case offset == -1:
		return nil
	case isPipe:
		return linuxerr.ESPIPE
	case denyPositional || offset < 0:
		return linuxerr.EINVAL
	default:
		return rwCheckEnd(offset, count)
	}
}

// needsWorker reports whether op must leave the task. Linux v6.18
// __io_splice_prep forces io-wq for every SPLICE and TEE. Here a worker runs a
// transfer between two pipes, and one whose other end can wait for storage or a
// guest daemon. That transfer holds the lock of its pipe during the file I/O,
// so the task must not touch a pipe that such a transfer can use.
//
// A socket, an eventfd, or a device stays on the task.
func (op *spliceOp) needsWorker() bool {
	switch {
	case op.inPipe == nil:
		return iouring.FileMayBlock(op.in)
	case op.outPipe == nil:
		return iouring.FileMayBlock(op.out)
	default:
		return true
	}
}

// run transfers data once, or returns the end to wait for. It never waits for
// readiness itself, neither on the task nor on a worker.
//
// Invariant: run returns a wait target only if that file sends readiness
// events, and only after the file refused the transfer. A pipe always
// qualifies. Another file qualifies if it is Epollable. The engine cleared
// Request.woken before the refusal, so a later event of the file wakes the
// request, although the file may report readiness all the time.
func (op *spliceOp) run(req *iouring.Request) iouring.Result {
	// Linux v6.18 splice_file_to_pipe waits for a free page before it reads.
	if op.inPipe == nil && op.outPipeLacks(min(op.count, pipeBuf)) {
		return op.wouldBlock(op.out, eventMaskWrite)
	}
	switch {
	case op.inPipe == nil && !op.in.Epollable():
		end := &spliceFileEnd{ctx: op.ctx, file: op.in, off: op.offIn}
		n, err := op.outPipe.Pipe().ReadFrom(op.ctx, end, op.count)
		return op.fileResult(n, err, end, op.out, eventMaskWrite)
	case op.outPipe == nil && !op.out.Epollable():
		end := &spliceFileEnd{ctx: op.ctx, file: op.out, off: op.offOut}
		n, err := op.inPipe.Pipe().WriteTo(op.ctx, end, op.count, false /* dup */)
		return op.fileResult(n, err, end, op.in, eventMaskRead)
	default:
		return op.runPolled(req)
	}
}

// spliceFileEnd is the end of a transfer that is a file without readiness
// events. The pipe calls it with its lock held and passes only its free or
// queued bytes. The file therefore never moves a byte that the pipe refuses.
type spliceFileEnd struct {
	ctx  context.Context
	file *vfs.FileDescription
	off  int64 // -1 selects the file position.
	used bool  // The pipe accepted the transfer and called the file.
}

// Read implements io.Reader.Read.
func (e *spliceFileEnd) Read(dst []byte) (int, error) {
	e.used = true
	if e.off == -1 {
		n, err := e.file.Read(e.ctx, usermem.BytesIOSequence(dst), vfs.ReadOptions{})
		return int(n), err
	}
	n, err := e.file.PRead(e.ctx, usermem.BytesIOSequence(dst), e.off, vfs.ReadOptions{})
	e.off += n
	return int(n), err
}

// Write implements io.Writer.Write.
func (e *spliceFileEnd) Write(src []byte) (int, error) {
	e.used = true
	if e.off == -1 {
		n, err := e.file.Write(e.ctx, usermem.BytesIOSequence(src), vfs.WriteOptions{})
		return int(n), err
	}
	n, err := e.file.PWrite(e.ctx, usermem.BytesIOSequence(src), e.off, vfs.WriteOptions{})
	e.off += n
	return int(n), err
}

// fileResult maps the outcome of a transfer between a pipe and end. If the
// pipe refused it, the request waits for the pipe. If the file refused it, no
// event can follow, so the request fails with EAGAIN.
func (op *spliceOp) fileResult(n int64, err error, end *spliceFileEnd, pipeEnd *vfs.FileDescription, mask waiter.EventMask) iouring.Result {
	res := op.result(n, err)
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
		return res
	}
	if end.used {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	return op.wouldBlock(pipeEnd, mask)
}

// spliceAttempts bounds the transfers of one runPolled while other users of
// the files change them.
const spliceAttempts = 2

// runPolled transfers data between two files that send readiness events. The
// transfer does not tell which end refused it, so runPolled tests both.
func (op *spliceOp) runPolled(req *iouring.Request) iouring.Result {
	// A write of up to PIPE_BUF bytes is atomic and needs room for all of
	// them. A longer one needs room for one byte. If the input is not a pipe,
	// it can deliver less than op.count in one atomic write, so test the room
	// that run waits for.
	need := min(op.count, pipeBuf)
	if op.inPipe != nil && op.count > pipeBuf {
		need = 1
	}
	for range spliceAttempts {
		res := op.transferPolled()
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, res.Err) {
			return res
		}
		if op.in.Readiness(eventMaskRead)&eventMaskRead == 0 {
			return op.wouldBlock(op.in, eventMaskRead)
		}
		if op.out.Readiness(eventMaskWrite)&eventMaskWrite == 0 || op.outPipeLacks(need) {
			return op.wouldBlock(op.out, eventMaskWrite)
		}
	}
	// Both ends became ready after each refusal.
	switch {
	case op.inPipe == nil:
		// The pipe had room after each transfer.
		return op.wouldBlock(op.in, eventMaskRead)
	case op.outPipe != nil:
		// Either pipe can be the cause. Run again from task work.
		req.MarkRetryPending()
	}
	// An eventfd reports writable but refuses a value that overflows it.
	return op.wouldBlock(op.out, eventMaskWrite)
}

// outPipeLacks reports whether the output pipe has less than need free bytes.
// It is false for an output that is not a pipe, and for a pipe without readers,
// because a write to that pipe fails and does not wait.
func (op *spliceOp) outPipeLacks(need int64) bool {
	if op.outPipe == nil || op.out.Readiness(waiter.EventErr)&waiter.EventErr != 0 {
		return false
	}
	var queued [4]byte
	if _, err := op.outPipe.Ioctl(op.ctx, &usermem.BytesIO{Bytes: queued[:]}, 0, arch.SyscallArguments{
		1: {Value: linux.FIONREAD},
	}); err != nil {
		return false
	}
	return op.outPipe.PipeSize()-int64(hostarch.ByteOrder.Uint32(queued[:])) < need
}

func (op *spliceOp) transferPolled() iouring.Result {
	var (
		n   int64
		err error
	)
	switch {
	case op.isTee:
		n, err = pipe.Tee(op.ctx, op.outPipe, op.inPipe, op.count)
	case op.inPipe != nil && op.outPipe != nil:
		n, err = pipe.Splice(op.ctx, op.outPipe, op.inPipe, op.count)
	case op.inPipe != nil:
		n, err = op.inPipe.SpliceToNonPipe(op.ctx, op.out, op.offOut, op.count)
	default:
		n, err = op.outPipe.SpliceFromNonPipe(op.ctx, op.in, op.offIn, op.count)
	}
	return op.result(n, err)
}

// result maps the outcome of a transfer. A partial transfer succeeds.
func (op *spliceOp) result(n int64, err error) iouring.Result {
	if n > 0 || err == nil || err == io.EOF {
		return rwTransferred(n, op.count)
	}
	return iouring.Result{Err: mapFileSizeLimit(err)}
}

// wouldBlock returns the wait target, or EAGAIN for a nonblocking operation.
// As in Linux v6.18 do_splice, O_NONBLOCK on either pipe applies to a transfer
// between two pipes; otherwise only the flag of the end that waits counts.
func (op *spliceOp) wouldBlock(target *vfs.FileDescription, mask waiter.EventMask) iouring.Result {
	flags := target.StatusFlags()
	if op.inPipe != nil && op.outPipe != nil {
		flags = op.in.StatusFlags() | op.out.StatusFlags()
	}
	if op.nonBlock || flags&linux.O_NONBLOCK != 0 {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	return iouring.Result{Err: linuxerr.ErrWouldBlock, PollFile: target, PollMask: mask}
}

// spliceCheckpointRestartable permits checkpoint requeue of a splice that
// reads a file at a fixed offset into a pipe. An interrupted read transfers
// nothing and moves no file position (Q-2).
func spliceCheckpointRestartable(req *iouring.Request) bool {
	args, ok := req.Args().(*spliceArgs)
	if !ok || args == nil || args.inFile == nil || args.OffIn < 0 {
		return false
	}
	_, inIsPipe := args.inFile.Impl().(*pipe.VFSPipeFD)
	return !inIsPipe
}

// prepIOUringPipe ignores sqe.len and sqe.buf_index, as Linux v6.18
// io_pipe_prep does.
func prepIOUringPipe(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Fd != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.Addr3() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validIOUringPipeFlags != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&pipeArgs{
		Addr:      hostarch.Addr(sqe.AddrOrSpliceOff),
		Flags:     int32(flags),
		FileIndex: uint32(sqe.SpliceFDOrFileIndex()),
	})
	return nil
}

// checkIOUringPipeFlags refuses flags at issue, where create_pipe_files and
// io_pipe_fixed refuse them in Linux v6.18. O_DIRECT and O_NOTIFICATION_PIPE
// fail as they do in pipe2(2) of gVisor.
func checkIOUringPipeFlags(args *pipeArgs) error {
	if args.Flags&(linux.O_DIRECT|oNotificationPipe) != 0 {
		return linuxerr.EINVAL
	}
	if args.FileIndex != 0 && args.Flags&linux.O_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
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
	if err := checkIOUringPipeFlags(args); err != nil {
		return iouring.Result{Err: err}
	}
	rFile, wFile, err := pipefs.NewConnectedPipeFDs(ic.Ctx, ic.Task.Kernel().PipeMount(), uint32(args.Flags&linux.O_NONBLOCK))
	if err != nil {
		return iouring.Result{Err: err}
	}
	defer rFile.DecRef(ic.Ctx)
	defer wFile.DecRef(ic.Ctx)

	if args.FileIndex != 0 {
		if err := req.CheckRevoked(); err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Err: ic.Ring.InstallDirectPipe(ic.Ctx, req.DataIO(), args.Addr, rFile, wFile, args.FileIndex)}
	}
	return iouring.Result{Err: installIOUringPipeFDs(ic, req, args, rFile, wFile)}
}

// installIOUringPipeFDs installs both ends as descriptors and copies the
// numbers out. It removes them again when the copy fails.
func installIOUringPipeFDs(ic *iouring.IssueContext, req *iouring.Request, args *pipeArgs, rFile, wFile *vfs.FileDescription) error {
	fdt, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return err
	}
	fds, err := fdt.NewFDs(ic.Task, 0, []*vfs.FileDescription{rFile, wFile}, kernel.FDFlags{
		CloseOnExec: args.Flags&linux.O_CLOEXEC != 0,
	})
	if err != nil {
		return err
	}
	_, err = primitive.CopyInt32SliceOut(ic.Task, args.Addr, fds)
	if err == nil {
		return nil
	}
	for _, fd := range fds {
		if file := fdt.Remove(ic.Task, fd); file != nil {
			file.DecRef(ic.Task)
		}
	}
	return err
}
