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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// maxIOUringRWCount matches Linux MAX_RW_COUNT (0x7ffff000).
	maxIOUringRWCount = 0x7ffff000
	// rwfNowait matches Linux RWF_NOWAIT (0x00000008), omitted from upstream
	// pkg/abi/linux/file.go.
	rwfNowait = 0x00000008
)

// rwArgs holds submit-time copied buffer ranges and options for READ, WRITE,
// READV, and WRITEV requests.
//
// +stateify savable
type rwArgs struct {
	Ranges       []hostarch.AddrRange
	Offset       int64
	RWFlags      uint32
	BufferSelect bool
	MaxLen       uint32
}

func (*rwArgs) Release(context.Context) {}

// fsyncArgs holds submit-time options for FSYNC requests.
//
// +stateify savable
type fsyncArgs struct {
	DataOnly bool
}

func (*fsyncArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_READ, iouring.OpDesc{
		Name:                  "READ",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio | iouring.OpCapBufferSelect | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringRW,
		Issue:                 issueIOUringRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: readCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITE, iouring.OpDesc{
		Name:           "WRITE",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio,
		Prep:           prepIOUringRW,
		Issue:          issueIOUringWrite,
		QuiesceTracked: ioUringFileQuiesceTracked,
	})
	iouring.RegisterOp(linux.IORING_OP_READV, iouring.OpDesc{
		Name:                  "READV",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio | iouring.OpCapBufferSelect | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringRWV,
		Issue:                 issueIOUringRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: readCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITEV, iouring.OpDesc{
		Name:           "WRITEV",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio,
		Prep:           prepIOUringRWV,
		Issue:          issueIOUringWrite,
		QuiesceTracked: ioUringFileQuiesceTracked,
	})
	iouring.RegisterOp(linux.IORING_OP_FSYNC, iouring.OpDesc{
		Name:  "FSYNC",
		Class: iouring.ClassWorker,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapCheckpointRestartable,
		Prep:  prepIOUringFsync,
		Issue: issueIOUringFsync,
	})
}

// ioUringFileQuiesceTracked lets checkpoint quiesce soft-interrupt a read or
// write body whose file is on a filesystem that reports every change with
// MarkSideEffect (iouring.SideEffectReporter, implemented by rpcfs). The body
// changes guest-visible state only through that file and the file position,
// and such a filesystem advances neither before an unmarked interruption
// error (Section 9.2).
func ioUringFileQuiesceTracked(req *iouring.Request) bool {
	return iouring.FileReportsSideEffects(req.File())
}

// readCheckpointRestartable permits checkpoint requeue only for fixed-offset
// PRead requests on regular files that allow PRead. Current-position reads
// (offset -1 or DenyPRead) and non-regular streams (pipes, sockets, devices)
// are excluded so an interrupted read cannot double-advance f_pos or lose
// consumed stream bytes (Q-2).
func readCheckpointRestartable(req *iouring.Request) bool {
	if !req.IsRegular() {
		return false
	}
	file := req.File()
	if file == nil || file.Options().DenyPRead {
		return false
	}
	args, ok := req.Args().(*rwArgs)
	return ok && args != nil && args.Offset >= 0
}

// validateIOUringRWIOPrio enforces Linux v6.12 ioprio_check_cap
// (block/ioprio.c:33-67, called from io_uring/rw.c:271-275) on read and write
// SQEs. Under IOPRIO_CLASS_NONE, only the low 3-bit level (IOPRIO_PRIO_LEVEL)
// must be zero; hint bits (bits 3..12) are allowed.
func validateIOUringRWIOPrio(pc iouring.PrepContext, ioprio uint16) error {
	if ioprio == 0 {
		return nil
	}
	ioclass, data := linux.UnwrapIOPrio(int(ioprio))
	level := data & 0x7 // IOPRIO_PRIO_LEVEL (low 3 bits; bits 3..12 are IOPRIO_PRIO_HINT).
	switch ioclass {
	case linux.IOPRIO_CLASS_RT:
		creds := pc.Credentials()
		if creds == nil || (!creds.HasRootCapability(linux.CAP_SYS_ADMIN) && !creds.HasRootCapability(linux.CAP_SYS_NICE)) {
			return linuxerr.EPERM
		}
		return nil
	case linux.IOPRIO_CLASS_BE, linux.IOPRIO_CLASS_IDLE:
		return nil
	case linux.IOPRIO_CLASS_NONE:
		if level != 0 {
			return linuxerr.EINVAL
		}
		return nil
	default:
		return linuxerr.EINVAL
	}
}

func prepIOUringRW(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	if sqe.OpFlags()&^(linux.RWF_VALID|rwfNowait) != 0 {
		return linuxerr.EOPNOTSUPP
	}
	length := min(uint64(sqe.Len), maxIOUringRWCount)
	if sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0 {
		req.SetArgs(&rwArgs{
			Offset:       int64(sqe.OffOrAddrOrCmdOp),
			RWFlags:      sqe.OpFlags(),
			BufferSelect: true,
			MaxLen:       uint32(length),
		})
		return nil
	}
	var ranges []hostarch.AddrRange
	if length > 0 {
		addr := hostarch.Addr(sqe.AddrOrSpliceOff)
		if !pc.AccessOK(addr, length) {
			return linuxerr.EFAULT
		}
		ar, ok := hostarch.UntaggedUserAddr(addr).ToRange(length)
		if !ok {
			return linuxerr.EFAULT
		}
		ranges = []hostarch.AddrRange{ar}
	}
	req.SetArgs(&rwArgs{
		Ranges:  ranges,
		Offset:  int64(sqe.OffOrAddrOrCmdOp),
		RWFlags: sqe.OpFlags(),
	})
	return nil
}

func prepIOUringRWV(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	if sqe.OpFlags()&^(linux.RWF_VALID|rwfNowait) != 0 {
		return linuxerr.EOPNOTSUPP
	}
	if sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0 {
		// Linux v6.12 io_uring/rw.c:68-87 (io_iov_buffer_select_prep): require
		// nr_vecs == 1 and read the single iovec's length (ignoring iov_base).
		if sqe.Len != 1 {
			return linuxerr.EINVAL
		}
		var rawIov [16]byte
		if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), rawIov[:]); err != nil {
			return linuxerr.EFAULT
		}
		// Linux v6.18 stores iov_len in the u32 rw->len, so only its low 32
		// bits limit the selected buffer.
		iovLen := min(uint32(hostarch.ByteOrder.Uint64(rawIov[8:16])), maxIOUringRWCount)
		req.SetArgs(&rwArgs{
			Offset:       int64(sqe.OffOrAddrOrCmdOp),
			RWFlags:      sqe.OpFlags(),
			BufferSelect: true,
			MaxLen:       iovLen,
		})
		return nil
	}
	iovcnt := int(sqe.Len)
	if iovcnt < 0 || iovcnt > linux.UIO_MAXIOV {
		return linuxerr.EINVAL
	}
	if err := req.ChargePrepBytes(uint64(iovcnt) * 16); err != nil {
		return err
	}
	// Copy every struct iovec at submit time to satisfy IORING_FEAT_SUBMIT_STABLE.
	ranges, err := pc.CopyInIovecs(hostarch.Addr(sqe.AddrOrSpliceOff), iovcnt)
	if err != nil {
		return err
	}
	req.SetArgs(&rwArgs{
		Ranges:  ranges,
		Offset:  int64(sqe.OffOrAddrOrCmdOp),
		RWFlags: sqe.OpFlags(),
	})
	return nil
}

// rwRequestFileArgs returns the file and the prepared rwArgs of req.
func rwRequestFileArgs(req *iouring.Request) (*vfs.FileDescription, *rwArgs, error) {
	file := req.File()
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	args, ok := req.Args().(*rwArgs)
	if !ok || args == nil {
		return nil, nil, linuxerr.EINVAL
	}
	return file, args, nil
}

// rwDataSequence builds the I/O sequence over the buffer ranges that prep
// copied from the SQE.
func rwDataSequence(req *iouring.Request, args *rwArgs) (usermem.IOSequence, error) {
	uio := req.DataIO()
	if uio == nil && len(args.Ranges) > 0 {
		return usermem.IOSequence{}, linuxerr.EFAULT
	}
	return usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}, nil
}

// rwUseCurPos reports whether the request uses the file position. An
// offset of -1 or a file that denies positional I/O selects the file
// position. As in Linux v6.18 rw_verify_area, any other negative offset
// fails with EINVAL, even on a file that denies positional I/O.
func rwUseCurPos(offset int64, denyPositional bool) (bool, error) {
	if offset == -1 {
		return true, nil
	}
	if offset < 0 {
		return false, linuxerr.EINVAL
	}
	return denyPositional, nil
}

// rwCheckEnd returns EINVAL when count bytes from a non-negative offset
// pass math.MaxInt64, as Linux v6.18 rw_verify_area does.
func rwCheckEnd(offset, count int64) error {
	if offset >= 0 && count > 0 && offset > math.MaxInt64-count {
		return linuxerr.EINVAL
	}
	return nil
}

// rwWouldBlock returns EAGAIN under RWF_NOWAIT and ErrWouldBlock otherwise,
// so the engine arms a poll only for a request that may wait.
func rwWouldBlock(nowait bool) iouring.Result {
	if nowait {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// rwTransferred returns the CQE result for n transferred bytes. ShortIO
// marks a transfer below the requested length.
func rwTransferred(n, requested int64) iouring.Result {
	return iouring.Result{Res: int32(n), ShortIO: requested > 0 && n < requested}
}

// readIOUringResult maps the outcome of a read to a CQE result.
// mapWouldBlock is false for regular files, which pass ErrWouldBlock through.
func readIOUringResult(n, requested int64, err error, nowait, mapWouldBlock bool) iouring.Result {
	if n > 0 {
		return rwTransferred(n, requested)
	}
	// A read of 0 bytes with no error is EOF too; for example, netstack
	// returns it for a socket whose peer has shut down.
	if err == nil || err == io.EOF {
		return iouring.Result{Res: 0, ShortIO: requested > 0}
	}
	if mapWouldBlock && linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return rwWouldBlock(nowait)
	}
	return iouring.Result{Err: err}
}

// readIOUringFile reads into dst. A regular file reads until dst fills,
// EOF, or an error; any other file takes one read.
func readIOUringFile(ic *iouring.IssueContext, file *vfs.FileDescription, dst usermem.IOSequence, offset int64, useCurPos bool, opts vfs.ReadOptions) (int64, error) {
	if ic.IsRegular {
		return readRegularLoop(ic.Ctx, file, dst, offset, useCurPos, opts)
	}
	return readIOUringOnce(ic.Ctx, file, dst, offset, useCurPos, opts)
}

// readIOUringOnce issues one read at the file position or at offset.
func readIOUringOnce(ctx context.Context, file *vfs.FileDescription, dst usermem.IOSequence, offset int64, useCurPos bool, opts vfs.ReadOptions) (int64, error) {
	if useCurPos {
		return file.Read(ctx, dst, opts)
	}
	return file.PRead(ctx, dst, offset, opts)
}

func issueIOUringRead(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file, args, err := rwRequestFileArgs(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if !file.IsReadable() {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	if args.BufferSelect {
		return issueIOUringReadBufSelect(ic, req, file, args)
	}
	dst, err := rwDataSequence(req, args)
	if err != nil {
		return iouring.Result{Err: err}
	}
	useCurPos, err := rwUseCurPos(args.Offset, file.Options().DenyPRead)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if err := rwCheckEnd(args.Offset, dst.NumBytes()); err != nil {
		return iouring.Result{Err: err}
	}
	opts := vfs.ReadOptions{Flags: args.RWFlags &^ rwfNowait}
	n, err := readIOUringFile(ic, file, dst, args.Offset, useCurPos, opts)
	return readIOUringResult(n, dst.NumBytes(), err, args.RWFlags&rwfNowait != 0, !ic.IsRegular)
}

// rwReadReady reports whether file has data, a hangup, or an error pending.
func rwReadReady(file *vfs.FileDescription) bool {
	const readEvents = eventMaskRead | waiter.EventHUp | waiter.EventErr
	return file.Readiness(readEvents)&readEvents != 0
}

func issueIOUringReadBufSelect(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, args *rwArgs) iouring.Result {
	nowait := args.RWFlags&rwfNowait != 0
	opts := vfs.ReadOptions{Flags: args.RWFlags &^ rwfNowait}
	useCurPos, err := rwUseCurPos(args.Offset, file.Options().DenyPRead)
	if err != nil {
		return iouring.Result{Err: err}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}
	// Select a buffer only when a non-regular file can make progress.
	if !ic.IsRegular && !rwReadReady(file) {
		return rwWouldBlock(nowait)
	}

	maxLen := int(args.MaxLen)
	if maxLen == 0 {
		maxLen = maxIOUringRWCount
	}
	ar, err := ic.Ring.SelectBuffer(ic, req, maxLen)
	if err != nil {
		return iouring.Result{Err: err}
	}
	dst := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqOf(ar),
	}
	requested := dst.NumBytes()
	if err := rwCheckEnd(args.Offset, requested); err != nil {
		ic.Ring.RecycleBuffer(req)
		return iouring.Result{Err: err}
	}
	n, err := readIOUringFile(ic, file, dst, args.Offset, useCurPos, opts)
	res := readIOUringResult(n, requested, err, nowait, !ic.IsRegular)
	if res.Err != nil {
		ic.Ring.RecycleBuffer(req)
		return res
	}
	// Linux v6.18 kiocb_done consumes the buffer for any result >= 0,
	// including 0 bytes at EOF, and reports its ID in the CQE.
	res.Flags = ic.Ring.CommitBuffer(req)
	return res
}

func readRegularLoop(ctx context.Context, file *vfs.FileDescription, dst usermem.IOSequence, offset int64, useCurPos bool, opts vfs.ReadOptions) (int64, error) {
	var total int64
	for {
		n, err := readIOUringOnce(ctx, file, dst, offset+total, useCurPos, opts)
		total += n
		dst = dst.DropFirst64(n)
		if err != nil || n == 0 || dst.NumBytes() == 0 {
			return total, err
		}
	}
}

// writeIOUringResult maps the outcome of a write to a CQE result.
// mapWouldBlock is false for regular files, which pass ErrWouldBlock through.
func writeIOUringResult(ic *iouring.IssueContext, n, requested int64, err error, nowait, mapWouldBlock bool) iouring.Result {
	if n > 0 {
		return rwTransferred(n, requested)
	}
	if err == nil {
		return iouring.Result{Res: 0, ShortIO: requested > 0}
	}
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		sendIOUringSignal(ic, linux.SIGXFSZ)
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if mapWouldBlock && linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return rwWouldBlock(nowait)
	}
	return iouring.Result{Err: err}
}

// writeIOUringOnce issues one write at the file position or at offset.
func writeIOUringOnce(ctx context.Context, file *vfs.FileDescription, src usermem.IOSequence, offset int64, useCurPos bool, opts vfs.WriteOptions) (int64, error) {
	if useCurPos {
		return file.Write(ctx, src, opts)
	}
	return file.PWrite(ctx, src, offset, opts)
}

func issueIOUringWrite(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file, args, err := rwRequestFileArgs(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if !file.IsWritable() {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	src, err := rwDataSequence(req, args)
	if err != nil {
		return iouring.Result{Err: err}
	}
	useCurPos, err := rwUseCurPos(args.Offset, file.Options().DenyPWrite)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if err := rwCheckEnd(args.Offset, src.NumBytes()); err != nil {
		return iouring.Result{Err: err}
	}
	opts := vfs.WriteOptions{Flags: args.RWFlags &^ rwfNowait}
	var n int64
	if ic.IsRegular {
		n, err = writeRegularLoop(ic.Ctx, file, src, args.Offset, useCurPos, opts)
	} else {
		n, err = writeIOUringOnce(ic.Ctx, file, src, args.Offset, useCurPos, opts)
	}
	return writeIOUringResult(ic, n, src.NumBytes(), err, args.RWFlags&rwfNowait != 0, !ic.IsRegular)
}

// sendIOUringSignal delivers sig only when executing synchronously on the
// submitting task. Off-task worker executions (ic.Task == nil) match Linux
// PF_IO_WORKER io-wq threads where inode_newsize_ok (fs/attr.c) invokes
// send_sig(SIGXFSZ, current, 0) against the kernel worker thread rather than
// the user thread group, avoiding spurious -EINTR on io_uring_enter waiters.
func sendIOUringSignal(ic *iouring.IssueContext, sig linux.Signal) {
	if ic.Task != nil {
		ic.Task.SendSignal(kernel.SignalInfoNoInfo(sig, ic.Task, ic.Task))
	}
}

func writeRegularLoop(ctx context.Context, file *vfs.FileDescription, src usermem.IOSequence, offset int64, useCurPos bool, opts vfs.WriteOptions) (int64, error) {
	var total int64
	for {
		n, err := writeIOUringOnce(ctx, file, src, offset+total, useCurPos, opts)
		total += n
		src = src.DropFirst64(n)
		if err != nil || n == 0 || src.NumBytes() == 0 {
			return total, err
		}
		// A checkpoint quiesce interruption or a cancellation ends the write
		// with the count already applied instead of starting another
		// mutation (Section 9.2).
		if ctx.Interrupted() {
			return total, nil
		}
	}
}

func prepIOUringFsync(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^linux.IORING_FSYNC_DATASYNC != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&fsyncArgs{
		DataOnly: flags&linux.IORING_FSYNC_DATASYNC != 0,
	})
	return nil
}

func issueIOUringFsync(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	if file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fsyncArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	var err error
	if args.DataOnly {
		err = file.SyncData(ic.Ctx)
	} else {
		err = file.Sync(ic.Ctx)
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}
