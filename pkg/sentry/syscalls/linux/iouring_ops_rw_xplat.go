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
	length := uint64(sqe.Len)
	if length > maxIOUringRWCount {
		length = maxIOUringRWCount
	}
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
		ar, ok := addr.ToRange(length)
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
		iovLen := hostarch.ByteOrder.Uint64(rawIov[8:16])
		if int64(iovLen) < 0 {
			return linuxerr.EINVAL
		}
		if iovLen > maxIOUringRWCount {
			iovLen = maxIOUringRWCount
		}
		req.SetArgs(&rwArgs{
			Offset:       int64(sqe.OffOrAddrOrCmdOp),
			RWFlags:      sqe.OpFlags(),
			BufferSelect: true,
			MaxLen:       uint32(iovLen),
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

func issueIOUringRead(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*rwArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if args.BufferSelect {
		return issueIOUringReadBufSelect(ic, req, file, args)
	}
	uio := req.DataIO()
	if uio == nil && len(args.Ranges) > 0 {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	dst := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	requested := dst.NumBytes()
	nowait := args.RWFlags&rwfNowait != 0
	opts := vfs.ReadOptions{Flags: args.RWFlags &^ rwfNowait}
	useCurPos := args.Offset == -1 || file.Options().DenyPRead
	if !useCurPos && args.Offset < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	if ic.IsRegular {
		total, err := readRegularLoop(ic.Ctx, file, dst, args.Offset, useCurPos, opts)
		if total > 0 {
			return iouring.Result{Res: int32(total), ShortIO: requested > 0 && total < requested}
		}
		if err == io.EOF {
			return iouring.Result{Res: 0, ShortIO: requested > 0}
		}
		return iouring.Result{Err: err}
	}

	var (
		n   int64
		err error
	)
	if useCurPos {
		n, err = file.Read(ic.Ctx, dst, opts)
	} else {
		n, err = file.PRead(ic.Ctx, dst, args.Offset, opts)
	}
	if n > 0 {
		return iouring.Result{Res: int32(n), ShortIO: requested > 0 && n < requested}
	}
	if err == io.EOF {
		return iouring.Result{Res: 0, ShortIO: requested > 0}
	}
	if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		if nowait {
			return iouring.Result{Err: linuxerr.EAGAIN}
		}
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	return iouring.Result{Err: err}
}

func issueIOUringReadBufSelect(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, args *rwArgs) iouring.Result {
	nowait := args.RWFlags&rwfNowait != 0
	opts := vfs.ReadOptions{Flags: args.RWFlags &^ rwfNowait}
	useCurPos := args.Offset == -1 || file.Options().DenyPRead
	if !useCurPos && args.Offset < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}
	if !ic.IsRegular {
		const readEvents = eventMaskRead | waiter.EventHUp | waiter.EventErr
		if file.Readiness(readEvents)&readEvents == 0 {
			if nowait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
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

	if ic.IsRegular {
		total, err := readRegularLoop(ic.Ctx, file, dst, args.Offset, useCurPos, opts)
		if total > 0 {
			flags := ic.Ring.CommitBuffer(req)
			return iouring.Result{Res: int32(total), Flags: flags, ShortIO: requested > 0 && total < requested}
		}
		ic.Ring.RecycleBuffer(req)
		if err == io.EOF || err == nil {
			return iouring.Result{Res: 0, ShortIO: requested > 0}
		}
		return iouring.Result{Err: err}
	}

	var n int64
	if useCurPos {
		n, err = file.Read(ic.Ctx, dst, opts)
	} else {
		n, err = file.PRead(ic.Ctx, dst, args.Offset, opts)
	}
	if n > 0 {
		flags := ic.Ring.CommitBuffer(req)
		return iouring.Result{Res: int32(n), Flags: flags, ShortIO: requested > 0 && n < requested}
	}
	ic.Ring.RecycleBuffer(req)
	if err == io.EOF || err == nil {
		return iouring.Result{Res: 0, ShortIO: requested > 0}
	}
	if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		if nowait {
			return iouring.Result{Err: linuxerr.EAGAIN}
		}
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	return iouring.Result{Err: err}
}

func readRegularLoop(ctx context.Context, file *vfs.FileDescription, dst usermem.IOSequence, offset int64, useCurPos bool, opts vfs.ReadOptions) (int64, error) {
	var total int64
	for {
		var (
			n   int64
			err error
		)
		if useCurPos {
			n, err = file.Read(ctx, dst, opts)
		} else {
			n, err = file.PRead(ctx, dst, offset+total, opts)
		}
		total += n
		dst = dst.DropFirst64(n)
		if err != nil || n == 0 || dst.NumBytes() == 0 {
			return total, err
		}
	}
}

func issueIOUringWrite(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*rwArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	uio := req.DataIO()
	if uio == nil && len(args.Ranges) > 0 {
		return iouring.Result{Err: linuxerr.EFAULT}
	}
	src := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	requested := src.NumBytes()
	nowait := args.RWFlags&rwfNowait != 0
	opts := vfs.WriteOptions{Flags: args.RWFlags &^ rwfNowait}
	useCurPos := args.Offset == -1 || file.Options().DenyPWrite
	if !useCurPos && args.Offset < 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	if ic.IsRegular {
		total, err := writeRegularLoop(ic.Ctx, file, src, args.Offset, useCurPos, opts)
		if total > 0 {
			return iouring.Result{Res: int32(total), ShortIO: requested > 0 && total < requested}
		}
		if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
			sendIOUringSignal(ic, linux.SIGXFSZ)
			return iouring.Result{Err: linuxerr.EFBIG}
		}
		return iouring.Result{Err: err}
	}

	var (
		n   int64
		err error
	)
	if useCurPos {
		n, err = file.Write(ic.Ctx, src, opts)
	} else {
		n, err = file.PWrite(ic.Ctx, src, args.Offset, opts)
	}
	if n > 0 {
		return iouring.Result{Res: int32(n), ShortIO: requested > 0 && n < requested}
	}
	if linuxerr.Equals(linuxerr.ErrExceedsFileSizeLimit, err) {
		sendIOUringSignal(ic, linux.SIGXFSZ)
		return iouring.Result{Err: linuxerr.EFBIG}
	}
	if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		if nowait {
			return iouring.Result{Err: linuxerr.EAGAIN}
		}
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	return iouring.Result{Err: err}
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
		var (
			n   int64
			err error
		)
		if useCurPos {
			n, err = file.Write(ctx, src, opts)
		} else {
			n, err = file.PWrite(ctx, src, offset+total, opts)
		}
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
