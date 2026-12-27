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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// maxReadMultishotBatch bounds the number of consecutive chunks read in one
// task-work pass so multishot reads never spin the task goroutine.
const maxReadMultishotBatch = 64

// provideBuffersArgs holds submit-time parameters for
// IORING_OP_PROVIDE_BUFFERS.
//
// +stateify savable
type provideBuffersArgs struct {
	Addr     uint64
	Length   uint32
	NBufs    uint32
	Bgid     uint16
	StartBid uint16
}

func (*provideBuffersArgs) Release(context.Context) {}

// removeBuffersArgs holds submit-time parameters for IORING_OP_REMOVE_BUFFERS.
//
// +stateify savable
type removeBuffersArgs struct {
	NBufs uint32
	Bgid  uint16
}

func (*removeBuffersArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_PROVIDE_BUFFERS, iouring.OpDesc{
		Name:  "PROVIDE_BUFFERS",
		Class: iouring.ClassInline,
		Prep:  prepIOUringProvideBuffers,
		Issue: issueIOUringProvideBuffers,
	})
	iouring.RegisterOp(linux.IORING_OP_REMOVE_BUFFERS, iouring.OpDesc{
		Name:  "REMOVE_BUFFERS",
		Class: iouring.ClassInline,
		Prep:  prepIOUringRemoveBuffers,
		Issue: issueIOUringRemoveBuffers,
	})
	iouring.RegisterOp(linux.IORING_OP_READ_MULTISHOT, iouring.OpDesc{
		Name:     "READ_MULTISHOT",
		Class:    iouring.ClassPoll,
		PollMask: eventMaskRead,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio | iouring.OpCapBufferSelect,
		Prep:     prepIOUringReadMultishot,
		Issue:    issueIOUringReadMultishot,
	})
}

// prepIOUringProvideBuffers validates in the order of Linux v6.18
// io_provide_buffers_prep, which ignores IOSQE_FIXED_FILE.
func prepIOUringProvideBuffers(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OpFlags() != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Fd <= 0 || int64(sqe.Fd) > iouring.MaxBidsPerBgid {
		return linuxerr.E2BIG
	}
	nbufs := uint32(sqe.Fd)
	length := sqe.Len
	if length == 0 {
		return linuxerr.EINVAL
	}
	// Neither factor exceeds 32 bits, so the product cannot overflow.
	size := uint64(length) * uint64(nbufs)
	if sqe.AddrOrSpliceOff > math.MaxUint64-size {
		return linuxerr.EOVERFLOW
	}
	if pc != nil && !pc.AccessOK(hostarch.Addr(sqe.AddrOrSpliceOff), size) {
		return linuxerr.EFAULT
	}
	if sqe.OffOrAddrOrCmdOp > math.MaxUint16 {
		return linuxerr.E2BIG
	}
	if sqe.OffOrAddrOrCmdOp+uint64(nbufs) > iouring.MaxBidsPerBgid {
		return linuxerr.EINVAL
	}
	req.SetArgs(&provideBuffersArgs{
		Addr:     sqe.AddrOrSpliceOff,
		Length:   length,
		NBufs:    nbufs,
		Bgid:     sqe.BufIndexOrGroup,
		StartBid: uint16(sqe.OffOrAddrOrCmdOp),
	})
	return nil
}

func issueIOUringProvideBuffers(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*provideBuffersArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if err := ic.Ring.ProvideBuffers(args.Bgid, args.Addr, args.Length, args.NBufs, args.StartBid); err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringRemoveBuffers(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.OpFlags() != 0 || sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 ||
		sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Fd <= 0 || int64(sqe.Fd) > iouring.MaxBidsPerBgid {
		return linuxerr.EINVAL
	}
	req.SetArgs(&removeBuffersArgs{
		NBufs: uint32(sqe.Fd),
		Bgid:  sqe.BufIndexOrGroup,
	})
	return nil
}

func issueIOUringRemoveBuffers(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*removeBuffersArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	removed, err := ic.Ring.RemoveBuffers(args.Bgid, args.NBufs)
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: int32(removed)}
}

// readMultishotArgs holds the file position and flags of a READ_MULTISHOT
// request. Offset advances with every read from a file that has positions.
//
// +stateify savable
type readMultishotArgs struct {
	Offset  int64
	RWFlags uint32
}

func (*readMultishotArgs) Release(context.Context) {}

// prepIOUringReadMultishot validates in the order of Linux v6.18
// io_read_mshot_prep, which accepts IOSQE_CQE_SKIP_SUCCESS.
func prepIOUringReadMultishot(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.Flags&linux.IOSQE_BUFFER_SELECT == 0 {
		return linuxerr.EINVAL
	}
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	if sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&readMultishotArgs{
		Offset:  int64(sqe.OffOrAddrOrCmdOp),
		RWFlags: sqe.OpFlags(),
	})
	return nil
}

func issueIOUringReadMultishot(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*readMultishotArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux v6.18 io_read_mshot requires a file that can poll, whatever its
	// type.
	if !iouring.FileCanPoll(ic.Ctx, file) {
		return iouring.Result{Err: linuxerr.EBADFD}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}

	posted := false
	for range maxReadMultishotBatch {
		res, more := readMultishotOnce(ic, req, uio, args)
		posted = posted || more
		if more && args.RWFlags&rwfNowait == 0 {
			continue
		}
		if posted {
			ic.Ring.NotifyMultishot(ic, req)
		}
		if more {
			// Linux fails a REQ_F_NOWAIT request with EAGAIN instead of
			// arming a poll, even after a completion.
			return iouring.Result{Err: linuxerr.EAGAIN}
		}
		return res
	}
	ic.Ring.NotifyMultishot(ic, req)
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// readMultishotOnce reads once into a provided buffer. more reports that it
// posted a CQE and the request stays armed; otherwise the result is final, or
// ErrWouldBlock when the file has no data.
func readMultishotOnce(ic *iouring.IssueContext, req *iouring.Request, uio usermem.IO, args *readMultishotArgs) (res iouring.Result, more bool) {
	if req.Cancelled() {
		return iouring.Result{Err: linuxerr.ECANCELED}, false
	}
	// Linux v6.18 __io_read selects a buffer before it tests the file, so an
	// exhausted group ends the request with ENOBUFS.
	ar, err := ic.Ring.SelectBuffer(ic, req, maxIOUringRWCount)
	if err != nil {
		return iouring.Result{Err: err}, false
	}
	dst := usermem.IOSequence{IO: uio, Addrs: hostarch.AddrRangeSeqOf(ar)}
	n, err := readMultishotFile(ic.Ctx, req.File(), dst, args)
	if n <= 0 {
		ic.Ring.RecycleBuffer(req)
		if err == nil || err == io.EOF {
			return iouring.Result{Res: 0}, false
		}
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return rwWouldBlock(args.RWFlags&rwfNowait != 0), false
		}
		return iouring.Result{Err: err}, false
	}
	flags := ic.Ring.CommitBuffer(req)
	if _, full := ic.Ring.PostMultishotCQE(ic, req, int32(n), flags); full {
		return iouring.Result{Res: int32(n), Flags: flags}, false
	}
	return iouring.Result{}, true
}

// readMultishotFile validates and reads once, in the order of Linux v6.18
// __io_read: the file mode, the RWF flags, readiness, and the file offset.
func readMultishotFile(ctx context.Context, file *vfs.FileDescription, dst usermem.IOSequence, args *readMultishotArgs) (int64, error) {
	if !file.IsReadable() {
		return 0, linuxerr.EBADF
	}
	if args.RWFlags&^(linux.RWF_VALID|rwfNowait) != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	if !rwReadReady(file) {
		return 0, linuxerr.ErrWouldBlock
	}
	useCurPos, err := rwUseCurPos(args.Offset, file.Options().DenyPRead)
	if err != nil {
		return 0, err
	}
	if err := rwCheckEnd(args.Offset, dst.NumBytes()); err != nil {
		return 0, err
	}
	n, err := readIOUringOnce(ctx, file, dst, args.Offset, useCurPos, vfs.ReadOptions{Flags: args.RWFlags &^ rwfNowait})
	if !useCurPos && n > 0 {
		args.Offset += n
	}
	return n, err
}
