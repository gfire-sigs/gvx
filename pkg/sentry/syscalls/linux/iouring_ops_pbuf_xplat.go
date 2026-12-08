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
	"math/bits"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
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

func prepIOUringProvideBuffers(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/kbuf.c:470 (io_provide_buffers_prep) rejects
	// IOSQE_FIXED_FILE, nonzero rw_flags, and nonzero splice_fd_in with -EINVAL.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.OpFlags() != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	if sqe.Fd <= 0 || int64(sqe.Fd) > iouring.MaxBidsPerBgid {
		return linuxerr.E2BIG
	}
	nbufs := uint32(sqe.Fd)
	length := sqe.Len
	hi, size := bits.Mul64(uint64(length), uint64(nbufs))
	if hi != 0 {
		return linuxerr.EOVERFLOW
	}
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
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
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

func prepIOUringReadMultishot(pc iouring.PrepContext, sqe *linux.IOUringSqe, _ *iouring.Request) error {
	if sqe.Flags&linux.IOSQE_BUFFER_SELECT == 0 {
		return linuxerr.EINVAL
	}
	if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
		return linuxerr.EINVAL
	}
	// Linux v6.12 io_uring/rw.c:376 (io_read_mshot_prep -> io_prep_rw:271-275)
	// validates sqe.ioprio via ioprio_check_cap.
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	// Linux io_uring/rw.c:io_read_mshot_prep accepts nonzero sqe.off and checks
	// only addr == 0 and len == 0.
	if sqe.AddrOrSpliceOff != 0 || sqe.Len != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

func issueIOUringReadMultishot(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	// Linux v6.12 io_read_mshot requires a file that can poll
	// (io_uring/rw.c:959-960), whatever its type.
	if !iouring.FileCanPoll(ic.Ctx, file) {
		return iouring.Result{Err: linuxerr.EBADFD}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}

	const readEvents = eventMaskRead | waiter.EventHUp | waiter.EventErr
	postedAny := false
	for range maxReadMultishotBatch {
		if req.Cancelled() {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ECANCELED}
		}
		// Match Linux v6.12 io_uring/rw.c:962: select a provided buffer before
		// testing readiness so an exhausted group posts terminal -ENOBUFS.
		ar, err := ic.Ring.SelectBuffer(ic, req, maxIOUringRWCount)
		if err != nil {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}
		if file.Readiness(readEvents)&readEvents == 0 {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		dst := usermem.IOSequence{
			IO:    uio,
			Addrs: hostarch.AddrRangeSeqOf(ar),
		}
		n, err := file.Read(ic.Ctx, dst, vfs.ReadOptions{})
		if n > 0 {
			bufFlags := ic.Ring.CommitBuffer(req)
			posted, full := ic.Ring.PostMultishotCQE(ic, req, int32(n), bufFlags)
			if full {
				return iouring.Result{Res: int32(n), Flags: bufFlags}
			}
			if posted {
				postedAny = true
			}
			continue
		}
		ic.Ring.RecycleBuffer(req)
		if err == io.EOF || err == nil {
			return iouring.Result{Res: 0}
		}
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		return iouring.Result{Err: err}
	}

	if postedAny {
		ic.Ring.NotifyMultishot(ic, req)
	}
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}
