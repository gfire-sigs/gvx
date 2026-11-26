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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fixedRWArgs holds submit-time parameters for READ_FIXED, WRITE_FIXED,
// READV_FIXED, and WRITEV_FIXED requests.
//
// +stateify savable
type fixedRWArgs struct {
	Ranges     []hostarch.AddrRange
	Addr       hostarch.Addr
	Len        uint64
	IsVectored bool
	BufIndex   uint16
	Offset     int64
	RWFlags    uint32
}

func (*fixedRWArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_READ_FIXED, iouring.OpDesc{
		Name:     "READ_FIXED",
		Class:    iouring.ClassWorker,
		PollMask: eventMaskRead,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:     prepIOUringFixedRW,
		Issue:    issueIOUringFixedRead,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITE_FIXED, iouring.OpDesc{
		Name:     "WRITE_FIXED",
		Class:    iouring.ClassWorker,
		PollMask: eventMaskWrite,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:     prepIOUringFixedRW,
		Issue:    issueIOUringFixedWrite,
	})
	iouring.RegisterOp(linux.IORING_OP_READV_FIXED, iouring.OpDesc{
		Name:     "READV_FIXED",
		Class:    iouring.ClassWorker,
		PollMask: eventMaskRead,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:     prepIOUringFixedRWV,
		Issue:    issueIOUringFixedRead,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITEV_FIXED, iouring.OpDesc{
		Name:     "WRITEV_FIXED",
		Class:    iouring.ClassWorker,
		PollMask: eventMaskWrite,
		Caps:     iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:     prepIOUringFixedRWV,
		Issue:    issueIOUringFixedWrite,
	})
}

func prepIOUringFixedRW(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	req.SetArgs(&fixedRWArgs{
		Addr:     hostarch.Addr(sqe.AddrOrSpliceOff),
		Len:      uint64(sqe.Len),
		BufIndex: sqe.BufIndexOrGroup,
		Offset:   int64(sqe.OffOrAddrOrCmdOp),
		RWFlags:  sqe.OpFlags(),
	})
	return nil
}

func prepIOUringFixedRWV(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	iovcnt := int(sqe.Len)
	if iovcnt < 0 || iovcnt > linux.UIO_MAXIOV {
		return linuxerr.EINVAL
	}
	// Copy every struct iovec at submit time to satisfy IORING_FEAT_SUBMIT_STABLE.
	ranges, err := pc.CopyInIovecs(hostarch.Addr(sqe.AddrOrSpliceOff), iovcnt)
	if err != nil {
		return err
	}
	req.SetArgs(&fixedRWArgs{
		Ranges:     ranges,
		IsVectored: true,
		BufIndex:   sqe.BufIndexOrGroup,
		Offset:     int64(sqe.OffOrAddrOrCmdOp),
		RWFlags:    sqe.OpFlags(),
	})
	return nil
}

func resolveFixedIOSequence(ic *iouring.IssueContext, req *iouring.Request, args *fixedRWArgs) (usermem.IOSequence, error) {
	fb, err := req.ResolveFixedBuffer(ic.Ctx, args.BufIndex)
	if err != nil {
		return usermem.IOSequence{}, err
	}
	if args.IsVectored {
		if !fb.ContainsRanges(args.Ranges) {
			return usermem.IOSequence{}, linuxerr.EFAULT
		}
		return usermem.IOSequence{
			IO:    fb.IO,
			Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
		}, nil
	}
	ar, err := fb.SliceRange(args.Addr, args.Len)
	if err != nil {
		return usermem.IOSequence{}, err
	}
	var addrs hostarch.AddrRangeSeq
	if ar.Length() > 0 {
		addrs = hostarch.AddrRangeSeqOf(ar)
	}
	return usermem.IOSequence{
		IO:    fb.IO,
		Addrs: addrs,
	}, nil
}

func issueIOUringFixedRead(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fixedRWArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	dst, err := resolveFixedIOSequence(ic, req, args)
	if err != nil {
		return iouring.Result{Err: err}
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

	var n int64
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

func issueIOUringFixedWrite(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	args, ok := req.Args().(*fixedRWArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	src, err := resolveFixedIOSequence(ic, req, args)
	if err != nil {
		return iouring.Result{Err: err}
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

	var n int64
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
