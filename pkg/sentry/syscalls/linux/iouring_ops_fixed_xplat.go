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
		Name:                  "READ_FIXED",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapIOPrio | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringFixedRW,
		Issue:                 issueIOUringFixedRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: fixedReadCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITE_FIXED, iouring.OpDesc{
		Name:           "WRITE_FIXED",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:           prepIOUringFixedRW,
		Issue:          issueIOUringFixedWrite,
		QuiesceTracked: ioUringFileQuiesceTracked,
	})
	iouring.RegisterOp(linux.IORING_OP_READV_FIXED, iouring.OpDesc{
		Name:                  "READV_FIXED",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapIOPrio | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringFixedRWV,
		Issue:                 issueIOUringFixedRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: fixedReadCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITEV_FIXED, iouring.OpDesc{
		Name:           "WRITEV_FIXED",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapIOPrio,
		Prep:           prepIOUringFixedRWV,
		Issue:          issueIOUringFixedWrite,
		QuiesceTracked: ioUringFileQuiesceTracked,
	})
}

// fixedReadCheckpointRestartable restricts checkpoint requeue for fixed-buffer
// reads to fixed-offset PRead on regular files that allow PRead (Q-2).
func fixedReadCheckpointRestartable(req *iouring.Request) bool {
	if !req.IsRegular() {
		return false
	}
	file := req.File()
	if file == nil || file.Options().DenyPRead {
		return false
	}
	args, ok := req.Args().(*fixedRWArgs)
	return ok && args != nil && args.Offset >= 0
}

func prepIOUringFixedRW(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	// Resolve and pin the fixed buffer at prep time (Linux v6.12
	// io_uring/rw.c:io_prep_rw_fixed / io_import_fixed) so later buffer updates
	// or unregistration do not redirect or invalidate an already-prepared SQE.
	fb, err := req.ResolveFixedBuffer(pc, sqe.BufIndexOrGroup)
	if err != nil {
		return err
	}
	ar, err := fb.SliceRange(hostarch.Addr(sqe.AddrOrSpliceOff), uint64(sqe.Len))
	if err != nil {
		return err
	}
	var ranges []hostarch.AddrRange
	if ar.Length() > 0 {
		ranges = []hostarch.AddrRange{ar}
	}
	req.SetArgs(&fixedRWArgs{
		Ranges:   ranges,
		Addr:     hostarch.Addr(sqe.AddrOrSpliceOff),
		Len:      uint64(sqe.Len),
		BufIndex: sqe.BufIndexOrGroup,
		Offset:   int64(sqe.OffOrAddrOrCmdOp),
		RWFlags:  sqe.OpFlags(),
	})
	return nil
}

func prepIOUringFixedRWV(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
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
	fb, err := req.ResolveFixedBuffer(pc, sqe.BufIndexOrGroup)
	if err != nil {
		return err
	}
	if !fb.ContainsRanges(ranges) {
		return linuxerr.EFAULT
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
	return usermem.IOSequence{
		IO:    fb.IO,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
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
