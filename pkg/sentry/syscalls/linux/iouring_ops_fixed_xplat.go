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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fixedRWArgs holds submit-time parameters for READ_FIXED, WRITE_FIXED,
// READV_FIXED, and WRITEV_FIXED requests. Iovecs holds the single range of the
// first two, or the unvalidated guest iovecs of the last two.
//
// +stateify savable
type fixedRWArgs struct {
	Iovecs     []hostarch.AddrRange
	IsVectored bool
	Offset     int64
	RWFlags    uint32
}

func (*fixedRWArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_READ_FIXED, iouring.OpDesc{
		Name:                  "READ_FIXED",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapFixedBuffer | iouring.OpCapIOPrio | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringFixedRW,
		Issue:                 issueIOUringFixedRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: fixedReadCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITE_FIXED, iouring.OpDesc{
		Name:           "WRITE_FIXED",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapFixedBuffer | iouring.OpCapIOPrio,
		Prep:           prepIOUringFixedRW,
		Issue:          issueIOUringFixedWrite,
		QuiesceTracked: ioUringFileQuiesceTracked,
	})
	iouring.RegisterOp(linux.IORING_OP_READV_FIXED, iouring.OpDesc{
		Name:                  "READV_FIXED",
		Class:                 iouring.ClassWorker,
		PollMask:              eventMaskRead,
		Caps:                  iouring.OpCapNeedFile | iouring.OpCapFixedBuffer | iouring.OpCapIOPrio | iouring.OpCapCheckpointRestartable,
		Prep:                  prepIOUringFixedRWV,
		Issue:                 issueIOUringFixedRead,
		QuiesceTracked:        ioUringFileQuiesceTracked,
		CheckpointRestartable: fixedReadCheckpointRestartable,
	})
	iouring.RegisterOp(linux.IORING_OP_WRITEV_FIXED, iouring.OpDesc{
		Name:           "WRITEV_FIXED",
		Class:          iouring.ClassWorker,
		PollMask:       eventMaskWrite,
		Caps:           iouring.OpCapNeedFile | iouring.OpCapFixedBuffer | iouring.OpCapIOPrio,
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

// prepIOUringFixedRW validates only the priority. As in Linux v6.18
// io_init_rw_fixed, the buffer and the range fail at issue, so a bad index
// does not stop the submission of later SQEs.
func prepIOUringFixedRW(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	req.SetArgs(&fixedRWArgs{
		Iovecs:  []hostarch.AddrRange{rawAddrRange(sqe.AddrOrSpliceOff, uint64(sqe.Len))},
		Offset:  int64(sqe.OffOrAddrOrCmdOp),
		RWFlags: sqe.OpFlags(),
	})
	return nil
}

// rawAddrRange returns the range of a guest address and length without a
// check. FixedBuffer rejects a range whose end wraps around.
func rawAddrRange(addr, length uint64) hostarch.AddrRange {
	return hostarch.AddrRange{Start: hostarch.Addr(addr), End: hostarch.Addr(addr + length)}
}

func prepIOUringFixedRWV(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if err := validateIOUringRWIOPrio(pc, sqe.IoPrio); err != nil {
		return err
	}
	iovecs, err := copyInFixedIovecs(pc, sqe, req)
	if err != nil {
		return err
	}
	req.SetArgs(&fixedRWArgs{
		Iovecs:     iovecs,
		IsVectored: true,
		Offset:     int64(sqe.OffOrAddrOrCmdOp),
		RWFlags:    sqe.OpFlags(),
	})
	return nil
}

// copyInFixedIovecs copies every struct iovec at submit time to satisfy
// IORING_FEAT_SUBMIT_STABLE. As in Linux v6.18 io_prep_reg_iovec, prep refuses
// only a negative length; the registered buffer bounds the ranges at issue.
func copyInFixedIovecs(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) ([]hostarch.AddrRange, error) {
	const iovecSize = 16
	if sqe.Len > linux.UIO_MAXIOV {
		return nil, linuxerr.EINVAL
	}
	if sqe.Len == 0 {
		return nil, nil
	}
	size := uint64(sqe.Len) * iovecSize
	if err := req.ChargePrepBytes(size); err != nil {
		return nil, err
	}
	raw := make([]byte, size)
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), raw); err != nil {
		return nil, linuxerr.EFAULT
	}
	iovecs := make([]hostarch.AddrRange, 0, sqe.Len)
	for ; len(raw) > 0; raw = raw[iovecSize:] {
		base, length := hostarch.ByteOrder.Uint64(raw), hostarch.ByteOrder.Uint64(raw[8:])
		if int64(length) < 0 {
			return nil, linuxerr.EINVAL
		}
		iovecs = append(iovecs, rawAddrRange(base, length))
	}
	return iovecs, nil
}

// fixedRW is one validated transfer to or from a registered buffer.
type fixedRW struct {
	file      *vfs.FileDescription
	seq       usermem.IOSequence
	offset    int64
	useCurPos bool
	nowait    bool
	flags     uint32
}

// prepareFixedRW validates req in the order of Linux v6.18: the range in the
// registered buffer, the file mode, the RWF flags, and the file offset.
func prepareFixedRW(ic *iouring.IssueContext, req *iouring.Request, isWrite bool) (fixedRW, error) {
	file := req.File()
	if file == nil || file.StatusFlags()&linux.O_PATH != 0 {
		return fixedRW{}, linuxerr.EBADF
	}
	args, ok := req.Args().(*fixedRWArgs)
	if !ok || args == nil {
		return fixedRW{}, linuxerr.EINVAL
	}
	seq, err := fixedIOSequence(ic, req, args)
	if err != nil {
		return fixedRW{}, err
	}
	allowed, denyPositional := file.IsReadable(), file.Options().DenyPRead
	if isWrite {
		allowed, denyPositional = file.IsWritable(), file.Options().DenyPWrite
	}
	if !allowed {
		return fixedRW{}, linuxerr.EBADF
	}
	if args.RWFlags&^(linux.RWF_VALID|rwfNowait) != 0 {
		return fixedRW{}, linuxerr.EOPNOTSUPP
	}
	useCurPos, err := rwUseCurPos(args.Offset, denyPositional)
	if err != nil {
		return fixedRW{}, err
	}
	if err := rwCheckEnd(args.Offset, seq.NumBytes()); err != nil {
		return fixedRW{}, err
	}
	return fixedRW{
		file:      file,
		seq:       seq,
		offset:    args.Offset,
		useCurPos: useCurPos,
		nowait:    args.RWFlags&rwfNowait != 0,
		flags:     args.RWFlags &^ rwfNowait,
	}, nil
}

// fixedIOSequence bounds the ranges of args by the registered buffer that the
// engine pinned on req.
func fixedIOSequence(ic *iouring.IssueContext, req *iouring.Request, args *fixedRWArgs) (usermem.IOSequence, error) {
	fb, err := req.ResolveFixedBuffer(ic.Ctx, req.SQE.BufIndexOrGroup)
	if err != nil {
		return usermem.IOSequence{}, err
	}
	var ranges []hostarch.AddrRange
	if args.IsVectored {
		ranges, err = fb.SliceIovecs(args.Iovecs)
	} else {
		iov := args.Iovecs[0]
		var ar hostarch.AddrRange
		ar, err = fb.SliceRange(iov.Start, uint64(iov.End-iov.Start))
		ranges = []hostarch.AddrRange{ar}
	}
	if err != nil {
		return usermem.IOSequence{}, err
	}
	return usermem.IOSequence{IO: fb.IO, Addrs: hostarch.AddrRangeSeqFromSlice(ranges)}, nil
}

func issueIOUringFixedRead(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	rw, err := prepareFixedRW(ic, req, false)
	if err != nil {
		return iouring.Result{Err: err}
	}
	n, err := readIOUringFile(ic, rw.file, rw.seq, rw.offset, rw.useCurPos, vfs.ReadOptions{Flags: rw.flags})
	return readIOUringResult(n, rw.seq.NumBytes(), err, rw.nowait, !ic.IsRegular)
}

func issueIOUringFixedWrite(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	rw, err := prepareFixedRW(ic, req, true)
	if err != nil {
		return iouring.Result{Err: err}
	}
	write := writeIOUringOnce
	if ic.IsRegular {
		write = writeRegularLoop
	}
	n, err := write(ic.Ctx, rw.file, rw.seq, rw.offset, rw.useCurPos, vfs.WriteOptions{Flags: rw.flags})
	return writeIOUringResult(ic, n, rw.seq.NumBytes(), err, rw.nowait, !ic.IsRegular)
}
