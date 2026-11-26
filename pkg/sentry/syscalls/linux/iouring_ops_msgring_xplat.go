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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
)

const validMsgRingFlags = linux.IORING_MSG_RING_CQE_SKIP | linux.IORING_MSG_RING_FLAGS_PASS

// msgRingArgs holds submit-time validated parameters for IORING_OP_MSG_RING.
//
// +stateify savable
type msgRingArgs struct {
	Cmd      uint64
	UserData uint64
	Len      uint32
	Flags    uint32
	SrcFD    int32
	DstFD    uint32
	CQEFlags uint32
}

func (*msgRingArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_MSG_RING, iouring.OpDesc{
		Name:  "MSG_RING",
		Class: iouring.ClassInline,
		Caps:  iouring.OpCapNeedFile | iouring.OpCapAllowRingFD,
		Prep:  prepIOUringMsgRing,
		Issue: issueIOUringMsgRing,
	})
}

// prepIOUringMsgRing validates SQE fields according to Linux v6.12
// io_uring/msg_ring.c:io_msg_ring_prep.
func prepIOUringMsgRing(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.Personality() != 0 {
		return linuxerr.EINVAL
	}
	flags := sqe.OpFlags()
	if flags&^validMsgRingFlags != 0 {
		return linuxerr.EINVAL
	}

	cmd := sqe.AddrOrSpliceOff
	dstFD := uint32(sqe.SpliceFDOrFileIndex())
	rawSrcFD := sqe.Addr3()

	switch cmd {
	case linux.IORING_MSG_DATA:
		// Linux io_uring/msg_ring.c:io_msg_ring_data rejects CQE_SKIP,
		// nonzero src_fd, and nonzero file_index unless FLAGS_PASS is set.
		if flags&linux.IORING_MSG_RING_CQE_SKIP != 0 || rawSrcFD != 0 {
			return linuxerr.EINVAL
		}
		var cqeFlags uint32
		if flags&linux.IORING_MSG_RING_FLAGS_PASS != 0 {
			cqeFlags = dstFD
		} else if dstFD != 0 {
			return linuxerr.EINVAL
		}
		req.SetArgs(&msgRingArgs{
			Cmd:      cmd,
			UserData: sqe.OffOrAddrOrCmdOp,
			Len:      sqe.Len,
			Flags:    flags,
			CQEFlags: cqeFlags,
		})
		return nil

	case linux.IORING_MSG_SEND_FD:
		// Linux io_uring/msg_ring.c:io_msg_send_fd carries dst_fd in
		// sqe->file_index (1-based or IORING_FILE_INDEX_ALLOC) and src_fd in
		// sqe->addr3; len and FLAGS_PASS are invalid.
		if sqe.Len != 0 || flags&linux.IORING_MSG_RING_FLAGS_PASS != 0 {
			return linuxerr.EINVAL
		}
		if dstFD == 0 {
			return linuxerr.EINVAL
		}
		if rawSrcFD > math.MaxInt32 {
			return linuxerr.EINVAL
		}
		req.SetArgs(&msgRingArgs{
			Cmd:      cmd,
			UserData: sqe.OffOrAddrOrCmdOp,
			Flags:    flags,
			SrcFD:    int32(rawSrcFD),
			DstFD:    dstFD,
		})
		return nil

	default:
		return linuxerr.EINVAL
	}
}

func issueIOUringMsgRing(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*msgRingArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	targetFile := req.File()
	if targetFile == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	// Linux io_uring/msg_ring.c:io_msg_ring returns -EBADFD when sqe->fd is not
	// an io_uring file description.
	target, isRing := iouring.FromFile(targetFile)
	if !isRing {
		return iouring.Result{Err: linuxerr.EBADFD}
	}

	switch args.Cmd {
	case linux.IORING_MSG_DATA:
		if err := iouring.DeliverMsgData(ic.Ctx, target, args.UserData, int32(args.Len), args.CQEFlags); err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: 0}

	case linux.IORING_MSG_SEND_FD:
		skipTargetCQE := args.Flags&linux.IORING_MSG_RING_CQE_SKIP != 0
		res, postedSourceTag, err := iouring.SendMsgFD(
			ic.Ctx,
			ic.Ring,
			target,
			req,
			ic.Task == nil,
			args.SrcFD,
			args.DstFD,
			args.UserData,
			skipTargetCQE,
		)
		if postedSourceTag {
			ic.WroteToCQ = true
		}
		if err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: res}

	default:
		return iouring.Result{Err: linuxerr.EINVAL}
	}
}
