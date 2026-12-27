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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
)

const validMsgRingFlags = linux.IORING_MSG_RING_CQE_SKIP | linux.IORING_MSG_RING_FLAGS_PASS

// msgRingArgs holds the submit-time fields for IORING_OP_MSG_RING.
//
// +stateify savable
type msgRingArgs struct {
	UserData  uint64
	Cmd       uint32
	Len       uint32
	Flags     uint32
	SrcFD     uint32
	FileIndex uint32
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

// prepIOUringMsgRing follows Linux v6.18 io_uring/msg_ring.c:__io_msg_ring_prep.
// The checks that depend on the command run at issue time, after Linux has
// looked up the target.
func prepIOUringMsgRing(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.BufIndexOrGroup != 0 || sqe.Personality() != 0 || sqe.OpFlags()&^validMsgRingFlags != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&msgRingArgs{
		UserData:  sqe.OffOrAddrOrCmdOp,
		Cmd:       uint32(sqe.AddrOrSpliceOff),
		Len:       sqe.Len,
		Flags:     sqe.OpFlags(),
		SrcFD:     uint32(sqe.Addr3()),
		FileIndex: uint32(sqe.SpliceFDOrFileIndex()),
	})
	return nil
}

func issueIOUringMsgRing(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*msgRingArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	file := req.File()
	if file == nil {
		return iouring.Result{Err: linuxerr.EBADF}
	}
	target, isRing := iouring.FromFile(file)
	if !isRing {
		return iouring.Result{Err: linuxerr.EBADFD}
	}

	switch args.Cmd {
	case linux.IORING_MSG_DATA:
		cqeFlags, err := iouring.MsgDataCQEFlags(args.Flags, args.SrcFD, args.FileIndex)
		if err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Err: iouring.DeliverMsgData(ic.Ctx, target, args.UserData, int32(args.Len), cqeFlags)}
	case linux.IORING_MSG_SEND_FD:
		return sendMsgRingFD(ic, req, target, args)
	default:
		return iouring.Result{Err: linuxerr.EINVAL}
	}
}

// sendMsgRingFD follows Linux v6.18 io_uring/msg_ring.c:io_msg_send_fd, which
// ignores IORING_MSG_RING_FLAGS_PASS.
func sendMsgRingFD(ic *iouring.IssueContext, req *iouring.Request, target *iouring.Ring, args *msgRingArgs) iouring.Result {
	if args.Len != 0 {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	res, postedSourceTag, err := iouring.SendMsgFD(
		ic.Ctx,
		ic.Ring,
		target,
		req,
		ic.Task == nil,
		int32(args.SrcFD),
		args.FileIndex,
		args.UserData,
		args.Flags&linux.IORING_MSG_RING_CQE_SKIP != 0,
	)
	if postedSourceTag {
		ic.WroteToCQ = true
	}
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: res}
}
