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
	"z.gfire.dev/gvx/pkg/bits"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/control"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// passcreder matches socket implementations that expose SO_PASSCRED without
// importing pkg/sentry/socket/unix/transport from a Tier 2 sibling file.
type passcreder interface {
	Passcred() bool
}

// recvMsgArgs holds submit-time copied msghdr metadata and the receive state
// of IORING_OP_RECVMSG. For a multishot request, NameLen and ControlLen are
// the sizes that the header of each buffer reserves.
//
// +stateify savable
type recvMsgArgs struct {
	Recv        recvArgs
	MsgAddr     hostarch.Addr
	NameAddr    hostarch.Addr
	NameLen     uint32
	ControlAddr hostarch.Addr
	ControlLen  uint64
}

func (*recvMsgArgs) Release(context.Context) {}

// recvMsgMeta holds what one receive returns besides the payload.
type recvMsgMeta struct {
	sender    linux.SockAddr
	senderLen uint32
	control   []byte
	flags     int
}

// name returns the sender address, truncated to limit bytes.
func (m *recvMsgMeta) name(limit uint32) []byte {
	encoded := marshalSockAddrBytes(m.sender)
	return encoded[:min(limit, m.senderLen, uint32(len(encoded)))]
}

// controlCap returns the control buffer size of a single-shot receive,
// capped at maxControlLen so signed-int conversions and host socket
// allocations stay bounded. As Linux put_cmsg does, a NULL msg_control takes
// no control data.
func (a *recvMsgArgs) controlCap() uint64 {
	if a.ControlAddr == 0 {
		return 0
	}
	return min(a.ControlLen, maxControlLen)
}

// prepIOUringRecvMsg mirrors Linux v6.18 io_recvmsg_prep. It leaves sqe.len
// unvalidated, because liburing io_uring_prep_recvmsg sets it to 1.
func prepIOUringRecvMsg(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	recv, err := newRecvArgs(sqe)
	if err != nil {
		return err
	}
	msg, err := copyInMsghdr(pc, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	switch {
	case !recv.BufferSelect:
		recv.Ranges, err = copyInMsgIovecs(pc, req, &msg)
		recv.Requested = totalRangeBytes(recv.Ranges)
	default:
		recv.MaxLen, err = selectedMsgLen(pc, &msg)
	}
	if err != nil {
		return err
	}
	if recv.Multishot {
		if err := checkMultishotHeader(&msg); err != nil {
			return err
		}
	}
	req.SetArgs(&recvMsgArgs{
		Recv:        recv,
		MsgAddr:     hostarch.Addr(sqe.AddrOrSpliceOff),
		NameAddr:    hostarch.Addr(msg.Name),
		NameLen:     msg.NameLen,
		ControlAddr: hostarch.Addr(msg.Control),
		ControlLen:  msg.ControlLen,
	})
	return nil
}

// selectedMsgLen returns the length limit that the msghdr of an
// IOSQE_BUFFER_SELECT request gives, or 0 without an iovec. Linux
// io_msg_copy_hdr stores iov_len in a 32-bit field and ignores iov_base.
func selectedMsgLen(pc iouring.PrepContext, msg *MessageHeader64) (uint32, error) {
	switch {
	case msg.IovLen == 0:
		return 0, nil
	case msg.IovLen > linux.UIO_MAXIOV:
		return 0, linuxerr.EMSGSIZE
	case msg.IovLen > 1:
		return 0, linuxerr.EINVAL
	}
	var rawIov [16]byte
	if _, err := pc.CopyInBytes(hostarch.Addr(msg.Iov), rawIov[:]); err != nil {
		return 0, linuxerr.EFAULT
	}
	return uint32(hostarch.ByteOrder.Uint64(rawIov[8:16])), nil
}

// checkMultishotHeader returns EOVERFLOW when the space that msg reserves in
// front of each payload does not fit an int, as Linux io_recvmsg_mshot_prep
// does.
func checkMultishotHeader(msg *MessageHeader64) error {
	hdr := uint64((*linux.IOUringRecvmsgOut)(nil).SizeBytes())
	if msg.NameLen > math.MaxInt32 || msg.ControlLen > math.MaxInt32 ||
		hdr+uint64(msg.NameLen)+msg.ControlLen > math.MaxInt32 {
		return linuxerr.EOVERFLOW
	}
	return nil
}

func cancelIOUringRecvMsg(_ context.Context, req *iouring.Request, _ bool) (iouring.Result, bool) {
	args, ok := req.Args().(*recvMsgArgs)
	if !ok || args == nil || args.Recv.Done <= 0 {
		return iouring.Result{}, false
	}
	return args.Recv.partial(), true
}

func issueIOUringRecvMsg(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*recvMsgArgs)
	if ic.Task == nil || !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux io_recvmsg resolves the socket before it tests
	// IORING_RECVSEND_POLL_FIRST.
	file, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if err := args.Recv.pollFirst(ic, req); err != nil {
		return iouring.Result{Err: err}
	}
	if args.ControlLen > 0 {
		if err := checkTaskFDTable(ic, req); err != nil {
			return iouring.Result{Err: err}
		}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}
	if args.Recv.Multishot {
		return runNetMultishot(ic, req, args.Recv.nowait(req), func() (iouring.Result, netStep) {
			return recvMsgIOUringMultishotOnce(ic, req, file, s, uio)
		})
	}
	return recvMsgIOUringOnce(ic, req, file, s, uio)
}

// recvMsgIOUringOnce runs one attempt of a single-shot RECVMSG. As Linux
// ____sys_recvmsg does, every attempt that receives a message writes the
// msghdr back, also one that MSG_WAITALL continues.
func recvMsgIOUringOnce(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, uio usermem.IO) iouring.Result {
	args := req.Args().(*recvMsgArgs)
	recv := &args.Recv
	if err := recv.selectBuffer(ic, req); err != nil {
		return iouring.Result{Err: err}
	}
	dst := usermem.IOSequence{IO: uio, Addrs: hostarch.AddrRangeSeqFromSlice(recv.Ranges)}
	got, err := recv.attempt(ic.Task, file, s, dst, args.NameAddr != 0, args.controlCap())
	defer got.control.Release(ic.Task)
	if err != nil {
		return recv.failed(ic, req, err)
	}
	meta := recvMsgMeta{sender: got.sender, senderLen: got.senderLen}
	meta.control, meta.flags = packRecvControlMessages(ic.Task, s, &got.control, recv.MsgFlags, args.controlCap(), got.flags)
	if err := writeBackRecvMsgHeader(ic.Ctx, uio, args, &meta); err != nil {
		return recv.failed(ic, req, err)
	}
	// Linux does not continue or fail a partial receive when the msghdr has
	// room for control data, so rights never join separate segments.
	waitAll := recv.waitAll() && args.ControlLen == 0
	truncated := recv.waitAll() && meta.flags&(linux.MSG_TRUNC|linux.MSG_CTRUNC) != 0
	nonempty, _ := recv.queueState(ic.Task, file, s)
	if got.n == 0 {
		short := waitAll && recv.Done < recv.Requested
		recv.unselect(ic, req)
		return iouring.Result{Res: int32(recv.Done), Flags: recv.SelectedBufFlags | nonempty, ShortIO: short || truncated}
	}
	recv.received(ic, req, got.n)
	if waitAll && recv.waitsForMore(s) {
		return recv.waitForRest(req)
	}
	return iouring.Result{
		Res:     int32(recv.Done),
		Flags:   recv.SelectedBufFlags | nonempty,
		ShortIO: (waitAll && recv.Done < recv.Requested) || truncated,
	}
}

// writeBackRecvMsgHeader writes the results of one receive to the msghdr of
// the guest. Linux tests the sender address against the msg_name pointer, not
// against msg_namelen.
func writeBackRecvMsgHeader(ctx context.Context, uio usermem.IO, args *recvMsgArgs, meta *recvMsgMeta) error {
	if args.NameAddr != 0 {
		if err := writeRecvMsgNameIO(ctx, uio, args, meta); err != nil {
			return err
		}
	}
	if len(meta.control) > 0 {
		if _, err := uio.CopyOut(ctx, args.ControlAddr, meta.control, usermem.IOOpts{}); err != nil {
			return linuxerr.EFAULT
		}
	}
	// msg_flags follows msg_controllen.
	var tail [flagsOffset - controlLenOffset + sizeOfInt32]byte
	hostarch.ByteOrder.PutUint64(tail[:], uint64(len(meta.control)))
	hostarch.ByteOrder.PutUint32(tail[flagsOffset-controlLenOffset:], uint32(int32(meta.flags)))
	if _, err := uio.CopyOut(ctx, args.MsgAddr+controlLenOffset, tail[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// writeRecvMsgNameIO writes the sender address and its length through the
// captured MemoryManager.
func writeRecvMsgNameIO(ctx context.Context, uio usermem.IO, args *recvMsgArgs, meta *recvMsgMeta) error {
	var lenBuf [4]byte
	hostarch.ByteOrder.PutUint32(lenBuf[:], meta.senderLen)
	if _, err := uio.CopyOut(ctx, args.MsgAddr+nameLenOffset, lenBuf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	encoded := meta.name(args.NameLen)
	if len(encoded) == 0 {
		return nil
	}
	if _, err := uio.CopyOut(ctx, args.NameAddr, encoded, usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// packRecvControlMessages encodes cms into at most controlCap bytes and
// returns the updated message flags.
func packRecvControlMessages(t *kernel.Task, s socket.Socket, cms *socket.ControlMessages, flags int32, controlCap uint64, mflags int) ([]byte, int) {
	if controlCap == 0 {
		if !cms.Unix.Empty() {
			mflags |= linux.MSG_CTRUNC
		}
		return nil, mflags
	}
	width := t.Arch().Width()
	needed := uint64(control.CmsgsSpace(t, *cms))
	cr, ok := s.(passcreder)
	passcred := ok && cr.Passcred()
	if passcred {
		needed += uint64(linux.SizeOfControlMessageHeader + bits.AlignUp(linux.SizeOfControlMessageCredentials, width))
	}
	var rights control.SCMRights
	if cms.Unix.Rights != nil {
		var trunc bool
		rights, trunc = getSCMRights(t, cms.Unix.Rights)
		cms.Unix.Rights = rights
		if trunc {
			mflags |= linux.MSG_CTRUNC
		}
		if rf, ok := rights.(*control.RightsFiles); ok {
			needed += uint64(linux.SizeOfControlMessageHeader + bits.AlignUp(max(len(*rf), 1)*linux.SizeOfControlMessageRight, width))
		} else {
			needed = min(controlCap, maxControlLen)
		}
	}
	if needed == 0 {
		return nil, mflags
	}
	controlData := make([]byte, 0, min(controlCap, needed, maxControlLen))
	controlData = control.PackControlMessages(t, *cms, controlData)
	if passcred {
		creds, _ := cms.Unix.Credentials.(control.SCMCredentials)
		controlData, mflags = control.PackCredentials(t, creds, controlData, mflags)
	}
	if rights != nil {
		controlData, mflags = control.PackRights(t, rights, flags&linux.MSG_CMSG_CLOEXEC != 0, controlData, mflags)
	}
	return controlData, mflags
}

// recvMsgIOUringMultishotOnce receives one message into one provided buffer:
// struct io_uring_recvmsg_out, NameLen bytes of address, ControlLen bytes of
// control data, and the payload. A message without payload, such as EOF, ends
// the request with a header like any other message, as in Linux.
func recvMsgIOUringMultishotOnce(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, uio usermem.IO) (iouring.Result, netStep) {
	args := req.Args().(*recvMsgArgs)
	recv := &args.Recv
	ar, err := ic.Ring.SelectBuffer(ic, req, recv.selectLen())
	if err != nil {
		return iouring.Result{Err: err}, netStepFinal
	}
	hdrSize := uint64((*linux.IOUringRecvmsgOut)(nil).SizeBytes())
	metaLen := hdrSize + uint64(args.NameLen) + args.ControlLen
	if uint64(ar.Length()) < metaLen {
		ic.Ring.RecycleBuffer(req)
		return iouring.Result{Err: linuxerr.EFAULT}, netStepFinal
	}
	payload := hostarch.AddrRange{Start: ar.Start + hostarch.Addr(metaLen), End: ar.End}
	dst := usermem.IOSequence{IO: uio, Addrs: hostarch.AddrRangeSeqOf(payload)}
	controlCap := min(args.ControlLen, maxControlLen)
	got, err := recv.attempt(ic.Task, file, s, dst, args.NameLen != 0, controlCap)
	defer got.control.Release(ic.Task)
	if err != nil {
		return recv.failed(ic, req, err), netStepFinal
	}
	meta := recvMsgMeta{sender: got.sender, senderLen: got.senderLen}
	meta.control, meta.flags = packRecvControlMessages(ic.Task, s, &got.control, recv.MsgFlags, controlCap, got.flags)
	if err := writeMultishotHeader(ic.Ctx, uio, ar.Start, args.NameLen, uint32(got.n), &meta); err != nil {
		ic.Ring.RecycleBuffer(req)
		return iouring.Result{Err: err}, netStepFinal
	}
	// Linux clears the iov_len limit after the first message.
	recv.MaxLen = 0
	nonempty, next := recv.queueState(ic.Task, file, s)
	if got.n == 0 {
		next = netStepFinal
	}
	return iouring.Result{
		Res:   int32(metaLen + min(uint64(got.n), uint64(payload.Length()))),
		Flags: ic.Ring.CommitBuffer(req) | nonempty,
	}, next
}

// writeMultishotHeader writes struct io_uring_recvmsg_out for a payload of
// payloadLen bytes, at most nameLen bytes of the sender address, and the
// control data at the start of a provided buffer.
func writeMultishotHeader(ctx context.Context, uio usermem.IO, start hostarch.Addr, nameLen, payloadLen uint32, meta *recvMsgMeta) error {
	out := linux.IOUringRecvmsgOut{
		Namelen:    meta.senderLen,
		Controllen: uint32(len(meta.control)),
		Payloadlen: payloadLen,
		Flags:      uint32(meta.flags),
	}
	name := meta.name(nameLen)
	head := make([]byte, out.SizeBytes(), out.SizeBytes()+len(name))
	out.MarshalBytes(head)
	if _, err := uio.CopyOut(ctx, start, append(head, name...), usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	if len(meta.control) == 0 {
		return nil
	}
	controlAddr := start + hostarch.Addr(out.SizeBytes()) + hostarch.Addr(nameLen)
	if _, err := uio.CopyOut(ctx, controlAddr, meta.control, usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}
