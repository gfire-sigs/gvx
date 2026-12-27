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
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/control"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// ioUringSendUnsupportedFlags lists the msg_flags that change what a
	// Linux send does and that no gvx socket implements. Linux ignores every
	// other bit that a socket does not use, and so do these opcodes.
	ioUringSendUnsupportedFlags = linux.MSG_OOB | linux.MSG_PROBE | linux.MSG_FASTOPEN

	// SEND and SENDMSG refuse IORING_RECVSEND_FIXED_BUF, as Linux v6.18
	// SENDMSG_FLAGS does.
	ioUringSendAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST

	ioUringSendZCAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
		linux.IORING_RECVSEND_FIXED_BUF |
		linux.IORING_SEND_ZC_REPORT_USAGE

	// SENDMSG_ZC refuses IORING_RECVSEND_FIXED_BUF, as Linux did before
	// v6.15.
	ioUringSendMsgZCAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
		linux.IORING_SEND_ZC_REPORT_USAGE
)

// sendArgs holds submit-time copied ranges and options for SEND, SEND_ZC,
// SENDMSG, and SENDMSG_ZC. Prep does not copy ancillary control data, so a
// parked request never pins a multi-megabyte host buffer. Each attempt
// copies ControlLen bytes from ControlAddr until data has been sent.
//
// +stateify savable
type sendArgs struct {
	Ranges      []hostarch.AddrRange
	To          []byte
	ControlAddr hostarch.Addr
	ControlLen  uint64
	MsgFlags    int32
	Requested   int64
	Done        int64
	ZeroCopy    bool
	// FixedBuf marks a send from registered buffer BufIndex. The first
	// attempt resolves FixedAddr and FixedLen into Ranges and sets Imported.
	FixedBuf    bool
	Imported    bool
	BufIndex    uint16
	FixedAddr   hostarch.Addr
	FixedLen    uint32
	ReportUsage bool
	PollFirst   bool
	Polled      bool
}

func (*sendArgs) Release(context.Context) {}

func (a *sendArgs) dontWait() bool { return a.MsgFlags&linux.MSG_DONTWAIT != 0 }
func (a *sendArgs) waitAll() bool  { return a.MsgFlags&linux.MSG_WAITALL != 0 }

// short reports a transfer below the requested length under MSG_WAITALL.
// Linux sets min_ret only for that flag, so no other short send breaks a
// link.
func (a *sendArgs) short() bool { return a.waitAll() && a.Done < a.Requested }

// newSendArgs validates the fields that SEND, SENDMSG, and their zero-copy
// variants share.
func newSendArgs(sqe *linux.IOUringSqe, req *iouring.Request, zeroCopy bool, allowedIOPrio uint16) (*sendArgs, error) {
	if zeroCopy {
		if sqe.Addr3() != 0 || req.SQEPad2() != 0 {
			return nil, linuxerr.EINVAL
		}
		if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
			return nil, linuxerr.EINVAL
		}
	}
	if sqe.IoPrio&^allowedIOPrio != 0 {
		return nil, linuxerr.EINVAL
	}
	return &sendArgs{
		MsgFlags:    int32(sqe.OpFlags()),
		ZeroCopy:    zeroCopy,
		ReportUsage: zeroCopy && sqe.IoPrio&linux.IORING_SEND_ZC_REPORT_USAGE != 0,
		PollFirst:   sqe.IoPrio&linux.IORING_RECVSEND_POLL_FIRST != 0,
	}, nil
}

// prepIOUringSendCommon mirrors Linux v6.18 io_send_setup: it copies the
// destination address before it tests the data range. A zero addr_len with
// an address counts as no destination, as in sendto(2) of gVisor.
func prepIOUringSendCommon(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request, args *sendArgs) error {
	// sqe.__pad3[0] follows the 16-bit addr_len.
	if uint32(sqe.SpliceFDOrFileIndex())>>16 != 0 {
		return linuxerr.EINVAL
	}
	if sqe.OffOrAddrOrCmdOp != 0 {
		to, err := copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp), int32(sqe.AddrLen()))
		if err != nil {
			return err
		}
		args.To = to
	}
	if sqe.IoPrio&linux.IORING_RECVSEND_FIXED_BUF != 0 {
		args.FixedBuf = true
		args.BufIndex = sqe.BufIndexOrGroup
		args.FixedAddr = hostarch.Addr(sqe.AddrOrSpliceOff)
		args.FixedLen = sqe.Len
		req.SetArgs(args)
		return nil
	}
	ranges, err := netUserRange(pc, hostarch.Addr(sqe.AddrOrSpliceOff), sqe.Len)
	if err != nil {
		return err
	}
	args.Ranges = ranges
	args.Requested = totalRangeBytes(ranges)
	req.SetArgs(args)
	return nil
}

func prepIOUringSend(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := newSendArgs(sqe, req, false, ioUringSendAllowedIOPrio)
	if err != nil {
		return err
	}
	return prepIOUringSendCommon(pc, sqe, req, args)
}

func prepIOUringSendZC(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := newSendArgs(sqe, req, true, ioUringSendZCAllowedIOPrio)
	if err != nil {
		return err
	}
	return prepIOUringSendCommon(pc, sqe, req, args)
}

// prepIOUringSendMsgCommon mirrors Linux v6.18 io_sendmsg_setup. It leaves
// sqe.len unvalidated, because liburing io_uring_prep_sendmsg sets it to 1.
func prepIOUringSendMsgCommon(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request, args *sendArgs) error {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	msg, err := copyInMsghdr(pc, hostarch.Addr(sqe.AddrOrSpliceOff))
	if err != nil {
		return err
	}
	if msg.Name != 0 {
		// Linux __copy_msghdr truncates a longer address.
		nameLen := int32(min(msg.NameLen, maxIOUringSockAddrLen))
		args.To, err = copyInSockAddrPrep(pc, req, hostarch.Addr(msg.Name), nameLen)
		if err != nil {
			return err
		}
	}
	args.Ranges, err = copyInMsgIovecs(pc, req, &msg)
	if err != nil {
		return err
	}
	args.Requested = totalRangeBytes(args.Ranges)
	args.ControlAddr = hostarch.Addr(msg.Control)
	args.ControlLen = msg.ControlLen
	req.SetArgs(args)
	return nil
}

func prepIOUringSendMsg(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := newSendArgs(sqe, req, false, ioUringSendAllowedIOPrio)
	if err != nil {
		return err
	}
	return prepIOUringSendMsgCommon(pc, sqe, req, args)
}

func prepIOUringSendMsgZC(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := newSendArgs(sqe, req, true, ioUringSendMsgZCAllowedIOPrio)
	if err != nil {
		return err
	}
	return prepIOUringSendMsgCommon(pc, sqe, req, args)
}

// finishSendResult returns the result of a send that transferred args.Done
// bytes.
func finishSendResult(req *iouring.Request, args *sendArgs, shortIO bool) iouring.Result {
	if !args.ZeroCopy {
		return iouring.Result{Res: int32(args.Done), ShortIO: shortIO}
	}
	return iouring.Result{
		Res:       sendZCNotifRes(args),
		Flags:     linux.IORING_CQE_F_NOTIF,
		ShortIO:   shortIO,
		HasAuxCQE: true,
		AuxCQE:    iouring.MoreCQE(req, int32(args.Done), nil),
	}
}

// sendZCNotifRes returns the result of the F_NOTIF CQE. No gvx send uses
// zero copy, so IORING_SEND_ZC_REPORT_USAGE reports
// IORING_NOTIF_USAGE_ZC_COPIED (Linux io_notif_tw_complete).
func sendZCNotifRes(args *sendArgs) int32 {
	if !args.ReportUsage {
		return 0
	}
	usageBit := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
	return int32(usageBit)
}

// finishSendError returns the result of a send that failed with err before
// it transferred data. As Linux io_sendrecv_fail and io_send_zc_cleanup do, a
// zero-copy request posts the error with IORING_CQE_F_MORE and then an
// IORING_CQE_F_NOTIF CQE.
func finishSendError(req *iouring.Request, args *sendArgs, err error) iouring.Result {
	if !args.ZeroCopy {
		return iouring.Result{Err: err}
	}
	return iouring.Result{
		Res:       sendZCNotifRes(args),
		Flags:     linux.IORING_CQE_F_NOTIF,
		LinkFail:  true,
		HasAuxCQE: true,
		AuxCQE:    iouring.MoreCQE(req, 0, err),
	}
}

func failIOUringSendZC(_ *iouring.IssueContext, req *iouring.Request, err error) (iouring.Result, bool) {
	args, ok := req.Args().(*sendArgs)
	if !ok || args == nil || !args.ZeroCopy {
		return iouring.Result{}, false
	}
	return finishSendError(req, args, err), true
}

// cancelIOUringSend reports the bytes that a MSG_WAITALL send transferred
// before its cancellation, as Linux io_sendrecv_fail does.
func cancelIOUringSend(_ context.Context, req *iouring.Request, _ bool) (iouring.Result, bool) {
	args, ok := req.Args().(*sendArgs)
	switch {
	case !ok || args == nil:
		return iouring.Result{}, false
	case args.Done > 0:
		return finishSendResult(req, args, true), true
	case args.ZeroCopy:
		return finishSendError(req, args, linuxerr.ECANCELED), true
	default:
		return iouring.Result{}, false
	}
}

func issueIOUringSend(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*sendArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if ic.Task == nil {
		return finishSendError(req, args, linuxerr.EINVAL)
	}
	s, err := sendSocket(ic, req, args)
	if err == linuxerr.ErrWouldBlock {
		// POLL_FIRST defers this attempt.
		return iouring.Result{Err: err}
	}
	if err != nil {
		return finishSendError(req, args, err)
	}
	uio, err := sendDataIO(ic, req, args)
	if err != nil {
		return finishSendError(req, args, err)
	}
	cms, err := sendControlMessages(ic, req, s, args)
	if err != nil {
		return finishSendError(req, args, err)
	}
	// Release any control message rights that SendMsg did not transfer.
	// AF_UNIX sockets clear RightsFiles via TransferRights when queuing
	// them, so unconditional Release is a no-op once transferred and
	// prevents reference leaks on sockets (such as AF_NETLINK) that ignore
	// cms.
	defer cms.Release(ic.Ctx)
	src := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	flags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT
	n, se := s.SendMsg(ic.Task, src, args.To, flags, false, ktime.Time{}, cms)
	if se != nil {
		err = se.ToError()
	}
	return sendOutcome(req, s, args, n, err)
}

// sendSocket returns the socket of req once the request may attempt a send.
// The order of the tests is that of Linux io_send_zc: zero-copy support comes
// before POLL_FIRST.
func sendSocket(ic *iouring.IssueContext, req *iouring.Request, args *sendArgs) (socket.Socket, error) {
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return nil, err
	}
	if args.ZeroCopy && !socketSupportsZeroCopy(s) {
		return nil, linuxerr.EOPNOTSUPP
	}
	if args.PollFirst {
		if err := pollFirstResult(ic.Ctx, req, &args.Polled, args.dontWait(), false); err != nil {
			return nil, err
		}
	}
	if args.MsgFlags&ioUringSendUnsupportedFlags != 0 {
		return nil, linuxerr.EOPNOTSUPP
	}
	return s, nil
}

// sendDataIO returns the memory that args.Ranges address. The first attempt
// of a fixed-buffer send resolves the registered buffer, as Linux v6.18
// io_send_zc_import does; the request keeps that buffer until it completes.
func sendDataIO(ic *iouring.IssueContext, req *iouring.Request, args *sendArgs) (usermem.IO, error) {
	if !args.FixedBuf {
		return req.ActiveMM()
	}
	fb, err := req.ResolveFixedBuffer(ic.Ctx, args.BufIndex)
	if err != nil {
		return nil, err
	}
	if !args.Imported {
		ar, err := fb.SliceRange(args.FixedAddr, uint64(min(args.FixedLen, maxIOUringRWCount)))
		if err != nil {
			return nil, err
		}
		if ar.Length() > 0 {
			args.Ranges = []hostarch.AddrRange{ar}
		}
		args.Requested = int64(ar.Length())
		args.Imported = true
	}
	return fb.IO, nil
}

// sendControlMessages copies and parses the control data of the first
// attempt that sends bytes. Later attempts carry only the credentials of the
// task.
func sendControlMessages(ic *iouring.IssueContext, req *iouring.Request, s socket.Socket, args *sendArgs) (socket.ControlMessages, error) {
	if args.ControlLen == 0 {
		return socket.ControlMessages{Unix: control.New(ic.Task, s)}, nil
	}
	if err := checkTaskFDTable(ic, req); err != nil {
		return socket.ControlMessages{}, err
	}
	if args.ControlLen > maxControlLen {
		return socket.ControlMessages{}, linuxerr.ENOBUFS
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return socket.ControlMessages{}, err
	}
	if args.ControlAddr == 0 {
		return socket.ControlMessages{}, linuxerr.EFAULT
	}
	data := make([]byte, args.ControlLen)
	if _, err := uio.CopyIn(ic.Ctx, args.ControlAddr, data, usermem.IOOpts{}); err != nil {
		return socket.ControlMessages{}, linuxerr.EFAULT
	}
	return control.Parse(ic.Task, s, data, ic.Task.Arch().Width())
}

// sendOutcome maps one attempt that sent n bytes and ended with err to a
// result. MSG_WAITALL waits for the rest of a partial send on a stream or
// seqpacket socket.
func sendOutcome(req *iouring.Request, s socket.Socket, args *sendArgs, n int, err error) iouring.Result {
	wouldBlock := linuxerr.Equals(linuxerr.ErrWouldBlock, err)
	if n > 0 {
		args.Done += int64(n)
		args.Ranges = dropAddrRanges(args.Ranges, int64(n))
		args.ControlLen = 0
		if args.short() && !args.dontWait() && netRetriesPartial(s) && (err == nil || wouldBlock) {
			if err == nil {
				// The socket accepted bytes without reporting EWOULDBLOCK, so
				// it may still be writable and emit no new readiness event.
				// Mark retry pending so rearmPoll re-enqueues immediately.
				req.MarkRetryPending()
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		return finishSendResult(req, args, args.short())
	}
	if wouldBlock && !args.dontWait() {
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	if err == nil || args.Done > 0 {
		return finishSendResult(req, args, args.short())
	}
	if wouldBlock {
		err = linuxerr.EAGAIN
	}
	return finishSendError(req, args, err)
}
