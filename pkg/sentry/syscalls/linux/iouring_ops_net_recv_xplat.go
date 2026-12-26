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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const ioUringRecvAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
	linux.IORING_RECV_MULTISHOT

// recvArgs holds the submit-time options and the progress of RECV and
// RECVMSG.
//
// +stateify savable
type recvArgs struct {
	Ranges           []hostarch.AddrRange
	MsgFlags         int32
	Requested        int64
	Done             int64
	BufferSelect     bool
	Multishot        bool
	MaxLen           uint32
	SelectedBufFlags uint32
	BufCommitted     bool
	PollFirst        bool
	Polled           bool
}

func (*recvArgs) Release(context.Context) {}

func (a *recvArgs) dontWait() bool { return a.MsgFlags&linux.MSG_DONTWAIT != 0 }
func (a *recvArgs) waitAll() bool  { return a.MsgFlags&linux.MSG_WAITALL != 0 }

// nowait reports whether req ends with EAGAIN when it would wait. Linux
// io_queue_async makes that result final for MSG_DONTWAIT (REQ_F_NOWAIT).
// io_wq_submit_work arms an IOSQE_ASYNC multishot request before its first
// issue, and io_poll_check_events then keeps the request armed after EAGAIN.
// O_NONBLOCK on the socket does not set REQ_F_NOWAIT.
func (a *recvArgs) nowait(req *iouring.Request) bool {
	return a.dontWait() && (!a.Multishot || !req.PollArmed())
}

// socketFlags returns the flags of one nonblocking attempt.
func (a *recvArgs) socketFlags() int {
	return int(a.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT
}

// pollFirst applies IORING_RECVSEND_POLL_FIRST to the current attempt.
func (a *recvArgs) pollFirst(ic *iouring.IssueContext, req *iouring.Request) error {
	if !a.PollFirst {
		return nil
	}
	return pollFirstResult(ic.Ctx, req, &a.Polled, a.dontWait(), a.Multishot)
}

// selectLen returns the length limit for a provided buffer. A MaxLen of 0
// selects the whole buffer.
func (a *recvArgs) selectLen() int {
	if a.MaxLen == 0 {
		return maxIOUringRWCount
	}
	return int(min(a.MaxLen, maxIOUringRWCount))
}

// selectBuffer selects a provided buffer for this attempt. As Linux io_recv
// does, it runs before the attempt, so an exhausted group fails the request
// with ENOBUFS even while the socket has no data. An attempt that takes no
// data returns the buffer (unselect), so a waiting request holds none.
func (a *recvArgs) selectBuffer(ic *iouring.IssueContext, req *iouring.Request) error {
	if !a.BufferSelect || a.BufCommitted {
		return nil
	}
	ar, err := ic.Ring.SelectBuffer(ic, req, a.selectLen())
	if err != nil {
		return err
	}
	a.Ranges = []hostarch.AddrRange{ar}
	a.Requested = int64(ar.Length())
	return nil
}

// unselect returns an unused provided buffer to its group.
func (a *recvArgs) unselect(ic *iouring.IssueContext, req *iouring.Request) {
	if a.BufferSelect && !a.BufCommitted {
		ic.Ring.RecycleBuffer(req)
		a.Ranges = nil
		a.Requested = 0
	}
}

// received records n received bytes and consumes the provided buffer.
func (a *recvArgs) received(ic *iouring.IssueContext, req *iouring.Request, n int) {
	if a.BufferSelect && !a.BufCommitted {
		a.SelectedBufFlags = ic.Ring.CommitBuffer(req)
		a.BufCommitted = true
	}
	a.Done += int64(n)
	a.Ranges = dropAddrRanges(a.Ranges, int64(n))
}

// partial returns the result of a request that ends with a.Done bytes, below
// the requested length.
func (a *recvArgs) partial() iouring.Result {
	return iouring.Result{Res: int32(a.Done), Flags: a.SelectedBufFlags, ShortIO: true}
}

// failed maps the error of one attempt. A request that already received data
// reports that data, as Linux does through sr->done_io.
func (a *recvArgs) failed(ic *iouring.IssueContext, req *iouring.Request, err error) iouring.Result {
	a.unselect(ic, req)
	wouldBlock := linuxerr.Equals(linuxerr.ErrWouldBlock, err)
	switch {
	case wouldBlock && !a.nowait(req):
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	case a.Done > 0:
		return a.partial()
	case wouldBlock:
		return iouring.Result{Err: linuxerr.EAGAIN}
	default:
		return iouring.Result{Err: err}
	}
}

// waitsForMore reports whether MSG_WAITALL continues after a partial receive
// on s. Linux repeats even a MSG_PEEK receive, which reads the same data
// again; gvx ends that request with the partial result.
func (a *recvArgs) waitsForMore(s socket.Socket) bool {
	return a.waitAll() && !a.dontWait() && a.MsgFlags&linux.MSG_PEEK == 0 &&
		a.Done < a.Requested && netRetriesPartial(s)
}

// waitForRest returns the result of a partial receive that MSG_WAITALL
// continues. The socket can hold another packet for which no readiness event
// follows. Linux tests readiness again when it arms poll after each part;
// MarkRetryPending has the same effect. Each extra attempt follows received
// data, so an empty socket ends them.
func (a *recvArgs) waitForRest(req *iouring.Request) iouring.Result {
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// recvAttempt holds the results of one receive.
type recvAttempt struct {
	n         int
	flags     int
	sender    linux.SockAddr
	senderLen uint32
	control   socket.ControlMessages
}

// attempt receives once from s without waiting. The end of a stream returns 0
// bytes and no error: netstack reports it as syserr.ErrClosedForReceive, which
// has no errno.
func (a *recvArgs) attempt(t *kernel.Task, file *vfs.FileDescription, s socket.Socket, dst usermem.IOSequence, wantSender bool, controlLen uint64) (recvAttempt, error) {
	if err := a.checkOOB(s); err != nil {
		return recvAttempt{}, err
	}
	if a.datagramShutDown(t, file, s) {
		return recvAttempt{}, linuxerr.ErrWouldBlock
	}
	receive := func(flags int, haveDeadline bool) (recvAttempt, error) {
		n, mflags, sender, senderLen, control, se := s.RecvMsg(t, dst, flags, haveDeadline, ktime.Time{}, wantSender, controlLen)
		return recvAttempt{n, mflags, sender, senderLen, control}, se.ToError()
	}
	flags := a.socketFlags()
	got, err := receive(flags, false)
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) || !a.maybeShutDown(file, s) {
		return got, err
	}
	// Only a blocking receive reports the shutdown. Its deadline has passed,
	// so it does not wait if another reader took a datagram instead.
	got, err = receive(flags&^linux.MSG_DONTWAIT, true)
	if linuxerr.Equals(linuxerr.EINTR, err) {
		err = linuxerr.ErrWouldBlock
	}
	return got, err
}

// checkOOB refuses MSG_OOB with the errno that Linux returns for a socket
// without urgent data (tcp_recv_urg, unix_stream_recv_urg, and
// __unix_dgram_recvmsg). No gvx socket keeps urgent data. udp_recvmsg ignores
// the flag, and Linux reads the error queue before it tests the flag.
func (a *recvArgs) checkOOB(s socket.Socket) error {
	if a.MsgFlags&linux.MSG_OOB == 0 || a.MsgFlags&linux.MSG_ERRQUEUE != 0 {
		return nil
	}
	family, _, _ := s.Type()
	switch {
	case isStreamSocket(s):
		return linuxerr.EINVAL
	case family == linux.AF_UNIX:
		return linuxerr.EOPNOTSUPP
	default:
		return nil
	}
}

// maybeShutDown reports whether an IP datagram socket that has no datagram is
// still readable, as it is after shutdown(SHUT_RD). A nonblocking receive then
// returns EAGAIN for good. Linux moves a single-shot request to io-wq after
// APOLL_MAX_RETRY attempts, where __skb_wait_for_more_packets ends the
// blocking receive with 0. A multishot request keeps waiting.
func (a *recvArgs) maybeShutDown(file *vfs.FileDescription, s socket.Socket) bool {
	if a.Multishot || a.dontWait() || a.MsgFlags&linux.MSG_ERRQUEUE != 0 || isStreamSocket(s) {
		return false
	}
	family, _, _ := s.Type()
	return (family == linux.AF_INET || family == linux.AF_INET6) &&
		file.Readiness(waiter.EventIn)&waiter.EventIn != 0
}

// datagramShutDown reports whether an AF_UNIX datagram socket is empty after
// shutdown(SHUT_RD), and whether a must then see EAGAIN. Linux
// __unix_dgram_recvmsg reports the end to a nonblocking receive only on
// SOCK_SEQPACKET, so a multishot request keeps waiting and MSG_DONTWAIT fails.
// The gvx socket returns 0, as it does for an empty datagram. A peek tells
// the two apart.
func (a *recvArgs) datagramShutDown(t *kernel.Task, file *vfs.FileDescription, s socket.Socket) bool {
	if !a.Multishot && !a.dontWait() {
		return false
	}
	us, ok := s.(unixPacketReceiver)
	if _, skType, _ := s.Type(); !ok || skType != linux.SOCK_DGRAM || file.Readiness(waiter.EventRdHUp)&waiter.EventRdHUp == 0 {
		return false
	}
	_, _, _, _, control, eof, _, _ := us.RecvPacketMsgXplat(t, usermem.IOSequence{}, linux.MSG_PEEK|linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
	control.Release(t)
	return eof
}

// queueState returns IORING_CQE_F_SOCK_NONEMPTY when Linux would report a
// positive msg_inq after a receive from s, and the next step of a multishot
// receive (io_recv_finish).
//
// Only TCP and AF_UNIX stream sockets report msg_inq. For any other socket
// Linux sets no flag and tries again at once. tcp_inq_hint also counts a
// received FIN as unread data. An AF_UNIX stream that ended has no unread
// data; it is still readable, so the next attempt reports the end.
func (a *recvArgs) queueState(t *kernel.Task, file *vfs.FileDescription, s socket.Socket) (flag uint32, next netStep) {
	if !isStreamSocket(s) || a.MsgFlags&linux.MSG_ERRQUEUE != 0 {
		return 0, netStepAgain
	}
	const hangup = waiter.EventRdHUp | waiter.EventHUp
	ready := file.Readiness(waiter.EventIn | hangup)
	if ready&waiter.EventIn == 0 {
		return 0, netStepWait
	}
	if ready&hangup == 0 || tcpFinReceived(s) || hasUnreadData(t, s) {
		return linux.IORING_CQE_F_SOCK_NONEMPTY, netStepAgain
	}
	return 0, netStepAgain
}

// tcpFinReceived reports whether s is a TCP socket whose peer sent a FIN
// (Linux SOCK_DONE). shutdown(SHUT_RD) alone leaves the state unchanged. A
// reset connection also reports TCP_CLOSE, although Linux does not set
// SOCK_DONE for it.
func tcpFinReceived(s socket.Socket) bool {
	if family, _, _ := s.Type(); family == linux.AF_UNIX {
		return false
	}
	switch s.State() {
	case linux.TCP_CLOSE_WAIT, linux.TCP_LAST_ACK, linux.TCP_CLOSING, linux.TCP_TIME_WAIT, linux.TCP_CLOSE:
		return true
	default:
		return false
	}
}

// hasUnreadData peeks at the receive queue of a stream socket.
func hasUnreadData(t *kernel.Task, s socket.Socket) bool {
	var peek [1]byte
	n, _, _, _, control, err := s.RecvMsg(t, usermem.BytesIOSequence(peek[:]), linux.MSG_PEEK|linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
	control.Release(t)
	return err == nil && n > 0
}

// newRecvArgs validates the fields that RECV and RECVMSG share, as Linux
// v6.18 io_recvmsg_prep does. sqe.optlen shares its bits with file_index.
// IOSQE_CQE_SKIP_SUCCESS is valid on a multishot request and suppresses only
// a successful final CQE.
func newRecvArgs(sqe *linux.IOUringSqe) (recvArgs, error) {
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return recvArgs{}, linuxerr.EINVAL
	}
	if sqe.IoPrio&^ioUringRecvAllowedIOPrio != 0 {
		return recvArgs{}, linuxerr.EINVAL
	}
	a := recvArgs{
		MsgFlags:     int32(sqe.OpFlags()),
		BufferSelect: sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0,
		Multishot:    sqe.IoPrio&linux.IORING_RECV_MULTISHOT != 0,
		PollFirst:    sqe.IoPrio&linux.IORING_RECVSEND_POLL_FIRST != 0,
	}
	if a.Multishot && (!a.BufferSelect || a.waitAll()) {
		return recvArgs{}, linuxerr.EINVAL
	}
	return a, nil
}

func prepIOUringRecv(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	args, err := newRecvArgs(sqe)
	if err != nil {
		return err
	}
	if args.BufferSelect {
		args.MaxLen = sqe.Len
	} else {
		args.Ranges, err = netUserRange(pc, hostarch.Addr(sqe.AddrOrSpliceOff), sqe.Len)
		if err != nil {
			return err
		}
		args.Requested = totalRangeBytes(args.Ranges)
	}
	req.SetArgs(&args)
	return nil
}

func cancelIOUringRecv(_ context.Context, req *iouring.Request, _ bool) (iouring.Result, bool) {
	args, ok := req.Args().(*recvArgs)
	if !ok || args == nil || args.Done <= 0 {
		return iouring.Result{}, false
	}
	return args.partial(), true
}

func issueIOUringRecv(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*recvArgs)
	if ic.Task == nil || !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux io_recv tests IORING_RECVSEND_POLL_FIRST before sock_from_file.
	if err := args.pollFirst(ic, req); err != nil {
		return iouring.Result{Err: err}
	}
	file, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	uio, err := req.ActiveMM()
	if err != nil {
		return iouring.Result{Err: err}
	}
	if args.Multishot {
		return runNetMultishot(ic, req, args.nowait(req), func() (iouring.Result, netStep) {
			return recvIOUringMultishotOnce(ic, req, file, s, uio)
		})
	}
	if err := args.selectBuffer(ic, req); err != nil {
		return iouring.Result{Err: err}
	}
	dst := usermem.IOSequence{IO: uio, Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges)}
	got, err := args.attempt(ic.Task, file, s, dst, false, 0)
	got.control.Release(ic.Task)
	if err != nil {
		return args.failed(ic, req, err)
	}
	nonempty, _ := args.queueState(ic.Task, file, s)
	if got.n == 0 {
		// Linux returns the buffer to its group for EOF and for an empty
		// datagram.
		short := args.waitAll() && args.Done < args.Requested
		args.unselect(ic, req)
		return iouring.Result{Res: int32(args.Done), Flags: args.SelectedBufFlags | nonempty, ShortIO: short}
	}
	args.received(ic, req, got.n)
	if args.waitsForMore(s) {
		return args.waitForRest(req)
	}
	return iouring.Result{
		Res:     int32(args.Done),
		Flags:   args.SelectedBufFlags | nonempty,
		ShortIO: args.waitAll() && (args.Done < args.Requested || got.flags&linux.MSG_TRUNC != 0),
	}
}

// recvIOUringMultishotOnce receives into one provided buffer. EOF and an
// empty datagram end the request with result 0 and no buffer, as in Linux.
func recvIOUringMultishotOnce(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, uio usermem.IO) (iouring.Result, netStep) {
	args := req.Args().(*recvArgs)
	ar, err := ic.Ring.SelectBuffer(ic, req, args.selectLen())
	if err != nil {
		return iouring.Result{Err: err}, netStepFinal
	}
	dst := usermem.IOSequence{IO: uio, Addrs: hostarch.AddrRangeSeqOf(ar)}
	got, err := args.attempt(ic.Task, file, s, dst, false, 0)
	got.control.Release(ic.Task)
	if err != nil {
		return args.failed(ic, req, err), netStepFinal
	}
	nonempty, next := args.queueState(ic.Task, file, s)
	if got.n == 0 {
		ic.Ring.RecycleBuffer(req)
		return iouring.Result{Flags: nonempty}, netStepFinal
	}
	return iouring.Result{Res: int32(got.n), Flags: ic.Ring.CommitBuffer(req) | nonempty}, next
}
