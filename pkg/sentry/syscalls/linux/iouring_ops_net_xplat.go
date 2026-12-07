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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/control"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	// maxNetMultishotBatch bounds consecutive multishot accepts or receives
	// per task-work pass so a flooded socket cannot starve other task work.
	maxNetMultishotBatch = 64

	// ioUringSendAllowedFlags lists socket msg_flags accepted by SEND,
	// SENDMSG, SEND_ZC, and SENDMSG_ZC (Linux v6.12 io_uring/net.c).
	ioUringSendAllowedFlags = linux.MSG_DONTWAIT |
		linux.MSG_EOR |
		linux.MSG_MORE |
		linux.MSG_NOSIGNAL |
		linux.MSG_WAITALL |
		linux.MSG_DONTROUTE |
		linux.MSG_CONFIRM |
		linux.MSG_ZEROCOPY

	// ioUringRecvAllowedFlags lists socket msg_flags accepted by RECV.
	ioUringRecvAllowedFlags = baseRecvFlags |
		linux.MSG_PEEK |
		linux.MSG_CONFIRM |
		linux.MSG_ERRQUEUE

	// ioUringRecvMsgAllowedFlags lists socket msg_flags accepted by RECVMSG.
	ioUringRecvMsgAllowedFlags = baseRecvFlags |
		linux.MSG_PEEK |
		linux.MSG_CMSG_CLOEXEC |
		linux.MSG_ERRQUEUE |
		linux.MSG_CONFIRM

	ioUringAcceptAllowedIOPrio = linux.IORING_ACCEPT_MULTISHOT |
		linux.IORING_ACCEPT_DONTWAIT |
		linux.IORING_ACCEPT_POLL_FIRST

	// Linux v6.12 io_uring/net.c:403,423 (io_sendmsg_prep) rejects
	// IORING_RECVSEND_FIXED_BUF on SEND and SENDMSG; io_uring/net.c:1218-1276
	// (io_send_zc_prep) accepts IORING_RECVSEND_FIXED_BUF only on SEND_ZC and
	// rejects it on SENDMSG_ZC.
	ioUringSendAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST

	ioUringSendZCAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
		linux.IORING_RECVSEND_FIXED_BUF |
		linux.IORING_SEND_ZC_REPORT_USAGE

	ioUringSendMsgZCAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
		linux.IORING_SEND_ZC_REPORT_USAGE

	ioUringRecvAllowedIOPrio = linux.IORING_RECVSEND_POLL_FIRST |
		linux.IORING_RECV_MULTISHOT
)

// passcreder matches socket implementations that expose SO_PASSCRED without
// importing pkg/sentry/socket/unix/transport from a Tier 2 sibling file.
type passcreder interface {
	Passcred() bool
}

// socketArgs holds submit-time parameters for IORING_OP_SOCKET.
//
// +stateify savable
type socketArgs struct {
	Domain    int32
	Type      int32
	Protocol  int32
	FileIndex uint32
}

func (*socketArgs) Release(context.Context) {}

// sockAddrArgs holds a submit-time copied socket address for BIND and CONNECT.
//
// +stateify savable
type sockAddrArgs struct {
	Addr       []byte
	InProgress bool
}

func (*sockAddrArgs) Release(context.Context) {}

// listenArgs holds submit-time parameters for IORING_OP_LISTEN.
//
// +stateify savable
type listenArgs struct {
	Backlog uint32
}

func (*listenArgs) Release(context.Context) {}

// shutdownArgs holds submit-time parameters for IORING_OP_SHUTDOWN.
//
// +stateify savable
type shutdownArgs struct {
	How int32
}

func (*shutdownArgs) Release(context.Context) {}

// acceptArgs holds submit-time parameters for IORING_OP_ACCEPT.
//
// +stateify savable
type acceptArgs struct {
	Addr        hostarch.Addr
	AddrLen     hostarch.Addr
	AcceptFlags uint32
	FileIndex   uint32
	Multishot   bool
	DontWait    bool
	PollFirst   bool
	Polled      bool
}

func (*acceptArgs) Release(context.Context) {}

// sendArgs holds submit-time copied ranges and options for SEND, SEND_ZC,
// SENDMSG, and SENDMSG_ZC. Ancillary control data is not copied at prep time
// so parked requests never pin multi-megabyte host buffers; issueIOUringSend
// copies ControlLen bytes from ControlAddr per attempt.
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
	ControlSent bool
	ZeroCopy    bool
	FixedBuf    bool
	BufIndex    uint16
	ReportUsage bool
	PollFirst   bool
	Polled      bool
}

func (*sendArgs) Release(context.Context) {}

// recvArgs holds submit-time copied ranges and options for IORING_OP_RECV.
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

// recvMsgArgs holds submit-time copied msghdr metadata and iovecs for
// IORING_OP_RECVMSG.
//
// +stateify savable
type recvMsgArgs struct {
	MsgAddr          hostarch.Addr
	NameAddr         hostarch.Addr
	NameLen          uint32
	ControlAddr      hostarch.Addr
	ControlLen       uint64
	OrigMsgFlags     int32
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

func (*recvMsgArgs) Release(context.Context) {}

func init() {
	iouring.RegisterOp(linux.IORING_OP_SOCKET, iouring.OpDesc{
		Name:      "SOCKET",
		Class:     iouring.ClassInline,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFDTable,
		Prep:      prepIOUringSocket,
		Issue:     issueIOUringSocket,
	})
	iouring.RegisterOp(linux.IORING_OP_BIND, iouring.OpDesc{
		Name:      "BIND",
		Class:     iouring.ClassInline,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile,
		Prep:      prepIOUringBind,
		Issue:     issueIOUringBind,
	})
	iouring.RegisterOp(linux.IORING_OP_LISTEN, iouring.OpDesc{
		Name:      "LISTEN",
		Class:     iouring.ClassInline,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile,
		Prep:      prepIOUringListen,
		Issue:     issueIOUringListen,
	})
	iouring.RegisterOp(linux.IORING_OP_SHUTDOWN, iouring.OpDesc{
		Name:      "SHUTDOWN",
		Class:     iouring.ClassInline,
		NeedsTask: true,
		Caps:      iouring.OpCapNeedFile,
		Prep:      prepIOUringShutdown,
		Issue:     issueIOUringShutdown,
	})
	iouring.RegisterOp(linux.IORING_OP_CONNECT, iouring.OpDesc{
		Name:      "CONNECT",
		Class:     iouring.ClassPoll,
		NeedsTask: true,
		// PollMask stays zero on OpDesc so IOSQE_ASYNC runs Issue once to
		// initiate the SYN before arming eventMaskWrite on EINPROGRESS.
		Caps:  iouring.OpCapNeedFile,
		Prep:  prepIOUringConnect,
		Issue: issueIOUringConnect,
	})
	iouring.RegisterOp(linux.IORING_OP_ACCEPT, iouring.OpDesc{
		Name:      "ACCEPT",
		Class:     iouring.ClassPoll,
		NeedsTask: true,
		PollMask:  eventMaskRead,
		Caps:      iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable | iouring.OpCapIOPrio,
		Prep:      prepIOUringAccept,
		Issue:     issueIOUringAccept,
	})
	iouring.RegisterOp(linux.IORING_OP_SEND, iouring.OpDesc{
		Name:         "SEND",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskWrite,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio,
		Prep:         prepIOUringSend,
		Issue:        issueIOUringSend,
		CancelResult: cancelIOUringSend,
	})
	iouring.RegisterOp(linux.IORING_OP_SEND_ZC, iouring.OpDesc{
		Name:         "SEND_ZC",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskWrite,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio,
		Prep:         prepIOUringSendZC,
		Issue:        issueIOUringSend,
		CancelResult: cancelIOUringSend,
		FailResult:   failIOUringSendZC,
	})
	iouring.RegisterOp(linux.IORING_OP_SENDMSG, iouring.OpDesc{
		Name:         "SENDMSG",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskWrite,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable | iouring.OpCapIOPrio,
		Prep:         prepIOUringSendMsg,
		Issue:        issueIOUringSend,
		CancelResult: cancelIOUringSend,
	})
	iouring.RegisterOp(linux.IORING_OP_SENDMSG_ZC, iouring.OpDesc{
		Name:         "SENDMSG_ZC",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskWrite,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable | iouring.OpCapIOPrio,
		Prep:         prepIOUringSendMsgZC,
		Issue:        issueIOUringSend,
		CancelResult: cancelIOUringSend,
		FailResult:   failIOUringSendZC,
	})
	iouring.RegisterOp(linux.IORING_OP_RECV, iouring.OpDesc{
		Name:         "RECV",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskRead,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapIOPrio | iouring.OpCapBufferSelect,
		Prep:         prepIOUringRecv,
		Issue:        issueIOUringRecv,
		CancelResult: cancelIOUringRecv,
	})
	iouring.RegisterOp(linux.IORING_OP_RECVMSG, iouring.OpDesc{
		Name:         "RECVMSG",
		Class:        iouring.ClassPoll,
		NeedsTask:    true,
		PollMask:     eventMaskRead,
		Caps:         iouring.OpCapNeedFile | iouring.OpCapNeedDataIO | iouring.OpCapNeedFDTable | iouring.OpCapIOPrio | iouring.OpCapBufferSelect,
		Prep:         prepIOUringRecvMsg,
		Issue:        issueIOUringRecvMsg,
		CancelResult: cancelIOUringRecvMsg,
	})
}

// --- Shared network helpers ---

func checkTaskFDTable(ic *iouring.IssueContext, req *iouring.Request) error {
	if ic.Task == nil {
		return linuxerr.EINVAL
	}
	if fdt := req.FDTable(); fdt != nil && ic.Task.FDTable() != fdt {
		return linuxerr.ECANCELED
	}
	return nil
}

// pollFirstResult implements IORING_RECVSEND_POLL_FIRST and
// IORING_ACCEPT_POLL_FIRST. It returns nil when req may attempt the
// operation, and otherwise the result of this issue.
//
// Linux v6.12 returns -EAGAIN from an issue before REQ_F_POLLED is set. Only
// an IOSQE_ASYNC multishot request that arms first has REQ_F_POLLED at its
// first issue (io_uring/io_uring.c:1827-1832). With REQ_F_NOWAIT
// (MSG_DONTWAIT or IORING_ACCEPT_DONTWAIT) the -EAGAIN is final
// (io_uring.c:1856 and 1924). On a file that cannot poll,
// io_arm_poll_handler aborts before it sets REQ_F_POLLED (poll.c:731), the
// io-wq retry returns -EAGAIN again, and io_wq_submit_work fails a
// multishot request with EBADFD (io_uring.c:1824-1826). Otherwise Linux
// arms poll and issues again once the file is ready or registration fails.
//
// The engine arms a request without IOSQE_ASYNC before its first issue and
// issues it once the file is ready. That first issue proceeds, as the
// Linux issue after arming would. Any other first issue returns
// ErrWouldBlock, and the engine arms.
func pollFirstResult(ctx context.Context, req *iouring.Request, polled *bool, nowait, multishot bool) error {
	if *polled {
		return nil
	}
	*polled = true
	if multishot && req.SQE.Flags&linux.IOSQE_ASYNC != 0 && req.PollArmed() {
		return nil
	}
	if nowait {
		return linuxerr.EAGAIN
	}
	if !iouring.FileCanPoll(ctx, req.File()) {
		if multishot {
			return linuxerr.EBADFD
		}
		return linuxerr.EAGAIN
	}
	if req.PollArmed() {
		return nil
	}
	return linuxerr.ErrWouldBlock
}

// socketSupportsZeroCopy mirrors Linux SOCK_SUPPORT_ZC for the netstack
// sockets that gvx provides. Linux sets the flag in tcp_init_sock
// (net/ipv4/tcp.c:474), udp_init_sock (net/ipv4/udp.c:1612), and
// udpv6_init_sock (net/ipv6/udp.c:71); TCP over IPv6 also uses
// tcp_init_sock. Linux also sets it on UDP-Lite sockets, which share the
// UDP init (net/ipv4/udplite.c), and on eligible AF_VSOCK connections
// (net/vmw_vsock/af_vsock.c:1468,1633). The netstack provider has neither.
//
// The test reads the transport protocol from Socket.Type. netstack reports
// the protocol it chose. The runsc hostinet and network plugin providers
// report the requested protocol, so they refuse sockets created with
// protocol 0. gvx does not build those providers.
func socketSupportsZeroCopy(s socket.Socket) bool {
	family, skType, protocol := s.Type()
	if family != linux.AF_INET && family != linux.AF_INET6 {
		return false
	}
	return (skType == linux.SOCK_STREAM && protocol == linux.IPPROTO_TCP) ||
		(skType == linux.SOCK_DGRAM && protocol == linux.IPPROTO_UDP)
}

func resolveSocketFile(req *iouring.Request) (*vfs.FileDescription, socket.Socket, error) {
	file := req.File()
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	s, ok := file.Impl().(socket.Socket)
	if !ok {
		return nil, nil, linuxerr.ENOTSOCK
	}
	return file, s, nil
}

func copyInSockAddrPrep(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr, addrLen uint64) ([]byte, error) {
	if addrLen > maxAddrLen {
		return nil, linuxerr.EINVAL
	}
	if addrLen == 0 {
		return nil, nil
	}
	if err := req.ChargePrepBytes(addrLen); err != nil {
		return nil, err
	}
	buf := make([]byte, addrLen)
	if _, err := pc.CopyInBytes(addr, buf); err != nil {
		return nil, linuxerr.EFAULT
	}
	return buf, nil
}

func isStreamSocket(s socket.Socket) bool {
	_, skType, _ := s.Type()
	return skType == linux.SOCK_STREAM
}

// socketHasMoreData reports whether s still holds unread data in its receive
// queue for IORING_CQE_F_SOCK_NONEMPTY (Linux v6.12 io_uring/net.c).
func socketHasMoreData(t *kernel.Task, file *vfs.FileDescription, s socket.Socket) bool {
	if !isStreamSocket(s) {
		return file.Readiness(waiter.EventIn)&waiter.EventIn != 0
	}
	r := file.Readiness(waiter.EventIn | waiter.EventRdHUp | waiter.EventHUp)
	if r&waiter.EventIn == 0 {
		return false
	}
	if r&(waiter.EventRdHUp|waiter.EventHUp) == 0 {
		return true
	}
	var peek [1]byte
	pn, _, _, _, cms, pe := s.RecvMsg(t, usermem.BytesIOSequence(peek[:]), linux.MSG_PEEK|linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
	cms.Release(t)
	return pe == nil && pn > 0
}

// dropAddrRanges advances ranges by n bytes for MSG_WAITALL retries.
func dropAddrRanges(ranges []hostarch.AddrRange, n int64) []hostarch.AddrRange {
	rem := uint64(n)
	for len(ranges) > 0 && rem > 0 {
		segLen := uint64(ranges[0].Length())
		if rem >= segLen {
			rem -= segLen
			ranges = ranges[1:]
			continue
		}
		ranges[0].Start += hostarch.Addr(rem)
		rem = 0
	}
	return ranges
}

func totalRangeBytes(ranges []hostarch.AddrRange) int64 {
	var total int64
	for _, r := range ranges {
		total += int64(r.Length())
	}
	return total
}

func marshalSockAddrBytes(addr linux.SockAddr) []byte {
	if addr == nil {
		return nil
	}
	encoded := make([]byte, addr.SizeBytes())
	addr.MarshalUnsafe(encoded)
	return encoded
}

// writeAcceptAddressIO writes an accepted peer address and its length through
// the request's captured MemoryManager.
func writeAcceptAddressIO(ctx context.Context, uio usermem.IO, addr linux.SockAddr, addrLen uint32, addrPtr, addrLenPtr hostarch.Addr) error {
	if uio == nil || addrLenPtr == 0 {
		return linuxerr.EFAULT
	}
	var lenBuf [4]byte
	if _, err := uio.CopyIn(ctx, addrLenPtr, lenBuf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	bufLen := hostarch.ByteOrder.Uint32(lenBuf[:])
	if int32(bufLen) < 0 {
		return linuxerr.EINVAL
	}
	hostarch.ByteOrder.PutUint32(lenBuf[:], addrLen)
	if _, err := uio.CopyOut(ctx, addrLenPtr, lenBuf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	if addr == nil || bufLen == 0 {
		return nil
	}
	encoded := marshalSockAddrBytes(addr)
	copyLen := min(bufLen, addrLen, uint32(len(encoded)))
	if copyLen == 0 {
		return nil
	}
	if _, err := uio.CopyOut(ctx, addrPtr, encoded[:copyLen], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// writeRecvMsgNameIO writes sender address and updates msg_namelen through the
// captured MemoryManager.
func writeRecvMsgNameIO(ctx context.Context, uio usermem.IO, addr linux.SockAddr, addrLen uint32, namePtr hostarch.Addr, nameMaxLen uint32, msgNameLenPtr hostarch.Addr) error {
	var lenBuf [4]byte
	hostarch.ByteOrder.PutUint32(lenBuf[:], addrLen)
	if _, err := uio.CopyOut(ctx, msgNameLenPtr, lenBuf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	if addr == nil || nameMaxLen == 0 {
		return nil
	}
	encoded := marshalSockAddrBytes(addr)
	copyLen := min(nameMaxLen, addrLen, uint32(len(encoded)))
	if copyLen == 0 {
		return nil
	}
	if _, err := uio.CopyOut(ctx, namePtr, encoded[:copyLen], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

func packRecvControlMessages(t *kernel.Task, s socket.Socket, cms socket.ControlMessages, flags int32, controlCap uint64, mflags int) ([]byte, int) {
	if controlCap == 0 {
		if !cms.Unix.Empty() {
			mflags |= linux.MSG_CTRUNC
		}
		return nil, mflags
	}
	controlData := make([]byte, 0, controlCap)
	controlData = control.PackControlMessages(t, cms, controlData)
	if cr, ok := s.(passcreder); ok && cr.Passcred() {
		creds, _ := cms.Unix.Credentials.(control.SCMCredentials)
		controlData, mflags = control.PackCredentials(t, creds, controlData, mflags)
	}
	if cms.Unix.Rights != nil {
		var trunc bool
		cms.Unix.Rights, trunc = getSCMRights(t, cms.Unix.Rights)
		if trunc {
			mflags |= linux.MSG_CTRUNC
		}
		controlData, mflags = control.PackRights(t, cms.Unix.Rights.(control.SCMRights), flags&linux.MSG_CMSG_CLOEXEC != 0, controlData, mflags)
	}
	return controlData, mflags
}

// --- IORING_OP_SOCKET ---

func prepIOUringSocket(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_socket_prep.
	if sqe.Flags&linux.IOSQE_FIXED_FILE != 0 {
		return linuxerr.EINVAL
	}
	if sqe.AddrOrSpliceOff != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	if sqe.OffOrAddrOrCmdOp > math.MaxInt32 {
		return linuxerr.EINVAL
	}
	stype := int32(sqe.OffOrAddrOrCmdOp)
	if stype & ^(0xf|linux.SOCK_NONBLOCK|linux.SOCK_CLOEXEC) != 0 {
		return linuxerr.EINVAL
	}
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	if fileIndex != 0 && stype&linux.SOCK_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&socketArgs{
		Domain:    sqe.Fd,
		Type:      stype,
		Protocol:  int32(sqe.Len),
		FileIndex: fileIndex,
	})
	return nil
}

func issueIOUringSocket(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	args, ok := req.Args().(*socketArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	s, se := socket.New(ic.Task, int(args.Domain), linux.SockType(args.Type&0xf), int(args.Protocol))
	if se != nil {
		return iouring.Result{Err: se.ToError()}
	}
	defer s.DecRef(ic.Ctx)

	creds := auth.CredentialsFromContext(ic.Ctx)
	if creds == nil {
		creds = ic.Task.Credentials()
	}
	if err := s.SetStatusFlags(ic.Task, creds, uint32(args.Type&linux.SOCK_NONBLOCK)); err != nil {
		return iouring.Result{Err: err}
	}
	if args.FileIndex != 0 {
		slot, err := ic.Ring.InstallDirectFileForRequest(ic.Ctx, req, s, args.FileIndex)
		if err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: slot}
	}
	fdt, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return iouring.Result{Err: err}
	}
	fd, err := fdt.NewFD(ic.Ctx, 0, s, kernel.FDFlags{
		CloseOnExec: args.Type&linux.SOCK_CLOEXEC != 0,
	})
	if err != nil {
		return iouring.Result{Err: err}
	}
	return iouring.Result{Res: fd}
}

// --- IORING_OP_BIND ---

func prepIOUringBind(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_bind_prep: addr=sockaddr, addr2(off)=addrlen.
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 ||
		sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	addr, err := copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff), sqe.OffOrAddrOrCmdOp)
	if err != nil {
		return err
	}
	req.SetArgs(&sockAddrArgs{Addr: addr})
	return nil
}

func issueIOUringBind(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	args, ok := req.Args().(*sockAddrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if se := s.Bind(ic.Task, args.Addr); se != nil {
		return iouring.Result{Err: se.ToError()}
	}
	return iouring.Result{Res: 0}
}

// --- IORING_OP_LISTEN ---

func prepIOUringListen(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_listen_prep: len=backlog.
	if sqe.AddrOrSpliceOff != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&listenArgs{Backlog: sqe.Len})
	return nil
}

func issueIOUringListen(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	args, ok := req.Args().(*listenArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	backlog := args.Backlog
	if backlog > maxListenBacklog {
		backlog = maxListenBacklog
	}
	backlog++
	if se := s.Listen(ic.Task, int(backlog)); se != nil {
		return iouring.Result{Err: se.ToError()}
	}
	return iouring.Result{Res: 0}
}

// --- IORING_OP_SHUTDOWN ---

func prepIOUringShutdown(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_shutdown_prep: len=how.
	if sqe.AddrOrSpliceOff != 0 || sqe.OffOrAddrOrCmdOp != 0 || sqe.OpFlags() != 0 ||
		sqe.BufIndexOrGroup != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	req.SetArgs(&shutdownArgs{How: int32(sqe.Len)})
	return nil
}

func issueIOUringShutdown(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	args, ok := req.Args().(*shutdownArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	switch args.How {
	case linux.SHUT_RD, linux.SHUT_WR, linux.SHUT_RDWR:
	default:
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if se := s.Shutdown(ic.Task, int(args.How)); se != nil {
		return iouring.Result{Err: se.ToError()}
	}
	return iouring.Result{Res: 0}
}

// --- IORING_OP_CONNECT ---

func prepIOUringConnect(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_connect_prep: addr=sockaddr, addr2(off)=addrlen.
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 ||
		sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	addr, err := copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff), sqe.OffOrAddrOrCmdOp)
	if err != nil {
		return err
	}
	req.SetArgs(&sockAddrArgs{Addr: addr})
	return nil
}

func issueIOUringConnect(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	args, ok := req.Args().(*sockAddrArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}

	se := s.Connect(ic.Task, args.Addr, false /* blocking */)
	if se == nil {
		return iouring.Result{Res: 0}
	}
	err = se.ToError()
	if !args.InProgress {
		if linuxerr.Equals(linuxerr.EINPROGRESS, err) {
			args.InProgress = true
			return iouring.Result{
				Err:      linuxerr.ErrWouldBlock,
				PollMask: eventMaskWrite,
			}
		}
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return iouring.Result{Err: linuxerr.EAGAIN}
		}
		return iouring.Result{Err: err}
	}

	// Retry after POLLOUT readiness on an in-progress non-blocking connect
	// (Linux v6.12 io_uring/net.c:io_connect).
	if linuxerr.Equals(linuxerr.EALREADY, err) || linuxerr.Equals(linuxerr.EINPROGRESS, err) {
		return iouring.Result{
			Err:      linuxerr.ErrWouldBlock,
			PollMask: eventMaskWrite,
		}
	}
	if linuxerr.Equals(linuxerr.EISCONN, err) {
		return iouring.Result{Res: 0}
	}
	if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	return iouring.Result{Err: err}
}

// --- IORING_OP_ACCEPT ---

func prepIOUringAccept(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:io_accept_prep.
	if sqe.Len != 0 || sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	ioprio := sqe.IoPrio
	if ioprio&^ioUringAcceptAllowedIOPrio != 0 {
		return linuxerr.EINVAL
	}
	acceptFlags := sqe.OpFlags()
	if acceptFlags&^uint32(linux.SOCK_NONBLOCK|linux.SOCK_CLOEXEC) != 0 {
		return linuxerr.EINVAL
	}
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	if fileIndex != 0 && acceptFlags&linux.SOCK_CLOEXEC != 0 {
		return linuxerr.EINVAL
	}
	multishot := ioprio&linux.IORING_ACCEPT_MULTISHOT != 0
	if multishot {
		if fileIndex != 0 && fileIndex != linux.IORING_FILE_INDEX_ALLOC {
			return linuxerr.EINVAL
		}
		if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
			return linuxerr.EINVAL
		}
	}
	dontWait := ioprio&linux.IORING_ACCEPT_DONTWAIT != 0
	pollFirst := ioprio&linux.IORING_ACCEPT_POLL_FIRST != 0

	req.SetArgs(&acceptArgs{
		Addr:        hostarch.Addr(sqe.AddrOrSpliceOff),
		AddrLen:     hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		AcceptFlags: acceptFlags,
		FileIndex:   fileIndex,
		Multishot:   multishot,
		DontWait:    dontWait,
		PollFirst:   pollFirst,
	})
	return nil
}

func issueIOUringAccept(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	args, ok := req.Args().(*acceptArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux io_accept tests IORING_ACCEPT_POLL_FIRST before do_accept
	// resolves the socket.
	if args.PollFirst {
		if err := pollFirstResult(ic.Ctx, req, &args.Polled, args.DontWait, args.Multishot); err != nil {
			return iouring.Result{Err: err}
		}
	}
	file, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}

	if args.Multishot {
		return issueIOUringAcceptMultishot(ic, req, file, s, args)
	}

	peerRequested := args.Addr != 0
	nfd, peer, peerLen, se := s.Accept(ic.Task, peerRequested, int(args.AcceptFlags), false /* blocking */)
	if se != nil {
		err := se.ToError()
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			if args.DontWait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		return iouring.Result{Err: err}
	}

	if peerRequested {
		uio, err := req.ActiveMM()
		if err != nil {
			if f := ic.Task.FDTable().Remove(ic.Task, nfd); f != nil {
				f.DecRef(ic.Ctx)
			}
			return iouring.Result{Err: err}
		}
		if err := writeAcceptAddressIO(ic.Ctx, uio, peer, peerLen, args.Addr, args.AddrLen); err != nil {
			if f := ic.Task.FDTable().Remove(ic.Task, nfd); f != nil {
				f.DecRef(ic.Ctx)
			}
			return iouring.Result{Err: err}
		}
	}

	var cqeFlags uint32
	if file.Readiness(eventMaskRead)&eventMaskRead != 0 {
		cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
	}

	if args.FileIndex != 0 {
		acceptedFile := ic.Task.FDTable().Remove(ic.Task, nfd)
		if acceptedFile == nil {
			return iouring.Result{Err: linuxerr.EBADF}
		}
		slot, err := ic.Ring.InstallDirectFileForRequest(ic.Ctx, req, acceptedFile, args.FileIndex)
		acceptedFile.DecRef(ic.Ctx)
		if err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: slot, Flags: cqeFlags}
	}
	return iouring.Result{Res: nfd, Flags: cqeFlags}
}

func issueIOUringAcceptMultishot(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, args *acceptArgs) iouring.Result {
	peerRequested := args.Addr != 0
	postedAny := false
	for range maxNetMultishotBatch {
		if req.Cancelled() {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ECANCELED}
		}
		nfd, peer, peerLen, se := s.Accept(ic.Task, peerRequested, int(args.AcceptFlags), false /* blocking */)
		if se != nil {
			err := se.ToError()
			if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				if args.DontWait {
					return iouring.Result{Err: linuxerr.EAGAIN}
				}
				return iouring.Result{Err: linuxerr.ErrWouldBlock}
			}
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}

		if peerRequested {
			uio, err := req.ActiveMM()
			if err != nil {
				if f := ic.Task.FDTable().Remove(ic.Task, nfd); f != nil {
					f.DecRef(ic.Ctx)
				}
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				return iouring.Result{Err: err}
			}
			if err := writeAcceptAddressIO(ic.Ctx, uio, peer, peerLen, args.Addr, args.AddrLen); err != nil {
				if f := ic.Task.FDTable().Remove(ic.Task, nfd); f != nil {
					f.DecRef(ic.Ctx)
				}
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				return iouring.Result{Err: err}
			}
		}

		resVal := nfd
		if args.FileIndex != 0 {
			acceptedFile := ic.Task.FDTable().Remove(ic.Task, nfd)
			if acceptedFile == nil {
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				return iouring.Result{Err: linuxerr.EBADF}
			}
			slot, err := ic.Ring.InstallDirectFileForRequest(ic.Ctx, req, acceptedFile, args.FileIndex)
			acceptedFile.DecRef(ic.Ctx)
			if err != nil {
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				return iouring.Result{Err: err}
			}
			resVal = slot
		}

		var cqeFlags uint32
		if file.Readiness(eventMaskRead)&eventMaskRead != 0 {
			cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
		}

		posted, full := ic.Ring.PostMultishotCQE(ic, req, resVal, cqeFlags)
		if full {
			return iouring.Result{Res: resVal, Flags: cqeFlags}
		}
		if posted {
			postedAny = true
		}
	}

	if postedAny {
		ic.Ring.NotifyMultishot(ic, req)
	}
	if file.Readiness(eventMaskRead)&eventMaskRead != 0 {
		req.MarkRetryPending()
	}
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// --- IORING_OP_SEND, IORING_OP_SEND_ZC, IORING_OP_SENDMSG, IORING_OP_SENDMSG_ZC ---

func prepIOUringSendCommon(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request, zeroCopy bool) error {
	// Linux v6.12 io_uring/net.c:412 (io_sendmsg_prep) and net.c:1230,1268
	// (io_send_zc_prep) reject nonzero __pad3[0] on both SEND and SEND_ZC,
	// and reject nonzero addr3 or __pad2[0] on SEND_ZC.
	if uint32(sqe.SpliceFDOrFileIndex())>>16 != 0 {
		return linuxerr.EINVAL
	}
	ioprio := sqe.IoPrio
	allowedIOPrio := uint16(ioUringSendAllowedIOPrio)
	if zeroCopy {
		allowedIOPrio = uint16(ioUringSendZCAllowedIOPrio)
		if sqe.Addr3() != 0 || req.SQEPad2() != 0 {
			return linuxerr.EINVAL
		}
		if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
			return linuxerr.EINVAL
		}
	}
	if ioprio&^allowedIOPrio != 0 {
		return linuxerr.EINVAL
	}
	msgFlags := int32(sqe.OpFlags())
	if msgFlags&^ioUringSendAllowedFlags != 0 {
		return linuxerr.EINVAL
	}

	var (
		ranges   []hostarch.AddrRange
		fixedBuf bool
		bufIndex uint16
	)
	length := uint64(sqe.Len)
	if length > maxIOUringRWCount {
		length = maxIOUringRWCount
	}
	if ioprio&linux.IORING_RECVSEND_FIXED_BUF != 0 {
		// Linux v6.12 io_uring/net.c:1257-1265 pins the registered fixed buffer
		// in io_send_zc_prep (returning -EFAULT on invalid buf_index or
		// out-of-range slice).
		fb, err := req.ResolveFixedBuffer(pc, sqe.BufIndexOrGroup)
		if err != nil {
			return err
		}
		ar, err := fb.SliceRange(hostarch.Addr(sqe.AddrOrSpliceOff), length)
		if err != nil {
			return err
		}
		if ar.Length() > 0 {
			ranges = []hostarch.AddrRange{ar}
		}
		fixedBuf = true
		bufIndex = sqe.BufIndexOrGroup
	} else {
		if length > 0 {
			ar, ok := hostarch.Addr(sqe.AddrOrSpliceOff).ToRange(length)
			if !ok {
				return linuxerr.EFAULT
			}
			ranges = []hostarch.AddrRange{ar}
		}
	}

	// Optional destination address in addr2 (off) + addr_len (low 16 bits of
	// splice_fd_in) for sendto semantics.
	addrLen := sqe.AddrLen()
	var to []byte
	if sqe.OffOrAddrOrCmdOp != 0 {
		if addrLen == 0 {
			return linuxerr.EINVAL
		}
		var err error
		to, err = copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.OffOrAddrOrCmdOp), uint64(addrLen))
		if err != nil {
			return err
		}
	}

	pollFirst := ioprio&linux.IORING_RECVSEND_POLL_FIRST != 0

	req.SetArgs(&sendArgs{
		Ranges:      ranges,
		To:          to,
		MsgFlags:    msgFlags,
		Requested:   totalRangeBytes(ranges),
		ZeroCopy:    zeroCopy,
		FixedBuf:    fixedBuf,
		BufIndex:    bufIndex,
		ReportUsage: zeroCopy && ioprio&linux.IORING_SEND_ZC_REPORT_USAGE != 0,
		PollFirst:   pollFirst,
	})
	return nil
}

func prepIOUringSend(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	return prepIOUringSendCommon(pc, sqe, req, false)
}

func prepIOUringSendZC(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	return prepIOUringSendCommon(pc, sqe, req, true)
}

func prepIOUringSendMsgCommon(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request, zeroCopy bool) error {
	// Linux v6.12 io_uring/net.c:416 (io_sendmsg_prep) and net.c:1230,1273
	// (io_send_zc_prep) reject nonzero addr2 or file_index, reject nonzero
	// addr3 or __pad2[0] on SENDMSG_ZC, and leave sqe->len unvalidated
	// because liburing io_uring_prep_sendmsg sets len=1.
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	ioprio := sqe.IoPrio
	allowedIOPrio := uint16(ioUringSendAllowedIOPrio)
	if zeroCopy {
		allowedIOPrio = uint16(ioUringSendMsgZCAllowedIOPrio)
		if sqe.Addr3() != 0 || req.SQEPad2() != 0 {
			return linuxerr.EINVAL
		}
		if sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 {
			return linuxerr.EINVAL
		}
	}
	if ioprio&^allowedIOPrio != 0 {
		return linuxerr.EINVAL
	}
	msgFlags := int32(sqe.OpFlags())
	if msgFlags&^ioUringSendAllowedFlags != 0 {
		return linuxerr.EINVAL
	}

	var msg MessageHeader64
	rawHdr := make([]byte, msg.SizeBytes())
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), rawHdr); err != nil {
		return linuxerr.EFAULT
	}
	msg.UnmarshalUnsafe(rawHdr)

	if msg.IovLen > linux.UIO_MAXIOV {
		return linuxerr.EMSGSIZE
	}
	if err := req.ChargePrepBytes(msg.IovLen * 16); err != nil {
		return err
	}
	ranges, err := pc.CopyInIovecs(hostarch.Addr(msg.Iov), int(msg.IovLen))
	if err != nil {
		return err
	}

	var to []byte
	if msg.Name != 0 && msg.NameLen != 0 {
		to, err = copyInSockAddrPrep(pc, req, hostarch.Addr(msg.Name), uint64(msg.NameLen))
		if err != nil {
			return err
		}
	}

	if msg.ControlLen > maxControlLen {
		return linuxerr.ENOBUFS
	}

	pollFirst := ioprio&linux.IORING_RECVSEND_POLL_FIRST != 0

	req.SetArgs(&sendArgs{
		Ranges:      ranges,
		To:          to,
		ControlAddr: hostarch.Addr(msg.Control),
		ControlLen:  msg.ControlLen,
		MsgFlags:    msgFlags,
		Requested:   totalRangeBytes(ranges),
		ZeroCopy:    zeroCopy,
		ReportUsage: zeroCopy && ioprio&linux.IORING_SEND_ZC_REPORT_USAGE != 0,
		PollFirst:   pollFirst,
	})
	return nil
}

func prepIOUringSendMsg(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	return prepIOUringSendMsgCommon(pc, sqe, req, false)
}

func prepIOUringSendMsgZC(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	return prepIOUringSendMsgCommon(pc, sqe, req, true)
}

func finishSendResult(ic *iouring.IssueContext, req *iouring.Request, args *sendArgs, total int64, shortIO bool) iouring.Result {
	if !args.ZeroCopy {
		return iouring.Result{Res: int32(total), ShortIO: shortIO}
	}
	return iouring.Result{
		Res:       sendZCNotifRes(args),
		Flags:     linux.IORING_CQE_F_NOTIF,
		ShortIO:   shortIO,
		HasAuxCQE: true,
		AuxCQE:    iouring.MoreCQE(req, int32(total), nil),
	}
}

// sendZCNotifRes returns the result of the F_NOTIF CQE. No gvx send uses
// zero copy, so IORING_SEND_ZC_REPORT_USAGE reports
// IORING_NOTIF_USAGE_ZC_COPIED (Linux v6.12 io_uring/notif.c:23-24).
func sendZCNotifRes(args *sendArgs) int32 {
	if !args.ReportUsage {
		return 0
	}
	usageBit := uint32(linux.IORING_NOTIF_USAGE_ZC_COPIED)
	return int32(usageBit)
}

func finishSendError(ic *iouring.IssueContext, req *iouring.Request, args *sendArgs, err error) iouring.Result {
	if args == nil || !args.ZeroCopy {
		return iouring.Result{Err: err}
	}
	// Linux v6.12 io_uring/net.c:io_send_zc, io_sendmsg_zc, io_sendrecv_fail,
	// and io_send_zc_cleanup post the error CQE with IORING_CQE_F_MORE
	// followed by an IORING_CQE_F_NOTIF CQE on issue-time failures.
	return iouring.Result{
		Res:       sendZCNotifRes(args),
		Flags:     linux.IORING_CQE_F_NOTIF,
		LinkFail:  true,
		HasAuxCQE: true,
		AuxCQE:    iouring.MoreCQE(req, 0, err),
	}
}

func failIOUringSendZC(ic *iouring.IssueContext, req *iouring.Request, err error) (iouring.Result, bool) {
	args, ok := req.Args().(*sendArgs)
	if !ok || args == nil || !args.ZeroCopy {
		return iouring.Result{}, false
	}
	return finishSendError(ic, req, args, err), true
}

func cancelIOUringSend(ctx context.Context, req *iouring.Request, offload bool) (iouring.Result, bool) {
	args, ok := req.Args().(*sendArgs)
	if !ok || args == nil {
		return iouring.Result{}, false
	}
	ic := &iouring.IssueContext{
		Ctx:        ctx,
		Ring:       req.Ring(),
		FromSQPoll: offload,
	}
	if args.Done > 0 {
		// Preserve partial MSG_WAITALL progress on cancellation, link timeout, or
		// exit, matching Linux v6.12 io_uring/net.c:io_req_send_cleanup.
		return finishSendResult(ic, req, args, args.Done, true), true
	}
	if args.ZeroCopy {
		// Cancelled ZC sends post -ECANCELED | F_MORE followed by F_NOTIF
		// (Linux v6.12 io_uring/net.c:io_sendrecv_fail and io_send_zc_cleanup).
		return finishSendError(ic, req, args, linuxerr.ECANCELED), true
	}
	return iouring.Result{}, false
}

func issueIOUringSend(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	args, ok := req.Args().(*sendArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	if ic.Task == nil {
		return finishSendError(ic, req, args, linuxerr.EINVAL)
	}
	_, s, err := resolveSocketFile(req)
	if err != nil {
		return finishSendError(ic, req, args, err)
	}
	// Linux v6.12 io_send_zc and io_sendmsg_zc test SOCK_SUPPORT_ZC right
	// after sock_from_file, before POLL_FIRST (io_uring/net.c:1374-1382,
	// 1442-1450).
	if args.ZeroCopy && !socketSupportsZeroCopy(s) {
		return finishSendError(ic, req, args, linuxerr.EOPNOTSUPP)
	}
	if args.ControlLen > 0 && !args.ControlSent {
		if err := checkTaskFDTable(ic, req); err != nil {
			return finishSendError(ic, req, args, err)
		}
	}
	if args.PollFirst {
		err := pollFirstResult(ic.Ctx, req, &args.Polled, args.MsgFlags&linux.MSG_DONTWAIT != 0, false)
		if err == linuxerr.ErrWouldBlock {
			return iouring.Result{Err: err}
		}
		if err != nil {
			return finishSendError(ic, req, args, err)
		}
	}
	var uio usermem.IO
	if args.FixedBuf {
		fb, err := req.ResolveFixedBuffer(ic.Ctx, args.BufIndex)
		if err != nil {
			return finishSendError(ic, req, args, err)
		}
		uio = fb.IO
	} else {
		uio, err = req.ActiveMM()
		if err != nil {
			return finishSendError(ic, req, args, err)
		}
	}

	var controlMessages socket.ControlMessages
	if args.ControlLen > 0 && !args.ControlSent {
		ctrlIO, err := req.ActiveMM()
		if err != nil {
			return finishSendError(ic, req, args, err)
		}
		if args.ControlAddr == 0 {
			return finishSendError(ic, req, args, linuxerr.EFAULT)
		}
		controlData := make([]byte, args.ControlLen)
		if _, err := ctrlIO.CopyIn(ic.Ctx, args.ControlAddr, controlData, usermem.IOOpts{}); err != nil {
			return finishSendError(ic, req, args, linuxerr.EFAULT)
		}
		controlMessages, err = control.Parse(ic.Task, s, controlData, ic.Task.Arch().Width())
		if err != nil {
			return finishSendError(ic, req, args, err)
		}
	} else {
		controlMessages = socket.ControlMessages{Unix: control.New(ic.Task, s)}
	}

	src := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	dontWait := args.MsgFlags&linux.MSG_DONTWAIT != 0
	wantWaitAll := args.MsgFlags&linux.MSG_WAITALL != 0
	waitAll := wantWaitAll && !dontWait && isStreamSocket(s)
	sendFlags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT

	n, se := s.SendMsg(ic.Task, src, args.To, sendFlags, false, ktime.Time{}, controlMessages)
	// When n > 0, the socket consumed controlMessages on the first written
	// segment even if a subsequent segment returned EWOULDBLOCK. Release only
	// when no bytes were accepted (error or zero-length message).
	if n == 0 {
		controlMessages.Release(ic.Ctx)
	}
	if n > 0 {
		args.Done += int64(n)
		args.Ranges = dropAddrRanges(args.Ranges, int64(n))
		args.ControlSent = true
		args.ControlLen = 0
		if waitAll && args.Done < args.Requested {
			if se != nil {
				err := se.ToError()
				if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					return finishSendResult(ic, req, args, args.Done, true)
				}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		// Linux v6.12 io_uring/net.c sets min_ret only when MSG_WAITALL is set.
		shortIO := wantWaitAll && args.Requested > 0 && args.Done < args.Requested
		return finishSendResult(ic, req, args, args.Done, shortIO)
	}

	if se == nil {
		shortIO := wantWaitAll && args.Requested > 0 && args.Done < args.Requested
		return finishSendResult(ic, req, args, args.Done, shortIO)
	}
	err = se.ToError()
	if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		if dontWait {
			if args.Done > 0 {
				return finishSendResult(ic, req, args, args.Done, wantWaitAll && args.Done < args.Requested)
			}
			return finishSendError(ic, req, args, linuxerr.EAGAIN)
		}
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}
	if args.Done > 0 {
		return finishSendResult(ic, req, args, args.Done, wantWaitAll && args.Done < args.Requested)
	}
	return finishSendError(ic, req, args, err)
}

// --- IORING_OP_RECV ---

func prepIOUringRecv(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:781 (io_recvmsg_prep) rejects nonzero addr2
	// or file_index while ignoring buf_index when IOSQE_BUFFER_SELECT is unset.
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	ioprio := sqe.IoPrio
	if ioprio&^ioUringRecvAllowedIOPrio != 0 {
		return linuxerr.EINVAL
	}
	msgFlags := int32(sqe.OpFlags())
	if msgFlags&^ioUringRecvAllowedFlags != 0 {
		return linuxerr.EINVAL
	}

	bufSelect := sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0
	multishot := ioprio&linux.IORING_RECV_MULTISHOT != 0
	if multishot {
		if !bufSelect || sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 || msgFlags&linux.MSG_WAITALL != 0 {
			return linuxerr.EINVAL
		}
	}

	length := uint64(sqe.Len)
	if length > maxIOUringRWCount {
		length = maxIOUringRWCount
	}

	var ranges []hostarch.AddrRange
	if !bufSelect {
		if length > 0 {
			ar, ok := hostarch.Addr(sqe.AddrOrSpliceOff).ToRange(length)
			if !ok {
				return linuxerr.EFAULT
			}
			ranges = []hostarch.AddrRange{ar}
		}
	}

	pollFirst := ioprio&linux.IORING_RECVSEND_POLL_FIRST != 0

	req.SetArgs(&recvArgs{
		Ranges:       ranges,
		MsgFlags:     msgFlags,
		Requested:    totalRangeBytes(ranges),
		BufferSelect: bufSelect,
		Multishot:    multishot,
		MaxLen:       uint32(length),
		PollFirst:    pollFirst,
	})
	return nil
}

func cancelIOUringRecv(_ context.Context, req *iouring.Request, _ bool) (iouring.Result, bool) {
	args, ok := req.Args().(*recvArgs)
	if !ok || args == nil || args.Done <= 0 {
		return iouring.Result{}, false
	}
	return iouring.Result{
		Res:     int32(args.Done),
		Flags:   args.SelectedBufFlags,
		ShortIO: true,
	}, true
}

func issueIOUringRecv(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	args, ok := req.Args().(*recvArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux v6.12 io_recv tests IORING_RECVSEND_POLL_FIRST before
	// sock_from_file (io_uring/net.c:1138-1144).
	if args.PollFirst {
		if err := pollFirstResult(ic.Ctx, req, &args.Polled, args.MsgFlags&linux.MSG_DONTWAIT != 0, args.Multishot); err != nil {
			return iouring.Result{Err: err}
		}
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
		return issueIOUringRecvMultishot(ic, req, file, s, uio, args)
	}

	dontWait := args.MsgFlags&linux.MSG_DONTWAIT != 0
	peek := args.MsgFlags&linux.MSG_PEEK != 0
	stream := isStreamSocket(s)
	wantWaitAll := args.MsgFlags&linux.MSG_WAITALL != 0
	waitAll := wantWaitAll && !dontWait && !peek && stream

	if args.BufferSelect && !args.BufCommitted {
		// Defer buffer selection until the socket reports readiness (Section 5.3).
		if file.Readiness(eventMaskRead)&eventMaskRead == 0 {
			if dontWait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		maxLen := int(args.MaxLen)
		if maxLen == 0 {
			maxLen = maxIOUringRWCount
		}
		ar, err := ic.Ring.SelectBuffer(ic, req, maxLen)
		if err != nil {
			return iouring.Result{Err: err}
		}
		args.Ranges = []hostarch.AddrRange{ar}
		args.Requested = int64(ar.Length())
	}

	dst := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	recvFlags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT
	n, mflags, _, _, cms, se := s.RecvMsg(ic.Task, dst, recvFlags, false, ktime.Time{}, false, 0)
	cms.Release(ic.Task)

	if se != nil {
		if args.BufferSelect && !args.BufCommitted {
			ic.Ring.RecycleBuffer(req)
			args.Ranges = nil
			args.Requested = 0
		}
		err := se.ToError()
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			if dontWait {
				if args.Done > 0 {
					return iouring.Result{Res: int32(args.Done), Flags: args.SelectedBufFlags, ShortIO: wantWaitAll && args.Done < args.Requested}
				}
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		if args.Done > 0 {
			return iouring.Result{Res: int32(args.Done), Flags: args.SelectedBufFlags, ShortIO: wantWaitAll && args.Done < args.Requested}
		}
		return iouring.Result{Err: err}
	}

	// Stream EOF on first chunk: recycle unused provided buffer.
	if stream && n == 0 && args.Done == 0 {
		if args.BufferSelect && !args.BufCommitted {
			ic.Ring.RecycleBuffer(req)
		}
		return iouring.Result{Res: 0, ShortIO: wantWaitAll && args.Requested > 0}
	}

	if args.BufferSelect && !args.BufCommitted {
		args.SelectedBufFlags = ic.Ring.CommitBuffer(req)
		args.BufCommitted = true
	}

	if n > 0 {
		args.Done += int64(n)
		args.Ranges = dropAddrRanges(args.Ranges, int64(n))
	}
	if waitAll && n > 0 && args.Done < args.Requested {
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}

	cqeFlags := args.SelectedBufFlags
	if args.MsgFlags&linux.MSG_ERRQUEUE == 0 && (args.Done > 0 || !stream) && socketHasMoreData(ic.Task, file, s) {
		cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
	}
	// Linux v6.12 io_uring/net.c sets min_ret only when MSG_WAITALL is set.
	shortIO := wantWaitAll && ((args.Requested > 0 && args.Done < args.Requested) || mflags&linux.MSG_TRUNC != 0)
	return iouring.Result{
		Res:     int32(args.Done),
		Flags:   cqeFlags,
		ShortIO: shortIO,
	}
}

func issueIOUringRecvMultishot(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, uio usermem.IO, args *recvArgs) iouring.Result {
	stream := isStreamSocket(s)
	dontWait := args.MsgFlags&linux.MSG_DONTWAIT != 0
	recvFlags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT
	maxLen := int(args.MaxLen)
	if maxLen == 0 {
		maxLen = maxIOUringRWCount
	}

	postedAny := false
	for range maxNetMultishotBatch {
		if req.Cancelled() {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ECANCELED}
		}
		// Match Linux v6.12 io_uring/net.c:1151-1158: select a provided buffer
		// before testing socket readiness so an exhausted buffer group
		// terminates multishot RECV with -ENOBUFS without IORING_CQE_F_MORE.
		ar, err := ic.Ring.SelectBuffer(ic, req, maxLen)
		if err != nil {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}
		if file.Readiness(eventMaskRead)&eventMaskRead == 0 {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			if dontWait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		dst := usermem.IOSequence{
			IO:    uio,
			Addrs: hostarch.AddrRangeSeqOf(ar),
		}
		n, _, _, _, cms, se := s.RecvMsg(ic.Task, dst, recvFlags, false, ktime.Time{}, false, 0)
		cms.Release(ic.Task)
		if se != nil {
			ic.Ring.RecycleBuffer(req)
			err := se.ToError()
			if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				if dontWait {
					return iouring.Result{Err: linuxerr.EAGAIN}
				}
				return iouring.Result{Err: linuxerr.ErrWouldBlock}
			}
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}

		// Stream EOF terminates multishot with Res=0 and no F_BUFFER or F_MORE.
		if stream && n == 0 {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Res: 0}
		}

		cqeFlags := ic.Ring.CommitBuffer(req)
		if args.MsgFlags&linux.MSG_ERRQUEUE == 0 && socketHasMoreData(ic.Task, file, s) {
			cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
		}
		posted, full := ic.Ring.PostMultishotCQE(ic, req, int32(n), cqeFlags)
		if full {
			return iouring.Result{Res: int32(n), Flags: cqeFlags}
		}
		if posted {
			postedAny = true
		}
	}

	if postedAny {
		ic.Ring.NotifyMultishot(ic, req)
	}
	// Re-enter once after hitting maxNetMultishotBatch so an exhausted buffer
	// group still posts its terminal -ENOBUFS even when the socket is drained.
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// --- IORING_OP_RECVMSG ---

func prepIOUringRecvMsg(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.12 io_uring/net.c:781 (io_recvmsg_prep) rejects nonzero addr2 or
	// file_index and leaves sqe->len unvalidated because liburing
	// io_uring_prep_recvmsg sets len=1.
	if sqe.OffOrAddrOrCmdOp != 0 || sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	ioprio := sqe.IoPrio
	if ioprio&^ioUringRecvAllowedIOPrio != 0 {
		return linuxerr.EINVAL
	}
	msgFlags := int32(sqe.OpFlags())
	if msgFlags&^ioUringRecvMsgAllowedFlags != 0 {
		return linuxerr.EINVAL
	}

	bufSelect := sqe.Flags&linux.IOSQE_BUFFER_SELECT != 0
	multishot := ioprio&linux.IORING_RECV_MULTISHOT != 0
	if multishot {
		if !bufSelect || sqe.Flags&linux.IOSQE_CQE_SKIP_SUCCESS != 0 || msgFlags&linux.MSG_WAITALL != 0 {
			return linuxerr.EINVAL
		}
	}

	var msg MessageHeader64
	rawHdr := make([]byte, msg.SizeBytes())
	if _, err := pc.CopyInBytes(hostarch.Addr(sqe.AddrOrSpliceOff), rawHdr); err != nil {
		return linuxerr.EFAULT
	}
	msg.UnmarshalUnsafe(rawHdr)

	if msg.ControlLen > maxControlLen {
		return linuxerr.ENOBUFS
	}

	var (
		ranges []hostarch.AddrRange
		maxLen uint32
	)
	switch {
	case multishot:
		// Linux v6.12 io_recvmsg_prep_multishot requires template msghdr to
		// leave Name, Iov, IovLen, and Control zero.
		if msg.Name != 0 || msg.Iov != 0 || msg.IovLen != 0 || msg.Control != 0 {
			return linuxerr.EINVAL
		}
	case bufSelect:
		// Single-shot RECVMSG with IOSQE_BUFFER_SELECT uses msg_iovlen == 1
		// and reads max length from iov[0].iov_len (iov_base is ignored).
		if msg.IovLen != 1 {
			return linuxerr.EINVAL
		}
		var rawIov [16]byte
		if _, err := pc.CopyInBytes(hostarch.Addr(msg.Iov), rawIov[:]); err != nil {
			return linuxerr.EFAULT
		}
		iovLen := hostarch.ByteOrder.Uint64(rawIov[8:16])
		if int64(iovLen) < 0 {
			return linuxerr.EINVAL
		}
		if iovLen > maxIOUringRWCount {
			iovLen = maxIOUringRWCount
		}
		maxLen = uint32(iovLen)
	default:
		if msg.IovLen > linux.UIO_MAXIOV {
			return linuxerr.EMSGSIZE
		}
		if err := req.ChargePrepBytes(msg.IovLen * 16); err != nil {
			return err
		}
		var err error
		ranges, err = pc.CopyInIovecs(hostarch.Addr(msg.Iov), int(msg.IovLen))
		if err != nil {
			return err
		}
	}

	pollFirst := ioprio&linux.IORING_RECVSEND_POLL_FIRST != 0

	// Linux net/socket.c:__copy_msghdr clears msg_namelen when msg_name is
	// NULL on single-shot recvmsg; multishot uses NameLen as the template
	// output size while requiring Name == 0.
	nameLen := msg.NameLen
	if !multishot && msg.Name == 0 {
		nameLen = 0
	}

	req.SetArgs(&recvMsgArgs{
		MsgAddr:      hostarch.Addr(sqe.AddrOrSpliceOff),
		NameAddr:     hostarch.Addr(msg.Name),
		NameLen:      nameLen,
		ControlAddr:  hostarch.Addr(msg.Control),
		ControlLen:   msg.ControlLen,
		OrigMsgFlags: msg.Flags,
		Ranges:       ranges,
		MsgFlags:     msgFlags,
		Requested:    totalRangeBytes(ranges),
		BufferSelect: bufSelect,
		Multishot:    multishot,
		MaxLen:       maxLen,
		PollFirst:    pollFirst,
	})
	return nil
}

func cancelIOUringRecvMsg(_ context.Context, req *iouring.Request, _ bool) (iouring.Result, bool) {
	args, ok := req.Args().(*recvMsgArgs)
	if !ok || args == nil || args.Done <= 0 {
		return iouring.Result{}, false
	}
	// Linux v6.12 io_uring/net.c:io_sendrecv_fail returns partial done_io
	// without writing msghdr back to user space.
	return iouring.Result{
		Res:     int32(args.Done),
		Flags:   args.SelectedBufFlags,
		ShortIO: true,
	}, true
}

func issueIOUringRecvMsg(ic *iouring.IssueContext, req *iouring.Request) iouring.Result {
	if ic.Task == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	args, ok := req.Args().(*recvMsgArgs)
	if !ok || args == nil {
		return iouring.Result{Err: linuxerr.EINVAL}
	}
	// Linux v6.12 io_recvmsg resolves the socket before it tests
	// IORING_RECVSEND_POLL_FIRST (io_uring/net.c:984-990).
	file, s, err := resolveSocketFile(req)
	if err != nil {
		return iouring.Result{Err: err}
	}
	if args.PollFirst {
		if err := pollFirstResult(ic.Ctx, req, &args.Polled, args.MsgFlags&linux.MSG_DONTWAIT != 0, args.Multishot); err != nil {
			return iouring.Result{Err: err}
		}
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

	if args.Multishot {
		return issueIOUringRecvMsgMultishot(ic, req, file, s, uio, args)
	}

	dontWait := args.MsgFlags&linux.MSG_DONTWAIT != 0
	peek := args.MsgFlags&linux.MSG_PEEK != 0
	stream := isStreamSocket(s)
	wantWaitAll := args.MsgFlags&linux.MSG_WAITALL != 0
	waitAll := wantWaitAll && !dontWait && !peek && stream

	if args.BufferSelect && !args.BufCommitted {
		if file.Readiness(eventMaskRead)&eventMaskRead == 0 {
			if dontWait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		maxLen := int(args.MaxLen)
		if maxLen == 0 {
			maxLen = maxIOUringRWCount
		}
		ar, err := ic.Ring.SelectBuffer(ic, req, maxLen)
		if err != nil {
			return iouring.Result{Err: err}
		}
		args.Ranges = []hostarch.AddrRange{ar}
		args.Requested = int64(ar.Length())
	}

	dst := usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(args.Ranges),
	}
	wantName := args.NameLen != 0 && args.Done == 0
	ctrlCap := args.ControlLen
	if args.Done > 0 {
		ctrlCap = 0
	}
	recvFlags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT

	n, mflags, sender, senderLen, cms, se := s.RecvMsg(ic.Task, dst, recvFlags, false, ktime.Time{}, wantName, ctrlCap)
	defer cms.Release(ic.Task)

	if se != nil {
		if args.BufferSelect && !args.BufCommitted {
			ic.Ring.RecycleBuffer(req)
			args.Ranges = nil
			args.Requested = 0
		}
		err := se.ToError()
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			if dontWait {
				if args.Done > 0 {
					if werr := writeBackRecvMsgHeader(ic.Ctx, uio, args, nil, 0, nil, 0); werr != nil {
						return iouring.Result{Err: werr}
					}
					return iouring.Result{Res: int32(args.Done), Flags: args.SelectedBufFlags, ShortIO: wantWaitAll && args.Done < args.Requested}
				}
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		if args.Done > 0 {
			if werr := writeBackRecvMsgHeader(ic.Ctx, uio, args, nil, 0, nil, 0); werr != nil {
				return iouring.Result{Err: werr}
			}
			return iouring.Result{Res: int32(args.Done), Flags: args.SelectedBufFlags, ShortIO: wantWaitAll && args.Done < args.Requested}
		}
		return iouring.Result{Err: err}
	}

	controlData, mflags := packRecvControlMessages(ic.Task, s, cms, args.MsgFlags, ctrlCap, mflags)

	if stream && n == 0 && len(controlData) == 0 && args.Done == 0 {
		if args.BufferSelect && !args.BufCommitted {
			ic.Ring.RecycleBuffer(req)
		}
		if err := writeBackRecvMsgHeader(ic.Ctx, uio, args, sender, senderLen, controlData, mflags); err != nil {
			return iouring.Result{Err: err}
		}
		return iouring.Result{Res: 0, ShortIO: wantWaitAll && args.Requested > 0}
	}

	if args.BufferSelect && !args.BufCommitted {
		args.SelectedBufFlags = ic.Ring.CommitBuffer(req)
		args.BufCommitted = true
	}

	if n > 0 {
		args.Done += int64(n)
		args.Ranges = dropAddrRanges(args.Ranges, int64(n))
	}

	// Stop MSG_WAITALL immediately if any control data arrived so SCM_RIGHTS
	// and credentials are never coalesced across separate stream segments.
	if waitAll && n > 0 && len(controlData) == 0 && args.Done < args.Requested {
		return iouring.Result{Err: linuxerr.ErrWouldBlock}
	}

	if err := writeBackRecvMsgHeader(ic.Ctx, uio, args, sender, senderLen, controlData, mflags); err != nil {
		return iouring.Result{Err: err}
	}

	cqeFlags := args.SelectedBufFlags
	if args.MsgFlags&linux.MSG_ERRQUEUE == 0 && (args.Done > 0 || !stream) && socketHasMoreData(ic.Task, file, s) {
		cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
	}
	// Linux v6.12 io_uring/net.c sets min_ret only when MSG_WAITALL is set.
	shortIO := wantWaitAll && ((args.Requested > 0 && args.Done < args.Requested) || mflags&(linux.MSG_TRUNC|linux.MSG_CTRUNC) != 0)
	return iouring.Result{
		Res:     int32(args.Done),
		Flags:   cqeFlags,
		ShortIO: shortIO,
	}
}

func writeBackRecvMsgHeader(ctx context.Context, uio usermem.IO, args *recvMsgArgs, sender linux.SockAddr, senderLen uint32, controlData []byte, mflags int) error {
	if args.NameLen != 0 {
		if err := writeRecvMsgNameIO(ctx, uio, sender, senderLen, args.NameAddr, args.NameLen, args.MsgAddr+nameLenOffset); err != nil {
			return err
		}
	}
	if args.ControlLen != 0 || len(controlData) > 0 {
		var ctrlLenBuf [8]byte
		hostarch.ByteOrder.PutUint64(ctrlLenBuf[:], uint64(len(controlData)))
		if _, err := uio.CopyOut(ctx, args.MsgAddr+controlLenOffset, ctrlLenBuf[:], usermem.IOOpts{}); err != nil {
			return linuxerr.EFAULT
		}
		if len(controlData) > 0 {
			if _, err := uio.CopyOut(ctx, args.ControlAddr, controlData, usermem.IOOpts{}); err != nil {
				return linuxerr.EFAULT
			}
		}
	}
	var flagsBuf [4]byte
	hostarch.ByteOrder.PutUint32(flagsBuf[:], uint32(int32(mflags)))
	if _, err := uio.CopyOut(ctx, args.MsgAddr+flagsOffset, flagsBuf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

func issueIOUringRecvMsgMultishot(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, uio usermem.IO, args *recvMsgArgs) iouring.Result {
	stream := isStreamSocket(s)
	dontWait := args.MsgFlags&linux.MSG_DONTWAIT != 0
	recvFlags := int(args.MsgFlags&^linux.MSG_WAITALL) | linux.MSG_DONTWAIT
	hdrSize := uint64((*linux.IOUringRecvmsgOut)(nil).SizeBytes())
	metaLen := hdrSize + uint64(args.NameLen) + args.ControlLen

	postedAny := false
	for range maxNetMultishotBatch {
		if req.Cancelled() {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ECANCELED}
		}
		// Match Linux v6.12 io_uring/net.c:997-1003: select a provided buffer
		// before testing socket readiness so an exhausted group posts -ENOBUFS.
		ar, err := ic.Ring.SelectBuffer(ic, req, maxIOUringRWCount)
		if err != nil {
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}
		if file.Readiness(eventMaskRead)&eventMaskRead == 0 {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			if dontWait {
				return iouring.Result{Err: linuxerr.EAGAIN}
			}
			return iouring.Result{Err: linuxerr.ErrWouldBlock}
		}
		bufLen := uint64(ar.Length())
		if bufLen < metaLen {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.ENOBUFS}
		}

		payloadStart, ok := ar.Start.AddLength(metaLen)
		if !ok {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.EFAULT}
		}
		payloadCap := bufLen - metaLen
		payloadAR, ok := payloadStart.ToRange(payloadCap)
		if !ok {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.EFAULT}
		}
		dst := usermem.IOSequence{
			IO:    uio,
			Addrs: hostarch.AddrRangeSeqOf(payloadAR),
		}

		n, mflags, sender, senderLen, cms, se := s.RecvMsg(ic.Task, dst, recvFlags, false, ktime.Time{}, args.NameLen != 0, args.ControlLen)
		if se != nil {
			cms.Release(ic.Task)
			ic.Ring.RecycleBuffer(req)
			err := se.ToError()
			if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				if dontWait {
					return iouring.Result{Err: linuxerr.EAGAIN}
				}
				return iouring.Result{Err: linuxerr.ErrWouldBlock}
			}
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: err}
		}

		controlData, mflags := packRecvControlMessages(ic.Task, s, cms, args.MsgFlags, args.ControlLen, mflags)
		cms.Release(ic.Task)

		// Stream EOF with no ancillary data terminates multishot cleanly.
		if stream && n == 0 && len(controlData) == 0 {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Res: 0}
		}

		outHdr := linux.IOUringRecvmsgOut{
			Namelen:    senderLen,
			Controllen: uint32(len(controlData)),
			Payloadlen: uint32(n),
			Flags:      uint32(mflags),
		}
		var rawOut [16]byte
		outHdr.MarshalBytes(rawOut[:])
		if _, err := uio.CopyOut(ic.Ctx, ar.Start, rawOut[:], usermem.IOOpts{}); err != nil {
			ic.Ring.RecycleBuffer(req)
			if postedAny {
				ic.Ring.NotifyMultishot(ic, req)
			}
			return iouring.Result{Err: linuxerr.EFAULT}
		}
		if args.NameLen != 0 && sender != nil {
			encoded := marshalSockAddrBytes(sender)
			copyLen := min(args.NameLen, senderLen, uint32(len(encoded)))
			if copyLen > 0 {
				nameAddr, _ := ar.Start.AddLength(hdrSize)
				if _, err := uio.CopyOut(ic.Ctx, nameAddr, encoded[:copyLen], usermem.IOOpts{}); err != nil {
					ic.Ring.RecycleBuffer(req)
					if postedAny {
						ic.Ring.NotifyMultishot(ic, req)
					}
					return iouring.Result{Err: linuxerr.EFAULT}
				}
			}
		}
		if len(controlData) > 0 {
			ctrlAddr, _ := ar.Start.AddLength(hdrSize + uint64(args.NameLen))
			if _, err := uio.CopyOut(ic.Ctx, ctrlAddr, controlData, usermem.IOOpts{}); err != nil {
				ic.Ring.RecycleBuffer(req)
				if postedAny {
					ic.Ring.NotifyMultishot(ic, req)
				}
				return iouring.Result{Err: linuxerr.EFAULT}
			}
		}

		payloadCopied := min(uint64(n), payloadCap)
		totalWritten := int32(metaLen + payloadCopied)

		cqeFlags := ic.Ring.CommitBuffer(req)
		if args.MsgFlags&linux.MSG_ERRQUEUE == 0 && socketHasMoreData(ic.Task, file, s) {
			cqeFlags |= linux.IORING_CQE_F_SOCK_NONEMPTY
		}
		posted, full := ic.Ring.PostMultishotCQE(ic, req, totalWritten, cqeFlags)
		if full {
			return iouring.Result{Res: totalWritten, Flags: cqeFlags}
		}
		if posted {
			postedAny = true
		}
	}

	if postedAny {
		ic.Ring.NotifyMultishot(ic, req)
	}
	// Re-enter once after hitting maxNetMultishotBatch so an exhausted buffer
	// group still posts its terminal -ENOBUFS even when the socket is drained.
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}
