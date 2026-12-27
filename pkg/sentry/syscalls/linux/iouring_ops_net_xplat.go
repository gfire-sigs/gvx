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
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// maxNetMultishotBatch bounds consecutive multishot accepts or receives
	// per task-work pass so a flooded socket cannot starve other task work.
	maxNetMultishotBatch = 64

	// maxIOUringSockAddrLen is sizeof(struct sockaddr_storage), the limit
	// that Linux move_addr_to_kernel applies.
	maxIOUringSockAddrLen = 128
)

func init() {
	registerIOUringSocketOps()
	registerIOUringSendOps()
	registerIOUringRecvOps()
}

func registerIOUringSocketOps() {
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
		// PollMask stays zero: the first issue sends the SYN, and only an
		// EINPROGRESS result arms eventMaskWrite.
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
}

func registerIOUringSendOps() {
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
}

func registerIOUringRecvOps() {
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

// checkTaskFDTable reports whether an SCM_RIGHTS body of req may use the
// current descriptor table of ic.Task. After unshare(CLONE_FILES) that is the
// new table, as in Linux task work. After execve it fails with ECANCELED
// (Invariant LC-10). A Linux SQPOLL thread keeps the table of the ring
// creator, which control data cannot name here, so an SQPOLL request fails
// with ECANCELED once the task has left that table.
func checkTaskFDTable(ic *iouring.IssueContext, req *iouring.Request) error {
	if ic.Task == nil {
		return linuxerr.EINVAL
	}
	current, err := req.InstallFDTable(ic.Task)
	if err != nil {
		return err
	}
	if captured := req.FDTable(); ic.Ring.IsSQPoll() && captured != nil && current != captured {
		return linuxerr.ECANCELED
	}
	return nil
}

// pollFirstResult implements IORING_RECVSEND_POLL_FIRST and
// IORING_ACCEPT_POLL_FIRST. It returns nil when req may attempt the
// operation, and otherwise the result of this issue.
//
// Linux v6.18 returns -EAGAIN from an issue before REQ_F_POLLED is set. Only
// an IOSQE_ASYNC multishot request that arms first has REQ_F_POLLED at its
// first issue (io_uring/io_uring.c:1827-1832). With REQ_F_NOWAIT
// (MSG_DONTWAIT or IORING_ACCEPT_DONTWAIT) the -EAGAIN is final
// (io_uring.c:1856 and 1924). On a file that cannot poll,
// io_arm_poll_handler aborts before it sets REQ_F_POLLED (poll.c:731), the
// io-wq retry returns -EAGAIN again, and io_wq_submit_work fails a
// multishot request with EBADFD (io_uring.c:1824-1826). Otherwise Linux
// arms poll and issues again once the file is ready or registration fails.
//
// The engine follows the same order. It issues a request before it arms,
// except for the IOSQE_ASYNC multishot request above. The first issue here
// therefore returns ErrWouldBlock, the engine arms, and the next issue
// proceeds.
func pollFirstResult(ctx context.Context, req *iouring.Request, polled *bool, nowait, multishot bool) error {
	if *polled || req.PollArmed() {
		*polled = true
		return nil
	}
	*polled = true
	if nowait {
		return linuxerr.EAGAIN
	}
	if !iouring.FileCanPoll(ctx, req.File()) {
		if multishot {
			return linuxerr.EBADFD
		}
		return linuxerr.EAGAIN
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

// resolveSocketFile returns the file and the socket of req.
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

// copyInSockAddrPrep copies a socket address at submission. As Linux
// move_addr_to_kernel does, it takes a signed 32-bit length, accepts 0, and
// refuses more than sizeof(struct sockaddr_storage).
func copyInSockAddrPrep(pc iouring.PrepContext, req *iouring.Request, addr hostarch.Addr, addrLen int32) ([]byte, error) {
	if addrLen < 0 || addrLen > maxIOUringSockAddrLen {
		return nil, linuxerr.EINVAL
	}
	if addrLen == 0 {
		return nil, nil
	}
	if err := req.ChargePrepBytes(uint64(addrLen)); err != nil {
		return nil, err
	}
	buf := make([]byte, addrLen)
	if _, err := pc.CopyInBytes(addr, buf); err != nil {
		return nil, linuxerr.EFAULT
	}
	return buf, nil
}

// netUserRange returns the data range [addr, addr+length) as Linux
// import_ubuf does: it truncates length to MAX_RW_COUNT and returns EFAULT
// for a range outside user memory.
func netUserRange(pc iouring.PrepContext, addr hostarch.Addr, length uint32) ([]hostarch.AddrRange, error) {
	n := uint64(min(length, maxIOUringRWCount))
	if n == 0 {
		return nil, nil
	}
	if !pc.AccessOK(addr, n) {
		return nil, linuxerr.EFAULT
	}
	ar, ok := hostarch.UntaggedUserAddr(addr).ToRange(n)
	if !ok {
		return nil, linuxerr.EFAULT
	}
	return []hostarch.AddrRange{ar}, nil
}

// copyInMsghdr copies a struct msghdr. As Linux __copy_msghdr does, it refuses
// a negative msg_namelen unless msg_name is NULL. It returns msg_namelen as
// the guest wrote it, because a multishot RECVMSG reserves that many bytes.
func copyInMsghdr(pc iouring.PrepContext, addr hostarch.Addr) (MessageHeader64, error) {
	var msg MessageHeader64
	raw := make([]byte, msg.SizeBytes())
	if _, err := pc.CopyInBytes(addr, raw); err != nil {
		return msg, linuxerr.EFAULT
	}
	msg.UnmarshalUnsafe(raw)
	if msg.Name != 0 && int32(msg.NameLen) < 0 {
		return msg, linuxerr.EINVAL
	}
	return msg, nil
}

// copyInMsgIovecs copies the iovecs of msg at submission.
func copyInMsgIovecs(pc iouring.PrepContext, req *iouring.Request, msg *MessageHeader64) ([]hostarch.AddrRange, error) {
	if msg.IovLen > linux.UIO_MAXIOV {
		return nil, linuxerr.EMSGSIZE
	}
	if err := req.ChargePrepBytes(msg.IovLen * 16); err != nil {
		return nil, err
	}
	return pc.CopyInIovecs(hostarch.Addr(msg.Iov), int(msg.IovLen))
}

// netRetriesPartial reports whether MSG_WAITALL continues a partial transfer
// on s, as Linux io_net_retry decides.
func netRetriesPartial(s socket.Socket) bool {
	_, skType, _ := s.Type()
	return skType == linux.SOCK_STREAM || skType == linux.SOCK_SEQPACKET
}

func isStreamSocket(s socket.Socket) bool {
	_, skType, _ := s.Type()
	return skType == linux.SOCK_STREAM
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

// netWouldBlock returns EAGAIN for a nonblocking request. For any other
// request it returns ErrWouldBlock, so the engine arms a poll.
func netWouldBlock(dontWait bool) iouring.Result {
	if dontWait {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}

// netStep tells runNetMultishot how a multishot request continues after one
// result.
type netStep int

const (
	// netStepFinal ends the request with the result.
	netStepFinal netStep = iota
	// netStepAgain posts the result and tries again at once.
	netStepAgain
	// netStepWait posts the result and waits for the next readiness event.
	netStepWait
)

// runNetMultishot calls step until it waits, fails, or returns netStepFinal.
// Every other result posts a CQE with IORING_CQE_F_MORE. A full CQ ends the
// request with the last result. With nowait, the request ends with EAGAIN
// where it would wait or yield.
func runNetMultishot(ic *iouring.IssueContext, req *iouring.Request, nowait bool, step func() (iouring.Result, netStep)) iouring.Result {
	postedAny := false
	notify := func() {
		if postedAny {
			ic.Ring.NotifyMultishot(ic, req)
		}
	}
	for range maxNetMultishotBatch {
		if req.Cancelled() {
			notify()
			return iouring.Result{Err: linuxerr.ECANCELED}
		}
		res, next := step()
		if next == netStepFinal || res.Err != nil {
			notify()
			return res
		}
		posted, full := ic.Ring.PostMultishotCQE(ic, req, res.Res, res.Flags)
		if full {
			return res
		}
		postedAny = postedAny || posted
		if next == netStepWait {
			notify()
			return netWouldBlock(nowait)
		}
	}
	notify()
	if nowait {
		return iouring.Result{Err: linuxerr.EAGAIN}
	}
	// The last step asked for another attempt, and no new readiness event
	// has to follow, so issue again after other task work.
	req.MarkRetryPending()
	return iouring.Result{Err: linuxerr.ErrWouldBlock}
}
