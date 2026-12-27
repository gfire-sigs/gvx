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
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const ioUringAcceptAllowedIOPrio = linux.IORING_ACCEPT_MULTISHOT |
	linux.IORING_ACCEPT_DONTWAIT |
	linux.IORING_ACCEPT_POLL_FIRST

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

// prepIOUringSocket mirrors Linux v6.18 io_socket_prep, which reads only the
// low 32 bits of sqe.off and does not test IOSQE_FIXED_FILE.
func prepIOUringSocket(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	if sqe.AddrOrSpliceOff != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 {
		return linuxerr.EINVAL
	}
	stype := int32(uint32(sqe.OffOrAddrOrCmdOp))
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

func prepIOUringBind(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.18 io_bind_prep: addr=sockaddr, addr2(off)=addrlen.
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 ||
		sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	addr, err := copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff), int32(uint32(sqe.OffOrAddrOrCmdOp)))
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

func prepIOUringListen(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.18 io_listen_prep: len=backlog.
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
	backlog := min(args.Backlog, maxListenBacklog) + 1
	if se := s.Listen(ic.Task, int(backlog)); se != nil {
		return iouring.Result{Err: se.ToError()}
	}
	return iouring.Result{Res: 0}
}

func prepIOUringShutdown(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.18 io_shutdown_prep: len=how.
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

func prepIOUringConnect(pc iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
	// Linux v6.18 io_connect_prep: addr=sockaddr, addr2(off)=addrlen.
	if sqe.Len != 0 || sqe.OpFlags() != 0 || sqe.BufIndexOrGroup != 0 ||
		sqe.SpliceFDOrFileIndex() != 0 {
		return linuxerr.EINVAL
	}
	addr, err := copyInSockAddrPrep(pc, req, hostarch.Addr(sqe.AddrOrSpliceOff), int32(uint32(sqe.OffOrAddrOrCmdOp)))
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
	// (Linux v6.18 io_connect).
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

// prepIOUringAccept mirrors Linux v6.18 io_accept_prep. It accepts
// IOSQE_CQE_SKIP_SUCCESS on a multishot request, which suppresses only a
// successful final CQE.
func prepIOUringAccept(_ iouring.PrepContext, sqe *linux.IOUringSqe, req *iouring.Request) error {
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
	multishot := ioprio&linux.IORING_ACCEPT_MULTISHOT != 0
	fileIndex := uint32(sqe.SpliceFDOrFileIndex())
	if fileIndex != 0 {
		if acceptFlags&linux.SOCK_CLOEXEC != 0 {
			return linuxerr.EINVAL
		}
		if multishot && fileIndex != linux.IORING_FILE_INDEX_ALLOC {
			return linuxerr.EINVAL
		}
	}
	req.SetArgs(&acceptArgs{
		Addr:        hostarch.Addr(sqe.AddrOrSpliceOff),
		AddrLen:     hostarch.Addr(sqe.OffOrAddrOrCmdOp),
		AcceptFlags: acceptFlags,
		FileIndex:   fileIndex,
		Multishot:   multishot,
		DontWait:    ioprio&linux.IORING_ACCEPT_DONTWAIT != 0,
		PollFirst:   ioprio&linux.IORING_ACCEPT_POLL_FIRST != 0,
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
	if !args.Multishot {
		return acceptIOUringOnce(ic, req, file, s, args)
	}
	// Every step tries again until accept itself fails with EAGAIN, which
	// IORING_ACCEPT_DONTWAIT makes final.
	return runNetMultishot(ic, req, false, func() (iouring.Result, netStep) {
		return acceptIOUringOnce(ic, req, file, s, args), netStepAgain
	})
}

// acceptIOUringOnce accepts one connection without blocking. It installs the
// connection as a descriptor or as a direct descriptor.
func acceptIOUringOnce(ic *iouring.IssueContext, req *iouring.Request, file *vfs.FileDescription, s socket.Socket, args *acceptArgs) iouring.Result {
	peerRequested := args.Addr != 0
	nfd, peer, peerLen, se := s.Accept(ic.Task, peerRequested, int(args.AcceptFlags), false /* blocking */)
	if se != nil {
		err := se.ToError()
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return netWouldBlock(args.DontWait)
		}
		return iouring.Result{Err: err}
	}
	if peerRequested {
		if err := writeAcceptPeer(ic, req, peer, peerLen, args); err != nil {
			if f := ic.Task.FDTable().Remove(ic.Task, nfd); f != nil {
				f.DecRef(ic.Ctx)
			}
			return iouring.Result{Err: err}
		}
	}

	res := iouring.Result{Res: nfd}
	if args.FileIndex != 0 {
		accepted := ic.Task.FDTable().Remove(ic.Task, nfd)
		if accepted == nil {
			return iouring.Result{Err: linuxerr.EBADF}
		}
		slot, err := ic.Ring.InstallDirectFileForRequest(ic.Ctx, req, accepted, args.FileIndex)
		accepted.DecRef(ic.Ctx)
		if err != nil {
			return iouring.Result{Err: err}
		}
		res.Res = slot
	}
	// Linux learns the backlog state only from inet_csk_accept. unix_accept
	// leaves proto_accept_arg.is_empty unset.
	family, _, _ := s.Type()
	if family != linux.AF_UNIX && file.Readiness(eventMaskRead)&eventMaskRead != 0 {
		res.Flags = linux.IORING_CQE_F_SOCK_NONEMPTY
	}
	return res
}

// writeAcceptPeer writes the peer address of an accepted connection.
func writeAcceptPeer(ic *iouring.IssueContext, req *iouring.Request, peer linux.SockAddr, peerLen uint32, args *acceptArgs) error {
	uio, err := req.ActiveMM()
	if err != nil {
		return err
	}
	return writeAcceptAddressIO(ic.Ctx, uio, peer, peerLen, args.Addr, args.AddrLen)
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
