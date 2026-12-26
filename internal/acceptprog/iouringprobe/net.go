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

//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for the socket opcodes from
// include/uapi/linux/io_uring.h.
const (
	ioRingOpSendMsg   = 9
	ioRingOpRecvMsg   = 10
	ioRingOpAccept    = 13
	ioRingOpConnect   = 16
	ioRingOpSend      = 26
	ioRingOpRecv      = 27
	ioRingOpShutdown  = 34
	ioRingOpSocket    = 45
	ioRingOpSendZC    = 47
	ioRingOpSendMsgZC = 48
	ioRingOpBind      = 56
	ioRingOpListen    = 57

	ioRingRecvSendPollFirst  = 1 << 0
	ioRingRecvMultishot      = 1 << 1
	ioRingSendZCReportUsage  = 1 << 3
	ioRingNotifUsageZCCopied = 1 << 31
	ioRingAcceptMultishot    = 1 << 0

	ioRingCQEFSockNonEmpty = 1 << 2
	ioRingCQEFNotif        = 1 << 3
)

// netWait bounds each wait for CQEs in the net subtests.
const netWait = 5 * time.Second

// rawMsgHdr is struct user_msghdr.
type rawMsgHdr struct {
	Name       uint64
	NameLen    uint32
	Pad0       uint32
	Iov        uint64
	IovLen     uint64
	Control    uint64
	ControlLen uint64
	Flags      uint32
	Pad1       uint32
}

var netSubtests = []subtest{
	{"send-recv", withNetRing(testNetSendRecv)},
	{"sendmsg-recvmsg-scm-rights", withNetRing(testNetSendMsgRecvMsgSCMRights)},
	{"recv-multishot-pbuf", withNetRing(testNetRecvMultishotPbuf)},
	{"recvmsg-multishot-header", withNetRing(testNetRecvMsgMultishotHeader)},
	{"accept-multishot", withNetRing(testNetAcceptMultishot)},
	{"accept-direct-alloc", withNetRing(testNetAcceptDirectAlloc)},
	{"connect-inprogress", withNetRing(testNetConnectInProgress)},
	{"shutdown", withNetRing(testNetShutdown)},
	{"socket-direct", withNetRing(testNetSocketDirect)},
	{"bind-listen", withNetRing(testNetBindListen)},
	{"send-zc-notif", withNetRing(testNetSendZCNotif)},
	{"sendmsg-zc", withNetRing(testNetSendMsgZC)},
	{"poll-first", withNetRing(testNetPollFirst)},
	{"sock-nonempty", withNetRing(testNetSockNonEmpty)},
	{"link-accept-recv", withNetRing(testNetLinkAcceptRecv)},
	{"short-waitall", withNetRing(testNetShortWaitall)},
	{"sqpoll-net", testNetSQPoll},
	{"exit-armed-recv", withNetRing(testNetExitArmedRecv)},
}

// netRing is a ring with memory for the buffers of its requests. The memory
// comes from mmap, because a goroutine stack can move while a request runs.
type netRing struct {
	*probeRing
	mem, free []byte
	fds       []int
}

func newNetRing(r *probeRing) (*netRing, error) {
	mem, err := mmapAnonBuf(4)
	if err != nil {
		return nil, fmt.Errorf("mmap buffers: %w", err)
	}
	return &netRing{probeRing: r, mem: mem, free: mem}, nil
}

// release closes the descriptors and the ring, and unmaps the buffers.
func (r *netRing) release() {
	for _, fd := range r.fds {
		_ = unix.Close(fd)
	}
	r.Close()
	_ = unix.Munmap(r.mem)
}

// withNetRing adapts fn to a subtest that runs on a new ring.
func withNetRing(fn func(*netRing) error) func() error {
	return func() error {
		pr, err := openRing(16, ioRingSetupNoSQArray, 32)
		if err != nil {
			return err
		}
		r, err := newNetRing(pr)
		if err != nil {
			pr.Close()
			return err
		}
		defer r.release()
		return fn(r)
	}
}

// own closes fds when the ring is released.
func (r *netRing) own(fds ...int) { r.fds = append(r.fds, fds...) }

// alloc returns n zeroed bytes that stay in place.
func (r *netRing) alloc(n int) []byte {
	b := r.free[:n:n]
	r.free = r.free[(n+15)&^15:]
	return b
}

// str returns a copy of s that stays in place.
func (r *netRing) str(s string) []byte {
	b := r.alloc(len(s))
	copy(b, s)
	return b
}

func netAddr(b []byte) uint64 { return uint64(uintptr(unsafe.Pointer(&b[0]))) }

// netPut stores v in the memory of r and returns the stored value and its
// address.
func netPut[T any](r *netRing, v T) (*T, uint64) {
	b := r.alloc(int(unsafe.Sizeof(v)))
	p := (*T)(unsafe.Pointer(&b[0]))
	*p = v
	return p, netAddr(b)
}

// msg stores a msghdr with one iovec for data.
func (r *netRing) msg(data []byte, m rawMsgHdr) (*rawMsgHdr, uint64) {
	_, m.Iov = netPut(r, probeIovec{Base: netAddr(data), Len: uint64(len(data))})
	m.IovLen = 1
	return netPut(r, m)
}

// submit submits sqes without waiting. It numbers their user data from 1.
func (r *netRing) submit(sqes ...ioUringSQE) error {
	for i, sqe := range sqes {
		if sqe.UserData == 0 {
			sqe.UserData = uint64(i + 1)
		}
		r.pushSQE(sqe)
	}
	if n, errno := r.enter(uint32(len(sqes)), 0, 0, nil, 0); errno != 0 || n != len(sqes) {
		return fmt.Errorf("submit %d SQEs = (%d, %w)", len(sqes), n, errno)
	}
	return nil
}

// want waits for exactly the CQEs want, in order.
func (r *netRing) want(step string, want ...ioUringCQE) error {
	got, err := readCQEsWithTimeout(r.probeRing, len(want), netWait)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("%s: CQEs = %+v, want %+v", step, got, want)
	}
	return nil
}

// expect submits sqe and waits for its only CQE, which must have result res
// and no flags.
func (r *netRing) expect(step string, sqe ioUringSQE, res int32) error {
	if err := r.submit(sqe); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return r.want(step, ioUringCQE{UserData: 1, Res: res})
}

// fd submits sqe and returns the descriptor or slot in its only CQE.
func (r *netRing) fd(step string, sqe ioUringSQE) (int, error) {
	if err := r.submit(sqe); err != nil {
		return -1, fmt.Errorf("%s: %w", step, err)
	}
	got, err := readCQEsWithTimeout(r.probeRing, 1, netWait)
	if err != nil {
		return -1, fmt.Errorf("%s: %w", step, err)
	}
	if got[0].Res < 0 {
		return -1, fmt.Errorf("%s: %w", step, unix.Errno(-got[0].Res))
	}
	return int(got[0].Res), nil
}

// cancel cancels the armed request with user data target and waits for both
// CQEs.
func (r *netRing) cancel(target uint64) error {
	const cancelUD = 0xca
	if err := r.submit(ioUringSQE{Opcode: ioRingOpAsyncCancel, Addr: target, UserData: cancelUD}); err != nil {
		return err
	}
	got, err := readCQEsWithTimeout(r.probeRing, 2, netWait)
	if err != nil {
		return fmt.Errorf("cancel: %w", err)
	}
	for _, want := range []ioUringCQE{
		{UserData: cancelUD},
		{UserData: target, Res: -int32(unix.ECANCELED)},
	} {
		if !slices.Contains(got, want) {
			return fmt.Errorf("cancel CQEs = %+v, want %+v among them", got, want)
		}
	}
	return nil
}

func netBufSQE(op uint8, fd int, buf []byte, msgFlags uint32) ioUringSQE {
	return ioUringSQE{Opcode: op, FD: int32(fd), Addr: netAddr(buf), Len: uint32(len(buf)), OpFlags: msgFlags}
}

func netLinked(sqe ioUringSQE) ioUringSQE {
	sqe.Flags |= ioSQEIOLink
	return sqe
}

// socket opens a socket that the ring owns.
func (r *netRing) socket(domain, typ int) (int, error) {
	fd, err := unix.Socket(domain, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("socket: %w", err)
	}
	r.own(fd)
	return fd, nil
}

// bound opens an IPv4 socket on a free loopback port and returns its address.
func (r *netRing) bound(typ int) (int, *unix.SockaddrInet4, error) {
	fd, err := r.socket(unix.AF_INET, typ)
	if err != nil {
		return -1, nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return -1, nil, fmt.Errorf("bind: %w", err)
	}
	if typ == unix.SOCK_STREAM {
		if err := unix.Listen(fd, 16); err != nil {
			return -1, nil, fmt.Errorf("listen: %w", err)
		}
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return -1, nil, fmt.Errorf("getsockname: %w", err)
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if !ok {
		return -1, nil, fmt.Errorf("getsockname returned %T", sa)
	}
	return fd, in4, nil
}

// dial connects a TCP socket to sa.
func (r *netRing) dial(sa unix.Sockaddr) (int, error) {
	fd, err := r.socket(unix.AF_INET, unix.SOCK_STREAM)
	if err != nil {
		return -1, err
	}
	if err := unix.Connect(fd, sa); err != nil {
		return -1, fmt.Errorf("connect: %w", err)
	}
	return fd, nil
}

// tcpPair returns a connected pair of loopback TCP sockets.
func (r *netRing) tcpPair() (client, server int, err error) {
	listener, sa, err := r.bound(unix.SOCK_STREAM)
	if err != nil {
		return -1, -1, err
	}
	if client, err = r.dial(sa); err != nil {
		return -1, -1, err
	}
	if server, _, err = unix.Accept4(listener, unix.SOCK_CLOEXEC); err != nil {
		return -1, -1, fmt.Errorf("accept: %w", err)
	}
	r.own(server)
	return client, server, nil
}

// rawInet4 returns the struct sockaddr_in of sa.
func rawInet4(sa *unix.SockaddrInet4) unix.RawSockaddrInet4 {
	return unix.RawSockaddrInet4{
		Family: unix.AF_INET,
		Port:   uint16(sa.Port>>8) | uint16(sa.Port<<8),
		Addr:   sa.Addr,
	}
}

func netWrite(fd int, s string) error {
	if n, err := unix.Write(fd, []byte(s)); err != nil || n != len(s) {
		return fmt.Errorf("write = (%d, %w), want %d", n, err, len(s))
	}
	return nil
}

func netRead(fd int, want string) error {
	buf := make([]byte, len(want)+1)
	if n, err := unix.Read(fd, buf); err != nil || string(buf[:n]) != want {
		return fmt.Errorf("read = (%q, %w), want %q", buf[:max(n, 0)], err, want)
	}
	return nil
}

func wantBuf(step string, got []byte, want string) error {
	if string(got) != want {
		return fmt.Errorf("%s: buffer = %q, want %q", step, got, want)
	}
	return nil
}

// waitReadable waits until fd has data.
func waitReadable(fd int) error {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfd, int(netWait/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != 1 {
			return fmt.Errorf("poll = (%d, %w), want 1", n, err)
		}
		return nil
	}
}

func testNetSendRecv(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	const text = "tcp-loopback-send-recv"
	buf := r.alloc(len(text))
	if err := r.submit(netBufSQE(ioRingOpRecv, server, buf, unix.MSG_WAITALL), netBufSQE(ioRingOpSend, client, r.str(text), 0)); err != nil {
		return err
	}
	got, err := readCQEsWithTimeout(r.probeRing, 2, netWait)
	if err != nil {
		return err
	}
	for _, cqe := range got {
		if cqe.Res != int32(len(text)) {
			return fmt.Errorf("TCP CQE = %+v, want result %d", cqe, len(text))
		}
	}
	if err := wantBuf("TCP RECV", buf, text); err != nil {
		return err
	}

	// SEND to an address takes the address in addr2 and its length in addr_len.
	from, _, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	to, toAddr, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	send := netBufSQE(ioRingOpSend, from, r.str("udp-sendto"), 0)
	_, send.Off = netPut(r, rawInet4(toAddr))
	send.SpliceFD = unix.SizeofSockaddrInet4
	if err := r.expect("UDP SEND", send, 10); err != nil {
		return err
	}
	buf = r.alloc(32)
	if err := r.expect("UDP RECV", netBufSQE(ioRingOpRecv, to, buf, 0), 10); err != nil {
		return err
	}
	return wantBuf("UDP RECV", buf[:10], "udp-sendto")
}

func testNetSendMsgRecvMsgSCMRights(r *netRing) error {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	r.own(pair[:]...)
	sendRights := func(fd int) ioUringSQE {
		control := r.str(string(unix.UnixRights(fd)))
		_, msg := r.msg(r.str("fdpass"), rawMsgHdr{Control: netAddr(control), ControlLen: uint64(len(control))})
		return ioUringSQE{Opcode: ioRingOpSendMsg, FD: int32(pair[0]), Addr: msg}
	}
	// Linux scm_fp_copy refuses to pass an io_uring descriptor.
	if err := r.expect("SENDMSG with a ring descriptor", sendRights(r.probeRing.fd), -int32(unix.EINVAL)); err != nil {
		return err
	}
	if err := unix.Sendmsg(pair[0], []byte("x"), unix.UnixRights(r.probeRing.fd), nil, 0); !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("sendmsg with a ring descriptor = %w, want EINVAL", err)
	}

	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	r.own(pipe[:]...)
	if err := netWrite(pipe[1], "scm-pipe-ok"); err != nil {
		return err
	}
	if err := r.expect("SENDMSG", sendRights(pipe[0]), 6); err != nil {
		return err
	}
	buf, control := r.alloc(16), r.alloc(unix.CmsgSpace(4))
	hdr, msg := r.msg(buf, rawMsgHdr{Control: netAddr(control), ControlLen: uint64(len(control))})
	recv := ioUringSQE{Opcode: ioRingOpRecvMsg, FD: int32(pair[1]), Addr: msg, OpFlags: unix.MSG_CMSG_CLOEXEC}
	if err := r.expect("RECVMSG", recv, 6); err != nil {
		return err
	}
	if err := wantBuf("RECVMSG", buf[:6], "fdpass"); err != nil {
		return err
	}
	scms, err := unix.ParseSocketControlMessage(control[:hdr.ControlLen])
	if err != nil || len(scms) != 1 {
		return fmt.Errorf("RECVMSG control messages = (%+v, %w), want 1", scms, err)
	}
	fds, err := unix.ParseUnixRights(&scms[0])
	if err != nil || len(fds) != 1 {
		return fmt.Errorf("RECVMSG rights = (%v, %w), want 1 descriptor", fds, err)
	}
	r.own(fds...)
	return netRead(fds[0], "scm-pipe-ok")
}

func testNetShutdown(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	if err := r.expect("SHUTDOWN", ioUringSQE{Opcode: ioRingOpShutdown, FD: int32(client), Len: unix.SHUT_WR}, 0); err != nil {
		return err
	}
	if err := r.submit(netBufSQE(ioRingOpRecv, server, r.alloc(8), 0)); err != nil {
		return err
	}
	// Linux tcp_inq_hint counts a received FIN as unread data.
	return r.want("RECV at the end of the stream", ioUringCQE{UserData: 1, Flags: ioRingCQEFSockNonEmpty})
}

func testNetSendZCNotif(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	const text = "zerocopy-payload"
	send := netBufSQE(ioRingOpSendZC, client, r.str(text), 0)
	send.IOPrio = ioRingSendZCReportUsage
	if err := r.submit(send); err != nil {
		return err
	}
	// The result has the sign bit set: IORING_NOTIF_USAGE_ZC_COPIED.
	copied := uint32(ioRingNotifUsageZCCopied)
	if err := r.want("SEND_ZC",
		ioUringCQE{UserData: 1, Res: int32(len(text)), Flags: ioRingCQEFMore},
		ioUringCQE{UserData: 1, Res: int32(copied), Flags: ioRingCQEFNotif}); err != nil {
		return err
	}
	return netRead(server, text)
}

func testNetSendMsgZC(r *netRing) error {
	from, _, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	to, toAddr, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	const text = "sendmsg-zc-udp"
	_, name := netPut(r, rawInet4(toAddr))
	_, msg := r.msg(r.str(text), rawMsgHdr{Name: name, NameLen: unix.SizeofSockaddrInet4})
	if err := r.submit(ioUringSQE{Opcode: ioRingOpSendMsgZC, FD: int32(from), Addr: msg}); err != nil {
		return err
	}
	if err := r.want("SENDMSG_ZC",
		ioUringCQE{UserData: 1, Res: int32(len(text)), Flags: ioRingCQEFMore},
		ioUringCQE{UserData: 1, Flags: ioRingCQEFNotif}); err != nil {
		return err
	}
	return netRead(to, text)
}

func testNetPollFirst(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	if err := netWrite(client, "pollfirst"); err != nil {
		return err
	}
	buf := r.alloc(9)
	recv := netBufSQE(ioRingOpRecv, server, buf, unix.MSG_WAITALL)
	recv.IOPrio = ioRingRecvSendPollFirst
	if err := r.expect("RECV with IORING_RECVSEND_POLL_FIRST", recv, 9); err != nil {
		return err
	}
	return wantBuf("RECV with IORING_RECVSEND_POLL_FIRST", buf, "pollfirst")
}

func testNetSockNonEmpty(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	if err := netWrite(client, "0123456789"); err != nil {
		return err
	}
	if err := waitReadable(server); err != nil {
		return err
	}
	buf := r.alloc(10)
	if err := r.submit(netBufSQE(ioRingOpRecv, server, buf[:4], 0)); err != nil {
		return err
	}
	if err := r.want("first RECV", ioUringCQE{UserData: 1, Res: 4, Flags: ioRingCQEFSockNonEmpty}); err != nil {
		return err
	}
	if err := r.expect("second RECV", netBufSQE(ioRingOpRecv, server, buf[4:], unix.MSG_WAITALL), 6); err != nil {
		return err
	}
	return wantBuf("RECV", buf, "0123456789")
}

func testNetShortWaitall(r *netRing) error {
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	buf := r.alloc(8)
	nop := ioUringSQE{Opcode: ioRingOpNOP}
	// Linux io_recv fails a short receive only with MSG_WAITALL.
	for _, tc := range []struct {
		name    string
		flags   uint32
		nextRes int32
	}{
		{"short RECV", 0, 0},
		{"short RECV with MSG_WAITALL", unix.MSG_WAITALL | unix.MSG_DONTWAIT, -int32(unix.ECANCELED)},
	} {
		if err := netWrite(client, "1234"); err != nil {
			return err
		}
		if err := waitReadable(server); err != nil {
			return err
		}
		if err := r.submit(netLinked(netBufSQE(ioRingOpRecv, server, buf, tc.flags)), nop); err != nil {
			return err
		}
		if err := r.want(tc.name, ioUringCQE{UserData: 1, Res: 4}, ioUringCQE{UserData: 2, Res: tc.nextRes}); err != nil {
			return err
		}
	}

	// MSG_WAITALL collects two writes and keeps the link.
	if err := r.submit(netLinked(netBufSQE(ioRingOpRecv, server, buf, unix.MSG_WAITALL)), nop); err != nil {
		return err
	}
	if err := netWrite(client, "WXYZ"); err != nil {
		return err
	}
	time.Sleep(20 * time.Millisecond)
	if err := netWrite(client, "5678"); err != nil {
		return err
	}
	if err := r.want("RECV with MSG_WAITALL", ioUringCQE{UserData: 1, Res: 8}, ioUringCQE{UserData: 2}); err != nil {
		return err
	}
	return wantBuf("RECV with MSG_WAITALL", buf, "WXYZ5678")
}

func testNetSQPoll() error {
	pr, err := openRingWithParams(16, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	r, err := newNetRing(pr)
	if err != nil {
		pr.Close()
		return err
	}
	defer r.release()
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	const text = "sqpoll-tcp-msg"
	buf := r.alloc(len(text))
	// The SQPOLL thread takes the SQEs without an io_uring_enter submission.
	r.pushSQE(netBufSQE(ioRingOpSend, client, r.str(text), 0))
	r.pushSQE(netBufSQE(ioRingOpRecv, server, buf, unix.MSG_WAITALL))
	if err := waitSQPollCQTail(pr, 2, netWait); err != nil {
		return err
	}
	res := int32(len(text))
	if err := r.want("SQPOLL SEND and RECV", ioUringCQE{Res: res}, ioUringCQE{Res: res}); err != nil {
		return err
	}
	return wantBuf("SQPOLL RECV", buf, text)
}

// testNetExitArmedRecv arms a RECV on a thread that exits. The exit must
// cancel it.
func testNetExitArmedRecv(r *netRing) error {
	_, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	recv := netBufSQE(ioRingOpRecv, server, r.alloc(16), 0)
	if err := runOnExitingOSThread(func() error { return r.submit(recv) }); err != nil {
		return err
	}
	return r.want("RECV of an exited thread", ioUringCQE{UserData: 1, Res: -int32(unix.ECANCELED)})
}

// netSocketPath returns a new path for an AF_UNIX listener.
func netSocketPath() string {
	return fmt.Sprintf("%s/iouring-net-%d.sock", os.TempDir(), os.Getpid())
}
