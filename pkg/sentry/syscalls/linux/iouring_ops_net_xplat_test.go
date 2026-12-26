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
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func putUserSQERaw(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe rawIOUringSQE) error {
	raw := sqe.marshal()
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, raw[:])
	return err
}

// taskRingCursor locates a ring mapped into a task and tracks the SQ tail and
// CQ head that the task publishes.
type taskRingCursor struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

// queue writes sqe with opFlags at the SQ tail of r and advances the tail
// without publishing it.
func (r *taskRingCursor) queue(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	if err := putUserSQEWithOpFlags(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe, opFlags); err != nil {
		return err
	}
	r.sqTail++
	return nil
}

// publish stores the SQ tail of r in the ring.
func (r *taskRingCursor) publish(task *kernel.Task) error {
	return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail)
}

// popCQE reads the CQE at the CQ head of r, then advances and publishes the
// head.
func (r *taskRingCursor) popCQE(task *kernel.Task) (linux.IOUringCqe, error) {
	cqe, err := getUserCQE(task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	return cqe, putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead)
}

// submitRawOne submits sqe, waits for one CQE, and consumes it.
func submitRawOne(task *kernel.Task, c *taskRingCursor, sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	idx := c.sqTail & (c.params.SqEntries - 1)
	if err := putUserSQERaw(task, c.sqesAddr, idx, sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	c.sqTail++
	if err := putUserU32(task, c.ringsAddr+hostarch.Addr(c.params.SqOff.Tail), c.sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if _, err := ioUringEnterBounded(task, c.ringFD, 1, 1, 0); err != nil {
		return linux.IOUringCqe{}, err
	}
	cqe, err := readTaskCQE(task, c.ringsAddr, c.params, c.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	c.cqHead++
	if err := putUserU32(task, c.ringsAddr+hostarch.Addr(c.params.CqOff.Head), c.cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

// TestIOUringNetSocketBindListenConnectAcceptShutdown runs the life of a
// connection through io_uring, with the listener and the accepted sockets in
// the fixed file table.
func TestIOUringNetSocketBindListenConnectAcceptShutdown(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-lifecycle")
	runNetTest(t, h, 0, func(n *netTest) {
		reg := linux.IOUringRsrcRegister{Nr: 8, Flags: linux.IORING_RSRC_REGISTER_SPARSE}
		n.check("REGISTER_FILES2", registerFiles2(n.task, n.ringFD, n.reserve(reg.SizeBytes()), reg, uint32(reg.SizeBytes())))
		sa := netUnixAddr("lifecycle")
		saAddr := n.put(sa)

		listenSlot := netListenDirect(n, saAddr, len(sa))
		accept := netSQE(linux.IORING_OP_ACCEPT, listenSlot, 0, 0)
		accept.flags = linux.IOSQE_FIXED_FILE
		dontWait := accept
		dontWait.ioPrio = linux.IORING_ACCEPT_DONTWAIT
		n.expect("ACCEPT with ACCEPT_DONTWAIT on an empty backlog", dontWait, netErrno(linuxerr.EAGAIN), 0)

		// Arm the multishot ACCEPT before any client connects.
		accept.ioPrio = linux.IORING_ACCEPT_MULTISHOT
		accept.spliceFD = netFileIndexAlloc()
		accept.userData = 100
		n.submit(accept)
		var clients [2]int32
		for i := range clients {
			clients[i] = n.expectFD("SOCKET", rawIOUringSQE{
				opcode: linux.IORING_OP_SOCKET, fd: linux.AF_UNIX, off: uint64(linux.SOCK_STREAM | linux.SOCK_CLOEXEC),
			})
			connect := netSQE(linux.IORING_OP_CONNECT, clients[i], saAddr, 0)
			connect.off = uint64(len(sa))
			n.submit(connect)
			n.wantSet("CONNECT and ACCEPT", netCQE{1, 0, 0}, netCQE{100, listenSlot + 1 + int32(i), linux.IORING_CQE_F_MORE})
		}
		n.cancel("cancel ACCEPT", 100, netCQE{100, netErrno(linuxerr.ECANCELED), 0})

		// The peer reads the end of the stream after SHUT_WR.
		n.expect("SHUTDOWN", netSQE(linux.IORING_OP_SHUTDOWN, clients[0], 0, linux.SHUT_WR), 0, 0)
		recv := netSQE(linux.IORING_OP_RECV, listenSlot+1, n.reserve(16), 16)
		recv.flags = linux.IOSQE_FIXED_FILE
		n.expect("RECV after SHUT_WR", recv, 0, 0)
	})
}

// netListenDirect creates a listening AF_UNIX socket in a free slot of the
// fixed file table through SOCKET, BIND, and LISTEN, and returns the slot.
func netListenDirect(n *netTest, saAddr hostarch.Addr, saLen int) int32 {
	sock := rawIOUringSQE{
		opcode: linux.IORING_OP_SOCKET, fd: linux.AF_UNIX, off: uint64(linux.SOCK_STREAM | linux.SOCK_CLOEXEC),
		spliceFD: netFileIndexAlloc(),
	}
	n.expect("direct SOCKET with SOCK_CLOEXEC", sock, netErrno(linuxerr.EINVAL), 0)
	sock.off = uint64(linux.SOCK_STREAM)
	slot := n.expectFD("direct SOCKET", sock)
	bind := netSQE(linux.IORING_OP_BIND, slot, saAddr, 0)
	bind.flags = linux.IOSQE_FIXED_FILE
	bind.off = uint64(saLen)
	n.expect("BIND", bind, 0, 0)
	listen := netSQE(linux.IORING_OP_LISTEN, slot, 0, 8)
	listen.flags = linux.IOSQE_FIXED_FILE
	n.expect("LISTEN", listen, 0, 0)
	return slot
}

// TestIOUringNetSendZCRecvMultishotAndWaitall verifies the zero-copy CQE pair,
// IORING_CQE_F_SOCK_NONEMPTY, MSG_WAITALL, and multishot RECV on loopback TCP.
func TestIOUringNetSendZCRecvMultishotAndWaitall(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-sendzc-mshot", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		client, server := n.tcp()
		buf := n.reserve(16)

		// The notification precedes the CQE of the linked request.
		const payload = "hello-zc-world"
		zc := netLinked(netSQE(linux.IORING_OP_SEND_ZC, client, n.str(payload), uint32(len(payload))))
		zc.ioPrio = linux.IORING_SEND_ZC_REPORT_USAGE
		n.submit(zc, netNOP())
		n.want("SEND_ZC linked to a NOP",
			netCQE{1, int32(len(payload)), linux.IORING_CQE_F_MORE},
			netCQE{1, netUsageCopied(), netNotifFlag()},
			netCQE{2, 0, 0})

		n.expect("RECV of a part", netSQE(linux.IORING_OP_RECV, server, buf, 5), 5, linux.IORING_CQE_F_SOCK_NONEMPTY)
		n.expect("RECV of the rest", netSQE(linux.IORING_OP_RECV, server, buf+5, 11), 9, 0)
		n.wantBytes("RECV", buf, payload)

		// MSG_WAITALL collects two sends in one receive.
		waitAll := netSQE(linux.IORING_OP_RECV, server, buf, 8)
		waitAll.opFlags = linux.MSG_WAITALL
		waitAll.userData = 40
		n.submit(waitAll)
		n.expect("first SEND", netSQE(linux.IORING_OP_SEND, client, n.str("ABCD"), 4), 4, 0)
		n.wantNone("RECV with MSG_WAITALL after half of the data")
		n.submit(netSQE(linux.IORING_OP_SEND, client, n.str("EFGH"), 4))
		n.wantSet("second SEND and RECV", netCQE{1, 4, 0}, netCQE{40, 8, 0})
		n.wantBytes("RECV with MSG_WAITALL", buf, "ABCDEFGH")

		// Two buffers of 4 bytes take 8 of 12 bytes. The third receive
		// finds the group empty.
		n.buffers(7, 4, 4)
		n.expect("SEND", netSQE(linux.IORING_OP_SEND, client, n.str("0123456789AB"), 12), 12, 0)
		n.submit(netMultishot(netSQE(linux.IORING_OP_RECV, server, 0, 0), 7))
		more := uint32(linux.IORING_CQE_F_MORE | linux.IORING_CQE_F_SOCK_NONEMPTY)
		n.want("multishot RECV",
			netCQE{1, 4, more | netBufferFlags(0)},
			netCQE{1, 4, more | netBufferFlags(1)},
			netCQE{1, netErrno(linuxerr.ENOBUFS), 0})
	})
}

// TestIOUringNetRecvMsgMultishotHeaderAndSCMRights verifies the layout that a
// multishot RECVMSG writes to a provided buffer, and a passed descriptor.
func TestIOUringNetRecvMsgMultishotHeaderAndSCMRights(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-recvmsg-mshot")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		rfd, _, err := makeFileOpsPipeFDs(n.task, n.reserve(8))
		n.check("pipe2", err)
		control, controlLen := n.rights(rfd)
		send := n.msg(MessageHeader64{
			Iov: n.iov([2]uint64{uint64(n.str("rights!")), 7}), IovLen: 1, Control: control, ControlLen: controlLen,
		})
		n.expect("SENDMSG", netMsgSQE(linux.IORING_OP_SENDMSG, a, send), 7, 0)

		const nameLen, reserved = 16, 32
		buf := n.buffers(9, 256)[0]
		template := n.msg(MessageHeader64{NameLen: nameLen, ControlLen: reserved})
		n.submit(netMultishot(netMsgSQE(linux.IORING_OP_RECVMSG, b, template), 9))
		n.want("multishot RECVMSG", netCQE{1, 16 + nameLen + reserved + 7, linux.IORING_CQE_F_MORE | netBufferFlags(0)})

		// struct io_uring_recvmsg_out: namelen, controllen, payloadlen, flags.
		if got := n.peekU32(buf + 4); got < uint32(controlLen) {
			n.failf("controllen = %d, want at least %d", got, controlLen)
		}
		if got := n.peekU32(buf + 8); got != 7 {
			n.failf("payloadlen = %d, want 7", got)
		}
		n.wantBytes("payload", buf+16+nameLen+reserved, "rights!")
		passed := int32(n.peekU32(buf + 16 + nameLen + 16))
		if passed == rfd {
			n.failf("passed descriptor = %d, want a new descriptor", passed)
		}
		n.file(passed).DecRef(n.task)
	})
}

// TestIOUringSendZCIssueFailuresPostMoreAndNotif verifies that a zero-copy
// send that fails at issue posts its error with IORING_CQE_F_MORE and then a
// notification CQE, as Linux io_sendrecv_fail and io_send_zc_cleanup do.
func TestIOUringSendZCIssueFailuresPostMoreAndNotif(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-issue-fail", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		data := n.str("zc-fail")
		msg := n.bufMsg(data, 7)
		reg, err := openTmpfsFileFD(n.task, "/not-a-socket", linux.O_CREAT|linux.O_RDWR)
		n.check("open", err)
		// AF_UNIX sockets lack SOCK_SUPPORT_ZC.
		unix, unixPeer := n.pair(linux.SOCK_STREAM)
		client, _ := n.tcp()
		n.syscall("shutdown", Shutdown, uintptr(client), linux.SHUT_WR)
		for _, tc := range []struct {
			name string
			fd   int32
			want error
		}{
			{"regular file", reg, linuxerr.ENOTSOCK},
			{"closed descriptor", 9999, linuxerr.EBADF},
			{"AF_UNIX socket", unix, linuxerr.EOPNOTSUPP},
			{"TCP socket after SHUT_WR", client, linuxerr.EPIPE},
		} {
			for _, sqe := range []rawIOUringSQE{
				netSQE(linux.IORING_OP_SEND_ZC, tc.fd, data, 7),
				netMsgSQE(linux.IORING_OP_SENDMSG_ZC, tc.fd, msg),
			} {
				step := fmt.Sprintf("opcode %d on %s", sqe.opcode, tc.name)
				sqe.opFlags = linux.MSG_NOSIGNAL
				n.expectNotif(step, sqe, netErrno(tc.want), 0)
				sqe.ioPrio = linux.IORING_SEND_ZC_REPORT_USAGE
				n.expectNotif(step+" with REPORT_USAGE", sqe, netErrno(tc.want), netUsageCopied())
				n.submit(netLinked(sqe), netNOP())
				n.want(step+" linked to a NOP",
					netCQE{1, netErrno(tc.want), linux.IORING_CQE_F_MORE},
					netCQE{1, netUsageCopied(), netNotifFlag()},
					netCQE{2, netErrno(linuxerr.ECANCELED), 0})
			}
		}
		recv := netSQE(linux.IORING_OP_RECV, unixPeer, n.reserve(8), 8)
		recv.opFlags = linux.MSG_DONTWAIT
		n.expect("RECV after refused sends", recv, netErrno(linuxerr.EAGAIN), 0)

		blocked, _ := n.tcp()
		n.fill(blocked)
		zc := netSQE(linux.IORING_OP_SEND_ZC, blocked, data, 7)
		zc.userData = 50
		n.submit(zc)
		n.cancel("cancel SEND_ZC", 50,
			netCQE{50, netErrno(linuxerr.ECANCELED), linux.IORING_CQE_F_MORE}, netCQE{50, 0, netNotifFlag()})
	})
}

// TestIOUringRecvMsgCancelDoesNotWriteBackHeader cancels a MSG_WAITALL RECVMSG
// after a partial receive. The cancellation reports the received bytes and
// does not touch the msghdr, not even after the task unmapped it.
func TestIOUringRecvMsgCancelDoesNotWriteBackHeader(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-cancel-nowb")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		msgPage, err := mmapTaskAnonPages(n.task, 1)
		n.check("mmap", err)
		raw := n.peek(n.bufMsg(n.reserve(16), 10), 56)
		partial := func(userData uint64) {
			n.poke(msgPage, raw)
			n.write(a, "part")
			recv := netMsgSQE(linux.IORING_OP_RECVMSG, b, msgPage)
			recv.opFlags = linux.MSG_WAITALL
			recv.userData = userData
			n.submit(recv)
			n.wantNone("RECVMSG after a partial receive")
		}
		partial(10)
		const sentinel = 0x1234
		n.poke(msgPage+flagsOffset, hostarch.ByteOrder.AppendUint32(nil, sentinel))
		n.cancel("cancel RECVMSG", 10, netCQE{10, 4, 0})
		if got := n.peekU32(msgPage + flagsOffset); got != sentinel {
			n.failf("msg_flags after the cancellation = %#x, want %#x", got, sentinel)
		}

		partial(11)
		n.syscall("munmap", Munmap, uintptr(msgPage), hostarch.PageSize)
		n.cancel("cancel RECVMSG with an unmapped msghdr", 11, netCQE{11, 4, 0})
	})
}

// TestIOUringRecvMsgNullNameIgnoresNameLen verifies that a NULL msg_name makes
// msg_namelen irrelevant, also when the length is negative.
func TestIOUringRecvMsgNullNameIgnoresNameLen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-null-name")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		buf := n.reserve(16)
		for _, nameLen := range []uint32{16, 1 << 31} {
			n.write(a, "ping")
			msg := n.msg(MessageHeader64{NameLen: nameLen, Iov: n.iov([2]uint64{uint64(buf), 16}), IovLen: 1})
			n.expect(fmt.Sprintf("RECVMSG with msg_namelen %#x", nameLen), netMsgSQE(linux.IORING_OP_RECVMSG, b, msg), 4, 0)
			n.wantBytes("RECVMSG", buf, "ping")
		}
	})
}
