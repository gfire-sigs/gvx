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
	"math"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sockfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// These tests hold the SEND and receive opcodes to Linux v6.18 io_uring/net.c.

// netSendEdit changes one field of a valid SEND, SENDMSG, or zero-copy request.
type netSendEdit struct {
	name string
	edit func(*rawIOUringSQE)
	want error
}

// TestIOUringSendPrepFieldValidation verifies the SQE fields that Linux
// io_sendmsg_prep, io_send_zc_prep, and their setup functions refuse.
func TestIOUringSendPrepFieldValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-prep-fields")
	runNetTest(t, h, 0, func(n *netTest) {
		a, _ := n.pair(linux.SOCK_DGRAM)
		data := n.str("data")
		msg := n.bufMsg(data, 4)
		const kernelAddr = 0xffff_8000_0000_0000
		common := []netSendEdit{
			{"unknown ioprio bit", func(s *rawIOUringSQE) { s.ioPrio = 1 << 15 }, linuxerr.EINVAL},
			{"kernel address", func(s *rawIOUringSQE) { s.addr = kernelAddr }, linuxerr.EFAULT},
		}
		plain := append(slices.Clone(common), netSendEdit{"IORING_RECVSEND_FIXED_BUF", func(s *rawIOUringSQE) { s.ioPrio = linux.IORING_RECVSEND_FIXED_BUF }, linuxerr.EINVAL})
		zeroCopy := append(slices.Clone(common),
			netSendEdit{"addr3", func(s *rawIOUringSQE) { s.addr3 = 1 }, linuxerr.EINVAL},
			netSendEdit{"__pad2", func(s *rawIOUringSQE) { s.pad2 = 1 }, linuxerr.EINVAL},
			netSendEdit{"IOSQE_CQE_SKIP_SUCCESS", func(s *rawIOUringSQE) { s.flags = linux.IOSQE_CQE_SKIP_SUCCESS }, linuxerr.EINVAL})
		buffer := []netSendEdit{
			{"__pad3 after addr_len", func(s *rawIOUringSQE) { s.spliceFD = 1 << 16 }, linuxerr.EINVAL},
			// Linux copies the address before it tests the data range.
			{"addr_len above sockaddr_storage with a kernel buffer", func(s *rawIOUringSQE) { s.off, s.spliceFD, s.addr = uint64(data), 129, kernelAddr }, linuxerr.EINVAL},
		}
		message := []netSendEdit{
			{"addr2", func(s *rawIOUringSQE) { s.off = 1 }, linuxerr.EINVAL},
			{"file_index", func(s *rawIOUringSQE) { s.spliceFD = 1 }, linuxerr.EINVAL},
		}
		for _, op := range []struct {
			sqe   rawIOUringSQE
			edits [][]netSendEdit
		}{
			{netSQE(linux.IORING_OP_SEND, a, data, 4), [][]netSendEdit{plain, buffer}},
			{netSQE(linux.IORING_OP_SEND_ZC, a, data, 4), [][]netSendEdit{zeroCopy, buffer}},
			{netMsgSQE(linux.IORING_OP_SENDMSG, a, msg), [][]netSendEdit{plain, message}},
			{netMsgSQE(linux.IORING_OP_SENDMSG_ZC, a, msg), [][]netSendEdit{zeroCopy, message}},
		} {
			for _, edits := range op.edits {
				for _, e := range edits {
					sqe := op.sqe
					e.edit(&sqe)
					n.expect(fmt.Sprintf("opcode %d with %s", sqe.opcode, e.name), sqe, netErrno(e.want), 0)
				}
			}
		}
	})
}

// TestIOUringSendIgnoresUnusedFields verifies fields that Linux reads but does
// not refuse: a zero addr_len, msg_flags without a meaning for the socket,
// and a control buffer without msg_controllen.
func TestIOUringSendIgnoresUnusedFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-ignored-fields")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		data := n.str("data")
		send := netSQE(linux.IORING_OP_SEND, a, data, 4)
		send.off = uint64(data)
		n.expect("SEND with an address and addr_len 0", send, 4, 0)
		send.off = 0
		// 1<<21 has no meaning in Linux v6.18.
		send.opFlags = 1<<21 | linux.MSG_CONFIRM
		n.expect("SEND with unused msg_flags", send, 4, 0)
		msg := n.msg(MessageHeader64{Iov: n.iov([2]uint64{uint64(data), 4}), IovLen: 1, Control: 1})
		sendMsg := netMsgSQE(linux.IORING_OP_SENDMSG, a, msg)
		sendMsg.opFlags = 1 << 21
		n.expect("SENDMSG with a control address and msg_controllen 0", sendMsg, 4, 0)

		recv := netSQE(linux.IORING_OP_RECV, b, n.reserve(16), 16)
		recv.opFlags = 1 << 21
		n.expect("RECV with an unused msg_flags bit", recv, 12, 0)
	})
}

// TestIOUringSendZCFixedBufferErrorsPostNotif verifies that SEND_ZC resolves
// its registered buffer at issue. Linux v6.18 does so in io_send_zc_import, so
// a missing buffer or a bad range fails after the checks of the socket, and
// the error comes with a notification CQE.
func TestIOUringSendZCFixedBufferErrorsPostNotif(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-fixed-errors", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		client, server := n.tcp()
		unix, _ := n.pair(linux.SOCK_STREAM)
		buf := n.str("fixed-buffer")
		fixed := func(fd int32, addr hostarch.Addr, length uint32, index uint16) rawIOUringSQE {
			sqe := netSQE(linux.IORING_OP_SEND_ZC, fd, addr, length)
			sqe.ioPrio = linux.IORING_RECVSEND_FIXED_BUF
			sqe.bufIndex = index
			return sqe
		}
		n.expectNotif("no registered buffers", fixed(client, buf, 4, 0), netErrno(linuxerr.EFAULT), 0)
		n.register("REGISTER_BUFFERS", linux.IORING_REGISTER_BUFFERS, hostarch.Addr(n.iov([2]uint64{uint64(buf), 12})), 1)
		n.expectNotif("index past the table", fixed(client, buf, 4, 1), netErrno(linuxerr.EFAULT), 0)
		n.expectNotif("range past the buffer", fixed(client, buf+8, 8, 0), netErrno(linuxerr.EFAULT), 0)
		n.expectNotif("bad range on AF_UNIX", fixed(unix, buf+8, 8, 0), netErrno(linuxerr.EOPNOTSUPP), 0)
		n.expectNotif("valid range", fixed(client, buf+6, 6, 0), 6, 0)
		if got := n.read(server, 6); got != "buffer" {
			n.failf("received %q, want %q", got, "buffer")
		}
	})
}

// TestIOUringSocketOpsReadLow32Bits verifies that SOCKET, BIND, and CONNECT
// take the low 32 bits of sqe.off, as the int fields of Linux do.
func TestIOUringSocketOpsReadLow32Bits(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-socket-low32")
	runNetTest(t, h, 0, func(n *netTest) {
		const high = 1 << 32
		sock := rawIOUringSQE{opcode: linux.IORING_OP_SOCKET, fd: linux.AF_UNIX, off: high | uint64(linux.SOCK_STREAM)}
		listener, client := n.expectFD("SOCKET", sock), n.expectFD("SOCKET", sock)
		sa := netUnixAddr("low32")
		request := func(op uint8, fd int32, addrLen uint64) rawIOUringSQE {
			sqe := netSQE(op, fd, n.put(sa), 0)
			sqe.off = addrLen
			return sqe
		}
		for _, op := range []uint8{linux.IORING_OP_BIND, linux.IORING_OP_CONNECT} {
			n.expect("negative addr_len", request(op, client, 1<<31), netErrno(linuxerr.EINVAL), 0)
			n.expect("addr_len above sockaddr_storage", request(op, client, 129), netErrno(linuxerr.EINVAL), 0)
		}
		n.expect("BIND", request(linux.IORING_OP_BIND, listener, high|uint64(len(sa))), 0, 0)
		n.expect("LISTEN", netSQE(linux.IORING_OP_LISTEN, listener, 0, 8), 0, 0)
		n.expect("CONNECT", request(linux.IORING_OP_CONNECT, client, high|uint64(len(sa))), 0, 0)
	})
}

// TestIOUringMultishotNetWithCQESkip verifies that multishot ACCEPT and RECV
// accept IOSQE_CQE_SKIP_SUCCESS. Linux still posts every CQE with
// IORING_CQE_F_MORE, and a failure at the end.
func TestIOUringMultishotNetWithCQESkip(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-net-mshot-skip")
	runNetTest(t, h, 0, func(n *netTest) {
		listener := n.listener("mshot-skip")
		accept := netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0)
		accept.ioPrio = linux.IORING_ACCEPT_MULTISHOT
		accept.flags = linux.IOSQE_CQE_SKIP_SUCCESS
		accept.userData = 10
		n.submit(accept)
		client := n.dial("mshot-skip")
		cqe, err := n.waitOne()
		n.check("ACCEPT", err)
		if cqe.Res < 0 || cqe.Flags != linux.IORING_CQE_F_MORE {
			n.failf("ACCEPT CQE = %+v, want a descriptor with IORING_CQE_F_MORE", cqe)
		}
		n.cancel("cancel ACCEPT", 10, netCQE{10, netErrno(linuxerr.ECANCELED), 0})

		n.buffers(1, 8)
		recv := netMultishot(netSQE(linux.IORING_OP_RECV, cqe.Res, 0, 0), 1)
		recv.flags |= linux.IOSQE_CQE_SKIP_SUCCESS
		n.submit(recv)
		n.write(client, "skip")
		n.want("RECV", netCQE{1, 4, linux.IORING_CQE_F_MORE | netBufferFlags(0)})
		n.write(client, "more")
		n.want("RECV without buffers", netCQE{1, netErrno(linuxerr.ENOBUFS), 0})
	})
}

// TestIOUringRecvSelectsBufferBeforeAttempt verifies that a receive on an empty
// socket fails with ENOBUFS at once when its buffer group is empty, and that a
// waiting receive holds no buffer.
func TestIOUringRecvSelectsBufferBeforeAttempt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-select-first")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		c, d := n.pair(linux.SOCK_STREAM)
		n.buffers(1)
		bufs := n.buffers(2, 8)
		emptyMsg := n.msg(MessageHeader64{})
		selecting := func(sqe rawIOUringSQE, bgid uint16) rawIOUringSQE {
			sqe.flags = linux.IOSQE_BUFFER_SELECT
			sqe.bufIndex = bgid
			return sqe
		}
		noBufs := netErrno(linuxerr.ENOBUFS)
		n.expect("RECV from an empty group", selecting(netSQE(linux.IORING_OP_RECV, b, 0, 8), 1), noBufs, 0)
		n.expect("RECVMSG from an empty group", selecting(netMsgSQE(linux.IORING_OP_RECVMSG, b, emptyMsg), 1), noBufs, 0)
		n.expect("multishot RECV from an empty group", netMultishot(netSQE(linux.IORING_OP_RECV, b, 0, 0), 1), noBufs, 0)

		// Both receives wait. The one that gets data first takes the only
		// buffer, and the other one then finds the group empty.
		first := selecting(netSQE(linux.IORING_OP_RECV, b, 0, 8), 2)
		first.userData = 10
		second := selecting(netSQE(linux.IORING_OP_RECV, d, 0, 8), 2)
		second.userData = 11
		n.submit(first, second)
		n.wantNone("RECV without data")
		n.write(c, "one")
		n.want("RECV with data", netCQE{11, 3, netBufferFlags(0)})
		n.wantBytes("RECV with data", bufs[0], "one")
		n.write(a, "two")
		n.want("RECV after the group ran out", netCQE{10, noBufs, 0})
	})
}

// TestIOUringRecvWithoutDataReturnsBuffer verifies that the end of a stream and
// an empty datagram complete with result 0 and without a buffer.
func TestIOUringRecvWithoutDataReturnsBuffer(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-eof-buffer")
	runNetTest(t, h, 0, func(n *netTest) {
		n.buffers(1, 8)
		stream, streamPeer := n.pair(linux.SOCK_STREAM)
		n.closeFD(streamPeer)
		dgram, dgramPeer := n.pair(linux.SOCK_DGRAM)
		empty := netSQE(linux.IORING_OP_SEND, dgramPeer, 0, 0)
		for _, multishot := range []bool{false, true} {
			for _, fd := range []int32{stream, dgram} {
				step := fmt.Sprintf("descriptor %d (multishot %t)", fd, multishot)
				if fd == dgram {
					n.expect("SEND of an empty datagram", empty, 0, 0)
				}
				recv := netMultishot(netSQE(linux.IORING_OP_RECV, fd, 0, 0), 1)
				if !multishot {
					recv.ioPrio = 0
				}
				n.expect(step, recv, 0, 0)
			}
		}
		// The group still has its buffer.
		n.write(dgramPeer, "last")
		recv := netSQE(linux.IORING_OP_RECV, dgram, 0, 8)
		recv.flags = linux.IOSQE_BUFFER_SELECT
		recv.bufIndex = 1
		n.expect("RECV of a datagram", recv, 4, netBufferFlags(0))
	})
}

// TestIOUringWaitAllContinuesSeqpacket verifies the socket types on which
// MSG_WAITALL continues a short receive. Linux io_net_retry names stream and
// seqpacket sockets; a datagram socket completes at once.
func TestIOUringWaitAllContinuesSeqpacket(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitall-types")
	runNetTest(t, h, 0, func(n *netTest) {
		for _, stype := range []linux.SockType{linux.SOCK_STREAM, linux.SOCK_SEQPACKET} {
			a, b := n.pair(stype)
			buf := n.reserve(8)
			recv := netSQE(linux.IORING_OP_RECV, b, buf, 8)
			recv.opFlags = linux.MSG_WAITALL
			n.submit(recv)
			n.write(a, "half")
			n.wantNone("RECV with MSG_WAITALL after half of the data")
			n.write(a, "full")
			n.want("RECV with MSG_WAITALL", netCQE{1, 8, 0})
			n.wantBytes("RECV with MSG_WAITALL", buf, "halffull")

			// MSG_DONTWAIT ends the request with the partial result, which
			// breaks the link.
			recv.opFlags |= linux.MSG_DONTWAIT
			n.write(a, "half")
			n.submit(netLinked(recv), netNOP())
			n.want("RECV with MSG_WAITALL and MSG_DONTWAIT",
				netCQE{1, 4, 0}, netCQE{2, netErrno(linuxerr.ECANCELED), 0})
		}
		a, b := n.pair(linux.SOCK_DGRAM)
		n.write(a, "half")
		recv := netSQE(linux.IORING_OP_RECV, b, n.reserve(8), 8)
		recv.opFlags = linux.MSG_WAITALL
		n.submit(netLinked(recv), netNOP())
		n.want("RECV with MSG_WAITALL on a datagram socket",
			netCQE{1, 4, 0}, netCQE{2, netErrno(linuxerr.ECANCELED), 0})
	})
}

// TestIOUringRecvPrepFieldValidation verifies the SQE and msghdr fields that
// Linux io_recvmsg_prep and io_recvmsg_copy_hdr refuse.
func TestIOUringRecvPrepFieldValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-prep-fields")
	runNetTest(t, h, 0, func(n *netTest) {
		_, b := n.pair(linux.SOCK_DGRAM)
		buf := n.reserve(16)
		iov := n.iov([2]uint64{uint64(buf), 8}, [2]uint64{uint64(buf), 8})
		recvMsg := func(m MessageHeader64) rawIOUringSQE {
			return netMsgSQE(linux.IORING_OP_RECVMSG, b, n.msg(m))
		}
		selecting := func(m MessageHeader64) rawIOUringSQE {
			sqe := recvMsg(m)
			sqe.flags = linux.IOSQE_BUFFER_SELECT
			return sqe
		}
		edited := func(sqe rawIOUringSQE, edit func(*rawIOUringSQE)) rawIOUringSQE {
			edit(&sqe)
			return sqe
		}
		recv := netSQE(linux.IORING_OP_RECV, b, buf, 8)
		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
			want error
		}{
			{"RECV with addr2", edited(recv, func(s *rawIOUringSQE) { s.off = 1 }), linuxerr.EINVAL},
			{"RECV with optlen", edited(recv, func(s *rawIOUringSQE) { s.spliceFD = 1 }), linuxerr.EINVAL},
			{"RECV with IORING_RECVSEND_FIXED_BUF", edited(recv, func(s *rawIOUringSQE) { s.ioPrio = linux.IORING_RECVSEND_FIXED_BUF }), linuxerr.EINVAL},
			{"multishot RECV without buffer select", edited(recv, func(s *rawIOUringSQE) { s.ioPrio = linux.IORING_RECV_MULTISHOT }), linuxerr.EINVAL},
			{"multishot RECV with MSG_WAITALL", edited(netMultishot(recv, 0), func(s *rawIOUringSQE) { s.opFlags = linux.MSG_WAITALL }), linuxerr.EINVAL},
			{"RECVMSG with a bad msghdr", netMsgSQE(linux.IORING_OP_RECVMSG, b, 0), linuxerr.EFAULT},
			{"RECVMSG with a negative msg_namelen", recvMsg(MessageHeader64{Name: uint64(buf), NameLen: 1 << 31}), linuxerr.EINVAL},
			{"RECVMSG with too many iovecs", recvMsg(MessageHeader64{Iov: iov, IovLen: linux.UIO_MAXIOV + 1}), linuxerr.EMSGSIZE},
			{"selecting RECVMSG with too many iovecs", selecting(MessageHeader64{Iov: iov, IovLen: linux.UIO_MAXIOV + 1}), linuxerr.EMSGSIZE},
			{"selecting RECVMSG with two iovecs", selecting(MessageHeader64{Iov: iov, IovLen: 2}), linuxerr.EINVAL},
			{"selecting RECVMSG with a bad iovec", selecting(MessageHeader64{Iov: 1, IovLen: 1}), linuxerr.EFAULT},
			{"multishot RECVMSG with a header above INT_MAX", netMultishot(recvMsg(MessageHeader64{NameLen: 16, ControlLen: 1<<31 - 17}), 0), linuxerr.EOVERFLOW},
			{"multishot RECVMSG with a negative msg_namelen", netMultishot(recvMsg(MessageHeader64{NameLen: 1 << 31}), 0), linuxerr.EOVERFLOW},
		} {
			n.expect(tc.name, tc.sqe, netErrno(tc.want), 0)
		}
	})
}

// TestIOUringRecvMsgBufferSelectLength verifies the length limit that one iovec
// gives a RECVMSG with a provided buffer. Linux keeps the low 32 bits of
// iov_len and does not use iov_base.
func TestIOUringRecvMsgBufferSelectLength(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-select-len")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		bufs := n.buffers(1, 8, 8, 8)
		for i, tc := range []struct {
			iovLen uint64
			want   int32
		}{{3, 3}, {1<<32 | 5, 5}, {0, 8}} {
			n.write(a, "12345678")
			msg := n.msg(MessageHeader64{Iov: n.iov([2]uint64{1, tc.iovLen}), IovLen: 1})
			recv := netMsgSQE(linux.IORING_OP_RECVMSG, b, msg)
			recv.flags = linux.IOSQE_BUFFER_SELECT
			recv.bufIndex = 1
			flags := netBufferFlags(uint32(i))
			if tc.want < 8 {
				flags |= linux.IORING_CQE_F_SOCK_NONEMPTY
			}
			n.expect(fmt.Sprintf("RECVMSG with iov_len %#x", tc.iovLen), recv, tc.want, flags)
			n.wantBytes("RECVMSG", bufs[i], "12345678"[:tc.want])
			n.read(b, 8-int(tc.want))
		}
	})
}

// TestIOUringRecvMsgControlBuffer verifies RECVMSG with a NULL msg_control and
// with a msg_controllen above the size of any message.
func TestIOUringRecvMsgControlBuffer(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-control")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		buf := n.reserve(8)
		control := n.reserve(64)
		sendControl, sendControlLen := n.rights(a)
		send := n.msg(MessageHeader64{
			Iov: n.iov([2]uint64{uint64(n.str("x")), 1}), IovLen: 1, Control: sendControl, ControlLen: sendControlLen,
		})
		for _, tc := range []struct {
			name           string
			control        hostarch.Addr
			length         uint64
			wantControlLen bool
			wantFlags      int32
		}{
			{"NULL msg_control", 0, 64, false, linux.MSG_CTRUNC},
			{"msg_controllen of 1 GiB", control, 1 << 30, true, 0},
		} {
			n.expect("SENDMSG", netMsgSQE(linux.IORING_OP_SENDMSG, a, send), 1, 0)
			msg := n.msg(MessageHeader64{
				Iov: n.iov([2]uint64{uint64(buf), 8}), IovLen: 1, Control: uint64(tc.control), ControlLen: tc.length,
			})
			n.expect("RECVMSG with "+tc.name, netMsgSQE(linux.IORING_OP_RECVMSG, b, msg), 1, 0)
			if m := n.peekMsg(msg); (m.ControlLen != 0) != tc.wantControlLen || m.Flags != tc.wantFlags {
				n.failf("%s: msg_controllen = %d and msg_flags = %#x, want control data %t and %#x", tc.name, m.ControlLen, m.Flags, tc.wantControlLen, tc.wantFlags)
			}
		}
	})
}

// TestIOUringRecvMsgWaitAllHeader verifies MSG_WAITALL on RECVMSG. Linux writes
// the msghdr after every partial receive, and does not continue a partial
// receive when the msghdr has room for control data.
func TestIOUringRecvMsgWaitAllHeader(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-waitall")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		buf := n.reserve(8)
		header := MessageHeader64{Iov: n.iov([2]uint64{uint64(buf), 8}), IovLen: 1, Flags: 0x1234}
		msg := n.msg(header)
		recv := netMsgSQE(linux.IORING_OP_RECVMSG, b, msg)
		recv.opFlags = linux.MSG_WAITALL
		n.submit(recv)
		n.write(a, "half")
		n.wantNone("RECVMSG with MSG_WAITALL after half of the data")
		if m := n.peekMsg(msg); m.Flags != 0 {
			n.failf("msg_flags after a partial receive = %#x, want 0", m.Flags)
		}
		n.write(a, "full")
		n.want("RECVMSG with MSG_WAITALL", netCQE{1, 8, 0})
		n.wantBytes("RECVMSG with MSG_WAITALL", buf, "halffull")

		header.Control, header.ControlLen = uint64(n.reserve(64)), 64
		recv.addr = uint64(n.msg(header))
		n.write(a, "half")
		n.submit(netLinked(recv), netNOP())
		n.want("RECVMSG with MSG_WAITALL and a control buffer", netCQE{1, 4, 0}, netCQE{2, 0, 0})
	})
}

// TestIOUringWaitAllTruncatedDatagramBreaksLink verifies that MSG_TRUNC under
// MSG_WAITALL breaks the link of RECV and RECVMSG.
func TestIOUringWaitAllTruncatedDatagramBreaksLink(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitall-trunc")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		buf := n.reserve(4)
		for _, recv := range []rawIOUringSQE{
			netSQE(linux.IORING_OP_RECV, b, buf, 4),
			netMsgSQE(linux.IORING_OP_RECVMSG, b, n.bufMsg(buf, 4)),
		} {
			step := fmt.Sprintf("opcode %d", recv.opcode)
			n.write(a, "truncated")
			n.submit(netLinked(recv), netNOP())
			n.want(step, netCQE{1, 4, 0}, netCQE{2, 0, 0})
			recv.opFlags = linux.MSG_WAITALL
			n.write(a, "truncated")
			n.submit(netLinked(recv), netNOP())
			n.want(step+" with MSG_WAITALL", netCQE{1, 4, 0}, netCQE{2, netErrno(linuxerr.ECANCELED), 0})
		}
	})
}

// TestIOUringMultishotRecvMsgTemplate verifies the msghdr of a multishot
// RECVMSG. Linux ignores its addresses, limits only the first message to
// iov_len, and reports the end of a stream with a header.
func TestIOUringMultishotRecvMsgTemplate(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-recvmsg-template")
	runNetTest(t, h, 0, func(n *netTest) {
		const header = 16
		a, b := n.pair(linux.SOCK_STREAM)
		bufs := n.buffers(1, 64, 64, 64)
		template := n.msg(MessageHeader64{Name: 1, Control: 1, Iov: n.iov([2]uint64{1, header + 2}), IovLen: 1})
		n.write(a, "12345")
		n.submit(netMultishot(netMsgSQE(linux.IORING_OP_RECVMSG, b, template), 1))
		n.want("multishot RECVMSG",
			netCQE{1, header + 2, linux.IORING_CQE_F_MORE | linux.IORING_CQE_F_SOCK_NONEMPTY | netBufferFlags(0)},
			netCQE{1, header + 3, linux.IORING_CQE_F_MORE | netBufferFlags(1)})
		n.wantBytes("second message", bufs[1]+header, "345")
		n.closeFD(a)
		n.want("end of the stream", netCQE{1, header, netBufferFlags(2)})
		if got := n.peekU32(bufs[2] + 8); got != 0 {
			n.failf("payloadlen at the end of the stream = %d, want 0", got)
		}
	})
}

// TestIOUringMultishotRecvMsgSmallBuffer verifies that a buffer without room
// for the header fails with EFAULT and returns to its group, and that the
// message stays in the socket.
func TestIOUringMultishotRecvMsgSmallBuffer(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-recvmsg-small")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		n.buffers(1, 24)
		n.write(a, "data")
		template := n.msg(MessageHeader64{NameLen: 16})
		n.expect("multishot RECVMSG", netMultishot(netMsgSQE(linux.IORING_OP_RECVMSG, b, template), 1), netErrno(linuxerr.EFAULT), 0)
		recv := netSQE(linux.IORING_OP_RECV, b, 0, 8)
		recv.flags = linux.IOSQE_BUFFER_SELECT
		recv.bufIndex = 1
		n.expect("RECV", recv, 4, netBufferFlags(0))
	})
}

// TestIOUringRecvPeekAndTruncLengths verifies MSG_PEEK and MSG_TRUNC. A peek
// with MSG_WAITALL ends with the partial result, unlike Linux, which repeats
// the peek.
func TestIOUringRecvPeekAndTruncLengths(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-peek")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		n.write(a, "peek")
		recv := netSQE(linux.IORING_OP_RECV, b, n.reserve(8), 8)
		recv.opFlags = linux.MSG_PEEK | linux.MSG_WAITALL
		n.expect("RECV with MSG_PEEK and MSG_WAITALL", recv, 4, linux.IORING_CQE_F_SOCK_NONEMPTY)
		recv.opFlags = 0
		n.expect("RECV", recv, 4, 0)

		c, d := n.pair(linux.SOCK_DGRAM)
		n.write(c, "datagram")
		short := netSQE(linux.IORING_OP_RECV, d, n.reserve(8), 3)
		short.opFlags = linux.MSG_TRUNC
		n.expect("RECV with MSG_TRUNC", short, 8, 0)
	})
}

// TestIOUringSendWaitAllResumes verifies that a SEND with MSG_WAITALL parks
// after a partial send and completes with the full length, and that a
// cancellation reports the part.
func TestIOUringSendWaitAllResumes(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-waitall", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		const size = 16 << 20
		data, err := mmapTaskAnonPages(n.task, size/uint64(hostarch.PageSize))
		n.check("mmap", err)
		for _, cancel := range []bool{false, true} {
			client, server := n.tcp()
			send := netSQE(linux.IORING_OP_SEND, client, data, size)
			send.opFlags = linux.MSG_WAITALL
			send.userData = 20
			n.submit(send)
			n.wantNone("SEND without a reader")
			if cancel {
				n.submit(rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, fd: -1, addr: 20, userData: 21})
				cqes, err := n.waitN(2)
				n.check("cancel SEND", err)
				for _, c := range cqes {
					if c.UserData == 20 && (c.Res <= 0 || c.Res >= size) {
						n.failf("cancelled SEND = %d, want a part of %d", c.Res, size)
					}
				}
				continue
			}
			got := 0
			for deadline := time.Now().Add(5 * time.Second); got < size && time.Now().Before(deadline); {
				got += len(n.read(server, 1<<20))
				// Run the task work that continues the send. It has no CQE
				// before the last byte, so the wait can expire.
				_, _ = ioUringEnterWithin(n.task, n.ringFD, 0, 1, 0, time.Millisecond)
			}
			n.want("SEND with MSG_WAITALL", netCQE{20, size, 0})
		}
	})
}

// partialSendSocket is a stream socket test double whose SendMsg accepts at
// most chunk bytes per call and returns (n, nil) while remaining permanently
// writable without firing waiter notifications.
type partialSendSocket struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	socket.SendReceiveTimeout

	wq    waiter.Queue
	chunk int
	calls int
	got   []byte
}

var _ socket.Socket = (*partialSendSocket)(nil)

func (*partialSendSocket) Release(context.Context) {}

func (*partialSendSocket) Epollable() bool { return true }

func (s *partialSendSocket) Readiness(mask waiter.EventMask) waiter.EventMask {
	return mask & waiter.WritableEvents
}

func (s *partialSendSocket) EventRegister(e *waiter.Entry) error {
	s.wq.EventRegister(e)
	return nil
}

func (s *partialSendSocket) EventUnregister(e *waiter.Entry) {
	s.wq.EventUnregister(e)
}

func (*partialSendSocket) Connect(*kernel.Task, []byte, bool) *syserr.Error {
	return syserr.ErrNotSupported
}

func (*partialSendSocket) Accept(*kernel.Task, bool, int, bool) (int32, linux.SockAddr, uint32, *syserr.Error) {
	return 0, nil, 0, syserr.ErrNotSupported
}

func (*partialSendSocket) Bind(*kernel.Task, []byte) *syserr.Error {
	return syserr.ErrNotSupported
}

func (*partialSendSocket) Listen(*kernel.Task, int) *syserr.Error {
	return syserr.ErrNotSupported
}

func (*partialSendSocket) Shutdown(*kernel.Task, int) *syserr.Error {
	return syserr.ErrNotSupported
}

func (*partialSendSocket) GetSockOpt(*kernel.Task, int, int, hostarch.Addr, int) (marshal.Marshallable, *syserr.Error) {
	return nil, syserr.ErrNotSupported
}

func (*partialSendSocket) SetSockOpt(*kernel.Task, int, int, []byte) *syserr.Error {
	return syserr.ErrNotSupported
}

func (*partialSendSocket) GetSockName(*kernel.Task) (linux.SockAddr, uint32, *syserr.Error) {
	return nil, 0, syserr.ErrNotSupported
}

func (*partialSendSocket) GetPeerName(*kernel.Task) (linux.SockAddr, uint32, *syserr.Error) {
	return nil, 0, syserr.ErrNotSupported
}

func (*partialSendSocket) GetPeerCreds(*kernel.Task) (marshal.Marshallable, *syserr.Error) {
	return nil, syserr.ErrNotSupported
}

func (*partialSendSocket) RecvMsg(*kernel.Task, usermem.IOSequence, int, bool, ktime.Time, bool, uint64) (int, int, linux.SockAddr, uint32, socket.ControlMessages, *syserr.Error) {
	return 0, 0, nil, 0, socket.ControlMessages{}, syserr.ErrNotSupported
}

func (s *partialSendSocket) SendMsg(t *kernel.Task, src usermem.IOSequence, _ []byte, _ int, _ bool, _ ktime.Time, _ socket.ControlMessages) (int, *syserr.Error) {
	s.calls++
	want := min(int(src.NumBytes()), s.chunk)
	buf := make([]byte, want)
	n, err := src.CopyIn(t, buf)
	if err != nil {
		return n, syserr.FromError(err)
	}
	s.got = append(s.got, buf[:n]...)
	return n, nil
}

func (*partialSendSocket) State() uint32 { return linux.TCP_ESTABLISHED }

func (*partialSendSocket) Type() (int, linux.SockType, int) {
	return linux.AF_INET, linux.SOCK_STREAM, linux.IPPROTO_TCP
}

func installPartialSendSocket(n *netTest, chunk int) (int32, *partialSendSocket) {
	s := &partialSendSocket{chunk: chunk}
	mnt := n.task.Kernel().SocketMount()
	d := sockfs.NewDentry(n.task, mnt)
	defer d.DecRef(n.task)
	err := s.vfsfd.Init(s, linux.O_RDWR, n.task.Credentials(), mnt, d, &vfs.FileDescriptionOptions{
		DenyPRead:         true,
		DenyPWrite:        true,
		UseDentryMetadata: true,
		SpecialFile:       true,
	})
	n.check("init partialSendSocket", err)
	defer s.vfsfd.DecRef(n.task)
	fd, err := n.task.NewFDFrom(0, &s.vfsfd, kernel.FDFlags{})
	n.check("NewFDFrom partialSendSocket", err)
	return fd, s
}

// TestIOUringSendWaitAllPartialNilErrContinues verifies that MSG_WAITALL sends
// continue when a still-writable socket returns (n > 0, err == nil) instead of
// parking forever in rearmPoll.
func TestIOUringSendWaitAllPartialNilErrContinues(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-waitall-nil-err")
	const payload = "0123456789abcdef"
	for _, pollFirst := range []bool{false, true} {
		for _, tc := range []struct {
			name     string
			op       uint8
			isMsg    bool
			zeroCopy bool
		}{
			{"SEND", linux.IORING_OP_SEND, false, false},
			{"SENDMSG", linux.IORING_OP_SENDMSG, true, false},
			{"SEND_ZC", linux.IORING_OP_SEND_ZC, false, true},
			{"SENDMSG_ZC", linux.IORING_OP_SENDMSG_ZC, true, true},
		} {
			t.Run(fmt.Sprintf("%s_pollfirst_%t", tc.name, pollFirst), func(t *testing.T) {
				runNetTest(t, h, 0, func(n *netTest) {
					fd, sock := installPartialSendSocket(n, 4)
					data := n.str(payload)
					var sqe rawIOUringSQE
					if tc.isMsg {
						sqe = netMsgSQE(tc.op, fd, n.bufMsg(data, uint64(len(payload))))
					} else {
						sqe = netSQE(tc.op, fd, data, uint32(len(payload)))
					}
					sqe.opFlags = linux.MSG_WAITALL
					if pollFirst {
						sqe.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
					}
					if tc.zeroCopy {
						n.expectNotif(tc.name, sqe, int32(len(payload)), 0)
					} else {
						n.expect(tc.name, sqe, int32(len(payload)), 0)
					}
					if string(sock.got) != payload {
						n.failf("%s: received %q, want %q", tc.name, sock.got, payload)
					}
					if sock.calls != 4 {
						n.failf("%s: SendMsg calls = %d, want 4", tc.name, sock.calls)
					}
				})
			})
		}
	}
}

// TestIOUringRecvMsgHighBitControlLen verifies that msg_controllen >= 1<<63
// does not wrap negative in AF_UNIX RecvMsg and drop SCM_CREDENTIALS or
// SCM_RIGHTS.
func TestIOUringRecvMsgHighBitControlLen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recvmsg-highbit-controllen")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		one := n.u32(1)
		n.syscall("setsockopt SO_PASSCRED", SetSockOpt, uintptr(b), linux.SOL_SOCKET, linux.SO_PASSCRED, uintptr(one), 4)

		passedFD := n.eventfd()
		refs := n.refsOf(passedFD)
		sendControl, sendControlLen := n.rights(passedFD)
		send := n.msg(MessageHeader64{
			Iov: n.iov([2]uint64{uint64(n.str("x")), 1}), IovLen: 1, Control: sendControl, ControlLen: sendControlLen,
		})

		buf := n.reserve(8)
		controlBuf := n.reserve(128)
		for _, tc := range []struct {
			name   string
			length uint64
		}{
			{"1<<63", 1 << 63},
			{"MaxUint64", math.MaxUint64},
		} {
			n.expect("SENDMSG", netMsgSQE(linux.IORING_OP_SENDMSG, a, send), 1, 0)
			msg := n.msg(MessageHeader64{
				Iov:        n.iov([2]uint64{uint64(buf), 8}),
				IovLen:     1,
				Control:    uint64(controlBuf),
				ControlLen: tc.length,
			})
			n.expect("RECVMSG with msg_controllen "+tc.name, netMsgSQE(linux.IORING_OP_RECVMSG, b, msg), 1, 0)
			m := n.peekMsg(msg)
			// 32 bytes for SCM_CREDENTIALS + 24 bytes for 1-FD SCM_RIGHTS = 56 bytes.
			if m.Flags != 0 || m.ControlLen != 56 {
				n.failf("%s: msg_controllen = %d and msg_flags = %#x, want 56 and 0", tc.name, m.ControlLen, m.Flags)
			}
			raw := n.peek(controlBuf, int(m.ControlLen))
			if typ := hostarch.ByteOrder.Uint32(raw[12:16]); typ != linux.SCM_CREDENTIALS {
				n.failf("%s: first cmsg type = %d, want SCM_CREDENTIALS", tc.name, typ)
			}
			if typ := hostarch.ByteOrder.Uint32(raw[32+12 : 32+16]); typ != linux.SCM_RIGHTS {
				n.failf("%s: second cmsg type = %d, want SCM_RIGHTS", tc.name, typ)
			}
			gotFD := int32(hostarch.ByteOrder.Uint32(raw[32+16 : 32+20]))
			n.closeFD(gotFD)
			refs.want(tc.name+": after closing received FD", 0)
		}
	})
}
