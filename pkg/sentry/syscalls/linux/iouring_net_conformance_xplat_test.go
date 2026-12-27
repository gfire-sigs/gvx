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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
)

// TestIOUringMultishotAcceptCopiesPeerAddressAndSetsSockNonEmpty verifies that
// a multishot ACCEPT writes the peer address, and that ACCEPT reports the rest
// of a TCP backlog through IORING_CQE_F_SOCK_NONEMPTY. Linux unix_accept does
// not report its backlog.
func TestIOUringMultishotAcceptCopiesPeerAddressAndSetsSockNonEmpty(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-accept-addr-nonempty", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		tcp, tcpAddr := n.tcpListener()
		unix := n.listener("accept-nonempty")
		for range 3 {
			n.tcpDial(tcpAddr)
			n.dial("accept-nonempty")
		}
		// The last segment of each TCP handshake arrives after connect.
		time.Sleep(netQuiet)
		for _, tc := range []struct {
			name        string
			fd          int32
			family      uint16
			addrLen     uint32
			backlogFlag uint32
		}{
			{"TCP", tcp, linux.AF_INET, 16, linux.IORING_CQE_F_SOCK_NONEMPTY},
			{"AF_UNIX", unix, linux.AF_UNIX, 2, 0},
		} {
			peer, peerLen := n.reserve(128), n.u32(110)
			single := netSQE(linux.IORING_OP_ACCEPT, tc.fd, 0, 0)
			multishot := netSQE(linux.IORING_OP_ACCEPT, tc.fd, peer, 0)
			multishot.ioPrio = linux.IORING_ACCEPT_MULTISHOT
			multishot.off = uint64(peerLen)
			n.submit(single, multishot)
			for i, want := range []uint32{tc.backlogFlag, tc.backlogFlag | linux.IORING_CQE_F_MORE, linux.IORING_CQE_F_MORE} {
				cqe, err := n.waitOne()
				n.check("ACCEPT", err)
				if cqe.Res < 0 || cqe.Flags != want {
					n.failf("%s ACCEPT %d: CQE = %+v, want a descriptor and flags %#x", tc.name, i, cqe, want)
				}
			}
			if family := hostarch.ByteOrder.Uint16(n.peek(peer, 2)); family != tc.family {
				n.failf("%s peer family = %d, want %d", tc.name, family, tc.family)
			}
			if got := n.peekU32(peerLen); got != tc.addrLen {
				n.failf("%s peer addrlen = %d, want %d", tc.name, got, tc.addrLen)
			}
		}
	})
}

// TestIOUringAcceptPeerAddressErrors verifies that ACCEPT closes the accepted
// connection when it cannot write the peer address.
func TestIOUringAcceptPeerAddressErrors(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-accept-addr-errors")
	runNetTest(t, h, 0, func(n *netTest) {
		listener := n.listener("accept-errors")
		for _, tc := range []struct {
			name    string
			addrLen hostarch.Addr
			want    error
		}{
			{"NULL addrlen", 0, linuxerr.EFAULT},
			{"negative addrlen", n.u32(1 << 31), linuxerr.EINVAL},
		} {
			client := n.dial("accept-errors")
			accept := netSQE(linux.IORING_OP_ACCEPT, listener, n.reserve(16), 0)
			accept.off = uint64(tc.addrLen)
			n.expect(tc.name, accept, netErrno(tc.want), 0)
			if got := n.read(client, 1); got != "" {
				n.failf("%s: client read %q, want the end of the stream", tc.name, got)
			}
			recv := netSQE(linux.IORING_OP_RECV, client, n.reserve(8), 8)
			recv.opFlags = linux.MSG_DONTWAIT
			n.expect(tc.name+": RECV on the client", recv, 0, 0)
		}
	})
}

// TestIOUringNetworkShortIOLinkBehavior verifies that a short receive breaks a
// link only with MSG_WAITALL.
func TestIOUringNetworkShortIOLinkBehavior(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-shortio-links")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		buf := n.reserve(16)
		recv := netSQE(linux.IORING_OP_RECV, b, buf, 16)
		for _, sqe := range []rawIOUringSQE{recv, netMsgSQE(linux.IORING_OP_RECVMSG, b, n.bufMsg(buf, 16))} {
			n.write(a, "abc")
			n.submit(netLinked(sqe), netNOP())
			n.want(fmt.Sprintf("short opcode %d", sqe.opcode), netCQE{1, 3, 0}, netCQE{2, 0, 0})
		}
		n.syscall("shutdown", Shutdown, uintptr(a), linux.SHUT_WR)
		n.submit(netLinked(recv), netNOP())
		n.want("RECV at the end of the stream", netCQE{1, 0, 0}, netCQE{2, 0, 0})
		recv.opFlags = linux.MSG_WAITALL
		n.submit(netLinked(recv), netNOP())
		n.want("RECV with MSG_WAITALL at the end of the stream",
			netCQE{1, 0, 0}, netCQE{2, netErrno(linuxerr.ECANCELED), 0})
	})
}

// TestIOUringSendMsgControlCopiedAtIssueAndPrepCopyLimits verifies that the
// MaxPrepCopyBytes limit of a sandbox counts the iovecs of parked requests but
// not their control data, and that two sandboxes in one process have separate
// budgets.
func TestIOUringSendMsgControlCopiedAtIssueAndPrepCopyLimits(t *testing.T) {
	h1 := bootIOUringTestTask(t, "iouring-prep-cap-1")
	h2 := bootIOUringTestTask(t, "iouring-prep-cap-2")
	lim := iouring.DefaultLimits()
	lim.MaxPrepCopyBytes = 8192
	for _, h := range []*ioUringTaskHarness{h1, h2} {
		if err := iouring.SetLimits(h.k, lim); err != nil {
			t.Fatalf("SetLimits: %v", err)
		}
	}
	// 384 iovecs take 6 KiB of the 8 KiB budget.
	const iovecs = 384
	parked := func(n *netTest, fd int32, userData uint64) rawIOUringSQE {
		msg := n.msg(MessageHeader64{Iov: uint64(n.reserve(iovecs * 16)), IovLen: iovecs})
		sqe := netMsgSQE(linux.IORING_OP_RECVMSG, fd, msg)
		sqe.userData = userData
		return sqe
	}
	runNetTest(t, h1, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		// The zeroed control data fails to parse at issue. Copying it at
		// submission would exceed the limit and fail with ENOMEM.
		msg := n.msg(MessageHeader64{
			Iov: n.iov([2]uint64{uint64(n.str("x")), 1}), IovLen: 1, Control: uint64(n.reserve(12288)), ControlLen: 12288,
		})
		n.expect("SENDMSG with 12 KiB of control data", netMsgSQE(linux.IORING_OP_SENDMSG, a, msg), netErrno(linuxerr.EINVAL), 0)
		tooLong := n.msg(MessageHeader64{Control: 1, ControlLen: maxControlLen + 1})
		n.expect("SENDMSG above the control limit", netMsgSQE(linux.IORING_OP_SENDMSG, a, tooLong), netErrno(linuxerr.ENOBUFS), 0)

		n.submit(parked(n, b, 10))
		n.expect("RECVMSG above the budget", parked(n, b, 11), netErrno(linuxerr.ENOMEM), 0)

		// The other sandbox still has its whole budget.
		runNetTest(t, h2, 0, func(n2 *netTest) {
			_, d := n2.pair(linux.SOCK_DGRAM)
			n2.submit(parked(n2, d, 20))
			n2.cancel("cancel RECVMSG in the second sandbox", 20, netCQE{20, netErrno(linuxerr.ECANCELED), 0})
		})

		// The end of the parked request returns its budget.
		n.cancel("cancel RECVMSG", 10, netCQE{10, netErrno(linuxerr.ECANCELED), 0})
		n.submit(parked(n, b, 12))
		n.cancel("cancel RECVMSG after the budget returned", 12, netCQE{12, netErrno(linuxerr.ECANCELED), 0})
	})
}

// TestIOUringSCMRightsRejectsRingFD verifies that sendmsg, sendmmsg, and SENDMSG
// refuse to pass an io_uring descriptor, as Linux scm_fp_copy does, and still
// pass other descriptors.
func TestIOUringSCMRightsRejectsRingFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-scm-rights")
	runNetTest(t, h, 0, func(n *netTest) {
		a, _ := n.pair(linux.SOCK_DGRAM)
		header := func(fd int32) hostarch.Addr {
			control, length := n.rights(fd)
			m := MessageHeader64{Iov: n.iov([2]uint64{uint64(n.str("x")), 1}), IovLen: 1, Control: control, ControlLen: length}
			addr := n.msg(m)
			// msg_len of struct mmsghdr follows the msghdr.
			n.reserve(8)
			return addr
		}
		for _, tc := range []struct {
			name string
			fd   int32
			want int32
		}{
			{"ring descriptor", n.ringFD, netErrno(linuxerr.EINVAL)},
			{"socket", a, 1},
		} {
			msg := header(tc.fd)
			n.expect("SENDMSG with a "+tc.name, netMsgSQE(linux.IORING_OP_SENDMSG, a, msg), tc.want, 0)
			if got := n.syscallResult(SendMsg, uintptr(a), uintptr(msg), 0); got != tc.want {
				n.failf("sendmsg with a %s = %d, want %d", tc.name, got, tc.want)
			}
			if got := n.syscallResult(SendMMsg, uintptr(a), uintptr(msg), 1, 0); got != tc.want {
				n.failf("sendmmsg with a %s = %d, want %d", tc.name, got, tc.want)
			}
		}
	})
}

// TestIOUringSendZCFixedBufferAndTagLifetime verifies that a parked SEND_ZC
// keeps its registered buffer. The release tag of the buffer arrives only
// after the request completes, and a request that never ran also returns it.
func TestIOUringSendZCFixedBufferAndTagLifetime(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-fixedbuf", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		client, server := n.tcp()
		const payload = "fixed-send-zc-payload"
		buf := n.str(payload)
		const tag = 0x55aa
		reg := linux.IOUringRsrcRegister{
			Nr:   1,
			Data: n.iov([2]uint64{uint64(buf), uint64(len(payload))}),
			Tags: uint64(n.put(hostarch.ByteOrder.AppendUint64(nil, tag))),
		}
		raw := make([]byte, reg.SizeBytes())
		reg.MarshalBytes(raw)
		n.register("REGISTER_BUFFERS2", linux.IORING_REGISTER_BUFFERS2, n.put(raw), uint32(len(raw)))
		zc := netSQE(linux.IORING_OP_SEND_ZC, client, buf, uint32(len(payload)))
		zc.ioPrio = linux.IORING_RECVSEND_FIXED_BUF

		// A chain whose second member fails prep cancels the SEND_ZC.
		bad := netNOP()
		bad.ioPrio = 1
		n.submit(netLinked(zc), bad)
		n.want("chain with an invalid member", netCQE{1, netErrno(linuxerr.ECANCELED), 0}, netCQE{2, netErrno(linuxerr.EINVAL), 0})

		filled := n.fill(client)
		n.submit(zc)
		n.wantNone("SEND_ZC on a full socket")
		n.register("UNREGISTER_BUFFERS", linux.IORING_UNREGISTER_BUFFERS, 0, 0)
		n.wantNone("tag while the SEND_ZC is parked")
		if got := len(n.read(server, filled)); got != filled {
			n.failf("drained %d bytes, want %d", got, filled)
		}
		n.wantSet("SEND_ZC after the drain",
			netCQE{1, int32(len(payload)), linux.IORING_CQE_F_MORE}, netCQE{1, 0, netNotifFlag()}, netCQE{tag, 0, 0})
		if got := n.read(server, len(payload)); got != payload {
			n.failf("received %q, want %q", got, payload)
		}
	})
}
