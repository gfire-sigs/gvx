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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// rightsMsg places a msghdr that sends size bytes at buf together with
// descriptor fd.
func (n *netTest) rightsMsg(buf hostarch.Addr, size uint64, fd int32) hostarch.Addr {
	control, controlLen := n.rights(fd)
	return n.msg(MessageHeader64{
		Iov: n.iov([2]uint64{uint64(buf), size}), IovLen: 1, Control: control, ControlLen: controlLen,
	})
}

// controlMsg places a msghdr with one 16-byte data segment and room for
// control data. It returns the msghdr and the address of the first passed
// descriptor.
func (n *netTest) controlMsg() (msg, passed hostarch.Addr) {
	const room = 64
	control := n.reserve(room)
	return n.msg(MessageHeader64{
		Iov: n.iov([2]uint64{uint64(n.reserve(16)), 16}), IovLen: 1, Control: uint64(control), ControlLen: room,
	}), control + 16
}

// unshareFiles gives the task its own copy of the descriptor table, as if
// another task shared the table before.
func (n *netTest) unshareFiles() {
	old := n.task.FDTable()
	old.IncRef()
	n.syscall("unshare", Unshare, linux.CLONE_FILES)
	if n.task.FDTable() == old {
		n.failf("unshare(CLONE_FILES) kept the descriptor table")
	}
	old.DecRef(n.task)
}

// TestIOUringControlDataAfterUnshare verifies that parked SENDMSG and RECVMSG
// requests with control data use the new descriptor table after
// unshare(CLONE_FILES), as Linux task work does.
func TestIOUringControlDataAfterUnshare(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-control-unshare")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		c, d := n.pair(linux.SOCK_STREAM)
		filled := n.fill(c)
		msg, passed := n.controlMsg()
		send := netMsgSQE(linux.IORING_OP_SENDMSG, c, n.rightsMsg(n.str("rights"), 6, n.eventfd()))
		send.userData = 2
		n.submit(netMsgSQE(linux.IORING_OP_RECVMSG, b, msg), send)
		n.wantNone("RECVMSG and SENDMSG that wait")

		n.unshareFiles()
		n.expect("SENDMSG after unshare", netMsgSQE(linux.IORING_OP_SENDMSG, a, n.rightsMsg(n.str("x"), 1, a)), 1, 0)
		n.want("parked RECVMSG", netCQE{1, 1, 0})
		n.file(int32(n.peekU32(passed))).DecRef(n.task)

		if got := len(n.read(d, filled)); got != filled {
			n.failf("drained %d bytes, want %d", got, filled)
		}
		n.want("parked SENDMSG", netCQE{2, 6, 0})
		msg, passed = n.controlMsg()
		n.expect("RECVMSG of the parked message", netMsgSQE(linux.IORING_OP_RECVMSG, d, msg), 6, 0)
		n.file(int32(n.peekU32(passed))).DecRef(n.task)
	})
}

// TestIOUringSQPollControlDataAfterUnshare verifies that an SQPOLL request
// with control data fails once the ring creator has left the descriptor table
// that a Linux SQPOLL thread would keep.
func TestIOUringSQPollControlDataAfterUnshare(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-control-unshare-sqpoll")
	runNetTest(t, h, linux.IORING_SETUP_SQPOLL, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		msg, _ := n.controlMsg()
		n.submit(netMsgSQE(linux.IORING_OP_RECVMSG, b, msg))
		n.wantNone("RECVMSG that waits")
		n.unshareFiles()
		n.write(a, "x")
		n.want("parked RECVMSG", netCQE{1, netErrno(linuxerr.ECANCELED), 0})
	})
}

// netRefs compares the reference count of one file description with its count
// at the start.
type netRefs struct {
	n    *netTest
	file *vfs.FileDescription
	base int64
}

// refsOf starts to count the references of descriptor fd.
func (n *netTest) refsOf(fd int32) *netRefs {
	f := n.file(fd)
	defer f.DecRef(n.task)
	return &netRefs{n: n, file: f, base: f.ReadRefs() - 1}
}

// want fails unless the file has extra references more than at the start.
func (r *netRefs) want(step string, extra int64) {
	if got := r.file.ReadRefs() - r.base; got != extra {
		r.n.failf("%s: %d extra references, want %d", step, got, extra)
	}
}

// TestIOUringSendRightsReferences verifies that a SENDMSG holds a reference on
// a passed file only while the message is queued.
func TestIOUringSendRightsReferences(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-rights-refs")
	for _, tc := range []struct {
		name  string
		stype linux.SockType
	}{{"stream", linux.SOCK_STREAM}, {"dgram", linux.SOCK_DGRAM}, {"seqpacket", linux.SOCK_SEQPACKET}} {
		t.Run(tc.name, func(t *testing.T) {
			runNetTest(t, h, 0, func(n *netTest) {
				const size = 4096
				a, b := n.pair(tc.stype)
				fd := n.eventfd()
				refs := n.refsOf(fd)
				filled := n.fill(a)
				send := netMsgSQE(linux.IORING_OP_SENDMSG, a, n.rightsMsg(n.reserve(size), size, fd))
				dontWait := send
				dontWait.opFlags = linux.MSG_DONTWAIT
				n.expect("SENDMSG with MSG_DONTWAIT", dontWait, netErrno(linuxerr.EAGAIN), 0)
				refs.want("SENDMSG that failed with EAGAIN", 0)

				n.submit(send)
				n.wantNone("SENDMSG on a full socket")
				refs.want("parked SENDMSG", 0)
				n.cancel("cancel SENDMSG", 1, netCQE{1, netErrno(linuxerr.ECANCELED), 0})
				refs.want("cancelled SENDMSG", 0)

				n.submit(send)
				n.wantNone("SENDMSG on a full socket")
				if got := len(n.read(b, filled)); got != filled {
					n.failf("drained %d bytes, want %d", got, filled)
				}
				n.want("SENDMSG after the drain", netCQE{1, size, 0})
				refs.want("queued message", 1)
				n.closeFD(b)
				refs.want("closed receiver", 0)
			})
		})
	}
}

// TestIOUringSendRightsOnce verifies that a SENDMSG that MSG_WAITALL continues
// passes its descriptor only with the first part.
func TestIOUringSendRightsOnce(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-send-rights-once")
	runNetTest(t, h, 0, func(n *netTest) {
		const size = 4 << 20
		data, err := mmapTaskAnonPages(n.task, size/uint64(hostarch.PageSize))
		n.check("mmap", err)
		a, b := n.pair(linux.SOCK_STREAM)
		fd := n.eventfd()
		refs := n.refsOf(fd)
		send := netMsgSQE(linux.IORING_OP_SENDMSG, a, n.rightsMsg(data, size, fd))
		send.opFlags = linux.MSG_WAITALL
		n.submit(send)
		n.wantNone("SENDMSG without a reader")
		refs.want("first part", 1)
		// A second copy of the control data would now fail with EBADF.
		n.closeFD(fd)
		for got := 0; got < size; {
			part := len(n.read(b, 1<<16))
			if part == 0 {
				n.failf("received %d bytes, want %d", got, size)
			}
			got += part
			// Run the task work that continues the send.
			_, _ = ioUringEnterWithin(n.task, n.ringFD, 0, 1, 0, netQuiet/30)
		}
		n.want("SENDMSG with MSG_WAITALL", netCQE{1, size, 0})
	})
}

// TestIOUringRecvRightsReferences verifies that a receive drops its references
// on passed files and leaves only the installed descriptor.
func TestIOUringRecvRightsReferences(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-rights-refs")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		fd := n.eventfd()
		refs := n.refsOf(fd)
		buf := n.reserve(16)
		bufs := n.buffers(1, 256, 256, 256)
		send := netMsgSQE(linux.IORING_OP_SENDMSG, a, n.rightsMsg(n.str("x"), 1, fd))
		msg, passed := n.controlMsg()
		// The template reserves 16 + 64 bytes in front of the payload.
		template := netMsgSQE(linux.IORING_OP_RECVMSG, b, n.msg(MessageHeader64{ControlLen: 64}))
		plain := netMsgSQE(linux.IORING_OP_RECVMSG, b, n.msg(MessageHeader64{}))
		for _, tc := range []struct {
			name      string
			sqe       rawIOUringSQE
			want      netCQE
			installed hostarch.Addr
		}{
			{"RECV", netSQE(linux.IORING_OP_RECV, b, buf, 16), netCQE{1, 1, 0}, 0},
			{"multishot RECV", netMultishot(netSQE(linux.IORING_OP_RECV, b, 0, 0), 1), netCQE{1, 1, linux.IORING_CQE_F_MORE | netBufferFlags(0)}, 0},
			{"RECVMSG without control space", netMsgSQE(linux.IORING_OP_RECVMSG, b, n.bufMsg(buf, 16)), netCQE{1, 1, 0}, 0},
			{"RECVMSG", netMsgSQE(linux.IORING_OP_RECVMSG, b, msg), netCQE{1, 1, 0}, passed},
			{"multishot RECVMSG", netMultishot(template, 1), netCQE{1, 16 + 64 + 1, linux.IORING_CQE_F_MORE | netBufferFlags(1)}, bufs[1] + 16 + 16},
			{"multishot RECVMSG without control space", netMultishot(plain, 1), netCQE{1, 16 + 1, linux.IORING_CQE_F_MORE | netBufferFlags(2)}, 0},
		} {
			n.expect("SENDMSG", send, 1, 0)
			refs.want(tc.name+": queued message", 1)
			n.submit(tc.sqe)
			n.want(tc.name, tc.want)
			switch lastBuffer := linux.IORING_CQE_F_MORE | netBufferFlags(2); tc.want.flags {
			case 0:
			case lastBuffer:
				n.want(tc.name+": no buffers", netCQE{1, netErrno(linuxerr.ENOBUFS), 0})
			default:
				n.cancel(tc.name+": cancel", 1, netCQE{1, netErrno(linuxerr.ECANCELED), 0})
			}
			if tc.installed != 0 {
				refs.want(tc.name+": installed descriptor", 1)
				n.closeFD(int32(n.peekU32(tc.installed)))
			}
			refs.want(tc.name, 0)
		}

		// On a closed stream, F_SOCK_NONEMPTY needs a peek, which takes its
		// own references for a moment.
		c, d := n.pair(linux.SOCK_STREAM)
		send.fd = c
		n.write(c, "x")
		n.expect("SENDMSG on a stream", send, 1, 0)
		n.closeFD(c)
		n.expect("RECV before the message", netSQE(linux.IORING_OP_RECV, d, buf, 1), 1, linux.IORING_CQE_F_SOCK_NONEMPTY)
		refs.want("message after the peek", 1)
		n.expect("RECV of the message", netSQE(linux.IORING_OP_RECV, d, buf, 1), 1, 0)
		refs.want("closed stream", 0)
	})
}

// TestIOUringDirectAcceptReferences verifies that a direct ACCEPT leaves the
// connection only in the fixed file table: it ends when the table goes away.
func TestIOUringDirectAcceptReferences(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-direct-accept-refs")
	runNetTest(t, h, 0, func(n *netTest) {
		reg := linux.IOUringRsrcRegister{Nr: 1, Flags: linux.IORING_RSRC_REGISTER_SPARSE}
		n.check("REGISTER_FILES2", registerFiles2(n.task, n.ringFD, n.reserve(reg.SizeBytes()), reg, uint32(reg.SizeBytes())))
		listener := n.listener("direct-refs")
		accept := netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0)
		accept.spliceFD = netFileIndexAlloc()

		client := n.dial("direct-refs")
		n.expect("direct ACCEPT", accept, 0, 0)
		// The table is full now, so the next connection has no slot.
		refused := n.dial("direct-refs")
		n.expect("direct ACCEPT without a slot", accept, netErrno(linuxerr.ENFILE), 0)
		n.waitReady(refused, waiter.EventRdHUp)

		f := n.file(client)
		defer f.DecRef(n.task)
		if f.Readiness(waiter.EventRdHUp)&waiter.EventRdHUp != 0 {
			n.failf("the accepted connection ended early")
		}
		n.register("UNREGISTER_FILES", linux.IORING_UNREGISTER_FILES, 0, 0)
		n.waitReady(client, waiter.EventRdHUp)
	})
}
