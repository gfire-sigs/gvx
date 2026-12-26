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
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/waiter"
)

// waitReady waits until fd reports one of the events in mask. Loopback TCP
// delivers data and a FIN after the send returns.
func (n *netTest) waitReady(fd int32, mask waiter.EventMask) {
	f := n.file(fd)
	defer f.DecRef(n.task)
	for deadline := time.Now().Add(5 * time.Second); f.Readiness(mask)&mask == 0; {
		if time.Now().After(deadline) {
			n.failf("descriptor %d reports none of the events %#x", fd, mask)
		}
		time.Sleep(time.Millisecond)
	}
}

// udpSelf returns a UDP socket that is connected to its own address.
func (n *netTest) udpSelf() int32 {
	fd, addr := n.boundIP(linux.SOCK_DGRAM)
	n.syscall("connect", Connect, uintptr(fd), uintptr(addr), 16)
	return fd
}

// TestIOUringWaitAllDrainsQueuedPackets verifies that MSG_WAITALL takes every
// queued packet of a SOCK_SEQPACKET socket. No readiness event follows the
// first packet.
func TestIOUringWaitAllDrainsQueuedPackets(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitall-queued")
	for _, parked := range []bool{false, true} {
		for _, op := range []uint8{linux.IORING_OP_RECV, linux.IORING_OP_RECVMSG} {
			t.Run(fmt.Sprintf("opcode_%d_parked_%t", op, parked), func(t *testing.T) {
				runNetTest(t, h, 0, func(n *netTest) {
					a, b := n.pair(linux.SOCK_SEQPACKET)
					buf := n.reserve(16)
					recv := netSQE(op, b, buf, 16)
					if op == linux.IORING_OP_RECVMSG {
						recv = netMsgSQE(op, b, n.bufMsg(buf, 16))
					}
					recv.opFlags = linux.MSG_WAITALL
					if parked {
						n.submit(recv)
						n.wantNone("receive from an empty socket")
					}
					for _, packet := range []string{"abcd", "efgh", "ijkl"} {
						n.write(a, packet)
					}
					if !parked {
						n.submit(recv)
					}
					n.wantNone("receive of 12 out of 16 bytes")
					n.wantBytes("queued packets", buf, "abcdefghijkl")
					n.write(a, "mnop")
					n.want("receive with MSG_WAITALL", netCQE{1, 16, 0})
				})
			})
		}
	}
}

// netStream is a connected stream socket pair and the CQE flag that a receive
// reports after the peer closed its side.
type netStream struct {
	name     string
	peer, fd int32
	endFlag  uint32
}

// streams returns a TCP connection and an AF_UNIX stream pair. Linux
// tcp_inq_hint reports 1 after a FIN; an ended AF_UNIX stream reports 0.
func (n *netTest) streams() []netStream {
	client, server := n.tcp()
	a, b := n.pair(linux.SOCK_STREAM)
	return []netStream{
		{"TCP", client, server, linux.IORING_CQE_F_SOCK_NONEMPTY},
		{"AF_UNIX", a, b, 0},
	}
}

// TestIOUringStreamEnd verifies the results of RECV and RECVMSG at the end of
// a TCP and of an AF_UNIX stream.
func TestIOUringStreamEnd(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-stream-end", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		canceled := netErrno(linuxerr.ECANCELED)
		buf := n.reserve(16)
		for i, st := range n.streams() {
			recv := netSQE(linux.IORING_OP_RECV, st.fd, buf, 16)
			waitAll := recv
			waitAll.opFlags = linux.MSG_WAITALL
			n.submit(netLinked(waitAll), netNOP())
			n.write(st.peer, "half")
			n.wantNone(st.name + ": RECV with MSG_WAITALL after half of the data")
			n.syscall("shutdown", Shutdown, uintptr(st.peer), linux.SHUT_WR)
			n.want(st.name+": RECV with MSG_WAITALL that the end cuts short",
				netCQE{1, 4, st.endFlag}, netCQE{2, canceled, 0})

			n.expect(st.name+": RECV", recv, 0, st.endFlag)
			n.submit(netLinked(waitAll), netNOP())
			n.want(st.name+": RECV with MSG_WAITALL", netCQE{1, 0, st.endFlag}, netCQE{2, canceled, 0})

			header := n.msg(MessageHeader64{
				Name: uint64(n.reserve(16)), NameLen: 16, Iov: n.iov([2]uint64{uint64(buf), 16}), IovLen: 1,
				Control: uint64(n.reserve(64)), ControlLen: 64, Flags: 0x1234,
			})
			waitAllMsg := netMsgSQE(linux.IORING_OP_RECVMSG, st.fd, n.bufMsg(buf, 16))
			waitAllMsg.opFlags = linux.MSG_WAITALL
			n.submit(netLinked(waitAllMsg), netNOP())
			n.want(st.name+": RECVMSG with MSG_WAITALL", netCQE{1, 0, st.endFlag}, netCQE{2, canceled, 0})
			n.expect(st.name+": RECVMSG", netMsgSQE(linux.IORING_OP_RECVMSG, st.fd, header), 0, st.endFlag)
			if m := n.peekMsg(header); m.NameLen != 0 || m.ControlLen != 0 || m.Flags != 0 {
				n.failf("%s: msghdr after RECVMSG = %+v, want lengths and flags of 0", st.name, m)
			}

			bgid := uint16(i + 1)
			n.buffers(bgid, 64)
			n.expect(st.name+": multishot RECV", netMultishot(recv, bgid), 0, st.endFlag)
			template := netMsgSQE(linux.IORING_OP_RECVMSG, st.fd, n.msg(MessageHeader64{}))
			n.expect(st.name+": multishot RECVMSG", netMultishot(template, bgid), 16, st.endFlag|netBufferFlags(0))
		}
	})
}

// TestIOUringSockNonemptyBeforeFIN verifies that a received FIN counts as
// unread data on TCP, and that shutdown(SHUT_RD) does not.
func TestIOUringSockNonemptyBeforeFIN(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-nonempty-fin", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		buf := n.reserve(16)
		for _, st := range n.streams() {
			n.write(st.peer, "last")
			n.syscall("shutdown", Shutdown, uintptr(st.peer), linux.SHUT_WR)
			n.waitReady(st.fd, waiter.EventRdHUp)
			recv := netSQE(linux.IORING_OP_RECV, st.fd, buf, 2)
			n.expect(st.name+": RECV of a part", recv, 2, linux.IORING_CQE_F_SOCK_NONEMPTY)
			n.expect(st.name+": RECV of the rest", recv, 2, st.endFlag)
		}
		_, server := n.tcp()
		n.syscall("shutdown", Shutdown, uintptr(server), linux.SHUT_RD)
		n.expect("RECV after SHUT_RD", netSQE(linux.IORING_OP_RECV, server, buf, 16), 0, 0)
	})
}

// TestIOUringMultishotRecvWaitsOnDrainedStream verifies when a multishot
// receive that used its last buffer fails with ENOBUFS. Linux io_recv_finish
// tries again at once only if the socket has more data or does not report
// msg_inq. A drained TCP or AF_UNIX stream therefore waits, and a datagram
// socket fails at once.
func TestIOUringMultishotRecvWaitsOnDrainedStream(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-drained", withIOUringTestNetwork(t))
	for _, count := range []int{2, maxNetMultishotBatch} {
		for _, op := range []uint8{linux.IORING_OP_RECV, linux.IORING_OP_RECVMSG} {
			t.Run(fmt.Sprintf("opcode_%d_buffers_%d", op, count), func(t *testing.T) {
				runNetTest(t, h, 0, func(n *netTest) {
					a, b := n.pair(linux.SOCK_DGRAM)
					sockets := append(n.streams(), netStream{name: "datagram", peer: a, fd: b})
					for i, st := range sockets {
						stream := st.name != "datagram"
						sqe, header := n.recvSQE(op, st.fd)
						size := header + 4
						bgid := uint16(i + 1)
						n.buffers(bgid, slices.Repeat([]uint32{uint32(size)}, count)...)
						if stream {
							n.write(st.peer, strings.Repeat("abcd", count))
							n.waitReady(st.fd, waiter.EventIn)
						} else {
							for range count {
								n.write(st.peer, "abcd")
							}
						}
						n.submit(netMultishot(sqe, bgid))
						for j := range count {
							flags := linux.IORING_CQE_F_MORE | netBufferFlags(uint32(j))
							if stream && j < count-1 {
								flags |= linux.IORING_CQE_F_SOCK_NONEMPTY
							}
							n.want(st.name, netCQE{1, size, flags})
						}
						if stream {
							n.wantNone(st.name + " without data")
							n.write(st.peer, "more")
						}
						n.want(st.name+" without buffers", netCQE{1, netErrno(linuxerr.ENOBUFS), 0})
					}
				})
			})
		}
	}
}

// TestIOUringMultishotRecvReportsQueuedEnd verifies that a multishot receive
// reports the end of an AF_UNIX stream that was closed before the request ran.
func TestIOUringMultishotRecvReportsQueuedEnd(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-queued-end")
	runNetTest(t, h, 0, func(n *netTest) {
		for i, parked := range []bool{false, true} {
			a, b := n.pair(linux.SOCK_STREAM)
			bgid := uint16(i + 1)
			n.buffers(bgid, 8, 8)
			recv := netMultishot(netSQE(linux.IORING_OP_RECV, b, 0, 0), bgid)
			if parked {
				n.submit(recv)
				n.wantNone("multishot RECV from an empty socket")
			}
			n.write(a, "last")
			n.closeFD(a)
			if !parked {
				n.submit(recv)
			}
			n.want(fmt.Sprintf("multishot RECV (parked %t)", parked),
				netCQE{1, 4, linux.IORING_CQE_F_MORE | netBufferFlags(0)}, netCQE{1, 0, 0})
		}
	})
}

// TestIOUringMultishotRecvMsgLongNameLen verifies that a multishot RECVMSG
// reserves msg_namelen as the guest wrote it, also above the size of struct
// sockaddr_storage. SENDMSG truncates a longer length.
func TestIOUringMultishotRecvMsgLongNameLen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-namelen", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		const header, nameLen, sockAddrLen = 16, 200, 16
		fd := n.udpSelf()
		buf := n.buffers(1, 1024)[0]
		name := n.put(slices.Repeat([]byte{0xee}, nameLen))
		n.write(fd, "payload")
		template := n.msg(MessageHeader64{Name: uint64(name), NameLen: nameLen})
		n.submit(netMultishot(netMsgSQE(linux.IORING_OP_RECVMSG, fd, template), 1))
		n.want("multishot RECVMSG", netCQE{1, header + nameLen + 7, linux.IORING_CQE_F_MORE | netBufferFlags(0)})
		n.wantBytes("payload", buf+header+nameLen, "payload")
		if got := n.peekU32(buf); got != sockAddrLen {
			n.failf("namelen = %d, want %d", got, sockAddrLen)
		}
		if got := hostarch.ByteOrder.Uint16(n.peek(buf+header, 2)); got != linux.AF_INET {
			n.failf("sender family = %d, want AF_INET", got)
		}
		n.want("multishot RECVMSG without buffers", netCQE{1, netErrno(linuxerr.ENOBUFS), 0})

		// The largest length that Linux accepts exceeds every buffer.
		n.buffers(2, 1024)
		template = n.msg(MessageHeader64{NameLen: 1<<31 - 1 - header})
		n.write(fd, "single")
		n.expect("multishot RECVMSG with the largest msg_namelen",
			netMultishot(netMsgSQE(linux.IORING_OP_RECVMSG, fd, template), 2), netErrno(linuxerr.EFAULT), 0)

		data := n.reserve(8)
		single := n.msg(MessageHeader64{Name: uint64(name), NameLen: nameLen, Iov: n.iov([2]uint64{uint64(data), 8}), IovLen: 1})
		n.expect("RECVMSG", netMsgSQE(linux.IORING_OP_RECVMSG, fd, single), 6, 0)
		if m := n.peekMsg(single); m.NameLen != sockAddrLen {
			n.failf("msg_namelen after RECVMSG = %d, want %d", m.NameLen, sockAddrLen)
		}
		// The sender address in name is the address of fd itself.
		send := n.msg(MessageHeader64{Name: uint64(name), NameLen: nameLen, Iov: n.iov([2]uint64{uint64(data), 6}), IovLen: 1})
		n.expect("SENDMSG", netMsgSQE(linux.IORING_OP_SENDMSG, fd, send), 6, 0)
	})
}

// TestIOUringRecvAfterDatagramShutdown verifies that a receive on a UDP socket
// ends with 0 after shutdown(SHUT_RD), as the io-wq attempt of Linux does.
// MSG_DONTWAIT fails with EAGAIN, and a multishot receive keeps waiting.
func TestIOUringRecvAfterDatagramShutdown(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-udp-shutdown", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		fd := n.udpSelf()
		buf := n.reserve(16)
		recv := netSQE(linux.IORING_OP_RECV, fd, buf, 16)
		n.submit(recv)
		n.wantNone("RECV from an empty socket")
		n.syscall("shutdown", Shutdown, uintptr(fd), linux.SHUT_RD)
		n.want("parked RECV", netCQE{1, 0, 0})
		n.expect("RECV", recv, 0, 0)

		header := n.msg(MessageHeader64{
			Name: uint64(n.reserve(16)), NameLen: 16, Iov: n.iov([2]uint64{uint64(buf), 16}), IovLen: 1, Flags: 0x1234,
		})
		n.expect("RECVMSG", netMsgSQE(linux.IORING_OP_RECVMSG, fd, header), 0, 0)
		if m := n.peekMsg(header); m.NameLen != 0 || m.Flags != 0 {
			n.failf("msghdr after RECVMSG = %+v, want msg_namelen and msg_flags of 0", m)
		}

		dontWait := recv
		dontWait.opFlags = linux.MSG_DONTWAIT
		n.expect("RECV with MSG_DONTWAIT", dontWait, netErrno(linuxerr.EAGAIN), 0)

		n.buffers(1, 16)
		n.submit(netMultishot(recv, 1))
		n.wantNone("multishot RECV")
		n.cancel("cancel the multishot RECV", 1, netCQE{1, netErrno(linuxerr.ECANCELED), 0})
	})
}

// recvSQE returns a RECV without a buffer or a RECVMSG with an empty
// msghdr on fd, and the bytes that a multishot request puts before each
// payload.
func (n *netTest) recvSQE(op uint8, fd int32) (sqe rawIOUringSQE, header int32) {
	if op == linux.IORING_OP_RECVMSG {
		return netMsgSQE(op, fd, n.msg(MessageHeader64{})), 16
	}
	return netSQE(op, fd, 0, 0), 0
}

// TestIOUringMultishotRecvDontWait verifies that a multishot receive with
// MSG_DONTWAIT ends with EAGAIN once the socket is drained. Linux keeps the
// request armed only when IOSQE_ASYNC armed it before the first issue.
// O_NONBLOCK on the socket has no such effect.
func TestIOUringMultishotRecvDontWait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-dontwait", withIOUringTestNetwork(t))
	again, canceled := netErrno(linuxerr.EAGAIN), netErrno(linuxerr.ECANCELED)
	for _, op := range []uint8{linux.IORING_OP_RECV, linux.IORING_OP_RECVMSG} {
		t.Run(fmt.Sprintf("opcode_%d", op), func(t *testing.T) {
			runNetTest(t, h, 0, func(n *netTest) {
				a, b := n.pair(linux.SOCK_DGRAM)
				for i, st := range append(n.streams(), netStream{name: "datagram", peer: a, fd: b}) {
					bgid := uint16(i + 1)
					n.buffers(bgid, 32, 32, 32, 32)
					sqe, header := n.recvSQE(op, st.fd)
					sqe = netMultishot(sqe, bgid)
					data := func(bid uint32) netCQE {
						return netCQE{1, header + 4, linux.IORING_CQE_F_MORE | netBufferFlags(bid)}
					}

					dontWait := sqe
					dontWait.opFlags = linux.MSG_DONTWAIT
					n.expect(st.name+" without data", dontWait, again, 0)
					n.write(st.peer, "data")
					n.waitReady(st.fd, waiter.EventIn)
					n.submit(netLinked(dontWait), netNOP())
					n.want(st.name+" with data", data(0), netCQE{1, again, 0}, netCQE{2, canceled, 0})

					armed := dontWait
					armed.flags |= linux.IOSQE_ASYNC
					n.submit(armed)
					n.wantNone(st.name + " with IOSQE_ASYNC")
					n.write(st.peer, "data")
					n.want(st.name+" with IOSQE_ASYNC and data", data(1))
					n.wantNone(st.name + " with IOSQE_ASYNC after the data")
					n.cancel(st.name+": cancel", 1, netCQE{1, canceled, 0})

					f := n.file(st.fd)
					err := f.SetStatusFlags(n.task, n.task.Credentials(), linux.O_NONBLOCK)
					f.DecRef(n.task)
					n.check("O_NONBLOCK", err)
					n.write(st.peer, "data")
					n.submit(sqe)
					n.want(st.name+" with O_NONBLOCK", data(2))
					n.wantNone(st.name + " with O_NONBLOCK after the data")
					n.cancel(st.name+": cancel", 1, netCQE{1, canceled, 0})
				}
			})
		})
	}
}

// TestIOUringMultishotRecvDontWaitLongQueue verifies that a multishot receive
// with MSG_DONTWAIT also ends with EAGAIN after a full batch. Linux stops
// after MULTISHOT_MAX_RETRY retries, gvx after maxNetMultishotBatch messages.
func TestIOUringMultishotRecvDontWaitLongQueue(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-dontwait-long")
	runNetTest(t, h, 0, func(n *netTest) {
		const count = maxNetMultishotBatch + 4
		a, b := n.pair(linux.SOCK_STREAM)
		n.buffers(1, slices.Repeat([]uint32{4}, count)...)
		n.write(a, strings.Repeat("abcd", count))
		sqe := netMultishot(netSQE(linux.IORING_OP_RECV, b, 0, 0), 1)
		sqe.opFlags = linux.MSG_DONTWAIT
		n.submit(sqe)
		for i := range maxNetMultishotBatch {
			flags := linux.IORING_CQE_F_MORE | linux.IORING_CQE_F_SOCK_NONEMPTY | netBufferFlags(uint32(i))
			n.want("data", netCQE{1, 4, flags})
		}
		n.want("end of the batch", netCQE{1, netErrno(linuxerr.EAGAIN), 0})
	})
}

// TestIOUringRecvAfterUnixDatagramShutdown verifies receives on an AF_UNIX
// datagram socket after shutdown(SHUT_RD). A nonblocking Linux receive returns
// EAGAIN there, so a multishot request keeps waiting. A single-shot request
// ends with 0. A queued empty datagram still counts as a message.
func TestIOUringRecvAfterUnixDatagramShutdown(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-unix-dgram-shutdown")
	for _, op := range []uint8{linux.IORING_OP_RECV, linux.IORING_OP_RECVMSG} {
		t.Run(fmt.Sprintf("opcode_%d", op), func(t *testing.T) {
			runNetTest(t, h, 0, func(n *netTest) {
				_, b := n.pair(linux.SOCK_DGRAM)
				n.buffers(1, 32, 32)
				single, header := n.recvSQE(op, b)
				multishot := netMultishot(single, 1)
				dontWait := single
				dontWait.opFlags = linux.MSG_DONTWAIT
				canceled := netCQE{1, netErrno(linuxerr.ECANCELED), 0}

				n.submit(multishot)
				n.wantNone("multishot receive from an empty socket")
				n.syscall("shutdown", Shutdown, uintptr(b), linux.SHUT_RD)
				n.wantNone("parked multishot receive after SHUT_RD")
				n.cancel("cancel", 1, canceled)
				n.submit(multishot)
				n.wantNone("multishot receive after SHUT_RD")
				n.cancel("cancel", 1, canceled)
				n.expect("receive with MSG_DONTWAIT", dontWait, netErrno(linuxerr.EAGAIN), 0)
				n.expect("receive", single, 0, 0)

				c, d := n.pair(linux.SOCK_DGRAM)
				n.expect("SEND of an empty datagram", netSQE(linux.IORING_OP_SEND, c, 0, 0), 0, 0)
				n.expect("SEND of an empty datagram", netSQE(linux.IORING_OP_SEND, c, 0, 0), 0, 0)
				n.syscall("shutdown", Shutdown, uintptr(d), linux.SHUT_RD)
				dontWait.fd, multishot.fd = d, d
				n.expect("receive of an empty datagram with MSG_DONTWAIT", dontWait, 0, 0)
				var flags uint32
				if header > 0 {
					flags = netBufferFlags(0)
				}
				n.expect("multishot receive of an empty datagram", multishot, header, flags)
			})
		})
	}
}

// TestIOUringRecvRefusesOOB verifies the errno of MSG_OOB on sockets without
// urgent data, and that the data and the provided buffer stay in place.
func TestIOUringRecvRefusesOOB(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-recv-oob", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		client, server := n.tcp()
		buf := n.reserve(16)
		udp := n.udpSelf()
		n.buffers(1, 16)
		type socketCase struct {
			name     string
			peer, fd int32
			want     int32
		}
		cases := []socketCase{
			{"TCP", client, server, netErrno(linuxerr.EINVAL)},
			{"UDP", udp, udp, 4},
		}
		for _, tc := range []struct {
			stype linux.SockType
			want  error
		}{
			{linux.SOCK_STREAM, linuxerr.EINVAL},
			{linux.SOCK_DGRAM, linuxerr.EOPNOTSUPP},
			{linux.SOCK_SEQPACKET, linuxerr.EOPNOTSUPP},
		} {
			a, b := n.pair(tc.stype)
			cases = append(cases, socketCase{fmt.Sprintf("AF_UNIX type %d", tc.stype), a, b, netErrno(tc.want)})
		}
		for _, tc := range cases {
			n.write(tc.peer, "data")
			n.waitReady(tc.fd, waiter.EventIn)
			for _, recv := range []rawIOUringSQE{
				netSQE(linux.IORING_OP_RECV, tc.fd, buf, 16),
				netMsgSQE(linux.IORING_OP_RECVMSG, tc.fd, n.bufMsg(buf, 16)),
			} {
				recv.opFlags = linux.MSG_OOB
				n.expect(fmt.Sprintf("%s: opcode %d with MSG_OOB", tc.name, recv.opcode), recv, tc.want, 0)
				if tc.want > 0 {
					n.write(tc.peer, "data")
					n.waitReady(tc.fd, waiter.EventIn)
					continue
				}
				recv.opFlags = 0
				n.expect(fmt.Sprintf("%s: opcode %d", tc.name, recv.opcode), recv, 4, 0)
				n.write(tc.peer, "data")
				n.waitReady(tc.fd, waiter.EventIn)
			}
		}
		multishot := netMultishot(netSQE(linux.IORING_OP_RECV, server, 0, 0), 1)
		multishot.opFlags = linux.MSG_OOB
		n.expect("multishot RECV with MSG_OOB", multishot, netErrno(linuxerr.EINVAL), 0)
		multishot.opFlags = 0
		n.submit(multishot)
		n.want("multishot RECV", netCQE{1, 4, linux.IORING_CQE_F_MORE | netBufferFlags(0)})
	})
}
