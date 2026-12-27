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
)

// netPollFirstCase submits one SQE. When trigger is set, the request must stay
// pending until trigger runs; otherwise it must complete at once.
type netPollFirstCase struct {
	name    string
	sqe     rawIOUringSQE
	trigger func()
	// want is the CQE result. netAnyFD stands for any descriptor.
	want int32
	// notif requires a zero-copy failure: the result CQE carries
	// IORING_CQE_F_MORE, and a notification CQE ends the request.
	notif bool
}

// netAnyFD is a want value of netPollFirstCase.
const netAnyFD = 1 << 30

// netEventfdOne is an eventfd write of 1.
var netEventfdOne = string(hostarch.ByteOrder.AppendUint64(nil, 1))

// TestIOUringPollFirstWithAsync verifies IORING_RECVSEND_POLL_FIRST and
// IORING_ACCEPT_POLL_FIRST with and without IOSQE_ASYNC, and multishot RECV
// with IOSQE_ASYNC. Linux returns -EAGAIN from the first issue and arms poll,
// so a request on a file that is not ready waits for readiness and only then
// reports its result, even ENOTSOCK. io_recv and io_accept test POLL_FIRST
// before they resolve the socket; io_recvmsg, io_send, and io_sendmsg resolve
// the socket first. A file that is already ready proceeds at once. With
// MSG_DONTWAIT or IORING_ACCEPT_DONTWAIT, the first -EAGAIN is final, even on
// a ready file.
//
// Each dispatch path runs the cases: io_uring_enter, the SQPOLL thread, and a
// linked successor of an asynchronous head.
func TestIOUringPollFirstWithAsync(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-async")
	for _, dispatch := range []string{"submit", "sqpoll", "linked"} {
		t.Run(dispatch, func(t *testing.T) {
			var ringFlags uint32
			if dispatch == "sqpoll" {
				ringFlags = linux.IORING_SETUP_SQPOLL
			}
			runNetTest(t, h, ringFlags, func(n *netTest) {
				buf := n.reserve(16)
				for _, async := range []bool{false, true} {
					n.runPollFirst(dispatch, async, n.pollFirstNotSocket(buf))
					n.runPollFirst(dispatch, async, n.pollFirstNonblocking(buf, dispatch, async))
					n.runPollFirst(dispatch, async, n.pollFirstWaiting(buf, dispatch, async))
					n.runPollFirst(dispatch, async, n.pollFirstReady(buf, dispatch, async))
					n.runPollFirst(dispatch, async, n.pollFirstZeroCopy(buf))
				}
				n.runPollFirst(dispatch, true, n.asyncMultishotRecv())
			})
		})
	}
}

// netPollFirst returns sqe with the POLL_FIRST flag, which is the same bit for
// ACCEPT and for the send and receive opcodes.
func netPollFirst(sqe rawIOUringSQE) rawIOUringSQE {
	if sqe.opcode == linux.IORING_OP_ACCEPT {
		sqe.ioPrio |= linux.IORING_ACCEPT_POLL_FIRST
	} else {
		sqe.ioPrio |= linux.IORING_RECVSEND_POLL_FIRST
	}
	return sqe
}

// pollFirstNotSocket returns the cases on an empty eventfd.
func (n *netTest) pollFirstNotSocket(buf hostarch.Addr) []netPollFirstCase {
	notSock := netErrno(linuxerr.ENOTSOCK)
	recvFD, acceptFD, atOnceFD := n.eventfd(), n.eventfd(), n.eventfd()
	signal := func(fd int32) func() { return func() { n.write(fd, netEventfdOne) } }
	return []netPollFirstCase{
		{name: "RECV on eventfd", sqe: netSQE(linux.IORING_OP_RECV, recvFD, buf, 16), trigger: signal(recvFD), want: notSock},
		{name: "ACCEPT on eventfd", sqe: netSQE(linux.IORING_OP_ACCEPT, acceptFD, 0, 0), trigger: signal(acceptFD), want: notSock},
		{name: "RECVMSG on eventfd", sqe: netMsgSQE(linux.IORING_OP_RECVMSG, atOnceFD, n.bufMsg(buf, 16)), want: notSock},
		{name: "SEND on eventfd", sqe: netSQE(linux.IORING_OP_SEND, atOnceFD, buf, 4), want: notSock},
	}
}

// pollFirstNonblocking returns nonblocking requests on ready sockets. They fail
// and leave the data and the connection for the requests after them.
func (n *netTest) pollFirstNonblocking(buf hostarch.Addr, dispatch string, async bool) []netPollFirstCase {
	a, b := n.pair(linux.SOCK_STREAM)
	n.write(b, "ready")
	name := fmt.Sprintf("poll-first-dontwait-%s-%t", dispatch, async)
	listener := n.listener(name)
	n.dial(name)
	accept := netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0)
	accept.ioPrio = linux.IORING_ACCEPT_DONTWAIT
	recv, recvMsg := netSQE(linux.IORING_OP_RECV, a, buf, 16), netMsgSQE(linux.IORING_OP_RECVMSG, a, n.bufMsg(buf, 16))
	send := netSQE(linux.IORING_OP_SEND, b, buf, 4)
	for _, s := range []*rawIOUringSQE{&recv, &recvMsg, &send} {
		s.opFlags = linux.MSG_DONTWAIT
	}
	again := netErrno(linuxerr.EAGAIN)
	return []netPollFirstCase{
		{name: "nonblocking ACCEPT", sqe: accept, want: again},
		{name: "nonblocking RECV", sqe: recv, want: again},
		{name: "nonblocking RECVMSG", sqe: recvMsg, want: again},
		{name: "nonblocking SEND", sqe: send, want: again},
		{name: "RECV after nonblocking requests", sqe: netSQE(linux.IORING_OP_RECV, a, buf, 16), want: 5},
		{name: "ACCEPT after nonblocking requests", sqe: netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0), want: netAnyFD},
	}
}

// pollFirstWaiting returns requests that wait for data or a connection.
func (n *netTest) pollFirstWaiting(buf hostarch.Addr, dispatch string, async bool) []netPollFirstCase {
	a, b := n.pair(linux.SOCK_STREAM)
	ping := func() { n.write(b, "ping") }
	name := fmt.Sprintf("poll-first-wait-%s-%t", dispatch, async)
	listener := n.listener(name)
	return []netPollFirstCase{
		{name: "RECV without data", sqe: netSQE(linux.IORING_OP_RECV, a, buf, 16), trigger: ping, want: 4},
		{name: "RECVMSG without data", sqe: netMsgSQE(linux.IORING_OP_RECVMSG, a, n.bufMsg(buf, 16)), trigger: ping, want: 4},
		{
			name:    "ACCEPT without connection",
			sqe:     netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0),
			trigger: func() { n.dial(name) },
			want:    netAnyFD,
		},
	}
}

// pollFirstReady returns requests on sockets that are ready.
func (n *netTest) pollFirstReady(buf hostarch.Addr, dispatch string, async bool) []netPollFirstCase {
	a, b := n.pair(linux.SOCK_STREAM)
	c, d := n.pair(linux.SOCK_STREAM)
	n.write(b, "ready")
	n.write(d, "ready")
	name := fmt.Sprintf("poll-first-ready-%s-%t", dispatch, async)
	listener := n.listener(name)
	n.dial(name)
	return []netPollFirstCase{
		{name: "RECV with data", sqe: netSQE(linux.IORING_OP_RECV, a, buf, 16), want: 5},
		{name: "RECVMSG with data", sqe: netMsgSQE(linux.IORING_OP_RECVMSG, c, n.bufMsg(buf, 16)), want: 5},
		{name: "SEND on a writable socket", sqe: netSQE(linux.IORING_OP_SEND, a, buf, 4), want: 4},
		{name: "SENDMSG on a writable socket", sqe: netMsgSQE(linux.IORING_OP_SENDMSG, a, n.bufMsg(buf, 4)), want: 4},
		{name: "ACCEPT with a connection", sqe: netSQE(linux.IORING_OP_ACCEPT, listener, 0, 0), want: netAnyFD},
	}
}

// pollFirstZeroCopy returns zero-copy sends on AF_UNIX. They fail with
// EOPNOTSUPP before POLL_FIRST, even with MSG_DONTWAIT.
func (n *netTest) pollFirstZeroCopy(buf hostarch.Addr) []netPollFirstCase {
	a, _ := n.pair(linux.SOCK_STREAM)
	var cases []netPollFirstCase
	for _, sqe := range []rawIOUringSQE{
		netSQE(linux.IORING_OP_SEND_ZC, a, buf, 4),
		netMsgSQE(linux.IORING_OP_SENDMSG_ZC, a, n.bufMsg(buf, 4)),
	} {
		for _, flags := range []uint32{0, linux.MSG_DONTWAIT} {
			sqe.opFlags = flags
			cases = append(cases, netPollFirstCase{
				name: fmt.Sprintf("opcode %d with msg_flags %#x on AF_UNIX", sqe.opcode, flags),
				sqe:  sqe, want: netErrno(linuxerr.EOPNOTSUPP), notif: true,
			})
		}
	}
	return cases
}

// asyncMultishotRecv returns multishot RECV requests on an empty buffer group.
// With IOSQE_ASYNC, a multishot request arms readiness before its first issue,
// as Linux io_wq_submit_work does, so it fails with ENOBUFS only once data
// arrives.
func (n *netTest) asyncMultishotRecv() []netPollFirstCase {
	const emptyGroup = 77
	a, b := n.pair(linux.SOCK_STREAM)
	recv := netMultishot(netSQE(linux.IORING_OP_RECV, a, 0, 0), emptyGroup)
	noBufs := netErrno(linuxerr.ENOBUFS)
	return []netPollFirstCase{
		{name: "multishot RECV without data", sqe: recv, trigger: func() { n.write(b, "ping") }, want: noBufs},
		{name: "multishot RECV with data", sqe: recv, want: noBufs},
	}
}

// runPollFirst submits each case with POLL_FIRST in turn and checks its CQE.
func (n *netTest) runPollFirst(dispatch string, async bool, cases []netPollFirstCase) {
	for _, c := range cases {
		c.name = fmt.Sprintf("%s (IOSQE_ASYNC %t)", c.name, async)
		c.sqe = netPollFirst(c.sqe)
		if async {
			c.sqe.flags |= linux.IOSQE_ASYNC
		}
		n.runPollCase(dispatch, c)
	}
}

// runPollCase submits the request of c and checks its CQE.
func (n *netTest) runPollCase(dispatch string, c netPollFirstCase) {
	c.sqe.userData = 100
	n.submitAfterHead(c.sqe, dispatch == "linked")
	if c.trigger != nil {
		n.wantNone(c.name)
		c.trigger()
	}
	if c.notif {
		n.want(c.name, netCQE{100, c.want, linux.IORING_CQE_F_MORE}, netCQE{100, 0, netNotifFlag()})
		return
	}
	cqe, err := n.waitOne()
	n.check(c.name, err)
	switch {
	case cqe.UserData == 100 && cqe.Res == c.want:
	case cqe.UserData == 100 && cqe.Res >= 0 && c.want == netAnyFD:
		n.closeFD(cqe.Res)
	default:
		n.failf("%s: CQE = %+v, want user_data 100 and res %d", c.name, cqe, c.want)
	}
}

// submitAfterHead submits sqe. When linked is set, sqe runs as the successor of
// a READ with IOSQE_ASYNC on a pipe that holds data.
func (n *netTest) submitAfterHead(sqe rawIOUringSQE, linked bool) {
	if !linked {
		n.submit(sqe)
		return
	}
	headBuf := n.reserve(8)
	rfd, wfd, err := makeFileOpsPipeFDs(n.task, headBuf)
	n.check("pipe2", err)
	n.write(wfd, "head")
	head := netLinked(liburingPrepRead(rfd, headBuf, 4, ^uint64(0)))
	head.flags |= linux.IOSQE_ASYNC
	head.userData = 1
	n.submit(head, sqe)
	n.want("asynchronous head", netCQE{1, 4, 0})
	n.closeFD(rfd)
	n.closeFD(wfd)
}

// TestIOUringAsyncPollableMakesFirstAttempt verifies that IOSQE_ASYNC on a
// pollable file makes one nonblocking attempt before it waits for readiness,
// as Linux io_wq_submit_work does. A request that fails at once on a file that
// never becomes ready must complete with its errno.
func TestIOUringAsyncPollableMakesFirstAttempt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-async-first-attempt")
	runNetTest(t, h, 0, func(n *netTest) {
		buf := n.reserve(16)
		efd := n.eventfd()
		rfd, wfd, err := makeFileOpsPipeFDs(n.task, n.reserve(8))
		n.check("pipe2", err)
		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
			want error
		}{
			{"ACCEPT on eventfd", netSQE(linux.IORING_OP_ACCEPT, efd, 0, 0), linuxerr.ENOTSOCK},
			{"RECV on eventfd", netSQE(linux.IORING_OP_RECV, efd, buf, 8), linuxerr.ENOTSOCK},
			{"READ on pipe write end", liburingPrepRead(wfd, buf, 8, ^uint64(0)), linuxerr.EBADF},
		} {
			tc.sqe.flags = linux.IOSQE_ASYNC
			n.expect(tc.name, tc.sqe, netErrno(tc.want), 0)
		}

		// An attempt that would block waits for readiness.
		read := liburingPrepRead(rfd, buf, 8, ^uint64(0))
		read.flags = linux.IOSQE_ASYNC
		n.submit(read)
		n.wantNone("READ on an empty pipe")
		n.write(wfd, "abc")
		n.want("READ after a write", netCQE{0, 3, 0})
	})
}

// TestIOUringPollFirstRegularFile verifies POLL_FIRST on a file that cannot
// poll. Linux never sets REQ_F_POLLED there, so a request fails with EAGAIN,
// and a multishot request with EBADFD.
func TestIOUringPollFirstRegularFile(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-regular")
	runNetTest(t, h, 0, func(n *netTest) {
		fd, err := openTmpfsFileFD(n.task, "/regular", linux.O_CREAT|linux.O_RDWR)
		n.check("open", err)
		buf := n.reserve(16)
		accept := netSQE(linux.IORING_OP_ACCEPT, fd, 0, 0)
		multishotAccept := accept
		multishotAccept.ioPrio = linux.IORING_ACCEPT_MULTISHOT
		recv := netSQE(linux.IORING_OP_RECV, fd, buf, 16)
		multishotRecv := netMultishot(netSQE(linux.IORING_OP_RECV, fd, 0, 0), 1)
		for _, tc := range []struct {
			name             string
			sqe              rawIOUringSQE
			inline, deferred error
			pollFirst        error
		}{
			{"RECV", recv, linuxerr.ENOTSOCK, linuxerr.ENOTSOCK, linuxerr.EAGAIN},
			{"ACCEPT", accept, linuxerr.ENOTSOCK, linuxerr.ENOTSOCK, linuxerr.EAGAIN},
			{"multishot RECV", multishotRecv, linuxerr.ENOTSOCK, linuxerr.EBADFD, linuxerr.EBADFD},
			{"multishot ACCEPT", multishotAccept, linuxerr.ENOTSOCK, linuxerr.EBADFD, linuxerr.EBADFD},
		} {
			n.expect(tc.name, tc.sqe, netErrno(tc.inline), 0)
			n.expect(tc.name+" with POLL_FIRST", netPollFirst(tc.sqe), netErrno(tc.pollFirst), 0)
			tc.sqe.flags |= linux.IOSQE_ASYNC
			n.expect(tc.name+" with IOSQE_ASYNC", tc.sqe, netErrno(tc.deferred), 0)
			n.expect(tc.name+" with IOSQE_ASYNC and POLL_FIRST", netPollFirst(tc.sqe), netErrno(tc.pollFirst), 0)
		}
	})
}
