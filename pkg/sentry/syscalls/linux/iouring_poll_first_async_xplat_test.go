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
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// pollFirstEarly is how long a POLL_FIRST request must stay pending before
// the test makes its file ready.
const pollFirstEarly = 50 * time.Millisecond

// pollFirstCase submits one SQE. When trigger is set, the request must stay
// pending until trigger runs; otherwise it must complete at once.
type pollFirstCase struct {
	name    string
	sqe     rawIOUringSQE
	trigger func() error
	want    func(res int32) error
	// notif requires a zero-copy failure: the result CQE carries
	// IORING_CQE_F_MORE, and a CQE with res 0 and IORING_CQE_F_NOTIF ends
	// the request.
	notif bool
}

func wantRes(n int32) func(int32) error {
	return func(res int32) error {
		if res != n {
			return fmt.Errorf("res = %d, want %d", res, n)
		}
		return nil
	}
}

func wantFD(res int32) error {
	if res < 0 {
		return fmt.Errorf("res = %d, want a descriptor", res)
	}
	return nil
}

// writeFD writes data to fd through its file description.
func writeFD(task *kernel.Task, fd int32, data []byte) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	_, err := f.Write(task, writeBytesIOSeq(string(data)), vfsWriteOpts())
	return err
}

func eventfdOne() []byte {
	var b [8]byte
	binary.NativeEndian.PutUint64(b[:], 1)
	return b[:]
}

// putMsghdr writes a struct msghdr with one iovec at addr and returns addr.
func putMsghdr(task *kernel.Task, addr, buf hostarch.Addr, length uint64) (hostarch.Addr, error) {
	var b [72]byte
	iov := addr + 56
	hostarch.ByteOrder.PutUint64(b[16:], uint64(iov)) // msg_iov
	hostarch.ByteOrder.PutUint64(b[24:], 1)           // msg_iovlen
	hostarch.ByteOrder.PutUint64(b[56:], uint64(buf)) // iov_base
	hostarch.ByteOrder.PutUint64(b[64:], length)      // iov_len
	_, err := task.CopyOutBytes(addr, b[:])
	return addr, err
}

// TestIOUringPollFirstWithAsync verifies IORING_RECVSEND_POLL_FIRST and
// IORING_ACCEPT_POLL_FIRST with and without IOSQE_ASYNC, and multishot RECV
// with IOSQE_ASYNC. Linux v6.12 returns -EAGAIN from the first issue and arms
// poll, so a request on a file that is not ready waits for readiness and only
// then reports its result, even ENOTSOCK. io_recv and io_accept test
// POLL_FIRST before they resolve the socket; io_recvmsg, io_send, and
// io_sendmsg resolve the socket first (io_uring/net.c:984-990, 1138-1144,
// 1555-1557). A file that is already ready proceeds at once. With
// MSG_DONTWAIT or IORING_ACCEPT_DONTWAIT, the first -EAGAIN is final
// (io_uring/io_uring.c:1856 and 1924), even on a ready file.
//
// Each dispatch path runs the cases: io_uring_enter, the SQPOLL thread, and
// a linked successor of an asynchronous head (issueDeferredFollowUp).
func TestIOUringPollFirstWithAsync(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-async")
	for _, dispatch := range []string{"submit", "sqpoll", "linked"} {
		t.Run(dispatch, func(t *testing.T) {
			h.run(t, func(task *kernel.Task) error {
				return runPollFirstCases(task, h.scratch, dispatch)
			})
		})
	}
}

func runPollFirstCases(task *kernel.Task, scratch hostarch.Addr, dispatch string) error {
	{
		var flags uint32
		if dispatch == "sqpoll" {
			flags = linux.IORING_SETUP_SQPOLL
		}
		ring, err := newTaskRingHelper(task, scratch, 8, flags)
		if err != nil {
			return err
		}
		mem, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		buf := mem + 0x100
		pairAddr := mem + 0x180
		addrScratch := mem + 0x200
		// Each msghdr gets its own 128-byte slot from 0x400, because the
		// cases are built before any of them runs.
		msgNext := mem + 0x400
		nextMsg := func() hostarch.Addr {
			m := msgNext
			msgNext += 128
			return m
		}
		newEventfd := func() (int32, error) {
			fd, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
			return int32(fd), err
		}
		newPair := func() (int32, int32, error) {
			if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
				{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0}, {Value: uintptr(pairAddr)},
			}); err != nil {
				return -1, -1, err
			}
			var b [8]byte
			if _, err := task.CopyInBytes(pairAddr, b[:]); err != nil {
				return -1, -1, err
			}
			return int32(hostarch.ByteOrder.Uint32(b[0:])), int32(hostarch.ByteOrder.Uint32(b[4:])), nil
		}
		recvFirst := func(fd int32) rawIOUringSQE {
			sqe := liburingPrepRecv(fd, buf, 16, 0)
			sqe.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
			return sqe
		}
		recvMsgFirst := func(fd int32) (rawIOUringSQE, error) {
			m, err := putMsghdr(task, nextMsg(), buf, 16)
			sqe := liburingPrepRecvMsg(fd, m, 0)
			sqe.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
			return sqe, err
		}
		acceptFirst := func(fd int32) rawIOUringSQE {
			sqe := liburingPrepAccept(fd, 0, 0, 0)
			sqe.ioPrio = linux.IORING_ACCEPT_POLL_FIRST
			return sqe
		}

		var cases []pollFirstCase
		for _, mode := range pollFirstModes {
			// RECV and ACCEPT on an empty eventfd wait for readiness and
			// then fail with ENOTSOCK.
			for _, op := range []string{"RECV", "ACCEPT"} {
				efd, err := newEventfd()
				if err != nil {
					return err
				}
				sqe := recvFirst(efd)
				if op == "ACCEPT" {
					sqe = acceptFirst(efd)
				}
				cases = append(cases, pollFirstCase{
					name:    op + " POLL_FIRST " + mode.name + " on empty eventfd",
					sqe:     mode.wrap(sqe),
					trigger: func() error { return writeFD(task, efd, eventfdOne()) },
					want:    wantRes(-int32(linuxerr.ENOTSOCK.Errno())),
				})
			}
			// RECVMSG resolves the socket first and fails at once.
			efd, err := newEventfd()
			if err != nil {
				return err
			}
			sqe, err := recvMsgFirst(efd)
			if err != nil {
				return err
			}
			cases = append(cases, pollFirstCase{
				name: "RECVMSG POLL_FIRST " + mode.name + " on empty eventfd",
				sqe:  mode.wrap(sqe),
				want: wantRes(-int32(linuxerr.ENOTSOCK.Errno())),
			})

			// A nonblocking request fails with EAGAIN at its first issue,
			// even on a ready file, and consumes nothing.
			a, b, err := newPair()
			if err != nil {
				return err
			}
			if err := writeFD(task, b, []byte("ready")); err != nil {
				return err
			}
			recv := recvFirst(a)
			recv.opFlags = linux.MSG_DONTWAIT
			recvMsg, err := recvMsgFirst(a)
			if err != nil {
				return err
			}
			recvMsg.opFlags = linux.MSG_DONTWAIT
			send := liburingPrepSend(b, buf, 4, linux.MSG_DONTWAIT)
			send.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
			name := "poll-first-dontwait-" + mode.name + "-" + dispatch
			listener, err := createListeningAbstractUnixSocket(task, addrScratch, name)
			if err != nil {
				return err
			}
			if _, err := connectAbstractUnixSocket(task, addrScratch, name); err != nil {
				return err
			}
			accept := acceptFirst(listener)
			accept.ioPrio |= linux.IORING_ACCEPT_DONTWAIT
			for _, c := range []struct {
				op  string
				sqe rawIOUringSQE
			}{{"ACCEPT", accept}, {"RECV", recv}, {"RECVMSG", recvMsg}, {"SEND", send}} {
				cases = append(cases, pollFirstCase{
					name: c.op + " POLL_FIRST nonblocking " + mode.name + " on ready socket",
					sqe:  mode.wrap(c.sqe),
					want: wantRes(-int32(linuxerr.EAGAIN.Errno())),
				})
			}
			// The data and the connection are still there.
			cases = append(cases,
				pollFirstCase{name: "RECV after nonblocking " + mode.name, sqe: liburingPrepRecv(a, buf, 16, 0), want: wantRes(5)},
				pollFirstCase{name: "ACCEPT after nonblocking " + mode.name, sqe: liburingPrepAccept(listener, 0, 0, linux.SOCK_NONBLOCK), want: wantFD},
			)
		}

		// Send-side opcodes resolve the socket before POLL_FIRST.
		efd, err := newEventfd()
		if err != nil {
			return err
		}
		send := liburingPrepSend(efd, buf, 4, 0)
		send.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
		cases = append(cases, pollFirstCase{name: "SEND POLL_FIRST async on eventfd", sqe: withAsync(send), want: wantRes(-int32(linuxerr.ENOTSOCK.Errno()))})

		// RECV and RECVMSG on a socket without data wait for the data.
		for _, op := range []string{"RECV", "RECVMSG"} {
			a, b, err := newPair()
			if err != nil {
				return err
			}
			sqe := recvFirst(a)
			if op == "RECVMSG" {
				if sqe, err = recvMsgFirst(a); err != nil {
					return err
				}
			}
			cases = append(cases, pollFirstCase{
				name:    op + " POLL_FIRST async on socket without data",
				sqe:     withAsync(sqe),
				trigger: func() error { return writeFD(task, b, []byte("ping")) },
				want:    wantRes(4),
			})
		}

		// RECV and RECVMSG on a socket with data proceed at once.
		for _, op := range []string{"RECV", "RECVMSG"} {
			a, b, err := newPair()
			if err != nil {
				return err
			}
			if err := writeFD(task, b, []byte("ready")); err != nil {
				return err
			}
			sqe := recvFirst(a)
			if op == "RECVMSG" {
				if sqe, err = recvMsgFirst(a); err != nil {
					return err
				}
			}
			cases = append(cases, pollFirstCase{name: op + " POLL_FIRST async on socket with data", sqe: withAsync(sqe), want: wantRes(5)})
		}

		// SEND and SENDMSG on a writable socket proceed at once. AF_UNIX
		// lacks SOCK_SUPPORT_ZC, so SEND_ZC and SENDMSG_ZC fail with
		// EOPNOTSUPP before POLL_FIRST, even with MSG_DONTWAIT.
		for _, op := range []uint8{linux.IORING_OP_SEND, linux.IORING_OP_SENDMSG, linux.IORING_OP_SEND_ZC, linux.IORING_OP_SENDMSG_ZC} {
			a, _, err := newPair()
			if err != nil {
				return err
			}
			var sqe rawIOUringSQE
			switch op {
			case linux.IORING_OP_SEND:
				sqe = liburingPrepSend(a, buf, 4, 0)
			case linux.IORING_OP_SEND_ZC:
				sqe = liburingPrepSendZC(a, buf, 4, 0, 0)
			default:
				m, err := putMsghdr(task, nextMsg(), buf, 4)
				if err != nil {
					return err
				}
				sqe = liburingPrepSendMsg(a, m, 0)
				sqe.opcode = op
			}
			sqe.ioPrio |= linux.IORING_RECVSEND_POLL_FIRST
			if op == linux.IORING_OP_SEND || op == linux.IORING_OP_SENDMSG {
				cases = append(cases, pollFirstCase{
					name: fmt.Sprintf("opcode %d POLL_FIRST async on writable socket", op),
					sqe:  withAsync(sqe),
					want: wantRes(4),
				})
				continue
			}
			for _, dontWait := range []bool{false, true} {
				zc := sqe
				if dontWait {
					zc.opFlags |= linux.MSG_DONTWAIT
				}
				for _, mode := range pollFirstModes {
					cases = append(cases, pollFirstCase{
						name:  fmt.Sprintf("opcode %d POLL_FIRST %s (MSG_DONTWAIT %t) on AF_UNIX socket", op, mode.name, dontWait),
						sqe:   mode.wrap(zc),
						want:  wantRes(-int32(linuxerr.EOPNOTSUPP.Errno())),
						notif: true,
					})
				}
			}
		}

		// ACCEPT waits for a connection, and proceeds at once when one is
		// pending.
		listener, err := createListeningAbstractUnixSocket(task, addrScratch, "poll-first-wait-"+dispatch)
		if err != nil {
			return err
		}
		cases = append(cases, pollFirstCase{
			name: "ACCEPT POLL_FIRST async on listener without connection",
			sqe:  withAsync(acceptFirst(listener)),
			trigger: func() error {
				_, err := connectAbstractUnixSocket(task, addrScratch, "poll-first-wait-"+dispatch)
				return err
			},
			want: wantFD,
		})
		ready, err := createListeningAbstractUnixSocket(task, addrScratch, "poll-first-ready-"+dispatch)
		if err != nil {
			return err
		}
		if _, err := connectAbstractUnixSocket(task, addrScratch, "poll-first-ready-"+dispatch); err != nil {
			return err
		}
		cases = append(cases, pollFirstCase{name: "ACCEPT POLL_FIRST async on listener with connection", sqe: withAsync(acceptFirst(ready)), want: wantFD})

		// A multishot RECV with IOSQE_ASYNC arms readiness before its
		// first issue, as Linux io_wq_submit_work does for
		// REQ_F_APOLL_MULTISHOT. With an empty buffer group it fails with
		// ENOBUFS only once data arrives. POLL_FIRST does not delay the
		// issue after arming.
		const emptyGroup = 77
		for _, pf := range []uint16{0, linux.IORING_RECVSEND_POLL_FIRST} {
			for _, ready := range []bool{false, true} {
				a, b, err := newPair()
				if err != nil {
					return err
				}
				sqe := liburingPrepRecv(a, 0, 0, 0)
				sqe.ioPrio = linux.IORING_RECV_MULTISHOT | pf
				sqe.flags = linux.IOSQE_BUFFER_SELECT
				sqe.bufIndex = emptyGroup
				c := pollFirstCase{
					name: fmt.Sprintf("multishot RECV ioprio %#x async on socket (data %t)", sqe.ioPrio, ready),
					sqe:  withAsync(sqe),
					want: wantRes(-int32(linuxerr.ENOBUFS.Errno())),
				}
				if ready {
					if err := writeFD(task, b, []byte("ready")); err != nil {
						return err
					}
				} else {
					c.trigger = func() error { return writeFD(task, b, []byte("ping")) }
				}
				cases = append(cases, c)
			}
		}

		return runPollFirstList(task, ring, cases, dispatch == "linked", mem+0xf00)
	}
}

// pollFirstModes submits a case without and with IOSQE_ASYNC.
var pollFirstModes = []struct {
	name string
	wrap func(rawIOUringSQE) rawIOUringSQE
}{
	{"inline", func(s rawIOUringSQE) rawIOUringSQE { return s }},
	{"async", withAsync},
}

func withAsync(sqe rawIOUringSQE) rawIOUringSQE {
	sqe.flags |= linux.IOSQE_ASYNC
	return sqe
}

// runPollFirstList submits each case in turn and checks its CQE. A linked
// case runs as the successor of an asynchronous head; headBuf is scratch
// memory for that head.
func runPollFirstList(task *kernel.Task, ring *taskRingHelper, cases []pollFirstCase, linked bool, headBuf hostarch.Addr) error {
	for i, c := range cases {
		sqe := c.sqe
		sqe.userData = uint64(100 + i)
		if err := submitPollFirst(task, ring, sqe, linked, headBuf); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		if c.trigger != nil {
			if cqe, err := waitOneBounded(ring, pollFirstEarly); err == nil {
				return fmt.Errorf("%s: completed before its file was ready: %+v", c.name, cqe)
			}
			if err := c.trigger(); err != nil {
				return fmt.Errorf("%s: trigger: %w", c.name, err)
			}
		}
		cqe, err := waitOneBounded(ring, 2*time.Second)
		if err != nil {
			return fmt.Errorf("%s: no CQE: %w", c.name, err)
		}
		if cqe.UserData != sqe.userData {
			return fmt.Errorf("%s: user_data = %d, want %d", c.name, cqe.UserData, sqe.userData)
		}
		if err := c.want(cqe.Res); err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		if c.notif && cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
			return fmt.Errorf("%s: result CQE flags %#x, want IORING_CQE_F_MORE", c.name, cqe.Flags)
		}
		if cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
			// Consume the zero-copy notification.
			n, err := waitOneBounded(ring, 2*time.Second)
			if err != nil {
				return fmt.Errorf("%s: no notification CQE: %w", c.name, err)
			}
			if c.notif && (n.UserData != sqe.userData || n.Res != 0 || n.Flags&linux.IORING_CQE_F_NOTIF == 0 || n.Flags&linux.IORING_CQE_F_MORE != 0) {
				return fmt.Errorf("%s: notification CQE = %+v, want user_data %d, res 0, and only IORING_CQE_F_NOTIF", c.name, n, sqe.userData)
			}
		}
	}
	return nil
}

// submitPollFirst submits sqe. When linked is set, it first submits a READ
// with IOSQE_ASYNC and IOSQE_IO_LINK on a pipe that holds data, so sqe runs as
// the successor of an asynchronous head, and it consumes the head's CQE.
func submitPollFirst(task *kernel.Task, ring *taskRingHelper, sqe rawIOUringSQE, linked bool, buf hostarch.Addr) error {
	if !linked {
		return ring.submitOnly(sqe)
	}
	rfd, wfd, err := makeFileOpsPipeFDs(task, buf, 0)
	if err != nil {
		return err
	}
	if err := writeFD(task, wfd, []byte("head")); err != nil {
		return err
	}
	head := liburingPrepRead(rfd, buf, 4, ^uint64(0))
	head.flags = linux.IOSQE_ASYNC | linux.IOSQE_IO_LINK
	head.userData = 1
	if err := ring.submitBatch([]rawIOUringSQE{head, sqe}); err != nil {
		return err
	}
	cqe, err := waitOneBounded(ring, 2*time.Second)
	if err != nil {
		return fmt.Errorf("no head CQE: %w", err)
	}
	if cqe.UserData != 1 || cqe.Res != 4 {
		return fmt.Errorf("head CQE = %+v, want user_data 1 and res 4", cqe)
	}
	return nil
}
