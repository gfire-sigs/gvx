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
// IORING_ACCEPT_POLL_FIRST with and without IOSQE_ASYNC. Linux returns
// -EAGAIN from the first issue and arms poll, so a request on a file that is
// not ready waits for readiness and only then reports its result, even
// ENOTSOCK. io_recv, io_recvmsg, and io_accept test POLL_FIRST before they
// resolve the socket; io_send and io_sendmsg resolve the socket first. A file
// that is already ready proceeds at once.
func TestIOUringPollFirstWithAsync(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-async")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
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
		async := func(sqe rawIOUringSQE) rawIOUringSQE {
			sqe.flags |= linux.IOSQE_ASYNC
			return sqe
		}

		var cases []pollFirstCase
		// Requests on an empty eventfd wait for readiness and then fail
		// with ENOTSOCK.
		for _, mode := range []struct {
			name string
			wrap func(rawIOUringSQE) rawIOUringSQE
		}{
			{"inline", func(s rawIOUringSQE) rawIOUringSQE { return s }},
			{"async", async},
		} {
			for _, op := range []string{"RECV", "RECVMSG", "ACCEPT"} {
				efd, err := newEventfd()
				if err != nil {
					return err
				}
				var sqe rawIOUringSQE
				switch op {
				case "RECV":
					sqe = recvFirst(efd)
				case "RECVMSG":
					if sqe, err = recvMsgFirst(efd); err != nil {
						return err
					}
				case "ACCEPT":
					sqe = acceptFirst(efd)
				}
				cases = append(cases, pollFirstCase{
					name:    op + " POLL_FIRST " + mode.name + " on empty eventfd",
					sqe:     mode.wrap(sqe),
					trigger: func() error { return writeFD(task, efd, eventfdOne()) },
					want:    wantRes(-int32(linuxerr.ENOTSOCK.Errno())),
				})
			}
		}

		// Send-side opcodes resolve the socket before POLL_FIRST.
		efd, err := newEventfd()
		if err != nil {
			return err
		}
		send := liburingPrepSend(efd, buf, 4, 0)
		send.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
		cases = append(cases, pollFirstCase{name: "SEND POLL_FIRST async on eventfd", sqe: async(send), want: wantRes(-int32(linuxerr.ENOTSOCK.Errno()))})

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
				sqe:     async(sqe),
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
			cases = append(cases, pollFirstCase{name: op + " POLL_FIRST async on socket with data", sqe: async(sqe), want: wantRes(5)})
		}

		// SEND, SENDMSG, SEND_ZC, and SENDMSG_ZC on a writable socket
		// proceed at once.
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
			zc := op == linux.IORING_OP_SEND_ZC || op == linux.IORING_OP_SENDMSG_ZC
			cases = append(cases, pollFirstCase{
				name: fmt.Sprintf("opcode %d POLL_FIRST async on writable socket", op),
				sqe:  async(sqe),
				want: func(res int32) error {
					// AF_UNIX lacks zero-copy support, as in Linux.
					if zc && res == -int32(linuxerr.EOPNOTSUPP.Errno()) {
						return nil
					}
					return wantRes(4)(res)
				},
			})
		}

		// ACCEPT waits for a connection, and proceeds at once when one is
		// pending.
		listener, err := createListeningAbstractUnixSocket(task, addrScratch, "poll-first-wait")
		if err != nil {
			return err
		}
		cases = append(cases, pollFirstCase{
			name: "ACCEPT POLL_FIRST async on listener without connection",
			sqe:  async(acceptFirst(listener)),
			trigger: func() error {
				_, err := connectAbstractUnixSocket(task, addrScratch, "poll-first-wait")
				return err
			},
			want: wantFD,
		})
		ready, err := createListeningAbstractUnixSocket(task, addrScratch, "poll-first-ready")
		if err != nil {
			return err
		}
		if _, err := connectAbstractUnixSocket(task, addrScratch, "poll-first-ready"); err != nil {
			return err
		}
		cases = append(cases, pollFirstCase{name: "ACCEPT POLL_FIRST async on listener with connection", sqe: async(acceptFirst(ready)), want: wantFD})

		for i, c := range cases {
			sqe := c.sqe
			sqe.userData = uint64(100 + i)
			if err := ring.submitOnly(sqe); err != nil {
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
			if cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
				// Consume the zero-copy notification.
				if _, err := waitOneBounded(ring, 2*time.Second); err != nil {
					return fmt.Errorf("%s: no notification CQE: %w", c.name, err)
				}
			}
		}
		return nil
	})
}
