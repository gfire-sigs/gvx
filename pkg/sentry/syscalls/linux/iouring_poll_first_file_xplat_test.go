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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// pollFirstSignalBase is the first of three real-time signals, one for each
// dispatch path of TestIOUringPollFirstFileCapability.
const pollFirstSignalBase = 40

// pollFirstEmptyGroup is a buffer group without buffers.
const pollFirstEmptyGroup = 78

// TestIOUringPollFirstFileCapability verifies how the file decides whether
// POLL_FIRST and multishot requests with IOSQE_ASYNC wait.
//
//   - Linux io_wq_submit_work fails a multishot request on a file that cannot
//     poll with EBADFD. It arms first only on a file with O_NONBLOCK or
//     FMODE_NOWAIT, and issues at once on any other file.
//   - A POLL_FIRST request on a file that cannot poll never gets REQ_F_POLLED,
//     so it fails with EAGAIN.
//   - An unmounted /dev/fuse registers no waiter. The arm step then reports the
//     file ready, so the request reaches the socket test. On Linux, a multishot
//     request that arms first fails with ECANCELED instead.
//
// Each dispatch path runs the cases: io_uring_enter, the SQPOLL thread, and a
// linked successor of an asynchronous head.
func TestIOUringPollFirstFileCapability(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-file", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error { return setupOffTaskFilesystems(h, task) })
	for i, dispatch := range []string{"submit", "sqpoll", "linked"} {
		t.Run(dispatch, func(t *testing.T) {
			var ringFlags uint32
			if dispatch == "sqpoll" {
				ringFlags = linux.IORING_SETUP_SQPOLL
			}
			runNetTest(t, h, ringFlags, func(n *netTest) {
				n.pollFirstByPath(dispatch)
				n.pollFirstEventFiles(dispatch, linux.Signal(pollFirstSignalBase+i))
				buf := n.reserve(16)
				notSock, again := netErrno(linuxerr.ENOTSOCK), netErrno(linuxerr.EAGAIN)
				regular := n.open("/poll-first-"+dispatch, linux.O_RDWR|linux.O_CREAT)
				fuse := n.open("/dev/fuse", linux.O_RDWR)
				for _, async := range []bool{false, true} {
					n.runPollFirst(dispatch, async, []netPollFirstCase{
						{name: "RECV on a regular file", sqe: netSQE(linux.IORING_OP_RECV, regular, buf, 16), want: again},
						{name: "ACCEPT on a regular file", sqe: netSQE(linux.IORING_OP_ACCEPT, regular, 0, 0), want: again},
						{name: "RECV on /dev/fuse", sqe: netSQE(linux.IORING_OP_RECV, fuse, buf, 16), want: notSock},
						{name: "ACCEPT on /dev/fuse", sqe: netSQE(linux.IORING_OP_ACCEPT, fuse, 0, 0), want: notSock},
					})
				}
			})
		})
	}
}

// open opens path and returns its descriptor.
func (n *netTest) open(path string, flags uint32) int32 {
	fd, err := mxOpen(n.task, path, flags, 0o644)
	n.check("open "+path, err)
	return fd
}

// asyncMultishot returns a multishot RECV on fd with IOSQE_ASYNC.
func asyncMultishot(fd int32) rawIOUringSQE {
	return withAsync(netMultishot(netSQE(linux.IORING_OP_RECV, fd, 0, 0), pollFirstEmptyGroup))
}

// pollFirstByPath runs multishot requests with IOSQE_ASYNC on files that never
// wait. The poll operation of the file decides the result, not the file type.
// An O_PATH descriptor fails in the lookup of the file.
func (n *netTest) pollFirstByPath(dispatch string) {
	for _, c := range []struct {
		path       string
		flags      uint32
		recv, read error
	}{
		{"/proc/self/mountinfo", linux.O_RDONLY, linuxerr.ENOTSOCK, linuxerr.ENOBUFS},
		{"/proc/self/status", linux.O_RDONLY, linuxerr.EBADFD, linuxerr.EBADFD},
		{"/dev/random", linux.O_RDONLY, linuxerr.ENOTSOCK, linuxerr.ENOBUFS},
		{"/dev/urandom", linux.O_RDONLY, linuxerr.EBADFD, linuxerr.EBADFD},
		{"/dev/random", linux.O_PATH, linuxerr.EBADF, linuxerr.EBADF},
		{"/dev/fuse", linux.O_RDWR, linuxerr.ENOTSOCK, nil},
		{"/dev/fuse", linux.O_RDWR | linux.O_NONBLOCK, linuxerr.ENOTSOCK, nil},
	} {
		fd := n.open(c.path, c.flags)
		n.runPollCase(dispatch, netPollFirstCase{
			name: "multishot RECV on " + c.path, sqe: asyncMultishot(fd), want: netErrno(c.recv),
		})
		if c.read != nil {
			n.runPollCase(dispatch, netPollFirstCase{
				name: "READ_MULTISHOT on " + c.path,
				sqe:  withAsync(liburingPrepReadMultishot(fd, 0, 0, pollFirstEmptyGroup)),
				want: netErrno(c.read),
			})
		}
		n.closeFD(fd)
	}
}

// pollFirstEventFiles runs a multishot RECV with IOSQE_ASYNC on files that wait
// for an event. An epoll file has no FMODE_NOWAIT, so the request issues at
// once. The other files have it, so the request arms first and fails once the
// file is ready. sig is a signal that no other dispatch path uses.
func (n *netTest) pollFirstEventFiles(dispatch string, sig linux.Signal) {
	epfd := n.syscall("epoll_create1", EpollCreate1, 0)
	efd := n.eventfd()
	tfd := n.syscall("timerfd_create", TimerfdCreate, linux.CLOCK_MONOTONIC, 0)
	// The signalfd becomes readable when sig is pending and blocked.
	set := linux.SignalSetOf(sig)
	n.task.SetSignalMask(n.task.SignalMask() | set)
	mask := n.put(hostarch.ByteOrder.AppendUint64(nil, uint64(set)))
	sfd := n.syscall("signalfd4", Signalfd4, ^uintptr(0), uintptr(mask), 8, 0)
	// An it_value of 1 ns expires at once.
	expiry := n.put(hostarch.ByteOrder.AppendUint64(make([]byte, 24), 1))

	for _, c := range []netPollFirstCase{
		{name: "epoll file", sqe: asyncMultishot(epfd)},
		{name: "eventfd", sqe: asyncMultishot(efd), trigger: func() { n.write(efd, netEventfdOne) }},
		{name: "timerfd", sqe: asyncMultishot(tfd), trigger: func() {
			n.syscall("timerfd_settime", TimerfdSettime, uintptr(tfd), 0, uintptr(expiry), 0)
		}},
		{name: "signalfd", sqe: asyncMultishot(sfd), trigger: func() {
			n.check("send signal", n.task.SendSignal(&linux.SignalInfo{Signo: int32(sig), Code: linux.SI_USER}))
		}},
	} {
		c.want = netErrno(linuxerr.ENOTSOCK)
		n.runPollCase(dispatch, c)
	}
}

// TestIOUringPollAddUnmountedFUSE verifies POLL_ADD on a /dev/fuse file that no
// filesystem has mounted. The device refuses the waiter. Linux fuse_dev_poll
// reports EPOLLERR without a waiter, and __io_arm_poll_handler completes the
// request with that mask.
func TestIOUringPollAddUnmountedFUSE(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-add-fuse")
	h.run(t, func(task *kernel.Task) error { return setupOffTaskFilesystems(h, task) })
	runNetTest(t, h, 0, func(n *netTest) {
		sqe := liburingPrepPollAdd(n.open("/dev/fuse", linux.O_RDWR), linux.POLLIN)
		n.expect("POLL_ADD", sqe, linux.POLLERR, 0)
		n.expect("POLL_ADD with IOSQE_ASYNC", withAsync(sqe), linux.POLLERR, 0)
	})
}
