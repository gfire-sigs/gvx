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
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// pollFirstSignalBase is the first of three real-time signals, one for each
// dispatch path of TestIOUringPollFirstFileCapability.
const pollFirstSignalBase = 40

// TestIOUringPollFirstFileCapability verifies how the file decides whether
// POLL_FIRST and IOSQE_ASYNC multishot requests wait (Linux v6.12).
//
//   - io_wq_submit_work fails a multishot request on a file that cannot
//     poll with EBADFD. It arms first only on a file with O_NONBLOCK or
//     FMODE_NOWAIT, and issues at once on any other file
//     (io_uring/io_uring.c:1823-1836).
//   - A POLL_FIRST request on a file that cannot poll never gets
//     REQ_F_POLLED (poll.c:731), so it fails with EAGAIN, or with EBADFD
//     when it is multishot.
//   - An unmounted /dev/fuse registers no waiter. Arming then reports the
//     file ready or aborted (poll.c:625-636), and the issue runs again with
//     REQ_F_POLLED set, so it reaches the socket test and fails with
//     ENOTSOCK. On Linux, a multishot request that arms first fails with
//     ECANCELED instead (io_uring.c:1829-1831). Here the FUSE device
//     accepts the registration, so this request also gets ENOTSOCK.
//
// Each dispatch path runs the cases: io_uring_enter, the SQPOLL thread, and a
// linked successor of an asynchronous head.
func TestIOUringPollFirstFileCapability(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-first-file", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		return setupOffTaskFilesystems(h, task)
	})
	for i, dispatch := range []string{"submit", "sqpoll", "linked"} {
		t.Run(dispatch, func(t *testing.T) {
			h.run(t, func(task *kernel.Task) error {
				return runPollFirstFileCases(task, h, dispatch, linux.Signal(pollFirstSignalBase+i))
			})
		})
	}
}

// runPollFirstFileCases runs the cases on one ring. sig is a signal that no
// other dispatch path uses, so its signalfd starts empty.
func runPollFirstFileCases(task *kernel.Task, h *ioUringTaskHarness, dispatch string, sig linux.Signal) error {
	var flags uint32
	if dispatch == "sqpoll" {
		flags = linux.IORING_SETUP_SQPOLL
	}
	ring, err := newTaskRingHelper(task, h.scratch, 8, flags)
	if err != nil {
		return err
	}
	mem, err := mmapTaskAnonPages(task, 1)
	if err != nil {
		return err
	}
	const emptyGroup = 78
	multishotRecv := func(fd int32) rawIOUringSQE {
		sqe := liburingPrepRecv(fd, 0, 0, 0)
		sqe.ioPrio = linux.IORING_RECV_MULTISHOT
		sqe.flags = linux.IOSQE_BUFFER_SELECT
		sqe.bufIndex = emptyGroup
		return sqe
	}
	recvFirst := func(fd int32) rawIOUringSQE {
		sqe := liburingPrepRecv(fd, mem, 16, 0)
		sqe.ioPrio = linux.IORING_RECVSEND_POLL_FIRST
		return sqe
	}
	acceptFirst := func(fd int32) rawIOUringSQE {
		sqe := liburingPrepAccept(fd, 0, 0, 0)
		sqe.ioPrio = linux.IORING_ACCEPT_POLL_FIRST
		return sqe
	}
	ebadfd := wantRes(-int32(linuxerr.EBADFD.Errno()))
	eagain := wantRes(-int32(linuxerr.EAGAIN.Errno()))
	enotsock := wantRes(-int32(linuxerr.ENOTSOCK.Errno()))

	reg, err := mxOpen(task, "/poll-first-"+dispatch, linux.O_RDWR|linux.O_CREAT, 0o644)
	if err != nil {
		return err
	}
	epfd, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: 0}})
	if err != nil {
		return err
	}
	efd, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
	if err != nil {
		return err
	}
	tfd, _, err := TimerfdCreate(task, 0, arch.SyscallArguments{{Value: linux.CLOCK_MONOTONIC}, {Value: 0}})
	if err != nil {
		return err
	}
	// it_value of 1 ns arms a one-shot expiry.
	timerSpec := mem + 0x800
	var spec [32]byte
	hostarch.ByteOrder.PutUint64(spec[24:], 1)
	if _, err := task.CopyOutBytes(timerSpec, spec[:]); err != nil {
		return err
	}
	// The signalfd becomes readable when sig is pending and blocked.
	task.SetSignalMask(task.SignalMask() | linux.SignalSetOf(sig))
	sigMask := mem + 0x840
	var maskBytes [8]byte
	hostarch.ByteOrder.PutUint64(maskBytes[:], uint64(linux.SignalSetOf(sig)))
	if _, err := task.CopyOutBytes(sigMask, maskBytes[:]); err != nil {
		return err
	}
	sfd, _, err := Signalfd4(task, 0, arch.SyscallArguments{{Value: ^uintptr(0)}, {Value: uintptr(sigMask)}, {Value: 8}, {Value: 0}})
	if err != nil {
		return err
	}
	mountinfo, err := mxOpen(task, "/proc/self/mountinfo", linux.O_RDONLY, 0)
	if err != nil {
		return err
	}
	status, err := mxOpen(task, "/proc/self/status", linux.O_RDONLY, 0)
	if err != nil {
		return err
	}
	random, err := mxOpen(task, "/dev/random", linux.O_RDONLY, 0)
	if err != nil {
		return err
	}
	urandom, err := mxOpen(task, "/dev/urandom", linux.O_RDONLY, 0)
	if err != nil {
		return err
	}
	randomPath, err := mxOpen(task, "/dev/random", linux.O_PATH, 0)
	if err != nil {
		return err
	}
	fuse, err := mxOpen(task, "/dev/fuse", linux.O_RDWR, 0)
	if err != nil {
		return err
	}
	fuseNonblock, err := mxOpen(task, "/dev/fuse", linux.O_RDWR|linux.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	readMultishot := liburingPrepReadMultishot(reg, 0, 0, emptyGroup)
	multishotAccept := liburingPrepAccept(reg, 0, 0, 0)
	multishotAccept.ioPrio = linux.IORING_ACCEPT_MULTISHOT
	multishotRecvFirst := multishotRecv(reg)
	multishotRecvFirst.ioPrio |= linux.IORING_RECVSEND_POLL_FIRST

	cases := []pollFirstCase{
		// A regular file cannot poll.
		{name: "multishot RECV async on regular file", sqe: withAsync(multishotRecv(reg)), want: ebadfd},
		{name: "multishot ACCEPT async on regular file", sqe: withAsync(multishotAccept), want: ebadfd},
		{name: "READ_MULTISHOT async on regular file", sqe: withAsync(readMultishot), want: ebadfd},
		{name: "multishot RECV POLL_FIRST inline on regular file", sqe: multishotRecvFirst, want: ebadfd},
		{name: "multishot RECV inline on regular file", sqe: multishotRecv(reg), want: enotsock},
		// The file's poll operation decides, not its type.
		// /proc/self/mountinfo is a regular file that polls
		// (fs/proc_namespace.c:332); /proc/self/status does not.
		{name: "multishot RECV async on /proc/self/mountinfo", sqe: withAsync(multishotRecv(mountinfo)), want: enotsock},
		{name: "READ_MULTISHOT async on /proc/self/mountinfo", sqe: withAsync(liburingPrepReadMultishot(mountinfo, 0, 0, emptyGroup)), want: wantRes(-int32(linuxerr.ENOBUFS.Errno()))},
		{name: "multishot RECV async on /proc/self/status", sqe: withAsync(multishotRecv(status)), want: ebadfd},
		{name: "READ_MULTISHOT async on /proc/self/status", sqe: withAsync(liburingPrepReadMultishot(status, 0, 0, emptyGroup)), want: ebadfd},
		// /dev/random polls and reports readable, so the request arms and
		// issues at once. /dev/urandom cannot poll.
		{name: "multishot RECV async on /dev/random", sqe: withAsync(multishotRecv(random)), want: enotsock},
		{name: "multishot RECV async on /dev/urandom", sqe: withAsync(multishotRecv(urandom)), want: ebadfd},
		{name: "READ_MULTISHOT async on /dev/urandom", sqe: withAsync(liburingPrepReadMultishot(urandom, 0, 0, emptyGroup)), want: ebadfd},
		// An O_PATH file of /dev/random has no poll method. Linux fails
		// it with EBADF in fget, before any poll test; the engine resolves
		// O_PATH files, so the start rule fails it with EBADFD.
		{name: "multishot RECV async on O_PATH /dev/random", sqe: withAsync(multishotRecv(randomPath)), want: ebadfd},
		{name: "READ_MULTISHOT async on O_PATH /dev/random", sqe: withAsync(liburingPrepReadMultishot(randomPath, 0, 0, emptyGroup)), want: ebadfd},
		// An epoll file polls but has no FMODE_NOWAIT, so the request
		// issues at once.
		{name: "multishot RECV async on blocking epoll file", sqe: withAsync(multishotRecv(int32(epfd))), want: enotsock},
		// eventfd, timerfd, and signalfd files have FMODE_NOWAIT, so the
		// request arms first and fails only once the file is ready.
		{
			name:    "multishot RECV async on empty eventfd",
			sqe:     withAsync(multishotRecv(int32(efd))),
			trigger: func() error { return writeFD(task, int32(efd), eventfdOne()) },
			want:    enotsock,
		},
		{
			name: "multishot RECV async on unexpired timerfd",
			sqe:  withAsync(multishotRecv(int32(tfd))),
			trigger: func() error {
				_, _, err := TimerfdSettime(task, 0, arch.SyscallArguments{{Value: tfd}, {Value: 0}, {Value: uintptr(timerSpec)}, {Value: 0}})
				return err
			},
			want: enotsock,
		},
		{
			name:    "multishot RECV async on empty signalfd",
			sqe:     withAsync(multishotRecv(int32(sfd))),
			trigger: func() error { return task.SendSignal(&linux.SignalInfo{Signo: int32(sig), Code: linux.SI_USER}) },
			want:    enotsock,
		},
		// An unmounted /dev/fuse registers no waiter.
		{name: "multishot RECV async on blocking unmounted /dev/fuse", sqe: withAsync(multishotRecv(fuse)), want: enotsock},
		{name: "multishot RECV async on nonblocking unmounted /dev/fuse", sqe: withAsync(multishotRecv(fuseNonblock)), want: enotsock},
	}
	for _, mode := range pollFirstModes {
		cases = append(cases,
			pollFirstCase{name: "RECV POLL_FIRST " + mode.name + " on regular file", sqe: mode.wrap(recvFirst(reg)), want: eagain},
			pollFirstCase{name: "ACCEPT POLL_FIRST " + mode.name + " on regular file", sqe: mode.wrap(acceptFirst(reg)), want: eagain},
			pollFirstCase{name: "RECV POLL_FIRST " + mode.name + " on unmounted /dev/fuse", sqe: mode.wrap(recvFirst(fuse)), want: enotsock},
			pollFirstCase{name: "ACCEPT POLL_FIRST " + mode.name + " on unmounted /dev/fuse", sqe: mode.wrap(acceptFirst(fuse)), want: enotsock},
			pollFirstCase{name: "RECV " + mode.name + " on unmounted /dev/fuse", sqe: mode.wrap(liburingPrepRecv(fuse, mem, 16, 0)), want: enotsock},
		)
	}
	return runPollFirstList(task, ring, cases, dispatch == "linked", mem+0xf00)
}
