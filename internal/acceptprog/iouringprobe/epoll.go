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

//go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants from include/uapi/linux/io_uring.h.
const (
	ioRingOpEpollCtl  = 29
	ioRingOpEpollWait = 59
)

var epollSubtests = []subtest{
	{"epoll-ctl", withRing(0, testEpollCtl)},
	{"epoll-wait", withRing(0, testEpollWait)},
}

func epollCtlSQE(epfd int, op uint32, fd int, ev *unix.EpollEvent, userData uint64) ioUringSQE {
	return ioUringSQE{
		Opcode: ioRingOpEpollCtl, FD: int32(epfd), Off: uint64(fd),
		Addr: userPtr(ev), Len: op, UserData: userData,
	}
}

func epollWaitSQE(epfd int, events *[4]unix.EpollEvent, maxEvents uint32, userData uint64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpEpollWait, FD: int32(epfd), Addr: userPtr(events), Len: maxEvents, UserData: userData}
}

// withEpoll runs fn on a new epoll file and a new pipe.
func withEpoll(fn func(epfd, rfd, wfd int) error) error {
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return fmt.Errorf("epoll_create1: %w", err)
	}
	defer unix.Close(epfd)
	return withPipe(func(rfd, wfd int, _ func()) error { return fn(epfd, rfd, wfd) })
}

func testEpollCtl(r *probeRing) error {
	regular, dir, err := probeTempFile("iouring-epoll-", nil)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer unix.Close(regular)
	return withEpoll(func(epfd, rfd, wfd int) error {
		ev := newShared[unix.EpollEvent]()
		for i, step := range []struct {
			name  string
			op    uint32
			fd    int
			event unix.EpollEvent
			want  unix.Errno
		}{
			{"ADD", unix.EPOLL_CTL_ADD, rfd, unix.EpollEvent{Events: unix.EPOLLIN, Pad: 0x42}, 0},
			{"second ADD", unix.EPOLL_CTL_ADD, rfd, unix.EpollEvent{Events: unix.EPOLLIN}, unix.EEXIST},
			{"ADD of a regular file", unix.EPOLL_CTL_ADD, regular, unix.EpollEvent{}, unix.EPERM},
			{"ADD of the epoll file", unix.EPOLL_CTL_ADD, epfd, unix.EpollEvent{}, unix.EINVAL},
			{"MOD", unix.EPOLL_CTL_MOD, rfd, unix.EpollEvent{Events: unix.EPOLLIN, Pad: 0x99}, 0},
		} {
			*ev = step.event
			if err := runOp(r, step.name, epollCtlSQE(epfd, step.op, step.fd, ev, uint64(i)), probeErrno(step.want)); err != nil {
				return err
			}
		}
		// epoll_wait(2) reports the data of the MOD.
		if err := writeString(wfd, "x"); err != nil {
			return err
		}
		var got [2]unix.EpollEvent
		if n, err := unix.EpollWait(epfd, got[:], 0); err != nil || n != 1 || got[0].Pad != 0x99 {
			return fmt.Errorf("epoll_wait = (%d, %w) with %+v, want one event with the data of the MOD", n, err, got[0])
		}
		if err := runOp(r, "DEL", epollCtlSQE(epfd, unix.EPOLL_CTL_DEL, rfd, ev, 10), 0); err != nil {
			return err
		}
		return runOp(r, "second DEL", epollCtlSQE(epfd, unix.EPOLL_CTL_DEL, rfd, ev, 11), probeErrno(unix.ENOENT))
	})
}

func testEpollWait(r *probeRing) error {
	return withEpoll(func(epfd, rfd, wfd int) error {
		if err := addEpollIn(epfd, rfd); err != nil {
			return err
		}
		events := newShared[[4]unix.EpollEvent]()
		if err := submitOps(r, epollWaitSQE(epfd, events, 4, 20)); err != nil {
			return err
		}
		if err := writeString(wfd, "ev"); err != nil {
			return err
		}
		if err := expectOps(r, "write", ioUringCQE{UserData: 20, Res: 1}); err != nil {
			return err
		}
		if events[0].Events != unix.EPOLLIN || events[0].Fd != int32(rfd) {
			return fmt.Errorf("event = %+v, want EPOLLIN for descriptor %d", events[0], rfd)
		}
		return runOp(r, "maxevents 0", epollWaitSQE(epfd, events, 0, 21), probeErrno(unix.EINVAL))
	})
}

func addEpollIn(epfd, fd int) error {
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd)}); err != nil {
		return fmt.Errorf("epoll_ctl: %w", err)
	}
	return nil
}
