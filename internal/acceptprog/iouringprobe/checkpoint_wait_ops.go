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
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// runCheckpointWaitOps keeps an EPOLL_WAIT, a WAITID, a FUTEX_WAIT, and a
// FUTEX_WAITV armed across a checkpoint, then fulfills each of them.
func runCheckpointWaitOps() error {
	child, err := startWaitidChild(9)
	if err != nil {
		return err
	}
	defer child.cleanup()
	return withRing(0, func(r *probeRing) error {
		return withEpoll(func(epfd, rfd, wfd int) error {
			if err := addEpollIn(epfd, rfd); err != nil {
				return err
			}
			words := newShared[[3]uint32]()
			entries := newShared[[2]probeFutexWaitv]()
			for i := range entries {
				entries[i] = probeFutexWaitv{Uaddr: userPtr(&words[1+i]), Flags: futex2SizeU32 | futex2Private}
			}
			events := newShared[[4]unix.EpollEvent]()
			si := newShared[probeSigInfo]()
			if err := submitOps(r,
				epollWaitSQE(epfd, events, 4, 1),
				waitidSQE(probePPid, child.pid(), si, probeWExited, 2),
				futexWaitSQE(&words[0], 0, futexBitsetMatchAny, 3),
				ioUringSQE{Opcode: ioRingOpFutexWaitv, Addr: userPtr(entries), Len: 2, UserData: 4},
			); err != nil {
				return err
			}

			fmt.Println("READY:wait-ops")
			if err := waitContinueLine(); err != nil {
				return err
			}
			if r.cqTail() != 0 {
				return fmt.Errorf("cq.tail after the restore = %d, want 0", r.cqTail())
			}
			if err := writeString(wfd, "x"); err != nil {
				return err
			}
			if err := child.stdin.Close(); err != nil {
				return err
			}
			for _, word := range []*uint32{&words[0], &words[2]} {
				atomic.StoreUint32(word, 1)
				if err := futexWakeAll(word, 1); err != nil {
					return err
				}
			}
			if err := expectOps(r, "after the restore",
				ioUringCQE{UserData: 1, Res: 1}, ioUringCQE{UserData: 2}, ioUringCQE{UserData: 3}, ioUringCQE{UserData: 4, Res: 1}); err != nil {
				return err
			}
			if err := checkSigInfo(si, child.pid(), probeCldExited, 9); err != nil {
				return err
			}
			_, err := fmt.Println("VERIFIED:wait-ops")
			return err
		})
	})()
}
