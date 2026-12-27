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
	"time"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for SQPOLL from include/uapi/linux/io_uring.h.
const (
	ioRingSetupSQPoll   = 1 << 1
	ioRingSetupSQAff    = 1 << 2
	ioRingSetupAttachWQ = 1 << 5

	ioRingFeatSQPollNonFixed = 1 << 7

	ioRingEnterSQWakeup = 1 << 1
	ioRingEnterSQWait   = 1 << 2

	ioRingSQNeedWakeup = 1 << 0
)

// sqPollSlotWait bounds how long an SQPOLL setup retries EPERM. A closed
// SQPOLL ring returns its MaxSQPollRings slot only after its poller exits, as
// Linux io_ring_exit_work frees a ring asynchronously, so a ring that an
// earlier subtest closed can still hold its slot.
const sqPollSlotWait = 5 * time.Second

// openRingWithParams sets up and maps a ring. An SQPOLL setup retries EPERM
// for up to sqPollSlotWait while earlier rings finish teardown. A test that
// expects EPERM calls rawSetup instead.
func openRingWithParams(entries uint32, params ioUringParams) (*probeRing, error) {
	fd, errno := rawSetup(entries, &params)
	if errno == unix.EPERM && params.Flags&ioRingSetupSQPoll != 0 {
		deadline := time.Now().Add(sqPollSlotWait)
		for errno == unix.EPERM && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			fd, errno = rawSetup(entries, &params)
		}
	}
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup(%d, flags=%#x): %w", entries, params.Flags, errno)
	}

	return mapRing(fd, params)
}

// waitSQPollCQTail waits for an SQPOLL ring to reach cq.tail >= want. It
// issues IORING_ENTER_SQ_WAKEUP whenever IORING_SQ_NEED_WAKEUP is set so an
// already idle poller wakes up on slow hosts.
func waitSQPollCQTail(r *probeRing, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if r.cqTail() >= want {
			return nil
		}
		if r.sqFlags()&ioRingSQNeedWakeup != 0 {
			if _, errno := r.enter(1, 0, ioRingEnterSQWakeup, nil, 0); errno != 0 && errno != unix.EINTR {
				return fmt.Errorf("SQPOLL wakeup: %w", errno)
			}
		}
		if r.cqTail() >= want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for cq.tail >= %d (got %d, sqHead=%d, sqTail=%d, sqFlags=%#x)",
				want, r.cqTail(), r.sqHead(), r.sqTail(), r.sqFlags())
		}
		time.Sleep(time.Millisecond)
	}
}

func waitNeedWakeup(r *probeRing, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if r.sqFlags()&ioRingSQNeedWakeup != 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for IORING_SQ_NEED_WAKEUP (sqFlags=%#x)", r.sqFlags())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func runMaxSQPoll(expect string) bool {
	var p1 ioUringParams
	p1.Flags = ioRingSetupSQPoll
	p1.SQThreadIdle = 20
	fd1, errno := rawSetup(4, &p1)
	if errno != 0 {
		fmt.Printf("FAIL max-sqpoll-%s: first setup failed: %v\n", expect, errno)
		return false
	}
	defer unix.Close(fd1)

	var p2 ioUringParams
	p2.Flags = ioRingSetupSQPoll
	p2.SQThreadIdle = 20
	fd2, errno := rawSetup(4, &p2)
	if errno == 0 {
		defer unix.Close(fd2)
	}

	switch expect {
	case "eperm":
		if errno != unix.EPERM {
			fmt.Printf("FAIL max-sqpoll-eperm: second setup errno = %v, want EPERM\n", errno)
			return false
		}
		fmt.Println("PASS max-sqpoll-eperm")
		return true
	case "ok":
		if errno != 0 {
			fmt.Printf("FAIL max-sqpoll-ok: second setup failed: %v\n", errno)
			return false
		}
		fmt.Println("PASS max-sqpoll-ok")
		return true
	default:
		fmt.Printf("FAIL max-sqpoll: unknown mode %q\n", expect)
		return false
	}
}

func runSQPollHold(mode string) error {
	r, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 10,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	switch mode {
	case "idle":
		if err := waitNeedWakeup(r, 5*time.Second); err != nil {
			return err
		}
		fmt.Println("READY:sqpoll-idle")
		select {}
	case "busy":
		fmt.Println("READY:sqpoll-busy")
		keepSQPollBusy(r)
		return nil
	default:
		return fmt.Errorf("unknown sqpoll-hold mode %q", mode)
	}
}

// keepSQPollBusy feeds NOPs to the SQPOLL ring r and consumes their CQEs
// forever, so the poller never goes idle.
func keepSQPollBusy(r *probeRing) {
	var seq uint32
	for {
		if r.sqTail()-r.sqHead() < r.params.SQEntries {
			r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(seq + 1)})
			seq++
			if r.sqFlags()&ioRingSQNeedWakeup != 0 {
				_, _ = r.enter(1, 0, ioRingEnterSQWakeup, nil, 0)
			}
		}
		if cqTail := r.cqTail(); cqTail != r.cqHead() {
			r.setCQHead(cqTail)
		}
	}
}
