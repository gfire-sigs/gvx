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

// Command iouringprobe exercises the Linux io_uring ABI from guest user space
// using raw syscalls and an independent uapi transcription.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type subtest struct {
	area string
	name string
	fn   func() error
}

var registeredSubtests []subtest

func registerSubtest(area, name string, fn func() error) {
	registeredSubtests = append(registeredSubtests, subtest{
		area: area,
		name: name,
		fn:   fn,
	})
}

func main() {
	go func() {
		time.Sleep(2 * time.Minute)
		fmt.Println("FAIL watchdog: probe timed out")
		os.Exit(1)
	}()

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: iouringprobe <area|disabled|max-rings|hold-ring> [args...]")
		os.Exit(2)
	}

	switch os.Args[1] {
	case "disabled":
		if !runDisabled() {
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "max-rings":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iouringprobe max-rings <enomem|ok>")
			os.Exit(2)
		}
		if !runMaxRings(os.Args[2]) {
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "hold-ring":
		if err := runHoldRing(); err != nil {
			fmt.Printf("FAIL hold-ring: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-sleep-child":
		if err := runCheckpointSleepChild(); err != nil {
			fmt.Fprintf(os.Stderr, "checkpoint-sleep-child: %v\n", err)
			os.Exit(1)
		}
	case "checkpoint-armed":
		if err := runCheckpointArmed(); err != nil {
			fmt.Printf("FAIL checkpoint-armed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-defer-taskrun":
		if err := runCheckpointDeferTaskrun(); err != nil {
			fmt.Printf("FAIL checkpoint-defer-taskrun: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-sqpoll-fresh":
		if err := runCheckpointSQPollFresh(); err != nil {
			fmt.Printf("FAIL checkpoint-sqpoll-fresh: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-dead-sqpoll":
		if err := runCheckpointDeadSQPoll(); err != nil {
			fmt.Printf("FAIL checkpoint-dead-sqpoll: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-dead-sqpoll-creator":
		if err := runCheckpointDeadSQPollCreator(); err != nil {
			fmt.Fprintf(os.Stderr, "checkpoint-dead-sqpoll-creator: %v\n", err)
			os.Exit(1)
		}
	case "checkpoint-dead-sqpoll-holder":
		if err := runCheckpointDeadSQPollHolder(); err != nil {
			fmt.Printf("FAIL checkpoint-dead-sqpoll-holder: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-fifo-worker":
		if err := runCheckpointFIFOWorker(); err != nil {
			fmt.Printf("FAIL checkpoint-fifo-worker: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-fifo-create-worker":
		if err := runCheckpointFIFOCreateWorker(); err != nil {
			fmt.Printf("FAIL checkpoint-fifo-create-worker: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "pause-linked-write":
		if err := runPauseLinkedWrite(); err != nil {
			fmt.Printf("FAIL pause-linked-write: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "checkpoint-two-rings":
		if err := runCheckpointTwoRings(); err != nil {
			fmt.Printf("FAIL checkpoint-two-rings: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "worker-inflight":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iouringprobe worker-inflight <capped|ok>")
			os.Exit(2)
		}
		if !runWorkerInflight(os.Args[2]) {
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "exit-child":
		if err := runExitChild(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "exit-child: %v\n", err)
			os.Exit(1)
		}
	case "exec-stage1":
		if err := runExecStage1(); err != nil {
			fmt.Fprintf(os.Stderr, "exec-stage1: %v\n", err)
			os.Exit(1)
		}
	case "exec-stage2":
		if err := runExecStage2(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "exec-stage2: %v\n", err)
			os.Exit(1)
		}
	case "identity-personality-child":
		if err := runIdentityPersonalityChild(); err != nil {
			fmt.Fprintf(os.Stderr, "identity-personality-child: %v\n", err)
			os.Exit(1)
		}
	case "identity-cur-personality-child":
		if err := runIdentityCurPersonalityChild(); err != nil {
			fmt.Fprintf(os.Stderr, "identity-cur-personality-child: %v\n", err)
			os.Exit(1)
		}
	case "identity-exec-stage1":
		if err := runIdentityExecStage1(); err != nil {
			fmt.Fprintf(os.Stderr, "identity-exec-stage1: %v\n", err)
			os.Exit(1)
		}
	case "identity-exec-stage2":
		if err := runIdentityExecStage2(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "identity-exec-stage2: %v\n", err)
			os.Exit(1)
		}
	case "max-sqpoll":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iouringprobe max-sqpoll <eperm|ok>")
			os.Exit(2)
		}
		if !runMaxSQPoll(os.Args[2]) {
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "sqpoll-exit-child":
		if err := runSQPollExitChild(); err != nil {
			fmt.Fprintf(os.Stderr, "sqpoll-exit-child: %v\n", err)
			os.Exit(1)
		}
	case "sqpoll-exit-holder":
		if err := runSQPollExitHolder(); err != nil {
			fmt.Fprintf(os.Stderr, "sqpoll-exit-holder: %v\n", err)
			os.Exit(1)
		}
	case "sqpoll-exec-stage1":
		if err := runSQPollExecStage1(); err != nil {
			fmt.Fprintf(os.Stderr, "sqpoll-exec-stage1: %v\n", err)
			os.Exit(1)
		}
	case "sqpoll-exec-stage2":
		if err := runSQPollExecStage2(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "sqpoll-exec-stage2: %v\n", err)
			os.Exit(1)
		}
	case "sqpoll-hold":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iouringprobe sqpoll-hold <idle|busy>")
			os.Exit(2)
		}
		if err := runSQPollHold(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "sqpoll-hold: %v\n", err)
			os.Exit(1)
		}
	case "max-buf-bytes":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iouringprobe max-buf-bytes <enomem|ok>")
			os.Exit(2)
		}
		if !runMaxBufBytes(os.Args[2]) {
			os.Exit(1)
		}
		fmt.Println("DONE")
	case "buffers-memlock-child":
		if err := runBuffersMemlockChild(); err != nil {
			fmt.Fprintf(os.Stderr, "buffers-memlock-child: %v\n", err)
			os.Exit(1)
		}
	case "buffers-fork-child":
		if err := runBuffersForkChild(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "buffers-fork-child: %v\n", err)
			os.Exit(1)
		}
	case "path-personality-child":
		if err := runPathPersonalityChild(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "path-personality-child: %v\n", err)
			os.Exit(1)
		}
	case "path-sharer-child":
		if err := runPathSharerChild(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "path-sharer-child: %v\n", err)
			os.Exit(1)
		}
	case "waitid-child":
		if err := runWaitidChild(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "waitid-child: %v\n", err)
			os.Exit(1)
		}
	default:
		area := os.Args[1]
		if !runArea(area) {
			os.Exit(1)
		}
		fmt.Println("DONE")
	}
}

func runArea(area string) bool {
	matched := 0
	allOK := true
	for _, st := range registeredSubtests {
		if st.area != area {
			continue
		}
		matched++
		if err := st.fn(); err != nil {
			fmt.Printf("FAIL %s: %v\n", st.name, err)
			allOK = false
		} else {
			fmt.Printf("PASS %s\n", st.name)
		}
	}
	if matched == 0 {
		fmt.Printf("FAIL area: unknown area %q\n", area)
		return false
	}
	return allOK
}

func runDisabled() bool {
	allOK := true
	var params ioUringParams
	if _, errno := rawSetup(4, &params); errno != unix.ENOSYS {
		fmt.Printf("FAIL disabled-setup: errno = %v, want ENOSYS\n", errno)
		allOK = false
	} else {
		fmt.Println("PASS disabled-setup")
	}
	if _, errno := rawEnter(0, 0, 0, 0, nil, 0); errno != unix.ENOSYS {
		fmt.Printf("FAIL disabled-enter: errno = %v, want ENOSYS\n", errno)
		allOK = false
	} else {
		fmt.Println("PASS disabled-enter")
	}
	if _, errno := rawRegister(0, ioRingRegisterProbe, nil, 0); errno != unix.ENOSYS {
		fmt.Printf("FAIL disabled-register: errno = %v, want ENOSYS\n", errno)
		allOK = false
	} else {
		fmt.Println("PASS disabled-register")
	}
	return allOK
}

func runMaxRings(expect string) bool {
	var p1 ioUringParams
	fd1, errno := rawSetup(4, &p1)
	if errno != 0 {
		fmt.Printf("FAIL max-rings-%s: first io_uring_setup failed: %v\n", expect, errno)
		return false
	}
	defer unix.Close(fd1)

	var p2 ioUringParams
	fd2, errno := rawSetup(4, &p2)
	if errno == 0 {
		defer unix.Close(fd2)
	}

	switch expect {
	case "enomem":
		if errno != unix.ENOMEM {
			fmt.Printf("FAIL max-rings-enomem: second setup errno = %v, want ENOMEM\n", errno)
			return false
		}
		fmt.Println("PASS max-rings-enomem")
		return true
	case "ok":
		if errno != 0 {
			fmt.Printf("FAIL max-rings-ok: second setup failed: %v\n", errno)
			return false
		}
		fmt.Println("PASS max-rings-ok")
		return true
	default:
		fmt.Printf("FAIL max-rings: unknown mode %q\n", expect)
		return false
	}
}

func runHoldRing() error {
	r, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Submit one NOP before signaling readiness so the ring is exercised.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("pre-checkpoint enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 1 || cqe.Res != 0 {
		return fmt.Errorf("pre-checkpoint cqe = %+v, want {1 0 0}", cqe)
	}
	r.setCQHead(1)

	fmt.Println("READY:ring")

	// Wait for the host to finish the refused checkpoint attempt and send CONTINUE.
	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		if sc.Scan() {
			lineCh <- strings.TrimSpace(sc.Text())
		} else {
			lineCh <- ""
		}
	}()
	select {
	case line := <-lineCh:
		if line != "CONTINUE" {
			return fmt.Errorf("stdin line = %q, want CONTINUE", line)
		}
	case <-time.After(30 * time.Second):
		return fmt.Errorf("timed out waiting for CONTINUE")
	}

	// Verify the ring still submits and completes NOPs after checkpoint refusal.
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 2})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("post-checkpoint enter = (%d, %v), want (1, 0)", n, errno)
	}
	cqe = r.readCQE(1)
	if cqe.UserData != 2 || cqe.Res != 0 {
		return fmt.Errorf("post-checkpoint cqe = %+v, want {2 0 0}", cqe)
	}
	r.setCQHead(2)

	// Confirm the probe sizes stay consistent with the Linux header.
	if unsafe.Sizeof(ioUringParams{}) != 120 || unsafe.Sizeof(ioUringSQE{}) != 64 || unsafe.Sizeof(ioUringCQE{}) != 16 {
		return fmt.Errorf("unexpected uapi struct sizes")
	}
	fmt.Println("VERIFIED:ring")
	return nil
}
