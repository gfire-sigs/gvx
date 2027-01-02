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
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type subtest struct {
	name string
	fn   func() error
}

// subtestAreas maps an area argument to the subtests it runs, in order.
var subtestAreas = map[string][]subtest{
	"buffers":     buffersSubtests,
	"core":        coreSubtests,
	"file":        fileSubtests,
	"files":       filesSubtests,
	"identity":    identitySubtests,
	"integration": integrationSubtests,
	"io":          slices.Concat(ioExitSubtests, ioSubtests),
	"msg":         slices.Concat(msgRingSubtests, futexSubtests, waitidSubtests),
	"net":         netSubtests,
	"order":       orderSubtests,
	"path":        pathSubtests,
	"pbuf":        pbufSubtests,
	"poll":        slices.Concat(pollSubtests, epollSubtests),
	"sqpoll":      sqpollSubtests,
}

// errReported marks a probe mode failure that the mode already printed.
var errReported = errors.New("failure already reported")

// probeMode runs one command-line mode of the probe.
type probeMode struct {
	// argUsage names the required argument, or is empty for no argument.
	argUsage string
	run      func(args []string) error
	// quiet modes print no DONE line and report a failure on stderr.
	quiet bool
}

var probeModes = map[string]probeMode{
	"disabled":                       {run: reportedMode(runDisabled)},
	"max-rings":                      {argUsage: "<enomem|ok>", run: reportedArgMode(runMaxRings)},
	"hold-ring":                      {run: plainMode(runHoldRing)},
	"checkpoint-defer-taskrun":       {run: plainMode(runCheckpointDeferTaskrun)},
	"checkpoint-dead-sqpoll":         {run: plainMode(runCheckpointDeadSQPoll)},
	"checkpoint-dead-sqpoll-creator": {run: plainMode(runCheckpointDeadSQPollCreator), quiet: true},
	"checkpoint-dead-sqpoll-holder":  {run: plainMode(runCheckpointDeadSQPollHolder)},
	"checkpoint-two-rings":           {run: plainMode(runCheckpointTwoRings)},
	"checkpoint-sqpoll-fresh":        {run: plainMode(runCheckpointSQPollFresh)},
	"checkpoint-fifo-create-worker":  {run: plainMode(runCheckpointFIFOCreateWorker)},
	"checkpoint-armed":               {run: plainMode(runCheckpointArmed)},
	"checkpoint-fifo-worker":         {run: plainMode(runCheckpointFIFOWorker)},
	"checkpoint-net-armed":           {run: plainMode(runCheckpointNetArmed)},
	"checkpoint-wait-ops":            {run: plainMode(runCheckpointWaitOps)},
	"pause-linked-write":             {run: plainMode(runPauseLinkedWrite)},
	"worker-inflight":                {argUsage: "<capped|ok>", run: reportedArgMode(runWorkerInflight)},
	"exit-child":                     {run: runExitChild, quiet: true},
	"exec-stage1":                    {run: plainMode(runExecStage1), quiet: true},
	"exec-stage2":                    {run: runExecStage2, quiet: true},
	"identity-cur-personality-child": {run: plainMode(runIdentityCurPersonalityChild), quiet: true},
	"identity-exec-stage1":           {run: plainMode(runIdentityExecStage1), quiet: true},
	"identity-exec-stage2":           {run: runIdentityExecStage2, quiet: true},
	"max-sqpoll":                     {argUsage: "<eperm|ok>", run: reportedArgMode(runMaxSQPoll)},
	"sqpoll-hold":                    {argUsage: "<idle|busy>", run: argMode(runSQPollHold), quiet: true},
	"waitid-child":                   {argUsage: "<exit code>", run: argMode(runWaitidChild), quiet: true},
	"max-buf-bytes":                  {argUsage: "<enomem|ok>", run: reportedArgMode(runMaxBufBytes)},
	"buffers-fork-child":             {argUsage: "<addr> <params>", run: runBuffersForkChild, quiet: true},
	"buffers-memlock-child":          {run: plainMode(runBuffersMemlockChild), quiet: true},
	"identity-personality-child":     {run: plainMode(runIdentityPersonalityChild), quiet: true},
	"path-personality-child":         {run: runPathPersonalityChild, quiet: true},
	"path-pty-background":            {argUsage: "<index>", run: argMode(runPathPTYBackground), quiet: true},
	"path-pty-leader":                {argUsage: "<index>", run: argMode(runPathPTYLeader), quiet: true},
	"path-sharer-child":              {run: runPathSharerChild, quiet: true},
	"sqpoll-exec-stage1":             {run: plainMode(runSQPollExecStage1), quiet: true},
	"sqpoll-exec-stage2":             {argUsage: "<fd>", run: argMode(runSQPollExecStage2), quiet: true},
	"sqpoll-exit-child":              {run: plainMode(runSQPollExitChild), quiet: true},
	"sqpoll-exit-holder":             {run: plainMode(runSQPollExitHolder), quiet: true},
}

// plainMode adapts a mode that takes no argument.
func plainMode(f func() error) func([]string) error {
	return func([]string) error { return f() }
}

// argMode adapts a mode that takes its first argument.
func argMode(f func(string) error) func([]string) error {
	return func(args []string) error { return f(args[0]) }
}

// reportedMode adapts a mode that prints its own failures.
func reportedMode(f func() bool) func([]string) error {
	return func([]string) error {
		if !f() {
			return errReported
		}
		return nil
	}
}

// reportedArgMode adapts a mode with an argument that prints its own failures.
func reportedArgMode(f func(string) bool) func([]string) error {
	return func(args []string) error {
		if !f(args[0]) {
			return errReported
		}
		return nil
	}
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
	if code := runMode(os.Args[1], os.Args[2:]); code != 0 {
		os.Exit(code)
	}
}

// runMode runs the mode or area name and returns the process exit code.
func runMode(name string, args []string) int {
	mode, ok := probeModes[name]
	if !ok {
		mode = probeMode{run: reportedMode(func() bool { return runArea(name) })}
	}
	if mode.argUsage != "" && len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: iouringprobe %s %s\n", name, mode.argUsage)
		return 2
	}
	err := mode.run(args)
	switch {
	case err == nil:
		if !mode.quiet {
			fmt.Println("DONE")
		}
		return 0
	case errors.Is(err, errReported):
		return 1
	case mode.quiet:
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	default:
		fmt.Printf("FAIL %s: %v\n", name, err)
		return 1
	}
}

func runArea(area string) bool {
	matched := 0
	allOK := true
	for _, st := range subtestAreas[area] {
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
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Submit one NOP before signaling readiness so the ring is exercised.
	if err := submitHoldNOP(r, 1, "pre-checkpoint"); err != nil {
		return err
	}
	fmt.Println("READY:ring")

	// Wait for the host to finish the refused checkpoint attempt and send CONTINUE.
	if err := waitContinueLine(); err != nil {
		return err
	}

	// Verify the ring still submits and completes NOPs after checkpoint refusal.
	if err := submitHoldNOP(r, 2, "post-checkpoint"); err != nil {
		return err
	}

	// Confirm the probe sizes stay consistent with the Linux header.
	if unsafe.Sizeof(ioUringParams{}) != 120 || unsafe.Sizeof(ioUringSQE{}) != 64 || unsafe.Sizeof(ioUringCQE{}) != 16 {
		return fmt.Errorf("unexpected uapi struct sizes")
	}
	_, err = fmt.Println("VERIFIED:ring")
	return err
}

// submitHoldNOP submits the NOP with user data n, which is the nth SQE of r,
// waits for its CQE, and consumes it.
func submitHoldNOP(r *probeRing, n uint64, step string) error {
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: n})
	if got, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || got != 1 {
		return fmt.Errorf("%s enter = (%d, %w), want (1, 0)", step, got, errno)
	}
	cqe := r.readCQE(uint32(n - 1))
	if cqe.UserData != n || cqe.Res != 0 {
		return fmt.Errorf("%s cqe = %+v, want {%d 0 0}", step, cqe, n)
	}
	r.setCQHead(uint32(n))
	return nil
}
