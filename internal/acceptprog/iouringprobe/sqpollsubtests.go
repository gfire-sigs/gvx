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
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/internal/acceptprog/guestcpu"
)

const sqPollWait = 3 * time.Second

var sqpollSubtests = []subtest{
	{"submit-without-enter", testSQPollSubmitWithoutEnter},
	{"need-wakeup", withOpRig(sqPollParams(15), testSQPollNeedWakeup)},
	{"sq-wait", withOpRig(sqPollParams(10), testSQPollSQWait)},
	{"nonfixed-file", withOpRig(sqPollParams(200), testSQPollNonFixedFile)},
	{"socket-op", withOpRig(sqPollParams(200), testSQPollSocketOp)},
	{"task-bound-op", withOpRig(sqPollParams(200), testSQPollTaskBoundOp)},
	{"attach-wq", testSQPollAttachWQ},
	{"sq-aff", testSQPollSQAff},
	{"limit-eperm", testSQPollLimitEPERM},
	{"close-stops-poller", testSQPollCloseStopsPoller},
	{"exit-stops-poller", testSQPollExitStopsPoller},
	{"creator-thread-exit-transfer", testSQPollCreatorThreadExitTransfer},
	{"exec-eownerdead", func() error { return runProbeChild("sqpoll-exec-stage1") }},
	{"idle-transition-stress", withOpRig(sqPollParams(2), testSQPollIdleTransitionStress)},
	{"setup-flag-combinations", testSQPollSetupFlagCombinations},
}

// sqPollParams returns the setup of an SQPOLL ring that sleeps after idle
// milliseconds.
func sqPollParams(idle uint32) ioUringParams {
	return ioUringParams{Flags: ioRingSetupSQPoll, SQThreadIdle: idle}
}

// setupError reports a setup that does not fail with want.
func setupError(step string, params ioUringParams, want unix.Errno) error {
	fd, errno := rawSetup(4, &params)
	if errno == 0 {
		_ = unix.Close(fd)
	}
	if errno != want {
		return fmt.Errorf("%s: errno = %d, want %d", step, int(errno), int(want))
	}
	return nil
}

// polled pushes sqe without io_uring_enter, except to wake a sleeping poller,
// and compares the result.
func (g *opRig) polled(step string, sqe ioUringSQE, want int32) error {
	tail := g.cqTail()
	g.pushSQE(sqe)
	if err := waitSQPollCQTail(g.probeRing, tail+1, sqPollWait); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return g.next(step, ioUringCQE{UserData: sqe.UserData, Res: want})
}

func testSQPollSubmitWithoutEnter() error {
	// This ring uses an SQ array.
	r, err := openRingWithParams(8, sqPollParams(200))
	if err != nil {
		return err
	}
	g := &opRig{probeRing: r}
	defer g.Close()
	if g.params.Features&ioRingFeatSQPollNonFixed == 0 {
		return fmt.Errorf("features = %#x, want IORING_FEAT_SQPOLL_NONFIXED", g.params.Features)
	}
	for i := range uint64(4) {
		if err := g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP, UserData: i}, 0); err != nil {
			return err
		}
	}
	if n, errno := g.enter(7, 0, 0, nil, 0); errno != 0 || n != 7 {
		return fmt.Errorf("io_uring_enter with 7 SQEs = %d (%w), want 7", n, errno)
	}
	return nil
}

func testSQPollNeedWakeup(g *opRig) error {
	if err := waitNeedWakeup(g.probeRing, sqPollWait); err != nil {
		return err
	}
	return g.step("NOP after the wakeup", ioUringSQE{Opcode: ioRingOpNOP}, 0)
}

func testSQPollSQWait(g *opRig) error {
	// A signal can end SQ_WAIT successfully while the queue is still full.
	// This case tests the space wakeup, not Go's preemption interrupt.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	unblock, err := guestcpu.BlockSignals(syscall.SIGURG)
	if err != nil {
		return err
	}
	defer unblock()
	// A sleeping poller does not consume the SQEs, so the SQ becomes full.
	if err := waitNeedWakeup(g.probeRing, sqPollWait); err != nil {
		return err
	}
	for range g.params.SQEntries {
		g.pushSQE(ioUringSQE{Opcode: ioRingOpNOP})
	}
	wakeup := make(chan syscall.Errno, 1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, errno := g.enter(0, 0, ioRingEnterSQWakeup, nil, 0)
		wakeup <- errno
	}()
	waitErr := g.waitSQSpace()
	if errno := <-wakeup; errno != 0 {
		return fmt.Errorf("SQ_WAKEUP: errno = %d, want 0", int(errno))
	}
	if waitErr != nil {
		return fmt.Errorf("SQ_WAIT: %w", waitErr)
	}
	return waitSQPollCQTail(g.probeRing, g.params.SQEntries, sqPollWait)
}

// waitSQSpace calls io_uring_enter with IORING_ENTER_SQ_WAIT once and requires
// a free SQ entry. Linux io_sqpoll_wait_sq also returns success with a full SQ
// when a signal is pending, such as SIGURG of the Go runtime. The thread
// therefore blocks every signal during the call.
func (g *opRig) waitSQSpace() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var all, old unix.Sigset_t
	for i := range all.Val {
		all.Val[i] = ^all.Val[i]
	}
	if err := unix.PthreadSigmask(unix.SIG_SETMASK, &all, &old); err != nil {
		return fmt.Errorf("block signals: %w", err)
	}
	_, errno := g.enter(0, 0, ioRingEnterSQWait, nil, 0)
	pending := g.sqTail() - g.sqHead()
	if err := unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil); err != nil {
		return fmt.Errorf("restore the signal mask: %w", err)
	}
	if errno != 0 {
		return errno
	}
	if pending >= g.params.SQEntries {
		return fmt.Errorf("returned with %d SQEs in a full SQ", pending)
	}
	return nil
}

func testSQPollNonFixedFile(g *opRig) error {
	fd, err := g.file("")
	if err != nil {
		return err
	}
	const data = "nonfixed-file"
	buf, addr := g.alloc(32)
	iovs := g.iovecs(probeIovec{addr, 5}, probeIovec{addr + 5, 27})
	return errors.Join(
		g.polled("WRITE", ioUringSQE{Opcode: ioRingOpWrite, FD: int32(fd), Addr: g.text(data), Len: uint32(len(data))}, int32(len(data))),
		g.polled("READV", ioUringSQE{Opcode: ioRingOpReadv, FD: int32(fd), Addr: iovs, Len: 2}, int32(len(data))),
		g.polled("FSYNC", ioUringSQE{Opcode: ioRingOpFsync, FD: int32(fd)}, 0),
		expectMem("READV", buf, data),
	)
}

func testSQPollSocketOp(g *opRig) error {
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	g.fds = append(g.fds, sv[0], sv[1])
	const data = "socket-data"
	buf, addr := g.alloc(32)
	if err := g.batch("socket", []ioUringSQE{
		{Opcode: ioRingOpRead, FD: int32(sv[0]), Addr: addr, Len: 32, UserData: 1},
		{Opcode: ioRingOpWrite, FD: int32(sv[1]), Addr: g.text(data), Len: uint32(len(data)), UserData: 2},
	}, map[uint64]int32{1: int32(len(data)), 2: int32(len(data))}); err != nil {
		return err
	}
	return expectMem("READ", buf, data)
}

// testSQPollTaskBoundOp runs opcodes that need the task that created the ring.
func testSQPollTaskBoundOp(g *opRig) error {
	fds, addr := g.int32Pair()
	if err := g.step("PIPE", pipeOp(addr, unix.O_CLOEXEC, 0), 0); err != nil {
		return err
	}
	g.fds = append(g.fds, int(fds[0]), int(fds[1]))
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := writeAll(int(fds[1]), "task-bound"); err != nil {
		return err
	}
	if err := g.step("SPLICE", spliceOp(int(fds[0]), wfd, 10), 10); err != nil {
		return err
	}
	return expectRead("SPLICE", rfd, "task-bound")
}

func testSQPollAttachWQ() error {
	plain, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer plain.close()
	rfd, _, err := plain.pipe()
	if err != nil {
		return err
	}
	attach := func(flags uint32, fd int) ioUringParams {
		return ioUringParams{Flags: flags | ioRingSetupAttachWQ, WQFd: uint32(fd), SQThreadIdle: 100}
	}
	const closedFD = 9999
	if err := errors.Join(
		setupError("closed descriptor", attach(ioRingSetupSQPoll, closedFD), unix.ENXIO),
		setupError("pipe", attach(ioRingSetupSQPoll, rfd), unix.EINVAL),
		setupError("SQPOLL ring with a plain ring", attach(ioRingSetupSQPoll, plain.fd), unix.EINVAL),
	); err != nil {
		return err
	}
	nop := func(g *opRig) error { return g.step("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0) }
	if err := withOpRig(attach(0, plain.fd), nop)(); err != nil {
		return fmt.Errorf("two plain rings: %w", err)
	}
	return withOpRig(sqPollParams(100), func(first *opRig) error {
		return errors.Join(withOpRig(attach(ioRingSetupSQPoll, first.fd), nop)(), nop(first))
	})()
}

func testSQPollSQAff() error {
	params := sqPollParams(50)
	params.Flags |= ioRingSetupSQAff
	if err := withOpRig(params, func(g *opRig) error {
		return g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0)
	})(); err != nil {
		return fmt.Errorf("CPU 0: %w", err)
	}
	params.SQThreadCPU = 9999
	return setupError("CPU 9999", params, unix.EINVAL)
}

// testSQPollLimitEPERM opens the default number of SQPOLL rings of a sandbox.
func testSQPollLimitEPERM() error {
	const limit = 4
	rings := make([]*opRig, 0, limit)
	defer func() {
		for _, g := range rings {
			g.close()
		}
	}()
	for i := range limit {
		g, err := newOpRig(sqPollParams(10))
		if err != nil {
			return fmt.Errorf("ring %d: %w", i, err)
		}
		rings = append(rings, g)
	}
	if err := setupError("ring above the limit", sqPollParams(10), unix.EPERM); err != nil {
		return err
	}
	rings[0].close()
	rings = rings[1:]
	g, err := newOpRig(sqPollParams(10))
	if err != nil {
		return fmt.Errorf("ring after a close: %w", err)
	}
	rings = append(rings, g)
	return nil
}

func testSQPollCloseStopsPoller() error {
	params := sqPollParams(20)
	params.Flags |= ioRingSetupRDisabled
	return withOpRig(params, func(g *opRig) error {
		if _, errno := g.enter(0, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EBADFD {
			return fmt.Errorf("io_uring_enter on a disabled ring: errno = %d, want EBADFD", int(errno))
		}
		if _, errno := g.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
			return fmt.Errorf("REGISTER_ENABLE_RINGS: %w", errno)
		}
		return g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0)
	})()
}

// testSQPollExitStopsPoller keeps a ring alive in a grandchild after the child
// that created it has exited. The grandchild writes its result to a pipe.
func testSQPollExitStopsPoller() error {
	result, resultW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer result.Close()
	cmd := exec.Command("/proc/self/exe", "sqpoll-exit-child")
	cmd.ExtraFiles = []*os.File{resultW}
	if err := errors.Join(cmd.Run(), resultW.Close()); err != nil {
		return fmt.Errorf("sqpoll-exit-child: %w", err)
	}
	buf := make([]byte, 128)
	n, err := result.Read(buf)
	if err != nil {
		return fmt.Errorf("read the result: %w", err)
	}
	if got := string(buf[:n]); got != "OK" {
		return errors.New(got)
	}
	return nil
}

func runSQPollExitChild() error {
	result := os.NewFile(3, "result")
	g, err := newOpRig(sqPollParams(50))
	if err != nil {
		return err
	}
	if err := g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0); err != nil {
		return err
	}
	dup, err := unix.FcntlInt(uintptr(g.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("duplicate the ring: %w", err)
	}
	// The write end stays open until this process exits.
	alive, _, err := g.pipe()
	if err != nil {
		return err
	}
	holder := exec.Command("/proc/self/exe", "sqpoll-exit-holder")
	holder.ExtraFiles = []*os.File{result, os.NewFile(uintptr(dup), "ring"), os.NewFile(uintptr(alive), "alive")}
	return holder.Start()
}

func runSQPollExitHolder() error {
	const ringFD, aliveFD = 4, 5
	result := os.NewFile(3, "result")
	return errors.Join(reportSQPollExit(result, ringFD, aliveFD), result.Close())
}

// reportSQPollExit waits for the creator of the ring to exit and writes "OK" to
// result when io_uring_enter then fails with EOWNERDEAD.
func reportSQPollExit(result *os.File, ringFD, aliveFD int) error {
	if n, err := unix.Read(aliveFD, make([]byte, 1)); n != 0 || err != nil {
		return fmt.Errorf("wait for the exit of the creator: read = %d (%w)", n, err)
	}
	deadline := time.Now().Add(sqPollWait)
	for {
		_, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0)
		if errno == unix.EOWNERDEAD {
			_, err := result.WriteString("OK")
			return err
		}
		if time.Now().After(deadline) {
			_, err := fmt.Fprintf(result, "io_uring_enter after the exit of the creator: errno = %d, want EOWNERDEAD", int(errno))
			return err
		}
		time.Sleep(time.Millisecond)
	}
}

// testSQPollCreatorThreadExitTransfer exits the thread that created the ring.
// Another thread of the process then runs the opcodes that need a task.
func testSQPollCreatorThreadExitTransfer() error {
	var g *opRig
	if err := runOnExitingOSThread(func() (err error) {
		g, err = newOpRig(sqPollParams(100))
		return err
	}); err != nil {
		return err
	}
	defer g.close()
	time.Sleep(20 * time.Millisecond)
	fds, addr := g.int32Pair()
	if err := g.step("PIPE after the exit of the creator thread", pipeOp(addr, unix.O_CLOEXEC, 0), 0); err != nil {
		return err
	}
	g.fds = append(g.fds, int(fds[0]), int(fds[1]))
	return nil
}

func runSQPollExecStage1() error {
	g, err := newOpRig(sqPollParams(50))
	if err != nil {
		return err
	}
	if err := errors.Join(clearCloexec(g.fd), g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0)); err != nil {
		return err
	}
	return syscall.Exec("/proc/self/exe", []string{"/proc/self/exe", "sqpoll-exec-stage2", strconv.Itoa(g.fd)}, os.Environ())
}

func runSQPollExecStage2(arg string) error {
	fd, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}
	if _, errno := rawEnter(fd, 0, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EOWNERDEAD {
		return fmt.Errorf("io_uring_enter after execve: errno = %d, want EOWNERDEAD", int(errno))
	}
	return nil
}

// testSQPollIdleTransitionStress submits around the moment when the poller
// goes to sleep, so a lost wakeup stops the test.
func testSQPollIdleTransitionStress(g *opRig) error {
	rng := rand.New(rand.NewPCG(99, 101))
	for i := range uint64(60) {
		time.Sleep(time.Duration(rng.IntN(4000)) * time.Microsecond)
		if err := g.polled(fmt.Sprintf("NOP %d", i), ioUringSQE{Opcode: ioRingOpNOP, UserData: i}, 0); err != nil {
			return err
		}
	}
	return nil
}

func testSQPollSetupFlagCombinations() error {
	const sqpoll = ioRingSetupSQPoll
	if err := errors.Join(
		setupError("DEFER_TASKRUN", ioUringParams{Flags: sqpoll | ioRingSetupSingleIssuer | ioRingSetupDeferTaskrun}, unix.EINVAL),
		setupError("COOP_TASKRUN", ioUringParams{Flags: sqpoll | ioRingSetupCoopTaskrun}, unix.EINVAL),
		setupError("TASKRUN_FLAG", ioUringParams{Flags: sqpoll | ioRingSetupTaskrunFlag}, unix.EINVAL),
	); err != nil {
		return err
	}
	params := sqPollParams(20)
	params.Flags |= ioRingSetupSingleIssuer
	return withOpRig(params, func(g *opRig) error {
		return g.polled("NOP", ioUringSQE{Opcode: ioRingOpNOP}, 0)
	})()
}
