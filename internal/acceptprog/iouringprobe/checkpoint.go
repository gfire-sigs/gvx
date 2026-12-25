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
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"unsafe"

	"golang.org/x/sys/unix"
)

func waitContinueLine() error {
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
		return nil
	case <-time.After(30 * time.Second):
		return fmt.Errorf("timed out waiting for CONTINUE")
	}
}

// runCheckpointDeferTaskrun covers Required Test 3: DEFER_TASKRUN ring with
// pending local work queued before checkpoint retains IORING_SQ_TASKRUN across
// restore, runs on GETEVENTS, and clears the flag/counter to zero.
func runCheckpointDeferTaskrun() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, err := openRing(8, ioRingSetupSingleIssuer|ioRingSetupDeferTaskrun|ioRingSetupTaskrunFlag|ioRingSetupNoSQArray, 16)
	if err != nil {
		return fmt.Errorf("open DEFER_TASKRUN ring: %w", err)
	}
	defer r.Close()

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])

	if err := queueDeferredPoll(r, p[0], p[1]); err != nil {
		return err
	}

	fmt.Println("READY:defer-taskrun")
	if err := waitContinueLine(); err != nil {
		return err
	}
	if err := drainDeferredPoll(r); err != nil {
		return err
	}
	_, err = fmt.Println("VERIFIED:defer-taskrun")
	return err
}

// queueDeferredPoll arms a POLL_ADD on readFD and makes it ready by writing
// to writeFD without GETEVENTS, so its completion waits as deferred task work
// and IORING_SQ_TASKRUN is set.
func queueDeferredPoll(r *probeRing, readFD, writeFD int) error {
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(readFD),
		OpFlags:  pollIn,
		UserData: 301,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit POLL_ADD = (%d, %w)", n, errno)
	}
	if _, err := unix.Write(writeFD, []byte("W")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	if r.sqFlags()&ioRingSQTaskrun == 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN not set before checkpoint (flags=%#x)", r.sqFlags())
	}
	if r.cqTail() != 0 {
		return fmt.Errorf("cqTail before GETEVENTS = %d, want 0", r.cqTail())
	}
	return nil
}

// drainDeferredPoll verifies after restore that the deferred POLL_ADD of
// queueDeferredPoll still waits behind IORING_SQ_TASKRUN, then completes it
// with GETEVENTS.
func drainDeferredPoll(r *probeRing) error {
	if r.sqFlags()&ioRingSQTaskrun == 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN cleared across restore (flags=%#x)", r.sqFlags())
	}
	if _, errno := r.enter(0, 1, ioRingEnterGetEvents, nil, 0); errno != 0 {
		return fmt.Errorf("post-restore GETEVENTS errno = %w", errno)
	}
	if r.cqTail() != 1 {
		return fmt.Errorf("cqTail after GETEVENTS = %d, want 1", r.cqTail())
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 301 || cqe.Res < 0 || uint32(cqe.Res)&pollIn == 0 {
		return fmt.Errorf("deferred POLL_ADD cqe = %+v", cqe)
	}
	r.setCQHead(1)
	if r.sqFlags()&ioRingSQTaskrun != 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN still set after draining all deferred work (flags=%#x)", r.sqFlags())
	}
	return nil
}

// runCheckpointDeadSQPoll covers Required Test 5: an SQPOLL ring whose creator
// process exited before checkpoint saves, restores, stays dead (EOWNERDEAD),
// and releases cleanly on close.
func runCheckpointDeadSQPoll() error {
	// Pass a sync pipe write end down through creator to holder so PID 1 stays
	// alive until holder finishes and closes the pipe after restore.
	doneR, doneW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer doneR.Close()

	cmd := exec.Command("/proc/self/exe", "checkpoint-dead-sqpoll-creator")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{doneW}
	if err := cmd.Start(); err != nil {
		doneW.Close()
		return fmt.Errorf("start creator: %w", err)
	}
	doneW.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("creator failed: %w", err)
	}
	// Creator exited; wait for holder grandchild to finish and write OK.
	var buf [32]byte
	n, _ := doneR.Read(buf[:])
	if string(buf[:n]) != "HOLDER_OK\n" {
		return fmt.Errorf("dead-sqpoll holder result = %q, want HOLDER_OK", string(buf[:n]))
	}
	return nil
}

func runCheckpointDeadSQPollCreator() error {
	// ExtraFiles[0] is fd 3 (doneW sync pipe from parent).
	doneW := os.NewFile(3, "done-write")
	r, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 50,
	})
	if err != nil {
		doneW.Close()
		return fmt.Errorf("creator open SQPOLL: %w", err)
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 501})
	if err := waitSQPollCQTail(r, 1, 5*time.Second); err != nil {
		doneW.Close()
		r.Close()
		return fmt.Errorf("creator NOP: %w", err)
	}
	dupFD, err := unix.Dup(r.fd)
	if err != nil {
		doneW.Close()
		r.Close()
		return fmt.Errorf("dup ring fd: %w", err)
	}
	ringFile := os.NewFile(uintptr(dupFD), "dead-sqpoll-ring")

	// Start holder grandchild with ExtraFiles = [ringFile (fd 3), doneW (fd 4)],
	// then immediately exit creator so creator's ThreadGroup dies.
	holder := exec.Command("/proc/self/exe", "checkpoint-dead-sqpoll-holder")
	holder.Stdin = os.Stdin
	holder.Stdout = os.Stdout
	holder.Stderr = os.Stderr
	holder.ExtraFiles = []*os.File{ringFile, doneW}
	if err := holder.Start(); err != nil {
		ringFile.Close()
		doneW.Close()
		r.Close()
		return fmt.Errorf("start holder: %w", err)
	}
	ringFile.Close()
	doneW.Close()
	r.Close()
	return nil
}

func runCheckpointDeadSQPollHolder() (retErr error) {
	const ringFD = 3
	doneW := os.NewFile(4, "done-write")
	defer func() { retErr = errors.Join(retErr, doneW.Close()) }()
	// Wait until creator exit has transitioned the SQPOLL ring to EOWNERDEAD.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0)
		if errno == unix.EOWNERDEAD {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pre-checkpoint SQPOLL never entered EOWNERDEAD (last errno=%w)", errno)
		}
		time.Sleep(5 * time.Millisecond)
	}

	fmt.Println("READY:dead-sqpoll")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// After restore, ring must stay dead and return EOWNERDEAD.
	if _, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EOWNERDEAD {
		return fmt.Errorf("post-restore dead SQPOLL errno = %w, want EOWNERDEAD", errno)
	}
	if err := unix.Close(ringFD); err != nil {
		return fmt.Errorf("close dead SQPOLL fd: %w", err)
	}
	fmt.Println("VERIFIED:dead-sqpoll")
	_, _ = doneW.WriteString("HOLDER_OK\n")
	return nil
}

// runCheckpointTwoRings covers C-6 in real restore: two open rings survive
// restore under MaxRings=1, new ring creation returns ENOMEM until both close,
// and counters drop cleanly to 0 without underflow.
func runCheckpointTwoRings() error {
	r1, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return fmt.Errorf("open r1: %w", err)
	}
	r2, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		r1.Close()
		return fmt.Errorf("open r2: %w", err)
	}
	defer func() {
		if r1 != nil {
			r1.Close()
		}
		if r2 != nil {
			r2.Close()
		}
	}()

	fmt.Println("READY:two-rings")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// Both saved rings remain usable under tighter MaxRings=1.
	for i, r := range []*probeRing{r1, r2} {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(700 + i)})
		if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("saved ring %d enter = (%d, %w)", i, n, errno)
		}
		r.setCQHead(1)
	}

	// 3rd ring must fail with ENOMEM (2 >= 1).
	var p ioUringParams
	if fd, errno := rawSetup(4, &p); errno != unix.ENOMEM {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("3rd ring under MaxRings=1 errno = %w, want ENOMEM", errno)
	}

	// Closing r1 leaves 1 ring (still at cap 1): still ENOMEM.
	r1.Close()
	r1 = nil
	if fd, errno := rawSetup(4, &p); errno != unix.ENOMEM {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("ring at cap 1 errno = %w, want ENOMEM", errno)
	}

	// Closing r2 drops usage to 0 without underflow; new ring succeeds.
	r2.Close()
	r2 = nil
	r3, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return fmt.Errorf("open ring after dropping below cap: %w", err)
	}
	r3.Close()
	_, err = fmt.Println("VERIFIED:two-rings")
	return err
}

// runCheckpointSQPollFresh covers Required Test 4: armed requests + live SQPOLL
// ring restored into a fresh host process with immediate guest activity and a
// task-bound SQPOLL operation.
func runCheckpointSQPollFresh() error {
	st, err := setupSQPollFresh()
	defer st.close()
	if err != nil {
		return err
	}

	fmt.Println("READY:sqpoll-fresh")
	if err := waitContinueLine(); err != nil {
		return err
	}

	if err := st.verifySQPollAfterRestore(); err != nil {
		return err
	}
	if err := st.verifyArmedAfterRestore(); err != nil {
		return err
	}
	_, err = fmt.Println("VERIFIED:sqpoll-fresh")
	return err
}

// sqPollFreshState holds the rings, pipes, and buffers that
// runCheckpointSQPollFresh keeps across the checkpoint.
type sqPollFreshState struct {
	rSQ    *probeRing
	rArm   *probeRing
	pArm   [2]int
	pSQ    [2]int
	armBuf []byte
	ts     kernelTimespec
	closer []func()
}

// close releases everything that setupSQPollFresh opened, in reverse order.
func (st *sqPollFreshState) close() {
	for _, closeFn := range slices.Backward(st.closer) {
		closeFn()
	}
}

// closePipe registers both ends of p for release by close.
func (st *sqPollFreshState) closePipe(p [2]int) {
	st.closer = append(st.closer, func() { _ = unix.Close(p[0]) }, func() { _ = unix.Close(p[1]) })
}

// setupSQPollFresh exercises an SQPOLL ring once, then arms a pipe READ and a
// TIMEOUT on a second ring. The caller must call close on the result.
func setupSQPollFresh() (*sqPollFreshState, error) {
	st := &sqPollFreshState{armBuf: make([]byte, 16)}
	rSQ, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 50,
	})
	if err != nil {
		return st, fmt.Errorf("open SQPOLL ring: %w", err)
	}
	st.rSQ = rSQ
	st.closer = append(st.closer, rSQ.Close)

	// Exercise SQPOLL once before checkpoint.
	rSQ.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 401})
	if err := waitSQPollCQTail(rSQ, 1, 3*time.Second); err != nil {
		return st, fmt.Errorf("pre-checkpoint SQPOLL NOP: %w", err)
	}
	if cqe := rSQ.readCQE(0); cqe.UserData != 401 || cqe.Res != 0 {
		return st, fmt.Errorf("pre-checkpoint SQPOLL cqe = %+v", cqe)
	}
	rSQ.setCQHead(1)

	// Arm a pipe READ and a TIMEOUT on a second ring.
	rArm, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return st, fmt.Errorf("open armed ring: %w", err)
	}
	st.rArm = rArm
	st.closer = append(st.closer, rArm.Close)
	if err := unix.Pipe2(st.pArm[:], unix.O_CLOEXEC); err != nil {
		return st, fmt.Errorf("pipe2 pArm: %w", err)
	}
	st.closePipe(st.pArm)
	if err := unix.Pipe2(st.pSQ[:], unix.O_CLOEXEC); err != nil {
		return st, fmt.Errorf("pipe2 pSQ: %w", err)
	}
	st.closePipe(st.pSQ)

	st.ts = kernelTimespec{Sec: 0, Nsec: 250_000_000}
	rArm.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(st.pArm[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&st.armBuf[0]))),
		Len:      uint32(len(st.armBuf)),
		UserData: 410,
	})
	rArm.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(&st.ts))),
		Len:      1,
		UserData: 411,
	})
	if n, errno := rArm.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return st, fmt.Errorf("arm pipe+timeout = (%d, %w)", n, errno)
	}
	return st, nil
}

// verifySQPollAfterRestore submits an SQPOLL NOP and a task-bound SQPOLL
// POLL_ADD on a ready pipe, then checks both completions.
func (st *sqPollFreshState) verifySQPollAfterRestore() error {
	rSQ := st.rSQ
	if _, err := unix.Write(st.pSQ[1], []byte("SQ")); err != nil {
		return fmt.Errorf("write pSQ: %w", err)
	}
	rSQ.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 402})
	rSQ.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(st.pSQ[0]),
		OpFlags:  pollIn,
		UserData: 403,
	})
	if rSQ.sqFlags()&ioRingSQNeedWakeup != 0 {
		_, _ = rSQ.enter(0, 0, ioRingEnterSQWakeup, nil, 0)
	}
	if err := waitSQPollCQTail(rSQ, 3, 5*time.Second); err != nil {
		return fmt.Errorf("post-restore SQPOLL completions: %w", err)
	}
	gotSQ := make(map[uint64]ioUringCQE)
	for seq := uint32(1); seq < 3; seq++ {
		c := rSQ.readCQE(seq)
		gotSQ[c.UserData] = c
	}
	rSQ.setCQHead(3)
	if c := gotSQ[402]; c.Res != 0 {
		return fmt.Errorf("post-restore SQPOLL NOP cqe = %+v", c)
	}
	if c := gotSQ[403]; c.Res < 0 || uint32(c.Res)&pollIn == 0 {
		return fmt.Errorf("post-restore SQPOLL task-bound POLL_ADD cqe = %+v", c)
	}
	return nil
}

// verifyArmedAfterRestore triggers the armed pipe READ and waits for both the
// READ and the TIMEOUT completions.
func (st *sqPollFreshState) verifyArmedAfterRestore() error {
	rArm := st.rArm
	if _, err := unix.Write(st.pArm[1], []byte("OK")); err != nil {
		return fmt.Errorf("write pArm: %w", err)
	}
	if errno := waitCQETimeout(rArm, 2, 5*time.Second); errno != 0 {
		return fmt.Errorf("rArm wait for 2 CQEs: %w", errno)
	}
	gotArm := make(map[uint64]ioUringCQE)
	for seq := range uint32(2) {
		c := rArm.readCQE(seq)
		gotArm[c.UserData] = c
	}
	rArm.setCQHead(2)
	if c := gotArm[410]; c.Res != 2 || string(st.armBuf[:2]) != "OK" {
		return fmt.Errorf("armed pipe READ cqe=%+v buf=%q", c, string(st.armBuf[:2]))
	}
	if c := gotArm[411]; c.Res != -int32(unix.ETIME) {
		return fmt.Errorf("armed TIMEOUT cqe = %+v, want -ETIME", c)
	}
	return nil
}

// runPauseLinkedWrite submits a 1 s TIMEOUT hard-linked to a WRITE of
// "FIRED\n" to stdout and prints READY:pause-write. The host pauses the
// sandbox before the timeout expires. While the sandbox stays paused,
// io_uring must not run the timer or the write.
func runPauseLinkedWrite() error {
	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	ts := kernelTimespec{Sec: 1}
	msg := []byte("FIRED\n")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		Flags:    ioSQEIOHardlink,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 1,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       1,
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		Off:      ^uint64(0),
		UserData: 2,
	})
	if n, errno := r.enter(2, 0, 0, nil, 0); errno != 0 || n != 2 {
		return fmt.Errorf("submit timeout+write = (%d, %w)", n, errno)
	}
	fmt.Println("READY:pause-write")
	for {
		_, errno := r.enter(0, 2, ioRingEnterGetEvents, nil, 0)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return fmt.Errorf("wait for timeout+write: %w", errno)
		}
		break
	}
	cqes, err := readCQEsWithTimeout(r, 2, 10*time.Second)
	if err != nil {
		return err
	}
	if cqes[0].UserData != 1 || cqes[0].Res != -int32(unix.ETIME) {
		return fmt.Errorf("timeout cqe = %+v, want -ETIME", cqes[0])
	}
	if cqes[1].UserData != 2 || cqes[1].Res != int32(len(msg)) {
		return fmt.Errorf("write cqe = %+v, want %d", cqes[1], len(msg))
	}
	return nil
}

func runCheckpointSleepChild() error {
	var buf [16]byte
	_, _ = os.Stdin.Read(buf[:])
	return nil
}

// runCheckpointArmed exercises armed socket RECV (with MSG_WAITALL +
// BUFFER_SELECT partial progress for C-5), pipe READ, POLL_ADD, multishot
// ACCEPT, WAITID, monotonic TIMEOUT, FUTEX_WAIT, FUTEX_WAITV (changed word
// reports exact index 1 per M-3), linked chain, fixed file/buffer, registered
// ring fd, and io_uring_enter(GETEVENTS) restart block across checkpoint/restore.
func runCheckpointArmed() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, err := openRing(64, ioRingSetupNoSQArray, 128)
	if err != nil {
		return fmt.Errorf("open main ring: %w", err)
	}
	defer r.Close()

	// Secondary ring for io_uring_enter(GETEVENTS) waitRestartBlock test.
	rWait, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return fmt.Errorf("open wait ring: %w", err)
	}
	defer rWait.Close()

	// Register r's fd in per-task registered ring table (slot 0).
	regFD := ioUringRsrcUpdate{Offset: 0xffffffff, Data: uint64(r.fd)}
	if n, errno := r.register(ioRingRegisterRingFDs, unsafe.Pointer(&regFD), 1); errno != 0 || n != 1 {
		return fmt.Errorf("REGISTER_RING_FDS = (%d, %v)", n, errno)
	}
	ringSlot := int(regFD.Offset)

	// 1. Socketpair for MSG_WAITALL + BUFFER_SELECT partial progress (C-5).
	sv, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(sv[0])
	defer unix.Close(sv[1])

	const bgid uint16 = 7
	pbufRingMem, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("mmap pbuf ring: %w", err)
	}
	defer unix.Munmap(pbufRingMem)
	pbufData := make([]byte, 64)
	pbufReg := ioUringBufReg{
		RingAddr:    uint64(uintptr(unsafe.Pointer(&pbufRingMem[0]))),
		RingEntries: 4,
		Bgid:        bgid,
	}
	if _, errno := r.register(ioRingRegisterPbufRing, unsafe.Pointer(&pbufReg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_PBUF_RING: %v", errno)
	}
	// Populate one buffer (bid=5, len=32) at index 0 and publish tail=1.
	entry := (*ioUringBuf)(unsafe.Pointer(&pbufRingMem[0]))
	entry.Addr = uint64(uintptr(unsafe.Pointer(&pbufData[0])))
	entry.Len = 32
	entry.Bid = 5
	tailPtr := (*uint16)(unsafe.Pointer(&pbufRingMem[14]))
	*tailPtr = 1

	// Write 4 of 8 bytes before checkpoint so MSG_WAITALL commits buffer 5
	// with partial progress 4 and parks awaiting the remaining 4 bytes.
	if _, err := unix.Write(sv[1], []byte("PART")); err != nil {
		return fmt.Errorf("write first half: %w", err)
	}

	// 2. Pipes for READ, POLL_ADD, and linked chain.
	var pRead, pPoll, pLink, pFixed [2]int
	for _, p := range []*[2]int{&pRead, &pPoll, &pLink, &pFixed} {
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		defer unix.Close(p[0])
		defer unix.Close(p[1])
	}

	// Fixed file (slot 0 = pFixed[0]) and fixed buffer (slot 0 = fixedBuf).
	fixedFiles := []int32{int32(pFixed[0])}
	fReg := ioUringRsrcRegister{
		Nr:   1,
		Data: uint64(uintptr(unsafe.Pointer(&fixedFiles[0]))),
	}
	if _, errno := r.register(ioRingRegisterFiles2, unsafe.Pointer(&fReg), uint32(unsafe.Sizeof(fReg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2: %v", errno)
	}
	fixedBuf := make([]byte, 16)
	iov := unix.Iovec{Base: &fixedBuf[0], Len: uint64(len(fixedBuf))}
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov), 1); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %v", errno)
	}

	// 3. Unix listener for multishot ACCEPT.
	sockPath := fmt.Sprintf("/tmp/iouring-ckpt-acc-%d.sock", os.Getpid())
	_ = os.Remove(sockPath)
	defer os.Remove(sockPath)
	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("listener socket: %w", err)
	}
	defer unix.Close(lfd)
	if err := unix.Bind(lfd, &unix.SockaddrUnix{Name: sockPath}); err != nil {
		return fmt.Errorf("bind listener: %w", err)
	}
	if err := unix.Listen(lfd, 8); err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	// 4. Child process for WAITID.
	childCmd := exec.Command("/proc/self/exe", "checkpoint-sleep-child")
	childIn, err := childCmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("child stdin pipe: %w", err)
	}
	if err := childCmd.Start(); err != nil {
		return fmt.Errorf("start sleep child: %w", err)
	}
	childPID := childCmd.Process.Pid
	defer func() {
		_ = childIn.Close()
		_ = childCmd.Process.Kill()
	}()
	var siginfo [128]byte

	// 5. Futex words for FUTEX_WAIT and FUTEX_WAITV.
	var fWord1, fWord2, fWord3 uint32 = 7, 11, 22
	waitvEntries := [2]probeFutexWaitv{
		{Val: 11, Uaddr: uint64(uintptr(unsafe.Pointer(&fWord2))), Flags: futex2SizeU32 | futex2Private},
		{Val: 22, Uaddr: uint64(uintptr(unsafe.Pointer(&fWord3))), Flags: futex2SizeU32 | futex2Private},
	}

	// 6. Monotonic TIMEOUT (400 ms).
	ts := kernelTimespec{Sec: 0, Nsec: 400_000_000}

	readBuf := make([]byte, 16)
	linkBuf := make([]byte, 16)

	const (
		udRecv       uint64 = 101
		udPipeRead   uint64 = 102
		udPollAdd    uint64 = 103
		udAccept     uint64 = 104
		udWaitid     uint64 = 105
		udTimeout    uint64 = 106
		udFutexWait  uint64 = 107
		udFutexWaitv uint64 = 108
		udLinkHead   uint64 = 109
		udLinkTail   uint64 = 110
		udFixedRead  uint64 = 111
	)

	// Submit all armed requests before checkpoint.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRecv,
		Flags:    ioSQEBufferSelect,
		FD:       int32(sv[0]),
		Len:      8,
		OpFlags:  unix.MSG_WAITALL,
		BufIndex: bgid,
		UserData: udRecv,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(pRead[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&readBuf[0]))),
		Len:      uint32(len(readBuf)),
		UserData: udPipeRead,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPollAdd,
		FD:       int32(pPoll[0]),
		OpFlags:  pollIn,
		UserData: udPollAdd,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpAccept,
		FD:       int32(lfd),
		IOPrio:   ioRingAcceptMultishot,
		UserData: udAccept,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWaitid,
		FD:       int32(childPID),
		Len:      probePPid,
		Off:      uint64(uintptr(unsafe.Pointer(&siginfo[0]))),
		SpliceFD: probeWExited,
		UserData: udWaitid,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: udTimeout,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&fWord1))),
		Off:      7,
		Addr3:    futexBitsetMatchAny,
		UserData: udFutexWait,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWaitv,
		Addr:     uint64(uintptr(unsafe.Pointer(&waitvEntries[0]))),
		Len:      2,
		UserData: udFutexWaitv,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEIOLink,
		FD:       int32(pLink[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&linkBuf[0]))),
		Len:      4,
		UserData: udLinkHead,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpNOP,
		UserData: udLinkTail,
	})

	if n, errno := rawEnter(ringSlot, 10, 0, ioRingEnterRegisteredRing, nil, 0); errno != 0 || n != 10 {
		return fmt.Errorf("submit armed batch via registered ring fd = (%d, %v)", n, errno)
	}

	// Start a goroutine parked in io_uring_enter(GETEVENTS) on rWait so
	// waitRestartBlock is saved and restarted across checkpoint/restore.
	waitDone := make(chan error, 1)
	go func() {
		// Linux io_cqring_wait returns EINTR on a pending signal, such as
		// SIGCHLD from the WAITID child or Go's SIGURG. Retry, as
		// waitCQETimeout does.
		var errno syscall.Errno
		for {
			_, errno = rWait.enter(0, 1, ioRingEnterGetEvents, nil, 0)
			if errno != syscall.EINTR {
				break
			}
		}
		if errno != 0 {
			waitDone <- fmt.Errorf("rWait enter errno = %v", errno)
			return
		}
		if rWait.cqTail() < 1 {
			waitDone <- fmt.Errorf("rWait cqTail = %d, want >= 1", rWait.cqTail())
			return
		}
		cqe := rWait.readCQE(0)
		if cqe.UserData != 999 || cqe.Res != 0 {
			waitDone <- fmt.Errorf("rWait cqe = %+v, want {999 0 0}", cqe)
			return
		}
		waitDone <- nil
	}()
	time.Sleep(30 * time.Millisecond)

	fmt.Println("READY:armed")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// Trigger every armed request after resume/restore.
	if _, err := unix.Write(sv[1], []byte("DONE")); err != nil {
		return fmt.Errorf("write second half: %w", err)
	}
	if _, err := unix.Write(pRead[1], []byte("PIPE")); err != nil {
		return fmt.Errorf("write pRead: %w", err)
	}
	if _, err := unix.Write(pPoll[1], []byte("P")); err != nil {
		return fmt.Errorf("write pPoll: %w", err)
	}
	if _, err := unix.Write(pLink[1], []byte("LINK")); err != nil {
		return fmt.Errorf("write pLink: %w", err)
	}
	cfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("client socket: %w", err)
	}
	defer unix.Close(cfd)
	if err := unix.Connect(cfd, &unix.SockaddrUnix{Name: sockPath}); err != nil {
		return fmt.Errorf("connect listener: %w", err)
	}
	_ = childIn.Close()

	// Wake FUTEX_WAIT on fWord1 and change+wake FUTEX_WAITV entry 1 (fWord3).
	atomic.StoreUint32(&fWord1, 8)
	_, _, _ = syscall.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&fWord1)), futexWakePrivate, 1, 0, 0, 0)
	atomic.StoreUint32(&fWord3, 99)
	_, _, _ = syscall.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&fWord3)), futexWakePrivate, 1, 0, 0, 0)

	// Wake rWait's GETEVENTS goroutine via a NOP.
	rWait.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 999})
	if n, errno := rWait.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("rWait submit NOP = (%d, %v)", n, errno)
	}

	// Also exercise fixed file + fixed buffer + registered ring fd post-restore.
	if _, err := unix.Write(pFixed[1], []byte("FIXBUF")); err != nil {
		return fmt.Errorf("write pFixed: %w", err)
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadFixed,
		Flags:    ioSQEFixedFile,
		FD:       0,
		Addr:     uint64(uintptr(unsafe.Pointer(&fixedBuf[0]))),
		Len:      6,
		BufIndex: 0,
		UserData: udFixedRead,
	})
	if n, errno := rawEnter(ringSlot, 1, 0, ioRingEnterRegisteredRing, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("post-restore READ_FIXED submit = (%d, %v)", n, errno)
	}

	// Collect all 11 expected CQEs.
	got := make(map[uint64]ioUringCQE)
	deadline := time.Now().Add(10 * time.Second)
	for len(got) < 11 {
		head := r.cqHead()
		tail := r.cqTail()
		if head == tail {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out collecting CQEs: got %d/11 (%v)", len(got), got)
			}
			extTS := kernelTimespec{Sec: 0, Nsec: 50_000_000}
			arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&extTS)))}
			_, _ = rawEnter(ringSlot, 0, 1, ioRingEnterGetEvents|ioRingEnterExtArg|ioRingEnterRegisteredRing, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
			continue
		}
		for head != tail {
			c := r.readCQE(head)
			head++
			r.setCQHead(head)
			got[c.UserData] = c
		}
	}

	// Verify every CQE.
	if c := got[udRecv]; c.Res != 8 || c.Flags&ioRingCQEFBuffer == 0 || (c.Flags>>ioRingCQEBufferShift) != 5 {
		return fmt.Errorf("RECV(MSG_WAITALL+BUFFER_SELECT) cqe = %+v, want Res=8 bid=5", c)
	}
	if string(pbufData[:8]) != "PARTDONE" {
		return fmt.Errorf("RECV pbufData = %q, want PARTDONE", string(pbufData[:8]))
	}
	if c := got[udPipeRead]; c.Res != 4 || string(readBuf[:4]) != "PIPE" {
		return fmt.Errorf("pipe READ cqe=%+v buf=%q", c, string(readBuf[:4]))
	}
	if c := got[udPollAdd]; c.Res < 0 || uint32(c.Res)&pollIn == 0 {
		return fmt.Errorf("POLL_ADD cqe = %+v, want POLLIN", c)
	}
	if c := got[udAccept]; c.Res < 0 || c.Flags&ioRingCQEFMore == 0 {
		return fmt.Errorf("multishot ACCEPT cqe = %+v, want fd>=0 with MORE", c)
	} else {
		_ = unix.Close(int(c.Res))
	}
	if c := got[udWaitid]; c.Res != 0 {
		return fmt.Errorf("WAITID cqe = %+v, want Res=0", c)
	}
	if siPID := int(binary.LittleEndian.Uint32(siginfo[16:20])); siPID != childPID {
		return fmt.Errorf("WAITID siginfo si_pid = %d, want %d", siPID, childPID)
	}
	if c := got[udTimeout]; c.Res != -int32(unix.ETIME) {
		return fmt.Errorf("TIMEOUT cqe = %+v, want -ETIME", c)
	}
	if c := got[udFutexWait]; c.Res != 0 {
		return fmt.Errorf("FUTEX_WAIT cqe = %+v, want Res=0", c)
	}
	if c := got[udFutexWaitv]; c.Res != 1 {
		return fmt.Errorf("FUTEX_WAITV cqe = %+v, want Res=1 (exact changed index)", c)
	}
	if c := got[udLinkHead]; c.Res != 4 || string(linkBuf[:4]) != "LINK" {
		return fmt.Errorf("linked READ cqe=%+v buf=%q", c, string(linkBuf[:4]))
	}
	if c := got[udLinkTail]; c.Res != 0 {
		return fmt.Errorf("linked NOP cqe = %+v, want Res=0", c)
	}
	if c := got[udFixedRead]; c.Res != 6 || string(fixedBuf[:6]) != "FIXBUF" {
		return fmt.Errorf("READ_FIXED cqe=%+v buf=%q", c, string(fixedBuf[:6]))
	}

	select {
	case wErr := <-waitDone:
		if wErr != nil {
			return fmt.Errorf("waitRestartBlock goroutine: %w", wErr)
		}
	case <-time.After(5 * time.Second):
		return fmt.Errorf("waitRestartBlock goroutine timed out")
	}

	fmt.Println("VERIFIED:armed")
	return nil
}

// runCheckpointFIFOWorker covers Required Test 6 and C-1: a restart-safe
// ClassWorker blocked in OPENAT on a FIFO is interrupted and requeued on
// checkpoint, saved, and resumes cleanly after restore alongside armed timer,
// futex, and pipe requests.
func runCheckpointFIFOWorker() error {
	fifoPath := fmt.Sprintf("/tmp/iouring-ckpt-fifo-%d", os.Getpid())
	_ = os.Remove(fifoPath)
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}
	defer os.Remove(fifoPath)

	r, err := openRing(16, ioRingSetupNoSQArray, 32)
	if err != nil {
		return fmt.Errorf("open ring: %w", err)
	}
	defer r.Close()

	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])

	fifoBytes := append([]byte(fifoPath), 0)
	pipeBuf := make([]byte, 8)
	ts := kernelTimespec{Sec: 0, Nsec: 300_000_000}
	var fWord uint32 = 55

	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       -100, // AT_FDCWD
		Addr:     uint64(uintptr(unsafe.Pointer(&fifoBytes[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 601,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTimeout,
		Addr:     uint64(uintptr(unsafe.Pointer(&ts))),
		Len:      1,
		UserData: 602,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFutexWait,
		FD:       futex2SizeU32 | futex2Private,
		Addr:     uint64(uintptr(unsafe.Pointer(&fWord))),
		Off:      55,
		Addr3:    futexBitsetMatchAny,
		UserData: 603,
	})
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(p[0]),
		Addr:     uint64(uintptr(unsafe.Pointer(&pipeBuf[0]))),
		Len:      uint32(len(pipeBuf)),
		UserData: 604,
	})
	if n, errno := r.enter(4, 0, 0, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("submit fifo+timer+futex+pipe = (%d, %v)", n, errno)
	}
	// Let the OPENAT worker block on the FIFO before signaling readiness.
	time.Sleep(40 * time.Millisecond)

	fmt.Println("READY:fifo-worker")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// Open FIFO write end, write pipe, wake futex.
	wfd, err := unix.Open(fifoPath, unix.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open fifo O_WRONLY: %w", err)
	}
	defer unix.Close(wfd)
	if _, err := unix.Write(p[1], []byte("GO")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	atomic.StoreUint32(&fWord, 56)
	_, _, _ = syscall.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&fWord)), futexWakePrivate, 1, 0, 0, 0)

	got := make(map[uint64]ioUringCQE)
	deadline := time.Now().Add(10 * time.Second)
	for len(got) < 4 {
		head := r.cqHead()
		tail := r.cqTail()
		if head == tail {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out collecting fifo-worker CQEs: got %d/4 (%v)", len(got), got)
			}
			extTS := kernelTimespec{Sec: 0, Nsec: 50_000_000}
			arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&extTS)))}
			_, _ = r.enter(0, 1, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
			continue
		}
		for head != tail {
			c := r.readCQE(head)
			head++
			r.setCQHead(head)
			got[c.UserData] = c
		}
	}

	if c := got[601]; c.Res < 0 {
		return fmt.Errorf("FIFO OPENAT cqe = %+v, want fd >= 0", c)
	} else {
		_ = unix.Close(int(c.Res))
	}
	if c := got[602]; c.Res != -int32(unix.ETIME) {
		return fmt.Errorf("TIMEOUT cqe = %+v, want -ETIME", c)
	}
	if c := got[603]; c.Res != 0 {
		return fmt.Errorf("FUTEX_WAIT cqe = %+v, want 0", c)
	}
	if c := got[604]; c.Res != 2 || string(pipeBuf[:2]) != "GO" {
		return fmt.Errorf("pipe READ cqe=%+v buf=%q", c, string(pipeBuf[:2]))
	}
	fmt.Println("VERIFIED:fifo-worker")
	return nil
}

// runCheckpointFIFOCreateWorker covers the checkpoint veto fix: an OPENAT with
// O_WRONLY|O_CREAT|O_TRUNC blocks on an existing FIFO without a reader. It must
// not veto checkpoint, and it must truncate no other file. READY proves only
// the submission. A worker inside the FIFO wait at a save completes with EINTR
// before it. A worker that had not started is requeued, and after restore it
// waits for a reader. The probe therefore opens a reader after restore and
// accepts one CQE that is either EINTR or a descriptor.
//
// The guest cannot observe that the worker entered the FIFO wait: every reader
// open releases the wait. The rename and name reuse case, which requires EINTR,
// lives in pkg/gvx TestIOUringCheckpointFIFOCreateOpenCompletesEINTR, which
// waits on InterruptibleWorkers.
func runCheckpointFIFOCreateWorker() error {
	fifoPath := fmt.Sprintf("/tmp/iouring-ckpt-fifo-create-%d", os.Getpid())
	keepPath := fifoPath + ".keep"
	const keep = "keep"
	_ = os.Remove(fifoPath)
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		return fmt.Errorf("mkfifo: %w", err)
	}
	defer os.Remove(fifoPath)
	if err := os.WriteFile(keepPath, []byte(keep), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", keepPath, err)
	}
	defer os.Remove(keepPath)

	r, err := openRing(8, ioRingSetupNoSQArray, 16)
	if err != nil {
		return fmt.Errorf("open ring: %w", err)
	}
	defer r.Close()

	fifoBytes := append([]byte(fifoPath), 0)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       -100, // AT_FDCWD
		Addr:     uint64(uintptr(unsafe.Pointer(&fifoBytes[0]))),
		Len:      0o644,
		OpFlags:  unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC,
		UserData: 701,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit fifo create open = (%d, %v)", n, errno)
	}

	fmt.Println("READY:fifo-create-worker")
	if err := waitContinueLine(); err != nil {
		return err
	}

	// A reader releases an open that still waits after restore.
	rfd, err := unix.Open(fifoPath, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open fifo O_RDONLY: %w", err)
	}
	defer unix.Close(rfd)

	var got []ioUringCQE
	deadline := time.Now().Add(10 * time.Second)
	for len(got) == 0 {
		head, tail := r.cqHead(), r.cqTail()
		if head == tail {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for the FIFO create open CQE")
			}
			extTS := kernelTimespec{Sec: 0, Nsec: 50_000_000}
			arg := ioUringGeteventsArg{Ts: uint64(uintptr(unsafe.Pointer(&extTS)))}
			_, _ = r.enter(0, 1, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
			continue
		}
		for head != tail {
			got = append(got, r.readCQE(head))
			head++
			r.setCQHead(head)
		}
	}
	if len(got) != 1 || got[0].UserData != 701 {
		return fmt.Errorf("FIFO create open CQEs = %+v, want one CQE ud=701", got)
	}
	switch res := got[0].Res; {
	case res == -int32(unix.EINTR):
		// Quiesce interrupted the FIFO wait before a save.
	case res >= 0:
		// The worker was requeued and the reader released it.
		if err := unix.Close(int(res)); err != nil {
			return fmt.Errorf("close opened fifo fd %d: %w", res, err)
		}
	default:
		return fmt.Errorf("FIFO create open res = %d, want -EINTR or a descriptor", res)
	}

	raw, err := os.ReadFile(keepPath)
	if err != nil || string(raw) != keep {
		return fmt.Errorf("%s = (%q, %v), want %q (no other file truncated)", keepPath, raw, err, keep)
	}
	var st unix.Stat_t
	if err := unix.Lstat(fifoPath, &st); err != nil {
		return fmt.Errorf("lstat fifo: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return fmt.Errorf("fifo mode = %#o, want S_IFIFO", st.Mode)
	}
	// No writer is left: the reader sees end of file rather than EAGAIN.
	if n, err := unix.Read(rfd, make([]byte, 4)); n != 0 || err != nil {
		return fmt.Errorf("read fifo = (%d, %v), want end of file (no writer left)", n, err)
	}

	// A duplicate completion would arrive in the same window.
	time.Sleep(100 * time.Millisecond)
	if head, tail := r.cqHead(), r.cqTail(); head != tail {
		return fmt.Errorf("extra CQE after the FIFO create open: %+v", r.readCQE(head))
	}
	fmt.Println("VERIFIED:fifo-create-worker")
	return nil
}
