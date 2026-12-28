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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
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

	var p, other [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	if err := unix.Pipe2(other[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(other[0])
	defer unix.Close(other[1])

	if err := queueDeferredPoll(r, p, other); err != nil {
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

// queueDeferredPoll queues the task work of two requests on two pipes without
// GETEVENTS, so IORING_SQ_TASKRUN is set. The multishot poll 300 finds data
// when it arms, and a read then consumes that data. The poll 301 gets its event
// from a write after it arms.
func queueDeferredPoll(r *probeRing, p, other [2]int) error {
	if _, err := unix.Write(p[1], []byte("V")); err != nil {
		return fmt.Errorf("write pipe: %w", err)
	}
	r.pushSQE(pollOp(p[0], pollIn, pollAddMulti, 300))
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit multishot POLL_ADD = (%d, %w)", n, errno)
	}
	if err := expectRead("pipe", p[0], "V"); err != nil {
		return err
	}
	r.pushSQE(pollOp(other[0], pollIn, 0, 301))
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit POLL_ADD = (%d, %w)", n, errno)
	}
	if _, err := unix.Write(other[1], []byte("W")); err != nil {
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

// drainDeferredPoll verifies after restore that the task work of
// queueDeferredPoll still waits behind IORING_SQ_TASKRUN, then runs it with
// GETEVENTS. The CQE of the multishot poll reports the consumed event.
func drainDeferredPoll(r *probeRing) error {
	if r.sqFlags()&ioRingSQTaskrun == 0 {
		return fmt.Errorf("IORING_SQ_TASKRUN cleared across restore (flags=%#x)", r.sqFlags())
	}
	if _, errno := r.enter(0, 2, ioRingEnterGetEvents, nil, 0); errno != 0 {
		return fmt.Errorf("post-restore GETEVENTS errno = %w", errno)
	}
	if r.cqTail() != 2 {
		return fmt.Errorf("cqTail after GETEVENTS = %d, want 2", r.cqTail())
	}
	for i, want := range []ioUringCQE{
		{UserData: 300, Res: pollIn, Flags: ioRingCQEFMore},
		{UserData: 301, Res: pollIn},
	} {
		if cqe := r.readCQE(uint32(i)); cqe != want {
			return fmt.Errorf("deferred POLL_ADD cqe[%d] = %+v, want %+v", i, cqe, want)
		}
	}
	r.setCQHead(2)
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
		return fmt.Errorf("submit fifo create open = (%d, %w)", n, errno)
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

	if err := awaitFIFOCreateOpen(r, 701); err != nil {
		return err
	}
	if err := expectContent(keepPath, keep); err != nil {
		return fmt.Errorf("another file changed: %w", err)
	}
	if err := expectFIFOWithoutWriter(fifoPath, rfd); err != nil {
		return err
	}

	// A duplicate completion would arrive in the same window.
	time.Sleep(100 * time.Millisecond)
	if head, tail := r.cqHead(), r.cqTail(); head != tail {
		return fmt.Errorf("extra CQE after the FIFO create open: %+v", r.readCQE(head))
	}
	_, err = fmt.Println("VERIFIED:fifo-create-worker")
	return err
}

// awaitFIFOCreateOpen waits for one CQE with userData. It accepts EINTR, which
// means that quiesce interrupted the FIFO wait before a save, or a descriptor,
// which means that the worker was requeued and the reader released it.
func awaitFIFOCreateOpen(r *probeRing, userData uint64) error {
	cqes, err := readCQEsWithTimeout(r, 1, 10*time.Second)
	if err != nil {
		return fmt.Errorf("wait for the FIFO create open: %w", err)
	}
	if len(cqes) != 1 || cqes[0].UserData != userData {
		return fmt.Errorf("FIFO create open CQEs = %+v, want one CQE ud=%d", cqes, userData)
	}
	res := cqes[0].Res
	if res == -int32(unix.EINTR) {
		return nil
	}
	if res < 0 {
		return fmt.Errorf("FIFO create open res = %d, want -EINTR or a descriptor", res)
	}
	if err := unix.Close(int(res)); err != nil {
		return fmt.Errorf("close opened fifo fd %d: %w", res, err)
	}
	return nil
}

// expectFIFOWithoutWriter verifies that path is still a FIFO and that its
// nonblocking reader rfd sees end of file rather than EAGAIN.
func expectFIFOWithoutWriter(path string, rfd int) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fmt.Errorf("lstat fifo: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return fmt.Errorf("fifo mode = %#o, want S_IFIFO", st.Mode)
	}
	n, err := unix.Read(rfd, make([]byte, 4))
	if err != nil {
		return fmt.Errorf("read fifo, want end of file: %w", err)
	}
	if n != 0 {
		return fmt.Errorf("read fifo = %d bytes, want end of file", n)
	}
	return nil
}
