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
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"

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

func init() {
	registerSubtest("sqpoll", "submit-without-enter", testSQPollSubmitWithoutEnter)
	registerSubtest("sqpoll", "need-wakeup", testSQPollNeedWakeup)
	registerSubtest("sqpoll", "sq-wait", testSQPollSQWait)
	registerSubtest("sqpoll", "nonfixed-file", testSQPollNonFixedFile)
	registerSubtest("sqpoll", "socket-op", testSQPollSocketOp)
	registerSubtest("sqpoll", "task-bound-op", testSQPollTaskBoundOp)
	registerSubtest("sqpoll", "attach-wq", testSQPollAttachWQ)
	registerSubtest("sqpoll", "sq-aff", testSQPollSQAFF)
	registerSubtest("sqpoll", "limit-eperm", testSQPollLimitEPERM)
	registerSubtest("sqpoll", "close-stops-poller", testSQPollCloseStopsPoller)
	registerSubtest("sqpoll", "exit-stops-poller", testSQPollExitStopsPoller)
	registerSubtest("sqpoll", "creator-thread-exit-transfer", testSQPollCreatorThreadExitTransfer)
	registerSubtest("sqpoll", "exec-eownerdead", testSQPollExecEOwnerDead)
	registerSubtest("sqpoll", "idle-transition-stress", testSQPollIdleTransitionStress)
	registerSubtest("sqpoll", "setup-flag-combinations", testSQPollSetupFlagCombinations)
}

// sqPollSlotWait bounds how long an SQPOLL setup retries EPERM. A closed
// SQPOLL ring returns its MaxSQPollRings slot only after its poller exits, as
// Linux io_ring_exit_work frees a ring asynchronously, so a ring that an
// earlier subtest closed can still hold its slot.
const sqPollSlotWait = 5 * time.Second

// openRingWithParams sets up and maps a ring. An SQPOLL setup retries EPERM
// for up to sqPollSlotWait while earlier rings finish teardown. A test that
// expects EPERM calls rawSetup instead.
func openRingWithParams(entries uint32, params ioUringParams) (*probeRing, syscall.Errno, error) {
	fd, errno := rawSetup(entries, &params)
	if errno == unix.EPERM && params.Flags&ioRingSetupSQPoll != 0 {
		deadline := time.Now().Add(sqPollSlotWait)
		for errno == unix.EPERM && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			fd, errno = rawSetup(entries, &params)
		}
	}
	if errno != 0 {
		return nil, errno, fmt.Errorf("io_uring_setup(%d, flags=%#x): %v", entries, params.Flags, errno)
	}

	r := &probeRing{
		fd:     fd,
		params: params,
	}

	sqSize := ringRegionSizeSQ(&params)
	cqSize := ringRegionSizeCQ(&params)
	if params.Features&ioRingFeatSingleMMap != 0 {
		r.singleMMap = true
		mapSize := max(sqSize, cqSize)
		mem, err := unix.Mmap(fd, ioRingOffSQRing, mapSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(fd)
			return nil, 0, fmt.Errorf("mmap single ring (%d bytes): %w", mapSize, err)
		}
		r.sqMem = mem
		r.cqMem = mem
	} else {
		sqMem, err := unix.Mmap(fd, ioRingOffSQRing, sqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(fd)
			return nil, 0, fmt.Errorf("mmap sq ring (%d bytes): %w", sqSize, err)
		}
		cqMem, err := unix.Mmap(fd, ioRingOffCQRing, cqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Munmap(sqMem)
			_ = unix.Close(fd)
			return nil, 0, fmt.Errorf("mmap cq ring (%d bytes): %w", cqSize, err)
		}
		r.sqMem = sqMem
		r.cqMem = cqMem
	}

	sqesSize := int(params.SQEntries) * int(unsafe.Sizeof(ioUringSQE{}))
	sqesMem, err := unix.Mmap(fd, ioRingOffSQEs, sqesSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		r.Close()
		return nil, 0, fmt.Errorf("mmap sqes (%d bytes): %w", sqesSize, err)
	}
	r.sqesMem = sqesMem
	return r, 0, nil
}

func waitCQTailSpin(r *probeRing, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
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

func testSQPollSubmitWithoutEnter() error {
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.Features&ioRingFeatSQPollNonFixed == 0 {
		return fmt.Errorf("features = %#x, missing IORING_FEAT_SQPOLL_NONFIXED", r.params.Features)
	}

	// Push 4 NOPs without calling io_uring_enter.
	for i := uint64(1); i <= 4; i++ {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1000 + i})
	}
	if err := waitCQTailSpin(r, 4, 3*time.Second); err != nil {
		return err
	}
	for i := range uint32(4) {
		cqe := r.readCQE(i)
		if cqe.UserData != 1001+uint64(i) || cqe.Res != 0 {
			return fmt.Errorf("cqe[%d] = %+v, want UserData=%d Res=0", i, cqe, 1001+uint64(i))
		}
	}
	r.setCQHead(4)

	// Calling io_uring_enter with to_submit=7 on an SQPOLL ring returns 7
	// without consuming SQEs on the caller.
	n, errno := r.enter(7, 0, 0, nil, 0)
	if errno != 0 || n != 7 {
		return fmt.Errorf("enter(to_submit=7) = (%d, %v), want (7, 0)", n, errno)
	}
	return nil
}

func testSQPollNeedWakeup() error {
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 15,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	if err := waitNeedWakeup(r, 3*time.Second); err != nil {
		return err
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 2001})
	if n, errno := r.enter(1, 0, ioRingEnterSQWakeup, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter(SQ_WAKEUP) = (%d, %v), want (1, 0)", n, errno)
	}
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		return err
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 2001 || cqe.Res != 0 {
		return fmt.Errorf("cqe = %+v, want UserData=2001 Res=0", cqe)
	}
	if r.sqFlags()&ioRingSQNeedWakeup != 0 {
		return fmt.Errorf("sqFlags = %#x, want NEED_WAKEUP cleared after wake", r.sqFlags())
	}
	return nil
}

func testSQPollSQWait() error {
	r, _, err := openRingWithParams(2, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 10,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	// Wait until the poller sleeps so filling all 2 SQ slots guarantees a full SQ.
	if err := waitNeedWakeup(r, 3*time.Second); err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 3001})
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 3002})

	wakeErr := make(chan syscall.Errno, 1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, errno := r.enter(0, 0, ioRingEnterSQWakeup, nil, 0)
		wakeErr <- errno
	}()

	if _, errno := r.enter(0, 0, ioRingEnterSQWait, nil, 0); errno != 0 {
		return fmt.Errorf("enter(SQ_WAIT) errno = %v, want 0", errno)
	}
	if errno := <-wakeErr; errno != 0 {
		return fmt.Errorf("helper enter(SQ_WAKEUP) errno = %v, want 0", errno)
	}
	if pending := r.sqTail() - r.sqHead(); pending >= r.params.SQEntries {
		return fmt.Errorf("SQ still full after SQ_WAIT: pending=%d entries=%d", pending, r.params.SQEntries)
	}
	if err := waitCQTailSpin(r, 2, 3*time.Second); err != nil {
		return err
	}
	return nil
}

func testSQPollNonFixedFile() error {
	f, err := os.CreateTemp("", "iouring-sqpoll-rw-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	payload := []byte("sqpoll-nonfixed-file-io-payload")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&payload[0]))),
		Len:      uint32(len(payload)),
		UserData: 4001,
	})
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		return err
	}
	cqe0 := r.readCQE(0)
	if cqe0.UserData != 4001 || cqe0.Res != int32(len(payload)) {
		return fmt.Errorf("write cqe = %+v, want Res=%d", cqe0, len(payload))
	}

	// Read back using READV (two iovecs) without fixed file registration.
	part1 := make([]byte, 10)
	part2 := make([]byte, len(payload)-10)
	iovs := [2]iovec{
		{Base: uintptr(unsafe.Pointer(&part1[0])), Len: uint64(len(part1))},
		{Base: uintptr(unsafe.Pointer(&part2[0])), Len: uint64(len(part2))},
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpReadv,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&iovs[0]))),
		Len:      2,
		UserData: 4002,
	})
	if err := waitCQTailSpin(r, 2, 3*time.Second); err != nil {
		return err
	}
	cqe1 := r.readCQE(1)
	if cqe1.UserData != 4002 || cqe1.Res != int32(len(payload)) {
		return fmt.Errorf("readv cqe = %+v, want Res=%d", cqe1, len(payload))
	}
	if !bytes.Equal(append(part1, part2...), payload) {
		return fmt.Errorf("readv payload mismatch: got %q", append(part1, part2...))
	}

	// FSYNC on regular non-fixed file.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpFsync,
		FD:       int32(f.Fd()),
		UserData: 4003,
	})
	if err := waitCQTailSpin(r, 3, 3*time.Second); err != nil {
		return err
	}
	cqe2 := r.readCQE(2)
	if cqe2.UserData != 4003 || cqe2.Res != 0 {
		return fmt.Errorf("fsync cqe = %+v, want Res=0", cqe2)
	}
	return nil
}

func testSQPollSocketOp() error {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	// Arm a READ on the empty socket via SQPOLL (poller arms readiness; wake
	// runs as task work on creator task).
	rxBuf := make([]byte, 32)
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		FD:       int32(fds[0]),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&rxBuf[0]))),
		Len:      uint32(len(rxBuf)),
		UserData: 5001,
	})

	// Send payload through the peer socket via SQPOLL WRITE.
	txBuf := []byte("sqpoll-socket-msg")
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpWrite,
		FD:       int32(fds[1]),
		Off:      ^uint64(0),
		Addr:     uint64(uintptr(unsafe.Pointer(&txBuf[0]))),
		Len:      uint32(len(txBuf)),
		UserData: 5002,
	})

	if errno := waitCQETimeout(r, 2, 3*time.Second); errno != 0 {
		return fmt.Errorf("waitCQETimeout(2): %v", errno)
	}
	var gotRead, gotWrite bool
	for i := range uint32(2) {
		cqe := r.readCQE(i)
		switch cqe.UserData {
		case 5001:
			if cqe.Res != int32(len(txBuf)) {
				return fmt.Errorf("socket read cqe = %+v, want Res=%d", cqe, len(txBuf))
			}
			gotRead = true
		case 5002:
			if cqe.Res != int32(len(txBuf)) {
				return fmt.Errorf("socket write cqe = %+v, want Res=%d", cqe, len(txBuf))
			}
			gotWrite = true
		default:
			return fmt.Errorf("unexpected cqe = %+v", cqe)
		}
	}
	if !gotRead || !gotWrite {
		return fmt.Errorf("missing socket CQE: read=%v write=%v", gotRead, gotWrite)
	}
	if !bytes.Equal(rxBuf[:len(txBuf)], txBuf) {
		return fmt.Errorf("socket data = %q, want %q", rxBuf[:len(txBuf)], txBuf)
	}
	return nil
}

func testSQPollTaskBoundOp() error {
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	// IORING_OP_PIPE (NeedsTask=true, ClassInline) runs via creator task work.
	var pipeFDs [2]int32
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&pipeFDs[0]))),
		UserData: 5501,
	})
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait PIPE: %v", errno)
	}
	cqe0 := r.readCQE(0)
	if cqe0.UserData != 5501 || cqe0.Res != 0 {
		return fmt.Errorf("PIPE cqe = %+v, want Res=0", cqe0)
	}
	defer unix.Close(int(pipeFDs[0]))
	defer unix.Close(int(pipeFDs[1]))
	r.setCQHead(1)

	// IORING_OP_SPLICE (NeedsTask=true, ClassPoll) from pipe1 to pipe2.
	var dstPipe [2]int
	if err := unix.Pipe(dstPipe[:]); err != nil {
		return err
	}
	defer unix.Close(dstPipe[0])
	defer unix.Close(dstPipe[1])

	msg := []byte("taskbound-splice")
	if _, err := unix.Write(int(pipeFDs[1]), msg); err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(dstPipe[1]),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      uint32(len(msg)),
		SpliceFD: pipeFDs[0],
		UserData: 5502,
	})
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait SPLICE: %v", errno)
	}
	cqe1 := r.readCQE(1)
	if cqe1.UserData != 5502 || cqe1.Res != int32(len(msg)) {
		return fmt.Errorf("SPLICE cqe = %+v, want Res=%d", cqe1, len(msg))
	}
	out := make([]byte, len(msg))
	if _, err := unix.Read(dstPipe[0], out); err != nil {
		return err
	}
	if !bytes.Equal(out, msg) {
		return fmt.Errorf("spliced bytes = %q, want %q", out, msg)
	}
	return nil
}

func testSQPollAttachWQ() error {
	// Invalid fd returns ENXIO.
	var pBad ioUringParams
	pBad.Flags = ioRingSetupSQPoll | ioRingSetupAttachWQ
	pBad.WQFd = 9999
	if fd, errno := rawSetup(4, &pBad); errno != unix.ENXIO {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fmt.Errorf("ATTACH_WQ bad fd errno = %v, want ENXIO", errno)
	}

	// Non-ring fd returns EINVAL.
	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		return err
	}
	defer unix.Close(pipeFDs[0])
	defer unix.Close(pipeFDs[1])

	var pPipe ioUringParams
	pPipe.Flags = ioRingSetupSQPoll | ioRingSetupAttachWQ
	pPipe.WQFd = uint32(pipeFDs[0])
	if fd, errno := rawSetup(4, &pPipe); errno != unix.EINVAL {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fmt.Errorf("ATTACH_WQ pipe fd errno = %v, want EINVAL", errno)
	}

	// Non-SQPOLL ring: SQPOLL|ATTACH_WQ rejects with EINVAL; plain ATTACH_WQ succeeds.
	plain, _, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer plain.Close()

	var pMismatch ioUringParams
	pMismatch.Flags = ioRingSetupSQPoll | ioRingSetupAttachWQ
	pMismatch.WQFd = uint32(plain.fd)
	if fd, errno := rawSetup(4, &pMismatch); errno != unix.EINVAL {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fmt.Errorf("SQPOLL|ATTACH_WQ non-SQPOLL ring errno = %v, want EINVAL", errno)
	}

	plainAttach, _, err := openRingWithParams(4, ioUringParams{
		Flags: ioRingSetupAttachWQ | ioRingSetupNoSQArray,
		WQFd:  uint32(plain.fd),
	})
	if err != nil {
		return fmt.Errorf("ATTACH_WQ non-SQPOLL: %w", err)
	}
	plainAttach.Close()

	// SQPOLL ring attached to an SQPOLL ring succeeds and both execute NOPs.
	r1, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 100,
	})
	if err != nil {
		return err
	}
	defer r1.Close()

	r2, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupAttachWQ | ioRingSetupNoSQArray,
		WQFd:         uint32(r1.fd),
		SQThreadIdle: 100,
	})
	if err != nil {
		return fmt.Errorf("SQPOLL|ATTACH_WQ SQPOLL: %w", err)
	}
	defer r2.Close()

	r1.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 6001})
	r2.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 6002})
	if err := waitCQTailSpin(r1, 1, 3*time.Second); err != nil {
		return err
	}
	if err := waitCQTailSpin(r2, 1, 3*time.Second); err != nil {
		return err
	}
	if cqe := r2.readCQE(0); cqe.UserData != 6002 || cqe.Res != 0 {
		return fmt.Errorf("r2 cqe = %+v, want UserData=6002 Res=0", cqe)
	}
	return nil
}

func testSQPollSQAFF() error {
	// CPU 0 is always online.
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupSQAff | ioRingSetupNoSQArray,
		SQThreadCPU:  0,
		SQThreadIdle: 50,
	})
	if err != nil {
		return fmt.Errorf("SQ_AFF cpu=0: %w", err)
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 7001})
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		r.Close()
		return err
	}
	r.Close()

	// Out-of-range CPU must return EINVAL.
	var bad ioUringParams
	bad.Flags = ioRingSetupSQPoll | ioRingSetupSQAff
	bad.SQThreadCPU = 9999
	if fd, errno := rawSetup(4, &bad); errno != unix.EINVAL {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fmt.Errorf("SQ_AFF cpu=9999 errno = %v, want EINVAL", errno)
	}
	return nil
}

func testSQPollLimitEPERM() error {
	// Default MaxSQPollRings is 4; opening 4 succeeds and the 5th returns EPERM.
	var rings []*probeRing
	defer func() {
		for _, r := range rings {
			r.Close()
		}
	}()

	for i := range 4 {
		r, _, err := openRingWithParams(4, ioUringParams{
			Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
			SQThreadIdle: 10,
		})
		if err != nil {
			return fmt.Errorf("open SQPOLL ring %d: %w", i, err)
		}
		rings = append(rings, r)
	}

	var p5 ioUringParams
	p5.Flags = ioRingSetupSQPoll
	if fd, errno := rawSetup(4, &p5); errno != unix.EPERM {
		if fd >= 0 {
			unix.Close(fd)
		}
		return fmt.Errorf("5th SQPOLL ring errno = %v, want EPERM", errno)
	}

	// Closing one releases its slot so a new SQPOLL ring succeeds once the
	// poller exits. openRingWithParams waits for that teardown.
	rings[0].Close()
	rings = rings[1:]
	rNew, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 10,
	})
	if err != nil {
		return fmt.Errorf("reopen after close: %w", err)
	}
	rings = append(rings, rNew)
	return nil
}

func testSQPollCloseStopsPoller() error {
	// Verify R_DISABLED + ENABLE_RINGS starts SQPOLL and close cleans up cleanly.
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupRDisabled | ioRingSetupNoSQArray,
		SQThreadIdle: 20,
	})
	if err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 8001})
	if _, errno := r.enter(1, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EBADFD {
		r.Close()
		return fmt.Errorf("enter on R_DISABLED errno = %v, want EBADFD", errno)
	}
	if _, errno := r.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
		r.Close()
		return fmt.Errorf("ENABLE_RINGS errno = %v, want 0", errno)
	}
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		r.Close()
		return err
	}
	r.Close()
	return nil
}

func testSQPollExitStopsPoller() error {
	// Linux v6.12 net/core/scm.c:scm_fp_copy rejects io_uring ring FDs over
	// SCM_RIGHTS with EINVAL, so pass the ring FD to a grandchild via dup +
	// exec inheritance (ExtraFiles) and verify the grandchild sees EOWNERDEAD
	// once the creator process exits.
	var resPipe [2]int
	if err := unix.Pipe2(resPipe[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	resRead := os.NewFile(uintptr(resPipe[0]), "res-read")
	resWrite := os.NewFile(uintptr(resPipe[1]), "res-write")
	defer resRead.Close()

	cmd := exec.Command("/proc/self/exe", "sqpoll-exit-child")
	cmd.ExtraFiles = []*os.File{resWrite}
	if err := cmd.Start(); err != nil {
		resWrite.Close()
		return fmt.Errorf("start sqpoll-exit-child: %w", err)
	}
	resWrite.Close()

	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("sqpoll-exit-child failed: %w", err)
	}

	var buf [128]byte
	n, err := resRead.Read(buf[:])
	if err != nil {
		return fmt.Errorf("read grandchild result: %w", err)
	}
	out := string(buf[:n])
	if out != "OK\n" {
		return fmt.Errorf("grandchild result = %q, want %q", out, "OK\n")
	}
	return nil
}

func runSQPollExitChild() error {
	// ExtraFiles[0] is fd 3 (result pipe write end).
	resWrite := os.NewFile(3, "res-write")
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 50,
	})
	if err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 8101})
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		r.Close()
		return err
	}
	dupFD, err := unix.Dup(r.fd)
	if err != nil {
		r.Close()
		return fmt.Errorf("dup(ring): %w", err)
	}
	dupFile := os.NewFile(uintptr(dupFD), "ring-dup")

	// syncPipe uses O_CLOEXEC so only this creator process holds syncPipe[1];
	// ExtraFiles clears O_CLOEXEC only for syncRead (fd 5) in the grandchild.
	var syncPipe [2]int
	if err := unix.Pipe2(syncPipe[:], unix.O_CLOEXEC); err != nil {
		dupFile.Close()
		r.Close()
		return fmt.Errorf("sync pipe2: %w", err)
	}
	syncRead := os.NewFile(uintptr(syncPipe[0]), "sync-read")
	_ = syncPipe[1] // intentionally kept open until process exit

	holder := exec.Command("/proc/self/exe", "sqpoll-exit-holder")
	holder.ExtraFiles = []*os.File{resWrite, dupFile, syncRead}
	if err := holder.Start(); err != nil {
		syncRead.Close()
		dupFile.Close()
		r.Close()
		return fmt.Errorf("start sqpoll-exit-holder: %w", err)
	}
	syncRead.Close()
	dupFile.Close()
	resWrite.Close()
	// Exit directly so the creator thread group exits while holder retains fd 4.
	return nil
}

func runSQPollExitHolder() error {
	// ExtraFiles: fd 3 = resWrite, fd 4 = inherited SQPOLL ring FD, fd 5 = syncRead.
	resWrite := os.NewFile(3, "res-write")
	defer resWrite.Close()
	const ringFD = 4
	defer unix.Close(ringFD)
	syncRead := os.NewFile(5, "sync-read")
	defer syncRead.Close()

	// Wait until the creator process exits and closes syncPipe[1].
	var tmp [16]byte
	for {
		n, err := syncRead.Read(tmp[:])
		if n == 0 || err != nil {
			break
		}
	}

	// Poll briefly for onTaskExit to stop the SQPOLL poller and report EOWNERDEAD.
	deadline := time.Now().Add(3 * time.Second)
	var lastErrno unix.Errno
	for {
		_, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0)
		if errno == unix.EOWNERDEAD {
			_, _ = resWrite.Write([]byte("OK\n"))
			return nil
		}
		lastErrno = errno
		if time.Now().After(deadline) {
			_, _ = fmt.Fprintf(resWrite, "enter after creator exit errno = %v, want EOWNERDEAD\n", lastErrno)
			return nil
		}
		time.Sleep(time.Millisecond)
	}
}

func testSQPollCreatorThreadExitTransfer() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ringCh := make(chan *probeRing, 1)
	errCh := make(chan error, 1)
	go func() {
		// Lock without unlock so this OS thread exits via SYS_exit on return
		// while the main thread stays alive in the same thread group.
		runtime.LockOSThread()
		r, _, err := openRingWithParams(8, ioUringParams{
			Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
			SQThreadIdle: 100,
		})
		if err != nil {
			errCh <- err
			return
		}
		ringCh <- r
		errCh <- nil
	}()
	if err := <-errCh; err != nil {
		return err
	}
	r := <-ringCh
	defer r.Close()

	// Allow the creator thread's SYS_exit hook to run while this sibling lives.
	time.Sleep(20 * time.Millisecond)

	// Submit a task-bound PIPE via SQPOLL; ownership transfers to this live task.
	var pipeFDs [2]int32
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&pipeFDs[0]))),
		UserData: 8150,
	})
	if r.sqFlags()&ioRingSQNeedWakeup != 0 {
		if _, errno := r.enter(1, 0, ioRingEnterSQWakeup, nil, 0); errno != 0 {
			return fmt.Errorf("SQ_WAKEUP after creator thread exit: %v", errno)
		}
	}
	if errno := waitCQETimeout(r, 1, 3*time.Second); errno != 0 {
		return fmt.Errorf("wait PIPE after creator thread exit: %v", errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 8150 || cqe.Res != 0 {
		return fmt.Errorf("PIPE cqe after creator thread exit = %+v, want Res=0", cqe)
	}
	_ = unix.Close(int(pipeFDs[0]))
	_ = unix.Close(int(pipeFDs[1]))
	return nil
}

func testSQPollExecEOwnerDead() error {
	cmd := exec.Command("/proc/self/exe", "sqpoll-exec-stage1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sqpoll-exec-stage1 failed: %v\n%s", err, string(out))
	}
	return nil
}

func runSQPollExecStage1() error {
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 50,
	})
	if err != nil {
		return err
	}
	if err := clearCloexec(r.fd); err != nil {
		return err
	}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 8201})
	if err := waitCQTailSpin(r, 1, 3*time.Second); err != nil {
		return err
	}
	return syscall.Exec("/proc/self/exe", []string{
		"/proc/self/exe", "sqpoll-exec-stage2",
		strconv.Itoa(r.fd),
	}, os.Environ())
}

func runSQPollExecStage2(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("sqpoll-exec-stage2 needs ring fd arg")
	}
	ringFD, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	defer unix.Close(ringFD)

	if _, errno := rawEnter(ringFD, 0, 0, ioRingEnterSQWakeup, nil, 0); errno != unix.EOWNERDEAD {
		return fmt.Errorf("enter after execve errno = %v, want EOWNERDEAD", errno)
	}
	return nil
}

func testSQPollIdleTransitionStress() error {
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 2, // 2 ms idle window
	})
	if err != nil {
		return err
	}
	defer r.Close()

	rng := rand.New(rand.NewPCG(99, 101))
	const iterations = 60
	var tail uint32
	for i := range iterations {
		delay := time.Duration(rng.IntN(4000)) * time.Microsecond
		if delay > 0 {
			time.Sleep(delay)
		}
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(9000 + i)})
		tail++
		if r.sqFlags()&ioRingSQNeedWakeup != 0 {
			if _, errno := r.enter(1, 0, ioRingEnterSQWakeup, nil, 0); errno != 0 {
				return fmt.Errorf("iter %d: SQ_WAKEUP errno = %v", i, errno)
			}
		}
		if err := waitCQTailSpin(r, tail, 2*time.Second); err != nil {
			return fmt.Errorf("iter %d: %w", i, err)
		}
		cqe := r.readCQE(tail - 1)
		if cqe.UserData != uint64(9000+i) || cqe.Res != 0 {
			return fmt.Errorf("iter %d: cqe = %+v, want UserData=%d Res=0", i, cqe, 9000+i)
		}
		r.setCQHead(tail)
	}
	return nil
}

func testSQPollSetupFlagCombinations() error {
	invalid := []struct {
		name  string
		flags uint32
	}{
		{"SQPOLL+DEFER_TASKRUN", ioRingSetupSQPoll | ioRingSetupSingleIssuer | ioRingSetupDeferTaskrun},
		{"SQPOLL+COOP_TASKRUN", ioRingSetupSQPoll | ioRingSetupCoopTaskrun},
		{"SQPOLL+TASKRUN_FLAG", ioRingSetupSQPoll | ioRingSetupTaskrunFlag},
	}
	for _, tc := range invalid {
		var p ioUringParams
		p.Flags = tc.flags
		if fd, errno := rawSetup(4, &p); errno != unix.EINVAL {
			if fd >= 0 {
				unix.Close(fd)
			}
			return fmt.Errorf("%s errno = %v, want EINVAL", tc.name, errno)
		}
	}

	// SQPOLL + SINGLE_ISSUER is permitted in Linux v6.12.
	r, _, err := openRingWithParams(4, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupSingleIssuer | ioRingSetupNoSQArray,
		SQThreadIdle: 20,
	})
	if err != nil {
		return fmt.Errorf("SQPOLL+SINGLE_ISSUER: %w", err)
	}
	defer r.Close()
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 9501})
	return waitCQTailSpin(r, 1, 3*time.Second)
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
	r, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 10,
	})
	if err != nil {
		return err
	}
	defer r.Close()

	switch mode {
	case "idle":
		if err := waitNeedWakeup(r, 3*time.Second); err != nil {
			return err
		}
		fmt.Println("READY:sqpoll-idle")
		select {}
	case "busy":
		fmt.Println("READY:sqpoll-busy")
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
	default:
		return fmt.Errorf("unknown sqpoll-hold mode %q", mode)
	}
}
