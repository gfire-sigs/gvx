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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var coreSubtests = []subtest{
	{"setup-params", testSetupParams},
	{"single-mmap", testSingleMMap},
	{"nop", testNOP},
	{"probe-exact", testProbeExact},
	{"cq-overflow-nodrop", testCQOverflowNoDrop},
	{"enter-timeout-etime", testEnterTimeoutETIME},
	{"enter-sigmask-eintr", testEnterSigmaskEINTR},
	{"eventfd", testEventFD},
	{"eventfd-disabled", testEventFDDisabled},
	{"no-sqarray", testNoSQArray},
	{"sq-dropped", testSQDropped},
	{"r-disabled-ebadfd", testRDisabledEBADFD},
	{"submit-under-signal-storm", testSubmitUnderSignalStorm},
	{"scm-rights-einval", testSCMRightsRingEINVAL},
}

// testSCMRightsRingEINVAL verifies that a ring descriptor cannot travel over
// SCM_RIGHTS. Linux v6.18 net/core/scm.c:scm_fp_copy returns EINVAL for an
// io_uring file. A pipe descriptor in the same message shape must still pass,
// so the EINVAL comes from the ring and not from the message.
func testSCMRightsRingEINVAL() error {
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socketpair: %w", err)
	}
	defer unix.Close(sp[0])
	defer unix.Close(sp[1])

	var pfd [2]int
	if err := unix.Pipe2(pfd[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("pipe2: %w", err)
	}
	defer unix.Close(pfd[0])
	defer unix.Close(pfd[1])
	if err := unix.Sendmsg(sp[0], []byte{'p'}, unix.UnixRights(pfd[0]), nil, 0); err != nil {
		return fmt.Errorf("sendmsg(pipe fd) = %w, want success", err)
	}

	r, err := openRing(4, 0, 0)
	if err != nil {
		return err
	}
	defer r.Close()
	err = unix.Sendmsg(sp[0], []byte{'r'}, unix.UnixRights(r.fd), nil, 0)
	if err == nil {
		return errors.New("sendmsg(ring fd) succeeded, want EINVAL")
	}
	if err != unix.EINVAL {
		return fmt.Errorf("sendmsg(ring fd) = %w, want EINVAL", err)
	}
	return nil
}

func testSetupParams() error {
	// Unsupported IOPOLL flag must return EINVAL.
	bad := ioUringParams{Flags: ioRingSetupIOPoll}
	if fd, errno := rawSetup(4, &bad); errno != unix.EINVAL {
		if errno == 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("IOPOLL errno = %w, want EINVAL", errno)
	}

	// Oversized entries without CLAMP must return EINVAL.
	var over ioUringParams
	if fd, errno := rawSetup(ioRingMaxEntries*2, &over); errno != unix.EINVAL {
		if errno == 0 {
			_ = unix.Close(fd)
		}
		return fmt.Errorf("oversized without CLAMP errno = %w, want EINVAL", errno)
	}

	// Oversized entries with CLAMP must succeed and clamp to ioRingMaxEntries.
	clamped := ioUringParams{Flags: ioRingSetupClamp}
	fdClamped, errno := rawSetup(ioRingMaxEntries*2, &clamped)
	if errno != 0 {
		return fmt.Errorf("oversized with CLAMP failed: %w", errno)
	}
	_ = unix.Close(fdClamped)
	if clamped.SQEntries != ioRingMaxEntries {
		return fmt.Errorf("clamped SQEntries = %d, want %d", clamped.SQEntries, ioRingMaxEntries)
	}

	r, err := openRing(8, 0, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if r.params.SQEntries != 8 || r.params.CQEntries != 16 {
		return fmt.Errorf("entries = (%d, %d), want (8, 16)", r.params.SQEntries, r.params.CQEntries)
	}
	wantFeats := uint32(ioRingFeatSingleMMap | ioRingFeatNoDrop | ioRingFeatExtArg)
	if r.params.Features&wantFeats != wantFeats {
		return fmt.Errorf("features = %#x, missing required bits from %#x", r.params.Features, wantFeats)
	}
	if r.sqMask() != 7 || r.sqEntries() != 8 {
		return fmt.Errorf("mapped sq mask/entries = (%d, %d), want (7, 8)", r.sqMask(), r.sqEntries())
	}
	if r.cqMask() != 15 || r.cqEntries() != 16 {
		return fmt.Errorf("mapped cq mask/entries = (%d, %d), want (15, 16)", r.cqMask(), r.cqEntries())
	}
	return nil
}

func testSingleMMap() error {
	params := ioUringParams{}
	fd, errno := rawSetup(4, &params)
	if errno != 0 {
		return fmt.Errorf("setup: %w", errno)
	}
	defer unix.Close(fd)

	if params.Features&ioRingFeatSingleMMap == 0 {
		return fmt.Errorf("IORING_FEAT_SINGLE_MMAP not advertised: %#x", params.Features)
	}

	ringSize := max(ringRegionSizeSQ(&params), ringRegionSizeCQ(&params))

	// Private and executable ring mappings must be refused.
	if mem, err := unix.Mmap(fd, ioRingOffSQRing, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE); err == nil {
		_ = unix.Munmap(mem)
		return fmt.Errorf("MAP_PRIVATE succeeded, want EINVAL")
	} else if err != unix.EINVAL {
		return fmt.Errorf("MAP_PRIVATE err = %w, want EINVAL", err)
	}
	if mem, err := unix.Mmap(fd, ioRingOffSQRing, ringSize, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_SHARED); err == nil {
		_ = unix.Munmap(mem)
		return fmt.Errorf("PROT_EXEC succeeded, want EPERM")
	} else if err != unix.EPERM {
		return fmt.Errorf("PROT_EXEC err = %w, want EPERM", err)
	}

	ringMem, err := unix.Mmap(fd, ioRingOffSQRing, ringSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("single mmap: %w", err)
	}
	defer unix.Munmap(ringMem)

	sqesMem, err := unix.Mmap(fd, ioRingOffSQEs, int(params.SQEntries)*int(unsafe.Sizeof(ioUringSQE{})), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap sqes: %w", err)
	}
	defer unix.Munmap(sqesMem)

	// Submit one NOP and read the CQE from the same single ring mapping.
	r := &probeRing{fd: fd, params: params, sqMem: ringMem, cqMem: ringMem, sqesMem: sqesMem, singleMMap: true}
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 0x51a91e})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter = (%d, %w), want (1, 0)", n, errno)
	}
	if tail := r.cqTail(); tail != 1 {
		return fmt.Errorf("cq.tail = %d, want 1", tail)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 0x51a91e || cqe.Res != 0 {
		return fmt.Errorf("cqe = %+v, want {0x51a91e 0 0}", cqe)
	}
	return nil
}

func testNOP() error {
	r, err := openRing(8, 0, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	const batch = 8
	for i := range uint32(batch) {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(0x1000 + i)})
	}
	if n, errno := r.enter(batch, batch, ioRingEnterGetEvents, nil, 0); errno != 0 || n != batch {
		return fmt.Errorf("enter = (%d, %w), want (%d, 0)", n, errno, batch)
	}
	if r.sqHead() != batch || r.cqTail() != batch {
		return fmt.Errorf("sq.head=%d cq.tail=%d, want %d", r.sqHead(), r.cqTail(), batch)
	}
	for i := range uint32(batch) {
		cqe := r.readCQE(i)
		want := uint64(0x1000 + i)
		if cqe.UserData != want || cqe.Res != 0 || cqe.Flags != 0 {
			return fmt.Errorf("cqe[%d] = %+v, want {UserData:%#x Res:0 Flags:0}", i, cqe, want)
		}
	}
	r.setCQHead(batch)
	return nil
}

func testProbeExact() error {
	r, err := openRing(4, 0, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	const nrOps = 64
	bufSize := int(unsafe.Sizeof(ioUringProbeHeader{})) + nrOps*int(unsafe.Sizeof(ioUringProbeOp{}))
	buf := make([]byte, bufSize)

	// Nonzero user buffer must return EINVAL.
	buf[4] = 1
	if _, errno := r.register(ioRingRegisterProbe, unsafe.Pointer(&buf[0]), nrOps); errno != unix.EINVAL {
		return fmt.Errorf("nonzero probe buffer errno = %w, want EINVAL", errno)
	}
	buf[4] = 0

	if _, errno := r.register(ioRingRegisterProbe, unsafe.Pointer(&buf[0]), nrOps); errno != 0 {
		return fmt.Errorf("REGISTER_PROBE failed: %w", errno)
	}
	hdr := (*ioUringProbeHeader)(unsafe.Pointer(&buf[0]))
	if hdr.LastOp != ioRingOpPipe || hdr.OpsLen != ioRingOpLast {
		return fmt.Errorf("probe header = %+v, want LastOp=%d OpsLen=%d", *hdr, ioRingOpPipe, ioRingOpLast)
	}
	opsBase := unsafe.Add(unsafe.Pointer(&buf[0]), unsafe.Sizeof(ioUringProbeHeader{}))
	ops := unsafe.Slice((*ioUringProbeOp)(opsBase), nrOps)
	for i := range int(hdr.OpsLen) {
		op := ops[i]
		if int(op.Op) != i {
			return fmt.Errorf("ops[%d].Op = %d, want %d", i, op.Op, i)
		}
		wantSupported := i == ioRingOpNOP ||
			i == ioRingOpReadv ||
			i == ioRingOpWritev ||
			i == ioRingOpFsync ||
			i == ioRingOpReadFixed ||
			i == ioRingOpWriteFixed ||
			i == ioRingOpPollAdd ||
			i == ioRingOpPollRemove ||
			i == ioRingOpSyncFileRange ||
			i == ioRingOpTimeout ||
			i == ioRingOpTimeoutRemove ||
			i == ioRingOpAsyncCancel ||
			i == ioRingOpLinkTimeout ||
			i == ioRingOpFallocate ||
			i == ioRingOpClose ||
			i == ioRingOpFilesUpdate ||
			i == ioRingOpRead ||
			i == ioRingOpWrite ||
			i == ioRingOpFadvise ||
			i == ioRingOpMadvise ||
			i == ioRingOpEpollCtl ||
			i == ioRingOpSplice ||
			i == ioRingOpProvideBuffers ||
			i == ioRingOpRemoveBuffers ||
			i == ioRingOpTee ||
			i == ioRingOpReadMultishot ||
			i == ioRingOpFixedFDInstall ||
			i == ioRingOpFtruncate ||
			i == ioRingOpEpollWait ||
			i == ioRingOpReadvFixed ||
			i == ioRingOpWritevFixed ||
			i == ioRingOpPipe ||
			i == ioRingOpOpenat ||
			i == ioRingOpStatx ||
			i == ioRingOpOpenat2 ||
			i == ioRingOpRenameat ||
			i == ioRingOpUnlinkat ||
			i == ioRingOpMkdirat ||
			i == ioRingOpSymlinkat ||
			i == ioRingOpLinkat ||
			i == ioRingOpFsetxattr ||
			i == ioRingOpSetxattr ||
			i == ioRingOpFgetxattr ||
			i == ioRingOpGetxattr ||
			i == ioRingOpSendMsg ||
			i == ioRingOpRecvMsg ||
			i == ioRingOpAccept ||
			i == ioRingOpConnect ||
			i == ioRingOpSend ||
			i == ioRingOpRecv ||
			i == ioRingOpShutdown ||
			i == ioRingOpSocket ||
			i == ioRingOpSendZC ||
			i == ioRingOpSendMsgZC ||
			i == ioRingOpBind ||
			i == ioRingOpListen ||
			i == ioRingOpMsgRing ||
			i == ioRingOpWaitid ||
			i == ioRingOpFutexWait ||
			i == ioRingOpFutexWake ||
			i == ioRingOpFutexWaitv
		gotSupported := op.Flags&ioUringOpSupported != 0
		if gotSupported != wantSupported {
			return fmt.Errorf("ops[%d].Flags = %#x, want supported=%v", i, op.Flags, wantSupported)
		}
	}
	return nil
}

func testCQOverflowNoDrop() error {
	r, err := openRing(4, ioRingSetupCQSize|ioRingSetupNoSQArray, 4)
	if err != nil {
		return err
	}
	defer r.Close()

	const total = 10
	for i := range uint32(total) {
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(500 + i)})
		if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("submit %d = (%d, %w), want (1, 0)", i, n, errno)
		}
	}

	if r.cqTail() != 4 {
		return fmt.Errorf("cq.tail before drain = %d, want 4", r.cqTail())
	}
	if r.sqFlags()&ioRingSQCQOverflow == 0 {
		return fmt.Errorf("sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW set", r.sqFlags())
	}
	if r.cqOverflow() != 0 {
		return fmt.Errorf("cq.overflow = %d, want 0 under NODROP", r.cqOverflow())
	}

	got, err := drainOverflowedCQEs(r, total)
	if err != nil {
		return err
	}

	// One final enter(0, 0, 0) guarantees the flag clears once overflow empties.
	if _, errno := r.enter(0, 0, 0, nil, 0); errno != 0 {
		return fmt.Errorf("final flush failed: %w", errno)
	}
	if r.sqFlags()&ioRingSQCQOverflow != 0 {
		return fmt.Errorf("sq.flags after full drain = %#x, want overflow flag cleared", r.sqFlags())
	}
	for i := range total {
		if want := uint64(500 + i); got[i] != want {
			return fmt.Errorf("cqe[%d].UserData = %d, want %d", i, got[i], want)
		}
	}
	return nil
}

// drainOverflowedCQEs reads total CQEs from r, flushing the overflow list
// with enter(0, 0, 0) whenever the CQ ring runs empty, and returns their
// user data in order.
func drainOverflowedCQEs(r *probeRing, total int) ([]uint64, error) {
	var got []uint64
	head := uint32(0)
	for len(got) < total {
		tail := r.cqTail()
		if head == tail {
			if _, errno := r.enter(0, 0, 0, nil, 0); errno != 0 {
				return nil, fmt.Errorf("enter(0,0,0) flush failed: %w", errno)
			}
			tail = r.cqTail()
			if head == tail {
				return nil, fmt.Errorf("flush made no progress at %d/%d CQEs", len(got), total)
			}
		}
		for ; head != tail; head++ {
			cqe := r.readCQE(head)
			if cqe.Res != 0 {
				return nil, fmt.Errorf("cqe[%d].Res = %d, want 0", head, cqe.Res)
			}
			got = append(got, cqe.UserData)
		}
		r.setCQHead(head)
	}
	return got, nil
}

func testEnterTimeoutETIME() error {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	const (
		wantWait   = 25 * time.Millisecond
		minRetries = 8
	)
	ts := new(kernelTimespec)
	var pinner runtime.Pinner
	pinner.Pin(ts)
	defer pinner.Unpin()
	arg := ioUringGeteventsArg{
		Ts: uint64(uintptr(unsafe.Pointer(ts))),
	}

	start := time.Now()
	deadline := start.Add(wantWait)
	retryCap := start.Add(5 * time.Second)
	var errno syscall.Errno
	for retries := 0; ; retries++ {
		rem := max(time.Until(deadline), time.Millisecond)
		ts.Sec = int64(rem / time.Second)
		ts.Nsec = int64(rem % time.Second)
		_, errno = r.enter(0, 1, ioRingEnterGetEvents|ioRingEnterExtArg, unsafe.Pointer(&arg), unsafe.Sizeof(arg))
		if errno != unix.EINTR {
			break
		}
		if retries >= minRetries && time.Now().After(retryCap) {
			return fmt.Errorf("enter timeout kept returning EINTR for %v", time.Since(start))
		}
	}
	elapsed := time.Since(start)
	if errno != unix.ETIME {
		return fmt.Errorf("enter timeout errno = %w, want ETIME", errno)
	}
	if elapsed < 10*time.Millisecond {
		return fmt.Errorf("enter timeout returned too early (%v)", elapsed)
	}
	return nil
}

// sigmaskWaitResult is what enterWithTempSigmask observed.
type sigmaskWaitResult struct {
	n         int
	errno     syscall.Errno
	origMask  uint64
	afterMask uint64
	err       error
}

var (
	errWaiterTIDTimeout    = errors.New("timed out waiting for waiter tid")
	errSigmaskEnterTimeout = errors.New("enter with sigmask timed out waiting for EINTR")
	errSigmaskNotDelivered = errors.New("SIGUSR1 was not delivered during temporary sigmask")
)

func testEnterSigmaskEINTR() error {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, syscall.SIGUSR1)
	defer func() {
		// Leave SIGUSR1 ignored for the remainder of the probe process after stopping
		// delivery so no late signal can terminate the binary with SIG_DFL.
		signal.Ignore(syscall.SIGUSR1)
		signal.Stop(sigCh)
	}()

	resCh := make(chan sigmaskWaitResult, 1)
	tidCh := make(chan int, 1)
	stopSend := make(chan struct{})
	sendDone := make(chan struct{})
	releaseThread := make(chan struct{})
	waiterDone := make(chan struct{})
	usr1Bit := uint64(1) << (uint64(syscall.SIGUSR1) - 1)
	urgBit := uint64(1) << (uint64(unix.SIGURG) - 1)

	go func() {
		defer close(waiterDone)
		enterWithTempSigmask(r, usr1Bit, tidCh, resCh, releaseThread)
	}()

	tid, err := waitForThreadID(tidCh, resCh)
	if err != nil {
		close(releaseThread)
		<-waiterDone
		return err
	}
	go sendSIGUSR1Until(os.Getpid(), tid, stopSend, sendDone)

	res, timedOut := waitForSigmaskEnter(r, resCh, stopSend, sendDone)
	// Stop all tgkill senders before releasing the waiter thread to drain and unmask SIGUSR1.
	close(releaseThread)
	<-waiterDone
	if timedOut {
		return errSigmaskEnterTimeout
	}

	return verifySigmaskEnterResult(res, usr1Bit, urgBit, sigCh)
}

func waitForThreadID(tidCh <-chan int, resCh <-chan sigmaskWaitResult) (int, error) {
	select {
	case tid := <-tidCh:
		return tid, nil
	case res := <-resCh:
		return 0, res.err
	case <-time.After(5 * time.Second):
		return 0, errWaiterTIDTimeout
	}
}

func waitForSigmaskEnter(r *probeRing, resCh <-chan sigmaskWaitResult, stopSend chan<- struct{}, sendDone <-chan struct{}) (sigmaskWaitResult, bool) {
	select {
	case res := <-resCh:
		close(stopSend)
		<-sendDone
		return res, false
	case <-time.After(5 * time.Second):
		close(stopSend)
		<-sendDone
		// Unblock the waiter with a NOP so the goroutine exits cleanly.
		r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1})
		_, _ = r.enter(1, 0, 0, nil, 0)
		select {
		case <-resCh:
		case <-time.After(2 * time.Second):
		}
		return sigmaskWaitResult{}, true
	}
}

func verifySigmaskEnterResult(res sigmaskWaitResult, usr1Bit, urgBit uint64, sigCh <-chan os.Signal) error {
	if res.err != nil {
		return res.err
	}
	if res.errno != unix.EINTR {
		return fmt.Errorf("enter sigmask returned (n=%d, errno=%w), want EINTR", res.n, res.errno)
	}
	if res.afterMask&usr1Bit == 0 {
		return fmt.Errorf("SIGUSR1 was not restored to blocked mask after enter (mask=%#x)", res.afterMask)
	}
	if (res.afterMask & urgBit) != (res.origMask & urgBit) {
		return fmt.Errorf("SIGURG mask was not restored after enter (after=%#x orig=%#x)", res.afterMask, res.origMask)
	}
	select {
	case <-sigCh:
		return nil
	case <-time.After(5 * time.Second):
		return errSigmaskNotDelivered
	}
}

// enterWithTempSigmask blocks blockMask on its OS thread and waits in
// io_uring_enter. The temporary mask unblocks blockMask while masking SIGURG
// so Go async preemption cannot return EINTR before SIGUSR1 arrives.
// It keeps blockMask blocked until release closes, then drains any queued
// signal on this thread before restoring origMask.
func enterWithTempSigmask(r *probeRing, blockMask uint64, tidCh chan<- int, resCh chan<- sigmaskWaitResult, release <-chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var origMask uint64
	if _, _, e := syscall.RawSyscall6(
		syscall.SYS_RT_SIGPROCMASK,
		unix.SIG_BLOCK,
		uintptr(unsafe.Pointer(&blockMask)),
		uintptr(unsafe.Pointer(&origMask)),
		8, 0, 0,
	); e != 0 {
		resCh <- sigmaskWaitResult{err: fmt.Errorf("block SIGUSR1: %w", e)}
		return
	}
	defer func() {
		<-release
		drainBlockedSignals(blockMask)
		syscall.RawSyscall6(
			syscall.SYS_RT_SIGPROCMASK,
			unix.SIG_SETMASK,
			uintptr(unsafe.Pointer(&origMask)),
			0, 8, 0, 0,
		)
	}()

	tidCh <- unix.Gettid()
	tempMask := (origMask &^ blockMask) | (uint64(1) << (uint64(unix.SIGURG) - 1))
	n, errno := r.enter(0, 1, ioRingEnterGetEvents, unsafe.Pointer(&tempMask), 8)

	var afterMask uint64
	if _, _, e := syscall.RawSyscall6(
		syscall.SYS_RT_SIGPROCMASK,
		unix.SIG_SETMASK,
		0,
		uintptr(unsafe.Pointer(&afterMask)),
		8, 0, 0,
	); e != 0 {
		resCh <- sigmaskWaitResult{err: fmt.Errorf("read restored sigmask: %w", e)}
		return
	}
	resCh <- sigmaskWaitResult{n: n, errno: errno, origMask: origMask, afterMask: afterMask}
}

// drainBlockedSignals consumes any pending signals in mask on the current thread
// using a zero-timeout rt_sigtimedwait before the caller unmasks them.
func drainBlockedSignals(mask uint64) {
	var zero unix.Timespec
	for {
		_, _, e := syscall.RawSyscall6(
			syscall.SYS_RT_SIGTIMEDWAIT,
			uintptr(unsafe.Pointer(&mask)),
			0,
			uintptr(unsafe.Pointer(&zero)),
			8, 0, 0,
		)
		if e == unix.EINTR {
			continue
		}
		if e != 0 {
			return
		}
	}
}

// sendSIGUSR1Until sends SIGUSR1 to thread tid of process pid every 2 ms until
// stop closes, then closes done.
func sendSIGUSR1Until(pid, tid int, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			_ = unix.Tgkill(pid, tid, syscall.SIGUSR1)
		}
	}
}

func readEventFDCounter(fd int) (uint64, syscall.Errno) {
	var buf [8]byte
	n, err := unix.Read(fd, buf[:])
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return 0, errno
		}
		return 0, unix.EINVAL
	}
	if n != 8 {
		return 0, unix.EINVAL
	}
	return binary.LittleEndian.Uint64(buf[:]), 0
}

func testEventFD() error {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return fmt.Errorf("eventfd: %w", err)
	}
	defer unix.Close(efd)

	fdArg := int32(efd)
	if _, errno := r.register(ioRingRegisterEventFD, unsafe.Pointer(&fdArg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_EVENTFD: %w", errno)
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter = (%d, %w), want (1, 0)", n, errno)
	}
	r.setCQHead(1)

	v, errno := readEventFDCounter(efd)
	if errno != 0 || v != 1 {
		return fmt.Errorf("eventfd read = (%d, %w), want (1, 0)", v, errno)
	}

	if _, errno := r.register(ioRingUnregisterEventFD, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_EVENTFD: %w", errno)
	}
	if _, errno := r.register(ioRingUnregisterEventFD, nil, 0); errno != unix.ENXIO {
		return fmt.Errorf("second UNREGISTER_EVENTFD errno = %w, want ENXIO", errno)
	}
	return nil
}

func testEventFDDisabled() error {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return fmt.Errorf("eventfd: %w", err)
	}
	defer unix.Close(efd)

	fdArg := int32(efd)
	if _, errno := r.register(ioRingRegisterEventFD, unsafe.Pointer(&fdArg), 1); errno != 0 {
		return fmt.Errorf("REGISTER_EVENTFD: %w", errno)
	}

	// Suppress eventfd signals via cq.flags.
	r.setCQFlags(ioRingCQEventFDDisabled)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 1})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter (disabled) = (%d, %w), want (1, 0)", n, errno)
	}
	r.setCQHead(1)
	if v, errno := readEventFDCounter(efd); errno != unix.EAGAIN {
		return fmt.Errorf("eventfd while disabled = (%d, %w), want EAGAIN", v, errno)
	}

	// Clear the disable bit and confirm signaling resumes.
	r.setCQFlags(0)
	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 2})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter (re-enabled) = (%d, %w), want (1, 0)", n, errno)
	}
	r.setCQHead(2)
	if v, errno := readEventFDCounter(efd); errno != 0 || v != 1 {
		return fmt.Errorf("eventfd after re-enable = (%d, %w), want (1, 0)", v, errno)
	}
	return nil
}

func testNoSQArray() error {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	for i := range uint32(4) {
		r.writeSQE(i, ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(900 + i)})
	}
	r.setSQTail(4)
	if n, errno := r.enter(4, 4, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 4 {
		return fmt.Errorf("enter = (%d, %w), want (4, 0)", n, errno)
	}
	for i := range uint32(4) {
		cqe := r.readCQE(i)
		if cqe.UserData != uint64(900+i) || cqe.Res != 0 {
			return fmt.Errorf("cqe[%d] = %+v, want {UserData:%d Res:0}", i, cqe, 900+i)
		}
	}
	return nil
}

func testSQDropped() error {
	r, err := openRing(4, 0, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Write an out-of-range SQE index into sq.array[0].
	r.setSQArray(0, r.params.SQEntries)
	r.setSQTail(1)
	if _, errno := r.enter(1, 0, 0, nil, 0); errno != 0 {
		return fmt.Errorf("enter with bad sq.array index failed: %w", errno)
	}
	if dropped := r.sqDropped(); dropped != 1 {
		return fmt.Errorf("sq.dropped = %d, want 1", dropped)
	}
	if head := r.sqHead(); head != 1 {
		return fmt.Errorf("sq.head = %d, want 1", head)
	}
	if atomic.LoadUint32(u32Ptr(r.cqMem, r.params.CQOff.Tail)) != 0 {
		return fmt.Errorf("cq.tail = %d, want 0", r.cqTail())
	}
	return nil
}

func testRDisabledEBADFD() error {
	r, err := openRing(4, ioRingSetupRDisabled|ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	if _, errno := r.enter(0, 0, 0, nil, 0); errno != unix.EBADFD {
		return fmt.Errorf("enter on disabled ring errno = %w, want EBADFD", errno)
	}
	if _, errno := r.register(ioRingRegisterEnableRings, nil, 0); errno != 0 {
		return fmt.Errorf("first ENABLE_RINGS failed: %w", errno)
	}
	if _, errno := r.register(ioRingRegisterEnableRings, nil, 0); errno != unix.EBADFD {
		return fmt.Errorf("second ENABLE_RINGS errno = %w, want EBADFD", errno)
	}

	r.pushSQE(ioUringSQE{Opcode: ioRingOpNOP, UserData: 77})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter after ENABLE_RINGS = (%d, %w), want (1, 0)", n, errno)
	}
	cqe := r.readCQE(0)
	if cqe.UserData != 77 || cqe.Res != 0 {
		return fmt.Errorf("cqe = %+v, want {77 0 0}", cqe)
	}
	return nil
}

func testSubmitUnderSignalStorm() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	pid := unix.Getpid()
	tid := unix.Gettid()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Tgkill(pid, tid, unix.SIGURG)
				runtime.Gosched()
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()

	const (
		iters     = 200
		batchSize = 8
	)
	var cqHead uint32
	for iter := range iters {
		for j := range batchSize {
			r.pushSQE(ioUringSQE{
				Opcode:   ioRingOpNOP,
				UserData: uint64(iter*batchSize + j + 1),
			})
		}
		n, errno := r.enter(batchSize, batchSize, ioRingEnterGetEvents, nil, 0)
		if errno != 0 || n != batchSize {
			return fmt.Errorf("iter %d under SIGURG storm: enter = (%d, %w), want (%d, 0)", iter, n, errno, batchSize)
		}
		for j := range uint32(batchSize) {
			cqe := r.readCQE(cqHead + j)
			if cqe.Res != 0 {
				return fmt.Errorf("iter %d cqe[%d] = %+v, want Res=0", iter, j, cqe)
			}
		}
		cqHead += batchSize
		r.setCQHead(cqHead)
	}
	return nil
}
