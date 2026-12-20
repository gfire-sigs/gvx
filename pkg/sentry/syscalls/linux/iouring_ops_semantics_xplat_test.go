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

package linux

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"

	"time"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestIOUringSubmitFullBatchWithPendingNonFatalSignal verifies Linux v6.12
// io_uring/io_uring.c:io_submit_sqes submits the entire requested batch even
// when the submitting task has a pending non-fatal signal (such as Go runtime
// SIGURG preemption).
func TestIOUringSubmitFullBatchWithPendingNonFatalSignal(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-submit-pending-sigurg")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		const batchSize = 8
		for i := range batchSize {
			sqe := rawIOUringSQE{
				opcode:   linux.IORING_OP_NOP,
				userData: uint64(900 + i),
			}
			slot := ring.sqTail & (ring.params.SqEntries - 1)
			raw := sqe.marshal()
			if _, err := task.CopyOutBytes(ring.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
				return err
			}
			ring.sqTail++
		}
		if err := putUserU32(task, ring.ringsAddr+hostarch.Addr(ring.params.SqOff.Tail), ring.sqTail); err != nil {
			return err
		}

		// Install a non-fatal user signal handler for SIGURG via rt_sigaction
		// (matching Go's async preemption handler) and deliver SIGURG so task
		// has a real pending non-fatal signal with task.Interrupted() == true.
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 2048
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return fmt.Errorf("SigAction.CopyOut: %w", err)
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGURG)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: linux.SignalSetSize},
		}); err != nil {
			return fmt.Errorf("RtSigaction(SIGURG): %w", err)
		}
		if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
			return fmt.Errorf("SendSignal(SIGURG): %w", err)
		}
		if !task.Interrupted() {
			return fmt.Errorf("task.Interrupted() = false after sending handled SIGURG, want true")
		}

		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: batchSize},
			{Value: 0},
			{Value: 0},
		})
		if err != nil {
			return fmt.Errorf("io_uring_enter(to_submit=%d) err = %w", batchSize, err)
		}
		if n != batchSize {
			return fmt.Errorf("io_uring_enter with pending SIGURG submitted = %d, want %d", n, batchSize)
		}
		cqes, err := ring.waitN(batchSize)
		if err != nil {
			return err
		}
		if len(cqes) != batchSize {
			return fmt.Errorf("got %d CQEs, want %d", len(cqes), batchSize)
		}
		return nil
	})
}

// TestIOUringSpliceWaitsOnBlockingNonPipeEnd verifies that SPLICE between a
// non-pipe pollable file (eventfd or unix socket) and a pipe waits on the end
// that actually returned EWOULDBLOCK, not blindly on the pipe end.
func TestIOUringSpliceWaitsOnBlockingNonPipeEnd(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-splice-nonpipe")
	var (
		ring   *taskRingHelper
		evFile *vfs.FileDescription
		rPipe  int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		evFile, err = eventfd.New(task, task.Kernel().VFS(), 0, false, linux.O_RDWR)
		if err != nil {
			return err
		}
		evFD, err := task.NewFDFrom(0, evFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		var wPipe int32
		rPipe, wPipe, err = makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		// SPLICE from empty eventfd (non-pipe, not readable) into empty pipe
		// (writable!): must wait on eventfd EPOLLIN, not pipe EPOLLOUT.
		return ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			fd:       wPipe,
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   8,
			spliceFD: evFD,
			userData: 300,
		})
	})
	defer evFile.DecRef(h.k.SupervisorContext())

	// Write 8 bytes to eventfd from another goroutine after 20ms so the armed
	// SPLICE wakes via eventfd readiness and copies 8 bytes into the pipe.
	go func() {
		time.Sleep(20 * time.Millisecond)
		one := [8]byte{1}
		_, _ = evFile.Write(h.k.SupervisorContext(), usermem.BytesIOSequence(one[:]), vfs.WriteOptions{})
	}()

	h.run(t, func(task *kernel.Task) error {
		_, err := enterWithTimeout(task, ring.ringFD, h.scratch+2200, 0, 1, 500*time.Millisecond)
		if err != nil {
			return fmt.Errorf("eventfd-to-pipe splice did not wake: %w", err)
		}
		cqe, err := getUserCQE(task, ring.ringsAddr, ring.params, ring.cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 300 || cqe.Res != 8 {
			return fmt.Errorf("eventfd-to-pipe cqe = %+v, want {300 8}", cqe)
		}
		rf := task.GetFile(rPipe)
		defer rf.DecRef(task)
		var got [8]byte
		if n, err := rf.Read(task, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); err != nil || n != 8 {
			return fmt.Errorf("pipe read after splice = (%d, %v), want (8, nil)", n, err)
		}
		ring.cqHead++
		if err := putUserU32(task, ring.ringsAddr+hostarch.Addr(ring.params.CqOff.Head), ring.cqHead); err != nil {
			return err
		}
		return nil
	})

	// Symmetric case: SPLICE from non-empty pipe into a full AF_UNIX SOCK_STREAM
	// socketpair must wait on socket EPOLLOUT, not pipe EPOLLIN.
	var peerFile *vfs.FileDescription
	h.run(t, func(task *kernel.Task) error {
		svAddr := h.scratch + 2300
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM | linux.SOCK_NONBLOCK)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}
		peerFile = task.GetFile(sv[1])

		// Fill sv[0] until EAGAIN, then clear O_NONBLOCK on sv[0].
		sock0 := task.GetFile(sv[0])
		defer sock0.DecRef(task)
		chunk := make([]byte, 4096)
		for {
			_, werr := sock0.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, werr) {
				break
			}
			if werr != nil {
				return fmt.Errorf("fill sock0: %w", werr)
			}
		}
		if err := sock0.SetStatusFlags(task, task.Credentials(), 0); err != nil {
			return fmt.Errorf("clear O_NONBLOCK: %w", err)
		}

		inR, inW, err := makeFileOpsPipeFDs(task, h.scratch+2340, 0)
		if err != nil {
			return err
		}
		inWF := task.GetFile(inW)
		defer inWF.DecRef(task)
		if _, err := inWF.Write(task, usermem.BytesIOSequence([]byte("sock-ok!")), vfs.WriteOptions{}); err != nil {
			return err
		}

		return ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			fd:       sv[0],
			off:      ^uint64(0),
			addr:     ^uint64(0),
			length:   8,
			spliceFD: inR,
			userData: 301,
		})
	})
	defer peerFile.DecRef(h.k.SupervisorContext())

	go func() {
		time.Sleep(20 * time.Millisecond)
		drain := make([]byte, 65536)
		for {
			_, rerr := peerFile.Read(h.k.SupervisorContext(), usermem.BytesIOSequence(drain), vfs.ReadOptions{})
			if rerr != nil {
				break
			}
		}
	}()

	h.run(t, func(task *kernel.Task) error {
		_, err := enterWithTimeout(task, ring.ringFD, h.scratch+2400, 0, 1, 500*time.Millisecond)
		if err != nil {
			return fmt.Errorf("pipe-to-full-socket splice did not wake: %w", err)
		}
		cqe, err := getUserCQE(task, ring.ringsAddr, ring.params, ring.cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 301 || cqe.Res != 8 {
			return fmt.Errorf("pipe-to-socket cqe = %+v, want {301 8}", cqe)
		}
		return nil
	})
}

// TestIOUringHardlinkPreservedAcrossLinkTimeout verifies Linux 6.12
// io_uring/io_uring.c: A(HARDLINK) linked to LINK_TIMEOUT(IO_LINK) linked to B
// keeps B alive when LINK_TIMEOUT expires A.
func TestIOUringHardlinkPreservedAcrossLinkTimeout(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-hardlink-lt")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		rPipe, _, err := makeFileOpsPipeFDs(task, h.scratch+2048, 0)
		if err != nil {
			return err
		}
		ts := linux.DurationToTimespec(15 * time.Millisecond)
		tsAddr := h.scratch + 2100
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		bufAddr := h.scratch + 2160
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_HARDLINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, flags: linux.IOSQE_IO_LINK, addr: uint64(tsAddr), length: 1, userData: 2},
			{opcode: linux.IORING_OP_NOP, userData: 3},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(3)
		if err != nil {
			return err
		}
		seen := map[uint64]int32{}
		for _, c := range cqes {
			seen[c.UserData] = c.Res
		}
		if seen[1] != -int32(linuxerr.ECANCELED.Errno()) || seen[2] != -int32(linuxerr.ETIME.Errno()) || seen[3] != 0 {
			return fmt.Errorf("hardlink across LINK_TIMEOUT: got %+v, want 1:-ECANCELED 2:-ETIME 3:0", seen)
		}
		return nil
	})
}

// TestIOUringCloseFixedFileReturnsEBADF verifies Linux 6.12
// io_uring/openclose.c:io_close_prep returns -EBADF when IOSQE_FIXED_FILE is set.
func TestIOUringCloseFixedFileReturnsEBADF(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-close-fixed")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_CLOSE,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			userData: 7,
		})
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("CLOSE|IOSQE_FIXED_FILE Res = %d, want %d (-EBADF)", cqe.Res, -int32(linuxerr.EBADF.Errno()))
		}
		return nil
	})
}

// TestIOUringSCMRightsRejectsRingFD verifies Linux 6.12
// net/core/scm.c:scm_fp_copy refuses io_uring file descriptors in SCM_RIGHTS
// with -EINVAL at the single resolution point (control.NewSCMRights) across
// sendmsg, sendmmsg, and IORING_OP_SENDMSG, while allowing normal descriptors
// and keeping two concurrent sandboxes independent.
func TestIOUringSCMRightsRejectsRingFD(t *testing.T) {
	runOneSandbox := func(name string) error {
		h := bootIOUringTestTask(t, name)
		var testErr error
		h.run(t, func(task *kernel.Task) error {
			ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
			if err != nil {
				testErr = err
				return err
			}
			svAddr := h.scratch + 2048
			if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
				{Value: linux.AF_UNIX},
				{Value: uintptr(linux.SOCK_DGRAM)},
				{Value: 0},
				{Value: uintptr(svAddr)},
			}); err != nil {
				testErr = fmt.Errorf("socketpair: %w", err)
				return testErr
			}
			sv, err := getInt32Slice(task, svAddr, 2)
			if err != nil {
				testErr = err
				return err
			}

			rPipe, wPipe, err := makeFileOpsPipeFDs(task, h.scratch+2064, 0)
			if err != nil {
				testErr = fmt.Errorf("pipe: %w", err)
				return testErr
			}
			_ = wPipe

			dataAddr := h.scratch + 2100
			if _, err := task.CopyOutBytes(dataAddr, []byte("x")); err != nil {
				testErr = err
				return err
			}
			iovAddr := h.scratch + 2112
			var iovBuf [16]byte
			hostarch.ByteOrder.PutUint64(iovBuf[0:8], uint64(dataAddr))
			hostarch.ByteOrder.PutUint64(iovBuf[8:16], 1)
			if _, err := task.CopyOutBytes(iovAddr, iovBuf[:]); err != nil {
				testErr = err
				return err
			}

			cmsgAddr := h.scratch + 2144
			msgAddr := h.scratch + 2200
			mmsgAddr := h.scratch + 2300
			writeMsgWithFD := func(fd int32) error {
				var cmsgBuf [24]byte
				hostarch.ByteOrder.PutUint64(cmsgBuf[0:8], 20)
				hostarch.ByteOrder.PutUint32(cmsgBuf[8:12], linux.SOL_SOCKET)
				hostarch.ByteOrder.PutUint32(cmsgBuf[12:16], linux.SCM_RIGHTS)
				hostarch.ByteOrder.PutUint32(cmsgBuf[16:20], uint32(fd))
				if _, err := task.CopyOutBytes(cmsgAddr, cmsgBuf[:]); err != nil {
					return err
				}
				var msg MessageHeader64
				msg.Iov = uint64(iovAddr)
				msg.IovLen = 1
				msg.Control = uint64(cmsgAddr)
				msg.ControlLen = 20
				if _, err := msg.CopyOut(task, msgAddr); err != nil {
					return err
				}
				var mmsg multipleMessageHeader64
				mmsg.msgHdr = msg
				if _, err := mmsg.CopyOut(task, mmsgAddr); err != nil {
					return err
				}
				return nil
			}

			// 1. Plain sendmsg with ring FD returns EINVAL.
			if err := writeMsgWithFD(ring.ringFD); err != nil {
				testErr = err
				return err
			}
			_, _, sendErr := SendMsg(task, 0, arch.SyscallArguments{
				{Value: uintptr(sv[0])},
				{Value: uintptr(msgAddr)},
				{Value: 0},
			})
			if !linuxerr.Equals(linuxerr.EINVAL, sendErr) {
				testErr = fmt.Errorf("SendMsg(SCM_RIGHTS, ringFD) err = %v, want EINVAL", sendErr)
				return testErr
			}

			// 2. Plain sendmmsg with ring FD returns EINVAL.
			_, _, msendErr := SendMMsg(task, 0, arch.SyscallArguments{
				{Value: uintptr(sv[0])},
				{Value: uintptr(mmsgAddr)},
				{Value: 1},
				{Value: 0},
			})
			if !linuxerr.Equals(linuxerr.EINVAL, msendErr) {
				testErr = fmt.Errorf("SendMMsg(SCM_RIGHTS, ringFD) err = %v, want EINVAL", msendErr)
				return testErr
			}

			// 3. IORING_OP_SENDMSG with ring FD returns -EINVAL.
			cqe, err := ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_SENDMSG,
				fd:       sv[0],
				addr:     uint64(msgAddr),
				userData: 801,
			})
			if err != nil {
				testErr = err
				return err
			}
			if cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
				testErr = fmt.Errorf("IORING_OP_SENDMSG(ringFD) Res = %d, want -EINVAL", cqe.Res)
				return testErr
			}

			// 4. Normal pipe FD succeeds over both plain sendmsg and IORING_OP_SENDMSG.
			if err := writeMsgWithFD(rPipe); err != nil {
				testErr = err
				return err
			}
			if n, _, err := SendMsg(task, 0, arch.SyscallArguments{
				{Value: uintptr(sv[0])},
				{Value: uintptr(msgAddr)},
				{Value: 0},
			}); err != nil || n != 1 {
				testErr = fmt.Errorf("SendMsg(SCM_RIGHTS, pipeFD) = (%d, %v), want (1, nil)", n, err)
				return testErr
			}
			cqe, err = ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_SENDMSG,
				fd:       sv[0],
				addr:     uint64(msgAddr),
				userData: 802,
			})
			if err != nil {
				testErr = err
				return err
			}
			if cqe.Res != 1 {
				testErr = fmt.Errorf("IORING_OP_SENDMSG(pipeFD) Res = %d, want 1", cqe.Res)
				return testErr
			}
			return nil
		})
		return testErr
	}

	// Run two independent sandboxes concurrently in the same host process.
	errs := make(chan error, 2)
	for _, name := range []string{"iouring-scm-rights-a", "iouring-scm-rights-b"} {
		go func(sb string) {
			errs <- runOneSandbox(sb)
		}(name)
	}
	for range 2 {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for concurrent sandbox goroutine")
		}
	}
}
