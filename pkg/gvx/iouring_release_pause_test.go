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

package gvx

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// injectSyscall makes h.task execute sysno as a guest system call through
// the real doSyscall path and the task run-state machine. It reports false
// if the task does not return to application mode within timeout.
func (h *ckptTaskHarness) injectSyscall(sysno uintptr, timeout time.Duration, args ...uintptr) bool {
	select {
	case h.pctx.syscallCh <- func(ac *arch.Context64) { ckptLoadSyscall(ac, sysno, args...) }:
		return true
	case <-time.After(timeout):
		return false
	}
}

// TestIOUringRingCloseWithParkedPollOnLingeringSocketDoesNotBlockPause
// verifies that ring close never drops the last reference of a guest file on
// the closing task goroutine. A parked POLL_ADD holds the last reference of
// a socket whose final release lingers; close(ring) cancels the poll at once
// (its CQE posts before close returns, as in Linux), but the lingering
// release runs as an abortable laneDrop job, so Kernel.Pause returns and a
// checkpoint succeeds by aborting the linger (Section 11.7).
func TestIOUringRingCloseWithParkedPollOnLingeringSocketDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-close-linger")
	releaseStarted := make(chan struct{})
	lingerCh := make(chan struct{})
	var lingerOnce sync.Once
	endLinger := func() { lingerOnce.Do(func() { close(lingerCh) }) }
	t.Cleanup(endLinger)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-lingering-socket]")
		defer vd.DecRef(task)
		lfd := &lingeringFD{started: releaseStarted, linger: lingerCh}
		if err := lfd.vfsfd.Init(lfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		sockFD, err := task.NewFDFrom(0, &lfd.vfsfd, kernel.FDFlags{})
		lfd.vfsfd.DecRef(task)
		if err != nil {
			return err
		}
		ring := ckptRing{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		if err := q2SubmitOne(task, &ring, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       sockFD,
			UserData: 0x7501,
		}, linux.POLLIN); err != nil {
			return err
		}
		if st := iouring.SandboxStats(h.k); st.Inflight != 1 {
			return fmt.Errorf("stats after POLL_ADD = %+v, want one parked request", st)
		}
		// The parked poll now holds the last socket reference.
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sockFD)}}); err != nil {
			return fmt.Errorf("close(socket): %w", err)
		}
		page := uint64(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, ringsAddr, page); err != nil {
			return err
		}
		return task.MemoryManager().MUnmap(task, sqesAddr, page)
	})
	select {
	case <-releaseStarted:
		t.Fatal("socket released before the ring closed; the poll did not hold the last reference")
	default:
	}

	closeDone := h.runAsync(func(task *kernel.Task) error {
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(ringFD)}})
		return err
	})
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("close(ring): %v", err)
		}
	case <-time.After(3 * time.Second):
		endLinger()
		<-closeDone
		t.Fatal("close(ring) ran the lingering socket release on the task goroutine (Kernel.Pause waits for this goroutine)")
	}
	select {
	case <-releaseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("teardown never released the socket held by the cancelled poll")
	}
	// Only the drop of the cancelled poll's socket blocks, on laneDrop under
	// an abortable dropContext: no worker runs, and Kernel.Pause returns.
	if st := iouring.SandboxStats(h.k); st.Workers != 0 || st.Inflight != 0 {
		t.Fatalf("stats while the socket release lingers = %+v, want Workers=0 Inflight=0", st)
	}
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
		h.k.Unpause()
	case <-time.After(5 * time.Second):
		endLinger()
		<-pauseDone
		h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind a lingering socket release of a closed ring")
	}

	// Quiesce aborts the lingering drop (Section 11.7), so a checkpoint
	// saves and restores the sandbox while the socket still lingers.
	restored := ckptSaveAndRestore(t, h, "iouring-close-linger")
	if st := iouring.SandboxStats(restored.k); st != (iouring.Stats{}) {
		t.Fatalf("restored stats = %+v, want zero", st)
	}
}

// ckptSaveAndRestore checkpoints h through both quiesce phases and
// Kernel.SaveTo, resumes h, and returns a kernel restored from the image.
func ckptSaveAndRestore(t *testing.T, h *ckptTaskHarness, name string) *ckptTaskHarness {
	t.Helper()
	sctx := h.k.SupervisorContext()
	h.k.Pause()
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 5*time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("PreQuiesceForSave: %v", err)
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, 5*time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("QuiesceForSave: %v", err)
	}
	var stateBuf, pagesMetaBuf, pagesBuf bufWriteCloser
	if err := h.k.SaveTo(
		sctx,
		&stateBuf,
		&pagesMetaBuf,
		stateio.NewIOWriter(&pagesBuf, 256<<10, 64, 4),
		true,
		true,
		nil,
		vfs.PrepareSaveOptions{},
		nil,
	); err != nil {
		iouring.ResumeAfterSave(h.k)
		h.k.Unpause()
		t.Fatalf("SaveTo: %v", err)
	}
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(nil)
	return restoreCkptTestKernel(t, name, stateBuf.Bytes(), pagesMetaBuf.Bytes(), pagesBuf.Bytes())
}

// TestIOUringExecCancelOfPollOnLingeringSocketDoesNotBlockPause verifies
// that execve, which cancels the requests of the execing task through
// onTaskExec on its task goroutine, never drops the last reference of a
// guest file there. The ring stays open in another process; a parked
// POLL_ADD of the execing task holds the last reference of a socket whose
// final release lingers.
func TestIOUringExecCancelOfPollOnLingeringSocketDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-exec-cancel-linger")
	releaseStarted := make(chan struct{})
	lingerCh := make(chan struct{})
	var lingerOnce sync.Once
	endLinger := func() { lingerOnce.Do(func() { close(lingerCh) }) }
	t.Cleanup(endLinger)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		ringFile  *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		return nil
	})

	peer := spawnCkptPeerTask(t, h)
	var peerRingFD, sockFD int32
	peer.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		if peerRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{}); err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-lingering-socket]")
		defer vd.DecRef(task)
		lfd := &lingeringFD{started: releaseStarted, linger: lingerCh}
		if err := lfd.vfsfd.Init(lfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		sockFD, err = task.NewFDFrom(0, &lfd.vfsfd, kernel.FDFlags{})
		lfd.vfsfd.DecRef(task)
		return err
	})
	// The SQ ring lives in the memory of task h; the peer submits through its
	// own ring descriptor, so it owns the request.
	h.run(t, func(task *kernel.Task) error {
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       sockFD,
			UserData: 0x7701,
		}, linux.POLLIN); err != nil {
			return err
		}
		return ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1)
	})
	peer.run(t, func(task *kernel.Task) error {
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(peerRingFD)}, {Value: 1}})
		if err != nil || n != 1 {
			return fmt.Errorf("peer io_uring_enter(POLL_ADD) = (%d, %w), want 1", n, err)
		}
		if st := iouring.SandboxStats(h.k); st.Inflight != 1 {
			return fmt.Errorf("stats after POLL_ADD = %+v, want one parked request", st)
		}
		// The parked poll now holds the last socket reference.
		_, err = ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sockFD)}})
		return err
	})

	pathAddr := peer.scratch + hostarch.Addr(hostarch.PageSize) + 64
	argvAddr := peer.scratch + hostarch.Addr(hostarch.PageSize) + 128
	peer.run(t, func(task *kernel.Task) error {
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/init"), 0)); err != nil {
			return err
		}
		var argv [16]byte
		hostarch.ByteOrder.PutUint64(argv[0:8], uint64(pathAddr))
		_, err := task.CopyOutBytes(argvAddr, argv[:])
		return err
	})
	if !peer.injectSyscall(ckptSysExecve, 5*time.Second, uintptr(pathAddr), uintptr(argvAddr), 0) {
		t.Fatal("peer did not reach application mode for execve")
	}
	// The peer accepts the next injected syscall only after execve and its
	// exec hook have returned.
	if !peer.injectSyscall(ckptSysGetpid, 3*time.Second) {
		endLinger()
		if !peer.injectSyscall(ckptSysGetpid, 5*time.Second) {
			t.Fatal("peer did not return to application mode after execve")
		}
		t.Fatal("execve ran the lingering socket release of a cancelled poll on the task goroutine (Kernel.Pause waits for this goroutine)")
	}
	select {
	case <-releaseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("exec cancellation never released the socket held by the poll")
	}
	// The poll completed with -ECANCELED before execve returned.
	h.run(t, func(task *kernel.Task) error {
		cqes, err := ckptReapCQEs(task, ringFD, params, ringsAddr, 1)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 0x7701 || cqes[0].Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("exec-cancelled poll CQE = %+v, want {UD=0x7701 -ECANCELED}", cqes[0])
		}
		return nil
	})

	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(5 * time.Second):
		endLinger()
		<-pauseDone
		h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind a lingering socket release of an exec-cancelled poll")
	}
	// Quiesce aborts the lingering drop on laneDrop (Section 11.7), so both
	// phases succeed while the socket still lingers.
	defer h.k.Unpause()
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 5*time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave during a lingering release = %v, want nil", err)
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, 5*time.Second); err != nil {
		t.Fatalf("QuiesceForSave during a lingering release = %v, want nil", err)
	}
	iouring.ResumeAfterSave(h.k)
}
