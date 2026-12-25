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

	"errors"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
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

// setupRegisteredRingLastRef makes h.task (task A) submit an FSYNC that
// blocks in a non-interruptible host call, then hands the ring to a peer
// process (task B). B registers the ring descriptor with
// IORING_REGISTER_RING_FDS and closes its ordinary descriptor; A unmaps the
// ring and closes its descriptor. The registered ring slot of B then holds the
// last ring reference while A's request still blocks a worker, so a hook of
// B that drops the slot runs Ring.Release on B's task goroutine. It returns
// B and a function that unblocks the worker.
func setupRegisteredRingLastRef(t *testing.T, h *ckptTaskHarness) (peer *ckptTaskHarness, release func()) {
	t.Helper()
	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	var releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(releaseSync) }) }
	// Cleanups run in reverse order: unblock the worker before the kernel
	// cleanup of bootCkptIOUringKernel kills the sandbox.
	t.Cleanup(release)

	var (
		ringFD    int32
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		ringFile  *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var (
			params linux.IOUringParams
			err    error
		)
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-uninterruptible-sync]")
		defer vd.DecRef(task)
		bfd := &uninterruptibleSyncFD{started: syncStarted, release: releaseSync}
		if err := bfd.vfsfd.Init(bfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
			UseDentryMetadata: true,
		}); err != nil {
			return err
		}
		defer bfd.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &bfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		var sqTail uint32
		if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 0x7201,
		}, 0); err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		return nil
	})
	select {
	case <-syncStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the FSYNC worker to block")
	}

	peer = spawnCkptPeerTask(t, h)
	peer.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		peerFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		// struct io_uring_rsrc_update {u32 offset = -1 (any slot); u32 resv; u64 data = fd}.
		upAddr := peer.scratch + hostarch.Addr(hostarch.PageSize)
		var up [16]byte
		hostarch.ByteOrder.PutUint32(up[0:4], ^uint32(0))
		hostarch.ByteOrder.PutUint64(up[8:16], uint64(peerFD))
		if _, err := task.CopyOutBytes(upAddr, up[:]); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, ckptSysIOUringRegister, arch.SyscallArguments{
			{Value: uintptr(peerFD)}, {Value: linux.IORING_REGISTER_RING_FDS}, {Value: uintptr(upAddr)}, {Value: 1},
		})
		if err != nil || n != 1 {
			return fmt.Errorf("IORING_REGISTER_RING_FDS = (%d, %w), want 1", n, err)
		}
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(peerFD)}}); err != nil {
			return fmt.Errorf("peer close(ring): %w", err)
		}
		return nil
	})
	h.run(t, func(task *kernel.Task) error {
		page := uint64(hostarch.PageSize)
		mm := task.MemoryManager()
		if err := mm.MUnmap(task, ringsAddr, page); err != nil {
			return fmt.Errorf("munmap rings: %w", err)
		}
		if err := mm.MUnmap(task, sqesAddr, page); err != nil {
			return fmt.Errorf("munmap sqes: %w", err)
		}
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(ringFD)}}); err != nil {
			return fmt.Errorf("close(ring): %w", err)
		}
		return nil
	})
	if st := iouring.SandboxStats(h.k); st.Rings != 1 || st.Workers != 1 {
		t.Fatalf("stats with the registered ring slot as last reference = %+v, want Rings=1 Workers=1", st)
	}
	return peer, release
}

// pauseMustReturn requires Kernel.Pause to return while the worker stays
// blocked, then requires the deferred teardown to keep the ring slot charged
// and checkpoint quiesce to report busy, and finally requires every resource
// to be released once the worker returns.
func pauseMustReturn(t *testing.T, h *ckptTaskHarness, release func(), what string) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(5 * time.Second):
		release()
		<-pauseDone
		h.k.Unpause()
		t.Fatalf("Kernel.Pause blocked behind %s dropping the last ring reference while a worker was blocked", what)
	}
	if st := iouring.SandboxStats(h.k); st.Rings != 1 || st.Workers != 1 {
		h.k.Unpause()
		t.Fatalf("stats during deferred teardown = %+v, want Rings=1 Workers=1", st)
	}
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		h.k.Unpause()
		t.Fatalf("PreQuiesceForSave during deferred teardown = %v, want ErrBusy", err)
	}
	h.k.Unpause()

	release()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if st.Rings == 0 && st.Inflight == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ring teardown did not release accounting: stats=%+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestIOUringTaskExitDropsRegisteredRingWithBlockedWorkerDoesNotBlockPause
// verifies that task exit, which drops registered ring descriptors through
// onTaskExit with the supervisor context on the task goroutine, never waits
// for a worker of another task blocked in a non-interruptible host call.
func TestIOUringTaskExitDropsRegisteredRingWithBlockedWorkerDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-exit-regring-pause")
	peer, release := setupRegisteredRingLastRef(t, h)
	if err := h.k.SendExternalSignalThreadGroup(peer.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL peer: %v", err)
	}
	// Wait until the exit hook has finished on the peer task goroutine; a
	// Kernel.Pause issued earlier could stop the peer before the hook runs.
	// A Release that waits for the worker keeps the goroutine alive here,
	// and Kernel.Pause would wait for it the same way.
	exited := make(chan struct{})
	go func() {
		peer.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		release()
		<-exited
		t.Fatal("task exit blocked dropping the last ring reference while a worker of the ring was blocked (Kernel.Pause waits for this goroutine)")
	}
	pauseMustReturn(t, h, release, "task exit")
}

// TestIOUringTaskExecDropsRegisteredRingWithBlockedWorkerDoesNotBlockPause
// verifies that a real execve, which drops registered ring descriptors
// through onTaskExec with the supervisor context on the task goroutine,
// never waits for a worker of another task blocked in a non-interruptible
// host call.
func TestIOUringTaskExecDropsRegisteredRingWithBlockedWorkerDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-exec-regring-pause")
	peer, release := setupRegisteredRingLastRef(t, h)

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
	// exec hook have returned. A Release that waits for the worker keeps the
	// goroutine in the hook, and Kernel.Pause would wait for it the same way.
	if !peer.injectSyscall(ckptSysGetpid, 5*time.Second) {
		release()
		if !peer.injectSyscall(ckptSysGetpid, 5*time.Second) {
			t.Fatal("peer did not return to application mode after execve")
		}
		t.Fatal("execve blocked dropping the last ring reference while a worker of the ring was blocked (Kernel.Pause waits for this goroutine)")
	}
	pauseMustReturn(t, h, release, "execve")
}

// sqPollStalledStatRing is an SQPOLL ring of h.task whose poller is blocked in
// a stalled Stat while it classifies an FSYNC.
type sqPollStalledStatRing struct {
	ringFD    int32
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	release   func()
}

// setupSQPollStalledStat creates an SQPOLL ring on h.task (the poller
// creator) and submits an FSYNC on a stalledStatFD, then waits until the poller
// blocks in Stat during classification.
func setupSQPollStalledStat(t *testing.T, h *ckptTaskHarness) *sqPollStalledStatRing {
	t.Helper()
	statStarted := make(chan struct{})
	releaseStat := make(chan struct{})
	var releaseOnce sync.Once
	sr := &sqPollStalledStatRing{release: func() { releaseOnce.Do(func() { close(releaseStat) }) }}
	// Cleanups run in reverse order: unblock the poller before the kernel
	// cleanup of bootCkptIOUringKernel kills the sandbox.
	t.Cleanup(sr.release)

	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		sr.ringFD, sr.ringsAddr, sr.sqesAddr = ringFD, ringsAddr, sqesAddr
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-stat]")
		defer vd.DecRef(task)
		sfd := &stalledStatFD{started: statStarted, release: releaseStat}
		if err := sfd.vfsfd.Init(sfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		defer sfd.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &sfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 0x7301,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		// The poller may already sleep with IORING_SQ_NEED_WAKEUP.
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	select {
	case <-statStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the SQPOLL poller to block in Stat")
	}
	if st := iouring.SandboxStats(h.k); st.Rings != 1 || st.SQPollRings != 1 || st.Workers != 0 {
		t.Fatalf("stats with the poller blocked in Stat = %+v, want Rings=1 SQPollRings=1 Workers=0", st)
	}
	return sr
}

// sqPollStallPauseMustReturn requires Kernel.Pause to return while the poller
// stays blocked in Stat, checkpoint quiesce to report busy, and every
// resource to be released once Stat returns.
func sqPollStallPauseMustReturn(t *testing.T, h *ckptTaskHarness, sr *sqPollStalledStatRing, what string) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(5 * time.Second):
		sr.release()
		<-pauseDone
		h.k.Unpause()
		t.Fatalf("Kernel.Pause blocked behind %s while the SQPOLL poller was blocked in Stat", what)
	}
	err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond)
	if err == nil {
		if err = iouring.QuiesceForSave(context.Background(), h.k, 100*time.Millisecond); err == nil {
			iouring.ResumeAfterSave(h.k)
		}
	}
	h.k.Unpause()
	if !errors.Is(err, iouring.ErrBusy) {
		t.Fatalf("checkpoint quiesce with the poller blocked in Stat = %v, want ErrBusy", err)
	}

	sr.release()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if st.Rings == 0 && st.SQPollRings == 0 && st.Inflight == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ring and poller were not released after Stat returned: stats=%+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestIOUringSQPollStalledStatCreatorExitDoesNotBlockPause verifies that the
// exit of the poller creator never joins a poller blocked in a host call
// during request classification (onSQPollTaskExit).
func TestIOUringSQPollStalledStatCreatorExitDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-stat-exit")
	sr := setupSQPollStalledStat(t, h)
	if err := h.k.SendExternalSignalThreadGroup(h.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		h.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		sr.release()
		<-exited
		t.Fatal("creator exit blocked joining an SQPOLL poller stalled in Stat (Kernel.Pause waits for this goroutine)")
	}
	sqPollStallPauseMustReturn(t, h, sr, "creator exit")
}

// TestIOUringSQPollStalledStatCreatorExecDoesNotBlockPause verifies that a real
// execve by the poller creator never joins a poller blocked in a host call
// during request classification (onSQPollTaskExec).
func TestIOUringSQPollStalledStatCreatorExecDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-stat-exec")
	sr := setupSQPollStalledStat(t, h)
	pathAddr := h.scratch + hostarch.Addr(hostarch.PageSize) + 64
	argvAddr := h.scratch + hostarch.Addr(hostarch.PageSize) + 128
	h.run(t, func(task *kernel.Task) error {
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/init"), 0)); err != nil {
			return err
		}
		var argv [16]byte
		hostarch.ByteOrder.PutUint64(argv[0:8], uint64(pathAddr))
		_, err := task.CopyOutBytes(argvAddr, argv[:])
		return err
	})
	if !h.injectSyscall(ckptSysExecve, 5*time.Second, uintptr(pathAddr), uintptr(argvAddr), 0) {
		t.Fatal("task did not reach application mode for execve")
	}
	if !h.injectSyscall(ckptSysGetpid, 5*time.Second) {
		sr.release()
		if !h.injectSyscall(ckptSysGetpid, 5*time.Second) {
			t.Fatal("task did not return to application mode after execve")
		}
		t.Fatal("creator execve blocked joining an SQPOLL poller stalled in Stat (Kernel.Pause waits for this goroutine)")
	}
	sqPollStallPauseMustReturn(t, h, sr, "creator execve")
}

// TestIOUringSQPollStalledStatRingCloseDoesNotBlockPause verifies that closing
// an SQPOLL ring whose poller is blocked in a host call returns at once. The
// stalled batch holds a ring reference (Invariant P-1), so Release runs on the
// poller after Stat returns rather than on the closing task.
func TestIOUringSQPollStalledStatRingCloseDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-stat-close")
	sr := setupSQPollStalledStat(t, h)
	page := uint64(hostarch.PageSize)
	closeDone := h.runAsync(func(task *kernel.Task) error {
		mm := task.MemoryManager()
		if err := mm.MUnmap(task, sr.ringsAddr, page); err != nil {
			return fmt.Errorf("munmap rings: %w", err)
		}
		if err := mm.MUnmap(task, sr.sqesAddr, page); err != nil {
			return fmt.Errorf("munmap sqes: %w", err)
		}
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sr.ringFD)}})
		return err
	})
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("close(ring): %v", err)
		}
	case <-time.After(5 * time.Second):
		sr.release()
		<-closeDone
		t.Fatal("close(ring) blocked joining an SQPOLL poller stalled in Stat (Kernel.Pause waits for this goroutine)")
	}
	sqPollStallPauseMustReturn(t, h, sr, "ring close")
}

// pauseMustReturnWhileBusy requires Kernel.Pause to return and checkpoint
// quiesce to report busy while a deferred ring teardown blocks, then
// requires every ring resource to be released once unblock runs. With
// phase1, PreQuiesceForSave itself must report busy.
func pauseMustReturnWhileBusy(t *testing.T, h *ckptTaskHarness, unblock func(), what string, phase1 bool) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(5 * time.Second):
		unblock()
		<-pauseDone
		h.k.Unpause()
		t.Fatalf("Kernel.Pause blocked behind %s", what)
	}
	quiesceErr := make(chan error, 1)
	go func() {
		err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond)
		if err == nil && phase1 {
			iouring.ResumeAfterSave(h.k)
			quiesceErr <- fmt.Errorf("PreQuiesceForSave returned nil")
			return
		}
		if err == nil {
			if err = iouring.QuiesceForSave(context.Background(), h.k, 100*time.Millisecond); err == nil {
				iouring.ResumeAfterSave(h.k)
			}
		}
		quiesceErr <- err
	}()
	select {
	case err := <-quiesceErr:
		if !errors.Is(err, iouring.ErrBusy) {
			unblock()
			h.k.Unpause()
			t.Fatalf("checkpoint quiesce during %s = %v, want ErrBusy", what, err)
		}
	case <-time.After(3 * time.Second):
		unblock()
		<-quiesceErr
		h.k.Unpause()
		t.Fatalf("checkpoint quiesce hung during %s", what)
	}
	h.k.Unpause()

	unblock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if st.Rings == 0 && st.Inflight == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ring teardown did not release accounting after %s: stats=%+v", what, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// blockingReadFD models a host file whose read blocks in a non-interruptible
// host call: Read ignores ctx and returns only after release closes.
type blockingReadFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	started chan struct{}
	release chan struct{}
}

func (*blockingReadFD) Release(gvcontext.Context) {}

func (*blockingReadFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*blockingReadFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFREG | 0o644}, nil
}

func (f *blockingReadFD) Read(gvcontext.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	close(f.started)
	<-f.release
	return 0, nil
}

func (f *blockingReadFD) PRead(ctx gvcontext.Context, dst usermem.IOSequence, _ int64, opts vfs.ReadOptions) (int64, error) {
	return f.Read(ctx, dst, opts)
}

// testLastTaskExitWithBlockedReadReleasesMM runs the narrowed L-1 case: the
// only task of a thread group submits a READ that blocks in a
// non-interruptible host call, optionally unmaps and closes the ring, and is
// killed. Exit and Kernel.Pause must not wait for the read, checkpoint
// quiesce must report busy (never hang) while the read pins the exited
// thread group's MM, and the MM must be released as soon as the read returns.
func testLastTaskExitWithBlockedReadReleasesMM(t *testing.T, closeRingFirst bool) {
	h := bootCkptIOUringKernel(t, "iouring-exit-blocked-read")
	readStarted := make(chan struct{})
	releaseRead := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRead) }) }
	t.Cleanup(release)

	peer := spawnCkptPeerTask(t, h)
	var peerMM *mm.MemoryManager
	peer.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, peer.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-blocking-read]")
		defer vd.DecRef(task)
		bfd := &blockingReadFD{started: readStarted, release: releaseRead}
		if err := bfd.vfsfd.Init(bfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		defer bfd.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &bfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		var sqTail uint32
		if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              fileFD,
			AddrOrSpliceOff: uint64(peer.scratch + 2*hostarch.Addr(hostarch.PageSize)),
			Len:             8,
			UserData:        0x7601,
		}, 0); err != nil {
			return err
		}
		select {
		case <-readStarted:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timed out waiting for the READ worker to block")
		}
		peerMM = task.MemoryManager()
		if !closeRingFirst {
			return nil
		}
		page := uint64(hostarch.PageSize)
		if err := peerMM.MUnmap(task, ringsAddr, page); err != nil {
			return err
		}
		if err := peerMM.MUnmap(task, sqesAddr, page); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(ringFD)}})
		return err
	})

	if err := h.k.SendExternalSignalThreadGroup(peer.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL peer: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		peer.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		release()
		<-exited
		t.Fatal("last-task exit waited for a READ blocked in a non-interruptible host call")
	}
	if n := peerMM.UsersCount(); n <= 0 {
		t.Fatalf("MM users after exit with a blocked READ = %d, want the request's pin (> 0)", n)
	}

	pauseMustReturnWhileBusy(t, h, release, "last-task exit with a blocked READ", false)

	deadline := time.Now().Add(5 * time.Second)
	for peerMM.UsersCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("exited thread group's MM users = %d after the READ returned, want 0", peerMM.UsersCount())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestIOUringLastTaskExitAfterRingCloseWithBlockedReadReleasesMM covers a
// ring that the last task closed before exit, so the exit scan cannot reach
// it (its reference count is zero) and the deferred teardown owns it.
func TestIOUringLastTaskExitAfterRingCloseWithBlockedReadReleasesMM(t *testing.T) {
	testLastTaskExitWithBlockedReadReleasesMM(t, true)
}

// TestIOUringLastTaskExitWithMappedRingAndBlockedReadReleasesMM covers a
// ring that is still mapped and open at exit, which the exit scan cancels.
func TestIOUringLastTaskExitWithMappedRingAndBlockedReadReleasesMM(t *testing.T) {
	testLastTaskExitWithBlockedReadReleasesMM(t, false)
}

// uninterruptibleSyncFD models a host file whose fsync blocks in a
// non-interruptible host call: Sync ignores ctx cancellation and returns only
// after release closes.
type uninterruptibleSyncFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	started chan struct{}
	release chan struct{}
}

func (*uninterruptibleSyncFD) Release(gvcontext.Context) {}

func (f *uninterruptibleSyncFD) Sync(gvcontext.Context, vfs.SyncOptions) error {
	close(f.started)
	<-f.release
	return nil
}

// blockedFsyncRing is a ring whose FSYNC worker blocks in an uninterruptible
// Sync until the test releases it.
type blockedFsyncRing struct {
	ringFD    int32
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
}

// submitBlockedFsync sets up a ring and submits FSYNC on an
// uninterruptibleSyncFD that reports started and waits for release.
func submitBlockedFsync(t *testing.T, h *ckptTaskHarness, started, release chan struct{}) blockedFsyncRing {
	t.Helper()
	var r blockedFsyncRing
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		r = blockedFsyncRing{ringFD: ringFD, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-uninterruptible-sync]")
		defer vd.DecRef(task)
		bfd := &uninterruptibleSyncFD{started: started, release: release}
		if err := bfd.vfsfd.Init(bfd, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
			UseDentryMetadata: true,
		}); err != nil {
			return err
		}
		defer bfd.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &bfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 0x7101,
		}
		var sqTail uint32
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, 0)
	})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the FSYNC worker to block")
	}
	return r
}

// closeRingAsync unmaps the ring regions and closes the last ring
// descriptor, so close(2) runs Ring.Release on the task goroutine.
func closeRingAsync(h *ckptTaskHarness, r blockedFsyncRing) <-chan error {
	page := uint64(hostarch.PageSize)
	return h.runAsync(func(task *kernel.Task) error {
		mm := task.MemoryManager()
		if err := mm.MUnmap(task, r.ringsAddr, page); err != nil {
			return fmt.Errorf("munmap rings: %w", err)
		}
		if err := mm.MUnmap(task, r.sqesAddr, page); err != nil {
			return fmt.Errorf("munmap sqes: %w", err)
		}
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(r.ringFD)}})
		return err
	})
}

// pauseDuringDeferredTeardown requires Kernel.Pause to return while the
// worker stays blocked. Both quiesce phases must then fail with ErrBusy
// instead of ignoring the closing ring. The kernel is unpaused on return.
func pauseDuringDeferredTeardown(t *testing.T, h *ckptTaskHarness, release func()) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(5 * time.Second):
		release()
		<-pauseDone
		h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind a task closing a ring with a non-interruptibly blocked worker")
	}
	defer h.k.Unpause()
	if st := iouring.SandboxStats(h.k); st.Rings != 1 || st.Workers != 1 {
		t.Fatalf("stats during deferred teardown = %+v, want Rings=1 Workers=1 (slot held until release)", st)
	}
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		t.Fatalf("PreQuiesceForSave during deferred teardown = %v, want ErrBusy", err)
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, 100*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		t.Fatalf("QuiesceForSave during deferred teardown = %v, want ErrBusy", err)
	}
}

// quiesceAfterTeardown requires both checkpoint quiesce phases to succeed
// once the ring teardown has finished.
func quiesceAfterTeardown(t *testing.T, h *ckptTaskHarness) {
	t.Helper()
	h.k.Pause()
	defer h.k.Unpause()
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave after teardown = %v, want nil", err)
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, time.Second); err != nil {
		iouring.ResumeAfterSave(h.k)
		t.Fatalf("QuiesceForSave after teardown = %v, want nil", err)
	}
	iouring.ResumeAfterSave(h.k)
}

// TestIOUringRingCloseWithBlockedWorkerDoesNotBlockPause verifies that a task
// closing a ring whose worker is blocked in a non-interruptible host call
// does not block Kernel.Pause. The deferred ring teardown stays visible to
// checkpoint quiesce (ErrBusy) and keeps the ring slot charged until the
// worker returns, then releases every resource.
func TestIOUringRingCloseWithBlockedWorkerDoesNotBlockPause(t *testing.T) {
	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSync) }) }

	h := bootCkptIOUringKernel(t, "iouring-release-pause")
	// Cleanups run in reverse order: unblock the worker before the kernel
	// cleanup of bootCkptIOUringKernel kills the sandbox.
	t.Cleanup(release)

	r := submitBlockedFsync(t, h, syncStarted, releaseSync)
	closeDone := closeRingAsync(h, r)
	closeReturned := false
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("close(ring): %v", err)
		}
		closeReturned = true
	case <-time.After(2 * time.Second):
		// Keep going: Kernel.Pause below reports the hang.
	}

	pauseDuringDeferredTeardown(t, h, release)
	if !closeReturned {
		t.Error("close(ring) blocked while a worker of the ring was blocked")
	}
	release()
	if !closeReturned {
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("close(ring): %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("close(ring) did not return after the worker was released")
		}
	}
	waitDrained(t, h, 0, "after ring teardown")
	quiesceAfterTeardown(t, h)
}

// TestIOUringPreQuiesceBusyOnActiveRingTeardown closes a ring whose parked
// shared FUTEX_WAIT cannot finish fm.WaitComplete, because another process
// holds the futex bucket mutex in a blocked page fault. The close settles
// the watcher, which stays blocked and holds the ring's teardown reference.
// No worker runs, and ring snapshots skip the closed ring. Phase 1 must
// report busy at its deadline, so Kernel.Pause does not freeze the guest for
// the whole phase 2 timeout. Once the fault returns, the teardown finishes
// and phase 1 succeeds.
func TestIOUringPreQuiesceBusyOnActiveRingTeardown(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-prequiesce-teardown", 0, false)
	page := uint64(hostarch.PageSize)
	c.owner.run(t, func(task *kernel.Task) error {
		mm := task.MemoryManager()
		if err := mm.MUnmap(task, c.ringsAddr, page); err != nil {
			return fmt.Errorf("munmap rings: %w", err)
		}
		if err := mm.MUnmap(task, c.sqesAddr, page); err != nil {
			return fmt.Errorf("munmap sqes: %w", err)
		}
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(c.ringFD)}})
		return err
	})
	if st := iouring.SandboxStats(c.h.k); st.Workers != 0 {
		t.Fatalf("stats after close = %+v, want Workers=0", st)
	}
	if err := iouring.PreQuiesceForSave(context.Background(), c.h.k, 100*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		if err == nil {
			iouring.ResumeAfterSave(c.h.k)
		}
		c.release()
		t.Fatalf("PreQuiesceForSave with a pending ring teardown = %v, want ErrBusy", err)
	}

	c.release()
	if err := iouring.PreQuiesceForSave(context.Background(), c.h.k, 5*time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave after the teardown can finish = %v, want nil", err)
	}
	iouring.ResumeAfterSave(c.h.k)
}
