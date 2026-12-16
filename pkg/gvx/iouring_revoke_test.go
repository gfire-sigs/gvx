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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// stalledStatSyncFD stalls its first Stat until releaseStat closes and blocks
// every Sync until releaseSync closes, ignoring ctx like a host call.
type stalledStatSyncFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	statOnce    sync.Once
	statStarted chan struct{}
	releaseStat chan struct{}
	syncOnce    sync.Once
	syncStarted chan struct{}
	releaseSync chan struct{}
}

func (*stalledStatSyncFD) Release(gvcontext.Context) {}

func (*stalledStatSyncFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (f *stalledStatSyncFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	f.statOnce.Do(func() { close(f.statStarted) })
	<-f.releaseStat
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}

func (f *stalledStatSyncFD) Sync(gvcontext.Context, vfs.SyncOptions) error {
	f.syncOnce.Do(func() { close(f.syncStarted) })
	<-f.releaseSync
	return nil
}

// execInit makes h.task call execve("/init") and waits until it returns to
// application mode, which happens only after the exec hook returned.
func execInit(t *testing.T, h *ckptTaskHarness) {
	t.Helper()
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
		t.Fatal("task did not return to application mode after execve")
	}
}

// sqPollAdmissionRing is an SQPOLL ring whose poller is blocked in Stat while
// it classifies an FSYNC submitted by creator. h (init) holds the ring open.
type sqPollAdmissionRing struct {
	creator     *ckptTaskHarness
	f           *stalledStatSyncFD
	releaseStat func()
}

func setupSQPollAdmissionRing(t *testing.T, h *ckptTaskHarness) *sqPollAdmissionRing {
	t.Helper()
	f := &stalledStatSyncFD{
		statStarted: make(chan struct{}),
		releaseStat: make(chan struct{}),
		syncStarted: make(chan struct{}),
		releaseSync: make(chan struct{}),
	}
	var statOnce, syncOnce sync.Once
	releaseStat := func() { statOnce.Do(func() { close(f.releaseStat) }) }
	releaseSync := func() { syncOnce.Do(func() { close(f.releaseSync) }) }
	// Cleanups run in reverse order: unblock the file before the kernel
	// cleanup of bootCkptIOUringKernel kills the sandbox.
	t.Cleanup(releaseSync)
	t.Cleanup(releaseStat)

	creator := spawnCkptPeerTask(t, h)
	var ringFile *vfs.FileDescription
	creator.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-stat-sync]")
		defer vd.DecRef(task)
		if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		defer f.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 0x7401,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		_, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		return err
	})
	select {
	case <-f.statStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the SQPOLL poller to block in Stat")
	}
	return &sqPollAdmissionRing{creator: creator, f: f, releaseStat: releaseStat}
}

// requireRefused releases the stalled Stat and requires that the FSYNC never
// reaches a worker and that the open ring ends with no inflight request.
func (s *sqPollAdmissionRing) requireRefused(t *testing.T, h *ckptTaskHarness, event string) {
	t.Helper()
	s.releaseStat()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case <-s.f.syncStarted:
			t.Fatalf("FSYNC joined the ring after the creator %s and runs pinning its address space: stats=%+v", event, iouring.SandboxStats(h.k))
		default:
		}
		st := iouring.SandboxStats(h.k)
		if st.Inflight == 0 && st.Workers == 0 && st.Rings == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats after the creator %s = %+v, want no inflight request on the open ring", event, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-s.f.syncStarted:
		t.Fatalf("FSYNC reached a worker after the creator %s", event)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestIOUringSQPollBatchAdmittedAcrossCreatorExitIsRefused covers an SQPOLL
// batch that passed its stop check and blocks in request classification
// while the creator thread group exits. The exit sweep runs before the
// request registers, and a peer keeps the ring open. When classification
// resumes, the request must not register: it would pin the exited creator's
// address space and descriptor table in a worker that nothing cancels.
func TestIOUringSQPollBatchAdmittedAcrossCreatorExitIsRefused(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-admission-exit")
	s := setupSQPollAdmissionRing(t, h)
	killAndWait(t, s.creator)
	s.requireRefused(t, h, "exited")
}

// TestIOUringSQPollBatchAdmittedAcrossCreatorExecIsRefused is the execve
// form of TestIOUringSQPollBatchAdmittedAcrossCreatorExitIsRefused: the
// creator thread group calls execve while its poller blocks in
// classification.
func TestIOUringSQPollBatchAdmittedAcrossCreatorExecIsRefused(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-admission-exec")
	s := setupSQPollAdmissionRing(t, h)
	execInit(t, s.creator)
	s.requireRefused(t, h, "called execve")
}

// hardLinkedWriteRing is a ring of h.task with an FSYNC blocked in a worker,
// hard-linked to a one-byte WRITE into a pipe. The test holds the ring and the
// pipe read end.
type hardLinkedWriteRing struct {
	h        *ckptTaskHarness
	ringFile *vfs.FileDescription
	rFile    *vfs.FileDescription
	release  func()
}

func setupHardLinkedWriteRing(t *testing.T, h *ckptTaskHarness) *hardLinkedWriteRing {
	t.Helper()
	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSync) }) }
	t.Cleanup(release)

	s := &hardLinkedWriteRing{h: h, release: release}
	bufAddr := h.scratch + 2*hostarch.Addr(hostarch.PageSize)
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		s.ringFile = task.GetFile(ringFD)
		_, wfd, rFile, wFile, err := ckptMakePipeFDs(task, h.scratch+640)
		if err != nil {
			return err
		}
		wFile.DecRef(task)
		s.rFile = rFile
		if _, err := task.CopyOutBytes(bufAddr, []byte{'x'}); err != nil {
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
		syncFD, err := task.NewFDFrom(0, &bfd.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Flags:    linux.IOSQE_IO_HARDLINK,
			Fd:       syncFD,
			UserData: 0x7501,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Fd:               wfd,
			AddrOrSpliceOff:  uint64(bufAddr),
			Len:              1,
			OffOrAddrOrCmdOp: ^uint64(0),
			UserData:         0x7502,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		})
		return err
	})
	t.Cleanup(func() {
		sctx := h.k.SupervisorContext()
		s.ringFile.DecRef(sctx)
		s.rFile.DecRef(sctx)
	})
	select {
	case <-syncStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the FSYNC worker to block")
	}
	return s
}

// pipeBytes reads what the linked WRITE put into the pipe without blocking.
func (s *hardLinkedWriteRing) pipeBytes() int {
	var buf [8]byte
	n, _ := s.rFile.Read(s.h.k.SupervisorContext(), usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	return int(n)
}

// TestIOUringRunningWorkerLinkSuccessorRefusedAfterTaskExec covers a hard
// link from a request that already runs on a worker when its owner calls
// execve. The exec sweep cannot stop the running head, and a hard link
// continues past a cancelled head. The successor was bound before the exec,
// so it must complete with ECANCELED and never write through the pre-exec
// address space and descriptor table. A second sandbox runs the same chain
// without execve at the same time, and its successor must still run.
func TestIOUringRunningWorkerLinkSuccessorRefusedAfterTaskExec(t *testing.T) {
	hExec := bootCkptIOUringKernel(t, "iouring-link-exec-a")
	hKeep := bootCkptIOUringKernel(t, "iouring-link-exec-b")
	sExec := setupHardLinkedWriteRing(t, hExec)
	sKeep := setupHardLinkedWriteRing(t, hKeep)

	execInit(t, hExec)
	sExec.release()
	sKeep.release()

	deadline := time.Now().Add(5 * time.Second)
	kept := 0
	for kept == 0 {
		kept = sKeep.pipeBytes()
		if kept == 0 && time.Now().After(deadline) {
			t.Fatalf("successor in the sandbox without execve did not write: stats=%+v", iouring.SandboxStats(hKeep.k))
		}
		time.Sleep(5 * time.Millisecond)
	}
	for {
		if n := sExec.pipeBytes(); n != 0 {
			t.Fatalf("hard-linked successor wrote %d byte(s) after its owner called execve", n)
		}
		st := iouring.SandboxStats(hExec.k)
		if st.Inflight == 0 && st.Workers == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats after execve = %+v, want no inflight request", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := sExec.pipeBytes(); n != 0 {
		t.Fatalf("hard-linked successor wrote %d byte(s) after its owner called execve", n)
	}
}
