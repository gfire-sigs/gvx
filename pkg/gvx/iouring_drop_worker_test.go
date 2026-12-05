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
	"errors"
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
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Tests in this file pin the v2.1 drop guardrails: a workerPool worker
// drops a regular-file request's file inline under a drop context that
// serves the supervisor identity and that checkpoint aborts, and an SQPOLL
// batch never drops the last creator reference on the poller.

// errDropNoIdentity reports a Release that found no credentials or kernel
// in its context.
var errDropNoIdentity = errors.New("Release context carries no credentials or kernel")

// gatedRegularFD is a regular file whose reads block until gate closes. Its
// Release checks the context as fuse's Release does: FUSE_RELEASE carries
// the context's credentials and caller, and a nil credential panics there.
// If linger is not nil, Release then waits on it as a lingering close does.
type gatedRegularFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	readStarted chan struct{}
	readOnce    sync.Once
	gate        chan struct{}

	linger          chan struct{}
	releaseStarted  chan struct{}
	identityErr     error
	lingerErr       error
	releaseFinished chan struct{}
}

func newGatedRegularFD(linger chan struct{}) *gatedRegularFD {
	return &gatedRegularFD{
		readStarted:     make(chan struct{}),
		gate:            make(chan struct{}),
		linger:          linger,
		releaseStarted:  make(chan struct{}),
		releaseFinished: make(chan struct{}),
	}
}

func (f *gatedRegularFD) block() {
	f.readOnce.Do(func() { close(f.readStarted) })
	<-f.gate
}

func (f *gatedRegularFD) PRead(gvcontext.Context, usermem.IOSequence, int64, vfs.ReadOptions) (int64, error) {
	f.block()
	return 0, nil
}

func (f *gatedRegularFD) Read(gvcontext.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	f.block()
	return 0, nil
}

func (*gatedRegularFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*gatedRegularFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFREG | 0o644}, nil
}

func (f *gatedRegularFD) Release(ctx gvcontext.Context) {
	close(f.releaseStarted)
	if auth.CredentialsFromContext(ctx) == nil || kernel.KernelFromContext(ctx) == nil {
		f.identityErr = errDropNoIdentity
	}
	if f.linger != nil {
		_, f.lingerErr = ctx.BlockWithTimeout(f.linger, true, time.Minute)
	}
	close(f.releaseFinished)
}

// installGatedRegularFD installs f in task's descriptor table. The table
// then holds the only file reference.
func installGatedRegularFD(task *kernel.Task, f *gatedRegularFD) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-gated-regular]")
	defer vd.DecRef(task)
	if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return -1, err
	}
	defer f.vfsfd.DecRef(task)
	return task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
}

// startAsyncReadOfClosedFile submits an IOSQE_ASYNC READ of f on a new ring
// of h.task and closes f's descriptor, so the request holds the last file
// reference. It returns the ring descriptor.
func startAsyncReadOfClosedFile(t *testing.T, h *ckptTaskHarness, f *gatedRegularFD, userData uint64) int32 {
	t.Helper()
	var ringFD int32
	bufAddr := h.scratch + 3*hostarch.Addr(hostarch.PageSize)
	h.run(t, func(task *kernel.Task) error {
		var (
			params              linux.IOUringParams
			ringsAddr, sqesAddr hostarch.Addr
			err                 error
		)
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		fd, err := installGatedRegularFD(task, f)
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_ASYNC,
			Fd:              fd,
			AddrOrSpliceOff: uint64(bufAddr),
			Len:             16,
			UserData:        userData,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}
		if file := task.FDTable().Remove(task, fd); file != nil {
			file.DecRef(task)
		}
		return nil
	})
	select {
	case <-f.readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the IOSQE_ASYNC READ never reached the file")
	}
	return ringFD
}

// waitOneCQE waits on h.task for one CQE of ringFD.
func waitOneCQE(t *testing.T, h *ckptTaskHarness, ringFD int32) {
	t.Helper()
	h.run(t, func(task *kernel.Task) error {
		_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1}, {Value: linux.IORING_ENTER_GETEVENTS},
		})
		return err
	})
}

// TestIOUringAsyncWorkerReleasesRegularFileWithSupervisorIdentity closes a
// regular file while an IOSQE_ASYNC READ holds it. The workerPool worker
// drops the last reference inline. The request's captured identity has
// already moved into the dropped references, so a drop under the attempt's
// workerContext finds no credentials and fuse's Release panics. The drop
// context must serve the supervisor identity.
func TestIOUringAsyncWorkerReleasesRegularFileWithSupervisorIdentity(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-worker-drop-identity")
	f := newGatedRegularFD(nil)
	ringFD := startAsyncReadOfClosedFile(t, h, f, 0x7a01)
	close(f.gate)
	select {
	case <-f.releaseFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never released the closed regular file")
	}
	if f.identityErr != nil {
		t.Fatalf("worker drop of a regular file: %v", f.identityErr)
	}
	waitOneCQE(t, h, ringFD)
	waitDrained(t, h, 1, "after the worker drop")
}

// TestIOUringPreQuiesceAbortsWorkerInlineDrop parks a workerPool worker in
// the lingering release of a regular file that it drops inline after an
// IOSQE_ASYNC READ. checkpoint quiesce must end that wait: a READ is not
// soft-interruptible after it completes, so only the drop abort reaches the
// worker. PreQuiesceForSave must therefore return promptly.
func TestIOUringPreQuiesceAbortsWorkerInlineDrop(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-prequiesce-worker-drop")
	lc := newLingerControl(t)
	f := newGatedRegularFD(lc.ch)
	ringFD := startAsyncReadOfClosedFile(t, h, f, 0x7a02)
	close(f.gate)
	select {
	case <-f.releaseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never released the closed regular file")
	}

	quiesced := make(chan error, 1)
	go func() { quiesced <- iouring.PreQuiesceForSave(context.Background(), h.k, 3*time.Second) }()
	select {
	case err := <-quiesced:
		if err != nil {
			lc.end()
			t.Fatalf("PreQuiesceForSave = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		lc.end()
		<-quiesced
		iouring.ResumeAfterSave(h.k)
		t.Fatal("PreQuiesceForSave waited for a worker lingering in an inline drop")
	}
	iouring.ResumeAfterSave(h.k)
	select {
	case <-f.releaseFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("the aborted release never returned")
	}
	if !linuxerr.Equals(linuxerr.ErrInterrupted, f.lingerErr) {
		t.Fatalf("aborted lingering release returned %v, want ErrInterrupted", f.lingerErr)
	}
	waitOneCQE(t, h, ringFD)
	waitDrained(t, h, 1, "after the aborted worker drop")
}

// readinessGateFD blocks the first Readiness call until gate closes, which
// holds an SQPOLL batch open inside an inline POLL_ADD.
type readinessGateFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	entered chan struct{}
	once    sync.Once
	gate    chan struct{}
	queue   waiter.Queue
}

func (f *readinessGateFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	f.once.Do(func() {
		close(f.entered)
		<-f.gate
	})
	return mask & waiter.ReadableEvents
}

func (f *readinessGateFD) EventRegister(e *waiter.Entry) error {
	f.queue.EventRegister(e)
	return nil
}

func (f *readinessGateFD) EventUnregister(e *waiter.Entry) { f.queue.EventUnregister(e) }

func (*readinessGateFD) Epollable() bool { return true }

func (*readinessGateFD) Release(gvcontext.Context) {}

func (*readinessGateFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*readinessGateFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFCHR | 0o666}, nil
}

// TestIOUringSQPollCreatorExitMidBatchKeepsLingerOffPoller holds an SQPOLL
// batch open while the creator exits. The creator's descriptor table holds
// a lingering socket. The batch's memory manager and descriptor table
// references then become the last ones. Dropping the table on the poller
// would run the socket's lingering release there and delay the memory
// manager behind it. The memory manager must be released while the socket
// still lingers, and Kernel.Pause must stay prompt.
func TestIOUringSQPollCreatorExitMidBatchKeepsLingerOffPoller(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-exit-mid-batch")
	lc := newLingerControl(t)
	creator := spawnCkptPeerTask(t, h)
	gate := &readinessGateFD{entered: make(chan struct{}), gate: make(chan struct{})}
	gateOpen := false
	defer func() {
		if !gateOpen {
			close(gate.gate)
		}
	}()

	var (
		creatorMM  *mm.MemoryManager
		creatorFDT *kernel.FDTable
	)
	creator.run(t, func(task *kernel.Task) error {
		creatorMM = task.MemoryManager()
		creatorFDT = task.FDTable()
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		if _, err := installLingeringFD(task, lc.file(), "[test-lingering-socket]"); err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-readiness-gate]")
		defer vd.DecRef(task)
		if err := gate.vfsfd.Init(gate, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		gateFD, err := task.NewFDFrom(0, &gate.vfsfd, kernel.FDFlags{})
		gate.vfsfd.DecRef(task)
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       gateFD,
			UserData: 0x7a03,
		}, linux.POLLIN, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the SQPOLL batch never polled the gate file")
	}

	// The creator exits while the batch holds its references, so they
	// become the last ones.
	exited := killThreadGroup(t, creator)
	deadline := time.Now().Add(5 * time.Second)
	for creatorMM.UsersCount() != 1 || creatorFDT.ReadRefs() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("creator exit left mm users=%d fdtable refs=%d, want 1 and 1 held by the batch", creatorMM.UsersCount(), creatorFDT.ReadRefs())
		}
		time.Sleep(time.Millisecond)
	}
	close(gate.gate)
	gateOpen = true

	lc.waitStarted(t, "the batch's descriptor table drop")
	deadline = time.Now().Add(3 * time.Second)
	for creatorMM.UsersCount() != 0 {
		if time.Now().After(deadline) {
			users := creatorMM.UsersCount()
			lc.end()
			<-exited
			t.Fatalf("memory manager users = %d while the socket lingers, want 0: the batch delayed it behind the linger", users)
		}
		time.Sleep(time.Millisecond)
	}
	pauseMustReturnPromptly(t, h, lc, "a lingering socket in the descriptor table of an SQPOLL batch")

	lc.end()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the creator never finished exiting")
	}
	waitDrained(t, h, 0, "after the linger ended")
}
