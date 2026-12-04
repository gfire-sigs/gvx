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
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Tests in this file pin where the engine drops request references. A drop
// on a task goroutine runs under that task, so a signal or Kernel.Pause ends
// a blocking release. Every other drop runs on the sandbox lifecycle pool:
// memory managers and descriptor tables on lanePin, files on laneDrop. A
// lingering socket release therefore never delays another request's memory
// manager or descriptor table, and never blocks a task goroutine that does
// not own it.

// runAsync runs fn as task work on h.task and returns a channel that receives
// fn's error when it returns. Unlike run, it does not wait.
func (h *ckptTaskHarness) runAsync(fn func(*kernel.Task) error) <-chan error {
	done := make(chan error, 1)
	h.task.RegisterWork(ckptTestTaskWork(func(task *kernel.Task) {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("task panicked: %v", r)
			}
		}()
		done <- fn(task)
	}))
	h.pctx.Interrupt()
	return done
}

// lingeringFD models a TCP socket with SO_LINGER whose peer leaves a FIN
// outstanding. Its final Release blocks in ctx.BlockWithTimeout as netstack
// sock.Release does; under the supervisor context, Kernel.Pause cannot
// interrupt that wait.
type lingeringFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	started chan struct{}
	linger  chan struct{}

	// queue and ready let a test make the file readable.
	queue waiter.Queue
	ready atomic.Bool
}

func (f *lingeringFD) Release(ctx gvcontext.Context) {
	close(f.started)
	_, _ = ctx.BlockWithTimeout(f.linger, true, time.Minute)
}

func (*lingeringFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*lingeringFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFSOCK | 0o777}, nil
}

func (f *lingeringFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if f.ready.Load() {
		return mask & waiter.ReadableEvents
	}
	return 0
}

func (f *lingeringFD) EventRegister(e *waiter.Entry) error {
	f.queue.EventRegister(e)
	return nil
}

func (f *lingeringFD) EventUnregister(e *waiter.Entry) { f.queue.EventUnregister(e) }

// becomeReady makes f readable and wakes its waiters.
func (f *lingeringFD) becomeReady() {
	f.ready.Store(true)
	f.queue.Notify(waiter.ReadableEvents)
}

func (*lingeringFD) Epollable() bool { return true }

// installLingeringFD installs a new lingeringFD in task's descriptor table and
// returns its descriptor. The table then holds the only file reference.
func installLingeringFD(task *kernel.Task, f *lingeringFD, name string) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry(name)
	defer vd.DecRef(task)
	if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return -1, err
	}
	defer f.vfsfd.DecRef(task)
	return task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
}

// lingerControl lets a test end a modeled linger once.
type lingerControl struct {
	started chan struct{}
	ch      chan struct{}
	once    sync.Once
}

func newLingerControl(t *testing.T) *lingerControl {
	lc := &lingerControl{started: make(chan struct{}), ch: make(chan struct{})}
	t.Cleanup(lc.end)
	return lc
}

func (lc *lingerControl) end() { lc.once.Do(func() { close(lc.ch) }) }

func (lc *lingerControl) file() *lingeringFD {
	return &lingeringFD{started: lc.started, linger: lc.ch}
}

// waitStarted waits for the modeled release to start.
func (lc *lingerControl) waitStarted(t *testing.T, what string) {
	t.Helper()
	select {
	case <-lc.started:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s never released the lingering file", what)
	}
}

// quietLingeringFD returns a lingeringFD that never becomes ready and
// releases at once.
func quietLingeringFD() *lingeringFD {
	noLinger := make(chan struct{})
	close(noLinger)
	return &lingeringFD{started: make(chan struct{}), linger: noLinger}
}

// killThreadGroup sends SIGKILL to h's thread group without waiting.
// The returned channel closes when the thread group exits.
func killThreadGroup(t *testing.T, h *ckptTaskHarness) <-chan struct{} {
	t.Helper()
	if err := h.k.SendExternalSignalThreadGroup(h.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		h.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	return exited
}

// killThreadGroupAndWait sends SIGKILL to h's thread group and waits for it
// to exit.
func killThreadGroupAndWait(t *testing.T, h *ckptTaskHarness) {
	t.Helper()
	select {
	case <-killThreadGroup(t, h):
	case <-time.After(10 * time.Second):
		t.Fatal("thread group did not exit after SIGKILL")
	}
}

// waitDrained waits until the sandbox has rings rings and no inflight
// request or worker.
func waitDrained(t *testing.T, h *ckptTaskHarness, rings int, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if st.Rings == rings && st.Inflight == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats %s = %+v, want Rings=%d Inflight=0 Workers=0", what, st, rings)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// pauseMustReturnPromptly requires Kernel.Pause to return within 3 s while a
// modeled linger runs.
func pauseMustReturnPromptly(t *testing.T, h *ckptTaskHarness, lc *lingerControl, what string) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(3 * time.Second):
		lc.end()
		<-pauseDone
		h.k.Unpause()
		t.Fatalf("Kernel.Pause blocked behind %s", what)
	}
	h.k.Unpause()
}

// lingeringPoll is a ring of h.task with a POLL_ADD parked on a lingering
// file whose descriptor is closed, so the poll holds the last reference.
type lingeringPoll struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	file      *lingeringFD
	lc        *lingerControl
}

func setupLingeringPoll(t *testing.T, h *ckptTaskHarness, userData uint64) *lingeringPoll {
	t.Helper()
	lp := &lingeringPoll{lc: newLingerControl(t)}
	h.run(t, func(task *kernel.Task) error {
		var err error
		lp.ringFD, lp.params, lp.ringsAddr, lp.sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		lp.file = lp.lc.file()
		sockFD, err := installLingeringFD(task, lp.file, "[test-lingering-socket]")
		if err != nil {
			return err
		}
		if err := q2SubmitOne(task, lp.ringFD, lp.params, lp.ringsAddr, lp.sqesAddr, &lp.sqTail, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       sockFD,
			UserData: userData,
		}, linux.POLLIN); err != nil {
			return err
		}
		if st := iouring.SandboxStats(h.k); st.Inflight != 1 {
			return fmt.Errorf("stats after POLL_ADD = %+v, want one parked request", st)
		}
		_, err = ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sockFD)}})
		return err
	})
	return lp
}

// TestIOUringAsyncCancelLingeringReleaseIsInterruptible verifies that an
// explicit ASYNC_CANCEL whose target holds the last reference of a lingering
// file drops it under the task's interruptible context, so Kernel.Pause
// interrupts the linger as a signal does in Linux.
func TestIOUringAsyncCancelLingeringReleaseIsInterruptible(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-cancel-linger")
	lp := setupLingeringPoll(t, h, 0x7801)
	cancelDone := h.runAsync(func(task *kernel.Task) error {
		return q2SubmitOne(task, lp.ringFD, lp.params, lp.ringsAddr, lp.sqesAddr, &lp.sqTail, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			AddrOrSpliceOff: 0x7801,
			UserData:        0x7802,
		}, 0)
	})
	lp.lc.waitStarted(t, "ASYNC_CANCEL")
	pauseMustReturnPromptly(t, h, lp.lc, "an ASYNC_CANCEL lingering under an uninterruptible context")
	lp.lc.end()
	select {
	case err := <-cancelDone:
		if err != nil {
			t.Fatalf("ASYNC_CANCEL submission: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ASYNC_CANCEL submission did not return")
	}
	h.run(t, func(task *kernel.Task) error {
		cqes, err := ckptReapCQEs(task, lp.ringFD, lp.params, lp.ringsAddr, 2)
		if err != nil {
			return err
		}
		got := map[uint64]int32{}
		for _, c := range cqes {
			got[c.UserData] = c.Res
		}
		if got[0x7801] != -int32(linuxerr.ECANCELED.Errno()) || got[0x7802] != 0 {
			return fmt.Errorf("CQEs = %+v, want POLL_ADD -ECANCELED and ASYNC_CANCEL 0", cqes)
		}
		return nil
	})
}

// TestIOUringTaskWorkCompletionLingeringReleaseIsInterruptible verifies that
// a poll completion that runs as task work on its owner drops the last
// reference of a lingering file under the task's interruptible context.
func TestIOUringTaskWorkCompletionLingeringReleaseIsInterruptible(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-complete-linger")
	lp := setupLingeringPoll(t, h, 0x7811)
	// The wake queues task work on h.task, which completes the poll and
	// drops the file there.
	lp.file.becomeReady()
	lp.lc.waitStarted(t, "a task-work poll completion")
	pauseMustReturnPromptly(t, h, lp.lc, "a task-work completion lingering under an uninterruptible context")
	lp.lc.end()
	h.run(t, func(task *kernel.Task) error {
		cqes, err := ckptReapCQEs(task, lp.ringFD, lp.params, lp.ringsAddr, 1)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 0x7811 || cqes[0].Res <= 0 {
			return fmt.Errorf("CQE = %+v, want POLL_ADD with POLLIN", cqes[0])
		}
		return nil
	})
}

// TestIOUringLinkedAsyncCancelOnPeerSyncCancelDoesNotBlockPause covers a
// nested cancellation run by a task that does not own the request. The owner
// parks POLL_ADD P2 on a lingering socket, which then holds the socket's last
// reference, and POLL_ADD P1 hard-linked to an ASYNC_CANCEL of P2. A peer
// process that shares the ring cancels P1 with IORING_REGISTER_SYNC_CANCEL.
// The hard link survives, so the peer task goroutine runs the ASYNC_CANCEL
// under a worker context with no executing task. Cancelling P2 drops the
// socket; that drop must run on the lifecycle pool, not under the supervisor
// context on the peer task goroutine, which Kernel.Pause waits for.
func TestIOUringLinkedAsyncCancelOnPeerSyncCancelDoesNotBlockPause(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-linked-cancel-drop")
	lc := newLingerControl(t)

	const (
		p1Data     = 0x7701
		cancelData = 0x7702
		p2Data     = 0x7703
	)
	var (
		ringFD   int32
		ringFile *vfs.FileDescription
	)
	h.run(t, func(task *kernel.Task) error {
		var (
			params    linux.IOUringParams
			ringsAddr hostarch.Addr
			sqesAddr  hostarch.Addr
			err       error
		)
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		sockFD, err := installLingeringFD(task, lc.file(), "[test-lingering-socket]")
		if err != nil {
			return err
		}
		// P1 polls a file that never becomes ready and releases at once.
		quietFD, err := installLingeringFD(task, quietLingeringFD(), "[test-quiet-file]")
		if err != nil {
			return err
		}
		var sqTail uint32
		if err := q2SubmitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       sockFD,
			UserData: p2Data,
		}, linux.POLLIN); err != nil {
			return err
		}
		// P2 now holds the last socket reference.
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sockFD)}}); err != nil {
			return fmt.Errorf("close(socket): %w", err)
		}

		// POLL_ADD P1 (IOSQE_IO_HARDLINK) -> ASYNC_CANCEL(user_data P2).
		if err := ckptPutSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Flags:    linux.IOSQE_IO_HARDLINK,
			Fd:       quietFD,
			UserData: p1Data,
		}, linux.POLLIN, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, (sqTail+1)&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			Fd:              -1,
			AddrOrSpliceOff: p2Data,
			UserData:        cancelData,
		}, 0, 0); err != nil {
			return err
		}
		sqTail += 2
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(ringFD)}, {Value: 2}})
		if err != nil || n != 2 {
			return fmt.Errorf("io_uring_enter(POLL_ADD -> ASYNC_CANCEL) = (%d, %v), want 2", n, err)
		}
		if st := iouring.SandboxStats(h.k); st.Inflight != 3 {
			return fmt.Errorf("stats after submission = %+v, want P2, P1, and its linked cancel inflight", st)
		}
		return nil
	})
	t.Cleanup(func() { ringFile.DecRef(h.k.SupervisorContext()) })

	// A peer process shares the ring.
	peer := spawnCkptPeerTask(t, h)
	var peerRingFD int32
	peer.run(t, func(task *kernel.Task) error {
		var err error
		peerRingFD, err = task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		return err
	})

	syncCancelDone := peer.runAsync(func(task *kernel.Task) error {
		reg := linux.IOUringSyncCancelReg{
			Addr:    p1Data,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		}
		var buf [64]byte
		reg.MarshalBytes(buf[:])
		argAddr := peer.scratch + 256
		if _, err := task.CopyOutBytes(argAddr, buf[:]); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, ckptSysIOUringRegister, arch.SyscallArguments{
			{Value: uintptr(peerRingFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(argAddr)}, {Value: 1},
		})
		if err != nil || n != 0 {
			return fmt.Errorf("IORING_REGISTER_SYNC_CANCEL(P1) = (%d, %v), want (0, nil)", n, err)
		}
		return nil
	})
	select {
	case err := <-syncCancelDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		lc.end()
		<-syncCancelDone
		t.Fatal("the peer task goroutine ran the lingering socket release of the nested cancel (Kernel.Pause waits for this goroutine)")
	}
	lc.waitStarted(t, "the linked ASYNC_CANCEL")
	pauseMustReturnPromptly(t, h, lc, "the lingering socket release of a nested cancel")

	lc.end()
	waitDrained(t, h, 1, "after the linger ended")
}

// unmapNotifyMappable reports when its mapping is removed, which happens when
// the address space that maps it is torn down after its last user drops.
type unmapNotifyMappable struct {
	once    sync.Once
	removed chan struct{}
}

func (*unmapNotifyMappable) AddMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *unmapNotifyMappable) RemoveMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
	m.once.Do(func() { close(m.removed) })
}

func (*unmapNotifyMappable) CopyMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*unmapNotifyMappable) Translate(gvcontext.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	return nil, linuxerr.EFAULT
}

func (*unmapNotifyMappable) MayUseHugepages() bool { return false }

func (*unmapNotifyMappable) InvalidateUnsavable(gvcontext.Context) error { return nil }

// lingeringChain is a ring of an owner process with two parked requests: a
// POLL_ADD that holds the last reference of a lingering socket, then a
// POLL_ADD hard-linked to a READ. The deferred READ captures the owner's
// memory manager and descriptor table.
type lingeringChain struct {
	ringFD    int32
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
}

func setupLingeringChain(t *testing.T, owner *ckptTaskHarness, lc *lingerControl) *lingeringChain {
	t.Helper()
	ch := &lingeringChain{}
	page := uint64(hostarch.PageSize)
	owner.run(t, func(task *kernel.Task) error {
		var (
			params linux.IOUringParams
			err    error
		)
		ch.ringFD, params, ch.ringsAddr, ch.sqesAddr, err = ckptSetupRing(task, owner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		sockFD, err := installLingeringFD(task, lc.file(), "[test-lingering-socket]")
		if err != nil {
			return err
		}
		quietFD, err := installLingeringFD(task, quietLingeringFD(), "[test-quiet-file]")
		if err != nil {
			return err
		}
		var sqTail uint32
		if err := q2SubmitOne(task, ch.ringFD, params, ch.ringsAddr, ch.sqesAddr, &sqTail, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       sockFD,
			UserData: 0x7801,
		}, linux.POLLIN); err != nil {
			return err
		}
		// The first cancelled request now holds the last socket reference.
		if _, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(sockFD)}}); err != nil {
			return fmt.Errorf("close(socket): %w", err)
		}
		// POLL_ADD (IOSQE_IO_HARDLINK) -> READ: the READ captures the
		// owner's memory manager and descriptor table.
		if err := ckptPutSQE(task, ch.sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Flags:    linux.IOSQE_IO_HARDLINK,
			Fd:       quietFD,
			UserData: 0x7802,
		}, linux.POLLIN, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, ch.sqesAddr, (sqTail+1)&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              quietFD,
			AddrOrSpliceOff: uint64(owner.scratch + 2*hostarch.Addr(page)),
			Len:             8,
			UserData:        0x7803,
		}, 0, 0); err != nil {
			return err
		}
		sqTail += 2
		if err := ckptPutU32(task, ch.ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(ch.ringFD)}, {Value: 2}})
		if err != nil || n != 2 {
			return fmt.Errorf("io_uring_enter(POLL_ADD -> READ) = (%d, %v), want 2", n, err)
		}
		return nil
	})
	return ch
}

// TestIOUringTeardownReleasesMMBeforeLingeringSocket closes a ring whose
// release cancels two requests: first a POLL_ADD holding the last reference
// of a lingering socket, then a POLL_ADD whose hard-linked READ pins the
// owner's memory manager. While the socket release lingers, the owner's last
// task exits. The READ's memory manager reference must not wait for the
// unrelated socket release: the owner's address space is torn down at once.
func TestIOUringTeardownReleasesMMBeforeLingeringSocket(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-teardown-mm-order")
	lc := newLingerControl(t)
	notify := &unmapNotifyMappable{removed: make(chan struct{})}

	owner := spawnCkptPeerTask(t, h)
	page := uint64(hostarch.PageSize)
	owner.run(t, func(task *kernel.Task) error {
		_, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   page,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.AnyAccess,
			Mappable: notify,
		})
		return err
	})
	ch := setupLingeringChain(t, owner, lc)
	owner.run(t, func(task *kernel.Task) error {
		// Drop the ring mappings so close(ring) drops the last reference.
		if err := task.MemoryManager().MUnmap(task, ch.ringsAddr, page); err != nil {
			return err
		}
		return task.MemoryManager().MUnmap(task, ch.sqesAddr, page)
	})

	closeDone := owner.runAsync(func(task *kernel.Task) error {
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(ch.ringFD)}})
		return err
	})
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("close(ring): %v", err)
		}
	case <-time.After(3 * time.Second):
		lc.end()
		t.Fatal("close(ring) blocked in the lingering socket release")
	}
	lc.waitStarted(t, "ring release")

	killThreadGroupAndWait(t, owner)
	select {
	case <-notify.removed:
	case <-time.After(3 * time.Second):
		lc.end()
		<-notify.removed
		t.Fatal("the owner's memory manager outlived its last task until an unrelated socket release finished")
	}

	lc.end()
	waitDrained(t, h, 0, "after the linger ended")
}

// newTestPipe returns the read end of a new pipe and installs its write end
// in task's descriptor table, which then holds the only writer reference.
func newTestPipe(task *kernel.Task) (*vfs.FileDescription, error) {
	r, w, err := pipefs.NewConnectedPipeFDs(task, task.Kernel().PipeMount(), 0)
	if err != nil {
		return nil, err
	}
	defer w.DecRef(task)
	if _, err := task.NewFDFrom(0, w, kernel.FDFlags{}); err != nil {
		r.DecRef(task)
		return nil, err
	}
	return r, nil
}

// waitPipeHangup waits until the last writer of the pipe read end r closes.
func waitPipeHangup(r *vfs.FileDescription, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for r.Readiness(waiter.EventHUp)&waiter.EventHUp == 0 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// TestIOUringTaskExitClosesPipeBeforeLingeringSocketDrop kills the owner of
// a parked chain whose first request holds the last reference of a lingering
// socket and whose linked READ holds the owner's descriptor table. The table
// holds the only writer of a pipe. Exit cancellation must not make the
// table's release, and with it the pipe's end of file, wait for the
// unrelated socket release.
func TestIOUringTaskExitClosesPipeBeforeLingeringSocketDrop(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-exit-pipe-before-linger")
	lc := newLingerControl(t)
	owner := spawnCkptPeerTask(t, h)

	var pipeR *vfs.FileDescription
	owner.run(t, func(task *kernel.Task) error {
		var err error
		pipeR, err = newTestPipe(task)
		return err
	})
	t.Cleanup(func() { pipeR.DecRef(h.k.SupervisorContext()) })
	setupLingeringChain(t, owner, lc)

	exited := killThreadGroup(t, owner)
	lc.waitStarted(t, "exit cancellation")
	if !waitPipeHangup(pipeR, 3*time.Second) {
		lc.end()
		<-exited
		t.Fatal("the exiting owner's pipe writer stayed open behind an unrelated lingering socket release")
	}
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		lc.end()
		<-exited
		t.Fatal("the owner's exit waited for a lingering socket release")
	}
	pauseMustReturnPromptly(t, h, lc, "a lingering socket release of an exited owner")

	lc.end()
	waitDrained(t, h, 0, "after the linger ended")
}

// TestIOUringSQPollBatchReleasesFDTableBeforeLingeringSocket runs an SQPOLL
// IORING_OP_CLOSE of the last descriptor of a lingering socket. The poller
// batch borrows the creator's descriptor table, which holds the only writer
// of a pipe. While the socket release lingers, the creator exits. The
// batch's table reference must not wait for the socket release, so the pipe
// reports end of file at once.
func TestIOUringSQPollBatchReleasesFDTableBeforeLingeringSocket(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-fdt-before-linger")
	lc := newLingerControl(t)
	creator := spawnCkptPeerTask(t, h)

	var pipeR *vfs.FileDescription
	creator.run(t, func(task *kernel.Task) error {
		var err error
		pipeR, err = newTestPipe(task)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		sockFD, err := installLingeringFD(task, lc.file(), "[test-lingering-socket]")
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_CLOSE,
			Fd:       sockFD,
			UserData: 0x7901,
		}, 0, 0); err != nil {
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
	t.Cleanup(func() { pipeR.DecRef(h.k.SupervisorContext()) })
	lc.waitStarted(t, "the SQPOLL CLOSE")

	exited := killThreadGroup(t, creator)
	if !waitPipeHangup(pipeR, 3*time.Second) {
		lc.end()
		<-exited
		t.Fatal("the SQPOLL batch kept the creator's descriptor table, and its pipe writer, behind a lingering socket release")
	}
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		lc.end()
		<-exited
		t.Fatal("the creator's exit waited for a lingering socket release on the poller")
	}
	pauseMustReturnPromptly(t, h, lc, "a lingering socket release of an SQPOLL batch")

	lc.end()
	waitDrained(t, h, 0, "after the linger ended")
}
