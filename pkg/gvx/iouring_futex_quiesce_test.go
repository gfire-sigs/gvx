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
	"fmt"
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
)

// stalledStatFD models a host file whose fstat blocks in a non-interruptible
// host call: Stat ignores ctx cancellation and returns only after release
// closes. Request classification calls Stat on the goroutine that issues
// the request.
type stalledStatFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (*stalledStatFD) Release(gvcontext.Context) {}

func (*stalledStatFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (f *stalledStatFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	f.startOnce.Do(func() { close(f.started) })
	<-f.release
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}

// assertNoFutexWaiter requires a private FUTEX_WAKE on addr to wake no
// waiter, so no io_uring futex watcher is parked there.
func assertNoFutexWaiter(t *testing.T, h *ckptTaskHarness, addr hostarch.Addr, when string) {
	t.Helper()
	h.run(t, func(task *kernel.Task) error {
		n, err := ckptInvokeSyscall(task, ckptSysFutex, arch.SyscallArguments{
			{Value: uintptr(addr)}, {Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG}, {Value: 10},
		})
		if err != nil || n != 0 {
			return fmt.Errorf("FUTEX_WAKE %s = (%d, %v), want 0 waiters (duplicate futex watcher)", when, n, err)
		}
		return nil
	})
}

// TestIOUringQuiesceDoesNotJoinWakeOwnedFutexWatcher verifies that checkpoint
// quiesce never joins a futex watcher without a bound after a delivered wake
// claimed completion. The watcher then issues the linked follower (an FSYNC
// on a file whose Stat blocks in a non-interruptible host call) and blocks in
// its classification Stat. QuiesceForSave must return ErrBusy at its
// deadline, and the request must complete exactly once after Stat returns.
func TestIOUringQuiesceDoesNotJoinWakeOwnedFutexWatcher(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-futex-wake-owned")
	statStarted := make(chan struct{})
	releaseStat := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseStat) }) }
	t.Cleanup(release)

	futexAddr := h.scratch + 2*hostarch.Addr(hostarch.PageSize)
	futexFlags := int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE)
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
		if err := ckptPutU32(task, futexAddr, 0); err != nil {
			return err
		}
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
		// FUTEX_WAIT(val 0) -> IOSQE_IO_LINK -> FSYNC(stalled Stat file).
		if err := putSQEWithAddr3(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Flags:            linux.IOSQE_IO_LINK,
			Fd:               futexFlags,
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 0,
			UserData:         0x7401,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 0x7402,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(ringFD)}, {Value: 2}})
		if err != nil || n != 2 {
			return fmt.Errorf("io_uring_enter(FUTEX_WAIT, FSYNC) = (%d, %v), want 2", n, err)
		}
		return nil
	})

	// Wake the parked futex wait. The watcher claims completion and issues
	// the linked FSYNC, whose classification Stat stalls on the watcher.
	wakeDone := h.runAsync(func(task *kernel.Task) error {
		if err := putSQEWithAddr3(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               futexFlags,
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 1,
			UserData:         0x7403,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(ringFD)}, {Value: 1}})
		if err != nil || n != 1 {
			return fmt.Errorf("io_uring_enter(FUTEX_WAKE) = (%d, %v), want 1", n, err)
		}
		return nil
	})
	select {
	case err := <-wakeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("FUTEX_WAKE submission blocked on the task goroutine")
	}
	select {
	case <-statStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the linked FSYNC classification to stall on the futex watcher")
	}

	h.k.Pause()
	quiesceErr := make(chan error, 1)
	go func() {
		err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond)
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
			release()
			h.k.Unpause()
			t.Fatalf("checkpoint quiesce with a wake-owned futex watcher stalled in a follower = %v, want ErrBusy", err)
		}
	case <-time.After(3 * time.Second):
		release()
		<-quiesceErr
		h.k.Unpause()
		t.Fatal("QuiesceForSave joined a wake-owned futex watcher without a deadline")
	}
	h.k.Unpause()
	// The busy quiesce must not schedule a second watcher for the request:
	// one would queue a new waiter on the futex word (R-1).
	assertNoFutexWaiter(t, h, futexAddr, "after the busy quiesce")

	// After Stat returns, the wait completes once with 0 and the follower
	// completes; the wake reports one woken waiter.
	release()
	want := map[uint64]bool{0x7401: false, 0x7402: false, 0x7403: false}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var tail uint32
		h.run(t, func(task *kernel.Task) error {
			var err error
			tail, err = ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			return err
		})
		if tail >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CQ tail = %d after release, want 3", tail)
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.run(t, func(task *kernel.Task) error {
		for i := uint32(0); i < 3; i++ {
			var cqe linux.IOUringCqe
			slot := i & (params.CqEntries - 1)
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
				return err
			}
			seen, ok := want[cqe.UserData]
			if !ok || seen {
				return fmt.Errorf("unexpected or duplicate CQE %+v", cqe)
			}
			want[cqe.UserData] = true
			if (cqe.UserData == 0x7401 && cqe.Res != 0) || (cqe.UserData == 0x7403 && cqe.Res != 1) {
				return fmt.Errorf("CQE %+v, want FUTEX_WAIT Res=0 and FUTEX_WAKE Res=1", cqe)
			}
		}
		return nil
	})

	assertNoFutexWaiter(t, h, futexAddr, "after completion")

	// With the watcher gone, checkpoint quiesce succeeds.
	h.k.Pause()
	defer h.k.Unpause()
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave after release = %v, want nil", err)
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave after release = %v, want nil", err)
	}
	iouring.ResumeAfterSave(h.k)
}
