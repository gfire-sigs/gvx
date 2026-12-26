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
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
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

// newStalledStatFD installs a stalledStatFD in the descriptor table of task.
func newStalledStatFD(task *kernel.Task, f *stalledStatFD) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-stat]")
	defer vd.DecRef(task)
	if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return -1, err
	}
	defer f.vfsfd.DecRef(task)
	return task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
}

// expectNoFutexWaiter verifies that a private FUTEX_WAKE on addr wakes no
// waiter, so no futex watcher is parked there.
func expectNoFutexWaiter(t *testing.T, h *ckptTaskHarness, addr hostarch.Addr, when string) {
	t.Helper()
	h.run(t, func(task *kernel.Task) error {
		n, _, err := slinux.Futex(task, 0, arch.SyscallArguments{
			{Value: uintptr(addr)}, {Value: linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG}, {Value: 10},
		})
		if err != nil {
			return fmt.Errorf("FUTEX_WAKE %s: %w", when, err)
		}
		if n != 0 {
			return fmt.Errorf("FUTEX_WAKE %s woke %d waiters, want 0", when, n)
		}
		return nil
	})
}

// TestIOUringQuiesceDoesNotJoinWakeOwnedFutexWatcher verifies that checkpoint
// quiesce never joins a futex watcher without a bound after a delivered wake.
// The watcher then issues the linked READ and blocks in the Stat call of its
// classification. QuiesceForSave must return ErrBusy at its deadline, and
// every request must complete once after Stat returns.
func TestIOUringQuiesceDoesNotJoinWakeOwnedFutexWatcher(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-futex-wake-owned")
	file := &stalledStatFD{started: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(file.release) })
	t.Cleanup(release)

	const waitTag, readTag, wakeTag = 0x7401, 0x7402, 0x7403
	futexAddr := h.scratch + 2*hostarch.Addr(hostarch.PageSize)
	var r *waitOpRing
	h.run(t, func(task *kernel.Task) error {
		fd, err := newStalledStatFD(task, file)
		if err != nil {
			return err
		}
		if r, err = newWaitOpRing(task, h, 0); err != nil {
			return err
		}
		wait := ckptFutexSQE(linux.IORING_OP_FUTEX_WAIT, futexPrivateU32, futexAddr, 0, waitTag)
		read := ckptSQE{Opcode: linux.IORING_OP_READ, Fd: fd, AddrOrSpliceOff: uint64(h.scratch), Len: 8, UserData: readTag}
		return r.submit(task, wait.linked(), read)
	})

	wakeDone := h.runAsync(func(task *kernel.Task) error {
		return r.submit(task, ckptFutexSQE(linux.IORING_OP_FUTEX_WAKE, futexPrivateU32, futexAddr, 1, wakeTag))
	})
	if err, ok := receiveWithin(wakeDone, 5*time.Second); !ok || err != nil {
		t.Fatalf("submission of FUTEX_WAKE: returned=%t, err=%v", ok, err)
	}
	if _, ok := receiveWithin(file.started, 5*time.Second); !ok {
		t.Fatal("the watcher did not reach the Stat call of the linked READ")
	}

	quiesceMustReportBusy(t, h, release)
	// A second watcher for the request would queue a waiter again.
	expectNoFutexWaiter(t, h, futexAddr, "after the busy quiesce")

	release()
	got := make(map[uint64]int32)
	for _, cqe := range r.peekCQEs(t, 3) {
		got[cqe.UserData] = cqe.Res
	}
	if _, read := got[readTag]; len(got) != 3 || !read || got[waitTag] != 0 || got[wakeTag] != 1 {
		t.Fatalf("CQE results = %v, want FUTEX_WAIT 0, FUTEX_WAKE 1, and one READ", got)
	}
	expectNoFutexWaiter(t, h, futexAddr, "after completion")

	h.k.Pause()
	defer h.k.Unpause()
	if err := quiesceOnce(h, time.Second); err != nil {
		t.Fatalf("checkpoint quiesce after the completion: %v", err)
	}
}

// quiesceMustReportBusy verifies that checkpoint quiesce gives up at its
// deadline. It calls release if quiesce does not return.
func quiesceMustReportBusy(t *testing.T, h *ckptTaskHarness, release func()) {
	t.Helper()
	h.k.Pause()
	defer h.k.Unpause()
	done := make(chan error, 1)
	go func() { done <- quiesceOnce(h, 100*time.Millisecond) }()
	select {
	case err := <-done:
		if !errors.Is(err, iouring.ErrBusy) {
			t.Fatalf("checkpoint quiesce = %v, want ErrBusy", err)
		}
	case <-time.After(3 * time.Second):
		release()
		<-done
		t.Fatal("QuiesceForSave joined the futex watcher without a deadline")
	}
}
