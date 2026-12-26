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
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const stalledReadTag = 0x8810

// stalledReadFD blocks its first Read until released closes, and ignores
// interruption, so a cancelled worker read keeps running.
type stalledReadFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	startOnce   sync.Once
	started     chan struct{}
	releaseOnce sync.Once
	released    chan struct{}
}

func (f *stalledReadFD) release() {
	f.releaseOnce.Do(func() { close(f.released) })
}

func (*stalledReadFD) Release(gvcontext.Context) {}

func (*stalledReadFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}

func (*stalledReadFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (f *stalledReadFD) Read(gvcontext.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	f.startOnce.Do(func() { close(f.started) })
	<-f.released
	return 0, nil
}

// syncCancel runs IORING_REGISTER_SYNC_CANCEL on the owner ring.
func (c *contendedFutexRing) syncCancel(task *kernel.Task, reg linux.IOUringSyncCancelReg) (uintptr, error) {
	var buf [64]byte
	reg.MarshalBytes(buf[:])
	addr := c.owner.scratch + 1536
	if _, err := task.CopyOutBytes(addr, buf[:]); err != nil {
		return 0, err
	}
	return ckptInvokeSyscall(task, ckptSysIOUringRegister, arch.SyscallArguments{
		{Value: uintptr(c.ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(addr)}, {Value: 1},
	})
}

// submitStalledRead submits an IOSQE_ASYNC READ of a stalledReadFD and waits
// until a worker runs it.
func (c *contendedFutexRing) submitStalledRead(t *testing.T) *stalledReadFD {
	t.Helper()
	f := &stalledReadFD{started: make(chan struct{}), released: make(chan struct{})}
	t.Cleanup(f.release)
	c.owner.run(t, func(task *kernel.Task) error {
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-read]")
		defer vd.DecRef(task)
		if err := f.vfsfd.Init(f, linux.O_RDONLY, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		defer f.vfsfd.DecRef(task)
		fd, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		return c.submit(task, ckptSQE{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               fd,
			AddrOrSpliceOff:  uint64(c.owner.scratch + 1024),
			Len:              8,
			OffOrAddrOrCmdOp: ^uint64(0),
			UserData:         stalledReadTag,
		})
	})
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the IOSQE_ASYNC READ never reached its worker")
	}
	return f
}

// TestIOUringSyncCancelWonFutexIgnoresTimeout covers
// IORING_REGISTER_SYNC_CANCEL of a parked FUTEX_WAIT whose watcher cannot
// publish yet, because another process holds the shared futex bucket. A won
// cancellation always counts, also with a timeout of zero.
func TestIOUringSyncCancelWonFutexIgnoresTimeout(t *testing.T) {
	for _, tc := range []struct {
		name    string
		running bool
		reg     linux.IOUringSyncCancelReg
	}{
		{name: "ZeroTimeout", reg: linux.IOUringSyncCancelReg{Addr: contendedWaitTag}},
		// Linux v6.18 io_try_cancel lets the futex result replace the
		// -EALREADY of the running READ, so only the futex counts.
		{name: "RunningNoTimeout", running: true, reg: linux.IOUringSyncCancelReg{
			Flags:   linux.IORING_ASYNC_CANCEL_ANY,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := setupContendedFutexRing(t, "iouring-sync-cancel-futex", 0, false)
			releaseRead := func() {}
			cqes := 1
			if tc.running {
				releaseRead = c.submitStalledRead(t).release
				cqes = 2
			}
			var got uintptr
			done := c.owner.runAsync(func(task *kernel.Task) error {
				var err error
				got, err = c.syncCancel(task, tc.reg)
				return err
			})
			// Give an expired timeout the time to end the call before the
			// targets can leave the ring.
			time.Sleep(300 * time.Millisecond)
			releaseRead()
			c.fault.release()
			if err, ok := receiveWithin(done, 10*time.Second); !ok || err != nil {
				t.Fatalf("IORING_REGISTER_SYNC_CANCEL after the release of its targets: returned=%t, err=%v", ok, err)
			}
			if got != 1 {
				t.Fatalf("IORING_REGISTER_SYNC_CANCEL = %d, want 1", got)
			}
			canceled := 0
			for _, cqe := range c.peekCQEs(t, cqes) {
				if cqe == ckptCQE(contendedWaitTag, ckptErrno(linuxerr.ECANCELED)) {
					canceled++
				}
			}
			if canceled != 1 {
				t.Fatalf("%d CQEs of the cancelled FUTEX_WAIT, want 1", canceled)
			}
			waitIOUringInflight(t, c.h, "the targets completed", 0)
		})
	}
}

// TestIOUringSyncCancelContendedFutexDoesNotBlockPause runs
// IORING_REGISTER_SYNC_CANCEL while another process holds the shared futex
// bucket. The call waits for the futex watcher, which knows whether a wake came
// first, and that wait must not hold up Kernel.Pause.
func TestIOUringSyncCancelContendedFutexDoesNotBlockPause(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-sync-cancel-pause", 0, false)
	var got uintptr
	done := c.owner.runAsync(func(task *kernel.Task) error {
		var err error
		got, err = c.syncCancel(task, linux.IOUringSyncCancelReg{
			Addr:    contendedWaitTag,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		})
		return err
	})
	deadline := time.Now().Add(10 * time.Second)
	for c.owner.task.TaskGoroutineState() != kernel.TaskGoroutineBlockedInterruptible {
		if time.Now().After(deadline) {
			t.Fatal("IORING_REGISTER_SYNC_CANCEL never waited for the futex watcher")
		}
		time.Sleep(time.Millisecond)
	}
	pauseDuringFault(t, c.h, c.fault, nil)
	c.expectCanceledWait(t)
	if err, ok := receiveWithin(done, 10*time.Second); !ok || err != nil || got != 1 {
		t.Fatalf("IORING_REGISTER_SYNC_CANCEL = (%d, %v), returned=%t, want (1, nil)", got, err, ok)
	}
}
