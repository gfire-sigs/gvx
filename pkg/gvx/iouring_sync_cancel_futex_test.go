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

// stalledReadFD blocks its first Read until releaseRead closes, and ignores
// interruption, so a cancelled worker read keeps running.
type stalledReadFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	readOnce    sync.Once
	readStarted chan struct{}
	releaseOnce sync.Once
	releaseRead chan struct{}
}

func (f *stalledReadFD) release() {
	f.releaseOnce.Do(func() { close(f.releaseRead) })
}

func (*stalledReadFD) Release(gvcontext.Context) {}

func (*stalledReadFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}

func (*stalledReadFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (f *stalledReadFD) Read(gvcontext.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	f.readOnce.Do(func() { close(f.readStarted) })
	<-f.releaseRead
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
	return ckptInvokeSyscall(task, 427, arch.SyscallArguments{
		{Value: uintptr(c.ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(addr)}, {Value: 1},
	})
}

// submitStalledRead submits an IOSQE_ASYNC READ (user data 0x8810) of a
// stalledReadFD and waits until a worker runs it.
func (c *contendedFutexRing) submitStalledRead(t *testing.T) *stalledReadFD {
	t.Helper()
	f := &stalledReadFD{readStarted: make(chan struct{}), releaseRead: make(chan struct{})}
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
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               fd,
			AddrOrSpliceOff:  uint64(c.owner.scratch + 1024),
			Len:              8,
			OffOrAddrOrCmdOp: ^uint64(0),
			UserData:         0x8810,
		}, 0, 0); err != nil {
			return err
		}
		return c.submit(task, 1)
	})
	select {
	case <-f.readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the IOSQE_ASYNC READ never reached its worker")
	}
	return f
}

// TestIOUringSyncCancelWonFutexIgnoresTimeout covers
// IORING_REGISTER_SYNC_CANCEL of a parked FUTEX_WAIT whose watcher cannot
// publish yet: a second process holds the shared futex bucket. As in Linux
// io_sync_cancel, reg.timeout limits only the wait for targets that already
// run. A won cancellation always counts, so liburing futex test_order, which
// passes a zero timeout, gets 1. A running worker target still turns an
// expired timeout into -ETIME.
func TestIOUringSyncCancelWonFutexIgnoresTimeout(t *testing.T) {
	wantCancelled := -int32(linuxerr.ECANCELED.Errno())
	for _, tc := range []struct {
		name      string
		running   bool
		timeout   linux.Timespec
		want      uintptr
		wantETIME bool
	}{
		// liburing test_order: reg = {} cancels one won futex wait.
		{name: "ZeroTimeout", timeout: linux.Timespec{}, want: 1},
		// A running target outlives a short timeout: -ETIME, as before.
		{name: "RunningTimeout", running: true, timeout: linux.Timespec{Nsec: 100 * 1000 * 1000}, wantETIME: true},
		// Only the won futex wait counts. Linux v6.18 io_try_cancel lets the
		// futex result replace the -EALREADY of the running io-wq READ.
		{name: "RunningNoTimeout", running: true, timeout: linux.Timespec{Sec: -1, Nsec: -1}, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := setupContendedFutexRing(t, "iouring-sync-cancel-futex", 0, false)
			reg := linux.IOUringSyncCancelReg{Addr: 0x8801, Timeout: tc.timeout}
			var rd *stalledReadFD
			if tc.running {
				rd = c.submitStalledRead(t)
				// The blocker's FUTEX_WAIT counts too.
				c.waitInflight(t, 3, "the READ reached its worker")
				reg = linux.IOUringSyncCancelReg{Flags: linux.IORING_ASYNC_CANCEL_ANY, Timeout: tc.timeout}
			}
			var (
				got    uintptr
				gotErr error
			)
			done := c.owner.runAsync(func(task *kernel.Task) error {
				got, gotErr = c.syncCancel(task, reg)
				return nil
			})
			// Let an expired timeout return before the targets can leave
			// the ring.
			time.Sleep(300 * time.Millisecond)
			if rd != nil {
				rd.release()
			}
			c.release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("IORING_REGISTER_SYNC_CANCEL did not return after the targets were released")
			}
			if tc.wantETIME {
				if !linuxerr.Equals(linuxerr.ETIME, gotErr) {
					t.Fatalf("IORING_REGISTER_SYNC_CANCEL = (%d, %v), want ETIME", got, gotErr)
				}
			} else if gotErr != nil || got != tc.want {
				t.Fatalf("IORING_REGISTER_SYNC_CANCEL = (%d, %v), want %d", got, gotErr, tc.want)
			}
			nCQE := 1
			if tc.running {
				nCQE = 2
			}
			futexCancelled := false
			for _, cqe := range c.peekCQEs(t, nCQE, 5*time.Second) {
				if cqe.UserData == 0x8801 && cqe.Res == wantCancelled {
					futexCancelled = true
				}
			}
			if !futexCancelled {
				t.Fatalf("no FUTEX_WAIT (0x8801) CQE with %d", wantCancelled)
			}
			c.waitInflight(t, 0, "the targets completed")
		})
	}
}
