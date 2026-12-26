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
	"math"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// heldReadFD blocks every Read until release. It ignores interruption unless
// interruptible is set, so its io_uring worker keeps running after a cancel.
type heldReadFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	interruptible bool

	startOnce   sync.Once
	started     chan struct{}
	releaseOnce sync.Once
	released    chan struct{}
}

func (f *heldReadFD) release() {
	f.releaseOnce.Do(func() { close(f.released) })
}

func (*heldReadFD) Release(context.Context) {}

func (*heldReadFD) Stat(context.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}

func (*heldReadFD) SetStat(context.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (f *heldReadFD) Read(ctx context.Context, _ usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	f.startOnce.Do(func() { close(f.started) })
	if f.interruptible {
		return 0, ctx.Block(f.released)
	}
	<-f.released
	return 0, nil
}

// newHeldReadFD installs a heldReadFD in the descriptor table of task.
func newHeldReadFD(t *testing.T, task *kernel.Task) (*heldReadFD, int32, error) {
	t.Helper()
	f := &heldReadFD{started: make(chan struct{}), released: make(chan struct{})}
	t.Cleanup(f.release)
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-held-read]")
	defer vd.DecRef(task)
	if err := f.vfsfd.Init(f, linux.O_RDONLY, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return nil, 0, err
	}
	defer f.vfsfd.DecRef(task)
	fd, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
	return f, fd, err
}

// submitHeldRead submits an IOSQE_ASYNC READ of f and waits until a worker
// runs it.
func submitHeldRead(task *kernel.Task, r *taskRingCursor, f *heldReadFD, sqe linux.IOUringSqe) error {
	sqe.Opcode = linux.IORING_OP_READ
	sqe.Flags |= linux.IOSQE_ASYNC
	sqe.Len = 8
	sqe.OffOrAddrOrCmdOp = ^uint64(0)
	if _, err := queueAndEnter(task, r, sqe, 0); err != nil {
		return err
	}
	select {
	case <-f.started:
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("the READ never reached its worker")
	}
}

// startHeldRead installs a heldReadFD and submits its READ with userData.
func startHeldRead(t *testing.T, task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, userData uint64) (*heldReadFD, error) {
	t.Helper()
	f, fd, err := newHeldReadFD(t, task)
	if err != nil {
		return nil, err
	}
	return f, submitHeldRead(task, r, f, linux.IOUringSqe{Fd: fd, AddrOrSpliceOff: uint64(h.scratch + 0x600), UserData: userData})
}

// newSyncCancelRing creates an eight-entry ring in the harness scratch page.
func newSyncCancelRing(task *kernel.Task, h *ioUringTaskHarness) (*taskRingCursor, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return nil, err
	}
	return &taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// registerSyncCancelXplat runs IORING_REGISTER_SYNC_CANCEL.
func registerSyncCancelXplat(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, reg linux.IOUringSyncCancelReg) (uintptr, error) {
	var buf [64]byte
	reg.MarshalBytes(buf[:])
	addr := h.scratch + 0x680
	if _, err := task.CopyOutBytes(addr, buf[:]); err != nil {
		return 0, err
	}
	ret, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(addr)}, {Value: 1},
	})
	return ret, err
}

func requireSyncCancel(got uintptr, gotErr error, want uintptr, wantErr error) error {
	if kernel.ExtractErrno(gotErr, -1) != kernel.ExtractErrno(wantErr, -1) {
		return fmt.Errorf("SYNC_CANCEL errno = %d, want %d", kernel.ExtractErrno(gotErr, -1), kernel.ExtractErrno(wantErr, -1))
	}
	if wantErr == nil && got != want {
		return fmt.Errorf("SYNC_CANCEL = %d, want %d", got, want)
	}
	return nil
}

var syncCancelNoTimeout = linux.Timespec{Sec: -1, Nsec: -1}

// TestIOUringSyncCancelRunningTarget covers a target that a worker runs. Linux
// v6.18 io_uring/cancel.c:io_sync_cancel waits for it only when one target is
// asked for, and maps the -ENOENT of its retry to 0. ALL and ANY return their
// count at once, and io_try_cancel does not count the running io-wq READ.
func TestIOUringSyncCancelRunningTarget(t *testing.T) {
	const userData = 0x5101
	for _, tc := range []struct {
		name    string
		reg     linux.IOUringSyncCancelReg
		waits   bool
		wantErr error
	}{
		{name: "Single", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: syncCancelNoTimeout}, waits: true},
		{name: "SingleTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Nsec: 20_000_000}}, wantErr: linuxerr.ETIME},
		{name: "SingleZeroTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{}}, wantErr: linuxerr.ETIME},
		{name: "SingleNegativeTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Sec: -5}}, wantErr: linuxerr.ETIME},
		{name: "SingleMinInt64NsecTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Sec: -1, Nsec: math.MinInt64}}, wantErr: linuxerr.ETIME},
		{name: "SingleMaxInt64NsecTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Sec: 1, Nsec: math.MaxInt64}}, waits: true},
		// Linux ktime_set adds a positive tv_nsec to a negative tv_sec, so this
		// timeout is 9 seconds.
		{name: "SingleMixedTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Sec: -1, Nsec: 10_000_000_000}}, waits: true},
		{name: "All", reg: linux.IOUringSyncCancelReg{Addr: userData, Flags: linux.IORING_ASYNC_CANCEL_ALL, Timeout: syncCancelNoTimeout}},
		{name: "AllTimeout", reg: linux.IOUringSyncCancelReg{Addr: userData, Flags: linux.IORING_ASYNC_CANCEL_ALL, Timeout: linux.Timespec{Nsec: 20_000_000}}},
		{name: "Any", reg: linux.IOUringSyncCancelReg{Flags: linux.IORING_ASYNC_CANCEL_ANY, Timeout: syncCancelNoTimeout}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-sync-cancel-running")
			h.run(t, func(task *kernel.Task) error {
				r, err := newSyncCancelRing(task, h)
				if err != nil {
					return err
				}
				held, err := startHeldRead(t, task, h, r, userData)
				if err != nil {
					return err
				}
				// The release ends the wait of the waits cases. The other
				// cases must return long before it.
				delay := 5 * time.Second
				if tc.waits {
					delay = 200 * time.Millisecond
				}
				start := time.Now()
				timer := time.AfterFunc(delay, held.release)
				defer timer.Stop()
				got, gotErr := registerSyncCancelXplat(task, h, r, tc.reg)
				elapsed := time.Since(start)
				if err := requireSyncCancel(got, gotErr, 0, tc.wantErr); err != nil {
					return err
				}
				if tc.waits != (elapsed >= delay) {
					return fmt.Errorf("SYNC_CANCEL returned after %v with a release at %v, waits = %t", elapsed, delay, tc.waits)
				}
				return nil
			})
		})
	}
}

// TestIOUringCancelPrefersCancellableMatch covers a single-target cancel that
// matches a running READ and then an armed POLL_ADD. Linux v6.18
// io_uring/cancel.c:io_try_cancel goes on after the -EALREADY of io-wq,
// cancels the poll, and returns 0 without a wait.
func TestIOUringCancelPrefersCancellableMatch(t *testing.T) {
	const userData, cancelData = 0x5401, 0x5402
	for _, tc := range []struct {
		name   string
		cancel func(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor) error
	}{
		{"SyncCancel", func(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor) error {
			got, err := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Nsec: 20_000_000}})
			return requireSyncCancel(got, err, 0, nil)
		}},
		{"AsyncCancel", func(task *kernel.Task, _ *ioUringTaskHarness, r *taskRingCursor) error {
			if _, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: userData, UserData: cancelData}, 0); err != nil {
				return err
			}
			return requireCQEAt(task, r, 1, cancelData, 0)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-cancel-mixed")
			h.run(t, func(task *kernel.Task) error {
				r, err := newSyncCancelRing(task, h)
				if err != nil {
					return err
				}
				held, err := startHeldRead(t, task, h, r, userData)
				if err != nil {
					return err
				}
				defer held.release()
				rFD, _, err := createTaskPipeFDs(task, h.scratch+0x640)
				if err != nil {
					return err
				}
				if _, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: rFD, UserData: userData}, linux.POLLIN); err != nil {
					return err
				}
				if err := tc.cancel(task, h, r); err != nil {
					return err
				}
				return requireCQEAt(task, r, 0, userData, -int32(kernel.ExtractErrno(linuxerr.ECANCELED, -1)))
			})
		})
	}
}

// TestIOUringCancelPrefersQueuedWork covers a single-target cancel that
// matches a running READ and a READ behind it in the worker queue. Linux v6.18
// io_uring/io-wq.c:io_wq_cancel_cb removes the queued one and leaves the
// running one alone.
func TestIOUringCancelPrefersQueuedWork(t *testing.T) {
	const userData, cancelData = 0x5601, 0x5602
	for _, syncCancel := range []bool{true, false} {
		t.Run(fmt.Sprintf("Sync=%t", syncCancel), func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-cancel-queued")
			h.run(t, func(task *kernel.Task) error {
				r, err := newSyncCancelRing(task, h)
				if err != nil {
					return err
				}
				if err := limitRingToOneWorker(task, h, r); err != nil {
					return err
				}
				held, fd, err := newHeldReadFD(t, task)
				if err != nil {
					return err
				}
				// A signal to the running READ would end it with ECANCELED.
				held.interruptible = true
				// The second submit returns at once, because the first READ
				// already started.
				for range 2 {
					if err := submitHeldRead(task, r, held, linux.IOUringSqe{Fd: fd, AddrOrSpliceOff: uint64(h.scratch + 0x600), UserData: userData}); err != nil {
						return err
					}
				}
				total := uint32(2)
				if syncCancel {
					got, err := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{Addr: userData, Timeout: linux.Timespec{Sec: 1}})
					if err := requireSyncCancel(got, err, 0, nil); err != nil {
						return err
					}
				} else {
					total++
					if _, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: userData, UserData: cancelData}, 0); err != nil {
						return err
					}
					if err := requireCQEAt(task, r, 1, cancelData, 0); err != nil {
						return err
					}
				}
				if err := requireCQEAt(task, r, 0, userData, -int32(kernel.ExtractErrno(linuxerr.ECANCELED, -1))); err != nil {
					return err
				}
				held.release()
				if _, err := ioUringEnterBounded(task, r.ringFD, 0, total, 0); err != nil {
					return err
				}
				return requireCQEAt(task, r, total-1, userData, 0)
			})
		})
	}
}

// limitRingToOneWorker sets both io-wq worker limits of r to one.
func limitRingToOneWorker(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor) error {
	addr := h.scratch + 0x640
	for i := range 2 {
		if err := putUserU32(task, addr+hostarch.Addr(4*i), 1); err != nil {
			return err
		}
	}
	_, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_IOWQ_MAX_WORKERS}, {Value: uintptr(addr)}, {Value: 2},
	})
	return err
}

// TestIOUringSyncCancelInterrupted covers a pending signal, which ends the
// wait for a running target.
func TestIOUringSyncCancelInterrupted(t *testing.T) {
	const userData = 0x5501
	h := bootIOUringTestTask(t, "iouring-sync-cancel-signal")
	h.run(t, func(task *kernel.Task) error {
		r, err := newSyncCancelRing(task, h)
		if err != nil {
			return err
		}
		held, err := startHeldRead(t, task, h, r, userData)
		if err != nil {
			return err
		}
		// The release bounds the wait if the signal does not end it.
		timer := time.AfterFunc(5*time.Second, held.release)
		defer timer.Stop()
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 0x640
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return err
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGURG)}, {Value: uintptr(actAddr)}, {Value: 0}, {Value: linux.SignalSetSize},
		}); err != nil {
			return err
		}
		if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
			return err
		}
		got, gotErr := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{Addr: userData, Timeout: syncCancelNoTimeout})
		return requireSyncCancel(got, gotErr, 0, linuxerr.EINTR)
	})
}

// TestIOUringSyncCancelWaitGoneBounds verifies that waitGone observes an
// expired deadline or pending signal even when the interrupted running target
// leaves inflight before waitGone blocks, while an expired deadline does not
// fail an immediate cancel that completes without waiting on a running target.
func TestIOUringSyncCancelWaitGoneBounds(t *testing.T) {
	const userData = 0x5510

	t.Run("ExpiredTimeoutFastExit", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-sync-cancel-fast-etime")
		h.run(t, func(task *kernel.Task) error {
			r, err := newSyncCancelRing(task, h)
			if err != nil {
				return err
			}
			held, fd, err := newHeldReadFD(t, task)
			if err != nil {
				return err
			}
			held.interruptible = true
			if err := submitHeldRead(task, r, held, linux.IOUringSqe{Fd: fd, AddrOrSpliceOff: uint64(h.scratch + 0x600), UserData: userData}); err != nil {
				return err
			}
			got, gotErr := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{
				Addr:    userData,
				Timeout: linux.Timespec{Sec: 0, Nsec: 0},
			})
			return requireSyncCancel(got, gotErr, 0, linuxerr.ETIME)
		})
	})

	t.Run("PendingSignalFastExit", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-sync-cancel-fast-eintr")
		h.run(t, func(task *kernel.Task) error {
			r, err := newSyncCancelRing(task, h)
			if err != nil {
				return err
			}
			held, fd, err := newHeldReadFD(t, task)
			if err != nil {
				return err
			}
			held.interruptible = true
			if err := submitHeldRead(task, r, held, linux.IOUringSqe{Fd: fd, AddrOrSpliceOff: uint64(h.scratch + 0x600), UserData: userData}); err != nil {
				return err
			}
			act := linux.SigAction{Handler: 0x1000}
			actAddr := h.scratch + 0x640
			if _, err := act.CopyOut(task, actAddr); err != nil {
				return err
			}
			if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
				{Value: uintptr(linux.SIGURG)}, {Value: uintptr(actAddr)}, {Value: 0}, {Value: linux.SignalSetSize},
			}); err != nil {
				return err
			}
			if err := task.SendSignal(kernel.SignalInfoNoInfo(linux.SIGURG, task, task)); err != nil {
				return err
			}
			got, gotErr := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{
				Addr:    userData,
				Timeout: syncCancelNoTimeout,
			})
			return requireSyncCancel(got, gotErr, 0, linuxerr.EINTR)
		})
	})

	t.Run("ImmediateCancelIgnoresExpiredTimeout", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-sync-cancel-pub-timeout")
		h.run(t, func(task *kernel.Task) error {
			r, err := newSyncCancelRing(task, h)
			if err != nil {
				return err
			}
			rFD, _, err := createTaskPipeFDs(task, h.scratch+0x600)
			if err != nil {
				return err
			}
			if _, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: rFD, UserData: userData}, linux.POLLIN); err != nil {
				return err
			}
			got, gotErr := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{
				Addr:    userData,
				Timeout: linux.Timespec{Sec: 0, Nsec: 0},
			})
			return requireSyncCancel(got, gotErr, 0, nil)
		})
	})
}

// TestIOUringSyncCancelFixedFileRetry covers a fixed file slot that closes
// during the wait for its running READ. Linux v6.18 __io_sync_cancel looks up
// the slot again on each pass and returns -EBADF.
func TestIOUringSyncCancelFixedFileRetry(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sync-cancel-fixed")
	h.run(t, func(task *kernel.Task) error {
		r, err := newSyncCancelRing(task, h)
		if err != nil {
			return err
		}
		held, fd, err := newHeldReadFD(t, task)
		if err != nil {
			return err
		}
		fdAddr := h.scratch + 0x640
		if err := putUserU32(task, fdAddr, uint32(fd)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdAddr)}, {Value: 1},
		}); err != nil {
			return err
		}
		if err := submitHeldRead(task, r, held, linux.IOUringSqe{Flags: linux.IOSQE_FIXED_FILE, AddrOrSpliceOff: uint64(h.scratch + 0x600)}); err != nil {
			return err
		}
		ringFile := task.GetFile(r.ringFD)
		defer ringFile.DecRef(task)
		ring, ok := iouring.FromFile(ringFile)
		if !ok {
			return fmt.Errorf("fd %d is not a ring", r.ringFD)
		}
		closed := make(chan error, 1)
		ctx := task.Kernel().SupervisorContext()
		time.AfterFunc(200*time.Millisecond, func() {
			closed <- ring.CloseDirectFile(ctx, 0)
			held.release()
		})
		got, gotErr := registerSyncCancelXplat(task, h, r, linux.IOUringSyncCancelReg{
			Flags:   linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
			Timeout: syncCancelNoTimeout,
		})
		if err := <-closed; err != nil {
			return fmt.Errorf("CloseDirectFile: %w", err)
		}
		return requireSyncCancel(got, gotErr, 0, linuxerr.EBADF)
	})
}

// TestIOUringSyncCancelArguments covers the argument rules of Linux v6.18
// io_uring/cancel.c:io_sync_cancel, which checks only unknown flags and the
// padding.
func TestIOUringSyncCancelArguments(t *testing.T) {
	const pollData, timeoutData = 0x5201, 0x5202
	for _, tc := range []struct {
		name    string
		reg     linux.IOUringSyncCancelReg
		want    uintptr
		wantErr error
	}{
		{name: "NoMatch", reg: linux.IOUringSyncCancelReg{Addr: 1}, wantErr: linuxerr.ENOENT},
		{name: "AllNoMatch", reg: linux.IOUringSyncCancelReg{Addr: 1, Flags: linux.IORING_ASYNC_CANCEL_ALL}},
		{name: "FixedWithoutFD", reg: linux.IOUringSyncCancelReg{Addr: pollData, Fd: -1, Flags: linux.IORING_ASYNC_CANCEL_FD_FIXED}},
		{name: "OpcodeWithoutOP", reg: linux.IOUringSyncCancelReg{Addr: pollData, Opcode: linux.IORING_OP_READ}},
		{name: "UnknownOpcode", reg: linux.IOUringSyncCancelReg{Opcode: 0xff, Flags: linux.IORING_ASYNC_CANCEL_OP}, wantErr: linuxerr.ENOENT},
		{name: "InvalidTimeout", reg: linux.IOUringSyncCancelReg{Addr: pollData, Timeout: linux.Timespec{Sec: -5, Nsec: 2_000_000_000}}},
		{name: "AnyWithUserData", reg: linux.IOUringSyncCancelReg{Addr: 1, Flags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_USERDATA}, want: 2},
		{name: "AnyWithOP", reg: linux.IOUringSyncCancelReg{Flags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_OP}, want: 2},
		// io_try_cancel skips the timeout list for IORING_ASYNC_CANCEL_FD.
		{name: "AnyWithFD", reg: linux.IOUringSyncCancelReg{Flags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_FD}, want: 1},
		{name: "AnyWithBadFD", reg: linux.IOUringSyncCancelReg{Fd: -1, Flags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_FD}, wantErr: linuxerr.EBADF},
		{name: "UnknownFlag", reg: linux.IOUringSyncCancelReg{Addr: pollData, Flags: 1 << 6}, wantErr: linuxerr.EINVAL},
		{name: "Pad", reg: linux.IOUringSyncCancelReg{Addr: pollData, Pad: [7]uint8{6: 1}}, wantErr: linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-sync-cancel-args")
			h.run(t, func(task *kernel.Task) error {
				r, err := newSyncCancelRing(task, h)
				if err != nil {
					return err
				}
				rFD, _, err := createTaskPipeFDs(task, h.scratch+0x600)
				if err != nil {
					return err
				}
				if err := armPollAndTimeout(task, h, r, rFD, pollData, timeoutData); err != nil {
					return err
				}
				reg := tc.reg
				if reg.Flags&linux.IORING_ASYNC_CANCEL_FD != 0 && reg.Fd == 0 {
					reg.Fd = rFD
				}
				got, gotErr := registerSyncCancelXplat(task, h, r, reg)
				return requireSyncCancel(got, gotErr, tc.want, tc.wantErr)
			})
		})
	}
}

// armPollAndTimeout arms a POLL_ADD on fd and a one-hour TIMEOUT.
func armPollAndTimeout(task *kernel.Task, h *ioUringTaskHarness, r *taskRingCursor, fd int32, pollData, timeoutData uint64) error {
	if _, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: fd, UserData: pollData}, linux.POLLIN); err != nil {
		return err
	}
	ts := linux.Timespec{Sec: 3600}
	tsAddr := h.scratch + 0x640
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return err
	}
	_, err := queueAndEnter(task, r, linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, Fd: -1, AddrOrSpliceOff: uint64(tsAddr), Len: 1, UserData: timeoutData}, 0)
	return err
}

// TestIOUringAsyncCancelIgnoredFields covers the SQE fields that Linux v6.18
// io_uring/cancel.c:io_async_cancel_prep does not read.
func TestIOUringAsyncCancelIgnoredFields(t *testing.T) {
	const pollData, timeoutData, cancelData = 0x5301, 0x5302, 0x5303
	enoent := -int32(kernel.ExtractErrno(linuxerr.ENOENT, -1))
	einval := -int32(kernel.ExtractErrno(linuxerr.EINVAL, -1))
	for _, tc := range []struct {
		name string
		sqe  rawIOUringSQE
		want int32
	}{
		{name: "BufIndex", sqe: rawIOUringSQE{addr: pollData, bufIndex: 7}},
		{name: "LenWithoutOP", sqe: rawIOUringSQE{addr: pollData, length: 9}},
		{name: "Addr3AndPad", sqe: rawIOUringSQE{addr: pollData, addr3: 3, pad2: 4}},
		{name: "FixedWithoutFD", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_FD_FIXED, addr: pollData, fd: -1}},
		{name: "AnyWithUserData", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_USERDATA, addr: 1}, want: 2},
		{name: "UnknownOpcode", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_OP, length: 0xff}, want: enoent},
		{name: "OpcodeLowByte", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_OP, length: 0x100 | linux.IORING_OP_POLL_ADD}},
		{name: "AnyWithFD", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_FD}, want: einval},
		{name: "AnyWithOP", sqe: rawIOUringSQE{opFlags: linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_OP}, want: einval},
		{name: "Off", sqe: rawIOUringSQE{addr: pollData, off: 1}, want: einval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-async-cancel-fields")
			h.run(t, func(task *kernel.Task) error {
				r, err := newSyncCancelRing(task, h)
				if err != nil {
					return err
				}
				rFD, _, err := createTaskPipeFDs(task, h.scratch+0x600)
				if err != nil {
					return err
				}
				if err := armPollAndTimeout(task, h, r, rFD, pollData, timeoutData); err != nil {
					return err
				}
				sqe := tc.sqe
				sqe.opcode = linux.IORING_OP_ASYNC_CANCEL
				sqe.userData = cancelData
				if _, err := submitRawOne(task, r, sqe); err != nil {
					return err
				}
				// The target CQEs post before the CQE of the cancel.
				for seq := range uint32(3) {
					cqe, err := getUserCQE(task, r.ringsAddr, r.params, seq)
					if err != nil {
						return err
					}
					if cqe.UserData != cancelData {
						continue
					}
					if cqe.Res != tc.want {
						return fmt.Errorf("ASYNC_CANCEL res = %d, want %d", cqe.Res, tc.want)
					}
					return nil
				}
				return fmt.Errorf("no ASYNC_CANCEL CQE")
			})
		})
	}
}
