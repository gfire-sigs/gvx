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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// taskWorkBound bounds each wait in the tests of this file.
const taskWorkBound = 2 * time.Second

// waitForTaskWork waits in the Sentry until the SQPOLL thread queues task work
// and interrupts the task of r. It reaps no CQE, because GETEVENTS would run
// the task work.
func waitForTaskWork(r *ringRig) error {
	for deadline := time.Now().Add(taskWorkBound); !r.task.Interrupted(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("SQPOLL queued no task work within %v", taskWorkBound)
		}
		flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
		if err != nil {
			return err
		}
		if flags&linux.IORING_SQ_NEED_WAKEUP == 0 {
			continue
		}
		if _, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(r.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); err != nil {
			return fmt.Errorf("io_uring_enter(SQ_WAKEUP): %w", err)
		}
	}
	return nil
}

// TestIOUringSQPollTaskWorkIgnoresSyntheticInterrupt verifies that task work in
// io_uring_enter does not observe the interrupt that queued it. /proc/self/mounts
// fails with EINTR when its reader is interrupted. Linux clears
// TIF_NOTIFY_SIGNAL before io_run_task_work runs the work.
func TestIOUringSQPollTaskWorkIgnoresSyntheticInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sqpoll-interrupt")
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		mounts, err := openTmpfsFileFD(task, "/proc/self/mounts", linux.O_RDONLY)
		if err != nil {
			return fmt.Errorf("open /proc/self/mounts: %w", err)
		}
		ring, err := newTaskSQPollRing(task, h.scratch, 8, 50)
		if err != nil {
			return err
		}
		r := &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}
		_, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := putUserSQERaw(task, r.sqesAddr, 0, withUserData(spliceSQE(mounts, wfd, 64), 1)); err != nil {
			return err
		}
		if err := sqPollPushTail(task, r.ringsAddr, r.params, 1); err != nil {
			return err
		}
		if err := waitForTaskWork(r); err != nil {
			return err
		}
		cqe, err := r.waitOne()
		if err != nil {
			return err
		}
		if cqe.UserData != 1 || cqe.Res <= 0 {
			return fmt.Errorf("SPLICE from /proc/self/mounts = %+v, want data", cqe)
		}
		return nil
	})
}

// hookedFile runs hook inside a read that waits for it. It is on the root
// filesystem in memory, so a SPLICE reads it on the task.
type hookedFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	hook func()
}

func (*hookedFile) Release(context.Context) {}

func (f *hookedFile) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.hook()
	}()
	if err := ctx.Block(done); err != nil {
		return 0, err
	}
	n, err := dst.CopyOut(ctx, []byte("hook"))
	return int64(n), err
}

func newHookedFile(task *kernel.Task, hook func()) (int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	f := &hookedFile{hook: hook}
	if err := f.vfsfd.Init(f, linux.O_RDONLY, task.Credentials(), root.Mount(), root.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return -1, err
	}
	defer f.vfsfd.DecRef(task)
	return task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
}

// TestIOUringTaskWorkEnqueueDoesNotInterruptDrain verifies that a request that
// another goroutine queues, while the owner runs task work, does not interrupt
// the running request. The SPLICE waits in ctx.Block while a pipe write wakes
// an armed READ of the same owner.
func TestIOUringTaskWorkEnqueueDoesNotInterruptDrain(t *testing.T) {
	runRingTest(t, "iouring-taskwork-drain", 0, func(r *ringRig) error {
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		_, outFD, err := r.pipe(0)
		if err != nil {
			return err
		}
		w := r.task.GetFile(wfd)
		if w == nil {
			return linuxerr.EBADF
		}
		defer w.DecRef(r.task)
		src, err := newHookedFile(r.task, func() {
			_, _ = w.Write(r.h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("abc")), vfs.WriteOptions{})
			// Keep the read open long enough for an interrupt to reach it.
			time.Sleep(20 * time.Millisecond)
		})
		if err != nil {
			return err
		}
		read := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: rfd, addr: r.arena.reserve(8), length: 8, userData: 1}
		if err := r.submitOnly(read); err != nil {
			return err
		}
		if err := r.submitOnly(withUserData(withAsync(spliceSQE(src, outFD, 64)), 2)); err != nil {
			return err
		}
		return r.expectAll("READ and SPLICE", map[uint64]int32{1: 3, 2: 4})
	})
}

// TestIOUringAsyncMultishotStartDecidedOnce verifies that the engine applies
// the start rule of Linux v6.18 io_wq_submit_work once, at dispatch. An
// IOSQE_ASYNC READ_MULTISHOT on a blocking FIFO attempts first and fails with
// ENOBUFS for an empty group. The test sets O_NONBLOCK after the dispatch and
// before the owner runs the attempt; a second evaluation of the rule would arm
// a poll and wait instead.
func TestIOUringAsyncMultishotStartDecidedOnce(t *testing.T) {
	const deferred = linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_TASKRUN_FLAG
	for _, tc := range []struct {
		name  string
		flags uint32
		// queue submits read and returns after its attempt is in task work.
		queue func(r *ringRig, read rawIOUringSQE) error
		// head reports a CQE of a chain head before the one of read.
		head bool
	}{
		{"submit", deferred, func(r *ringRig, read rawIOUringSQE) error {
			if err := r.submitOnly(read); err != nil {
				return err
			}
			return waitSQFlag(r, linux.IORING_SQ_TASKRUN, 0)
		}, false},
		{"sqpoll", linux.IORING_SETUP_SQPOLL, func(r *ringRig, read rawIOUringSQE) error {
			if err := r.submitOnly(read); err != nil {
				return err
			}
			return waitForTaskWork(r)
		}, false},
		{"linked", deferred, func(r *ringRig, read rawIOUringSQE) error {
			head := rawIOUringSQE{opcode: linux.IORING_OP_NOP, flags: linux.IOSQE_ASYNC | linux.IOSQE_IO_LINK, userData: 1}
			if err := r.submitBatch([]rawIOUringSQE{head, read}); err != nil {
				return err
			}
			return waitSQFlag(r, linux.IORING_SQ_TASKRUN, 1)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runRingTest(t, "iouring-mshot-once", tc.flags, func(r *ringRig) error {
				if err := makeTmpfsFIFO(r.task, "/fifo"); err != nil {
					return err
				}
				fifo, err := openTmpfsFileFD(r.task, "/fifo", linux.O_RDWR)
				if err != nil {
					return err
				}
				if err := tc.queue(r, withUserData(withAsync(readMultishotSQE(fifo, 41)), 2)); err != nil {
					return err
				}
				if err := setNonblock(r.task, fifo); err != nil {
					return err
				}
				if tc.head {
					if err := r.expectNext("head", 1, cqeWant{}); err != nil {
						return err
					}
				}
				return r.expectNext("READ_MULTISHOT", 2, cqeWant{res: errRes(linuxerr.ENOBUFS)})
			})
		})
	}
}

func setNonblock(task *kernel.Task, fd int32) error {
	f := task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(task)
	return f.SetStatusFlags(task, task.Credentials(), linux.O_NONBLOCK)
}

// waitSQFlag waits until the SQ flags contain flag and the CQ tail reaches
// tail.
func waitSQFlag(r *ringRig, flag, tail uint32) error {
	for deadline := time.Now().Add(taskWorkBound); ; time.Sleep(time.Millisecond) {
		flags, err := getUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Flags))
		if err != nil {
			return err
		}
		got, err := r.cqTail()
		if err != nil {
			return err
		}
		if flags&flag != 0 && got >= tail {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("SQ flags = %#x and CQ tail = %d, want flag %#x and tail %d", flags, got, flag, tail)
		}
	}
}
