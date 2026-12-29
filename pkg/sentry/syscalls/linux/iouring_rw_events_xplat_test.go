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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// registerFiles registers fds as the fixed files of the ring.
func (r *ringRig) registerFiles(fds ...int32) error {
	var buf []byte
	for _, fd := range fds {
		buf = hostarch.ByteOrder.AppendUint32(buf, uint32(fd))
	}
	addr := hostarch.Addr(r.arena.put(buf))
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_FILES, addr, uint32(len(fds))); err != nil {
		return fmt.Errorf("REGISTER_FILES: %w", err)
	}
	return nil
}

// TestIOUringCancelByFixedFile verifies IORING_ASYNC_CANCEL_FD_FIXED. The slot
// selects every request on the same file, with a fixed or a normal descriptor.
func TestIOUringCancelByFixedFile(t *testing.T) {
	const byFixed = linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED
	runRingTest(t, "iouring-cancel-fixed", 0, func(r *ringRig) error {
		r1, _, err := r.pipe(0)
		if err != nil {
			return err
		}
		r2, _, err := r.pipe(0)
		if err != nil {
			return err
		}
		cancel := rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, opFlags: byFixed, userData: 20}
		if err := r.expectCQE("cancel without a table", cancel, cqeWant{res: errRes(linuxerr.EBADF)}); err != nil {
			return err
		}
		if err := r.registerFiles(r1, r2, -1); err != nil {
			return err
		}
		read := rawIOUringSQE{
			opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, addr: r.arena.reserve(8), length: 8,
		}
		second := read
		second.fd = 1
		cancel.opFlags |= linux.IORING_ASYNC_CANCEL_ALL
		if err := r.submitBatch([]rawIOUringSQE{
			withUserData(read, 10),
			{opcode: linux.IORING_OP_POLL_ADD, fd: r1, opFlags: linux.POLLIN, userData: 11},
			withUserData(second, 12),
			cancel,
		}); err != nil {
			return err
		}
		ecanceled := errRes(linuxerr.ECANCELED)
		if err := r.expectAll("cancel of slot 0", map[uint64]int32{20: 2, 10: ecanceled, 11: ecanceled}); err != nil {
			return err
		}
		reg := linux.IOUringSyncCancelReg{Fd: 1, Flags: byFixed}
		buf := make([]byte, reg.SizeBytes())
		reg.MarshalBytes(buf)
		if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_SYNC_CANCEL, hostarch.Addr(r.arena.put(buf)), 1); err != nil {
			return fmt.Errorf("SYNC_CANCEL of slot 1: %w", err)
		}
		return r.expectNext("SYNC_CANCEL of slot 1", 12, cqeWant{res: ecanceled})
	})
}

// TestIOUringSQPollReadv verifies WRITE and READV on the SQPOLL thread, which
// copies the iovecs from the memory of the task.
func TestIOUringSQPollReadv(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-readv")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 8, 50)
		if err != nil {
			return err
		}
		r := &ringRig{taskRingHelper: ring, h: h, arena: newUserArena(task, h.scratch)}
		fd, err := createTaskRegularFD(task, "/sqpoll.dat", nil)
		if err != nil {
			return err
		}
		const text = "hello-sqpoll"
		write := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: r.arena.put([]byte(text)), length: uint32(len(text))}
		if err := r.expect("WRITE", write, int32(len(text))); err != nil {
			return err
		}
		first, second := r.arena.reserve(8), r.arena.reserve(8)
		readv := rawIOUringSQE{
			opcode: linux.IORING_OP_READV, fd: fd, length: 2, addr: r.iovecs([2]uint64{first, 6}, [2]uint64{second, 6}),
		}
		if err := r.expect("READV", readv, int32(len(text))); err != nil {
			return err
		}
		if err := expectUserBytes(task, "first part", first, text[:6]); err != nil {
			return err
		}
		if err := expectUserBytes(task, "second part", second, text[6:]); err != nil {
			return err
		}
		// SQPOLL consumes the SQEs, so io_uring_enter returns its argument.
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{{Value: uintptr(r.ringFD)}, {Value: 5}})
		if err != nil {
			return fmt.Errorf("io_uring_enter: %w", err)
		}
		if n != 5 {
			return fmt.Errorf("io_uring_enter(to_submit=5) = %d, want 5", n)
		}
		return r.arena.err
	})
}

// TestIOUringReadErrors verifies the errors of a READ from a directory, from a
// write-only file, and from the ring itself. The last one must not arm a poll,
// because the ring would then keep itself alive.
func TestIOUringReadErrors(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-read-errors")
	h.run(t, func(task *kernel.Task) error {
		r, err := newRingRig(h, task, 0)
		if err != nil {
			return err
		}
		dir, err := openTmpfsFileFD(task, "/", linux.O_RDONLY|linux.O_DIRECTORY)
		if err != nil {
			return err
		}
		writeOnly, err := openTmpfsFileFD(task, "/write-only", linux.O_CREAT|linux.O_WRONLY)
		if err != nil {
			return err
		}
		read := func(fd int32) rawIOUringSQE {
			return rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: fd, addr: r.arena.reserve(16), length: 16}
		}
		if err := r.expectSteps([]ringStep{
			{"directory", read(dir), errRes(linuxerr.EISDIR)},
			{"write-only file", read(writeOnly), errRes(linuxerr.EBADF)},
			{"own ring", read(r.ringFD), errRes(linuxerr.EINVAL)},
			{"own ring on a worker", withAsync(read(r.ringFD)), errRes(linuxerr.EINVAL)},
		}); err != nil {
			return err
		}
		if err := task.MemoryManager().MUnmap(task, r.ringsAddr, uint64(hostarch.PageSize)); err != nil {
			return err
		}
		if err := task.MemoryManager().MUnmap(task, r.sqesAddr, uint64(hostarch.PageSize)); err != nil {
			return err
		}
		r.closeRing()
		return r.arena.err
	})
	waitRingsReleased(t, h.k)
}

// TestIOUringRWPriority verifies sqe.ioprio of READ and READ_MULTISHOT. Without
// a class only the level bits are an error, not the hint bits.
func TestIOUringRWPriority(t *testing.T) {
	runRingTest(t, "iouring-rw-ioprio", 0, func(r *ringRig) error {
		const badFD, hint = 128, 1 << 3
		read := func(prio uint16) rawIOUringSQE {
			return rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: badFD, addr: r.arena.reserve(8), length: 8, ioPrio: prio}
		}
		multishot := func(prio uint16) rawIOUringSQE {
			sqe := readMultishotSQE(badFD, 0)
			sqe.ioPrio = prio
			return sqe
		}
		einval, ebadf := errRes(linuxerr.EINVAL), errRes(linuxerr.EBADF)
		if err := r.expectStages(true, []ringStep{
			{"READ with an unknown class", read(0xffff), einval},
			{"READ with a level and no class", read(1), einval},
			{"READ_MULTISHOT with a level and no class", multishot(1), einval},
		}); err != nil {
			return err
		}
		if err := r.expectSteps([]ringStep{
			{"READ with a hint", read(hint), ebadf},
			{"READ_MULTISHOT with a hint", multishot(hint), ebadf},
		}); err != nil {
			return err
		}
		head := withUserData(read(0xffff), 1)
		head.flags = linux.IOSQE_IO_HARDLINK
		return r.expectBatch("hardlink after a bad head", []rawIOUringSQE{
			head, {opcode: linux.IORING_OP_NOP, userData: 2},
		}, map[uint64]int32{1: einval, 2: errRes(linuxerr.ECANCELED)})
	})
}

// ringWatch is an epoll instance that watches a ring, and the eventfd of that
// ring.
type ringWatch struct {
	r       *ringRig
	epoll   int32
	events  uint64
	eventFD *vfs.FileDescription
}

func newRingWatch(r *ringRig) (*ringWatch, error) {
	efd, err := eventfd.New(r.task, r.h.k.VFS(), 0, false, linux.O_RDWR|linux.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer efd.DecRef(r.task) // The task's FD table holds the reference used by ringWatch.
	fd, err := r.task.NewFDFrom(0, efd, kernel.FDFlags{})
	if err != nil {
		return nil, err
	}
	arg := hostarch.Addr(r.arena.put(hostarch.ByteOrder.AppendUint32(nil, uint32(fd))))
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_EVENTFD, arg, 1); err != nil {
		return nil, fmt.Errorf("REGISTER_EVENTFD: %w", err)
	}
	epoll, _, err := EpollCreate1(r.task, 0, arch.SyscallArguments{{Value: 0}})
	if err != nil {
		return nil, fmt.Errorf("epoll_create1: %w", err)
	}
	event := linux.EpollEvent{Events: linux.EPOLLIN, Data: [2]int32{r.ringFD, 0}}
	events := r.arena.reserve(event.SizeBytes())
	if _, err := event.CopyOut(r.task, hostarch.Addr(events)); err != nil {
		return nil, err
	}
	if _, _, err := EpollCtl(r.task, 0, arch.SyscallArguments{
		{Value: epoll}, {Value: linux.EPOLL_CTL_ADD}, {Value: uintptr(r.ringFD)}, {Value: uintptr(events)},
	}); err != nil {
		return nil, fmt.Errorf("epoll_ctl: %w", err)
	}
	return &ringWatch{r: r, epoll: int32(epoll), events: events, eventFD: efd}, nil
}

// wait returns the result of epoll_wait with a bound of 2 seconds.
func (w *ringWatch) wait() error {
	n, _, err := EpollWait(w.r.task, 0, arch.SyscallArguments{
		{Value: uintptr(w.epoll)}, {Value: uintptr(w.events)}, {Value: 1}, {Value: 2000},
	})
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("epoll_wait on the ring = %d events, want 1", n)
	}
	return nil
}

// runTaskWorkNotify wakes ring pollers before signaling the eventfd. A second
// level-triggered epoll_wait on the ring does not order the eventfd read.
func (w *ringWatch) readNotification(task *kernel.Task) error {
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	if err := w.eventFD.EventRegister(&entry); err != nil {
		return fmt.Errorf("watch the eventfd: %w", err)
	}
	defer w.eventFD.EventUnregister(&entry)
	if w.eventFD.Readiness(waiter.EventIn)&waiter.EventIn == 0 {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			return fmt.Errorf("timed out waiting for the ring eventfd")
		}
	}
	var count [8]byte
	if _, err := w.eventFD.Read(task, usermem.BytesIOSequence(count[:]), vfs.ReadOptions{}); err != nil {
		return fmt.Errorf("read the eventfd: %w", err)
	}
	return nil
}

// TestIOUringDeferredTaskWorkNotifies verifies that the completion of an armed
// READ makes the ring readable and signals its eventfd, although the task did
// not enter the ring.
func TestIOUringDeferredTaskWorkNotifies(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
		// interrupts reports that queued task work interrupts epoll_wait.
		interrupts bool
	}{
		{"defer", linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG, false},
		{"coop", linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-notify-"+tc.name)
			sctx := h.k.SupervisorContext()
			var (
				w  *ringWatch
				wg sync.WaitGroup
			)
			h.run(t, func(task *kernel.Task) error {
				r, err := newRingRig(h, task, tc.flags)
				if err != nil {
					return err
				}
				if w, err = newRingWatch(r); err != nil {
					return err
				}
				rfd, wfd, err := r.pipe(0)
				if err != nil {
					return err
				}
				read := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: rfd, addr: r.arena.reserve(16), length: 16, userData: 1}
				if err := r.submitOnly(read); err != nil {
					return err
				}
				out := task.GetFile(wfd)
				if out == nil {
					return linuxerr.EBADF
				}
				wg.Go(func() {
					defer out.DecRef(sctx)
					// Let the task reach epoll_wait first.
					time.Sleep(10 * time.Millisecond)
					_, _ = out.Write(sctx, usermem.BytesIOSequence([]byte("wake-ok")), vfs.WriteOptions{})
				})
				err = w.wait()
				if tc.interrupts && linuxerr.Equals(linuxerr.ErrInterrupted, err) {
					// The guest retries after the return to user mode, as below.
					return nil
				}
				return err
			})
			wg.Wait()
			h.run(t, func(task *kernel.Task) error {
				if err := w.wait(); err != nil {
					return err
				}
				if err := w.readNotification(task); err != nil {
					return err
				}
				return w.r.expectNext("READ", 1, cqeWant{res: 7})
			})
		})
	}
}

// TestIOUringSpliceCancelRace races a pipe write against ASYNC_CANCEL of a
// SPLICE between fixed files. Each request posts one CQE.
func TestIOUringSpliceCancelRace(t *testing.T) {
	runRingTest(t, "iouring-splice-cancel", 0, func(r *ringRig) error {
		r1, w1, err := r.pipe(0)
		if err != nil {
			return err
		}
		r2, w2, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := r.registerFiles(r1, w2); err != nil {
			return err
		}
		src := r.task.GetFile(w1)
		if src == nil {
			return linuxerr.EBADF
		}
		defer src.DecRef(r.task)
		for round := range 10 {
			if err := spliceCancelRound(r, src, r1, r2); err != nil {
				return fmt.Errorf("round %d: %w", round, err)
			}
		}
		return nil
	})
}

// spliceCancelRound leaves both pipes empty. Their read ends are r1 and r2.
func spliceCancelRound(r *ringRig, src *vfs.FileDescription, r1, r2 int32) error {
	splice := withOpFlags(withUserData(spliceSQE(0, 1, 4), 1), linux.SPLICE_F_FD_IN_FIXED)
	splice.flags = linux.IOSQE_FIXED_FILE
	if err := r.submitOnly(splice); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = src.Write(r.h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("race")), vfs.WriteOptions{})
	})
	err := r.submitOnly(rawIOUringSQE{
		opcode: linux.IORING_OP_ASYNC_CANCEL, fd: 1, userData: 2,
		opFlags: linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED,
	})
	wg.Wait()
	if err != nil {
		return err
	}
	cqes, err := r.waitN(2)
	if err != nil {
		return err
	}
	got := map[uint64]int32{}
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	full := r2
	switch got[1] {
	case 4:
	case errRes(linuxerr.ECANCELED):
		full = r1
	default:
		return fmt.Errorf("SPLICE = %d, want 4 or -ECANCELED", got[1])
	}
	switch got[2] {
	case 0, errRes(linuxerr.ENOENT), errRes(linuxerr.EALREADY):
	default:
		return fmt.Errorf("ASYNC_CANCEL = %d, want 0, -ENOENT, or -EALREADY", got[2])
	}
	if err := expectFDData(r.task, "data after the race", full, "race"); err != nil {
		return err
	}
	return r.expectPending("after the race")
}
