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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// contendedFutexRing is an owner ring whose parked shared FUTEX_WAIT
// cannot finish fm.WaitComplete: a second process holds the shared futex
// bucket mutex in WaitPrepare on a page whose fault blocks.
type contendedFutexRing struct {
	h         *ckptTaskHarness
	owner     *ckptTaskHarness
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	futexAddr hostarch.Addr
	sqpoll    bool
	sqTail    uint32
	cqHead    uint32
	release   func()
}

// setupContendedFutexRing boots a kernel and gives the owner a ring with
// ringFlags. If linkTimeout is set, the owner's FUTEX_WAIT (user data
// 0x8801) is linked to a 60 s LINK_TIMEOUT (user data 0x8802). It returns
// once the blocker holds the shared bucket mutex.
func setupContendedFutexRing(t *testing.T, name string, ringFlags uint32, linkTimeout bool) *contendedFutexRing {
	t.Helper()
	h := bootCkptIOUringKernel(t, name)
	bm := &blockingFaultMappable{started: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	c := &contendedFutexRing{
		h:       h,
		owner:   spawnCkptPeerTask(t, h),
		sqpoll:  ringFlags&linux.IORING_SETUP_SQPOLL != 0,
		release: func() { releaseOnce.Do(func() { close(bm.release) }) },
	}
	t.Cleanup(c.release)
	blocker := spawnCkptPeerTask(t, h)
	page := uint64(hostarch.PageSize)

	c.owner.run(t, func(task *kernel.Task) error {
		shm, err := tmpfs.NewZeroFile(task, task.Credentials(), task.Kernel().ShmMount(), page)
		if err != nil {
			return err
		}
		defer shm.DecRef(task)
		opts := memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
		if err := shm.ConfigureMMap(task, &opts); err != nil {
			return err
		}
		if c.futexAddr, err = task.MemoryManager().MMap(task, opts); err != nil {
			return err
		}
		if err := ckptPutU32(task, c.futexAddr, 0); err != nil {
			return err
		}
		c.ringFD, c.params, c.ringsAddr, c.sqesAddr, err = ckptSetupRing(task, c.owner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|ringFlags)
		if err != nil {
			return err
		}
		futexFlags := uint8(0)
		if linkTimeout {
			futexFlags = linux.IOSQE_IO_LINK
		}
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_FUTEX_WAIT,
			Flags:           futexFlags,
			Fd:              int32(linux.FUTEX2_SIZE_U32),
			AddrOrSpliceOff: uint64(c.futexAddr),
			UserData:        0x8801,
		}
		if err := putSQEWithAddr3(task, c.sqesAddr, 0, sqe, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		n := uint32(1)
		if linkTimeout {
			if err := c.putTimespec(task, 60, 0); err != nil {
				return err
			}
			if err := ckptPutSQE(task, c.sqesAddr, 1, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_LINK_TIMEOUT,
				AddrOrSpliceOff: uint64(c.owner.scratch),
				Len:             1,
				UserData:        0x8802,
			}, 0, 0); err != nil {
				return err
			}
			n = 2
		}
		return c.submit(task, n)
	})
	want := uint64(1)
	if linkTimeout {
		want = 2
	}
	c.waitInflight(t, want, "the owner FUTEX_WAIT parked")

	blocker.run(t, func(task *kernel.Task) error {
		blockAddr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   page,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
			Mappable: bm,
		})
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, blocker.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		return submitSharedFutexWait(task, ringFD, params, ringsAddr, sqesAddr, blockAddr, 0x8901, linux.IORING_ENTER_SQ_WAKEUP)
	})
	select {
	case <-bm.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the blocker FUTEX_WAIT never faulted on the blocking page")
	}
	return c
}

// putTimespec writes a timespec at the owner's scratch address.
func (c *contendedFutexRing) putTimespec(task *kernel.Task, sec, nsec int64) error {
	var b [16]byte
	hostarch.ByteOrder.PutUint64(b[0:8], uint64(sec))
	hostarch.ByteOrder.PutUint64(b[8:16], uint64(nsec))
	_, err := task.CopyOutBytes(c.owner.scratch, b[:])
	return err
}

// submit publishes n SQEs already written at the next SQ slots and enters
// the ring once.
func (c *contendedFutexRing) submit(task *kernel.Task, n uint32) error {
	c.sqTail += n
	if err := ckptPutU32(task, c.ringsAddr+hostarch.Addr(c.params.SqOff.Tail), c.sqTail); err != nil {
		return err
	}
	flags := uintptr(0)
	if c.sqpoll {
		flags = linux.IORING_ENTER_SQ_WAKEUP
	}
	got, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(c.ringFD)}, {Value: uintptr(n)}, {Value: 0}, {Value: flags},
	})
	if err != nil || uint32(got) != n {
		return fmt.Errorf("io_uring_enter(%d SQEs) = (%d, %v), want %d", n, got, err, n)
	}
	return nil
}

// slot returns the SQE index of the i-th SQE after the current tail.
func (c *contendedFutexRing) slot(i uint32) uint32 {
	return (c.sqTail + i) & (c.params.SqEntries - 1)
}

func (c *contendedFutexRing) waitInflight(t *testing.T, want uint64, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(c.h.k)
		if uint64(st.Inflight) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats after %s = %+v, want Inflight=%d", what, st, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// peekCQEs reads up to want CQEs from the owner's CQ without blocking in
// io_uring_enter, until timeout.
func (c *contendedFutexRing) peekCQEs(t *testing.T, want int, timeout time.Duration) []linux.IOUringCqe {
	t.Helper()
	var out []linux.IOUringCqe
	deadline := time.Now().Add(timeout)
	for len(out) < want && time.Now().Before(deadline) {
		c.owner.run(t, func(task *kernel.Task) error {
			tail, err := ckptGetU32(task, c.ringsAddr+hostarch.Addr(c.params.CqOff.Tail))
			if err != nil {
				return err
			}
			for c.cqHead != tail && len(out) < want {
				slot := c.cqHead & (c.params.CqEntries - 1)
				var cqe linux.IOUringCqe
				if _, err := cqe.CopyIn(task, c.ringsAddr+hostarch.Addr(c.params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
					return err
				}
				out = append(out, cqe)
				c.cqHead++
			}
			return ckptPutU32(task, c.ringsAddr+hostarch.Addr(c.params.CqOff.Head), c.cqHead)
		})
		if len(out) < want {
			time.Sleep(2 * time.Millisecond)
		}
	}
	return out
}

// pauseMustReturn checks that Kernel.Pause returns while the fault blocks.
func (c *contendedFutexRing) pauseMustReturn(t *testing.T) {
	t.Helper()
	pauseDone := make(chan struct{})
	go func() {
		c.h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
		c.h.k.Unpause()
	case <-time.After(5 * time.Second):
		c.release()
		<-pauseDone
		c.h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind the futex watcher")
	}
}

type cqeWant struct {
	userData uint64
	res      int32
}

func checkCQEOrder(t *testing.T, got []linux.IOUringCqe, want []cqeWant) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("CQEs = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].UserData != want[i].userData || got[i].Res != want[i].res {
			t.Fatalf("CQEs = %+v, want %+v (in order)", got, want)
		}
	}
}

// TestIOUringSQPollAndLinkedAsyncCancelContendedFutexOrdersCQEsWithoutBlockingPause
// cancels a parked shared FUTEX_WAIT whose fm.WaitComplete blocks behind a
// contended futex bucket. On a SQPOLL ring the poller issues ASYNC_CANCEL;
// on a plain ring a NOP linked to ASYNC_CANCEL runs it on the owner task;
// on a SQPOLL ring a 1 ns TIMEOUT linked to it runs it on laneCont without
// a task (issueDeferredFollowUp).
// None may wait for the futex watcher: a later NOP completes and
// Kernel.Pause returns while the fault blocks. Once it returns, the target
// CQE precedes the ASYNC_CANCEL CQE.
func TestIOUringSQPollAndLinkedAsyncCancelContendedFutexOrdersCQEsWithoutBlockingPause(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   uint32
		linked  bool
		offTask bool
	}{
		{name: "SQPoll", flags: linux.IORING_SETUP_SQPOLL},
		{name: "Linked", linked: true},
		{name: "LinkedOffTask", flags: linux.IORING_SETUP_SQPOLL, offTask: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := setupContendedFutexRing(t, "iouring-futex-cancel-order", tc.flags, false)
			cancel := linux.IOUringSqe{
				Opcode:          linux.IORING_OP_ASYNC_CANCEL,
				AddrOrSpliceOff: 0x8801,
				UserData:        0x8803,
			}
			var want []cqeWant
			done := c.owner.runAsync(func(task *kernel.Task) error {
				n := uint32(0)
				if tc.offTask {
					// A 1 ns TIMEOUT with ETIME_SUCCESS keeps the link, so
					// ASYNC_CANCEL runs as a laneCont follow-up with no task.
					if err := c.putTimespec(task, 0, 1); err != nil {
						return err
					}
					if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
						Opcode:          linux.IORING_OP_TIMEOUT,
						Flags:           linux.IOSQE_IO_LINK,
						AddrOrSpliceOff: uint64(c.owner.scratch),
						Len:             1,
						UserData:        0x8806,
					}, linux.IORING_TIMEOUT_ETIME_SUCCESS, 0); err != nil {
						return err
					}
					n++
				}
				if tc.linked {
					if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
						Opcode:   linux.IORING_OP_NOP,
						Flags:    linux.IOSQE_IO_LINK,
						UserData: 0x8804,
					}, 0, 0); err != nil {
						return err
					}
					n++
				}
				if err := ckptPutSQE(task, c.sqesAddr, c.slot(n), cancel, 0, 0); err != nil {
					return err
				}
				return c.submit(task, n+1)
			})
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				c.release()
				<-done
				t.Fatal("io_uring_enter joined the futex watcher blocked in WaitComplete")
			}
			if tc.linked {
				want = append(want, cqeWant{0x8804, 0})
			}
			if tc.offTask {
				checkCQEOrder(t, c.peekCQEs(t, 1, 3*time.Second), []cqeWant{{0x8806, -int32(linuxerr.ETIME.Errno())}})
			}
			// A later NOP proves the issuer moved on.
			c.owner.run(t, func(task *kernel.Task) error {
				if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
					Opcode:   linux.IORING_OP_NOP,
					UserData: 0x8805,
				}, 0, 0); err != nil {
					return err
				}
				return c.submit(task, 1)
			})
			want = append(want, cqeWant{0x8805, 0})
			if got := c.peekCQEs(t, len(want), 3*time.Second); len(got) != len(want) {
				c.release()
				t.Fatalf("CQEs while the fault blocks = %+v, want %+v: the issuer waited for the futex watcher", got, want)
			} else {
				checkCQEOrder(t, got, want)
			}
			c.pauseMustReturn(t)

			c.release()
			// io_futex_cancel returns the count of cancelled futexes, so
			// ASYNC_CANCEL posts 1 (Linux v6.12 io_uring/cancel.c).
			checkCQEOrder(t, c.peekCQEs(t, 2, 5*time.Second), []cqeWant{
				{0x8801, -int32(linuxerr.ECANCELED.Errno())},
				{0x8803, 1},
			})
		})
	}
}

// TestIOUringSQPollLinkTimeoutUpdateContendedFutexOrdersCQEsWithoutBlockingPause
// links a parked shared FUTEX_WAIT to a LINK_TIMEOUT and makes the SQPOLL
// poller expire it at once with IORING_LINK_TIMEOUT_UPDATE, while the
// master's fm.WaitComplete blocks behind a contended futex bucket. The
// poller must not wait for the futex watcher, a second update no longer
// finds the fired LINK_TIMEOUT, and once the fault returns
// the CQEs are [master(-ECANCELED), LINK_TIMEOUT(1), update(0)]. The
// LINK_TIMEOUT posts the io_futex_cancel count, as in Linux v6.12
// io_uring/timeout.c:io_req_task_link_timeout.
func TestIOUringSQPollLinkTimeoutUpdateContendedFutexOrdersCQEsWithoutBlockingPause(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-futex-lt-update-order", linux.IORING_SETUP_SQPOLL, true)
	c.owner.run(t, func(task *kernel.Task) error {
		if err := c.putTimespec(task, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_TIMEOUT_REMOVE,
			AddrOrSpliceOff:  0x8802,
			OffOrAddrOrCmdOp: uint64(c.owner.scratch),
			UserData:         0x8803,
		}, linux.IORING_TIMEOUT_UPDATE|linux.IORING_LINK_TIMEOUT_UPDATE, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(1), linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 0x8805,
		}, 0, 0); err != nil {
			return err
		}
		// The fired LINK_TIMEOUT has left the list (Linux
		// io_link_timeout_fn), so a second update no longer finds it.
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(2), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_TIMEOUT_REMOVE,
			AddrOrSpliceOff:  0x8802,
			OffOrAddrOrCmdOp: uint64(c.owner.scratch),
			UserData:         0x8807,
		}, linux.IORING_TIMEOUT_UPDATE|linux.IORING_LINK_TIMEOUT_UPDATE, 0); err != nil {
			return err
		}
		return c.submit(task, 3)
	})
	want := []cqeWant{{0x8805, 0}, {0x8807, -int32(linuxerr.ENOENT.Errno())}}
	if got := c.peekCQEs(t, 2, 3*time.Second); len(got) != 2 {
		c.release()
		t.Fatalf("CQEs while the fault blocks = %+v, want %+v: the poller waited for the futex watcher", got, want)
	} else {
		checkCQEOrder(t, got, want)
	}
	c.pauseMustReturn(t)

	c.release()
	checkCQEOrder(t, c.peekCQEs(t, 3, 5*time.Second), []cqeWant{
		{0x8801, -int32(linuxerr.ECANCELED.Errno())},
		{0x8802, 1},
		{0x8803, 0},
	})
}
