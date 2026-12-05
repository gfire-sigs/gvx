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
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// blockingFaultMappable models host-backed shared memory whose page fault
// blocks in a non-interruptible host call: Translate signals started and
// returns EFAULT only after release closes. mm calls Translate with the
// MemoryManager locks held, from whichever goroutine touches the page.
type blockingFaultMappable struct {
	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (*blockingFaultMappable) AddMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*blockingFaultMappable) RemoveMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

func (*blockingFaultMappable) CopyMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *blockingFaultMappable) Translate(gvcontext.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	m.startOnce.Do(func() { close(m.started) })
	<-m.release
	return nil, linuxerr.EFAULT
}

func (*blockingFaultMappable) MayUseHugepages() bool { return false }

func (*blockingFaultMappable) InvalidateUnsavable(gvcontext.Context) error { return nil }

// putSQEWithAddr3 writes sqe to slot idx with the addr3 field (futex mask).
func putSQEWithAddr3(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, addr3 uint64) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	hostarch.ByteOrder.PutUint64(buf[48:56], addr3)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

// submitSharedFutexWait submits one IORING_OP_FUTEX_WAIT without
// FUTEX2_PRIVATE for addr (expected value 0) on the ring and returns after
// io_uring_enter returns.
func submitSharedFutexWait(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr, sqesAddr, addr hostarch.Addr, userData uint64, enterFlags uint32) error {
	if err := putSQEWithAddr3(task, sqesAddr, 0, linux.IOUringSqe{
		Opcode:           linux.IORING_OP_FUTEX_WAIT,
		Fd:               int32(linux.FUTEX2_SIZE_U32),
		AddrOrSpliceOff:  uint64(addr),
		OffOrAddrOrCmdOp: 0,
		UserData:         userData,
	}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
		return err
	}
	if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
		return err
	}
	n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: uintptr(enterFlags)},
	})
	if err != nil || n != 1 {
		return fmt.Errorf("io_uring_enter(FUTEX_WAIT) = (%d, %v), want 1", n, err)
	}
	return nil
}

// TestIOUringFutexCancelWithBlockedWaitCompleteDoesNotBlockPause parks a
// shared FUTEX_WAIT of an owner process, then makes the SQPOLL poller of a
// second process hold the shared futex bucket mutex: its FUTEX_WAIT runs
// WaitPrepare on a page whose fault blocks. When the owner closes its ring
// or exits, the cancelled futex watcher blocks in fm.WaitComplete. The
// owner task goroutine must not join it, so Kernel.Pause returns, and the
// request finishes once the fault returns. A RingClose case joins this
// table with the event-driven Ring.Release; Release still waits for
// inflight requests.
func TestIOUringFutexCancelWithBlockedWaitCompleteDoesNotBlockPause(t *testing.T) {
	for _, tc := range []struct {
		name string
		exit bool
	}{
		{name: "TaskExit", exit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootCkptIOUringKernel(t, "iouring-futex-cancel-pause")
			bm := &blockingFaultMappable{started: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			releaseFault := func() { releaseOnce.Do(func() { close(bm.release) }) }
			t.Cleanup(releaseFault)

			owner := spawnCkptPeerTask(t, h)
			blocker := spawnCkptPeerTask(t, h)
			page := uint64(hostarch.PageSize)

			// The owner parks a shared FUTEX_WAIT on a MAP_SHARED anonymous
			// page, so its waiter sits in the shared futex bucket.
			var ownerRingFD int32
			owner.run(t, func(task *kernel.Task) error {
				shm, err := tmpfs.NewZeroFile(task, task.Credentials(), task.Kernel().ShmMount(), page)
				if err != nil {
					return err
				}
				defer shm.DecRef(task)
				opts := memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
				if err := shm.ConfigureMMap(task, &opts); err != nil {
					return err
				}
				futexAddr, err := task.MemoryManager().MMap(task, opts)
				if err != nil {
					return err
				}
				if err := ckptPutU32(task, futexAddr, 0); err != nil {
					return err
				}
				ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, owner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
				if err != nil {
					return err
				}
				ownerRingFD = ringFD
				if err := submitSharedFutexWait(task, ringFD, params, ringsAddr, sqesAddr, futexAddr, 0x7601, 0); err != nil {
					return err
				}
				// Task exit keeps the ring mapped: the request pins the
				// MemoryManager, so exit never drops the last ring reference.
				if tc.exit {
					return nil
				}
				// Drop the ring mappings so close(ring) drops the last reference.
				if err := task.MemoryManager().MUnmap(task, ringsAddr, page); err != nil {
					return err
				}
				return task.MemoryManager().MUnmap(task, sqesAddr, page)
			})
			if st := iouring.SandboxStats(h.k); st.Inflight != 1 {
				t.Fatalf("stats after the owner FUTEX_WAIT = %+v, want one parked request", st)
			}

			// The blocker's SQPOLL poller runs WaitPrepare for a shared futex
			// on a page whose fault blocks, holding the shared bucket mutex.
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
				return submitSharedFutexWait(task, ringFD, params, ringsAddr, sqesAddr, blockAddr, 0x7602, linux.IORING_ENTER_SQ_WAKEUP)
			})
			select {
			case <-bm.started:
			case <-time.After(5 * time.Second):
				t.Fatal("the SQPOLL FUTEX_WAIT never faulted on the blocking page")
			}

			// Cancel the owner's parked FUTEX_WAIT from its task goroutine.
			if tc.exit {
				if err := h.k.SendExternalSignalThreadGroup(owner.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
					t.Fatalf("SIGKILL owner: %v", err)
				}
				exited := make(chan struct{})
				go func() {
					owner.task.ThreadGroup().WaitExited()
					close(exited)
				}()
				select {
				case <-exited:
				case <-time.After(3 * time.Second):
					releaseFault()
					<-exited
					t.Fatal("task exit joined the futex watcher blocked in WaitComplete (Kernel.Pause waits for this goroutine)")
				}
			} else {
				closeDone := owner.runAsync(func(task *kernel.Task) error {
					_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(ownerRingFD)}})
					return err
				})
				select {
				case err := <-closeDone:
					if err != nil {
						t.Fatalf("close(ring): %v", err)
					}
				case <-time.After(3 * time.Second):
					releaseFault()
					<-closeDone
					t.Fatal("close(ring) joined the futex watcher blocked in WaitComplete (Kernel.Pause waits for this goroutine)")
				}
			}

			pauseDone := make(chan struct{})
			go func() {
				h.k.Pause()
				close(pauseDone)
			}()
			select {
			case <-pauseDone:
			case <-time.After(5 * time.Second):
				releaseFault()
				<-pauseDone
				h.k.Unpause()
				t.Fatal("Kernel.Pause blocked behind the futex watcher")
			}
			// The cancelled request stays inflight until the watcher has
			// unqueued its waiter.
			if st := iouring.SandboxStats(h.k); st.Inflight < 2 {
				h.k.Unpause()
				t.Fatalf("stats while the watcher blocks = %+v, want the owner request still inflight", st)
			}
			h.k.Unpause()

			releaseFault()
			deadline := time.Now().Add(5 * time.Second)
			for {
				// Only the blocker's SQPOLL ring remains, with nothing inflight.
				st := iouring.SandboxStats(h.k)
				if st.Rings == 1 && st.Inflight == 0 && st.Workers == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("stats after the fault returned = %+v, want Rings=1 Inflight=0", st)
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}
