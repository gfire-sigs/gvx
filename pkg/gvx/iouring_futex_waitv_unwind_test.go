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
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// waitCQE polls the CQ of a ring for the CQE with userData until deadline,
// without blocking the task in io_uring_enter. It advances *head past every
// CQE it reads.
func waitCQE(task *kernel.Task, params linux.IOUringParams, ringsAddr hostarch.Addr, head *uint32, userData uint64, wait time.Duration) (linux.IOUringCqe, error) {
	deadline := time.Now().Add(wait)
	for {
		tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return linux.IOUringCqe{}, err
		}
		for *head != tail {
			slot := *head & (params.CqEntries - 1)
			var cqe linux.IOUringCqe
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
				return linux.IOUringCqe{}, err
			}
			*head++
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *head); err != nil {
				return linux.IOUringCqe{}, err
			}
			if cqe.UserData == userData {
				return cqe, nil
			}
		}
		if time.Now().After(deadline) {
			return linux.IOUringCqe{}, fmt.Errorf("no CQE with user data %#x within %v", userData, wait)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestIOUringSQPollFutexWaitvPrepareFailureDoesNotUnwindOnPoller submits a
// FUTEX_WAITV on a SQPOLL ring. Entry 0 is a shared futex on a tmpfs page and
// prepares. Entry 1 is a private futex whose page fault blocks, so the poller
// waits in its WaitPrepare. Meanwhile a second process's SQPOLL FUTEX_WAIT
// holds the shared futex bucket mutex across a blocking fault. When entry 1
// fails, unqueueing entry 0 needs that mutex: the poller must hand the unwind
// to laneDrop and keep serving SQEs (Section 2.5 step 5).
func TestIOUringSQPollFutexWaitvPrepareFailureDoesNotUnwindOnPoller(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-futex-waitv-unwind")
	entryFault := &blockingFaultMappable{started: make(chan struct{}), release: make(chan struct{})}
	bucketFault := &blockingFaultMappable{started: make(chan struct{}), release: make(chan struct{})}
	var entryOnce, bucketOnce sync.Once
	releaseEntry := func() { entryOnce.Do(func() { close(entryFault.release) }) }
	releaseBucket := func() { bucketOnce.Do(func() { close(bucketFault.release) }) }
	t.Cleanup(releaseEntry)
	t.Cleanup(releaseBucket)

	owner := spawnCkptPeerTask(t, h)
	blocker := spawnCkptPeerTask(t, h)
	page := uint64(hostarch.PageSize)
	const (
		waitvUD = 0x7701
		futexUD = 0x7702
		nopUD   = 0x7703
	)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		cqHead    uint32
	)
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
		sharedAddr, err := task.MemoryManager().MMap(task, opts)
		if err != nil {
			return err
		}
		if err := ckptPutU32(task, sharedAddr, 0); err != nil {
			return err
		}
		faultAddr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   page,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
			Mappable: entryFault,
		})
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, owner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		entries := []linux.FutexWaitv{
			{Uaddr: uint64(sharedAddr), Flags: linux.FUTEX2_SIZE_U32},
			{Uaddr: uint64(faultAddr), Flags: linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE},
		}
		waitvAddr := owner.scratch + 2048
		buf := make([]byte, len(entries)*entries[0].SizeBytes())
		rem := buf
		for i := range entries {
			rem = entries[i].MarshalBytes(rem)
		}
		if _, err := task.CopyOutBytes(waitvAddr, buf); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_FUTEX_WAITV,
			AddrOrSpliceOff: uint64(waitvAddr),
			Len:             uint32(len(entries)),
			UserData:        waitvUD,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	select {
	case <-entryFault.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the FUTEX_WAITV entry 1 never faulted on the blocking page")
	}

	// The blocker's SQPOLL poller holds the shared futex bucket mutex across
	// a blocking fault.
	blocker.run(t, func(task *kernel.Task) error {
		blockAddr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   page,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
			Mappable: bucketFault,
		})
		if err != nil {
			return err
		}
		bRingFD, bParams, bRingsAddr, bSqesAddr, err := ckptSetupRing(task, blocker.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		return submitSharedFutexWait(task, bRingFD, bParams, bRingsAddr, bSqesAddr, blockAddr, futexUD, linux.IORING_ENTER_SQ_WAKEUP)
	})
	select {
	case <-bucketFault.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the blocker FUTEX_WAIT never faulted holding the shared bucket")
	}

	// Entry 1 fails with EFAULT; unqueueing entry 0 now waits for the
	// shared bucket mutex.
	releaseEntry()

	// The owner's poller must still serve a NOP while the bucket stays held.
	owner.run(t, func(task *kernel.Task) error {
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: nopUD}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); err != nil {
			return err
		}
		if _, err := waitCQE(task, params, ringsAddr, &cqHead, nopUD, 3*time.Second); err != nil {
			releaseBucket()
			return fmt.Errorf("the SQPOLL poller unwound FUTEX_WAITV inline and blocked in fm.WaitComplete: %w", err)
		}
		return nil
	})

	releaseBucket()
	owner.run(t, func(task *kernel.Task) error {
		cqe, err := waitCQE(task, params, ringsAddr, &cqHead, waitvUD, 5*time.Second)
		if err != nil {
			return err
		}
		if want := -int32(linuxerr.EFAULT.Errno()); cqe.Res != want {
			return fmt.Errorf("FUTEX_WAITV CQE = %+v, want Res %d (entry 1 EFAULT)", cqe, want)
		}
		return nil
	})
}
