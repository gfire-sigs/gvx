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
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestIOUringSQPollTaskBoundOps verifies PIPE and SPLICE on an SQPOLL ring.
// Both run in the task work of the owner.
func TestIOUringSQPollTaskBoundOps(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-taskbound")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 8, 50)
		if err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		addr := arena.reserve(16)
		if err := ring.expectBatch("two PIPEs", []rawIOUringSQE{
			withUserData(pipeSQE(addr, 0, 0), 1),
			withUserData(pipeSQE(addr+8, 0, 0), 2),
		}, map[uint64]int32{1: 0, 2: 0}); err != nil {
			return err
		}
		fds, err := getInt32Slice(task, hostarch.Addr(addr), 4)
		if err != nil {
			return err
		}
		if err := writeTaskFD(task, fds[1], "splice-ok"); err != nil {
			return err
		}
		if err := ring.expect("SPLICE", spliceSQE(fds[0], fds[3], 9), 9); err != nil {
			return err
		}
		return expectFDData(task, "SPLICE", fds[2], "splice-ok")
	})
}

// TestIOUringSQPollGuestBufRingTaskExit verifies a guest buffer ring on the
// SQPOLL thread, and that the exit of the task releases the ring although both
// mappings still exist.
func TestIOUringSQPollGuestBufRingTaskExit(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-guest-pbuf")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	peer.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, peer.scratch, 8, 50)
		if err != nil {
			return err
		}
		r := &ringRig{taskRingHelper: ring, h: peer, arena: newUserArena(task, peer.scratch)}
		b, err := newGuestBufRing(r, 3, 4)
		if err != nil {
			return err
		}
		if err := b.publish(1, 64, 11); err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "sqpoll-pbuf"); err != nil {
			return err
		}
		if err := r.expectBatch("SQPOLL READ", []rawIOUringSQE{
			withUserData(selectReadSQE(rfd, noOffset, 64, 3), 1),
		}, map[uint64]int32{1: 11}); err != nil {
			return err
		}
		if err := expectUserBytes(task, "SQPOLL READ", b.addr(0), "sqpoll-pbuf"); err != nil {
			return err
		}
		r.closeRing()
		return r.arena.err
	})
	killPeer(t, peer)
	waitRingsReleased(t, h.k)
}

// TestIOUringSQPollIOWQMaxWorkersClamp verifies that IOWQ_MAX_WORKERS returns
// the previous limits and clamps new ones to the limit of the sandbox.
func TestIOUringSQPollIOWQMaxWorkersClamp(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-iowq-max")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 2}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 8, 50)
		if err != nil {
			return err
		}
		addr := h.scratch + 512
		for _, limits := range [][]int32{{16, 16}, {0, 0}} {
			if err := putInt32Slice(task, addr, limits); err != nil {
				return err
			}
			if err := registerIOUringOp(task, ring.ringFD, linux.IORING_REGISTER_IOWQ_MAX_WORKERS, addr, 2); err != nil {
				return fmt.Errorf("IOWQ_MAX_WORKERS %v: %w", limits, err)
			}
			got, err := getInt32Slice(task, addr, 2)
			if err != nil {
				return err
			}
			if got[0] != 2 || got[1] != 2 {
				return fmt.Errorf("IOWQ_MAX_WORKERS %v returned %v, want 2 and 2", limits, got)
			}
		}
		return nil
	})
}

// secretFD is the descriptor that a SPLICE of the creator names and that only
// the table of the peer contains.
const secretFD = int32(20)

// foreignSpliceRig is an SQPOLL ring whose creator owns the output pipe, with
// its write end in fixed slot 0 and its read end in slot 1, and a
// peer process that shares the ring and holds a pipe with "SECRET" at secretFD.
type foreignSpliceRig struct {
	creator, peer *ioUringTaskHarness
	params        linux.IOUringParams
	ringFile      *vfs.FileDescription
	outR, outW    *vfs.FileDescription
	outFD         int32
}

func newForeignSpliceRig(t *testing.T, h *ioUringTaskHarness) *foreignSpliceRig {
	t.Helper()
	rig := &foreignSpliceRig{
		creator: spawnPeerTaskWithCreds(t, h, h.task.Credentials()),
		peer:    spawnPeerTaskWithCreds(t, h, h.task.Credentials()),
	}
	var ring *taskRingHelper
	rig.creator.run(t, func(task *kernel.Task) error {
		var err error
		if ring, err = newTaskSQPollRing(task, rig.creator.scratch, 16, 500); err != nil {
			return err
		}
		rfd, wfd, err := makeTaskPipeFDs(task, rig.creator.scratch+512, linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		rig.params, rig.outFD = ring.params, wfd
		rig.outR, rig.outW = task.GetFile(rfd), task.GetFile(wfd)
		if err := putInt32Slice(task, rig.creator.scratch+512, []int32{wfd, rfd}); err != nil {
			return err
		}
		return registerIOUringOp(task, ring.ringFD, linux.IORING_REGISTER_FILES, rig.creator.scratch+512, 2)
	})
	rig.ringFile = shareRing(t, rig.creator, ring)
	t.Cleanup(func() {
		sctx := h.k.SupervisorContext()
		rig.ringFile.DecRef(sctx)
		rig.outR.DecRef(sctx)
		rig.outW.DecRef(sctx)
	})
	rig.peer.run(t, func(task *kernel.Task) error {
		rfd, wfd, err := makeTaskPipeFDs(task, rig.peer.scratch+512, linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "SECRET"); err != nil {
			return err
		}
		secret := task.GetFile(rfd)
		defer secret.DecRef(task)
		old, err := task.FDTable().NewFDAt(task, secretFD, secret, kernel.FDFlags{})
		if old != nil {
			old.DecRef(task)
		}
		return err
	})
	return rig
}

// submitFrom queues sqe from h and waits until the SQPOLL thread consumed it.
func (rig *foreignSpliceRig) submitFrom(t *testing.T, h *ioUringTaskHarness, sqe rawIOUringSQE) {
	t.Helper()
	h.run(t, func(task *kernel.Task) error {
		r, err := attachRig(h, task, rig.ringFile, rig.params)
		if err != nil {
			return err
		}
		if err := r.submitOnly(sqe); err != nil {
			return err
		}
		return waitSQHead(task, r.ringsAddr, r.params, r.sqTail, 0)
	})
}

// expectRefused enters the ring from the peer. The SPLICE must fail with
// ECANCELED and move no data of the peer.
func (rig *foreignSpliceRig) expectRefused(t *testing.T) {
	t.Helper()
	rig.peer.run(t, func(task *kernel.Task) error {
		r, err := attachRig(rig.peer, task, rig.ringFile, rig.params)
		if err != nil {
			return err
		}
		if err := r.expectNext("SPLICE of the creator", 1, cqeWant{res: errRes(linuxerr.ECANCELED)}); err != nil {
			return err
		}
		if ready := rig.outR.Readiness(eventMaskRead) & eventMaskRead; ready != 0 {
			return fmt.Errorf("the output pipe of the creator has data")
		}
		return expectFDData(task, "pipe of the peer", secretFD, "SECRET")
	})
}

// TestIOUringSQPollForeignFDTableCannotAdoptSplice verifies that a process with
// another descriptor table cannot run a queued SPLICE of the creator, after no
// live task shares the table of the creator.
func TestIOUringSQPollForeignFDTableCannotAdoptSplice(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-foreign-fdtable")
	rig := newForeignSpliceRig(t, h)
	var table *kernel.FDTable
	rig.creator.run(t, func(task *kernel.Task) error {
		// SQPOLL still resolves the output in the old table.
		table = task.FDTable()
		table.IncRef()
		_, _, err := Unshare(task, 0, arch.SyscallArguments{{Value: linux.CLONE_FILES}})
		return err
	})
	defer table.DecRef(h.k.SupervisorContext())
	rig.submitFrom(t, rig.creator, withUserData(spliceSQE(secretFD, rig.outFD, 6), 1))
	rig.expectRefused(t)
}

// exitBarrier is a file whose release blocks the exit of its task before the
// exit hooks stop the SQPOLL thread.
type exitBarrier struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	once    sync.Once
	reached chan struct{}
	resume  chan struct{}
}

func (f *exitBarrier) Release(context.Context) {
	f.once.Do(func() { close(f.reached) })
	select {
	case <-f.resume:
	case <-time.After(15 * time.Second):
	}
}

// pinExit keeps the memory manager of task alive, so that SQPOLL can still
// borrow it, and installs barrier as the last descriptor.
func pinExit(task *kernel.Task, barrier *exitBarrier) (*mm.MemoryManager, error) {
	m := task.MemoryManager()
	if m == nil || !m.IncUsers() {
		return nil, fmt.Errorf("the task has no live memory manager")
	}
	if barrier == nil {
		return m, nil
	}
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[exit-barrier]")
	defer vd.DecRef(task)
	if err := barrier.vfsfd.Init(barrier, linux.O_RDONLY, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return m, err
	}
	defer barrier.vfsfd.DecRef(task)
	_, err := task.NewFDFrom(0, &barrier.vfsfd, kernel.FDFlags{})
	return m, err
}

// TestIOUringSQPollExitingCreatorForeignPeerCannotAdoptSplice verifies the same
// refusal while the creator exits and the SQPOLL thread still runs.
func TestIOUringSQPollExitingCreatorForeignPeerCannotAdoptSplice(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-exiting-creator")
	rig := newForeignSpliceRig(t, h)
	barrier := &exitBarrier{reached: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(barrier.resume) })
	defer resume()
	var creatorMM *mm.MemoryManager
	rig.creator.run(t, func(task *kernel.Task) (err error) {
		creatorMM, err = pinExit(task, barrier)
		return err
	})
	defer creatorMM.DecUsers(h.k.SupervisorContext())

	signalKill(t, rig.creator)
	select {
	case <-barrier.reached:
	case <-time.After(3 * time.Second):
		t.Fatal("the creator did not reach the release of its descriptors")
	}
	splice := withUserData(spliceSQE(secretFD, 0, 6), 1)
	splice.flags = linux.IOSQE_FIXED_FILE
	rig.submitFrom(t, rig.peer, splice)
	rig.expectRefused(t)
	resume()
	rig.creator.task.ThreadGroup().WaitExited()
}

// TestIOUringSQPollExitingCreatorTaskBoundNeverStrands races the exit of the
// creator against SQPOLL and its TEE requests. Every consumed request must post
// a CQE.
func TestIOUringSQPollExitingCreatorTaskBoundNeverStrands(t *testing.T) {
	for round := range 8 {
		// Every round has its own kernel, because a closed ring counts against
		// MaxSQPollRings until its poller exits.
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			runExitingCreatorRound(t, bootIOUringTestTask(t, "sqpoll-exited-creator"), round)
		})
	}
}

func runExitingCreatorRound(t *testing.T, h *ioUringTaskHarness, round int) {
	rig := newForeignSpliceRig(t, h)
	var creatorMM *mm.MemoryManager
	rig.creator.run(t, func(task *kernel.Task) (err error) {
		creatorMM, err = pinExit(task, nil)
		return err
	})
	defer creatorMM.DecUsers(h.k.SupervisorContext())
	rig.peer.run(t, func(task *kernel.Task) error {
		r, err := attachRig(rig.peer, task, rig.ringFile, rig.params)
		if err != nil {
			return err
		}
		for i := range 8 {
			tee := withOpFlags(withAsync(teeSQE(1, 0, 4)), linux.SPLICE_F_FD_IN_FIXED)
			tee.flags |= linux.IOSQE_FIXED_FILE
			// io_uring_enter fails once the creator exits, so only store the SQE.
			if err := putUserSQERaw(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), tee); err != nil {
				return err
			}
			r.sqTail++
			if err := sqPollPushTail(task, r.ringsAddr, r.params, r.sqTail); err != nil {
				return err
			}
			if i == round {
				signalKill(t, rig.creator)
			}
		}
		return nil
	})
	rig.creator.task.ThreadGroup().WaitExited()
	rig.peer.run(t, func(task *kernel.Task) error {
		r, err := attachRig(rig.peer, task, rig.ringFile, rig.params)
		if err != nil {
			return err
		}
		consumed, err := getUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Head))
		if err != nil {
			return err
		}
		return waitUserCQTail(task, r.ringsAddr, r.params, consumed, 2*time.Second)
	})
	killPeer(t, rig.peer)
}
