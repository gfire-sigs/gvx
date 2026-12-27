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
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestIOUringHardLinkedInstallsAfterExec hard-links SOCKET and
// FIXED_FD_INSTALL behind an OPENAT that outlives execve. None of the three
// requests may install a descriptor into the table of the new program.
func TestIOUringHardLinkedInstallsAfterExec(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-hardlink-exec")
	openStarted, releaseOpen := mountBlockingOpenFS(t, h)
	runner := spawnCkptPeerTask(t, h)

	var ring *waitOpRing
	var ringFile *vfs.FileDescription
	runner.run(t, func(task *kernel.Task) error {
		var err error
		if ring, err = newWaitOpRing(task, runner, 0); err != nil {
			return err
		}
		if ringFile = task.GetFile(ring.ringFD); ringFile == nil {
			return linuxerr.EBADF
		}
		return submitHardLinkedInstalls(task, ring, runner.scratch+512)
	})
	peer := *ring
	peer.owner = h
	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		peer.ringsAddr, err = mapRingFile(task, ringFile)
		return err
	})
	awaitOpenStarted(t, openStarted)
	execInit(t, runner)
	openFDs := func() (fds map[int32]struct{}) {
		runner.run(t, func(task *kernel.Task) error {
			fds = snapshotOpenFDs(task)
			return nil
		})
		return fds
	}
	before := openFDs()
	releaseOpen()

	cqes := peer.peekCQEs(t, 3)
	if len(cqes) != 3 {
		t.Fatalf("CQEs = %+v, want 3", cqes)
	}
	for _, cqe := range cqes {
		if cqe.Res >= 0 {
			t.Errorf("CQE after execve = %+v, want an error", cqe)
		}
	}
	if after := openFDs(); !maps.Equal(before, after) {
		t.Fatalf("descriptors after the chain = %v, want %v (CQEs = %+v)", after, before, cqes)
	}
}

// submitHardLinkedInstalls submits OPENAT of the gated file, SOCKET, and
// FIXED_FD_INSTALL as one chain. It places its data at addr.
func submitHardLinkedInstalls(task *kernel.Task, ring *waitOpRing, addr hostarch.Addr) error {
	fd, err := q2OpenGuestFile(task, "/init", linux.O_RDONLY|linux.O_CLOEXEC)
	if err != nil {
		return err
	}
	if err := ckptPutU32(task, addr, uint32(fd)); err != nil {
		return err
	}
	if _, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
		{Value: uintptr(ring.ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(addr)}, {Value: 1},
	}); err != nil {
		return fmt.Errorf("REGISTER_FILES: %w", err)
	}
	path := addr + 64
	if _, err := task.CopyOutBytes(path, []byte("/slow/target\x00")); err != nil {
		return err
	}
	return ring.submit(
		task,
		ckptSQE{
			Opcode: linux.IORING_OP_OPENAT, Flags: linux.IOSQE_IO_HARDLINK, Fd: linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(path), UserData: 1,
		},
		ckptSQE{
			Opcode: linux.IORING_OP_SOCKET, Flags: linux.IOSQE_IO_HARDLINK, Fd: linux.AF_UNIX,
			OffOrAddrOrCmdOp: uint64(linux.SOCK_STREAM), UserData: 2,
		},
		ckptSQE{Opcode: linux.IORING_OP_FIXED_FD_INSTALL, Flags: linux.IOSQE_FIXED_FILE, UserData: 3},
	)
}

// User data of the requests that TestIOUringAllArmedClassesReadyBetweenQuiesceAndSave
// adds to the ring of armedWaitOps.
const (
	ckptAllUserRead = 5
	ckptAllUserPoll = 6
)

// TestIOUringAllArmedClassesReadyBetweenQuiesceAndSave arms one request of each
// class in one sandbox: socket, pipe, poll, epoll, futex, and child waits. All
// of them become ready after the checkpoint quiesce and before the save. The
// resumed kernel and the restored kernel must complete every request without
// another event.
func TestIOUringAllArmedClassesReadyBetweenQuiesceAndSave(t *testing.T) {
	const name = "iouring-all-classes-ready"
	h := bootCkptIOUringKernel(t, name)
	var sockets ckptNetSockets
	var waits *armedWaitOps
	var writers [2]*vfs.FileDescription
	readBuf := h.scratch + 2048
	h.run(t, func(task *kernel.Task) error {
		err := sockets.arm(task, h.scratch)
		if err != nil {
			return err
		}
		if waits, err = armWaitOps(task, h); err != nil {
			return err
		}
		var readers [2]int32
		for i := range readers {
			rfd, _, rFile, wFile, err := ckptMakePipeFDs(task, readBuf+64)
			if err != nil {
				return err
			}
			rFile.DecRef(task)
			readers[i], writers[i] = rfd, wFile
		}
		return waits.ring.submit(
			task,
			ckptSQE{Opcode: linux.IORING_OP_READ, Fd: readers[0], AddrOrSpliceOff: uint64(readBuf), Len: 4, UserData: ckptAllUserRead},
			ckptSQE{Opcode: linux.IORING_OP_POLL_ADD, Fd: readers[1], opFlags: linux.POLLIN, UserData: ckptAllUserPoll},
		)
	})
	sctx := h.k.SupervisorContext()
	t.Cleanup(func() {
		for _, f := range []*vfs.FileDescription{sockets.recvPeer, waits.pipeW, writers[0], writers[1]} {
			f.DecRef(sctx)
		}
	})
	waitIOUringInflight(t, h, "the requests are armed", uint64(len(readyResults))+4)

	if err := iouring.QuiesceForSave(sctx, h.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	waits.makeReady(t, h)
	for _, f := range []*vfs.FileDescription{sockets.recvPeer, writers[0], writers[1]} {
		if _, err := f.Write(sctx, usermem.BytesIOSequence([]byte("RECV")), vfs.WriteOptions{}); err != nil {
			t.Fatalf("make a request ready: %v", err)
		}
	}
	h.run(t, func(task *kernel.Task) error {
		_, _, err := slinux.Connect(task, 0, sockets.addressArgs(sockets.client))
		return err
	})
	restored := saveQuiescedAndRestore(t, h, name)

	want := maps.Clone(readyResults)
	want[ckptAllUserRead], want[ckptAllUserPoll] = 4, linux.POLLIN
	for _, target := range []*ckptTaskHarness{h, restored} {
		ring := *waits.ring
		ring.owner = target
		got := make(map[uint64]int32)
		for _, cqe := range ring.peekCQEs(t, len(want)) {
			got[cqe.UserData] = cqe.Res
		}
		if !maps.Equal(got, want) {
			t.Fatalf("CQE results = %v, want %v (restored kernel: %t)", got, want, target == restored)
		}
		target.run(t, func(task *kernel.Task) error { return expectTaskBytes(task, readBuf, "RECV") })
		target.run(t, sockets.verify)
	}
}

// TestIOUringPreQuiesceBusyDuringRingTeardown closes a ring whose FUTEX_WAIT
// cannot finish its cancellation. No worker runs, but the checkpoint must wait
// for the teardown and report ErrBusy at its deadline.
func TestIOUringPreQuiesceBusyDuringRingTeardown(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-prequiesce-teardown", 0, false)
	c.owner.run(t, func(task *kernel.Task) error {
		if err := c.unmap(task); err != nil {
			return err
		}
		_, err := ckptInvokeSyscall(task, ckptSysClose, arch.SyscallArguments{{Value: uintptr(c.ringFD)}})
		return err
	})
	if st := iouring.SandboxStats(c.h.k); st.Workers != 0 {
		t.Fatalf("stats after close = %+v, want no worker", st)
	}
	err := iouring.PreQuiesceForSave(context.Background(), c.h.k, 100*time.Millisecond)
	if err == nil {
		iouring.ResumeAfterSave(c.h.k)
	}
	c.fault.release()
	if !errors.Is(err, iouring.ErrBusy) {
		t.Fatalf("PreQuiesceForSave during the teardown = %v, want ErrBusy", err)
	}
	if err := iouring.PreQuiesceForSave(context.Background(), c.h.k, 5*time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave after the teardown = %v, want nil", err)
	}
	iouring.ResumeAfterSave(c.h.k)
}
