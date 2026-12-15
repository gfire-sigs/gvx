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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// readinessGateFD blocks the first Readiness call until gate closes, which
// holds an SQPOLL batch open inside an inline POLL_ADD.
type readinessGateFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	entered chan struct{}
	once    sync.Once
	gate    chan struct{}
	queue   waiter.Queue
}

func (f *readinessGateFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	f.once.Do(func() {
		close(f.entered)
		<-f.gate
	})
	return mask & waiter.ReadableEvents
}

func (f *readinessGateFD) EventRegister(e *waiter.Entry) error {
	f.queue.EventRegister(e)
	return nil
}

func (f *readinessGateFD) EventUnregister(e *waiter.Entry) { f.queue.EventUnregister(e) }

func (*readinessGateFD) Epollable() bool { return true }

func (*readinessGateFD) Release(gvcontext.Context) {}

func (*readinessGateFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*readinessGateFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFCHR | 0o666}, nil
}

// TestIOUringSQPollCreatorExitMidBatchKeepsLingerOffPoller holds an SQPOLL
// batch open while the creator exits. The creator's descriptor table holds
// a lingering socket. The batch's memory manager and descriptor table
// references then become the last ones. Dropping the table on the poller
// would run the socket's lingering release there and delay the memory
// manager behind it. The memory manager must be released while the socket
// still lingers, and Kernel.Pause must stay prompt.
func TestIOUringSQPollCreatorExitMidBatchKeepsLingerOffPoller(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-exit-mid-batch")
	lc := newLingerControl(t)
	creator := spawnCkptPeerTask(t, h)
	gate := &readinessGateFD{entered: make(chan struct{}), gate: make(chan struct{})}
	gateOpen := false
	defer func() {
		if !gateOpen {
			close(gate.gate)
		}
	}()

	var (
		creatorMM  *mm.MemoryManager
		creatorFDT *kernel.FDTable
	)
	creator.run(t, func(task *kernel.Task) error {
		creatorMM = task.MemoryManager()
		creatorFDT = task.FDTable()
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		if _, err := installLingeringFD(task, lc.file(), "[test-lingering-socket]"); err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-readiness-gate]")
		defer vd.DecRef(task)
		if err := gate.vfsfd.Init(gate, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		gateFD, err := task.NewFDFrom(0, &gate.vfsfd, kernel.FDFlags{})
		gate.vfsfd.DecRef(task)
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       gateFD,
			UserData: 0x7a03,
		}, linux.POLLIN); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the SQPOLL batch never polled the gate file")
	}

	// The creator exits while the batch holds its references, so they
	// become the last ones.
	exited := killThreadGroup(t, creator)
	deadline := time.Now().Add(5 * time.Second)
	for creatorMM.UsersCount() != 1 || creatorFDT.ReadRefs() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("creator exit left mm users=%d fdtable refs=%d, want 1 and 1 held by the batch", creatorMM.UsersCount(), creatorFDT.ReadRefs())
		}
		time.Sleep(time.Millisecond)
	}
	close(gate.gate)
	gateOpen = true

	lc.waitStarted(t, "the batch's descriptor table drop")
	deadline = time.Now().Add(3 * time.Second)
	for creatorMM.UsersCount() != 0 {
		if time.Now().After(deadline) {
			users := creatorMM.UsersCount()
			lc.end()
			<-exited
			t.Fatalf("memory manager users = %d while the socket lingers, want 0: the batch delayed it behind the linger", users)
		}
		time.Sleep(time.Millisecond)
	}
	pauseMustReturnPromptly(t, h, lc, "a lingering socket in the descriptor table of an SQPOLL batch")

	lc.end()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the creator never finished exiting")
	}
	waitDrained(t, h, 0, "after the linger ended")
}
