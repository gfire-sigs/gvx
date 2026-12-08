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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// blockingReleaseFD blocks in Release until releaseGate closes, as a
// lingering socket close does.
type blockingReleaseFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	releaseStarted chan struct{}
	releaseGate    chan struct{}
}

func (*blockingReleaseFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (*blockingReleaseFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{Mask: linux.STATX_TYPE | linux.STATX_MODE, Mode: linux.S_IFCHR | 0o666}, nil
}

func (f *blockingReleaseFD) Release(gvcontext.Context) {
	close(f.releaseStarted)
	<-f.releaseGate
}

// installTestFD initializes impl's vfsfd and installs it in task's
// descriptor table, which then holds the only reference.
func installTestFD(task *kernel.Task, vfsfd *vfs.FileDescription, impl vfs.FileDescriptionImpl, name string) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry(name)
	defer vd.DecRef(task)
	if err := vfsfd.Init(impl, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return -1, err
	}
	defer vfsfd.DecRef(task)
	return task.NewFDFrom(0, vfsfd, kernel.FDFlags{})
}

// TestIOUringSQPollBatchHandsLastFileReferenceToLaneDrop runs one SQPOLL
// batch of an inline FADVISE on a file X, which defers its file drop to the
// end of the batch, and a POLL_ADD whose Readiness holds the batch open.
// The owner closes X meanwhile, so the batch holds the last reference of X.
// The poller drops a reference that is not the last inline
// (sqPollBatch.dropNotLast), but the last one must go to laneDrop. If the
// poller ran the blocking Release of X itself, it could not serve the NOP
// submitted afterwards.
func TestIOUringSQPollBatchHandsLastFileReferenceToLaneDrop(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-last-file-ref")
	x := &blockingReleaseFD{releaseStarted: make(chan struct{}), releaseGate: make(chan struct{})}
	gate := &readinessGateFD{entered: make(chan struct{}), gate: make(chan struct{})}
	gateOpen, releaseOpen := false, false
	defer func() {
		if !gateOpen {
			close(gate.gate)
		}
		if !releaseOpen {
			close(x.releaseGate)
		}
	}()

	var (
		ringFD, xFD         int32
		params              linux.IOUringParams
		ringsAddr, sqesAddr hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		if xFD, err = installTestFD(task, &x.vfsfd, x, "[test-blocking-release]"); err != nil {
			return err
		}
		gateFD, err := installTestFD(task, &gate.vfsfd, gate, "[test-readiness-gate]")
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FADVISE,
			Fd:       xFD,
			UserData: 0x7b01,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       gateFD,
			UserData: 0x7b02,
		}, linux.POLLIN, 0); err != nil {
			return err
		}
		return submitSQPollTail(task, ringFD, ringsAddr, params, 2)
	})
	select {
	case <-gate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the SQPOLL batch never polled the gate file")
	}

	// Close X while the batch holds the FADVISE request's reference, so
	// that reference becomes the last one.
	h.run(t, func(task *kernel.Task) error {
		file := task.FDTable().Remove(task, xFD)
		if file == nil {
			return fmt.Errorf("Remove(%d) returned nil", xFD)
		}
		file.DecRef(task)
		return nil
	})
	if n := x.vfsfd.ReadRefs(); n != 1 {
		t.Fatalf("refs of X after close = %d, want 1 held by the SQPOLL batch", n)
	}
	close(gate.gate)
	gateOpen = true

	select {
	case <-x.releaseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing released X after its last reference dropped")
	}

	// Release of X now blocks. The poller must still serve a new
	// submission.
	h.run(t, func(task *kernel.Task) error {
		if err := ckptPutSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 0x7b03,
		}, 0, 0); err != nil {
			return err
		}
		if err := submitSQPollTail(task, ringFD, ringsAddr, params, 3); err != nil {
			return err
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			if err != nil {
				return err
			}
			if tail >= 3 {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("CQ tail = %d, want 3: the poller ran the blocking Release of the last file reference", tail)
			}
			time.Sleep(time.Millisecond)
		}
	})

	close(x.releaseGate)
	releaseOpen = true
	waitDrained(t, h, 1, "after the laneDrop release")
}

// submitSQPollTail publishes SQ tail tail on an SQPOLL ring and wakes the
// poller in case it sleeps.
func submitSQPollTail(task *kernel.Task, ringFD int32, ringsAddr hostarch.Addr, params linux.IOUringParams, tail uint32) error {
	if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), tail); err != nil {
		return err
	}
	_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
	})
	return err
}
