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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// installTestFD initializes vfsfd with impl and installs it in the descriptor
// table of task, which then holds the only reference.
func installTestFD(task *kernel.Task, vfsfd *vfs.FileDescription, impl vfs.FileDescriptionImpl, name string) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry(name)
	defer vd.DecRef(task)
	if err := vfsfd.Init(impl, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return -1, err
	}
	defer vfsfd.DecRef(task)
	return task.NewFDFrom(0, vfsfd, kernel.FDFlags{})
}

// newCkptSQPollRing creates an SQPOLL ring of 8 entries on task.
func newCkptSQPollRing(task *kernel.Task, scratch hostarch.Addr) (*ckptRing, error) {
	fd, params, rings, sqes, err := ckptSetupRing(task, scratch, 8, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY)
	if err != nil {
		return nil, err
	}
	return &ckptRing{ringFD: fd, params: params, ringsAddr: rings, sqesAddr: sqes}, nil
}

// push stores sqe in the next slot. It does not publish the slot.
func (r *ckptRing) push(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	slot := r.sqTail & (r.params.SqEntries - 1)
	r.sqTail++
	return ckptPutSQE(task, r.sqesAddr, slot, sqe, opFlags)
}

// publishSQPoll publishes every pushed SQE and wakes the poller.
func (r *ckptRing) publishSQPoll(task *kernel.Task) error {
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
	})
	return err
}

// registerBuffer registers one page at addr as fixed buffer 0. The iovec is
// stored at iovAddr.
func (r *ckptRing) registerBuffer(task *kernel.Task, iovAddr, addr hostarch.Addr) error {
	iov := hostarch.ByteOrder.AppendUint64(nil, uint64(addr))
	iov = hostarch.ByteOrder.AppendUint64(iov, uint64(hostarch.PageSize))
	if _, err := task.CopyOutBytes(iovAddr, iov); err != nil {
		return err
	}
	_, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(iovAddr)}, {Value: 1},
	})
	return err
}

// awaitSignal fails t when ch does not close within 5 seconds.
func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// stalledStatFIFOFD reports itself as a FIFO. Its first Stat blocks until
// releaseStat closes. It is always writable and counts the bytes it accepts.
type stalledStatFIFOFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	statOnce    sync.Once
	statStarted chan struct{}
	releaseStat chan struct{}

	mu      sync.Mutex
	written int
}

func (*stalledStatFIFOFD) Release(gvcontext.Context) {}

func (*stalledStatFIFOFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

func (f *stalledStatFIFOFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	f.statOnce.Do(func() { close(f.statStarted) })
	<-f.releaseStat
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFIFO | 0o644}, nil
}

func (f *stalledStatFIFOFD) Write(ctx gvcontext.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	n, err := src.CopyIn(ctx, make([]byte, src.NumBytes()))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written += n
	return int64(n), err
}

func (f *stalledStatFIFOFD) writtenBytes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.written
}

// TestIOUringSQPollInlineIssueRefusedAfterCreatorRevocation covers an SQPOLL
// write to a FIFO whose Stat blocks while the creator thread group exits or
// calls execve. The write runs inline and never joins Ring.inflight. It must
// not copy from the revoked address space, which WRITE borrows from the batch
// and WRITE_FIXED holds through its fixed buffer.
func TestIOUringSQPollInlineIssueRefusedAfterCreatorRevocation(t *testing.T) {
	for _, op := range []struct {
		name   string
		opcode uint8
	}{
		{"Write", linux.IORING_OP_WRITE},
		{"WriteFixed", linux.IORING_OP_WRITE_FIXED},
	} {
		for _, ev := range creatorEvents {
			t.Run(op.name+"/"+ev.name, func(t *testing.T) {
				h := bootCkptIOUringKernel(t, "iouring-sqpoll-inline-revoke")
				f := &stalledStatFIFOFD{statStarted: make(chan struct{}), releaseStat: make(chan struct{})}
				releaseStat := sync.OnceFunc(func() { close(f.releaseStat) })
				t.Cleanup(releaseStat)
				creator := submitStalledFIFOWrite(t, h, f, op.opcode)
				awaitSignal(t, f.statStarted, "the SQPOLL thread to block in Stat")
				ev.run(t, creator)
				releaseStat()
				requireNoCopy(t, h, f, ev.event)
			})
		}
	}
}

// submitStalledFIFOWrite submits a one-byte write to f from a new creator. It
// also installs the ring in h, so that the ring outlives the creator.
func submitStalledFIFOWrite(t *testing.T, h *ckptTaskHarness, f *stalledStatFIFOFD, opcode uint8) *ckptTaskHarness {
	t.Helper()
	creator := spawnCkptPeerTask(t, h)
	page := hostarch.Addr(hostarch.PageSize)
	iovAddr, bufAddr := creator.scratch+page+256, creator.scratch+2*page
	var ringFile *vfs.FileDescription
	creator.run(t, func(task *kernel.Task) error {
		r, err := newCkptSQPollRing(task, creator.scratch)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(r.ringFD)
		if err := r.registerBuffer(task, iovAddr, bufAddr); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(bufAddr, []byte{'x'}); err != nil {
			return err
		}
		fd, err := installTestFD(task, &f.vfsfd, f, "[test-stalled-stat-fifo]")
		if err != nil {
			return err
		}
		if err := r.push(task, linux.IOUringSqe{
			Opcode: opcode, Fd: fd, AddrOrSpliceOff: uint64(bufAddr), Len: 1, OffOrAddrOrCmdOp: ^uint64(0),
		}, 0); err != nil {
			return err
		}
		return r.publishSQPoll(task)
	})
	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		_, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		return err
	})
	return creator
}

// requireNoCopy waits until the open ring has no request, and then verifies
// that f received no byte.
func requireNoCopy(t *testing.T, h *ckptTaskHarness, f *stalledStatFIFOFD, event string) {
	t.Helper()
	waitDrained(t, h, 1, "after the creator "+event)
	time.Sleep(100 * time.Millisecond)
	if n := f.writtenBytes(); n != 0 {
		t.Fatalf("the write copied %d byte(s) after the creator %s", n, event)
	}
}

// blockingReleaseFD blocks in Release until releaseGate closes, as the close of
// a lingering socket does.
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

// TestIOUringSQPollBatchHandsLastFileReferenceToLaneDrop runs an SQPOLL batch
// of an inline FADVISE and a POLL_ADD that holds the batch open. The owner
// closes the file of the FADVISE meanwhile, so the batch holds the last
// reference. The poller must not run the blocking Release itself, because it
// could then not serve the NOP submitted afterwards.
func TestIOUringSQPollBatchHandsLastFileReferenceToLaneDrop(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-last-file-ref")
	x := &blockingReleaseFD{releaseStarted: make(chan struct{}), releaseGate: make(chan struct{})}
	gate := &readinessGateFD{entered: make(chan struct{}), gate: make(chan struct{})}
	openGate := sync.OnceFunc(func() { close(gate.gate) })
	openRelease := sync.OnceFunc(func() { close(x.releaseGate) })
	defer openRelease()
	defer openGate()

	var (
		r   *ckptRing
		xFD int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newCkptSQPollRing(task, h.scratch); err != nil {
			return err
		}
		if xFD, err = installTestFD(task, &x.vfsfd, x, "[test-blocking-release]"); err != nil {
			return err
		}
		gateFD, err := installTestFD(task, &gate.vfsfd, gate, "[test-readiness-gate]")
		if err != nil {
			return err
		}
		if err := r.push(task, linux.IOUringSqe{Opcode: linux.IORING_OP_FADVISE, Fd: xFD}, 0); err != nil {
			return err
		}
		if err := r.push(task, linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Fd: gateFD}, linux.POLLIN); err != nil {
			return err
		}
		return r.publishSQPoll(task)
	})
	awaitSignal(t, gate.entered, "the SQPOLL batch to poll the gate file")

	h.run(t, func(task *kernel.Task) error {
		file := task.FDTable().Remove(task, xFD)
		if file == nil {
			return linuxerr.EBADF
		}
		file.DecRef(task)
		return nil
	})
	if n := x.vfsfd.ReadRefs(); n != 1 {
		t.Fatalf("references after the close = %d, want 1 of the SQPOLL batch", n)
	}
	openGate()
	awaitSignal(t, x.releaseStarted, "the release of the last reference")

	h.run(t, func(task *kernel.Task) error {
		if err := r.push(task, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP}, 0); err != nil {
			return err
		}
		if err := r.publishSQPoll(task); err != nil {
			return err
		}
		return waitCkptCQTail(task, r, 3)
	})
	openRelease()
	waitDrained(t, h, 1, "after the release")
}

// waitCkptCQTail waits up to 3 seconds until the CQ tail reaches want. It never
// enters the ring.
func waitCkptCQTail(task *kernel.Task, r *ckptRing, want uint32) error {
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		tail, err := ckptGetU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail))
		if err != nil {
			return err
		}
		if tail >= want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("CQ tail = %d, want %d: the poller is blocked, stats %+v", tail, want, iouring.SandboxStats(task.Kernel()))
		}
	}
}
