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
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// stalledStatFIFOFD reports itself as a FIFO whose first Stat stalls until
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
	buf := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, buf)
	f.mu.Lock()
	f.written += n
	f.mu.Unlock()
	return int64(n), err
}

func (f *stalledStatFIFOFD) writtenBytes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.written
}

// TestIOUringSQPollInlineIssueRefusedAfterCreatorRevocation covers a
// standalone SQPOLL WRITE to a FIFO whose Stat blocks while the creator
// thread group exits or calls execve. The WRITE takes the inline probe and
// never joins Ring.inflight, so admission alone cannot refuse it. It borrows
// the batch's memory manager, so it must complete with ECANCELED instead of
// copying from the revoked address space. A WRITE_FIXED from registered
// buffer 0 holds the same memory manager through its fixed-buffer pin.
func TestIOUringSQPollInlineIssueRefusedAfterCreatorRevocation(t *testing.T) {
	for _, op := range []struct {
		prefix string
		fixed  bool
	}{
		{prefix: ""},
		// Prep pins the registered buffer's memory manager (bufMM) without
		// capturing an identity.
		{prefix: "WriteFixed/", fixed: true},
	} {
		for _, ev := range creatorEvents {
			runSQPollInlineRevokeCase(t, op.prefix+ev.name, op.fixed, ev.event, ev.run)
		}
	}
}

// runSQPollInlineRevokeCase runs one case of
// TestIOUringSQPollInlineIssueRefusedAfterCreatorRevocation: a WRITE, or a
// WRITE_FIXED from registered buffer 0, revoked by creator event run.
func runSQPollInlineRevokeCase(t *testing.T, name string, fixed bool, event string, run func(*testing.T, *ckptTaskHarness)) {
	t.Run(name, func(t *testing.T) {
		h := bootCkptIOUringKernel(t, "iouring-sqpoll-inline-revoke")
		f := &stalledStatFIFOFD{statStarted: make(chan struct{}), releaseStat: make(chan struct{})}
		var statOnce sync.Once
		releaseStat := func() { statOnce.Do(func() { close(f.releaseStat) }) }
		t.Cleanup(releaseStat)

		creator := spawnCkptPeerTask(t, h)
		bufAddr := creator.scratch + 2*hostarch.Addr(hostarch.PageSize)
		var ringFile *vfs.FileDescription
		creator.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
			if err != nil {
				return err
			}
			ringFile = task.GetFile(ringFD)
			opcode := uint8(linux.IORING_OP_WRITE)
			if fixed {
				opcode = linux.IORING_OP_WRITE_FIXED
				iovAddr := creator.scratch + hostarch.Addr(hostarch.PageSize) + 256
				var iov [16]byte
				hostarch.ByteOrder.PutUint64(iov[0:8], uint64(bufAddr))
				hostarch.ByteOrder.PutUint64(iov[8:16], uint64(hostarch.PageSize))
				if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
					return err
				}
				if _, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_BUFFERS}, {Value: uintptr(iovAddr)}, {Value: 1},
				}); err != nil {
					return err
				}
			}
			if _, err := task.CopyOutBytes(bufAddr, []byte{'x'}); err != nil {
				return err
			}
			vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-stat-fifo]")
			defer vd.DecRef(task)
			if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
				return err
			}
			defer f.vfsfd.DecRef(task)
			fileFD, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
			if err != nil {
				return err
			}
			if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
				Opcode:           opcode,
				Fd:               fileFD,
				AddrOrSpliceOff:  uint64(bufAddr),
				Len:              1,
				OffOrAddrOrCmdOp: ^uint64(0),
				UserData:         0x7b01,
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
		h.run(t, func(task *kernel.Task) error {
			defer ringFile.DecRef(task)
			_, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
			return err
		})
		select {
		case <-f.statStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the SQPOLL poller to block in Stat")
		}

		run(t, creator)
		releaseStat()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if n := f.writtenBytes(); n != 0 {
				t.Fatalf("inline WRITE copied %d byte(s) from the creator address space after the creator %s", n, event)
			}
			st := iouring.SandboxStats(h.k)
			if st.Inflight == 0 && st.Workers == 0 && st.Rings == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("stats after the creator %s = %+v, want no inflight request on the open ring", event, st)
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		if n := f.writtenBytes(); n != 0 {
			t.Fatalf("inline WRITE copied %d byte(s) from the creator address space after the creator %s", n, event)
		}
	})
}
