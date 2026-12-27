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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// opcodeCkptRig is a ring on a task whose /rpc/data.txt holds rpcData. A read
// of the file signals entered and waits until gate closes.
type opcodeCkptRig struct {
	h       *ckptTaskHarness
	ring    ckptRing
	cqHead  uint32
	fileFD  int32
	entered chan struct{}
	gate    chan struct{}
}

const rpcData = "0123456789abcdef"

func newOpcodeCkptRig(t *testing.T, name string) *opcodeCkptRig {
	t.Helper()
	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "data.txt"), []byte(rpcData), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	base, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}
	rig := &opcodeCkptRig{entered: make(chan struct{}, 8), gate: make(chan struct{})}
	cli := &hookRPCFSClient{Client: base, onRead: func(ctx context.Context, rel string, off, length int64) ([]byte, error) {
		rig.entered <- struct{}{}
		select {
		case <-rig.gate:
			return base.Read(ctx, rel, off, length)
		case <-ctx.Done():
			return nil, linuxerr.EINTR
		}
	}}
	rig.h = bootCkptIOUringKernel(t, name)
	mountHookRPCFS(t, rig.h, hostDir, cli)
	rig.h.run(t, func(task *kernel.Task) error {
		r := &rig.ring
		var err error
		r.ringFD, r.params, r.ringsAddr, r.sqesAddr, err = ckptSetupRing(task, rig.h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		rig.fileFD, err = q2OpenGuestFile(task, "/rpc/data.txt", linux.O_RDONLY)
		return err
	})
	return rig
}

// submit submits sqe from task.
func (rig *opcodeCkptRig) submit(task *kernel.Task, sqe linux.IOUringSqe) error {
	return q2SubmitOne(task, &rig.ring, sqe, 0)
}

// expect reaps one CQE and compares its result and flags.
func (rig *opcodeCkptRig) expect(task *kernel.Task, step string, cqHead *uint32, res int32, flags uint32) error {
	cqe, err := q2ReapOne(task, rig.ring.ringFD, rig.ring.params, rig.ring.ringsAddr, cqHead)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqe.Res != res || cqe.Flags != flags {
		return fmt.Errorf("%s CQE = %+v, want res %d and flags %#x", step, cqe, res, flags)
	}
	return nil
}

// provide adds n buffers of 32 bytes at addr to group. The first ID is 0.
func (rig *opcodeCkptRig) provide(task *kernel.Task, group uint16, addr hostarch.Addr, n int32) error {
	if err := rig.submit(task, linux.IOUringSqe{
		Opcode: linux.IORING_OP_PROVIDE_BUFFERS, Fd: n, AddrOrSpliceOff: uint64(addr), Len: 32, BufIndexOrGroup: group,
	}); err != nil {
		return err
	}
	return rig.expect(task, "PROVIDE_BUFFERS", &rig.cqHead, 0, 0)
}

// requeueTwice runs two quiesce and resume cycles while a request waits in the
// file read. It opens the gate before the last resume.
func (rig *opcodeCkptRig) requeueTwice(t *testing.T) {
	t.Helper()
	k := rig.h.k
	for cycle := range 2 {
		awaitSignal(t, rig.entered, fmt.Sprintf("cycle %d: the request in the file read", cycle))
		if err := iouring.PreQuiesceForSave(context.Background(), k, 2*time.Second); err != nil {
			t.Fatalf("cycle %d: PreQuiesceForSave = %v, want nil", cycle, err)
		}
		k.Pause()
		err := iouring.QuiesceForSave(context.Background(), k, 2*time.Second)
		if cycle == 1 {
			close(rig.gate)
		}
		iouring.ResumeAfterSave(k)
		k.Unpause()
		if err != nil {
			t.Fatalf("cycle %d: QuiesceForSave = %v, want nil", cycle, err)
		}
	}
}

// expectTaskBytes compares guest memory with want.
func expectTaskBytes(task *kernel.Task, addr hostarch.Addr, want string) error {
	got := make([]byte, len(want))
	if _, err := task.CopyInBytes(addr, got); err != nil {
		return err
	}
	if string(got) != want {
		return fmt.Errorf("guest memory = %q, want %q", got, want)
	}
	return nil
}

// TestIOUringCheckpointRequeuesStalledReads verifies that checkpoint requeues a
// read that a file server stalls, and that the read then runs exactly once.
func TestIOUringCheckpointRequeuesStalledReads(t *testing.T) {
	const group = 7
	t.Run("file position", func(t *testing.T) {
		rig := newOpcodeCkptRig(t, "iouring-requeue-fpos")
		buf := rig.h.scratch + 512
		rig.h.run(t, func(task *kernel.Task) error {
			return rig.submit(task, linux.IOUringSqe{
				Opcode: linux.IORING_OP_READ, Fd: rig.fileFD, OffOrAddrOrCmdOp: ^uint64(0), AddrOrSpliceOff: uint64(buf), Len: 4,
			})
		})
		rig.requeueTwice(t)
		rig.h.run(t, func(task *kernel.Task) error {
			if err := rig.expect(task, "READ", &rig.cqHead, 4, 0); err != nil {
				return err
			}
			file := task.GetFile(rig.fileFD)
			if file == nil {
				return linuxerr.EBADF
			}
			defer file.DecRef(task)
			pos, err := file.Seek(task, 0, linux.SEEK_CUR)
			if err != nil {
				return err
			}
			if pos != 4 {
				return fmt.Errorf("file position = %d, want 4", pos)
			}
			return expectTaskBytes(task, buf, rpcData[:4])
		})
	})
	t.Run("provided buffer", func(t *testing.T) {
		rig := newOpcodeCkptRig(t, "iouring-requeue-select")
		buf := rig.h.scratch + 512
		rig.h.run(t, func(task *kernel.Task) error {
			if err := rig.provide(task, group, buf, 1); err != nil {
				return err
			}
			return rig.submit(task, linux.IOUringSqe{
				Opcode: linux.IORING_OP_READ, Flags: linux.IOSQE_BUFFER_SELECT, Fd: rig.fileFD,
				OffOrAddrOrCmdOp: 4, Len: 8, BufIndexOrGroup: group,
			})
		})
		// The group has one buffer, so every abandoned attempt must return it.
		rig.requeueTwice(t)
		rig.h.run(t, func(task *kernel.Task) error {
			if err := rig.expect(task, "READ", &rig.cqHead, 8, linux.IORING_CQE_F_BUFFER); err != nil {
				return err
			}
			return expectTaskBytes(task, buf, rpcData[4:12])
		})
	})
	t.Run("splice", func(t *testing.T) {
		rig := newOpcodeCkptRig(t, "iouring-requeue-splice")
		var rfd int32
		rig.h.run(t, func(task *kernel.Task) error {
			r, wfd, rFile, wFile, err := ckptMakePipeFDs(task, rig.h.scratch+640)
			if err != nil {
				return err
			}
			rFile.DecRef(task)
			wFile.DecRef(task)
			rfd = r
			return rig.submitSplice(task, rig.fileFD, 4, wfd, 8)
		})
		rig.requeueTwice(t)
		rig.h.run(t, func(task *kernel.Task) error {
			if err := rig.expect(task, "SPLICE", &rig.cqHead, 8, 0); err != nil {
				return err
			}
			return expectPipeData(task, rfd, rpcData[4:12])
		})
	})
}

// submitSplice submits a SPLICE of n bytes. The output has no offset.
func (rig *opcodeCkptRig) submitSplice(task *kernel.Task, in int32, offIn uint64, out int32, n uint32) error {
	slot := rig.ring.sqTail & (rig.ring.params.SqEntries - 1)
	spliceFD := rig.ring.sqesAddr + hostarch.Addr(slot)*64 + 44
	sqe := linux.IOUringSqe{
		Opcode: linux.IORING_OP_SPLICE, Fd: out, OffOrAddrOrCmdOp: ^uint64(0), AddrOrSpliceOff: offIn, Len: n,
	}
	if err := rig.ring.push(task, sqe, 0); err != nil {
		return err
	}
	if err := ckptPutU32(task, spliceFD, uint32(in)); err != nil {
		return err
	}
	return rig.ring.enterOne(task)
}

// enterOne publishes and submits one pushed SQE.
func (r *ckptRing) enterOne(task *kernel.Task) error {
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{{Value: uintptr(r.ringFD)}, {Value: 1}})
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("io_uring_enter submitted %d, want 1", n)
	}
	return nil
}

// expectPipeData reads len(want) bytes from fd without blocking.
func expectPipeData(task *kernel.Task, fd int32, want string) error {
	file := task.GetFile(fd)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(task)
	got := make([]byte, 64)
	n, err := file.Read(task, usermem.BytesIOSequence(got), vfs.ReadOptions{})
	if err != nil {
		return fmt.Errorf("read the pipe: %w", err)
	}
	if string(got[:n]) != want {
		return fmt.Errorf("pipe data = %q, want %q", got[:n], want)
	}
	return nil
}

// armedPipes are the pipes of the requests that wait across the checkpoint.
type armedPipes struct {
	multishot, fixed, spliceIn, spliceOut [2]int32
}

// TestIOUringCheckpointRestoresArmedReads verifies that READ_MULTISHOT,
// READ_FIXED, and SPLICE requests that wait for a pipe survive a checkpoint in
// the running and in the restored sandbox, with their buffers.
func TestIOUringCheckpointRestoresArmedReads(t *testing.T) {
	const name, group = "iouring-ckpt-armed-reads", 3
	rig := newOpcodeCkptRig(t, name)
	page := hostarch.Addr(hostarch.PageSize)
	selectBuf, fixedBuf := rig.h.scratch+512, rig.h.scratch+2*page
	var p armedPipes
	rig.h.run(t, func(task *kernel.Task) error {
		for _, fds := range []*[2]int32{&p.multishot, &p.fixed, &p.spliceIn, &p.spliceOut} {
			rfd, wfd, rFile, wFile, err := ckptMakePipeFDs(task, rig.h.scratch+640)
			if err != nil {
				return err
			}
			rFile.DecRef(task)
			wFile.DecRef(task)
			*fds = [2]int32{rfd, wfd}
		}
		if err := rig.provide(task, group, selectBuf, 2); err != nil {
			return err
		}
		if err := rig.ring.registerBuffer(task, rig.h.scratch+768, fixedBuf); err != nil {
			return err
		}
		if err := rig.submit(task, linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ_MULTISHOT, Flags: linux.IOSQE_BUFFER_SELECT, Fd: p.multishot[0],
			OffOrAddrOrCmdOp: ^uint64(0), BufIndexOrGroup: group,
		}); err != nil {
			return err
		}
		if err := rig.submit(task, linux.IOUringSqe{
			Opcode: linux.IORING_OP_READ_FIXED, Fd: p.fixed[0], OffOrAddrOrCmdOp: ^uint64(0),
			AddrOrSpliceOff: uint64(fixedBuf), Len: 8,
		}); err != nil {
			return err
		}
		return rig.submitSplice(task, p.spliceIn[0], ^uint64(0), p.spliceOut[1], 8)
	})
	restored := vetoCheckpointAndRestore(t, rig.h, name)
	for _, h := range []*ckptTaskHarness{rig.h, restored} {
		h.run(t, func(task *kernel.Task) error {
			cqHead := rig.cqHead
			for _, s := range []struct {
				step  string
				wfd   int32
				data  string
				flags uint32
			}{
				{"READ_MULTISHOT", p.multishot[1], "multi", linux.IORING_CQE_F_BUFFER | linux.IORING_CQE_F_MORE},
				{"READ_FIXED", p.fixed[1], "fixed", 0},
				{"SPLICE", p.spliceIn[1], "splice", 0},
			} {
				if err := writePipeData(task, s.wfd, s.data); err != nil {
					return err
				}
				if err := rig.expect(task, s.step, &cqHead, int32(len(s.data)), s.flags); err != nil {
					return err
				}
			}
			if err := expectTaskBytes(task, selectBuf, "multi"); err != nil {
				return err
			}
			if err := expectTaskBytes(task, fixedBuf, "fixed"); err != nil {
				return err
			}
			return expectPipeData(task, p.spliceOut[0], "splice")
		})
	}
}

func writePipeData(task *kernel.Task, fd int32, data string) error {
	file := task.GetFile(fd)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(task)
	_, err := file.Write(task, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	return err
}
