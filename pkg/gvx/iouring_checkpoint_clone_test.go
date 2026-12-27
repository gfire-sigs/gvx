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
	"errors"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// ckptCloneBuffer clones the first buffer of the ring src into slot dstOff of
// the ring dst. It writes the argument to arg.
func ckptCloneBuffer(task *kernel.Task, arg hostarch.Addr, dst, src int32, dstOff, flags uint32) error {
	c := linux.IOUringCloneBuffers{SrcFD: uint32(src), Flags: flags, DstOff: dstOff, Nr: 1}
	raw := make([]byte, c.SizeBytes())
	c.MarshalBytes(raw)
	if _, err := task.CopyOutBytes(arg, raw); err != nil {
		return err
	}
	if _, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
		{Value: uintptr(dst)}, {Value: linux.IORING_REGISTER_CLONE_BUFFERS}, {Value: uintptr(arg)}, {Value: 1},
	}); err != nil {
		return fmt.Errorf("REGISTER_CLONE_BUFFERS to slot %d: %w", dstOff, err)
	}
	return nil
}

// TestIOUringCheckpointKeepsExitedRingCreator verifies that two rings of one
// process still share buffers after the process exits and a checkpoint saves
// its address space without users. A ring of another process stays refused.
// The second checkpoint saves an address space that was restored without users.
func TestIOUringCheckpointKeepsExitedRingCreator(t *testing.T) {
	const name = "iouring-ckpt-clone-exited"
	h := bootCkptIOUringKernel(t, name)
	creator := spawnCkptPeerTask(t, h)
	var files []*vfs.FileDescription
	creator.run(t, func(task *kernel.Task) error {
		for range 2 {
			fd, _, _, _, err := ckptSetupRing(task, creator.scratch+512, 4, 0)
			if err != nil {
				return err
			}
			files = append(files, task.GetFile(fd))
			if len(files) == 1 {
				src := ckptRing{ringFD: fd}
				if err := src.registerBuffer(task, creator.scratch+768, creator.scratch+hostarch.Addr(hostarch.PageSize)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	var fds []int32
	h.run(t, func(task *kernel.Task) error {
		for _, file := range files {
			fd, err := task.NewFDFrom(3, file, kernel.FDFlags{})
			file.DecRef(task)
			if err != nil {
				return err
			}
			fds = append(fds, fd)
		}
		own, _, _, _, err := ckptSetupRing(task, h.scratch+512, 4, 0)
		fds = append(fds, own)
		return err
	})
	creatorMM := creator.task.MemoryManager()
	killAndWait(t, creator)
	if creatorMM.IncUsers() {
		creatorMM.DecUsers(h.k.SupervisorContext())
		t.Fatal("the address space of the creator still has users")
	}
	// A restored task has the same addresses as h.task.
	arg := h.scratch + 704
	check := func(h *ckptTaskHarness) {
		h.run(t, func(task *kernel.Task) error {
			if err := ckptCloneBuffer(task, arg, fds[1], fds[0], 0, linux.IORING_REGISTER_DST_REPLACE); err != nil {
				return fmt.Errorf("two rings of the exited process: %w", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[2], fds[0], 0, 0); !errors.Is(err, linuxerr.EINVAL) {
				return fmt.Errorf("ring of another process = %w, want EINVAL", err)
			}
			return nil
		})
	}
	check(h)
	for range 2 {
		restored := vetoCheckpointAndRestore(t, h, name)
		check(h)
		check(restored)
		h = restored
	}
}

// TestIOUringCheckpointRestoresClonedBuffers verifies that a checkpoint keeps
// a table with empty leading slots that a clone created, in the running and in
// the restored sandbox. Both rings stay in one account, so a second clone can
// grow the table afterwards.
func TestIOUringCheckpointRestoresClonedBuffers(t *testing.T) {
	const name = "iouring-ckpt-clone"
	rig := newOpcodeCkptRig(t, name)
	page := hostarch.Addr(hostarch.PageSize)
	buf, arg := rig.h.scratch+2*page, rig.h.scratch+704
	var srcFD int32
	clone := func(task *kernel.Task, dstOff, flags uint32) error {
		return ckptCloneBuffer(task, arg, rig.ring.ringFD, srcFD, dstOff, flags)
	}
	rig.h.run(t, func(task *kernel.Task) error {
		fd, _, _, _, err := ckptSetupRing(task, rig.h.scratch+512, 4, 0)
		if err != nil {
			return err
		}
		srcFD = fd
		src := ckptRing{ringFD: fd}
		if err := src.registerBuffer(task, rig.h.scratch+768, buf); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(buf, []byte("c")); err != nil {
			return err
		}
		return clone(task, 2, 0)
	})
	restored := vetoCheckpointAndRestore(t, rig.h, name)
	for _, h := range []*ckptTaskHarness{rig.h, restored} {
		h.run(t, func(task *kernel.Task) error {
			return expectClonedSlots(task, *rig, buf, func() error {
				return clone(task, 4, linux.IORING_REGISTER_DST_REPLACE)
			})
		})
	}
}

// expectClonedSlots reports a table of rig that has buf in a slot other than
// slot 2, and then grows the table to slot 4 with grow. It uses a copy of rig,
// so two sandboxes can start from the same ring positions.
func expectClonedSlots(task *kernel.Task, rig opcodeCkptRig, buf hostarch.Addr, grow func() error) error {
	rfd, wfd, rFile, wFile, err := ckptMakePipeFDs(task, rig.h.scratch+640)
	if err != nil {
		return err
	}
	rFile.DecRef(task)
	wFile.DecRef(task)
	efault := -int32(kernel.ExtractErrno(linuxerr.EFAULT, -1))
	for _, step := range [][]int32{{efault, efault, 1, efault}, {efault, efault, 1, efault, 1, efault}} {
		for slot, res := range step {
			if err := rig.submit(task, linux.IOUringSqe{
				Opcode: linux.IORING_OP_WRITE_FIXED, Fd: wfd, OffOrAddrOrCmdOp: ^uint64(0),
				AddrOrSpliceOff: uint64(buf), Len: 1, BufIndexOrGroup: uint16(slot),
			}); err != nil {
				return err
			}
			if err := rig.expect(task, fmt.Sprintf("slot %d of %d", slot, len(step)-1), &rig.cqHead, res, 0); err != nil {
				return err
			}
		}
		if len(step) == 4 {
			if err := grow(); err != nil {
				return err
			}
		}
	}
	return expectPipeData(task, rfd, "ccc")
}
