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
	"z.gfire.dev/gvx/pkg/sentry/memmap"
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

// TestIOUringCheckpointKeepsExitedRingCreator verifies that two rings created
// by one process can still clone buffers after that process exits and
// checkpoint saves its MemoryManager with zero active users. Cloning into
// another live or exited process's ring, or across mismatched user accounts,
// still fails with EINVAL. The second checkpoint exercises saving a
// MemoryManager that was restored with zero active users.
func TestIOUringCheckpointKeepsExitedRingCreator(t *testing.T) {
	const name = "iouring-ckpt-clone-exited"
	h := bootCkptIOUringKernel(t, name)
	creator := spawnCkptPeerTask(t, h)
	otherCreator := spawnCkptPeerTask(t, h)
	var files []*vfs.FileDescription
	defer func() {
		sctx := h.k.SupervisorContext()
		for _, file := range files {
			if file != nil {
				file.DecRef(sctx)
			}
		}
	}()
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
		// Create two unprivileged rings (limited=true, uid=1000) in the same
		// process and one ring at uid=2000 to verify non-zero ringAccount fields
		// survive checkpoint/restore alongside the exited MM.
		if err := task.SetRESUID(1000, 1000, 2000); err != nil {
			return err
		}
		for i := range 2 {
			fd, _, _, _, err := ckptSetupRing(task, creator.scratch+512, 4, 0)
			if err != nil {
				return err
			}
			files = append(files, task.GetFile(fd))
			if i == 0 {
				src := ckptRing{ringFD: fd}
				if err := src.registerBuffer(task, creator.scratch+768, creator.scratch+hostarch.Addr(hostarch.PageSize)); err != nil {
					return err
				}
			}
		}
		if err := task.SetRESUID(2000, 2000, 2000); err != nil {
			return err
		}
		fd, _, _, _, err := ckptSetupRing(task, creator.scratch+512, 4, 0)
		if err != nil {
			return err
		}
		files = append(files, task.GetFile(fd))
		return nil
	})
	otherCreator.run(t, func(task *kernel.Task) error {
		fd, _, _, _, err := ckptSetupRing(task, otherCreator.scratch+512, 4, 0)
		if err != nil {
			return err
		}
		files = append(files, task.GetFile(fd))
		return nil
	})
	// fds layout:
	//   0, 1: privileged rings of creator (0 has a registered buffer)
	//   2, 3: unprivileged uid=1000 rings of creator (2 has a registered buffer)
	//   4:    unprivileged uid=2000 ring of creator
	//   5:    privileged ring of otherCreator (second distinct exited MM)
	//   6:    privileged ring of live h.task
	var fds []int32
	h.run(t, func(task *kernel.Task) error {
		for i, file := range files {
			fd, err := task.NewFDFrom(3, file, kernel.FDFlags{})
			file.DecRef(task)
			files[i] = nil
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
	otherMM := otherCreator.task.MemoryManager()
	killAndWait(t, creator)
	killAndWait(t, otherCreator)
	if creatorMM.IncUsers() {
		creatorMM.DecUsers(h.k.SupervisorContext())
		t.Fatal("the address space of creator still has users")
	}
	if otherMM.IncUsers() {
		otherMM.DecUsers(h.k.SupervisorContext())
		t.Fatal("the address space of otherCreator still has users")
	}
	// A restored task has the same addresses as h.task.
	arg := h.scratch + 704
	check := func(h *ckptTaskHarness) {
		h.run(t, func(task *kernel.Task) error {
			if err := ckptCloneBuffer(task, arg, fds[1], fds[0], 0, linux.IORING_REGISTER_DST_REPLACE); err != nil {
				return fmt.Errorf("two privileged rings of exited creator: %w", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[3], fds[2], 0, linux.IORING_REGISTER_DST_REPLACE); err != nil {
				return fmt.Errorf("two uid=1000 rings of exited creator: %w", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[4], fds[2], 0, 0); !errors.Is(err, linuxerr.EINVAL) {
				return fmt.Errorf("uid=1000 to uid=2000 of exited creator = %w, want EINVAL", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[1], fds[2], 0, linux.IORING_REGISTER_DST_REPLACE); !errors.Is(err, linuxerr.EINVAL) {
				return fmt.Errorf("uid=1000 to privileged of exited creator = %w, want EINVAL", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[5], fds[0], 0, 0); !errors.Is(err, linuxerr.EINVAL) {
				return fmt.Errorf("two rings of different exited creators = %w, want EINVAL", err)
			}
			if err := ckptCloneBuffer(task, arg, fds[6], fds[0], 0, 0); !errors.Is(err, linuxerr.EINVAL) {
				return fmt.Errorf("ring of live other process = %w, want EINVAL", err)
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

// TestIOUringCloneBuffersAcrossExecve verifies that execve replaces the
// process's MemoryManager so cloning between a pre-execve ring and a
// post-execve ring fails with EINVAL, while two pre-execve rings (and a
// self-clone of a pre-execve ring) can still clone buffers.
func TestIOUringCloneBuffersAcrossExecve(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-clone-execve")
	var pre0, pre1 int32
	h.run(t, func(task *kernel.Task) error {
		var err error
		pre0, _, _, _, err = ckptSetupRing(task, h.scratch+512, 4, 0)
		if err != nil {
			return err
		}
		pre1, _, _, _, err = ckptSetupRing(task, h.scratch+512, 4, 0)
		if err != nil {
			return err
		}
		src := ckptRing{ringFD: pre0}
		if err := src.registerBuffer(task, h.scratch+768, h.scratch+hostarch.Addr(hostarch.PageSize)); err != nil {
			return err
		}
		// Keep both rings open across execve.
		for _, fd := range []int32{pre0, pre1} {
			if err := task.FDTable().SetFlags(task, fd, kernel.FDFlags{}); err != nil {
				return fmt.Errorf("clear CLOEXEC on fd %d: %w", fd, err)
			}
		}
		return nil
	})
	execInit(t, h)
	h.run(t, func(task *kernel.Task) error {
		// Map fresh scratch memory in the post-execve address space.
		scratch, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   2 * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			return fmt.Errorf("MMap post-execve scratch: %w", err)
		}
		post, _, _, _, err := ckptSetupRing(task, scratch+512, 4, 0)
		if err != nil {
			return err
		}
		arg := scratch + 704
		if err := ckptCloneBuffer(task, arg, post, pre0, 0, 0); !errors.Is(err, linuxerr.EINVAL) {
			return fmt.Errorf("pre-execve to post-execve = %w, want EINVAL", err)
		}
		if err := ckptCloneBuffer(task, arg, pre1, pre0, 0, 0); err != nil {
			return fmt.Errorf("pre-execve to pre-execve: %w", err)
		}
		if err := ckptCloneBuffer(task, arg, pre0, pre0, 0, linux.IORING_REGISTER_DST_REPLACE); err != nil {
			return fmt.Errorf("pre-execve self-clone: %w", err)
		}
		return nil
	})
}

// TestIOUringCheckpointRestoresClonedBuffers verifies that a cloned buffer
// table with empty leading slots survives checkpoint in both the running and
// restored sandboxes, and that both rings keep matching creator accounts so a
// later clone can grow the table.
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

// expectClonedSlots verifies that rig's buffer table initially has buf only in
// slot 2 (with slots 0, 1, and 3 failing with EFAULT), calls grow, verifies
// that slots 2 and 4 hold buf (with slots 0, 1, 3, and 5 failing with EFAULT),
// and checks the resulting pipe output. It takes rig by value so two sandboxes
// can start from the same ring positions.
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
