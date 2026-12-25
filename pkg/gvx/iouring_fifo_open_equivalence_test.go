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
	"encoding/binary"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// sysOpenat returns the openat(2) number of the host architecture.
func sysOpenat() uintptr {
	if arch.Host == arch.ARM64 {
		return 56
	}
	return 257
}

// fifoEquivSubmitOne submits sqe on a new ring and returns its CQE.
func fifoEquivSubmitOne(task *kernel.Task, scratch hostarch.Addr, sqe linux.IOUringSqe, opFlags uint32) (linux.IOUringCqe, error) {
	ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	var sqTail, cqHead uint32
	if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, opFlags); err != nil {
		return linux.IOUringCqe{}, err
	}
	return q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
}

// TestIOUringFIFOOpenTruncAccessMatchesTaskPath verifies that an io_uring
// OPENAT(O_RDONLY|O_TRUNC) of a FIFO that the caller may not write obeys the
// same access check as openat(2). Before the fix, the FIFO fast path dropped
// O_TRUNC, so it skipped the write permission check that the task path makes
// and returned a descriptor.
func TestIOUringFIFOOpenTruncAccessMatchesTaskPath(t *testing.T) {
	const (
		fifoPath = "/fifo"
		flags    = linux.O_RDONLY | linux.O_TRUNC | linux.O_NONBLOCK
	)
	h := bootCkptIOUringKernel(t, "iouring-fifo-trunc-access")
	h.run(t, func(task *kernel.Task) error {
		root, pop := vetoGuestPop(task, fifoPath)
		defer root.DecRef(task)
		if err := task.Kernel().VFS().MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{Mode: linux.S_IFIFO | 0o644}); err != nil {
			return fmt.Errorf("mknod %s: %w", fifoPath, err)
		}
		// Drop root: uid 1000 may read the root-owned FIFO but not write it.
		if err := task.SetRESUID(1000, 1000, 1000); err != nil {
			return fmt.Errorf("setresuid: %w", err)
		}
		if task.Credentials().EffectiveKUID != auth.KUID(1000) {
			return fmt.Errorf("euid = %d, want 1000", task.Credentials().EffectiveKUID)
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte(fifoPath), 0)); err != nil {
			return err
		}

		_, taskErr := ckptInvokeSyscall(task, sysOpenat(), arch.SyscallArguments{
			{Value: uintptr(linux.AT_FDCWD & 0xffffffff)},
			{Value: uintptr(pathAddr)},
			{Value: uintptr(flags)},
			{Value: 0},
		})
		if !linuxerr.Equals(linuxerr.EACCES, taskErr) {
			return fmt.Errorf("task openat(O_RDONLY|O_TRUNC) on a FIFO without write permission = %v, want EACCES", taskErr)
		}

		cqe, err := fifoEquivSubmitOne(task, h.scratch, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0xb001,
		}, flags)
		if err != nil {
			return err
		}
		if want := -int32(kernel.ExtractErrno(taskErr, -1)); cqe.Res != want {
			return fmt.Errorf("io_uring OPENAT(O_RDONLY|O_TRUNC) CQE res = %d, want %d (the task path result)", cqe.Res, want)
		}
		return nil
	})
}

// TestIOUringOpenat2ResolveBeneathRechecksAfterFIFOWait verifies that an
// io_uring OPENAT2 with RESOLVE_BENEATH keeps the scoped reachability check
// that VirtualFilesystem.OpenAt makes after the open returns, as openat2(2)
// does. The open waits in a FIFO below the directory descriptor. The guest then
// moves the FIFO out of that directory and opens a reader, so the open
// completes with EXDEV. Before the fix, the FIFO fast path reopened the
// resolved dentry without the scope and returned a descriptor.
func TestIOUringOpenat2ResolveBeneathRechecksAfterFIFOWait(t *testing.T) {
	const ud = 0xb101
	h := bootCkptIOUringKernel(t, "iouring-fifo-beneath")

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
		cqHead    uint32
	)
	h.run(t, func(task *kernel.Task) error {
		vfsObj := task.Kernel().VFS()
		root, dirPop := vetoGuestPop(task, "/d")
		defer root.DecRef(task)
		if err := vfsObj.MkdirAt(task, task.Credentials(), dirPop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /d: %w", err)
		}
		fifoRoot, fifoPop := vetoGuestPop(task, "/d/fifo")
		defer fifoRoot.DecRef(task)
		if err := vfsObj.MknodAt(task, task.Credentials(), fifoPop, &vfs.MknodOptions{Mode: linux.S_IFIFO | 0o600}); err != nil {
			return fmt.Errorf("mknod /d/fifo: %w", err)
		}
		dirFD, err := q2OpenGuestFile(task, "/d", linux.O_RDONLY|linux.O_DIRECTORY)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("fifo"), 0)); err != nil {
			return err
		}
		howAddr := h.scratch + 1024
		var how [24]byte
		binary.LittleEndian.PutUint64(how[0:], uint64(linux.O_WRONLY|linux.O_CREAT))
		binary.LittleEndian.PutUint64(how[8:], 0o600)
		binary.LittleEndian.PutUint64(how[16:], linux.RESOLVE_BENEATH)
		if _, err := task.CopyOutBytes(howAddr, how[:]); err != nil {
			return err
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_OPENAT2,
			Fd:               dirFD,
			AddrOrSpliceOff:  uint64(pathAddr),
			OffOrAddrOrCmdOp: uint64(howAddr),
			Len:              uint32(len(how)),
			UserData:         ud,
		}, 0)
	})
	// The worker now waits in the FIFO open for a reader.
	vetoWaitInterruptibleWorkers(t, h.k, 1)

	h.run(t, func(task *kernel.Task) error {
		vfsObj := task.Kernel().VFS()
		oldRoot, oldPop := vetoGuestPop(task, "/d/fifo")
		defer oldRoot.DecRef(task)
		newRoot, newPop := vetoGuestPop(task, "/fifo")
		defer newRoot.DecRef(task)
		if err := vfsObj.RenameAt(task, task.Credentials(), oldPop, newPop, &vfs.RenameOptions{}); err != nil {
			return fmt.Errorf("rename /d/fifo to /fifo: %w", err)
		}
		reader, err := vfsObj.OpenAt(task, task.Credentials(), newPop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NONBLOCK})
		if err != nil {
			return fmt.Errorf("open /fifo for reading: %w", err)
		}
		defer reader.DecRef(task)

		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != ud || cqe.Res != -int32(linuxerr.EXDEV.Errno()) {
			return fmt.Errorf("OPENAT2(RESOLVE_BENEATH) of a FIFO moved out of the directory CQE = %+v, want ud=%#x res=-EXDEV", cqe, ud)
		}
		return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
	})
}
