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

//go:build linux || windows || darwin

package linux

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func mountProcForIOUringTest(task *kernel.Task) error {
	vfsObj := task.Kernel().VFS()
	vfsObj.MustRegisterFilesystemType("proc", proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/proc")}
	if err := vfsObj.MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		return fmt.Errorf("mkdir /proc: %w", err)
	}
	if _, err := vfsObj.MountAt(task, task.Credentials(), "proc", pop, "proc", &vfs.MountOptions{}); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	return nil
}

func sqPollReadFD(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sqTail, cqHead *uint32, fd int32, buf hostarch.Addr, bufLen uint32, ud uint64) ([]byte, error) {
	slot := *sqTail & (params.SqEntries - 1)
	if err := putUserSQE(task, sqesAddr, slot, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_READ,
		Fd:              fd,
		AddrOrSpliceOff: uint64(buf),
		Len:             bufLen,
		UserData:        ud,
	}); err != nil {
		return nil, err
	}
	*sqTail++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), *sqTail); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		tail, err := readTaskU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return nil, err
		}
		if tail-*cqHead >= 1 {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for SQPOLL CQE (ud=%d)", ud)
		}
		_, _, _ = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		time.Sleep(time.Millisecond)
	}
	cqe, err := getUserCQEByMask(task, ringsAddr, params, *cqHead)
	if err != nil {
		return nil, err
	}
	*cqHead++
	if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
		return nil, err
	}
	if cqe.UserData != ud || cqe.Res < 0 {
		return nil, fmt.Errorf("SQPOLL READ cqe = %+v, want UserData=%d Res>=0", cqe, ud)
	}
	out := make([]byte, cqe.Res)
	if _, err := task.CopyInBytes(buf, out); err != nil {
		return nil, err
	}
	return out, nil
}

// TestIOUringOffTaskReadsProcUTSAndIPCSysctls verifies that SQPOLL and
// IOSQE_ASYNC reads of /proc/sys/kernel/{hostname,domainname,shm_rmid_forced}
// return the exact bytes produced by inline reads without panicking.
func TestIOUringOffTaskReadsProcUTSAndIPCSysctls(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-uts-ipc")
	h.run(t, func(task *kernel.Task) error {
		if err := mountProcForIOUringTest(task); err != nil {
			return err
		}
		task.UTSNamespace().SetHostName(task, "gvx-root-host")
		task.UTSNamespace().SetDomainName(task, "gvx-root-dom")

		plainRing, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		sqRingFD, sqParams, sqRingsAddr, sqSQEsAddr, err := setupRingForTask(task, h.scratch+256, 16, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, sqRingFD); f != nil {
				f.DecRef(task)
			}
		}()

		buf, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		paths := []struct {
			path string
			want string
		}{
			{"/proc/sys/kernel/hostname", "gvx-root-host\n"},
			{"/proc/sys/kernel/domainname", "gvx-root-dom\n"},
			{"/proc/sys/kernel/shm_rmid_forced", "0\n"},
		}
		for i, tc := range paths {
			fd, err := openTmpfsFileFD(task, tc.path, linux.O_RDONLY)
			if err != nil {
				return fmt.Errorf("open %s: %w", tc.path, err)
			}
			// 1. Inline read.
			cqe, err := plainRing.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_READ,
				fd:       fd,
				addr:     uint64(buf),
				length:   64,
				userData: uint64(100 + i*10),
			})
			if err != nil || cqe.Res < 0 {
				return fmt.Errorf("inline READ %s = (%+v, %v)", tc.path, cqe, err)
			}
			inlineBytes := make([]byte, cqe.Res)
			if _, err := task.CopyInBytes(buf, inlineBytes); err != nil {
				return err
			}
			if string(inlineBytes) != tc.want {
				return fmt.Errorf("inline %s = %q, want %q", tc.path, inlineBytes, tc.want)
			}

			// 2. IOSQE_ASYNC read on worker pool.
			cqe, err = plainRing.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_ASYNC,
				fd:       fd,
				addr:     uint64(buf + 128),
				length:   64,
				userData: uint64(101 + i*10),
			})
			if err != nil || cqe.Res < 0 {
				return fmt.Errorf("IOSQE_ASYNC READ %s = (%+v, %v)", tc.path, cqe, err)
			}
			asyncBytes := make([]byte, cqe.Res)
			if _, err := task.CopyInBytes(buf+128, asyncBytes); err != nil {
				return err
			}
			if !bytes.Equal(asyncBytes, inlineBytes) {
				return fmt.Errorf("IOSQE_ASYNC %s = %q, want inline %q", tc.path, asyncBytes, inlineBytes)
			}

			// 3. SQPOLL read on SQPOLL goroutine.
			sqBytes, err := sqPollReadFD(task, sqRingFD, sqParams, sqRingsAddr, sqSQEsAddr, &sqTail, &cqHead, fd, buf+256, 64, uint64(102+i*10))
			if err != nil {
				return fmt.Errorf("SQPOLL %s: %w", tc.path, err)
			}
			if !bytes.Equal(sqBytes, inlineBytes) {
				return fmt.Errorf("SQPOLL %s = %q, want inline %q", tc.path, sqBytes, inlineBytes)
			}

			if f := task.FDTable().Remove(task, fd); f != nil {
				f.DecRef(task)
			}
		}
		return nil
	})
}

// TestIOUringOffTaskUsesSubmitterNonRootUTSAndIPCNamespaces proves that a task
// in non-root UTS and IPC namespaces observes its own hostname, domainname,
// and IPC sysctls (never the root namespaces) on both SQPOLL and IOSQE_ASYNC.
func TestIOUringOffTaskUsesSubmitterNonRootUTSAndIPCNamespaces(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-nonroot-uts-ipc")
	h.run(t, func(task *kernel.Task) error {
		if err := mountProcForIOUringTest(task); err != nil {
			return err
		}
		// Set distinct root namespace values before unsharing.
		task.UTSNamespace().SetHostName(task, "root-uts-name")
		task.UTSNamespace().SetDomainName(task, "root-uts-dom")
		task.IPCNamespace().SetShmRmidForced(0)

		if err := task.Unshare(linux.CLONE_NEWUTS | linux.CLONE_NEWIPC); err != nil {
			return fmt.Errorf("Unshare(CLONE_NEWUTS|CLONE_NEWIPC): %w", err)
		}
		task.UTSNamespace().SetHostName(task, "child-uts-name")
		task.UTSNamespace().SetDomainName(task, "child-uts-dom")
		task.IPCNamespace().SetShmRmidForced(1)

		plainRing, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		sqRingFD, sqParams, sqRingsAddr, sqSQEsAddr, err := setupRingForTask(task, h.scratch+256, 16, linux.IORING_SETUP_SQPOLL|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, sqRingFD); f != nil {
				f.DecRef(task)
			}
		}()

		buf, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		for i, tc := range []struct {
			path string
			want string
		}{
			{"/proc/sys/kernel/hostname", "child-uts-name\n"},
			{"/proc/sys/kernel/domainname", "child-uts-dom\n"},
			{"/proc/sys/kernel/shm_rmid_forced", "1\n"},
		} {
			fd, err := openTmpfsFileFD(task, tc.path, linux.O_RDONLY)
			if err != nil {
				return fmt.Errorf("open %s: %w", tc.path, err)
			}

			// IOSQE_ASYNC must see the task's non-root namespace.
			cqe, err := plainRing.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_ASYNC,
				fd:       fd,
				addr:     uint64(buf),
				length:   64,
				userData: uint64(200 + i*10),
			})
			if err != nil || cqe.Res < 0 {
				return fmt.Errorf("IOSQE_ASYNC %s = (%+v, %v)", tc.path, cqe, err)
			}
			gotAsync := make([]byte, cqe.Res)
			if _, err := task.CopyInBytes(buf, gotAsync); err != nil {
				return err
			}
			if string(gotAsync) != tc.want {
				return fmt.Errorf("IOSQE_ASYNC %s = %q, want %q", tc.path, gotAsync, tc.want)
			}

			// SQPOLL must see the creator's non-root namespace.
			gotSQ, err := sqPollReadFD(task, sqRingFD, sqParams, sqRingsAddr, sqSQEsAddr, &sqTail, &cqHead, fd, buf+128, 64, uint64(201+i*10))
			if err != nil {
				return fmt.Errorf("SQPOLL %s: %w", tc.path, err)
			}
			if string(gotSQ) != tc.want {
				return fmt.Errorf("SQPOLL %s = %q, want %q", tc.path, gotSQ, tc.want)
			}

			if f := task.FDTable().Remove(task, fd); f != nil {
				f.DecRef(task)
			}
		}

		// Verify Ring.New failure after validateAndInitSQPoll releases creator
		// namespace references without leaking (MaxRings cap hit).
		if err := iouring.SetLimits(task.Kernel(), iouring.Limits{MaxRings: 2}); err != nil {
			return fmt.Errorf("SetLimits(MaxRings=2): %w", err)
		}
		var p linux.IOUringParams
		p.Flags = linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY
		if _, err := iouring.New(task, 8, &p); err == nil {
			return fmt.Errorf("iouring.New above MaxRings succeeded, want ENOMEM")
		}
		return nil
	})
}
