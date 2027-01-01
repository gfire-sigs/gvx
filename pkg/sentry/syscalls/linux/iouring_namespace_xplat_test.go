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

package linux

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// mountTestProc registers proc and mounts it at /proc.
func mountTestProc(task *kernel.Task) error {
	task.Kernel().VFS().MustRegisterFilesystemType("proc", proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	return mountTestProcAt(task, "/proc")
}

// mountTestProcAt creates dir and mounts a proc of the PID namespace of task
// there. It needs a mountTestProc before it.
func mountTestProcAt(task *kernel.Task, dir string) error {
	if err := makeTaskDir(task, dir, 0o755); err != nil {
		return err
	}
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir)}
	if _, err := task.Kernel().VFS().MountAt(task, task.Credentials(), "proc", pop, "proc", &vfs.MountOptions{}); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}
	return nil
}

// namespaceValues are the values of the UTS and IPC sysctls of a task.
type namespaceValues struct {
	host, domain string
	rmidForced   int32
}

func setNamespaceValues(task *kernel.Task, v namespaceValues) {
	task.UTSNamespace().SetHostName(task, v.host)
	task.UTSNamespace().SetDomainName(task, v.domain)
	task.IPCNamespace().SetShmRmidForced(v.rmidForced)
}

// expectNamespaceReads reads the sysctls inline, on a worker, and on the SQPOLL
// thread.
func expectNamespaceReads(h *ioUringTaskHarness, task *kernel.Task, v namespaceValues) error {
	ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
	if err != nil {
		return err
	}
	poller, err := newTaskSQPollRing(task, h.scratch+hostarch.Addr(hostarch.PageSize), 16, 50)
	if err != nil {
		return err
	}
	buf := newUserArena(task, h.scratch).reserve(64)
	for _, f := range []struct{ path, want string }{
		{"/proc/sys/kernel/hostname", v.host + "\n"},
		{"/proc/sys/kernel/domainname", v.domain + "\n"},
		{"/proc/sys/kernel/shm_rmid_forced", fmt.Sprintf("%d\n", v.rmidForced)},
	} {
		fd, err := openTmpfsFileFD(task, f.path, linux.O_RDONLY)
		if err != nil {
			return fmt.Errorf("open %s: %w", f.path, err)
		}
		read := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: fd, addr: buf, length: 64}
		for _, site := range []struct {
			name string
			ring *taskRingHelper
			sqe  rawIOUringSQE
		}{
			{"inline", ring, read},
			{"worker", ring, withAsync(read)},
			{"SQPOLL", poller, read},
		} {
			step := site.name + " READ of " + f.path
			if _, err := task.CopyOutBytes(hostarch.Addr(buf), make([]byte, 64)); err != nil {
				return err
			}
			if err := site.ring.expect(step, site.sqe, int32(len(f.want))); err != nil {
				return err
			}
			if err := expectUserBytes(task, step, buf, f.want); err != nil {
				return err
			}
		}
	}
	return nil
}

// TestIOUringOffTaskNamespaceSysctls verifies that a worker and the SQPOLL
// thread read the UTS and IPC sysctls of the namespaces of the submitter, in
// the root namespaces and in others.
func TestIOUringOffTaskNamespaceSysctls(t *testing.T) {
	rootValues := namespaceValues{host: "root-host", domain: "root-domain"}
	t.Run("root namespaces", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-root-namespaces")
		h.run(t, func(task *kernel.Task) error {
			if err := mountTestProc(task); err != nil {
				return err
			}
			setNamespaceValues(task, rootValues)
			return expectNamespaceReads(h, task, rootValues)
		})
	})
	t.Run("own namespaces", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-own-namespaces")
		h.run(t, func(task *kernel.Task) error {
			if err := mountTestProc(task); err != nil {
				return err
			}
			setNamespaceValues(task, rootValues)
			if err := task.Unshare(linux.CLONE_NEWUTS | linux.CLONE_NEWIPC); err != nil {
				return fmt.Errorf("unshare: %w", err)
			}
			own := namespaceValues{host: "own-host", domain: "own-domain", rmidForced: 1}
			setNamespaceValues(task, own)
			if err := expectNamespaceReads(h, task, own); err != nil {
				return err
			}
			// A ring that fails its creation must drop the namespace references.
			if err := iouring.SetLimits(h.k, iouring.Limits{MaxRings: 2}); err != nil {
				return err
			}
			params := linux.IOUringParams{Flags: linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY}
			if _, err := iouring.New(task, 8, &params); err == nil {
				return fmt.Errorf("a third ring succeeded, want an error above MaxRings")
			}
			return nil
		})
	})
}
