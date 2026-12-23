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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func copyOutCString(task *kernel.Task, addr hostarch.Addr, s string) error {
	buf := append([]byte(s), 0)
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

func TestInotifyAddWatchXplatMasksAndCheckReadable(t *testing.T) {
	h := bootIOUringTestTask(t, "inotify-add-watch")

	h.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		vfsObj := task.Kernel().VFS()
		rootCreds := task.Credentials()

		createFile := func(name string, mode linux.FileMode) error {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
			fd, err := vfsObj.OpenAt(task, rootCreds, pop, &vfs.OpenOptions{
				Flags: linux.O_CREAT | linux.O_WRONLY,
				Mode:  mode,
			})
			if err != nil {
				return err
			}
			fd.DecRef(task)
			return vfsObj.SetStatAt(task, rootCreds, pop, &vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(mode)},
			})
		}

		if err := createFile("/secret", 0o600); err != nil {
			return fmt.Errorf("create /secret: %w", err)
		}
		if err := createFile("/public", 0o644); err != nil {
			return fmt.Errorf("create /public: %w", err)
		}

		inoFD, _, err := InotifyInit1(task, 0, arch.SyscallArguments{
			{Value: linux.IN_NONBLOCK | linux.IN_CLOEXEC},
		})
		if err != nil {
			return fmt.Errorf("InotifyInit1: %w", err)
		}

		secretAddr := h.scratch
		publicAddr := h.scratch + 64
		if err := copyOutCString(task, secretAddr, "/secret"); err != nil {
			return err
		}
		if err := copyOutCString(task, publicAddr, "/public"); err != nil {
			return err
		}

		// Zero mask and unknown bits must return EINVAL.
		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: 0},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("mask=0 err = %v, want EINVAL", err)
		}
		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: uintptr(^uint32(linux.ALL_INOTIFY_BITS))},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("unknown mask bit err = %v, want EINVAL", err)
		}

		// IN_MASK_ADD | IN_MASK_CREATE must return EINVAL.
		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: linux.IN_MODIFY | linux.IN_MASK_ADD | linux.IN_MASK_CREATE},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("IN_MASK_ADD|IN_MASK_CREATE err = %v, want EINVAL", err)
		}

		// IN_MASK_CREATE succeeds on first watch and returns EEXIST on duplicate.
		wd, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: linux.IN_MODIFY | linux.IN_MASK_CREATE},
		})
		if err != nil || wd <= 0 {
			return fmt.Errorf("first IN_MASK_CREATE = (%d, %v), want wd>0, nil", wd, err)
		}
		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: linux.IN_ATTRIB | linux.IN_MASK_CREATE},
		}); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("duplicate IN_MASK_CREATE err = %v, want EEXIST", err)
		}

		// Drop privileges: unprivileged caller must get EACCES on 0600 /secret
		// while still being allowed to watch 0644 /public.
		if err := task.SetUID(1000); err != nil {
			return fmt.Errorf("SetUID(1000): %w", err)
		}

		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(secretAddr)},
			{Value: linux.IN_MODIFY},
		}); !linuxerr.Equals(linuxerr.EACCES, err) {
			return fmt.Errorf("unpriv watch /secret err = %v, want EACCES", err)
		}
		if _, _, err := inotifyAddWatchXplat(task, 0, arch.SyscallArguments{
			{Value: inoFD},
			{Value: uintptr(publicAddr)},
			{Value: linux.IN_ATTRIB},
		}); err != nil {
			return fmt.Errorf("unpriv watch /public err = %v, want nil", err)
		}
		return nil
	})
}
