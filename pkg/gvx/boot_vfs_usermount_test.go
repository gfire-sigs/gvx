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
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mqfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestGuestCannotMountHostResources proves that mount(2) of the guest cannot
// create a file system that takes a host resource as its source. The guest
// controls the source path and the option data of mount(2). VFS.NewFilesystem
// without InternalMount is the path of that system call.
func TestGuestCannotMountHostResources(t *testing.T) {
	mf := newTestMemoryFile(t, "user-mount-test")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(sctx)
	if err := registerKernelVFS(vfsObj, nil, false); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}

	hostDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostDir, "secret.txt"), []byte("host-secret"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// hostFile stands for a descriptor that the host process holds, such as
	// a volume image. Its content is not an EROFS image.
	hostFile, err := os.CreateTemp(t.TempDir(), "host-descriptor-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer func() { _ = hostFile.Close() }()

	userMount := func(source, fsName, data string) error {
		fs, root, err := vfsObj.NewFilesystem(sctx, creds, source, fsName, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data},
		})
		if err == nil {
			root.DecRef(sctx)
			fs.DecRef(sctx)
		}
		return err
	}

	// A file system without a host source stays available to the guest.
	if err := userMount("", "tmpfs", ""); err != nil {
		t.Fatalf("guest mount of tmpfs: %v", err)
	}

	if err := userMount(hostDir, hostfs.Name, ""); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("guest mount of hostfs on %s = %v, want ENODEV", hostDir, err)
	}
	if err := userMount("", "erofs", fmt.Sprintf("ifd=%d", hostFile.Fd())); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("guest mount of erofs with ifd = %v, want ENODEV", err)
	}
	// The refused erofs mount must not adopt and close the host descriptor.
	if _, err := hostFile.Stat(); err != nil {
		t.Errorf("host descriptor after the erofs mount attempt: %v", err)
	}

	// The hostfs driver opens no host path itself. Without the workspace
	// that the Sentry opened, the mount fails, also for an internal caller.
	fs, root, err := hostfs.FilesystemType{}.GetFilesystem(sctx, vfsObj, creds, hostDir, vfs.GetFilesystemOptions{InternalMount: true})
	if err == nil {
		root.DecRef(sctx)
		fs.DecRef(sctx)
	}
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("hostfs mount by source path = %v, want EINVAL", err)
	}
}

func expectMountDenied(operation string, err error) error {
	if err == nil {
		return fmt.Errorf("%s succeeded, want EPERM", operation)
	}
	if !linuxerr.Equals(linuxerr.EPERM, err) {
		return fmt.Errorf("%s: got %w, want EPERM", operation, err)
	}
	return nil
}

func TestGuestMountRequiresBackingNamespaceCapability(t *testing.T) {
	h := bootCkptIOUringKernel(t, "mount-namespace-capability")
	v := h.k.VFS()
	userMount := &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true}
	v.MustRegisterFilesystemType("proc", proc.FilesystemType{}, userMount)
	v.MustRegisterFilesystemType(sys.Name, sys.FilesystemType{}, userMount)
	v.MustRegisterFilesystemType("cgroup2", cgroup2fs.FilesystemType{}, userMount)
	v.MustRegisterFilesystemType(cgroupfs.Name, cgroupfs.FilesystemType{}, userMount)
	v.MustRegisterFilesystemType(mqfs.Name, &mqfs.FilesystemType{}, userMount)

	const (
		target       = "/test-mount"
		hierarchy    = "none,name=mount-capability"
		newHierarchy = "none,name=new-mount-capability"
	)
	targetAddr, fsAddr, dataAddr := h.scratch, h.scratch+256, h.scratch+512
	mount := func(task *kernel.Task, path, fs, data string) error {
		if _, err := task.CopyOutBytes(targetAddr, []byte(path+"\x00")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(fsAddr, []byte(fs+"\x00")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(dataAddr, []byte(data+"\x00")); err != nil {
			return err
		}
		_, _, err := slinux.Mount(task, 0, arch.SyscallArguments{
			{}, {Value: uintptr(targetAddr)}, {Value: uintptr(fsAddr)}, {}, {Value: uintptr(dataAddr)},
		})
		return err
	}
	checkMount := func(task *kernel.Task, fs, data string, wantOK bool) error {
		err := mount(task, target, fs, data)
		if err == nil {
			if _, _, err := slinux.Umount2(task, 0, arch.SyscallArguments{{Value: uintptr(targetAddr)}}); err != nil {
				return fmt.Errorf("unmount %s: %w", fs, err)
			}
		}
		if wantOK && err != nil {
			return fmt.Errorf("mount %s (%q) with backing namespace capability: %w", fs, data, err)
		}
		if !wantOK {
			return expectMountDenied(fmt.Sprintf("mount %s (%q)", fs, data), err)
		}
		return nil
	}

	h.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		for _, path := range []string{"/proc", "/sys", "/cgroup2", "/legacy", target} {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
			if err := v.MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				return fmt.Errorf("mkdir %s: %w", path, err)
			}
		}
		// Inherited proc and sysfs mounts allow remounting these types without
		// running afoul of the separate mount visibility check. Seed cgroup2
		// so the task can unshare its cgroup namespace, and an existing v1
		// hierarchy so it can request another view of it.
		for _, m := range []struct{ path, fs, data string }{
			{"/proc", "proc", ""},
			{"/sys", sys.Name, ""},
			{"/cgroup2", "cgroup2", ""},
			{"/legacy", cgroupfs.Name, hierarchy},
		} {
			if err := mount(task, m.path, m.fs, m.data); err != nil {
				return fmt.Errorf("seed %s mount: %w", m.fs, err)
			}
		}
		return nil
	})

	var child *ckptTaskHarness
	h.run(t, func(task *kernel.Task) error {
		if err := task.Unshare(linux.CLONE_NEWUSER | linux.CLONE_NEWNS); err != nil {
			return fmt.Errorf("unshare user and mount namespaces: %w", err)
		}
		if err := checkMount(task, "tmpfs", "", true); err != nil {
			return err
		}
		for _, fs := range []string{"proc", sys.Name, "cgroup2", mqfs.Name} {
			if err := checkMount(task, fs, "", false); err != nil {
				return err
			}
		}
		if err := checkMount(task, cgroupfs.Name, hierarchy, false); err != nil {
			return err
		}

		if err := task.Unshare(linux.CLONE_NEWNET | linux.CLONE_NEWCGROUP | linux.CLONE_NEWIPC); err != nil {
			return fmt.Errorf("unshare network, cgroup, and IPC namespaces: %w", err)
		}
		for _, fs := range []string{sys.Name, "cgroup2", mqfs.Name} {
			if err := checkMount(task, fs, "", true); err != nil {
				return err
			}
		}
		if err := checkMount(task, cgroupfs.Name, hierarchy, true); err != nil {
			return err
		}
		// Owning the cgroup namespace permits another view, not creation of
		// a v1 hierarchy outside the initial cgroup namespace.
		if err := checkMount(task, cgroupfs.Name, newHierarchy, false); err != nil {
			return err
		}

		// A new PID namespace only applies to a child, not the creator.
		tid, _, err := task.Clone(&linux.CloneArgs{Flags: linux.CLONE_NEWPID, ExitSignal: uint64(linux.SIGCHLD)})
		if err != nil {
			return fmt.Errorf("clone in a new PID namespace: %w", err)
		}
		childTask := task.PIDNamespace().TaskWithID(tid)
		if childTask == nil {
			return fmt.Errorf("no child with PID %d", tid)
		}
		plat := h.k.Platform.(*ckptTestPlatform)
		plat.mu.Lock()
		pctx := plat.contexts[len(plat.contexts)-1]
		plat.mu.Unlock()
		child = &ckptTaskHarness{k: h.k, task: childTask, pctx: pctx}
		return nil
	})
	child.run(t, func(task *kernel.Task) error {
		return checkMount(task, "proc", "", true)
	})
}

func TestGuestFSConfigRequiresCapturedAndCurrentMountCapability(t *testing.T) {
	h := bootCkptIOUringKernel(t, "fsconfig-mount-capability")
	h.k.VFS().MustRegisterFilesystemType(sys.Name, sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	open := func(task *kernel.Task, caller *ckptTaskHarness) (int32, error) {
		if _, err := task.CopyOutBytes(caller.scratch, []byte(sys.Name+"\x00")); err != nil {
			return -1, fmt.Errorf("copy sysfs name: %w", err)
		}
		fd, _, err := slinux.FSOpen(task, 0, arch.SyscallArguments{{Value: uintptr(caller.scratch)}})
		if err != nil {
			return -1, fmt.Errorf("fsopen sysfs: %w", err)
		}
		return int32(fd), nil
	}
	create := func(task *kernel.Task, fd int32) error {
		_, _, err := slinux.FSConfig(task, 0, arch.SyscallArguments{{Value: uintptr(fd)}, {Value: linux.FSCONFIG_CMD_CREATE}})
		return err
	}

	peer := spawnCkptPeerTask(t, h)
	var captured *vfs.FileDescription
	peer.run(t, func(task *kernel.Task) error {
		// The peer can fsopen in its new mount namespace but does not have
		// CAP_SYS_ADMIN in the user namespace owning the inherited network namespace.
		if err := task.Unshare(linux.CLONE_NEWUSER | linux.CLONE_NEWNS); err != nil {
			return fmt.Errorf("unshare user and mount namespaces: %w", err)
		}
		fd, err := open(task, peer)
		if err != nil {
			return err
		}
		captured = task.FDTable().Remove(task, fd)
		return nil
	})
	defer captured.DecRef(h.k.SupervisorContext())

	h.run(t, func(task *kernel.Task) error {
		fd, err := open(task, h)
		if err != nil {
			return err
		}
		defer func() { task.FDTable().Remove(task, fd).DecRef(task) }()
		if err := create(task, fd); err != nil {
			return fmt.Errorf("create with privileged opener and caller: %w", err)
		}

		peerFD, err := task.NewFDFrom(0, captured, kernel.FDFlags{})
		if err != nil {
			return fmt.Errorf("install peer's fsopen descriptor: %w", err)
		}
		defer func() { task.FDTable().Remove(task, peerFD).DecRef(task) }()
		if err := expectMountDenied("create with an unprivileged opener", create(task, peerFD)); err != nil {
			return err
		}

		dropFD, err := open(task, h)
		if err != nil {
			return err
		}
		defer func() { task.FDTable().Remove(task, dropFD).DecRef(task) }()
		creds := task.Credentials()
		if err := task.SetCapabilitySets(creds.PermittedCaps, creds.InheritableCaps, creds.EffectiveCaps&^auth.CapabilitySetOf(linux.CAP_SYS_ADMIN)); err != nil {
			return fmt.Errorf("drop effective CAP_SYS_ADMIN: %w", err)
		}
		return expectMountDenied("create after caller dropped CAP_SYS_ADMIN", create(task, dropFD))
	})
}
