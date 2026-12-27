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
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/offtaskreg"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/ttydev"
	"z.gfire.dev/gvx/pkg/sentry/devices/tundev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/dev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/erofs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4ro"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mqfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// registerOffTaskFilesystems registers the filesystem types and devices that
// pkg/gvx registers with Config.AndroidDevices set, which is the superset of
// both configurations. TestOffTaskMatrixCoversKernelVFS in pkg/gvx fails when
// pkg/gvx registers a type or device that offtaskreg/registry.txt does not list.
func registerOffTaskFilesystems(k *kernel.Kernel) error {
	vfsObj := k.VFS()
	user := &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true}
	for name, fsType := range map[string]vfs.FilesystemType{
		"overlay": overlay.FilesystemType{}, "proc": proc.FilesystemType{}, "sysfs": sys.FilesystemType{},
		sys.BPFName: sys.BPFFilesystemType{}, "devtmpfs": dev.FilesystemType{}, "devpts": &devpts.FilesystemType{},
		"cgroup2": cgroup2fs.FilesystemType{}, mqfs.Name: &mqfs.FilesystemType{}, fuse.Name: &fuse.FilesystemType{},
		hostfs.Name: hostfs.FilesystemType{}, erofs.Name: erofs.FilesystemType{},
	} {
		vfsObj.MustRegisterFilesystemType(name, fsType, user)
	}
	// Mounts with InternalData reach ext4lite; a mount of a loop device
	// reaches ext4ro.
	vfsObj.MustRegisterFilesystemType(ext4lite.Name, ext4ro.FilesystemType{Inner: ext4lite.FilesystemType{}}, user)
	vfsObj.MustRegisterFilesystemType("ext4lite", ext4lite.FilesystemType{}, user)
	register := []func(*vfs.VirtualFilesystem) error{
		memdev.Register, memdev.RegisterKmsg, ttydev.Register, fuse.Register, registerOffTaskAndroid,
	}
	if tundev.IsNetTunSupported(k.RootNetworkNamespace().Stack()) {
		register = append(register, tundev.Register)
	}
	for _, fn := range register {
		if err := fn(vfsObj); err != nil {
			return err
		}
	}
	return nil
}

// setupOffTaskFilesystems registers and mounts the matrix filesystems.
func setupOffTaskFilesystems(h *ioUringTaskHarness, task *kernel.Task) error {
	if err := registerOffTaskFilesystems(task.Kernel()); err != nil {
		return err
	}
	for _, m := range []struct{ fstype, target string }{
		{"proc", "/proc"},
		{"sysfs", "/sys"},
		{"devtmpfs", "/dev"},
		{"devpts", "/dev/pts"},
		{"tmpfs", mxTmp},
		{"cgroup2", mxCgroup},
		{sys.BPFName, mxBPF},
	} {
		if err := mxMount(task, m.fstype, m.target, nil); err != nil {
			return err
		}
	}
	// A child cgroup keeps controller writes away from the task's cgroup.
	if err := mxMkdirAll(task, mxCgroup+"/mx"); err != nil {
		return err
	}
	if err := mountOffTaskOverlay(task); err != nil {
		return err
	}
	if err := mountOffTaskHostFilesystems(h, task); err != nil {
		return err
	}
	return mountOffTaskAndroid(h, task)
}

// mountOffTaskOverlay mounts an overlay with a tmpfs lower and upper layer.
// The lower layer holds the slot files and directories.
func mountOffTaskOverlay(task *kernel.Task) error {
	for _, d := range []string{"lower", "upper", "work", "m"} {
		if err := mxMkdirAll(task, mxOvl+"/"+d); err != nil {
			return err
		}
	}
	if err := populateVFSSlots(task, mxOvl+"/lower"); err != nil {
		return err
	}
	return mxMount(task, "overlay", mxOvl+"/m", &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data: fmt.Sprintf("lowerdir=%s/lower,upperdir=%s/upper,workdir=%s/work", mxOvl, mxOvl, mxOvl),
	}})
}

// TestIOUringOffTaskMatrixRegistries verifies that the registry of offtaskreg
// lists exactly the registrations of the matrix kernel.
func TestIOUringOffTaskMatrixRegistries(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-offtask-registries", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		if err := setupOffTaskFilesystems(h, task); err != nil {
			return err
		}
		got, err := offtaskreg.Registrations(task.Kernel().VFS())
		if err != nil {
			return err
		}
		if want := offtaskreg.Covered(); !slices.Equal(got, want) {
			return fmt.Errorf("the matrix kernel registers:\n%s\nofftaskreg/registry.txt lists:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		return nil
	})
}
