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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// offTaskMatrixFilesystems and offTaskMatrixDevices copy the lists of the
// same names in pkg/sentry/syscalls/linux/iouring_offtask_kinds_xplat_test.go.
// That package must not import pkg/gvx, and pkg/gvx must not import its
// tests, so the lists are copied.
var (
	offTaskMatrixFilesystems = []string{
		"bpf", "cgroup2", "devpts", "devtmpfs", "erofs", "ext4", "fuse", "hostfs",
		"mqueue", "overlay", "proc", "sysfs", "tmpfs",
	}
	offTaskMatrixDevices = []string{
		"", "full", "fuse", "kmsg", "net/tun", "null", "random", "tty", "urandom", "zero",
	}
	// kernelFilesystemAliases maps a second name of a filesystem type to the
	// name that the matrix mounts. The guard verifies that both names
	// resolve to the same FilesystemType implementation.
	kernelFilesystemAliases = map[string]string{
		"ext4lite": "ext4",
	}
)

// newCoverageVFS returns a VFS on which registerKernelVFS has run.
func newCoverageVFS(t *testing.T) (*vfs.VirtualFilesystem, func()) {
	t.Helper()
	mf := newTestMemoryFile(t, "offtask-matrix-coverage")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	if err := registerKernelVFS(vfsObj, nil); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	return vfsObj, func() { vfsObj.Release(sctx) }
}

// offTaskMatrixGaps returns every filesystem type and device of vfsObj that
// the off-task matrix does not cover. It reads the complete registry,
// including types registered without AllowUserList.
func offTaskMatrixGaps(vfsObj *vfs.VirtualFilesystem) ([]string, error) {
	types := vfsObj.FilesystemTypes()
	var gaps []string
	for name, fsType := range types {
		if slices.Contains(offTaskMatrixFilesystems, name) {
			continue
		}
		target, ok := kernelFilesystemAliases[name]
		if !ok {
			gaps = append(gaps, fmt.Sprintf("filesystem %q (%T)", name, fsType))
			continue
		}
		targetType, ok := types[target]
		if !ok || !slices.Contains(offTaskMatrixFilesystems, target) {
			gaps = append(gaps, fmt.Sprintf("filesystem alias %q names %q, which is not registered or not in the matrix", name, target))
			continue
		}
		if fmt.Sprintf("%T", fsType) != fmt.Sprintf("%T", targetType) {
			gaps = append(gaps, fmt.Sprintf("filesystem alias %q is %T, but %q is %T", name, fsType, target, targetType))
		}
	}
	err := vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		if !slices.Contains(offTaskMatrixDevices, pathname) {
			gaps = append(gaps, fmt.Sprintf("device %q", pathname))
		}
		return nil
	})
	slices.Sort(gaps)
	return gaps, err
}

// TestOffTaskMatrixCoversKernelVFS fails when registerKernelVFS registers a
// filesystem type or a device that the io_uring off-task matrix does not
// build. Add the new type or device to the matrix in
// pkg/sentry/syscalls/linux/iouring_offtask_kinds_xplat_test.go and to both
// copies of the lists, or add a second name of an existing type to
// kernelFilesystemAliases.
func TestOffTaskMatrixCoversKernelVFS(t *testing.T) {
	vfsObj, release := newCoverageVFS(t)
	defer release()
	gaps, err := offTaskMatrixGaps(vfsObj)
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	for _, gap := range gaps {
		t.Errorf("registerKernelVFS registers %s, which the off-task matrix does not cover", gap)
	}
}

// TestOffTaskMatrixGapsDetectsUnlistedRegistration proves that the guard
// reads registrations that /proc/filesystems omits, and that it rejects an
// alias of the wrong implementation.
func TestOffTaskMatrixGapsDetectsUnlistedRegistration(t *testing.T) {
	vfsObj, release := newCoverageVFS(t)
	defer release()
	// Neither type is user-listed or user-mountable.
	vfsObj.MustRegisterFilesystemType("offtask-dummy", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	vfsObj.MustRegisterFilesystemType("offtask-alias", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	kernelFilesystemAliases["offtask-alias"] = "ext4"
	defer delete(kernelFilesystemAliases, "offtask-alias")

	gaps, err := offTaskMatrixGaps(vfsObj)
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	want := []string{
		`filesystem "offtask-dummy" (tmpfs.FilesystemType)`,
		`filesystem alias "offtask-alias" is tmpfs.FilesystemType, but "ext4" is ext4lite.FilesystemType`,
	}
	slices.Sort(want)
	if !slices.Equal(gaps, want) {
		t.Errorf("gaps = %q, want %q", gaps, want)
	}
}
