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
	"bytes"
	"slices"
	"strings"
	"testing"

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
	// kernelUnlistedFilesystems are the types that registerKernelVFS
	// registers without AllowUserList, so GenerateProcFilesystems omits
	// them. The ext4lite alias shares the ext4 implementation.
	kernelUnlistedFilesystems = []string{"erofs", "overlay"}
)

// TestOffTaskMatrixCoversKernelVFS fails when registerKernelVFS registers a
// filesystem type or a device that the io_uring off-task matrix does not
// build. Add the new type or device to the matrix in
// pkg/sentry/syscalls/linux/iouring_offtask_kinds_xplat_test.go and to both
// copies of the lists.
func TestOffTaskMatrixCoversKernelVFS(t *testing.T) {
	mf := newTestMemoryFile(t, "offtask-matrix-coverage")
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(sctx)
	if err := registerKernelVFS(vfsObj, nil); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}

	var buf bytes.Buffer
	vfsObj.GenerateProcFilesystems(&buf)
	filesystems := slices.Clone(kernelUnlistedFilesystems)
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			filesystems = append(filesystems, fields[len(fields)-1])
		}
	}
	for _, name := range filesystems {
		if !slices.Contains(offTaskMatrixFilesystems, name) {
			t.Errorf("registerKernelVFS registers filesystem %q, which the off-task matrix does not mount", name)
		}
	}

	if err := vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		if !slices.Contains(offTaskMatrixDevices, pathname) {
			t.Errorf("registerKernelVFS registers device %q, which the off-task matrix does not register", pathname)
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
}
