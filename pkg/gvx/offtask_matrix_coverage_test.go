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
	"slices"
	"testing"

	"z.gfire.dev/gvx/internal/offtaskreg"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// offTaskMatrixGaps returns every registration of vfsObj, and every socket
// provider and netlink protocol linked into this binary, that covered does
// not list.
func offTaskMatrixGaps(t *testing.T, vfsObj *vfs.VirtualFilesystem, covered []string) []string {
	t.Helper()
	got, err := offtaskreg.Registrations(vfsObj)
	if err != nil {
		t.Fatalf("Registrations: %v", err)
	}
	return slices.DeleteFunc(got, func(entry string) bool { return slices.Contains(covered, entry) })
}

// TestOffTaskMatrixCoversKernelVFS fails when the production kernel
// registers a filesystem type, device, socket provider, or netlink protocol
// that the io_uring off-task matrix does not build. Socket providers register
// in init functions, so this test reads the providers that pkg/gvx links.
// A sandbox registers /dev/console and the stdio devices later, for its own
// streams. The matrix and this test do not cover them.
// Add the new entry to the matrix in pkg/sentry/syscalls/linux and to
// internal/offtaskreg/registry.txt.
func TestOffTaskMatrixCoversKernelVFS(t *testing.T) {
	covered := append(offtaskreg.Covered(), offtaskreg.Inert()...)
	for _, androidDevices := range []bool{false, true} {
		vfsObj, _, _ := newAndroidTestVFS(t)
		if err := registerKernelVFS(vfsObj, nil, androidDevices); err != nil {
			t.Fatalf("registerKernelVFS(androidDevices=%t): %v", androidDevices, err)
		}
		attachAndroidTestExtension(t, vfsObj, androidDevices)
		for _, gap := range offTaskMatrixGaps(t, vfsObj, covered) {
			t.Errorf("androidDevices=%t: the off-task matrix does not cover %q", androidDevices, gap)
		}
	}
}

// offTaskDummyFilesystem is a filesystem type that the registry omits.
type offTaskDummyFilesystem struct{}

func (offTaskDummyFilesystem) Name() string            { return "offtask-dummy" }
func (offTaskDummyFilesystem) Release(context.Context) {}

func (offTaskDummyFilesystem) GetFilesystem(context.Context, *vfs.VirtualFilesystem, *auth.Credentials, string, vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	return nil, nil, nil
}

// TestOffTaskMatrixGapsDetectsUnlistedRegistration proves that the guard
// reads a filesystem type that /proc/filesystems omits, and that it reports a
// provider and a protocol that the registry omits.
func TestOffTaskMatrixGapsDetectsUnlistedRegistration(t *testing.T) {
	vfsObj, _, _ := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, false); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("offtask-dummy", offTaskDummyFilesystem{}, &vfs.RegisterFilesystemTypeOptions{})
	omitted := []string{"device null", "netlink 0", "socket 1 *unix.provider"}
	covered := slices.DeleteFunc(append(offtaskreg.Covered(), offtaskreg.Inert()...), func(entry string) bool {
		return slices.Contains(omitted, entry)
	})
	want := []string{"device null", "filesystem gvx.offTaskDummyFilesystem", "netlink 0", "socket 1 *unix.provider"}
	if got := offTaskMatrixGaps(t, vfsObj, covered); !slices.Equal(got, want) {
		t.Errorf("gaps = %q, want %q", got, want)
	}
}
