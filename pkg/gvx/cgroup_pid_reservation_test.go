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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestCgroupPIDReservationAfterPrune compares two kernels with the same
// controller. Only one registry loses its hierarchy before the next clone.
func TestCgroupPIDReservationAfterPrune(t *testing.T) {
	active := bootCkptIOUringKernel(t, "pids-active")
	retiring := bootCkptIOUringKernel(t, "pids-retiring")
	live := registerPIDHierarchy(t, active)
	old := registerPIDHierarchy(t, retiring)
	checkPIDs(t, active, live, "1\n")
	checkPIDs(t, retiring, old, "1\n")

	// FindHierarchy can prune a registry entry before the filesystem's
	// ReleaseCgroupHierarchy removes the parent's membership. Reproduce
	// that ordering with Unregister, which runs the same registry removal.
	retiring.k.CgroupRegistry().Unregister(retiring.k.SupervisorContext(), old.HierarchyID())
	for _, h := range []*ckptTaskHarness{retiring, active} {
		h.run(t, func(task *kernel.Task) error {
			_, _, err := task.Clone(&linux.CloneArgs{
				Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
			})
			return err
		})
	}
	checkPIDs(t, active, live, "2\n")
	checkPIDs(t, retiring, old, "1\n")
}

func registerPIDHierarchy(t *testing.T, h *ckptTaskHarness) kernel.Cgroup {
	t.Helper()
	ctx := h.k.SupervisorContext()
	fs, root, err := cgroupfs.FilesystemType{}.GetFilesystem(ctx, h.k.VFS(), auth.CredentialsFromContext(ctx), "", vfs.GetFilesystemOptions{Data: "pids"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		root.DecRef(ctx)
		fs.DecRef(ctx)
	})
	cg, err := h.k.CgroupRegistry().FindCgroup(ctx, kernel.CgroupControllerPIDs, "/")
	if err != nil {
		t.Fatal(err)
	}
	return cg
}

func checkPIDs(t *testing.T, h *ckptTaskHarness, cg kernel.Cgroup, want string) {
	t.Helper()
	got, err := cg.ReadControl(h.k.SupervisorContext(), "pids.current")
	if err != nil || got != want {
		t.Fatalf("pids.current = %q, %v; want %q", got, err, want)
	}
}
