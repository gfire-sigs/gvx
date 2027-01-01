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

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestNamedCgroupV1TaskMembership(t *testing.T) {
	const (
		name          = "legacy-test"
		effectivePath = "/managed/default"
		memberPath    = "/managed"
	)
	h := bootCkptIOUringKernel(t, "cgroup-v1")
	k := h.k
	ctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType(cgroupfs.Name, cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	fs, root, err := vfsObj.NewFilesystem(ctx, h.task.Credentials(), "", cgroupfs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			Data:          "none,name=" + name,
			InternalData: &cgroupfs.InternalData{
				InitialCgroup: cgroupfs.InitialCgroup{Path: effectivePath},
			},
		},
	})
	if err != nil {
		t.Fatalf("create named cgroupfs: %v", err)
	}
	var rootCG, effective, member kernel.Cgroup
	t.Cleanup(func() {
		if member.Dentry != nil {
			member.DecRef(ctx)
		}
		root.DecRef(ctx)
		fs.DecRef(ctx)
		if got := fs.ReadRefs(); got != 0 {
			t.Errorf("cgroupfs reference count after release = %d, want 0", got)
		}
		for _, cg := range [...]kernel.Cgroup{rootCG, effective, member} {
			if cg.Dentry != nil && cg.TryIncRef() {
				cg.DecRef(ctx)
				t.Error(cg.Dentry.LeakMessage())
			}
		}
	})
	impl := fs.Impl().(interface {
		RootCgroup() kernel.Cgroup
		EffectiveRootCgroup() kernel.Cgroup
	})
	rootCG, effective = impl.RootCgroup(), impl.EffectiveRootCgroup()
	hid := effective.HierarchyID()
	r := k.CgroupRegistry()
	assertRegistered := func(want *vfs.Filesystem) {
		t.Helper()
		got, err := r.FindHierarchy(ctx, name, nil)
		if got != nil {
			got.DecRef(ctx)
		}
		if err != nil || got != want {
			t.Fatalf("FindHierarchy(%q, nil) = (%p, %v), want (%p, nil)", name, got, err, want)
		}
	}
	assertMembership := func(stage string, task *kernel.Task, wantPath string) {
		t.Helper()
		entries := slices.DeleteFunc(task.GetCgroupEntries(), func(entry kernel.TaskCgroupEntry) bool {
			return entry.HierarchyID != hid
		})
		if wantPath == "" {
			if len(entries) != 0 {
				t.Fatalf("%s: cgroup entries = %+v, want none", stage, entries)
			}
			return
		}
		want := kernel.TaskCgroupEntry{HierarchyID: hid, Controllers: "name=" + name, Path: wantPath}
		if len(entries) != 1 || entries[0] != want {
			t.Fatalf("%s: cgroup entries = %+v, want one entry %+v", stage, entries, want)
		}
	}

	assertRegistered(fs)
	assertMembership("existing task after mount population", h.task, effectivePath)
	peer := startCkptPeerTask(t, h, nil).task
	assertMembership("new process without a parent", peer, effectivePath)

	member, err = rootCG.Walk(ctx, vfsObj, fspath.Parse(memberPath))
	if err != nil {
		t.Fatalf("walk to %s: %v", memberPath, err)
	}
	conflict := map[kernel.Cgroup]struct{}{member: {}, effective: {}}
	if _, err := tryStartCkptPeerTask(t, h, h.task.Credentials(), conflict); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("initial nodes in the same hierarchy: got %v, want EINVAL", err)
	}
	for _, task := range []*kernel.Task{h.task, peer} {
		if err := task.MigrateCgroup(member); err != nil {
			t.Fatalf("migrate to %s: %v", memberPath, err)
		}
	}
	var child *kernel.Task
	h.run(t, func(task *kernel.Task) error {
		pid, _, err := slinux.Fork(task, 0, arch.SyscallArguments{})
		if err != nil {
			return fmt.Errorf("fork: %w", err)
		}
		child = task.PIDNamespace().TaskWithID(kernel.ThreadID(pid))
		if child == nil {
			return fmt.Errorf("no child with PID %d", pid)
		}
		return nil
	})
	assertMembership("fork inheriting non-root membership", child, memberPath)

	// Replay the population pass with an empty effective root to model tasks
	// that already joined the hierarchy before population reached them.
	k.PopulateNewCgroupHierarchy(effective)
	assertMembership("parent after population", h.task, memberPath)
	assertMembership("peer after population", peer, memberPath)
	assertMembership("child after population", child, memberPath)

	// Keep the filesystem alive and split teardown into its two phases. The
	// explicit initial set represents membership captured before teardown.
	stale := map[kernel.Cgroup]struct{}{member: {}}
	k.ReleaseCgroupHierarchy(hid)
	assertMembership("parent after hierarchy release", h.task, "")
	assertMembership("peer after hierarchy release", peer, "")
	assertMembership("child after hierarchy release", child, "")
	assertMembership("new process while hierarchy is dying", startCkptPeerTask(t, h, stale).task, "")

	r.Unregister(ctx, hid)
	assertRegistered(nil)
	assertMembership("new process after hierarchy removal", startCkptPeerTask(t, h, stale).task, "")
}
