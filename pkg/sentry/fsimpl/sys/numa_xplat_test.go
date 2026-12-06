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

package sys

import (
	"path"
	"slices"
	"strconv"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

type epochClock struct{}

func (epochClock) Now() ktime.Time                     { return ktime.FromNanoseconds(0) }
func (epochClock) NewTimer(ktime.Listener) ktime.Timer { panic("epochClock has no timers") }

// systemTree mounts a sysfs that holds the /devices/system/cpu and
// /devices/system/node directories of GetFilesystem for cores CPUs.
type systemTree struct {
	t     *testing.T
	ctx   context.Context
	creds *auth.Credentials
	vfs   *vfs.VirtualFilesystem
	root  vfs.VirtualDentry
}

func newSystemTree(t *testing.T, cores uint) *systemTree {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx := context.WithValue(context.Background(), ktime.CtxRealtimeClock, epochClock{})
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	fs := &filesystem{}
	fs.VFSFilesystem().Init(vfsObj, &FilesystemType{}, fs)
	root := fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
		"devices": fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
			"system": fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{
				"cpu":  fs.newLazyCPURootDir(ctx, creds, cores),
				"node": fs.buildNUMATopology(ctx, creds, cores),
			}),
		}),
	})
	var rootD kernfs.Dentry
	rootD.InitRoot(&fs.Filesystem, root)
	mnt := vfsObj.NewDisconnectedMount(fs.VFSFilesystem(), rootD.VFSDentry(), &vfs.MountOptions{})
	tree := &systemTree{t: t, ctx: ctx, creds: creds, vfs: vfsObj, root: vfs.MakeVirtualDentry(mnt, rootD.VFSDentry())}
	tree.root.IncRef()
	t.Cleanup(func() {
		tree.root.DecRef(ctx)
		mnt.DecRef(ctx)
		fs.VFSFilesystem().DecRef(ctx)
		vfsObj.Release(ctx)
	})
	return tree
}

func (s *systemTree) pop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: s.root, Start: s.root, Path: fspath.Parse(p), FollowFinalSymlink: true}
}

func (s *systemTree) names(dir string) []string {
	s.t.Helper()
	fd, err := s.vfs.OpenAt(s.ctx, s.creds, s.pop(dir), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		s.t.Fatalf("open %s: %v", dir, err)
	}
	defer fd.DecRef(s.ctx)
	var names []string
	if err := fd.IterDirents(s.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		names = append(names, d.Name)
		return nil
	})); err != nil {
		s.t.Fatalf("readdir %s: %v", dir, err)
	}
	return names
}

func (s *systemTree) read(file string) string {
	s.t.Helper()
	fd, err := s.vfs.OpenAt(s.ctx, s.creds, s.pop(file), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		s.t.Fatalf("open %s: %v", file, err)
	}
	defer fd.DecRef(s.ctx)
	buf := make([]byte, 64)
	n, err := fd.PRead(s.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil {
		s.t.Fatalf("read %s: %v", file, err)
	}
	return string(buf[:n])
}

// TestNodeCPUsAreTheCPUsOfTheMachine walks /sys/devices/system/node the way
// cAdvisor does (sysinfo.GetNodesInfo). It globs node*[0-9], globs
// cpu*[0-9] in each node, and reads topology/core_id and
// topology/physical_package_id through each entry. The kubelet takes its CPU
// capacity from the number of CPUs that this walk finds, so the walk must find
// every CPU of /sys/devices/system/cpu once.
func TestNodeCPUsAreTheCPUsOfTheMachine(t *testing.T) {
	for _, cores := range []uint{1, 4, 33} {
		t.Run(strconv.FormatUint(uint64(cores), 10), func(t *testing.T) {
			s := newSystemTree(t, cores)
			var coreIDs []string
			for _, node := range s.names("/devices/system/node") {
				if ok, _ := path.Match("node*[0-9]", node); !ok {
					continue
				}
				nodeDir := "/devices/system/node/" + node
				for _, cpu := range s.names(nodeDir) {
					if ok, _ := path.Match("cpu*[0-9]", cpu); !ok {
						continue
					}
					if got := s.read(nodeDir + "/" + cpu + "/topology/physical_package_id"); got != "0\n" {
						t.Errorf("%s/%s physical_package_id = %q, want %q", nodeDir, cpu, got, "0\n")
					}
					coreIDs = append(coreIDs, s.read(nodeDir+"/"+cpu+"/topology/core_id"))
				}
			}
			var want []string
			for i := range cores {
				want = append(want, strconv.FormatUint(uint64(i), 10)+"\n")
			}
			slices.Sort(coreIDs)
			slices.Sort(want)
			if !slices.Equal(coreIDs, want) {
				t.Errorf("core IDs found through the nodes = %q, want %q", coreIDs, want)
			}
		})
	}
}
