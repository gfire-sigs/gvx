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

package proc

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// checkProcRelease mounts a procfs for k and checks the release in
// /version, /cmdline, and /sys/kernel/osrelease.
func checkProcRelease(t *testing.T, k *kernel.Kernel, release string) {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx := newProcStateCtx(k, creds, nil)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatalf("GetAnonBlockDevMinor: %v", err)
	}
	procfs := &filesystem{devMinor: devMinor}
	procfs.MaxCachedDentries = defaultMaxCachedDentries
	procfs.NoNegativeDentries = true
	ft := FilesystemType{}
	procfs.VFSFilesystem().Init(vfsObj, &ft, procfs)

	rootInode := procfs.newStaticDir(ctx, creds, map[string]kernfs.Inode{
		"version": procfs.newInode(ctx, creds, 0o444, &versionData{}),
		"cmdline": procfs.newInode(ctx, creds, 0o444, &cmdLineData{}),
		"sys": procfs.newStaticDir(ctx, creds, map[string]kernfs.Inode{
			"kernel": procfs.newStaticDir(ctx, creds, procfs.sysDirFiles(ctx, creds, k, nil, "kernel")),
		}),
	})
	var rootD kernfs.Dentry
	rootD.InitRoot(&procfs.Filesystem, rootInode)
	mnt := vfsObj.NewDisconnectedMount(procfs.VFSFilesystem(), rootD.VFSDentry(), &vfs.MountOptions{})
	root := vfs.MakeVirtualDentry(mnt, rootD.VFSDentry())
	root.IncRef()
	t.Cleanup(func() {
		root.DecRef(ctx)
		mnt.DecRef(ctx)
		procfs.VFSFilesystem().DecRef(ctx)
		vfsObj.Release(ctx)
	})

	wantVersion := "Linux version " + release + " #1 SMP Sun Jan 10 15:06:54 PST 2016\n"
	if got := readProcPath(t, ctx, vfsObj, creds, root, "/version"); got != wantVersion {
		t.Errorf("/version = %q, want %q", got, wantVersion)
	}
	wantCmdline := "BOOT_IMAGE=/vmlinuz-" + release + " quiet\n"
	if got := readProcPath(t, ctx, vfsObj, creds, root, "/cmdline"); got != wantCmdline {
		t.Errorf("/cmdline = %q, want %q", got, wantCmdline)
	}
	if got := readProcPath(t, ctx, vfsObj, creds, root, "/sys/kernel/osrelease"); got != release {
		t.Errorf("/sys/kernel/osrelease = %q, want %q", got, release)
	}
}

// TestProcReleaseOfAndroidGuest checks the release files of an Android guest.
func TestProcReleaseOfAndroidGuest(t *testing.T) {
	k := &kernel.Kernel{}
	k.SetAndroidGuest()
	checkProcRelease(t, k, "5.4.289-gvisor")
}

// TestProcReleaseOfOtherKernel checks the release files of a kernel that does
// not run an Android guest.
func TestProcReleaseOfOtherKernel(t *testing.T) {
	checkProcRelease(t, &kernel.Kernel{}, "4.19.0-gvisor")
}
