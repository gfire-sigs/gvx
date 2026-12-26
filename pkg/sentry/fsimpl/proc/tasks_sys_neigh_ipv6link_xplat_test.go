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
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// mountNeighLinks mounts a procfs whose net directories follow the links of st.
// The kernel runs an Android guest, so the files that only an Android guest
// keeps exist. It returns the context, the VFS, the credentials, and the root of
// the mount.
func mountNeighLinks(t *testing.T, st *netstack.Stack) (context.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry) {
	t.Helper()
	return mountNeighLinksFor(t, true, st)
}

// mountNeighLinksFor is mountNeighLinks for a kernel that runs an Android guest
// when android is true.
func mountNeighLinksFor(t *testing.T, android bool, st *netstack.Stack) (context.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry) {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	k := &kernel.Kernel{}
	if android {
		k.SetAndroidGuest()
	}
	baseCtx := newProcStateCtx(k, creds, st)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(baseCtx) })
	nsMnt := newProcNamespaceMount(t, baseCtx, vfsObj)
	ns := inet.NewRootNamespace(st, nil, creds.UserNamespace)
	bindProcNamespace(t, baseCtx, nsMnt, ns)
	ctx := &netnsBoundContext{baseCtx, ns}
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
		"sys": buildPopulatedTier2SysDir(ctx, procfs, creds, k, st, ""),
	})
	var rootD kernfs.Dentry
	rootD.InitRoot(&procfs.Filesystem, rootInode)
	mnt := vfsObj.NewDisconnectedMount(procfs.VFSFilesystem(), rootD.VFSDentry(), &vfs.MountOptions{})
	root := vfs.MakeVirtualDentry(mnt, rootD.VFSDentry())
	root.IncRef()
	t.Cleanup(func() {
		root.DecRef(baseCtx)
		mnt.DecRef(baseCtx)
		procfs.VFSFilesystem().DecRef(baseCtx)
	})
	return ctx, vfsObj, creds, root
}

// neighPath returns the path of one file of the IPv4 or IPv6 neigh directory of
// a link.
func neighPath(family, link, file string) string {
	return "/sys/net/" + family + "/neigh/" + link + "/" + file
}

// tryOpenProcPath opens path for reading and returns the error of the open. It
// does not fail the test, so that a test can read the error.
func tryOpenProcPath(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path string) error {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return err
	}
	fd.DecRef(ctx)
	return nil
}

// TestIPv6NeighLinkDefaults verifies the two files of a new IPv6 link. The
// defaults are the Linux defaults of retrans_time_ms and base_reachable_time_ms.
func TestIPv6NeighLinkDefaults(t *testing.T) {
	ctx, vfsObj, creds, root := mountNeighLinks(t, newIPv6LinkStack(t, "lo", "eth0"))
	for _, link := range []string{"lo", "eth0"} {
		for file, want := range map[string]string{
			"retrans_time_ms":        "1000\n",
			"base_reachable_time_ms": "30000\n",
		} {
			if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", link, file)); got != want {
				t.Errorf("%s/%s = %q, want %q", link, file, got, want)
			}
		}
	}
}

// TestIPv6NeighLinkValuesBelongToOneLink verifies that a write to one link does
// not change the same file of another link. It also verifies the full int32
// range of the files.
func TestIPv6NeighLinkValuesBelongToOneLink(t *testing.T) {
	ctx, vfsObj, creds, root := mountNeighLinks(t, newIPv6LinkStack(t, "lo", "eth0"))
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "lo", "retrans_time_ms"), "750\n")
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "eth0", "base_reachable_time_ms"), "-2147483648\n")
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "lo", "base_reachable_time_ms"), "-5\n")
	for _, tc := range []struct {
		link, file, want string
	}{
		{"lo", "retrans_time_ms", "750\n"},
		{"lo", "base_reachable_time_ms", "-5\n"},
		{"eth0", "retrans_time_ms", "1000\n"},
		{"eth0", "base_reachable_time_ms", "-2147483648\n"},
	} {
		if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", tc.link, tc.file)); got != tc.want {
			t.Errorf("%s/%s = %q, want %q", tc.link, tc.file, got, tc.want)
		}
	}
}

// TestIPv6NeighLinkRejectsWhatIsNotAnInteger verifies that a write of a value
// that is not an int32 gives EINVAL, and that the value does not change.
func TestIPv6NeighLinkRejectsWhatIsNotAnInteger(t *testing.T) {
	ctx, vfsObj, creds, root := mountNeighLinks(t, newIPv6LinkStack(t, "lo"))
	path := neighPath("ipv6", "lo", "retrans_time_ms")
	for _, text := range []string{"x\n", "1.5\n", "2147483648\n"} {
		if err := tryWriteProcPath(ctx, vfsObj, creds, root, path, text); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write %q = %v, want EINVAL", text, err)
		}
	}
	if got := readProcPath(t, ctx, vfsObj, creds, root, path); got != "1000\n" {
		t.Errorf("retrans_time_ms after the refused writes = %q, want %q", got, "1000\n")
	}
}

// TestIPv6NeighLinkDirFollowsTheLinkLifecycle verifies that a link directory
// disappears with its link and that a new link with the same name gets the
// defaults, not the values of the old link.
func TestIPv6NeighLinkDirFollowsTheLinkLifecycle(t *testing.T) {
	st := newIPv6LinkStack(t, "lo", "eth0")
	ctx, vfsObj, creds, root := mountNeighLinks(t, st)
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "eth0", "retrans_time_ms"), "750\n")

	if err := st.Stack.RemoveNIC(2); err != nil {
		t.Fatalf("RemoveNIC(2): %v", err)
	}
	if err := tryOpenProcPath(ctx, vfsObj, creds, root, neighPath("ipv6", "eth0", "retrans_time_ms")); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("open of the removed link = %v, want ENOENT", err)
	}

	if err := st.Stack.CreateNICWithOptions(3, loopback.New(), stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNICWithOptions(eth0): %v", err)
	}
	if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "eth0", "retrans_time_ms")); got != "1000\n" {
		t.Errorf("retrans_time_ms of the new eth0 = %q, want %q", got, "1000\n")
	}
}

// TestIPv4NeighLinkFilesKeepTheirBehavior verifies that the IPv4 neigh files of
// a link keep their values and their defaults.
func TestIPv4NeighLinkFilesKeepTheirBehavior(t *testing.T) {
	ctx, vfsObj, creds, root := mountNeighLinks(t, newIPv6LinkStack(t, "lo", "eth0"))
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv4", "lo", "retrans_time_ms"), "750\n")
	if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv4", "lo", "retrans_time_ms")); got != "750\n" {
		t.Errorf("ipv4 lo retrans_time_ms = %q, want %q", got, "750\n")
	}
	for file, want := range map[string]string{
		"retrans_time_ms":        "1000\n",
		"base_reachable_time_ms": "30000\n",
	} {
		if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv4", "eth0", file)); got != want {
			t.Errorf("ipv4 eth0 %s = %q, want %q", file, got, want)
		}
	}
}

// TestNeighConfDirsAreBuiltByNewSysSubdir verifies that the production
// constructor makes the conf and neigh directories of both families the nodes
// that add link directories. The neigh directory of the default values is a
// plain directory. A path that newSysSubdir misses gives a plain directory, and
// no link directory appears under it.
func TestNeighConfDirsAreBuiltByNewSysSubdir(t *testing.T) {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	k := &kernel.Kernel{}
	st := newIPv6LinkStack(t, "lo")
	ctx := newProcStateCtx(k, creds, st)
	fs := &filesystem{}
	for _, path := range []string{"net/ipv4/conf", "net/ipv6/conf", "net/ipv4/neigh", "net/ipv6/neigh"} {
		if _, ok := fs.newSysSubdir(ctx, creds, k, st, path).(*netConfDir); !ok {
			t.Errorf("newSysSubdir(%s) is not a netConfDir, so no link directory appears under it", path)
		}
	}
	if _, ok := fs.newSysSubdir(ctx, creds, k, st, "net/ipv6/neigh/default").(*netConfDir); ok {
		t.Error("newSysSubdir(net/ipv6/neigh/default) is a netConfDir, want a plain directory")
	}
}

// TestIPv6AndIPv4NeighValuesStayApart verifies that the neigh files of IPv6 and
// IPv4 keep their own values for the same link and the same file name.
func TestIPv6AndIPv4NeighValuesStayApart(t *testing.T) {
	ctx, vfsObj, creds, root := mountNeighLinks(t, newIPv6LinkStack(t, "lo", "eth0"))
	check := func(family, link, file, want string) {
		t.Helper()
		if got := readProcPath(t, ctx, vfsObj, creds, root, neighPath(family, link, file)); got != want {
			t.Errorf("%s/%s %s = %q, want %q", family, link, file, got, want)
		}
	}

	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "lo", "retrans_time_ms"), "750\n")
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv6", "eth0", "base_reachable_time_ms"), "5000\n")
	check("ipv4", "lo", "retrans_time_ms", "1000\n")
	check("ipv4", "eth0", "base_reachable_time_ms", "30000\n")

	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv4", "lo", "retrans_time_ms"), "300\n")
	writeProcPath(t, ctx, vfsObj, creds, root, neighPath("ipv4", "eth0", "base_reachable_time_ms"), "6000\n")
	check("ipv6", "lo", "retrans_time_ms", "750\n")
	check("ipv6", "eth0", "base_reachable_time_ms", "5000\n")
	check("ipv4", "lo", "retrans_time_ms", "300\n")
	check("ipv4", "eth0", "base_reachable_time_ms", "6000\n")
}
