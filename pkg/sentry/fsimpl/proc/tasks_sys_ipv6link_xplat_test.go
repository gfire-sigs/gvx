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
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

// newIPv6LinkStack returns a stack with one loopback link for each name. The
// first name is the link with the index 1, and so on.
func newIPv6LinkStack(t *testing.T, names ...string) *netstack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
	})
	t.Cleanup(func() { s.Close() })
	for i, name := range names {
		if err := s.CreateNICWithOptions(tcpip.NICID(i+1), loopback.New(), stack.NICOptions{Name: name}); err != nil {
			t.Fatalf("CreateNICWithOptions(%s): %v", name, err)
		}
	}
	return netstack.NewStack(s, 1)
}

// newIPv6LinkFixture mounts a procfs whose net/ipv6/conf directory follows the
// links of newIPv6LinkStack. The kernel runs an Android guest, so the files
// that only an Android guest keeps exist. It returns the context, the VFS, the
// credentials, and the root of the mount.
func newIPv6LinkFixture(t *testing.T, names ...string) (context.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry) {
	t.Helper()
	return newIPv6LinkFixtureFor(t, true, names...)
}

// newIPv6LinkFixtureFor is newIPv6LinkFixture for a kernel that runs an Android
// guest when android is true.
func newIPv6LinkFixtureFor(t *testing.T, android bool, names ...string) (context.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry) {
	t.Helper()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	k := &kernel.Kernel{}
	if android {
		k.SetAndroidGuest()
	}
	st := newIPv6LinkStack(t, names...)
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

// tryWriteProcPath writes text to path and returns the error of the open or of
// the write. It does not fail the test, so that a test can read the error.
func tryWriteProcPath(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path, text string) error {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		return err
	}
	defer fd.DecRef(ctx)
	_, err = fd.Write(ctx, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{})
	return err
}

// ipv6LinkConfPath returns the path of one file of the IPv6 conf directory of
// a link.
func ipv6LinkConfPath(link, file string) string {
	return "/sys/net/ipv6/conf/" + link + "/" + file
}

// TestIPv6LinkConfDefaults verifies the files of a new IPv6 link. The defaults
// are the Linux defaults that Android reads at boot.
func TestIPv6LinkConfDefaults(t *testing.T) {
	ctx, vfsObj, creds, root := newIPv6LinkFixture(t, "lo")
	for file, want := range map[string]string{
		"accept_ra":        "1\n",
		"accept_ra_defrtr": "1\n",
		"use_tempaddr":     "0\n",
		"disable_ipv6":     "0\n",
	} {
		if got := readProcPath(t, ctx, vfsObj, creds, root, ipv6LinkConfPath("lo", file)); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}
}

// TestIPv6LinkConfValuesBelongToOneLink verifies that a write to one link does
// not change the same file of another link. It also verifies the full int32
// range of the new files.
func TestIPv6LinkConfValuesBelongToOneLink(t *testing.T) {
	ctx, vfsObj, creds, root := newIPv6LinkFixture(t, "lo", "eth0")
	writeProcPath(t, ctx, vfsObj, creds, root, ipv6LinkConfPath("lo", "accept_ra_defrtr"), "-5\n")
	writeProcPath(t, ctx, vfsObj, creds, root, ipv6LinkConfPath("eth0", "use_tempaddr"), "2147483647\n")
	writeProcPath(t, ctx, vfsObj, creds, root, ipv6LinkConfPath("eth0", "disable_ipv6"), "-2147483648\n")
	for _, tc := range []struct {
		link, file, want string
	}{
		{"lo", "accept_ra_defrtr", "-5\n"},
		{"lo", "use_tempaddr", "0\n"},
		{"lo", "disable_ipv6", "0\n"},
		{"eth0", "accept_ra_defrtr", "1\n"},
		{"eth0", "use_tempaddr", "2147483647\n"},
		{"eth0", "disable_ipv6", "-2147483648\n"},
	} {
		if got := readProcPath(t, ctx, vfsObj, creds, root, ipv6LinkConfPath(tc.link, tc.file)); got != tc.want {
			t.Errorf("%s/%s = %q, want %q", tc.link, tc.file, got, tc.want)
		}
	}
}

// TestIPv6LinkConfRejectsWhatIsNotAnInteger verifies that a write of a value
// that is not an int32 gives EINVAL, and that the value does not change.
func TestIPv6LinkConfRejectsWhatIsNotAnInteger(t *testing.T) {
	ctx, vfsObj, creds, root := newIPv6LinkFixture(t, "lo")
	path := ipv6LinkConfPath("lo", "use_tempaddr")
	for _, text := range []string{"x\n", "1.5\n", "2147483648\n"} {
		if err := tryWriteProcPath(ctx, vfsObj, creds, root, path, text); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write %q = %v, want EINVAL", text, err)
		}
	}
	if got := readProcPath(t, ctx, vfsObj, creds, root, path); got != "0\n" {
		t.Errorf("use_tempaddr after the refused writes = %q, want %q", got, "0\n")
	}
}

// TestIPv6LinkConfAcceptRAKeepsItsRange verifies that accept_ra still takes only
// the values 0, 1, and 2.
func TestIPv6LinkConfAcceptRAKeepsItsRange(t *testing.T) {
	ctx, vfsObj, creds, root := newIPv6LinkFixture(t, "lo")
	path := ipv6LinkConfPath("lo", "accept_ra")
	for _, text := range []string{"3\n", "-1\n"} {
		if err := tryWriteProcPath(ctx, vfsObj, creds, root, path, text); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write %q = %v, want EINVAL", text, err)
		}
	}
	writeProcPath(t, ctx, vfsObj, creds, root, path, "2\n")
	if got := readProcPath(t, ctx, vfsObj, creds, root, path); got != "2\n" {
		t.Errorf("accept_ra = %q, want %q", got, "2\n")
	}
}
