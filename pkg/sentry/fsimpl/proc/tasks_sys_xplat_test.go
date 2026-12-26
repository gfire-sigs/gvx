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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestValidLinkDirName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"lo", true},
		{"eth0", true},
		{"docker0", true},
		{"all", false},
		{"default", false},
		{"", false},
		{"a/b", false},
	}
	for _, tc := range tests {
		if got := validLinkDirName(tc.name); got != tc.want {
			t.Errorf("validLinkDirName(%q) = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestFindNetnsLinkID(t *testing.T) {
	st := newIPv6LinkStack(t, "lo", "docker0")
	if id, ok := findNetnsLinkID(st, "docker0"); !ok || id != 2 {
		t.Errorf("findNetnsLinkID(docker0) = (%d, %t), want (2, true)", id, ok)
	}
	if _, ok := findNetnsLinkID(st, "missing"); ok {
		t.Error("findNetnsLinkID(missing) = true, want false")
	}
	if _, ok := findNetnsLinkID(st, "all"); ok {
		t.Error("findNetnsLinkID(all) = true, want false")
	}
	if _, ok := findNetnsLinkID(nil, "lo"); ok {
		t.Error("findNetnsLinkID(nil, lo) = true, want false")
	}
}

func addTestLink(t *testing.T, st *netstack.Stack, id tcpip.NICID, name string) {
	t.Helper()
	if err := st.Stack.CreateNICWithOptions(id, loopback.New(), stack.NICOptions{Name: name}); err != nil {
		t.Fatalf("CreateNICWithOptions(%d, %q): %v", id, name, err)
	}
}

func newProcPerLinkNetnsEnv(t *testing.T, android bool, opts vfs.MountOptions) procNetnsEnv {
	t.Helper()
	k := &kernel.Kernel{}
	if android {
		k.SetAndroidGuest()
	}
	rootUserNS := auth.NewRootUserNamespace()
	owner := auth.NewRootCredentials(rootUserNS)
	childUserNS, err := owner.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	rootStack, childStack := newProcTestStack(t), newProcTestStack(t)
	addTestLink(t, rootStack, 2, "root0")
	addTestLink(t, rootStack, 3, "eth0")
	addTestLink(t, childStack, 2, "child0")
	addTestLink(t, childStack, 4, "eth0")

	rootNS := inet.NewRootNamespace(rootStack, procTestStackCreator{childStack}, rootUserNS)
	childNS := inet.NewNamespace(rootNS, childUserNS)
	base := newProcStateCtx(k, owner, rootStack)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(base); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(base) })
	nsMnt := newProcNamespaceMount(t, base, vfsObj)
	bindProcNamespace(t, base, nsMnt, rootNS)
	bindProcNamespace(t, base, nsMnt, childNS)
	root := mountProcTestTree(t, base, vfsObj, opts, func(fs *filesystem) kernfs.Inode {
		return fs.newStaticDir(base, owner, map[string]kernfs.Inode{
			"sys": buildPopulatedTier2SysDir(base, fs, owner, k, rootStack, ""),
		})
	})
	return procNetnsEnv{
		base:     base,
		rootCtx:  &netnsBoundContext{base, rootNS},
		childCtx: &netnsBoundContext{context.WithValue(base, auth.CtxCredentials, procNetAdmin(childUserNS)), childNS},
		root:     root,
		rootNS:   rootNS,
		childNS:  childNS,
	}
}

func readDirNames(t *testing.T, ctx context.Context, fd *vfs.FileDescription) []string {
	t.Helper()
	var names []string
	if err := fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		names = append(names, d.Name)
		return nil
	})); err != nil {
		t.Fatalf("IterDirents: %v", err)
	}
	return names
}

func listProcDir(t *testing.T, ctx context.Context, root vfs.VirtualDentry, path string) []string {
	t.Helper()
	fd := requireProcNetnsOpen(t, ctx, root, path, linux.O_RDONLY)
	defer fd.DecRef(ctx)
	return readDirNames(t, ctx, fd)
}

func assertConfDirEntries(t *testing.T, label string, got, wantStatic, wantLinks []string) {
	t.Helper()
	wantLen := 2 + len(wantStatic) + len(wantLinks)
	if len(got) != wantLen {
		t.Fatalf("%s = %v, want dots + %v + %v", label, got, wantStatic, wantLinks)
	}
	if !slices.Equal(got[:2], []string{".", ".."}) {
		t.Errorf("%s dots = %v, want [. ..]", label, got[:2])
	}
	gotStatic := slices.Clone(got[2 : 2+len(wantStatic)])
	slices.Sort(gotStatic)
	if !slices.Equal(gotStatic, wantStatic) {
		t.Errorf("%s static entries = %v, want %v", label, gotStatic, wantStatic)
	}
	gotLinks := got[2+len(wantStatic):]
	if !slices.Equal(gotLinks, wantLinks) {
		t.Errorf("%s link entries = %v, want %v", label, gotLinks, wantLinks)
	}
}

func TestProcPerLinkDirIsolationAcrossNetns(t *testing.T) {
	e := newProcPerLinkNetnsEnv(t, true, vfs.MountOptions{})
	rootStack := e.rootNS.Stack().(*netstack.Stack)
	// Links named like built-in directories must not appear as extra dirents.
	addTestLink(t, rootStack, 5, "all")
	addTestLink(t, rootStack, 6, "default")

	dirs := []struct {
		path   string
		static []string
		file   string
	}{
		{"/sys/net/ipv4/conf", []string{"all", "default"}, "rp_filter"},
		{"/sys/net/ipv6/conf", []string{"all", "default"}, "accept_ra"},
		{"/sys/net/ipv4/neigh", []string{"default"}, "proxy_delay"},
		{"/sys/net/ipv6/neigh", []string{"default"}, "retrans_time_ms"},
	}
	for _, tc := range dirs {
		t.Run(tc.path, func(t *testing.T) {
			assertConfDirEntries(t, "root readdir("+tc.path+")", listProcDir(t, e.rootCtx, e.root, tc.path), tc.static, []string{"lo", "root0", "eth0"})
			assertConfDirEntries(t, "child readdir("+tc.path+")", listProcDir(t, e.childCtx, e.root, tc.path), tc.static, []string{"lo", "child0", "eth0"})

			// Warm root's dentry for root0, then verify child still gets ENOENT.
			fd := requireProcNetnsOpen(t, e.rootCtx, e.root, tc.path+"/root0/"+tc.file, linux.O_RDONLY)
			fd.DecRef(e.rootCtx)
			requireProcNetnsOpenError(t, e.childCtx, e.root, tc.path+"/root0/"+tc.file, linux.O_RDONLY, linuxerr.ENOENT)
			requireProcNetnsOpenError(t, e.childCtx, e.root, tc.path+"/root0", linux.O_RDONLY, linuxerr.ENOENT)

			// Warm child's dentry for child0, then verify root still gets ENOENT.
			fd = requireProcNetnsOpen(t, e.childCtx, e.root, tc.path+"/child0/"+tc.file, linux.O_RDONLY)
			fd.DecRef(e.childCtx)
			requireProcNetnsOpenError(t, e.rootCtx, e.root, tc.path+"/child0/"+tc.file, linux.O_RDONLY, linuxerr.ENOENT)
			requireProcNetnsOpenError(t, e.rootCtx, e.root, tc.path+"/child0", linux.O_RDONLY, linuxerr.ENOENT)
		})
	}
}

func TestProcPerLinkSysctlsIsolatedAcrossNetns(t *testing.T) {
	e := newProcPerLinkNetnsEnv(t, true, vfs.MountOptions{})
	cases := []struct {
		path       string
		rootValue  string
		childValue string
	}{
		{"/sys/net/ipv4/conf/lo/route_localnet", "0\n", "1\n"},
		{"/sys/net/ipv4/conf/eth0/route_localnet", "0\n", "1\n"},
		{"/sys/net/ipv4/conf/lo/rp_filter", "0\n", "2\n"},
		{"/sys/net/ipv4/conf/eth0/rp_filter", "0\n", "1\n"},
		{"/sys/net/ipv4/conf/eth0/forwarding", "0\n", "1\n"},
		{"/sys/net/ipv4/conf/eth0/proxy_arp", "0\n", "1\n"},
		{"/sys/net/ipv6/conf/lo/accept_ra", "1\n", "2\n"},
		{"/sys/net/ipv6/conf/eth0/accept_ra", "1\n", "0\n"},
		{"/sys/net/ipv6/conf/eth0/accept_ra_defrtr", "1\n", "0\n"},
		{"/sys/net/ipv6/conf/eth0/use_tempaddr", "0\n", "2\n"},
		{"/sys/net/ipv6/conf/eth0/disable_ipv6", "0\n", "1\n"},
		{"/sys/net/ipv4/neigh/lo/proxy_delay", "80\n", "42\n"},
		{"/sys/net/ipv4/neigh/eth0/proxy_delay", "80\n", "17\n"},
		{"/sys/net/ipv6/neigh/eth0/retrans_time_ms", "1000\n", "750\n"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			e.checkWritableSysctl(t, tc.path, tc.rootValue, tc.childValue)
		})
	}
}

func TestProcPerLinkFDPinnedAcrossNetnsAndLinkDeletion(t *testing.T) {
	e := newProcPerLinkNetnsEnv(t, true, vfs.MountOptions{})
	childStack := e.childNS.Stack().(*netstack.Stack)
	childInode := e.childNS.GetInode()
	childRefs := childInode.ReadRefs()

	const path = "/sys/net/ipv4/conf/eth0/rp_filter"
	fd := requireProcNetnsOpen(t, e.childCtx, e.root, path, linux.O_RDWR)
	if got := childInode.ReadRefs(); got != childRefs+1 {
		t.Fatalf("child netns refs with open link FD = %d, want %d", got, childRefs+1)
	}

	// Switch the caller to rootNS (keeping child's CAP_NET_ADMIN creds) and
	// verify the already-open FD still targets childNS/eth0.
	switchedCtx := &netnsBoundContext{e.childCtx, e.rootNS}
	if err := procNetnsWrite(switchedCtx, fd, "2\n"); err != nil {
		t.Fatalf("write after netns switch: %v", err)
	}
	if got := readProcFD(t, e.rootCtx, fd); got != "2\n" {
		t.Errorf("read after netns switch = %q, want \"2\\n\"", got)
	}
	requireProcNetnsValue(t, e.childCtx, e.root, path, "2\n")
	requireProcNetnsValue(t, e.rootCtx, e.root, path, "0\n")

	// Delete eth0 (NIC 4) in childNS. The open FD must return ENOENT on both
	// read and write, even if a new eth0 (NIC 9) is created later.
	if err := childStack.Stack.RemoveNIC(4); err != nil {
		t.Fatalf("RemoveNIC(4): %v", err)
	}
	buf := make([]byte, 32)
	if _, err := fd.PRead(e.childCtx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("PRead after link deletion = %v, want ENOENT", err)
	}
	if err := procNetnsWrite(e.childCtx, fd, "1\n"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("PWrite after link deletion = %v, want ENOENT", err)
	}
	requireProcNetnsOpenError(t, e.childCtx, e.root, path, linux.O_RDONLY, linuxerr.ENOENT)

	// Recreate eth0 with a new NIC ID. The old FD stays invalid (bound to the
	// old NIC ID), while a fresh open resolves the new link with default value.
	addTestLink(t, childStack, 9, "eth0")
	if _, err := fd.PRead(e.childCtx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("old FD PRead after link recreation = %v, want ENOENT", err)
	}
	requireProcNetnsValue(t, e.childCtx, e.root, path, "0\n")

	fd.DecRef(e.rootCtx)
	if got := childInode.ReadRefs(); got != childRefs {
		t.Errorf("child netns refs after close = %d, want %d", got, childRefs)
	}
}

func TestProcPerLinkPermissionsAndReadOnlyMount(t *testing.T) {
	t.Run("permissions", func(t *testing.T) {
		e := newProcPerLinkNetnsEnv(t, false, vfs.MountOptions{})
		for _, path := range []string{
			"/sys/net/ipv4/conf/eth0/route_localnet",
			"/sys/net/ipv4/conf/eth0/rp_filter",
			"/sys/net/ipv4/conf/eth0/forwarding",
			"/sys/net/ipv4/conf/eth0/proxy_arp",
			"/sys/net/ipv6/conf/eth0/accept_ra",
			"/sys/net/ipv4/neigh/eth0/proxy_delay",
		} {
			requireProcNetnsOpenError(t, withoutProcNetAdmin(e.childCtx), e.root, path, linux.O_WRONLY, linuxerr.EACCES)
			requireProcNetnsOpenError(t, withoutProcNetAdmin(e.childCtx), e.root, path, linux.O_RDWR, linuxerr.EACCES)
			// Unprivileged read succeeds.
			fd := requireProcNetnsOpen(t, withoutProcNetAdmin(e.childCtx), e.root, path, linux.O_RDONLY)
			fd.DecRef(e.childCtx)
		}
	})

	t.Run("read-only mount drops netns ref", func(t *testing.T) {
		e := newProcPerLinkNetnsEnv(t, false, vfs.MountOptions{ReadOnly: true})
		requireProcNetnsOpenError(t, e.childCtx, e.root, "/sys/net/ipv4/conf/eth0/rp_filter", linux.O_WRONLY, linuxerr.EROFS)
		requireProcNetnsOpenError(t, e.childCtx, e.root, "/sys/net/ipv6/conf/eth0/accept_ra", linux.O_WRONLY, linuxerr.EROFS)
		if got := e.childNS.GetInode().ReadRefs(); got != 1 {
			t.Errorf("child netns refs after EROFS opens = %d, want 1", got)
		}
	})
}

func TestProcIPv6AcceptRAPersistsAcrossDentryEviction(t *testing.T) {
	e := newProcPerLinkNetnsEnv(t, true, vfs.MountOptions{})
	const (
		acceptRA = "/sys/net/ipv6/conf/child0/accept_ra"
		defrtr   = "/sys/net/ipv6/conf/child0/accept_ra_defrtr"
		tempaddr = "/sys/net/ipv6/conf/child0/use_tempaddr"
		disable  = "/sys/net/ipv6/conf/child0/disable_ipv6"
	)

	// Range validation for accept_ra (0..2).
	fd := requireProcNetnsOpen(t, e.childCtx, e.root, acceptRA, linux.O_RDWR)
	for _, bad := range []string{"-1\n", "3\n", "bad\n"} {
		if err := procNetnsWrite(e.childCtx, fd, bad); !errors.Is(err, linuxerr.EINVAL) {
			t.Errorf("write accept_ra=%q got %v, want EINVAL", bad, err)
		}
	}
	if err := procNetnsWrite(e.childCtx, fd, "2\n"); err != nil {
		t.Fatalf("write accept_ra=2: %v", err)
	}
	fd.DecRef(e.childCtx)

	for path, val := range map[string]string{
		defrtr:   "0\n",
		tempaddr: "2\n",
		disable:  "1\n",
	} {
		wfd := requireProcNetnsOpen(t, e.childCtx, e.root, path, linux.O_WRONLY)
		if err := procNetnsWrite(e.childCtx, wfd, val); err != nil {
			t.Fatalf("write %s=%q: %v", path, val, err)
		}
		wfd.DecRef(e.childCtx)
	}

	// Force invalidation/eviction of the cached child0 netLinkDir dentry by
	// looking up child0 from rootNS (where child0 does not exist).
	requireProcNetnsOpenError(t, e.rootCtx, e.root, acceptRA, linux.O_RDONLY, linuxerr.ENOENT)

	// Fresh lookup from childNS creates a new netLinkDir and must read back
	// all previously written values from netstack.Stack.linkConf.
	requireProcNetnsValue(t, e.childCtx, e.root, acceptRA, "2\n")
	requireProcNetnsValue(t, e.childCtx, e.root, defrtr, "0\n")
	requireProcNetnsValue(t, e.childCtx, e.root, tempaddr, "2\n")
	requireProcNetnsValue(t, e.childCtx, e.root, disable, "1\n")

	// Other link in the same netns still has defaults.
	requireProcNetnsValue(t, e.childCtx, e.root, "/sys/net/ipv6/conf/lo/accept_ra", "1\n")
}

func TestProcNetConfDirReaddirAndSeek(t *testing.T) {
	e := newProcPerLinkNetnsEnv(t, false, vfs.MountOptions{})
	childInode := e.childNS.GetInode()
	childRefs := childInode.ReadRefs()

	// Opening a directory for write must fail with EISDIR without leaking refs.
	requireProcNetnsOpenError(t, e.childCtx, e.root, "/sys/net/ipv4/conf", linux.O_WRONLY, linuxerr.EISDIR)
	if got := childInode.ReadRefs(); got != childRefs {
		t.Fatalf("child netns refs after EISDIR = %d, want %d", got, childRefs)
	}

	fd := requireProcNetnsOpen(t, e.childCtx, e.root, "/sys/net/ipv4/conf", linux.O_RDONLY)
	if got := childInode.ReadRefs(); got != childRefs+1 {
		t.Fatalf("child netns refs with open dir FD = %d, want %d", got, childRefs+1)
	}

	// Reading through rootCtx must still list childNS's links because the FD is
	// pinned to the opener's namespace.
	wantAll := readDirNames(t, e.rootCtx, fd)
	assertConfDirEntries(t, "full readdir", wantAll, []string{"all", "default"}, []string{"lo", "child0", "eth0"})
	// Second read at EOF returns empty.
	if got := readDirNames(t, e.rootCtx, fd); len(got) != 0 {
		t.Errorf("readdir at EOF = %v, want empty", got)
	}

	// Seek past EOF: must return 0 entries and keep the offset at 100.
	off, err := fd.Seek(e.rootCtx, 100, linux.SEEK_SET)
	if err != nil || off != 100 {
		t.Fatalf("Seek(100, SEEK_SET) = (%d, %v), want (100, nil)", off, err)
	}
	if got := readDirNames(t, e.rootCtx, fd); len(got) != 0 {
		t.Errorf("readdir past EOF = %v, want empty", got)
	}
	if cur, err := fd.Seek(e.rootCtx, 0, linux.SEEK_CUR); err != nil || cur != 100 {
		t.Errorf("Seek(0, SEEK_CUR) after readdir past EOF = (%d, %v), want (100, nil)", cur, err)
	}

	// Seek to middle of dynamic links (index 5 -> "child0", "eth0").
	if off, err := fd.Seek(e.rootCtx, 5, linux.SEEK_SET); err != nil || off != 5 {
		t.Fatalf("Seek(5, SEEK_SET) = (%d, %v), want (5, nil)", off, err)
	}
	if got := readDirNames(t, e.rootCtx, fd); !slices.Equal(got, []string{"child0", "eth0"}) {
		t.Errorf("readdir from offset 5 = %v, want [child0 eth0]", got)
	}

	// Seek back to 0 and simulate a partial buffer that stops mid-dynamic-links.
	if off, err := fd.Seek(e.rootCtx, 0, linux.SEEK_SET); err != nil || off != 0 {
		t.Fatalf("Seek(0, SEEK_SET) = (%d, %v), want (0, nil)", off, err)
	}
	var firstBatch []string
	stopErr := errors.New("buffer full")
	err = fd.IterDirents(e.rootCtx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if len(firstBatch) == 5 {
			return stopErr
		}
		firstBatch = append(firstBatch, d.Name)
		return nil
	}))
	if !errors.Is(err, stopErr) {
		t.Fatalf("partial IterDirents err = %v, want %v", err, stopErr)
	}
	rest := readDirNames(t, e.rootCtx, fd)
	if got := append(firstBatch, rest...); !slices.Equal(got, wantAll) {
		t.Errorf("split readdir = %v, want %v", got, wantAll)
	}

	fd.DecRef(e.rootCtx)
	if got := childInode.ReadRefs(); got != childRefs {
		t.Errorf("child netns refs after closing dir FD = %d, want %d", got, childRefs)
	}
}
