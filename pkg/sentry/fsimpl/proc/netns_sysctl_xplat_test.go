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
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/nsfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

func newProcNamespaceMount(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem) *vfs.Mount {
	t.Helper()
	fs, err := nsfs.NewFilesystem(vfsObj)
	if err != nil {
		t.Fatalf("nsfs.NewFilesystem: %v", err)
	}
	defer fs.DecRef(ctx)
	mnt := vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
	t.Cleanup(func() { mnt.DecRef(ctx) })
	return mnt
}

func bindProcNamespace(t *testing.T, ctx context.Context, mnt *vfs.Mount, ns *inet.Namespace) {
	t.Helper()
	ns.SetInode(nsfs.NewInode(ctx, mnt, ns))
	t.Cleanup(func() { ns.DecRef(ctx) })
}

func mountProcTestTree(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, opts vfs.MountOptions, tree func(*filesystem) kernfs.Inode) vfs.VirtualDentry {
	t.Helper()
	minor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatalf("GetAnonBlockDevMinor: %v", err)
	}
	fs := &filesystem{devMinor: minor}
	fs.MaxCachedDentries = defaultMaxCachedDentries
	fs.NoNegativeDentries = true
	fs.VFSFilesystem().Init(vfsObj, &FilesystemType{}, fs)
	var d kernfs.Dentry
	d.InitRoot(&fs.Filesystem, tree(fs))
	mnt := vfsObj.NewDisconnectedMount(fs.VFSFilesystem(), d.VFSDentry(), &opts)
	root := vfs.MakeVirtualDentry(mnt, d.VFSDentry())
	root.IncRef()
	t.Cleanup(func() {
		root.DecRef(ctx)
		mnt.DecRef(ctx)
		fs.VFSFilesystem().DecRef(ctx)
	})
	return root
}

type procTestStackCreator struct{ stack inet.Stack }

func (c procTestStackCreator) CreateStack() (inet.Stack, error) { return c.stack, nil }

func procNetAdmin(userNS *auth.UserNamespace) *auth.Credentials {
	cap := auth.CapabilitySetOf(linux.CAP_NET_ADMIN)
	return auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{
		PermittedCaps: cap,
		EffectiveCaps: cap,
		BoundingCaps:  cap,
	}, userNS)
}

func withoutProcNetAdmin(ctx context.Context) context.Context {
	creds := auth.CredentialsFromContext(ctx).Fork()
	creds.EffectiveCaps = 0
	creds.PermittedCaps = 0
	return context.WithValue(ctx, auth.CtxCredentials, creds)
}

type procNetnsEnv struct {
	base, rootCtx, childCtx context.Context
	root                    vfs.VirtualDentry
	rootNS, childNS         *inet.Namespace
}

func newProcNetnsEnv(t *testing.T, opts vfs.MountOptions) procNetnsEnv {
	t.Helper()
	k := &kernel.Kernel{}
	rootUserNS := auth.NewRootUserNamespace()
	owner := auth.NewRootCredentials(rootUserNS)
	childUserNS, err := owner.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	rootStack, childStack := newProcTestStack(t), newProcTestStack(t)
	rootStack.InitConntrackLimit(nil)
	childStack.InitConntrackLimit(rootStack)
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

func openProcNetnsFile(ctx context.Context, root vfs.VirtualDentry, path string, flags uint32) (*vfs.FileDescription, error) {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return root.Mount().Filesystem().VirtualFilesystem().OpenAt(ctx, auth.CredentialsFromContext(ctx), pop, &vfs.OpenOptions{Flags: flags})
}

func requireProcNetnsOpen(t *testing.T, ctx context.Context, root vfs.VirtualDentry, path string, flags uint32) *vfs.FileDescription {
	t.Helper()
	fd, err := openProcNetnsFile(ctx, root, path, flags)
	if err != nil {
		t.Fatalf("OpenAt(%s, %#x): %v", path, flags, err)
	}
	return fd
}

func requireProcNetnsOpenError(t *testing.T, ctx context.Context, root vfs.VirtualDentry, path string, flags uint32, want error) {
	t.Helper()
	fd, err := openProcNetnsFile(ctx, root, path, flags)
	if fd != nil {
		fd.DecRef(ctx)
	}
	if !errors.Is(err, want) {
		t.Fatalf("OpenAt(%s, %#x): %v, want %v", path, flags, err, want)
	}
}

func requireProcNetnsValue(t *testing.T, ctx context.Context, root vfs.VirtualDentry, path, want string) {
	t.Helper()
	fd := requireProcNetnsOpen(t, ctx, root, path, linux.O_RDONLY)
	defer fd.DecRef(ctx)
	if got := readProcFD(t, ctx, fd); got != want {
		t.Errorf("read %s = %q, want %q", path, got, want)
	}
}

func procNetnsWrite(ctx context.Context, fd *vfs.FileDescription, value string) error {
	_, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte(value)), 0, vfs.WriteOptions{})
	return err
}

const (
	procPortRange = "/sys/net/ipv4/ip_local_port_range"
	procKeepalive = "/sys/net/ipv4/tcp_keepalive_time"
	procCTCount   = "/sys/net/netfilter/nf_conntrack_count"
)

func TestProcNetnsSysctlFollowsOpener(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{})
	rootStack := e.rootNS.Stack().(*netstack.Stack)
	childStack := e.childNS.Stack().(*netstack.Stack)
	rootStack.SetBridgeNetfilter(header.IPv4ProtocolNumber, true)
	childStack.SetBridgeNetfilter(header.IPv4ProtocolNumber, true)
	if err := rootStack.SetPortRange(25000, 29999); err != nil {
		t.Fatalf("SetPortRange: %v", err)
	}
	for _, tc := range []struct{ path, rootValue, childValue string }{
		{procPortRange, "25000 29999\n", "30000 39999\n"},
		{"/sys/net/ipv4/ip_forward", "0\n", "1\n"},
		{"/sys/net/ipv4/conf/default/rp_filter", "0\n", "2\n"},
		{"/sys/net/bridge/bridge-nf-call-iptables", "1\n", "0\n"},
		{procKeepalive, "7200\n", "123\n"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			e.checkWritableSysctl(t, tc.path, tc.rootValue, tc.childValue)
		})
	}
	t.Run("conf/all/forwarding", func(t *testing.T) {
		e := newProcNetnsEnv(t, vfs.MountOptions{})
		e.checkWritableSysctl(t, "/sys/net/ipv4/conf/all/forwarding", "0\n", "1\n")
	})
}

func (e procNetnsEnv) checkWritableSysctl(t *testing.T, path, rootValue, childValue string) {
	t.Helper()
	foreignWriter := &netnsBoundContext{e.childCtx, e.rootNS}
	unprivileged := withoutProcNetAdmin(foreignWriter)
	requireProcNetnsOpenError(t, withoutProcNetAdmin(e.childCtx), e.root, path, linux.O_RDWR, linuxerr.EACCES)
	childInode, rootInode := e.childNS.GetInode(), e.rootNS.GetInode()
	childRefs, rootRefs := childInode.ReadRefs(), rootInode.ReadRefs()
	defer func() {
		if got := childInode.ReadRefs(); got != childRefs {
			t.Errorf("child namespace refs after close = %d, want %d", got, childRefs)
		}
		if got := rootInode.ReadRefs(); got != rootRefs {
			t.Errorf("root namespace refs after close = %d, want %d", got, rootRefs)
		}
	}()
	fd := requireProcNetnsOpen(t, e.childCtx, e.root, path, linux.O_RDWR)
	defer fd.DecRef(e.rootCtx)
	if got := childInode.ReadRefs(); got != childRefs+1 {
		t.Errorf("child namespace refs with open FD = %d, want %d", got, childRefs+1)
	}
	if err := procNetnsWrite(foreignWriter, fd, childValue); err != nil {
		t.Fatalf("cross-namespace write: %v", err)
	}
	if err := procNetnsWrite(unprivileged, fd, childValue); !errors.Is(err, linuxerr.EPERM) {
		t.Errorf("write after dropping CAP_NET_ADMIN = %v, want EPERM", err)
	}
	if got := readProcFD(t, e.rootCtx, fd); got != childValue {
		t.Errorf("cross-namespace read = %q, want %q", got, childValue)
	}
	requireProcNetnsValue(t, e.childCtx, e.root, path, childValue)
	requireProcNetnsValue(t, e.rootCtx, e.root, path, rootValue)
}

func TestProcNetnsSysctlConcurrentWrites(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{})
	for _, tc := range []struct {
		name, value    string
		opener, writer context.Context
	}{
		{"root", "101\n", e.rootCtx, &netnsBoundContext{e.rootCtx, e.childNS}},
		{"child", "202\n", e.childCtx, &netnsBoundContext{e.childCtx, e.rootNS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fd := requireProcNetnsOpen(t, tc.opener, e.root, procKeepalive, linux.O_RDWR)
			defer fd.DecRef(tc.opener)
			for range 8 {
				if err := procNetnsWrite(tc.writer, fd, tc.value); err != nil {
					t.Fatalf("cross-namespace write: %v", err)
				}
				if got := readProcFD(t, tc.writer, fd); got != tc.value {
					t.Fatalf("cross-namespace read = %q, want %q", got, tc.value)
				}
			}
		})
	}
}

func seedProcConntrack(t *testing.T, st *netstack.Stack) {
	t.Helper()
	ipt := st.Stack.IPTables()
	// Enable connection tracking without replacing the default ACCEPT rules.
	ipt.ForceReplaceTable(stack.FilterID, ipt.GetTable(stack.FilterID, false), false)
	const pktLen = header.IPv4MinimumSize + header.UDPMinimumSize
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: pktLen})
	defer pkt.DecRef()
	udp := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	udp.Encode(&header.UDPFields{SrcPort: 12345, DstPort: 53, Length: header.UDPMinimumSize})
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: pktLen,
		Protocol:    uint8(header.UDPProtocolNumber),
		TTL:         64,
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	if !ipt.CheckPrerouting(pkt, nil, "lo") || !ipt.CheckInput(pkt, "lo") {
		t.Fatal("conntrack seed packet was dropped")
	}
}

func TestProcNetnsConntrackCountFollowsOpener(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{})
	seedProcConntrack(t, e.childNS.Stack().(*netstack.Stack))
	requireProcNetnsOpenError(t, e.childCtx, e.root, procCTCount, linux.O_RDWR, linuxerr.EACCES)
	requireProcNetnsValue(t, e.rootCtx, e.root, procCTCount, "0\n")
	fd := requireProcNetnsOpen(t, e.childCtx, e.root, procCTCount, linux.O_RDONLY)
	defer fd.DecRef(e.childCtx)
	if got := readProcFD(t, e.rootCtx, fd); got != "1\n" {
		t.Errorf("cross-namespace nf_conntrack_count = %q, want 1", got)
	}
}

func TestProcNetnsSysctlMissingNamespace(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{})
	noStack := inet.NewRootNamespace(nil, nil, e.rootNS.UserNamespace())
	nsMnt := newProcNamespaceMount(t, e.base, e.root.Mount().Filesystem().VirtualFilesystem())
	bindProcNamespace(t, e.base, nsMnt, noStack)
	noStackCtx := &netnsBoundContext{e.rootCtx, noStack}
	missingCtx := &netnsBoundContext{e.rootCtx, nil}
	for _, path := range []string{procPortRange, procKeepalive, procCTCount, "/sys/net/ipv4/ip_forward", "/sys/net/ipv4/conf/all/forwarding", "/sys/net/ipv4/conf/default/rp_filter", "/sys/net/bridge/bridge-nf-call-iptables"} {
		t.Run(path, func(t *testing.T) {
			pop := &vfs.PathOperation{Root: e.root, Start: e.root, Path: fspath.Parse(path)}
			vfsObj := e.root.Mount().Filesystem().VirtualFilesystem()
			if err := vfsObj.AccessAt(missingCtx, auth.CredentialsFromContext(missingCtx), vfs.MayRead, pop); !errors.Is(err, linuxerr.ENOENT) {
				t.Errorf("AccessAt with a typed nil namespace = %v, want ENOENT", err)
			}
			for _, ctx := range []context.Context{missingCtx, e.base, noStackCtx} {
				requireProcNetnsOpenError(t, ctx, e.root, path, linux.O_RDONLY, linuxerr.ENOENT)
			}
		})
	}
	if got := noStack.GetInode().ReadRefs(); got != 1 {
		t.Errorf("namespace refs after failed opens = %d, want 1", got)
	}
}

func TestProcNetnsSysctlFailedWriteOpenDropsNamespace(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{ReadOnly: true})
	for _, path := range []string{procPortRange, procKeepalive} {
		requireProcNetnsOpenError(t, e.childCtx, e.root, path, linux.O_WRONLY, linuxerr.EROFS)
	}
	if got := e.childNS.GetInode().ReadRefs(); got != 1 {
		t.Errorf("namespace refs after read-only mount refused write opens = %d, want 1", got)
	}
}

func TestProcConntrackMaxUsesWriterNamespace(t *testing.T) {
	e := newProcNetnsEnv(t, vfs.MountOptions{})
	const path = "/sys/net/netfilter/nf_conntrack_max"
	fd := requireProcNetnsOpen(t, e.rootCtx, e.root, path, linux.O_WRONLY)
	defer fd.DecRef(e.rootCtx)
	if err := procNetnsWrite(e.rootCtx, fd, "1000\n"); err != nil {
		t.Fatalf("root namespace write: %v", err)
	}
	if err := procNetnsWrite(e.childCtx, fd, "2000\n"); !errors.Is(err, linuxerr.EACCES) {
		t.Errorf("child namespace write = %v, want EACCES", err)
	}
	if err := procNetnsWrite(&netnsBoundContext{e.rootCtx, nil}, fd, "3000\n"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("write with a typed nil namespace = %v, want ENOENT", err)
	}
	requireProcNetnsValue(t, e.rootCtx, e.root, path, "1000\n")
	requireProcNetnsValue(t, e.childCtx, e.root, path, "1000\n")
}

func checkRestoredNetnsSysctl(t *testing.T, fd *vfs.FileDescription, restoredRoot vfs.VirtualDentry, restoredCtx, foreignCtx context.Context) {
	t.Helper()
	admin := procNetAdmin(auth.CredentialsFromContext(restoredCtx).UserNamespace)
	writer := context.WithValue(foreignCtx, auth.CtxCredentials, admin)
	if got := readProcFD(t, writer, fd); got != "120\n" {
		t.Errorf("restored FD before write = %q, want 120", got)
	}
	if err := procNetnsWrite(writer, fd, "90\n"); err != nil {
		t.Fatalf("write to restored FD from a different namespace: %v", err)
	}
	if err := procNetnsWrite(withoutProcNetAdmin(writer), fd, "60\n"); !errors.Is(err, linuxerr.EPERM) {
		t.Errorf("write to restored FD after dropping CAP_NET_ADMIN = %v, want EPERM", err)
	}
	if got := readProcFD(t, writer, fd); got != "90\n" {
		t.Errorf("restored FD after write = %q, want 90", got)
	}
	requireProcNetnsValue(t, restoredCtx, restoredRoot, procKeepalive, "90\n")
	requireProcNetnsValue(t, foreignCtx, restoredRoot, procKeepalive, "120\n")
}
