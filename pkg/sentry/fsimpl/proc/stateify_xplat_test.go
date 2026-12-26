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
	"bytes"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/usermem"
)

type fixedProcClock struct{}

func (fixedProcClock) Now() ktime.Time { return ktime.FromNanoseconds(1_700_000_000_000_000_000) }
func (fixedProcClock) NewTimer(ktime.Listener) ktime.Timer {
	panic("fixedProcClock has no timers")
}

func newProcTestStack(t *testing.T) *netstack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(func() { s.Close() })
	if err := s.CreateNICWithOptions(tcpip.NICID(1), loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNICWithOptions(lo): %v", err)
	}
	return netstack.NewStack(s, 1)
}

func newProcStateCtx(k *kernel.Kernel, creds *auth.Credentials, st inet.Stack) context.Context {
	vals := map[any]any{
		kernel.CtxKernel:          k,
		auth.CtxCredentials:       creds,
		ktime.CtxRealtimeClock:    fixedProcClock{},
		limits.CtxLimits:          limits.NewLimitSet(),
		uniqueid.CtxInotifyCookie: uint32(1),
	}
	if st != nil {
		vals[inet.CtxStack] = st
	}
	return context.WithValues(context.Background(), vals)
}

func readProcFD(t *testing.T, ctx context.Context, fd *vfs.FileDescription) string {
	t.Helper()
	buf := make([]byte, 8192)
	n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("PRead: %v", err)
	}
	return string(buf[:n])
}

func readProcPath(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path string) string {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(%s, O_RDONLY): %v", path, err)
	}
	defer fd.DecRef(ctx)
	return readProcFD(t, ctx, fd)
}

func writeProcPath(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, path, text string) {
	t.Helper()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatalf("OpenAt(%s, O_WRONLY): %v", path, err)
	}
	defer fd.DecRef(ctx)
	if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(%s, %q): %v", path, text, err)
	}
}

func buildPopulatedTier2SysDir(ctx context.Context, procfs *filesystem, creds *auth.Credentials, k *kernel.Kernel, st inet.Stack, path string) kernfs.Inode {
	dir := procfs.newLazySysDir(ctx, creds, nil, path).(*lazySysDir)
	subdirs := sysSubdirs(path)
	var children map[string]kernfs.Inode
	if path == "net/ipv4" {
		children = procfs.sysDirFiles(ctx, creds, k, path)
	} else {
		children, _ = procfs.sysNetXplatFiles(ctx, creds, st, path)
	}
	if children == nil {
		children = make(map[string]kernfs.Inode, len(subdirs))
	}
	procfs.addNodeSysctlFiles(ctx, creds, k, st, path, children)
	for _, name := range subdirs {
		subdir := name
		if path != "" {
			subdir = path + "/" + name
		}
		children[name] = buildPopulatedTier2SysDir(ctx, procfs, creds, k, st, subdir)
	}
	dir.OrderedChildren.Populate(children)
	dir.populated.Store(true)
	if st != nil && (path == netIPv4ConfPath || path == netIPv6ConfPath || path == netIPv4NeighPath || path == netIPv6NeighPath) {
		return &netConfDir{lazySysDir: dir}
	}
	return dir
}

func openProcCheckpointFiles(t *testing.T, ctx context.Context, root vfs.VirtualDentry, paths []string) []*vfs.FileDescription {
	t.Helper()
	adminCtx := context.WithValue(ctx, auth.CtxCredentials, procNetAdmin(auth.CredentialsFromContext(ctx).UserNamespace))
	fds := make([]*vfs.FileDescription, 0, len(paths))
	for _, path := range paths {
		if path == procKeepalive {
			fd := requireProcNetnsOpen(t, adminCtx, root, path, linux.O_RDWR)
			t.Cleanup(func() { fd.DecRef(ctx) })
			fds = append(fds, fd)
			continue
		}
		fd, err := openProcNetnsFile(ctx, root, path, linux.O_RDWR)
		if err != nil {
			fd = requireProcNetnsOpen(t, ctx, root, path, linux.O_RDONLY)
		}
		t.Cleanup(func() { fd.DecRef(ctx) })
		fds = append(fds, fd)
	}
	return fds
}

func TestProcTier2NodesAndOpenFDsSaveLoadRoundTrip(t *testing.T) {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	kOrig := &kernel.Kernel{}
	kOrig.SetAndroidGuest() // The round trip writes files that only an Android guest keeps.
	stOrig := newProcTestStack(t)
	baseCtx := newProcStateCtx(kOrig, creds, stOrig)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(baseCtx) })
	nsMnt := newProcNamespaceMount(t, baseCtx, vfsObj)
	ns := inet.NewRootNamespace(stOrig, nil, creds.UserNamespace)
	bindProcNamespace(t, baseCtx, nsMnt, ns)
	ctx := &netnsBoundContext{baseCtx, ns}
	if err := kOrig.VFS().Init(ctx); err != nil {
		t.Fatalf("kOrig.VFS().Init: %v", err)
	}
	t.Cleanup(func() { kOrig.VFS().Release(ctx) })
	testDisk(t, blockdev.Of(kOrig.VFS()), 2048)

	root := mountProcTestTree(t, ctx, vfsObj, vfs.MountOptions{}, func(procfs *filesystem) kernfs.Inode {
		return procfs.newStaticDir(ctx, creds, map[string]kernfs.Inode{
			"sys":        buildPopulatedTier2SysDir(ctx, procfs, creds, kOrig, stOrig, ""),
			"diskstats":  procfs.newInode(ctx, creds, 0444, &diskstatsData{}),
			"partitions": procfs.newInode(ctx, creds, 0444, &partitionsData{}),
		})
	})

	// Exercise Tier 2 sysctl and dynamic node families before checkpointing.
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/vm/overcommit_memory", "1\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/kernel/keys/root_maxkeys", "65536\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/kernel/kptr_restrict", "2\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/vm/mmap_rnd_bits", "30\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/kernel/printk_devkmsg", "on\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/kernel/dmesg_restrict", "1\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/tcp_keepalive_time", "120\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/neigh/default/gc_thresh3", "4096\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/netfilter/nf_conntrack_max", "8192\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/conf/all/rp_filter", "1\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/conf/lo/rp_filter", "2\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/conf/all/forwarding", "1\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/conf/lo/arp_ignore", "2\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv6/conf/lo/accept_ra", "2\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/ipv4/conf/lo/route_localnet", "1\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/bridge/bridge-nf-call-arptables", "0\n")
	writeProcPath(t, ctx, vfsObj, creds, root, "/sys/net/bridge/bridge-nf-call-iptables", "0\n")

	openPaths := []string{
		"/sys/vm/overcommit_memory",
		"/sys/kernel/printk_devkmsg",
		"/sys/net/ipv4/tcp_keepalive_time",
		"/sys/net/netfilter/nf_conntrack_max",
		"/sys/net/ipv4/conf/lo/rp_filter",
		"/sys/net/ipv4/conf/lo/arp_ignore",
		"/sys/net/ipv4/conf/lo/route_localnet",
		"/sys/net/bridge/bridge-nf-call-arptables",
		"/sys/net/bridge/bridge-nf-call-iptables",
		"/diskstats",
		"/partitions",
		"/sys/kernel/kptr_restrict",
		"/sys/vm/mmap_rnd_bits",
		"/sys/net/ipv6/conf/lo/accept_ra",
		"/sys/net/ipv4/conf",
	}
	openFDs := openProcCheckpointFiles(t, ctx, root, openPaths)

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	klogOrig := kOrig.KernelLog()
	bundle := []any{vfsObj, root.Mount().Filesystem(), root.Mount(), root, creds, stOrig, klogOrig, openFDs, ns, nsMnt}
	var saveBuf bytes.Buffer
	if _, err := state.Save(ctx, &saveBuf, &bundle); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	kRestored := &kernel.Kernel{}
	kRestored.SetAndroidGuest()
	stRestoredNet := newProcTestStack(t)
	loadCtx := newProcStateCtx(kRestored, creds, stRestoredNet)
	var loaded []any
	if _, err := state.Load(loadCtx, &saveBuf, &loaded); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restoredVFS := loaded[0].(*vfs.VirtualFilesystem)
	restoredVFSFS := loaded[1].(*vfs.Filesystem)
	restoredMnt := loaded[2].(*vfs.Mount)
	restoredRoot := loaded[3].(vfs.VirtualDentry)
	restoredCreds := loaded[4].(*auth.Credentials)
	restoredStack := loaded[5].(*netstack.Stack)
	restoredFDs := loaded[7].([]*vfs.FileDescription)
	restoredNS := loaded[8].(*inet.Namespace)
	restoredNSMnt := loaded[9].(*vfs.Mount)
	restoredNS.RestoreRootStack(stRestoredNet)

	// Fresh opens use the restored namespace, and disk stats use kRestored's registry.
	loadCtx = &netnsBoundContext{newProcStateCtx(kRestored, restoredCreds, restoredStack), restoredNS}
	if err := kRestored.VFS().Init(loadCtx); err != nil {
		t.Fatalf("kRestored.VFS().Init: %v", err)
	}
	t.Cleanup(func() { kRestored.VFS().Release(loadCtx) })
	testDisk(t, blockdev.Of(kRestored.VFS()), 4096)

	if err := restoredVFS.CompleteRestore(loadCtx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	t.Cleanup(func() {
		for _, fd := range restoredFDs {
			fd.DecRef(loadCtx)
		}
		restoredRoot.DecRef(loadCtx)
		restoredMnt.DecRef(loadCtx)
		restoredVFSFS.DecRef(loadCtx)
		restoredNS.DecRef(loadCtx)
		restoredNSMnt.DecRef(loadCtx)
		restoredVFS.Release(loadCtx)
	})

	// Verify reading and writing directly through restored open FDs!
	if got := readProcFD(t, loadCtx, restoredFDs[0]); got != "1\n" {
		t.Errorf("restored open FD /sys/vm/overcommit_memory = %q, want \"1\\n\"", got)
	}
	if _, err := restoredFDs[0].PWrite(loadCtx, usermem.BytesIOSequence([]byte("2\n")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite on restored open FD /sys/vm/overcommit_memory: %v", err)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/vm/overcommit_memory"); got != "2\n" {
		t.Errorf("fresh read after PWrite on restored FD = %q, want \"2\\n\"", got)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/kernel/keys/root_maxkeys"); got != "65536\n" {
		t.Errorf("/sys/kernel/keys/root_maxkeys after restore = %q, want \"65536\\n\"", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[1]); got != "on\n" {
		t.Errorf("restored open FD /sys/kernel/printk_devkmsg = %q, want \"on\\n\"", got)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/kernel/dmesg_restrict"); got != "1\n" {
		t.Errorf("/sys/kernel/dmesg_restrict after restore = %q, want \"1\\n\"", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[7]); got != "0\n" {
		t.Errorf("restored open FD /sys/net/bridge/bridge-nf-call-arptables = %q, want \"0\\n\"", got)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/net/netfilter/nf_conntrack_buckets"); got == "" {
		t.Error("/sys/net/netfilter/nf_conntrack_buckets returned empty output after restore")
	}

	// Verify kptr_restrict and mmap_rnd_bits through restored open FDs and fresh reads.
	if got := readProcFD(t, loadCtx, restoredFDs[11]); got != "2\n" {
		t.Errorf("restored open FD /sys/kernel/kptr_restrict = %q, want \"2\\n\"", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[12]); got != "30\n" {
		t.Errorf("restored open FD /sys/vm/mmap_rnd_bits = %q, want \"30\\n\"", got)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/kernel/kptr_restrict"); got != "2\n" {
		t.Errorf("/sys/kernel/kptr_restrict after restore = %q, want \"2\\n\"", got)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/vm/mmap_rnd_bits"); got != "30\n" {
		t.Errorf("/sys/vm/mmap_rnd_bits after restore = %q, want \"30\\n\"", got)
	}

	checkRestoredNetnsSysctl(t, restoredFDs[2], restoredRoot, loadCtx, ctx)
	if _, err := restoredFDs[4].PWrite(loadCtx, usermem.BytesIOSequence([]byte("2\n")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite on restored lo/rp_filter FD: %v", err)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/net/ipv4/conf/lo/rp_filter"); got != "2\n" {
		t.Errorf("/sys/net/ipv4/conf/lo/rp_filter after restore = %q, want \"2\\n\"", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[5]); got != "2\n" {
		t.Errorf("restored open FD /sys/net/ipv4/conf/lo/arp_ignore = %q, want \"2\\n\"", got)
	}
	if _, err := restoredFDs[6].PWrite(loadCtx, usermem.BytesIOSequence([]byte("1\n")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite on restored lo/route_localnet FD: %v", err)
	}
	if got := readProcPath(t, loadCtx, restoredVFS, restoredCreds, restoredRoot, "/sys/net/ipv4/conf/lo/route_localnet"); got != "1\n" {
		t.Errorf("/sys/net/ipv4/conf/lo/route_localnet after restore = %q, want \"1\\n\"", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[13]); got != "2\n" {
		t.Errorf("restored open FD /sys/net/ipv6/conf/lo/accept_ra = %q, want \"2\\n\"", got)
	}
	var confEntries []string
	if err := restoredFDs[14].IterDirents(loadCtx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		confEntries = append(confEntries, d.Name)
		return nil
	})); err != nil {
		t.Fatalf("IterDirents on restored /sys/net/ipv4/conf FD: %v", err)
	}
	for _, want := range []string{".", "..", "all", "default", "lo"} {
		found := false
		for _, got := range confEntries {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("restored /sys/net/ipv4/conf dirents = %v, missing %q", confEntries, want)
		}
	}

	// Verify restored open FDs for /diskstats and /partitions read from kRestored's blockdev registry.
	if got := readProcFD(t, loadCtx, restoredFDs[9]); !strings.Contains(got, " vda ") {
		t.Errorf("restored open FD /diskstats = %q, want vda entry", got)
	}
	if got := readProcFD(t, loadCtx, restoredFDs[10]); !strings.Contains(got, " 2048 vda\n") {
		t.Errorf("restored open FD /partitions = %q, want 2048 KiB vda entry", got)
	}
}
