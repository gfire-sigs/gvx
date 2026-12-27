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
	"fmt"
	"slices"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The directories /proc/sys/net/{ipv4,ipv6}/{conf,neigh} expose one
// subdirectory for each live network link in the caller's network namespace.
// dockerd writes conf/<bridge>/route_localnet when it runs with
// --userland-proxy=false, and it reads conf/<bridge>/accept_ra for IPv6
// bridges.

const (
	netIPv4ConfPath  = "net/ipv4/conf"
	netIPv6ConfPath  = "net/ipv6/conf"
	netIPv4NeighPath = "net/ipv4/neigh"
	netIPv6NeighPath = "net/ipv6/neigh"
)

// netConfDir is a conf or neigh directory whose link subdirectories follow the
// live links of the caller's network namespace. Static children (all and
// default for conf, default for neigh) remain in lazySysDir.OrderedChildren,
// while per-link subdirectories are resolved dynamically per network namespace
// without mutating the shared directory.
//
// +stateify savable
type netConfDir struct {
	*lazySysDir

	locks vfs.FileLocks
}

var _ kernfs.Inode = (*netConfDir)(nil)

// newSysSubdir returns the directory inode for the subdirectory at path of a
// /proc/sys directory. Every subdirectory is a lazySysDir, except the conf and
// neigh directories of a network stack.
func (fs *filesystem) newSysSubdir(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, stack inet.Stack, path string) kernfs.Inode {
	dir := fs.newLazySysDir(ctx, root, k, path).(*lazySysDir)
	if stack == nil || (path != netIPv4ConfPath && path != netIPv6ConfPath && path != netIPv4NeighPath && path != netIPv6NeighPath) {
		return dir
	}
	return &netConfDir{lazySysDir: dir}
}

// validLinkDirName reports whether name can be a link subdirectory under conf
// or neigh. The built-in directories all and default always belong to the
// parent directory.
func validLinkDirName(name string) bool {
	return name != "" && name != "." && name != ".." && name != "all" && name != "default" && !strings.Contains(name, "/")
}

// findNetnsLinkID returns the NIC index of the live link named name in stack.
func findNetnsLinkID(stack inet.Stack, name string) (int32, bool) {
	if stack == nil || !validLinkDirName(name) {
		return 0, false
	}
	for id, nic := range stack.Interfaces() {
		if nic.Name == name {
			return id, true
		}
	}
	return 0, false
}

// hasCallerLink reports whether the caller's network namespace currently has a
// live link named name.
func hasCallerLink(ctx context.Context, name string) bool {
	if !validLinkDirName(name) {
		return false
	}
	ns, _ := sysctlNamespaceRef(ctx)
	if ns == nil {
		return false
	}
	defer ns.DecRef(ctx)
	_, ok := findNetnsLinkID(ns.Stack(), name)
	return ok
}

// Lookup implements kernfs.Inode.Lookup.
func (d *netConfDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	d.populate(ctx)
	if child, err := d.StaticDirectory.Lookup(ctx, name); err == nil {
		return child, nil
	}
	if !hasCallerLink(ctx, name) {
		return nil, linuxerr.ENOENT
	}
	return d.fs.newNetLinkDir(ctx, d.creds, d.path, name), nil
}

// Open implements kernfs.Inode.Open.
func (d *netConfDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	d.populate(ctx)
	netns, _ := sysctlNamespaceRef(ctx)
	if netns == nil {
		return nil, linuxerr.ENOENT
	}
	fd := &netConfDirFD{netns: netns}
	if err := fd.Init(&d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	}); err != nil {
		netns.DecRef(ctx)
		return nil, err
	}
	if err := fd.VFSFileDescription().Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), kd.VFSDentry(), &vfs.FileDescriptionOptions{}); err != nil {
		netns.DecRef(ctx)
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// IterDirents implements kernfs.Inode.IterDirents.
func (d *netConfDir) IterDirents(ctx context.Context, mnt *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	if relOffset < 0 {
		return offset, nil
	}
	ns, _ := sysctlNamespaceRef(ctx)
	if ns == nil {
		return offset, nil
	}
	defer ns.DecRef(ctx)
	stack := ns.Stack()
	if stack == nil {
		return offset, nil
	}
	links := stack.Interfaces()
	ids := make([]int32, 0, len(links))
	for id, nic := range links {
		if !validLinkDirName(nic.Name) {
			continue
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if relOffset >= int64(len(ids)) {
		return offset, nil
	}
	for _, id := range ids[relOffset:] {
		dirent := vfs.Dirent{
			Name:    links[id].Name,
			Type:    linux.DT_DIR,
			Ino:     d.fs.NextIno(),
			NextOff: offset + 1,
		}
		if err := cb.Handle(dirent); err != nil {
			return offset, err
		}
		offset++
	}
	return offset, nil
}

// netConfDirFD is a file description of a netConfDir. It pins the opener's
// network namespace so directory reads list the links of that namespace even
// after the task switches network namespaces.
//
// +stateify savable
type netConfDirFD struct {
	kernfs.GenericDirectoryFD

	netns *inet.Namespace
}

// IterDirents implements vfs.FileDescriptionImpl.IterDirents.
//
// +checklocksexclude:fd.GenericDirectoryFD.mu
// +checklocksexclude:fd.GenericDirectoryFD.children.mu
func (fd *netConfDirFD) IterDirents(ctx context.Context, cb vfs.IterDirentsCallback) error {
	return fd.GenericDirectoryFD.IterDirents(&netnsBoundContext{ctx, fd.netns}, cb)
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *netConfDirFD) Release(ctx context.Context) {
	fd.GenericDirectoryFD.Release(ctx)
	if fd.netns != nil {
		fd.netns.DecRef(ctx)
	}
}

// netLinkDir is the conf or neigh directory of one network link name. It does
// not cache a network namespace, stack, or NIC index; lookups, revalidations,
// and file opens resolve the link in the caller's network namespace.
//
// +stateify savable
type netLinkDir struct {
	*kernfs.StaticDirectory

	confPath string
	link     string
}

var _ kernfs.Inode = (*netLinkDir)(nil)

func (fs *filesystem) newNetLinkDir(ctx context.Context, creds *auth.Credentials, confPath, link string) kernfs.Inode {
	files := fs.linkConfFiles(ctx, creds, confPath, link)
	dir := fs.newStaticDir(ctx, creds, files).(*kernfs.StaticDirectory)
	return &netLinkDir{
		StaticDirectory: dir,
		confPath:        confPath,
		link:            link,
	}
}

// Valid implements kernfs.Inode.Valid.
func (d *netLinkDir) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	return hasCallerLink(ctx, d.link)
}

// Lookup implements kernfs.Inode.Lookup.
func (d *netLinkDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	if !hasCallerLink(ctx, d.link) {
		return nil, linuxerr.ENOENT
	}
	return d.StaticDirectory.Lookup(ctx, name)
}

// linkConfFiles returns the files of the conf or neigh directory of one link
// name. confPath is the path of the parent directory relative to /proc/sys.
func (fs *filesystem) linkConfFiles(ctx context.Context, root *auth.Credentials, confPath, link string) map[string]kernfs.Inode {
	switch confPath {
	case netIPv4NeighPath:
		return fs.linkNeighFiles(ctx, root, link)
	case netIPv6NeighPath:
		return fs.linkIPv6NeighFiles(ctx, root, link)
	case netIPv4ConfPath:
		files := map[string]kernfs.Inode{
			"route_localnet": fs.newLinkSysctlInode(ctx, root, link, linkSysctlRouteLocalnet),
			"rp_filter":      fs.newLinkSysctlInode(ctx, root, link, linkSysctlRPFilter),
		}
		fs.addLinkConfValueFiles(ctx, root, link, files)
		return files
	default:
		// accept_ra takes only 0, 1, and 2. The other files take any int32, as
		// Linux does. All values live in netstack.Stack.linkConf so they
		// survive dentry eviction and stay isolated per network namespace and
		// NIC.
		files := map[string]kernfs.Inode{
			"accept_ra": fs.newInode(ctx, root, 0644, &netLinkSysctlFile{
				link:   link,
				kind:   linkSysctlConfValue,
				dir:    netstack.ConfDirIPv6,
				conf:   confInt{name: "accept_ra", def: 1},
				minVal: 0,
				maxVal: 2,
			}),
		}
		// Only an Android guest keeps accept_ra_defrtr, use_tempaddr, and
		// disable_ipv6. Other guests do not have these files.
		if k := kernel.KernelFromContext(ctx); k != nil && k.AndroidGuest() {
			for _, c := range ipv6ConfInts {
				files[c.name] = fs.newLinkConfValueInode(ctx, root, link, netstack.ConfDirIPv6, c)
			}
		}
		return files
	}
}

// linkRouteLocalnet is the per-link route_localnet of a network stack. Linux
// accepts martian loopback packets on a link when conf/all or the conf of the
// link enables the setting.
type linkRouteLocalnet interface {
	LinkRouteLocalnet(id int32) (bool, error)
	SetLinkRouteLocalnet(id int32, enable bool) error
}

// routeLocalnetLinkData implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/conf/<link>/route_localnet. The value belongs to one link,
// so a write does not change the martian filter of any other link.
type routeLocalnetLinkData struct {
	stack inet.Stack
	id    int32
}

var _ vfs.WritableDynamicBytesSource = (*routeLocalnetLinkData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (r *routeLocalnetLinkData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	s, ok := r.stack.(linkRouteLocalnet)
	if !ok {
		return linuxerr.EOPNOTSUPP
	}
	enabled, err := s.LinkRouteLocalnet(r.id)
	if err != nil {
		return err
	}
	if enabled {
		buf.WriteString("1\n")
	} else {
		buf.WriteString("0\n")
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (r *routeLocalnetLinkData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	s, ok := r.stack.(linkRouteLocalnet)
	if !ok {
		return 0, linuxerr.EOPNOTSUPP
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := s.SetLinkRouteLocalnet(r.id, buf[0] != 0); err != nil {
		return 0, err
	}
	return n, nil
}

// boolSysctlFile is a sysctl file whose value is 0 or 1. A write of any other
// non-zero number stores 1, as Linux does for the bridge-nf-call files.
//
// +stateify savable
type boolSysctlFile struct {
	kernfs.DynamicBytesFile

	val *atomicbitops.Int32
}

var _ vfs.WritableDynamicBytesSource = (*boolSysctlFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *boolSysctlFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "%d\n", f.val.Load())
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *boolSysctlFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	f.val.Store(boolToInt32(buf[0] != 0))
	return n, nil
}

func boolToInt32(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

// bridgeNetfilterStack is a network stack whose bridges pass the IP frames that
// they forward through the iptables hooks. See stack.Stack.SetBridgeNetfilter.
type bridgeNetfilterStack interface {
	BridgeNetfilter(protocol tcpip.NetworkProtocolNumber) bool
	SetBridgeNetfilter(protocol tcpip.NetworkProtocolNumber, enable bool)
}

// nsBridgeNetfilter is bridge-nf-call-iptables or bridge-nf-call-ip6tables. The
// value belongs to the network namespace of the opener. At 1, a bridge of that
// namespace passes the IP frames that it forwards between two ports through
// the iptables hooks. Any non-zero write stores 1, as on Linux.
//
// +stateify savable
type nsBridgeNetfilter struct {
	// stack is the fallback for direct calls without a namespace.
	stack    inet.Stack
	protocol tcpip.NetworkProtocolNumber
}

var _ vfs.WritableDynamicBytesSource = (*nsBridgeNetfilter)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *nsBridgeNetfilter) Generate(ctx context.Context, buf *bytes.Buffer) error {
	return withSysctlStack(ctx, f.stack, func(s bridgeNetfilterStack) error {
		fmt.Fprintf(buf, "%d\n", boolToInt32(s.BridgeNetfilter(f.protocol)))
		return nil
	})
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *nsBridgeNetfilter) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := withSysctlStack(ctx, f.stack, func(s bridgeNetfilterStack) error {
		s.SetBridgeNetfilter(f.protocol, buf[0] != 0)
		return nil
	}); err != nil {
		return 0, err
	}
	return n, nil
}

// sysBridgeNetfilterFiles returns the files of /proc/sys/net/bridge. dockerd
// requires bridge-nf-call-iptables when it runs without the userland proxy.
// The files for iptables and ip6tables switch the iptables hooks for the
// bridged IP frames of the network namespace. The other files store their
// values only.
func (fs *filesystem) sysBridgeNetfilterFiles(ctx context.Context, root *auth.Credentials, stack inet.Stack) map[string]kernfs.Inode {
	files := make(map[string]kernfs.Inode)
	if _, ok := stack.(bridgeNetfilterStack); ok {
		files["bridge-nf-call-iptables"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsBridgeNetfilter{protocol: header.IPv4ProtocolNumber})
		files["bridge-nf-call-ip6tables"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsBridgeNetfilter{protocol: header.IPv6ProtocolNumber})
	}
	for name, initial := range map[string]int32{
		"bridge-nf-call-arptables":      1,
		"bridge-nf-call-ip6tables":      1,
		"bridge-nf-call-iptables":       1,
		"bridge-nf-filter-pppoe-tagged": 0,
		"bridge-nf-filter-vlan-tagged":  0,
		"bridge-nf-pass-vlan-input-dev": 0,
	} {
		if _, ok := files[name]; ok {
			continue
		}
		val := new(atomicbitops.Int32)
		val.Store(initial)
		files[name] = fs.newInode(ctx, root, 0644, &boolSysctlFile{val: val})
	}
	return files
}

// sysSubdirsXplat returns the subdirectory list for /proc/sys paths that add
// bridge, netfilter, or neighbor directories beyond upstream procfs.
func sysSubdirsXplat(path string) ([]string, bool) {
	switch path {
	case "net":
		return []string{"ipv4", "core", "ipv6", "bridge", "netfilter"}, true
	case "net/ipv4", "net/ipv6":
		return []string{"conf", "neigh"}, true
	case "net/ipv4/neigh", "net/ipv6/neigh":
		return []string{"default"}, true
	default:
		return nil, false
	}
}

// sysNetXplatFiles returns the files of the directories that this file adds to
// /proc/sys/net: net/bridge, net/netfilter, and net/*/neigh. It reports false for
// any other path. The files of net/netfilter and net/*/neigh/default come from
// addNodeSysctlFiles.
func (fs *filesystem) sysNetXplatFiles(ctx context.Context, root *auth.Credentials, stack inet.Stack, path string) (map[string]kernfs.Inode, bool) {
	switch {
	case path == "net/bridge":
		return fs.sysBridgeNetfilterFiles(ctx, root, stack), true
	case path == "net/netfilter":
		return make(map[string]kernfs.Inode), true
	case isNeighDir(path):
		return make(map[string]kernfs.Inode), true
	}
	return nil, false
}
