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
	"errors"
	"fmt"
	"math"
	"strconv"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The files of the IPv4 conf and neigh directories that this file lists hold
// one integer each. The guest tools write them: Calico and wg-quick write
// proxy_arp, src_valid_mark, proxy_delay, and others of this list. The stack
// stores the values with the defaults of Linux. The proxy_arp and
// drop_gratuitous_arp values change ARP handling, and the other values change
// nothing yet.

// confInt is an integer file with its default.
//
// +stateify savable
type confInt struct {
	name string
	def  int32
}

// ipv4ConfInts lists the files of conf/all, conf/default, and conf/<link> that
// the store holds, besides forwarding, route_localnet, and rp_filter.
var ipv4ConfInts = []confInt{
	{"accept_local", 0}, {"accept_redirects", 1}, {"accept_source_route", 0},
	{"arp_accept", 0}, {"arp_announce", 0}, {"arp_filter", 0}, {"arp_ignore", 0}, {"arp_notify", 0},
	{"bc_forwarding", 0}, {"bootp_relay", 0}, {"disable_policy", 0}, {"disable_xfrm", 0},
	{"drop_gratuitous_arp", 0}, {"drop_unicast_in_l2_multicast", 0}, {"force_igmp_version", 0},
	{"igmpv2_unsolicited_report_interval", 10000}, {"igmpv3_unsolicited_report_interval", 1000},
	{"ignore_routes_with_linkdown", 0}, {"log_martians", 0}, {"mc_forwarding", 0}, {"medium_id", 0},
	{"promote_secondaries", 0}, {"proxy_arp", 0}, {"proxy_arp_pvlan", 0}, {"secure_redirects", 1},
	{"send_redirects", 1}, {"shared_media", 1}, {"src_valid_mark", 0}, {"tag", 0},
}

// ipv4NeighInts lists the files of neigh/default and neigh/<link>.
var ipv4NeighInts = []confInt{
	{"anycast_delay", 100}, {"app_solicit", 0}, {"base_reachable_time", 30}, {"base_reachable_time_ms", 30000},
	{"delay_first_probe_time", 5}, {"gc_stale_time", 60}, {"locktime", 100}, {"mcast_resolicit", 0},
	{"mcast_solicit", 3}, {"proxy_delay", 80}, {"proxy_qlen", 64}, {"retrans_time", 100},
	{"retrans_time_ms", 1000}, {"ucast_solicit", 3}, {"unres_qlen", 101}, {"unres_qlen_bytes", 212992},
}

// ipv6ConfInts lists the Android-only files of net/ipv6/conf/<link> besides
// accept_ra. The stack stores their values only.
var ipv6ConfInts = []confInt{
	{"accept_ra_defrtr", 1},
	{"use_tempaddr", 0},
	{"disable_ipv6", 0},
}

// ipv6NeighInts lists the files of neigh/<link> for IPv6. Only an Android guest
// keeps them, and the stack stores the values only, because it has no timer that
// these files change.
var ipv6NeighInts = []confInt{
	{"base_reachable_time_ms", 30000}, {"retrans_time_ms", 1000},
}

// ipv4NeighDefaultOnly lists the files that only neigh/default has.
var ipv4NeighDefaultOnly = []confInt{
	{"gc_interval", 30}, {"gc_thresh1", 128}, {"gc_thresh2", 512}, {"gc_thresh3", 1024},
}

func init() {
	spec := func(id sysctlID, dir, sub string, c confInt) *sysctlSpec {
		return registerSysctlSpec(&sysctlSpec{
			id: id, scope: scopeNet, name: c.name, key: dir + "/" + sub + "/" + c.name,
			def: strconv.Itoa(int(c.def)), parse: intVecParser(1, math.MinInt32, math.MaxInt32, nil),
		})
	}
	for _, entry := range []struct {
		sub  string
		base sysctlID
	}{
		{"all", sysctlIPv4ConfAllBase},
		{"default", sysctlIPv4ConfDefaultBase},
	} {
		path := "net/" + netstack.ConfDirIPv4 + "/" + entry.sub
		for i, c := range ipv4ConfInts {
			nodeSysctlSpecs[path] = append(nodeSysctlSpecs[path], spec(entry.base+sysctlID(i), netstack.ConfDirIPv4, entry.sub, c))
		}
	}
	for i, c := range append(append([]confInt(nil), ipv4NeighInts...), ipv4NeighDefaultOnly...) {
		path := "net/" + netstack.NeighDirIPv4 + "/default"
		nodeSysctlSpecs[path] = append(nodeSysctlSpecs[path], spec(sysctlIPv4NeighDefaultBase+sysctlID(i), netstack.NeighDirIPv4, "default", c))
	}
}

// netLinkSysctlKind selects the per-link sysctl backed by netLinkSysctlFile.
//
// +stateify savable
type netLinkSysctlKind int

const (
	linkSysctlRouteLocalnet netLinkSysctlKind = iota
	linkSysctlRPFilter
	linkSysctlForwarding
	linkSysctlConfValue
)

// netLinkSysctlFile is a per-link /proc/sys/net/{ipv4,ipv6}/{conf,neigh}/<link>/<file>
// inode. It caches only the link name and sysctl descriptor; the opener's
// network namespace and NIC index are resolved in Open and bound to the opened
// file description.
//
// +stateify savable
type netLinkSysctlFile struct {
	netnsSysctlFile

	link string
	kind netLinkSysctlKind
	// dir, conf, minVal, and maxVal are used when kind == linkSysctlConfValue.
	dir    string
	conf   confInt
	minVal int32
	maxVal int32
}

var _ dynamicInode = (*netLinkSysctlFile)(nil)

func (fs *filesystem) newLinkSysctlInode(ctx context.Context, root *auth.Credentials, link string, kind netLinkSysctlKind) kernfs.Inode {
	return fs.newInode(ctx, root, 0644, &netLinkSysctlFile{
		link: link,
		kind: kind,
	})
}

func (fs *filesystem) newLinkConfValueInode(ctx context.Context, root *auth.Credentials, link, dir string, conf confInt, minVal, maxVal int32) kernfs.Inode {
	return fs.newInode(ctx, root, 0644, &netLinkSysctlFile{
		link:   link,
		kind:   linkSysctlConfValue,
		dir:    dir,
		conf:   conf,
		minVal: minVal,
		maxVal: maxVal,
	})
}

// Valid implements kernfs.Inode.Valid.
func (f *netLinkSysctlFile) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	return hasCallerLink(ctx, f.link)
}

// Open implements kernfs.Inode.Open.
func (f *netLinkSysctlFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	netns, _ := sysctlNamespaceRef(ctx)
	if netns == nil {
		return nil, linuxerr.ENOENT
	}
	nicID, ok := findNetnsLinkID(netns.Stack(), f.link)
	if !ok {
		netns.DecRef(ctx)
		return nil, linuxerr.ENOENT
	}
	fd := &netnsSysctlFD{netns: netns}
	data := &netLinkSysctlData{
		netns: netns,
		nicID: nicID,
		file:  f,
	}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, data, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		netns.DecRef(ctx)
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// netLinkSysctlData implements vfs.WritableDynamicBytesSource for an opened
// per-link sysctl file description. It holds the network namespace rather than
// a raw inet.Stack so checkpoint/restore reads and writes the restored stack.
//
// +stateify savable
type netLinkSysctlData struct {
	netns *inet.Namespace
	nicID int32
	file  *netLinkSysctlFile
}

var _ vfs.WritableDynamicBytesSource = (*netLinkSysctlData)(nil)

func translateLinkSysctlErr(err error) error {
	if errors.Is(err, linuxerr.ENODEV) {
		return linuxerr.ENOENT
	}
	return err
}

func (d *netLinkSysctlData) value() (vfs.WritableDynamicBytesSource, error) {
	stack := d.netns.Stack()
	if stack == nil {
		return nil, linuxerr.ENOENT
	}
	switch d.file.kind {
	case linkSysctlRouteLocalnet:
		return &routeLocalnetLinkData{stack: stack, id: d.nicID}, nil
	case linkSysctlRPFilter:
		return &linkRPFilter{stack: stack, id: d.nicID}, nil
	case linkSysctlForwarding:
		return &linkForwarding{stack: stack, id: d.nicID}, nil
	case linkSysctlConfValue:
		return &linkConfFile{
			stack:  stack,
			id:     d.nicID,
			dir:    d.file.dir,
			conf:   d.file.conf,
			minVal: d.file.minVal,
			maxVal: d.file.maxVal,
		}, nil
	default:
		panic(fmt.Sprintf("unknown link sysctl kind: %v", d.file.kind))
	}
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *netLinkSysctlData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	v, err := d.value()
	if err != nil {
		return err
	}
	return translateLinkSysctlErr(v.Generate(ctx, buf))
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (d *netLinkSysctlData) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	v, err := d.value()
	if err != nil {
		return 0, err
	}
	if err := d.file.checkPermissions(ctx, auth.CredentialsFromContext(ctx), d.netns, vfs.MayWrite); err != nil {
		return 0, linuxerr.EPERM
	}
	n, err := v.Write(ctx, fd, src, offset)
	if err != nil {
		return 0, translateLinkSysctlErr(err)
	}
	return n, nil
}

// linkConfStack is a network stack that keeps the conf and neigh values of its
// links. See netstack.Stack.LinkConfValue.
type linkConfStack interface {
	LinkConfValue(id int32, dir, name string, def int32) (int32, error)
	SetLinkConfValue(id int32, dir, name string, v int32) error
}

// linkConfFile is one integer file of conf/<link> or neigh/<link>.
type linkConfFile struct {
	stack inet.Stack
	// id is the index of the link. Immutable.
	id int32
	// dir is netstack.ConfDirIPv4, netstack.ConfDirIPv6, netstack.NeighDirIPv4,
	// or netstack.NeighDirIPv6. Immutable.
	dir string
	// conf holds the name and the default of the file. Immutable.
	conf confInt
	// minVal and maxVal bound accepted writes.
	minVal int32
	maxVal int32
}

var _ vfs.WritableDynamicBytesSource = (*linkConfFile)(nil)

func (f *linkConfFile) linkStack() (linkConfStack, error) {
	s, ok := f.stack.(linkConfStack)
	if !ok {
		return nil, linuxerr.EOPNOTSUPP
	}
	return s, nil
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *linkConfFile) Generate(_ context.Context, buf *bytes.Buffer) error {
	s, err := f.linkStack()
	if err != nil {
		return err
	}
	v, err := s.LinkConfValue(f.id, f.dir, f.conf.name, f.conf.def)
	if err != nil {
		return err
	}
	fmt.Fprintf(buf, "%d\n", v)
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *linkConfFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	s, err := f.linkStack()
	if err != nil {
		return 0, err
	}
	v := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, v)
	if err != nil || n == 0 {
		return 0, err
	}
	if v[0] < f.minVal || v[0] > f.maxVal {
		return 0, linuxerr.EINVAL
	}
	if err := s.SetLinkConfValue(f.id, f.dir, f.conf.name, v[0]); err != nil {
		return 0, err
	}
	return n, nil
}

// linkForwardingStack is a network stack with the IPv4 forwarding switch of each
// link. See netstack.Stack.SetLinkForwarding.
type linkForwardingStack interface {
	LinkForwarding(id int32) (bool, error)
	SetLinkForwarding(id int32, enable bool) error
}

// linkForwarding is conf/<link>/forwarding.
type linkForwarding struct {
	stack inet.Stack
	// id is the index of the link. Immutable.
	id int32
}

var _ vfs.WritableDynamicBytesSource = (*linkForwarding)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *linkForwarding) Generate(_ context.Context, buf *bytes.Buffer) error {
	s, ok := f.stack.(linkForwardingStack)
	if !ok {
		return linuxerr.EOPNOTSUPP
	}
	on, err := s.LinkForwarding(f.id)
	if err != nil {
		return err
	}
	fmt.Fprintf(buf, "%d\n", boolToInt32(on))
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *linkForwarding) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	s, ok := f.stack.(linkForwardingStack)
	if !ok {
		return 0, linuxerr.EOPNOTSUPP
	}
	v := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, v)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := s.SetLinkForwarding(f.id, v[0] != 0); err != nil {
		return 0, err
	}
	return n, nil
}

// addLinkConfValueFiles adds the integer files and the forwarding switch of
// conf/<link>.
func (fs *filesystem) addLinkConfValueFiles(ctx context.Context, root *auth.Credentials, link string, files map[string]kernfs.Inode) {
	files["forwarding"] = fs.newLinkSysctlInode(ctx, root, link, linkSysctlForwarding)
	for _, c := range ipv4ConfInts {
		files[c.name] = fs.newLinkConfValueInode(ctx, root, link, netstack.ConfDirIPv4, c, math.MinInt32, math.MaxInt32)
	}
}

// linkNeighFiles returns the files of neigh/<link>.
func (fs *filesystem) linkNeighFiles(ctx context.Context, root *auth.Credentials, link string) map[string]kernfs.Inode {
	files := make(map[string]kernfs.Inode, len(ipv4NeighInts))
	for _, c := range ipv4NeighInts {
		files[c.name] = fs.newLinkConfValueInode(ctx, root, link, netstack.NeighDirIPv4, c, math.MinInt32, math.MaxInt32)
	}
	return files
}

// linkIPv6NeighFiles returns the files of net/ipv6/neigh/<link>. Only an Android
// guest has these files, so another guest gets an empty directory.
func (fs *filesystem) linkIPv6NeighFiles(ctx context.Context, root *auth.Credentials, link string) map[string]kernfs.Inode {
	files := make(map[string]kernfs.Inode, len(ipv6NeighInts))
	if k := kernel.KernelFromContext(ctx); k == nil || !k.AndroidGuest() {
		return files
	}
	for _, c := range ipv6NeighInts {
		files[c.name] = fs.newLinkConfValueInode(ctx, root, link, netstack.NeighDirIPv6, c, math.MinInt32, math.MaxInt32)
	}
	return files
}
