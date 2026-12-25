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
	goContext "context"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"weak"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The sysctl files of the node agent (kubelet, containerd, runc, and k3s) store
// their values. A file belongs to one of three scopes. A node file has one
// value for the kernel. A network file has one value for each network
// namespace, and the namespace of the opener selects it. An IPC file has one
// value for each IPC namespace. A write checks the range of Linux and returns
// EINVAL for a value outside it. A few network files also set a knob of the
// network stack of the namespace.

// sysctlScope says which object owns the value of a sysctl file.
type sysctlScope int

const (
	scopeNode sysctlScope = iota
	scopeNet
	scopeIPC
)

// sysctlStore holds the text of sysctl values by key.
type sysctlStore interface {
	SysctlValue(key string) (string, bool)
	SetSysctlValue(key, value string)
}

// sysctlID identifies a stored sysctl entry in sysctlTable across save and
// restore without serializing parse or apply closures.
//
// +stateify savable
type sysctlID int

const (
	sysctlVMOvercommitMemory sysctlID = iota + 1
	sysctlVMPanicOnOOM
	sysctlKernelPanic
	sysctlKernelPanicOnOops
	sysctlKernelShmRmidForced
	sysctlKernelKeysRootMaxKeys
	sysctlKernelKeysRootMaxBytes
	sysctlIPv4UnprivilegedPortStart
	sysctlIPv4TCPSynCookies
	sysctlIPv4PingGroupRange
	sysctlIPv4LocalReservedPorts
	sysctlIPv4TCPKeepaliveTime
	sysctlIPv4TCPKeepaliveIntvl
	sysctlIPv4TCPKeepaliveProbes
	sysctlIPv4TCPFinTimeout
	sysctlIPv4NeighGCThresh1
	sysctlIPv4NeighGCThresh2
	sysctlIPv4NeighGCThresh3
	sysctlIPv6NeighGCThresh1
	sysctlIPv6NeighGCThresh2
	sysctlIPv6NeighGCThresh3
	sysctlKernelKptrRestrict
	sysctlVMMmapRndBits

	sysctlConntrackTimeoutBase   sysctlID = 100
	sysctlConntrackTCPMaxRetrans sysctlID = 150
	sysctlIPv4ConfAllBase        sysctlID = 300
	sysctlIPv4ConfDefaultBase    sysctlID = 400
	sysctlIPv4NeighDefaultBase   sysctlID = 500
)

var sysctlTable = make(map[sysctlID]*sysctlSpec)

func registerSysctlSpec(spec *sysctlSpec) *sysctlSpec {
	if spec.id <= 0 {
		panic(fmt.Sprintf("sysctl %q missing deterministic sysctlID", spec.key))
	}
	if prev, dup := sysctlTable[spec.id]; dup {
		panic(fmt.Sprintf("duplicate sysctlID %d for %q and %q", spec.id, prev.key, spec.key))
	}
	sysctlTable[spec.id] = spec
	return spec
}

// sysctlSpec describes one stored sysctl file.
type sysctlSpec struct {
	id    sysctlID
	scope sysctlScope
	// name is the name of the file in its directory.
	name string
	// key identifies the value in its store.
	key string
	// def is the value before the first write, without a newline.
	def string
	// parse validates the text of a write and returns the text to store. cur is
	// the stored text, which a vector sysctl updates in part.
	parse func(text, cur string) (string, error)
	// apply sets a knob of the network stack from the stored values. It runs
	// after the store changed. A failure restores the old value.
	apply func(stack inet.Stack, st sysctlStore) error
	// androidOnly marks a file that only an Android guest keeps. Other guests
	// do not have the file.
	androidOnly bool
}

// sysctlWriteMu serializes every write of a stored sysctl. A write reads the old
// text, validates the new text, and stores it. The writes are rare.
var sysctlWriteMu sync.Mutex

// valueStore is the sysctlStore of a scope that has no namespace object.
//
// +stateify savable
type valueStore struct {
	mu     sync.Mutex `state:"nosave"`
	values map[string]string
}

// afterLoad is invoked by stateify.
func (s *valueStore) afterLoad(ctx goContext.Context) {
	if ctx == nil {
		return
	}
	if k, ok := ctx.Value(kernel.CtxKernel).(*kernel.Kernel); ok && k != nil {
		attachNodeStore(k, s)
	}
}

// SysctlValue implements sysctlStore.SysctlValue.
func (s *valueStore) SysctlValue(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[key]
	return v, ok
}

// SetSysctlValue implements sysctlStore.SetSysctlValue.
func (s *valueStore) SetSysctlValue(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = make(map[string]string)
	}
	s.values[key] = value
}

// nodeStores maps a kernel to its node sysctl values. The map holds the kernels
// weakly, so a kernel that a test drops frees its values.
var nodeStores struct {
	mu     sync.Mutex
	stores map[weak.Pointer[kernel.Kernel]]*valueStore
}

// nodeStore returns the node sysctl values of the kernel.
func nodeStore(k *kernel.Kernel) *valueStore {
	key := weak.Make(k)
	nodeStores.mu.Lock()
	defer nodeStores.mu.Unlock()
	if s, ok := nodeStores.stores[key]; ok {
		return s
	}
	if nodeStores.stores == nil {
		nodeStores.stores = make(map[weak.Pointer[kernel.Kernel]]*valueStore)
	}
	s := new(valueStore)
	nodeStores.stores[key] = s
	runtime.AddCleanup(k, func(key weak.Pointer[kernel.Kernel]) {
		nodeStores.mu.Lock()
		defer nodeStores.mu.Unlock()
		delete(nodeStores.stores, key)
	}, key)
	return s
}

func attachNodeStore(k *kernel.Kernel, s *valueStore) {
	key := weak.Make(k)
	nodeStores.mu.Lock()
	defer nodeStores.mu.Unlock()
	if nodeStores.stores == nil {
		nodeStores.stores = make(map[weak.Pointer[kernel.Kernel]]*valueStore)
	}
	if _, exists := nodeStores.stores[key]; !exists {
		runtime.AddCleanup(k, func(key weak.Pointer[kernel.Kernel]) {
			nodeStores.mu.Lock()
			defer nodeStores.mu.Unlock()
			delete(nodeStores.stores, key)
		}, key)
	}
	nodeStores.stores[key] = s
}

// ipcStore adapts the IPC namespace to sysctlStore. The namespace has the
// single value kernel.shm_rmid_forced.
type ipcStore struct {
	ns *kernel.IPCNamespace
}

const shmRmidForcedKey = "shm_rmid_forced"

// SysctlValue implements sysctlStore.SysctlValue.
func (s ipcStore) SysctlValue(key string) (string, bool) {
	if key != shmRmidForcedKey {
		return "", false
	}
	return strconv.Itoa(int(s.ns.ShmRmidForced())), true
}

// SetSysctlValue implements sysctlStore.SetSysctlValue.
func (s ipcStore) SetSysctlValue(key, value string) {
	if key != shmRmidForcedKey {
		return
	}
	v, _ := strconv.Atoi(value)
	s.ns.SetShmRmidForced(int32(v))
}

// netnsBoundContext makes the FD's network namespace take precedence over the
// caller's. Its owner must hold a reference to netns for the context's lifetime.
type netnsBoundContext struct {
	context.Context
	netns *inet.Namespace
}

func (c *netnsBoundContext) Value(key any) any {
	if key == inet.CtxNamespace {
		if c.netns != nil {
			c.netns.IncRef()
		}
		return c.netns
	}
	return c.Context.Value(key)
}

// sysctlNamespaceRef returns a referenced network namespace. A bound context
// or a task that has lost its namespace must not fall back to the root.
func sysctlNamespaceRef(ctx context.Context) (ns *inet.Namespace, bound bool) {
	if ns, bound := inet.NamespaceFromContext(ctx); bound {
		return ns, true
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		return t.GetNetworkNamespace(), true
	}
	if k := kernel.KernelFromContext(ctx); k != nil {
		if ns := k.RootNetworkNamespace(); ns != nil {
			ns.IncRef()
			return ns, false
		}
	}
	return nil, false
}

// withSysctlStack holds the namespace reference until the stack operation
// completes, even if a task switches namespaces or exits in the meantime.
func withSysctlStack[S any](ctx context.Context, fallback inet.Stack, fn func(S) error) error {
	ns, bound := sysctlNamespaceRef(ctx)
	var stack inet.Stack
	switch {
	case ns != nil:
		defer ns.DecRef(ctx)
		stack = ns.Stack()
	case bound:
		return linuxerr.ENOENT
	default:
		stack = fallbackSysctlStack(ctx, fallback)
	}
	s, ok := stack.(S)
	if !ok {
		return linuxerr.ENOENT
	}
	return fn(s)
}

// fallbackSysctlStack is only for direct sources without a namespace in their
// context. An explicitly bound namespace never falls back.
func fallbackSysctlStack(ctx context.Context, fallback inet.Stack) inet.Stack {
	if fallback != nil {
		return fallback
	}
	return inet.StackFromContext(ctx)
}

// openInNamespace transfers the reference from namespace lookup to the FD.
func (f *netnsSysctlFile) openInNamespace(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions, source func(*inet.Namespace) vfs.DynamicBytesSource) (*vfs.FileDescription, error) {
	netns, _ := sysctlNamespaceRef(ctx)
	if netns == nil {
		return nil, linuxerr.ENOENT
	}
	if netns.Stack() == nil {
		netns.DecRef(ctx)
		return nil, linuxerr.ENOENT
	}
	fd := &netnsSysctlFD{netns: netns}
	if err := fd.InitWithImpl(fd, rp.Mount(), d, source(netns), f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		netns.DecRef(ctx)
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// xplatNetnsSysctlFile binds a gvx sysctl to the opener's network namespace.
// The embedded inode provides attributes and access checks; its sysctl
// selector is unused.
//
// +stateify savable
type xplatNetnsSysctlFile struct {
	netnsSysctlFile
	inner vfs.DynamicBytesSource
}

var _ dynamicInode = (*xplatNetnsSysctlFile)(nil)

func (fs *filesystem) newNetnsSysctlInode(ctx context.Context, root *auth.Credentials, perm linux.FileMode, inner vfs.DynamicBytesSource) kernfs.Inode {
	return fs.newInode(ctx, root, perm, &xplatNetnsSysctlFile{inner: inner})
}

// Open implements kernfs.Inode.Open.
func (f *xplatNetnsSysctlFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	return f.openInNamespace(ctx, rp, d, opts, func(netns *inet.Namespace) vfs.DynamicBytesSource {
		return &xplatNetnsSysctlData{netns: netns, file: f}
	})
}

// +stateify savable
type xplatNetnsSysctlData struct {
	netns *inet.Namespace
	file  *xplatNetnsSysctlFile
}

var _ vfs.WritableDynamicBytesSource = (*xplatNetnsSysctlData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *xplatNetnsSysctlData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	return d.file.inner.Generate(&netnsBoundContext{ctx, d.netns}, buf)
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (d *xplatNetnsSysctlData) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if err := d.file.checkPermissions(ctx, auth.CredentialsFromContext(ctx), d.netns, vfs.MayWrite); err != nil {
		return 0, linuxerr.EPERM
	}
	w, ok := d.file.inner.(vfs.WritableDynamicBytesSource)
	if !ok {
		return 0, linuxerr.EACCES
	}
	return w.Write(&netnsBoundContext{ctx, d.netns}, fd, src, offset)
}

// withStore runs f with the store that holds the value of the spec for the
// caller. The network stack is nil for the other scopes. The store of a network
// sysctl is the network stack of the network namespace of the caller.
func (s *sysctlSpec) withStore(ctx context.Context, nodeValues *valueStore, f func(st sysctlStore, stack inet.Stack) error) error {
	switch s.scope {
	case scopeNet:
		return withSysctlStack(ctx, nil, func(stack inet.Stack) error {
			st, ok := stack.(sysctlStore)
			if !ok {
				return linuxerr.ENOENT
			}
			return f(st, stack)
		})
	case scopeIPC:
		ns := kernel.IPCNamespaceFromContext(ctx)
		if ns == nil {
			return linuxerr.ENOENT
		}
		defer ns.DecRef(ctx)
		return f(ipcStore{ns}, nil)
	default:
		if k := kernel.KernelFromContext(ctx); k != nil {
			if nodeValues != nil {
				return f(nodeValues, nil)
			}
			return f(nodeStore(k), nil)
		}
		if nodeValues != nil {
			return f(nodeValues, nil)
		}
		return linuxerr.ENOENT
	}
}

// sysctlFile implements vfs.WritableDynamicBytesSource for a stored sysctl.
//
// +stateify savable
type sysctlFile struct {
	kernfs.DynamicBytesFile

	id         sysctlID
	nodeValues *valueStore
}

var _ vfs.WritableDynamicBytesSource = (*sysctlFile)(nil)

func (f *sysctlFile) spec() *sysctlSpec {
	return sysctlTable[f.id]
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *sysctlFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	spec := f.spec()
	if spec == nil {
		return linuxerr.ENOENT
	}
	return spec.withStore(ctx, f.nodeValues, func(st sysctlStore, _ inet.Stack) error {
		v, ok := st.SysctlValue(spec.key)
		if !ok {
			v = spec.def
		}
		buf.WriteString(v)
		buf.WriteByte('\n')
		return nil
	})
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *sysctlFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	spec := f.spec()
	if spec == nil {
		return 0, linuxerr.ENOENT
	}
	text, n, err := readSysctlText(ctx, src)
	if err != nil || n == 0 {
		return 0, err
	}
	sysctlWriteMu.Lock()
	defer sysctlWriteMu.Unlock()
	err = spec.withStore(ctx, f.nodeValues, func(st sysctlStore, stack inet.Stack) error {
		old, had := st.SysctlValue(spec.key)
		cur := old
		if !had {
			cur = spec.def
		}
		val, err := spec.parse(text, cur)
		if err != nil {
			return err
		}
		st.SetSysctlValue(spec.key, val)
		if spec.apply == nil || stack == nil {
			return nil
		}
		if err := spec.apply(stack, st); err != nil {
			st.SetSysctlValue(spec.key, cur)
			return err
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// readSysctlText reads the text of a write. Like the other sysctl files, it
// reads at most one page.
func readSysctlText(ctx context.Context, src usermem.IOSequence) (string, int64, error) {
	if src.NumBytes() == 0 {
		return "", 0, nil
	}
	src = src.TakeFirst(int(hostarch.PageSize) - 1)
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return "", 0, err
	}
	return string(buf), int64(len(buf)), nil
}

// intVecParser returns the parse function of a sysctl with count integers that
// each lie in [lo, hi]. A write may set the first integers only. Whitespace
// alone changes nothing. fix adjusts the vector after a write, or is nil.
func intVecParser(count int, lo, hi int64, fix func([]int64)) func(text, cur string) (string, error) {
	return func(text, cur string) (string, error) {
		fields := strings.Fields(text)
		if len(fields) > count {
			return "", linuxerr.EINVAL
		}
		vals := make([]int64, count)
		for i, f := range strings.Fields(cur) {
			vals[i], _ = strconv.ParseInt(f, 10, 64)
		}
		for i, f := range fields {
			v, err := strconv.ParseInt(f, 10, 64)
			if err != nil || v < lo || v > hi {
				return "", linuxerr.EINVAL
			}
			vals[i] = v
		}
		if fix != nil {
			fix(vals)
		}
		parts := make([]string, count)
		for i, v := range vals {
			parts[i] = strconv.FormatInt(v, 10)
		}
		return strings.Join(parts, "\t"), nil
	}
}

// parseReservedPorts validates and canonicalizes the text of
// ip_local_reserved_ports: ports and ranges "a-b" separated by commas. The
// result lists the sorted ranges, as Linux prints them.
func parseReservedPorts(text, _ string) (string, error) {
	var reserved [math.MaxUint16 + 1]bool
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	for _, part := range parts {
		loText, hiText, isRange := strings.Cut(part, "-")
		lo, err := strconv.ParseUint(loText, 10, 16)
		if err != nil {
			return "", linuxerr.EINVAL
		}
		hi := lo
		if isRange {
			if hi, err = strconv.ParseUint(hiText, 10, 16); err != nil || hi < lo {
				return "", linuxerr.EINVAL
			}
		}
		for p := lo; p <= hi; p++ {
			reserved[p] = true
		}
	}
	var out []string
	for p := 0; p < len(reserved); p++ {
		if !reserved[p] {
			continue
		}
		end := p
		for end+1 < len(reserved) && reserved[end+1] {
			end++
		}
		if end == p {
			out = append(out, strconv.Itoa(p))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", p, end))
		}
		p = end
	}
	return strings.Join(out, ","), nil
}

// fixPingGroupRange gives an empty range the form "1 0" that Linux stores.
func fixPingGroupRange(vals []int64) {
	if vals[1] < vals[0] {
		vals[0], vals[1] = 1, 0
	}
}

// Limits of Linux for the sysctls below. A time in seconds must fit in jiffies
// at 250 ticks per second.
const (
	maxSysctlSeconds = math.MaxInt32 / 250
	// maxGroupID is the largest group ID of ping_group_range (gid_t is 32 bits,
	// and Linux keeps 4294967295 for "no group").
	maxGroupID = math.MaxUint32 - 1
)

// nodeSysctlSpecs lists the stored sysctl files by the directory of
// /proc/sys that holds them.
var nodeSysctlSpecs = map[string][]*sysctlSpec{
	"vm": {
		registerSysctlSpec(&sysctlSpec{id: sysctlVMOvercommitMemory, scope: scopeNode, name: "overcommit_memory", key: "vm/overcommit_memory", def: "0", parse: intVecParser(1, 0, 2, nil)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlVMPanicOnOOM, scope: scopeNode, name: "panic_on_oom", key: "vm/panic_on_oom", def: "0", parse: intVecParser(1, 0, 2, nil)}),
		// The value of mmap_rnd_bits is stored only, and only an Android guest keeps it.
		registerSysctlSpec(&sysctlSpec{id: sysctlVMMmapRndBits, scope: scopeNode, name: "mmap_rnd_bits", key: "vm/mmap_rnd_bits", def: "28", parse: intVecParser(1, 28, 32, nil), androidOnly: true}),
	},
	"kernel": {
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelPanic, scope: scopeNode, name: "panic", key: "kernel/panic", def: "0", parse: intVecParser(1, math.MinInt32, math.MaxInt32, nil)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelPanicOnOops, scope: scopeNode, name: "panic_on_oops", key: "kernel/panic_on_oops", def: "0", parse: intVecParser(1, math.MinInt32, math.MaxInt32, nil)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelShmRmidForced, scope: scopeIPC, name: "shm_rmid_forced", key: shmRmidForcedKey, def: "0", parse: intVecParser(1, 0, 1, nil)}),
		// The Sentry prints no kernel pointer. The value is stored only, and only an
		// Android guest keeps it.
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelKptrRestrict, scope: scopeNode, name: "kptr_restrict", key: "kernel/kptr_restrict", def: "0", parse: intVecParser(1, 0, 2, nil), androidOnly: true}),
	},
	"kernel/keys": {
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelKeysRootMaxKeys, scope: scopeNode, name: "root_maxkeys", key: "kernel/keys/root_maxkeys", def: "1000000", parse: intVecParser(1, 1, math.MaxInt32, nil)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlKernelKeysRootMaxBytes, scope: scopeNode, name: "root_maxbytes", key: "kernel/keys/root_maxbytes", def: "25000000", parse: intVecParser(1, 1, math.MaxInt32, nil)}),
	},
	"net/ipv4": {
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4UnprivilegedPortStart, scope: scopeNet, name: "ip_unprivileged_port_start", key: netstack.UnprivilegedPortStartKey, def: strconv.Itoa(netstack.DefaultUnprivilegedPortStart), parse: intVecParser(1, 0, math.MaxUint16, nil)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4TCPSynCookies, scope: scopeNet, name: "tcp_syncookies", key: "ipv4/tcp_syncookies", def: "1", parse: intVecParser(1, 0, 2, nil), apply: applySynCookies}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4PingGroupRange, scope: scopeNet, name: "ping_group_range", key: "ipv4/ping_group_range", def: "1\t0", parse: intVecParser(2, 0, maxGroupID, fixPingGroupRange)}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4LocalReservedPorts, scope: scopeNet, name: "ip_local_reserved_ports", key: "ipv4/ip_local_reserved_ports", def: "", parse: parseReservedPorts}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4TCPKeepaliveTime, scope: scopeNet, name: "tcp_keepalive_time", key: keepaliveTimeKey, def: "7200", parse: intVecParser(1, 0, maxSysctlSeconds, nil), apply: applyKeepalive}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4TCPKeepaliveIntvl, scope: scopeNet, name: "tcp_keepalive_intvl", key: keepaliveIntvlKey, def: "75", parse: intVecParser(1, 0, maxSysctlSeconds, nil), apply: applyKeepalive}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4TCPKeepaliveProbes, scope: scopeNet, name: "tcp_keepalive_probes", key: keepaliveProbesKey, def: "9", parse: intVecParser(1, 1, math.MaxInt32, nil), apply: applyKeepalive}),
		registerSysctlSpec(&sysctlSpec{id: sysctlIPv4TCPFinTimeout, scope: scopeNet, name: "tcp_fin_timeout", key: "ipv4/tcp_fin_timeout", def: "60", parse: intVecParser(1, 0, maxSysctlSeconds, nil), apply: applyFinTimeout}),
	},
	"net/netfilter": conntrackNetfilterSysctls,
}

const (
	keepaliveTimeKey   = "ipv4/tcp_keepalive_time"
	keepaliveIntvlKey  = "ipv4/tcp_keepalive_intvl"
	keepaliveProbesKey = "ipv4/tcp_keepalive_probes"
)

// storedInt returns the integer that the store holds for key, or def.
func storedInt(st sysctlStore, key string, def int) int {
	if text, ok := st.SysctlValue(key); ok {
		if v, err := strconv.Atoi(text); err == nil {
			return v
		}
	}
	return def
}

// applySynCookies sets the SYN cookie mode of the stack. The value 2 sends a
// cookie for every SYN. The stack sends cookies only when the accept queue is
// full for the values 0 and 1, so 0 does not turn cookies off.
func applySynCookies(stack inet.Stack, st sysctlStore) error {
	s, ok := stack.(interface{ SetTCPAlwaysUseSynCookies(bool) error })
	if !ok {
		return nil
	}
	return s.SetTCPAlwaysUseSynCookies(storedInt(st, "ipv4/tcp_syncookies", 1) == 2)
}

// stackSeconds converts a stored time in seconds to a duration that the stack
// accepts. Linux takes 0 and larger values, and the stack needs at least one
// second, so a smaller value counts as one second.
func stackSeconds(seconds int) time.Duration {
	return time.Duration(max(seconds, 1)) * time.Second
}

// maxStackKeepaliveProbes is the largest probe count that the stack gets. A
// larger stored value stays in the file and counts as this value.
const maxStackKeepaliveProbes = 127

// applyKeepalive sets the keepalive parameters that new TCP sockets start with.
// The stored values keep the range of Linux, and the stack gets them within
// the range that it accepts.
func applyKeepalive(stack inet.Stack, st sysctlStore) error {
	s, ok := stack.(interface {
		SetTCPKeepaliveDefaults(idle, interval time.Duration, probes int) error
	})
	if !ok {
		return nil
	}
	return s.SetTCPKeepaliveDefaults(
		stackSeconds(storedInt(st, keepaliveTimeKey, 7200)),
		stackSeconds(storedInt(st, keepaliveIntvlKey, 75)),
		min(max(storedInt(st, keepaliveProbesKey, 9), 1), maxStackKeepaliveProbes))
}

// applyFinTimeout sets the FIN-WAIT-2 timeout of the stack.
func applyFinTimeout(stack inet.Stack, st sysctlStore) error {
	s, ok := stack.(interface{ SetTCPFinTimeout(time.Duration) error })
	if !ok {
		return nil
	}
	return s.SetTCPFinTimeout(stackSeconds(storedInt(st, "ipv4/tcp_fin_timeout", 60)))
}

// addNodeSysctlFiles adds the stored sysctl files of the /proc/sys directory at
// path to files. conf/all/forwarding shares its value with ip_forward, and
// conf/default/forwarding has a value of its own.
func (fs *filesystem) addNodeSysctlFiles(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, stack inet.Stack, path string, files map[string]kernfs.Inode) {
	for _, spec := range nodeSysctlSpecs[path] {
		if spec.androidOnly && !k.AndroidGuest() {
			continue
		}
		f := &sysctlFile{id: spec.id}
		switch spec.scope {
		case scopeNet:
			files[spec.name] = fs.newNetnsSysctlInode(ctx, root, 0644, f)
			continue
		case scopeNode:
			if k != nil {
				f.nodeValues = nodeStore(k)
			}
		}
		files[spec.name] = fs.newInode(ctx, root, 0644, f)
	}
	fs.addConntrackFiles(ctx, root, stack, path, files)
	switch path {
	case "kernel":
		for name, inode := range fs.kmsgSysctlFiles(ctx, root) {
			files[name] = inode
		}
	case "net/ipv4":
		files["ip_forward"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsForwarding{protocol: ipv4.ProtocolNumber})
	case "net/ipv4/conf/all":
		files["forwarding"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsForwarding{protocol: ipv4.ProtocolNumber})
		files["rp_filter"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsRPFilter{})
	case "net/ipv4/conf/default":
		files["forwarding"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsForwarding{protocol: ipv4.ProtocolNumber, isDefault: true})
		files["rp_filter"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsRPFilter{isDefault: true})
	case "net/ipv6/conf/all":
		files["forwarding"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsForwarding{protocol: ipv6.ProtocolNumber})
	case "net/ipv6/conf/default":
		files["forwarding"] = fs.newNetnsSysctlInode(ctx, root, 0644, &nsForwarding{protocol: ipv6.ProtocolNumber, isDefault: true})
	}
}

// forwardingStack is a network stack that keeps the forwarding switches of its
// network namespace. See netstack.Stack.SetForwardingSwitch.
type forwardingStack interface {
	ForwardingSwitch(protocol tcpip.NetworkProtocolNumber, isDefault bool) bool
	SetForwardingSwitch(protocol tcpip.NetworkProtocolNumber, isDefault, enable bool) error
}

// nsForwarding implements vfs.WritableDynamicBytesSource for ip_forward and the
// forwarding files of the conf directories. It does what ipForwarding does, but
// the values belong to the network namespace of the opener. ip_forward and
// conf/all/forwarding are one switch. A write to it sets conf/default/forwarding
// and every link, as on Linux. A write to conf/default/forwarding changes only
// the links that the guest creates later.
//
// +stateify savable
type nsForwarding struct {
	// stack is the fallback for direct calls without a namespace.
	stack    inet.Stack
	protocol tcpip.NetworkProtocolNumber
	// isDefault selects conf/default/forwarding.
	isDefault bool
}

var _ vfs.WritableDynamicBytesSource = (*nsForwarding)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *nsForwarding) Generate(ctx context.Context, buf *bytes.Buffer) error {
	return withSysctlStack(ctx, f.stack, func(s forwardingStack) error {
		// Unlike Linux, this reports a boolean: a write of "2" reads as "1".
		fmt.Fprintf(buf, "%d\n", boolToInt32(s.ForwardingSwitch(f.protocol, f.isDefault)))
		return nil
	})
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *nsForwarding) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := withSysctlStack(ctx, f.stack, func(s forwardingStack) error {
		sysctlWriteMu.Lock()
		defer sysctlWriteMu.Unlock()
		return s.SetForwardingSwitch(f.protocol, f.isDefault, buf[0] != 0)
	}); err != nil {
		return 0, err
	}
	return n, nil
}
