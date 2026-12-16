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

package linux

// This file produces the file-kind axis of the off-task matrix. Socket kinds
// come from probing socket(2) over every address family, type, and candidate
// protocol, so a new provider appears without an edit here. Directory
// entries of /proc, /sys, /dev, and cgroup2 come from reading the mounted
// directories. The remaining kinds (anonymous files, connected sockets, and
// overlay files) form the manual list in offTaskStaticKinds.

import (
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/ttydev"
	"z.gfire.dev/gvx/pkg/sentry/devices/tundev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/dev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mqfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"

	// Register every socket family and netlink protocol that a gvx sandbox
	// registers, so that the socket probe finds them.
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
)

// withIOUringTestNetwork installs a netstack root network namespace with a
// loopback interface (127.0.0.1 and ::1).
func withIOUringTestNetwork(t *testing.T) ioUringBootOption {
	return func(o *ioUringBootOptions) {
		o.rootNetworkNamespace = func(userNS *auth.UserNamespace) *inet.Namespace {
			st, err := netstack.NewStackCreator(nil).CreateStack()
			if err != nil {
				t.Fatalf("CreateStack: %v", err)
			}
			s := st.(*netstack.Stack)
			return inet.NewRootNamespace(s, netstack.NewStackCreator(s), userNS)
		}
	}
}

// Mount points of the matrix filesystems.
const (
	mxTmp    = "/mx/tmp"
	mxCgroup = "/mx/cgroup"
	mxOvl    = "/mx/ovl"
	mxBPF    = "/mx/bpf"
	// mxOvlFiles is the number of lower files of the overlay mount. Each
	// cell of a batch opens its own file.
	mxOvlFiles = offTaskMaxChains
)

func mxPathOp(task *kernel.Task, path string) (*vfs.PathOperation, func()) {
	root := task.FSContext().RootDirectory()
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}, func() { root.DecRef(task) }
}

func mxMkdirAll(task *kernel.Task, path string) error {
	cur := ""
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		cur += "/" + part
		pop, done := mxPathOp(task, cur)
		err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755})
		done()
		if err != nil && !strings.Contains(err.Error(), "exists") {
			return fmt.Errorf("mkdir %s: %w", cur, err)
		}
	}
	return nil
}

func mxMount(task *kernel.Task, fstype, target string, opts *vfs.MountOptions) error {
	if err := mxMkdirAll(task, target); err != nil {
		return err
	}
	pop, done := mxPathOp(task, target)
	defer done()
	if opts == nil {
		opts = &vfs.MountOptions{}
	}
	if _, err := task.Kernel().VFS().MountAt(task, task.Credentials(), fstype, pop, fstype, opts); err != nil {
		return fmt.Errorf("mount %s at %s: %w", fstype, target, err)
	}
	return nil
}

// mxOpen opens path on the task and installs the file in its table.
func mxOpen(task *kernel.Task, path string, flags uint32, mode linux.FileMode) (int32, error) {
	pop, done := mxPathOp(task, path)
	defer done()
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: flags, Mode: mode})
	if err != nil {
		return -1, err
	}
	defer f.DecRef(task)
	return task.NewFDFrom(0, f, kernel.FDFlags{})
}

// mxOpenAny opens path with the widest access that the file grants: O_RDWR,
// then O_RDONLY, then O_WRONLY, then O_PATH.
func mxOpenAny(task *kernel.Task, path string, dir bool) (int32, error) {
	tries := []uint32{linux.O_RDWR, linux.O_RDONLY, linux.O_WRONLY, linux.O_PATH}
	if dir {
		tries = []uint32{linux.O_RDONLY | linux.O_DIRECTORY, linux.O_PATH}
	}
	var lastErr error
	for _, fl := range tries {
		fd, err := mxOpen(task, path, fl|linux.O_NONBLOCK|linux.O_NOCTTY, 0)
		if err == nil {
			return fd, nil
		}
		lastErr = err
	}
	return -1, lastErr
}

func mxWriteFile(task *kernel.Task, path string, data []byte) error {
	fd, err := mxOpen(task, path, linux.O_RDWR|linux.O_CREAT|linux.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	f := task.FDTable().Remove(task, fd)
	defer f.DecRef(task)
	_, err = f.Write(task, writeBytesIOSeq(string(data)), vfsWriteOpts())
	return err
}

// mxEntry is one directory entry.
type mxEntry struct {
	name string
	typ  uint8
}

func mxListDir(task *kernel.Task, path string) ([]mxEntry, error) {
	pop, done := mxPathOp(task, path)
	defer done()
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return nil, err
	}
	defer f.DecRef(task)
	var out []mxEntry
	err = f.IterDirents(task, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			out = append(out, mxEntry{name: d.Name, typ: d.Type})
		}
		return nil
	}))
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, err
}

// setupOffTaskFilesystems registers the filesystem types and devices that
// pkg/gvx registerKernelVFS registers, and mounts them. Keep it in step with
// registerKernelVFS; TestOffTaskMatrixCoversKernelVFS in pkg/gvx fails when a
// type or device is added there but not listed in offTaskMatrixFilesystems.
func setupOffTaskFilesystems(h *ioUringTaskHarness, task *kernel.Task) error {
	k := task.Kernel()
	vfsObj := k.VFS()
	allow := &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true}
	vfsObj.MustRegisterFilesystemType("overlay", overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType("proc", proc.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType("sysfs", sys.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType(sys.BPFName, sys.BPFFilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType("devtmpfs", dev.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType("devpts", &devpts.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType("cgroup2", cgroup2fs.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType(mqfs.Name, &mqfs.FilesystemType{}, allow)
	vfsObj.MustRegisterFilesystemType(fuse.Name, &fuse.FilesystemType{}, allow)
	registerOffTaskHostFilesystems(vfsObj)
	if err := memdev.Register(vfsObj); err != nil {
		return err
	}
	if err := memdev.RegisterKmsg(vfsObj); err != nil {
		return err
	}
	if err := ttydev.Register(vfsObj); err != nil {
		return err
	}
	if err := fuse.Register(vfsObj); err != nil {
		return err
	}
	if tundev.IsNetTunSupported(k.RootNetworkNamespace().Stack()) {
		if err := tundev.Register(vfsObj); err != nil {
			return err
		}
	}
	for _, m := range []struct{ fstype, target string }{
		{"proc", "/proc"},
		{"sysfs", "/sys"},
		{"devtmpfs", "/dev"},
		{"devpts", "/dev/pts"},
		{"tmpfs", mxTmp},
		{"cgroup2", mxCgroup},
		{sys.BPFName, mxBPF},
	} {
		if err := mxMount(task, m.fstype, m.target, nil); err != nil {
			return err
		}
	}
	// A child cgroup keeps controller writes away from the task's cgroup.
	if err := mxMkdirAll(task, mxCgroup+"/mx"); err != nil {
		return err
	}
	// Overlay: tmpfs lower and upper, one lower file and one lower
	// directory per cell.
	for _, d := range []string{"lower", "upper", "work", "m"} {
		if err := mxMkdirAll(task, mxOvl+"/"+d); err != nil {
			return err
		}
	}
	for i := 0; i < mxOvlFiles; i++ {
		if err := mxWriteFile(task, fmt.Sprintf("%s/lower/f%d", mxOvl, i), []byte("lower data\n")); err != nil {
			return err
		}
		if err := mxMkdirAll(task, fmt.Sprintf("%s/lower/d%d", mxOvl, i)); err != nil {
			return err
		}
		if err := mxWriteFile(task, fmt.Sprintf("%s/lower/d%d/x", mxOvl, i), []byte("x\n")); err != nil {
			return err
		}
	}
	if err := mxMount(task, "overlay", mxOvl+"/m", &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{
		Data: fmt.Sprintf("lowerdir=%s/lower,upperdir=%s/upper,workdir=%s/work", mxOvl, mxOvl, mxOvl),
	}}); err != nil {
		return err
	}
	return mountOffTaskHostFilesystems(h, task)
}

// offTaskRegistryFixture lists the filesystem types, devices, and socket
// providers that the matrix covers. TestOffTaskMatrixCoversKernelVFS in
// pkg/gvx reads the same file.
const offTaskRegistryFixture = "testdata/offtask_registry.txt"

// offTaskRegistry is the parsed content of offtask_registry.txt.
type offTaskRegistry struct {
	filesystems []string
	aliases     map[string]string
	devices     []string
	sockets     map[int][]string
	// inert lists socket providers that never create a socket in a gvx
	// kernel. The matrix does not build them.
	inert   map[int][]string
	netlink []int
}

// loadOffTaskRegistry parses the registry fixture at path.
func loadOffTaskRegistry(path string) (*offTaskRegistry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	reg := &offTaskRegistry{aliases: map[string]string{}, sockets: map[int][]string{}, inert: map[int][]string{}}
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, rest, _ := strings.Cut(line, " ")
		var a, b string
		var perr error
		switch kind {
		case "filesystem", "device":
			_, perr = fmt.Sscanf(rest, "%q", &a)
		case "netlink":
			_, perr = fmt.Sscanf(rest, "%q", &a)
		case "alias", "socket", "inert":
			_, perr = fmt.Sscanf(rest, "%q %q", &a, &b)
		default:
			perr = fmt.Errorf("unknown kind %q", kind)
		}
		if perr != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n+1, perr)
		}
		switch kind {
		case "filesystem":
			reg.filesystems = append(reg.filesystems, a)
		case "device":
			reg.devices = append(reg.devices, a)
		case "alias":
			reg.aliases[a] = b
		case "socket":
			family, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.sockets[family] = append(reg.sockets[family], b)
		case "inert":
			family, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.inert[family] = append(reg.inert[family], b)
		case "netlink":
			protocol, err := strconv.Atoi(a)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			reg.netlink = append(reg.netlink, protocol)
		}
	}
	slices.Sort(reg.filesystems)
	slices.Sort(reg.devices)
	slices.Sort(reg.netlink)
	for _, types := range reg.sockets {
		slices.Sort(types)
	}
	return reg, nil
}

// registeredFilesystems returns the sorted names of every filesystem type
// registered in vfsObj, including types that /proc/filesystems omits.
func registeredFilesystems(vfsObj *vfs.VirtualFilesystem) []string {
	var names []string
	for name := range vfsObj.FilesystemTypes() {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// registeredDevices returns the sorted device files of vfsObj.
func registeredDevices(vfsObj *vfs.VirtualFilesystem) ([]string, error) {
	var names []string
	err := vfsObj.ForEachDevice(func(pathname string, _ vfs.DeviceKind, _, _ uint32, _ uint16) error {
		names = append(names, pathname)
		return nil
	})
	slices.Sort(names)
	return names, err
}

// TestIOUringOffTaskMatrixRegistries verifies the registry fixture against
// the VFS and the socket providers of the matrix kernel.
func TestIOUringOffTaskMatrixRegistries(t *testing.T) {
	want, err := loadOffTaskRegistry(offTaskRegistryFixture)
	if err != nil {
		t.Fatal(err)
	}
	h := bootIOUringTestTask(t, "iouring-offtask-registries", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		if err := setupOffTaskFilesystems(h, task); err != nil {
			return err
		}
		vfsObj := task.Kernel().VFS()
		if got := registeredFilesystems(vfsObj); !slices.Equal(got, want.filesystems) {
			return fmt.Errorf("matrix filesystems = %q, %s lists %q", got, offTaskRegistryFixture, want.filesystems)
		}
		got, err := registeredDevices(vfsObj)
		if err != nil {
			return err
		}
		if !slices.Equal(got, want.devices) {
			return fmt.Errorf("matrix devices = %q, %s lists %q", got, offTaskRegistryFixture, want.devices)
		}
		providers := socket.ProviderTypes()
		for _, types := range providers {
			slices.Sort(types)
		}
		if !maps.EqualFunc(providers, want.sockets, slices.Equal) {
			return fmt.Errorf("matrix socket providers = %v, %s lists %v", providers, offTaskRegistryFixture, want.sockets)
		}
		if got := netlink.Protocols(); !slices.Equal(got, want.netlink) {
			return fmt.Errorf("matrix netlink protocols = %v, %s lists %v", got, offTaskRegistryFixture, want.netlink)
		}
		return nil
	})
}

// counter gives instances unique names within one environment.
func (e *offTaskEnv) next() int {
	e.uniq++
	return e.uniq
}

func (e *offTaskEnv) putString(task *kernel.Task, off uint64, s string) (hostarch.Addr, error) {
	addr := e.argPage + hostarch.Addr(off)
	_, err := task.CopyOutBytes(addr, append([]byte(s), 0))
	return addr, err
}

func sysFD(fn func(*kernel.Task, uintptr, arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error), task *kernel.Task, args ...uintptr) (int32, error) {
	var a arch.SyscallArguments
	for i, v := range args {
		a[i].Value = v
	}
	r, _, err := fn(task, 0, a)
	return int32(r), err
}

func inet4Addr(port uint16) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], linux.AF_INET)
	binary.BigEndian.PutUint16(b[2:], port)
	copy(b[4:], []byte{127, 0, 0, 1})
	return b
}

func inet6Addr(port uint16) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint16(b[0:], linux.AF_INET6)
	binary.BigEndian.PutUint16(b[2:], port)
	b[8+15] = 1
	return b
}

// familySockaddr returns a bindable address for family.
func familySockaddr(family, protocol int32) []byte {
	switch family {
	case linux.AF_INET:
		return inet4Addr(0)
	case linux.AF_INET6:
		return inet6Addr(0)
	case linux.AF_NETLINK:
		b := make([]byte, 12)
		binary.LittleEndian.PutUint16(b[0:], linux.AF_NETLINK)
		return b
	case linux.AF_PACKET:
		b := make([]byte, 20)
		binary.LittleEndian.PutUint16(b[0:], linux.AF_PACKET)
		binary.LittleEndian.PutUint16(b[2:], uint16(protocol))
		binary.LittleEndian.PutUint32(b[4:], 1) // Loopback interface index.
		return b
	}
	return nil
}

// Socket probe domain. Linux defines families below offTaskAFMax.
const offTaskAFMax = 46

var (
	offTaskSockTypes = []int32{
		int32(linux.SOCK_STREAM), int32(linux.SOCK_DGRAM), int32(linux.SOCK_RAW), int32(linux.SOCK_RDM),
		int32(linux.SOCK_SEQPACKET), int32(linux.SOCK_DCCP), int32(linux.SOCK_PACKET),
	}
	// offTaskCandidateProtocols are the protocols that the matrix probes for
	// every family and type. TestIOUringOffTaskMatrixSocketGuard proves that
	// they find every socket implementation that any protocol finds.
	offTaskCandidateProtocols = []int32{
		0, linux.IPPROTO_ICMP, linux.IPPROTO_TCP, linux.IPPROTO_UDP, linux.IPPROTO_ICMPV6, linux.IPPROTO_RAW,
		0x0300, // htons(ETH_P_ALL) for AF_PACKET.
	}
	// offTaskNetlinkProtocols covers every netlink protocol number (MAX_LINKS).
	offTaskNetlinkProtocols = 32
)

// offTaskSocketKey identifies a socket implementation.
type offTaskSocketKey struct {
	family, stype int32
	impl          string
	// protocol distinguishes protocols that share one implementation type:
	// netlink protocols, and the AF_INET and AF_INET6 transports (UDP and
	// ICMP datagram sockets are both *netstack.sock). It is the protocol
	// that Socket.Type reports, or the requested one for netlink. An
	// AF_PACKET protocol selects frames, not an implementation, so it is
	// not part of the key.
	protocol int32
}

// probeSocket creates (family, stype, protocol) and returns its key, or ok
// false when the kernel refuses the triple.
func probeSocket(task *kernel.Task, family, stype, protocol int32) (offTaskSocketKey, bool) {
	fd, err := sysFD(Socket, task, uintptr(family), uintptr(stype), uintptr(protocol))
	if err != nil {
		return offTaskSocketKey{}, false
	}
	f := task.FDTable().Remove(task, fd)
	defer f.DecRef(task)
	key := offTaskSocketKey{family: family, stype: stype, impl: fmt.Sprintf("%T", f.Impl())}
	if s, ok := f.Impl().(socket.Socket); ok && (family == linux.AF_INET || family == linux.AF_INET6) {
		_, _, p := s.Type()
		key.protocol = int32(p)
	}
	if family == linux.AF_NETLINK {
		key.protocol = protocol
		key.stype = int32(linux.SOCK_RAW) // SOCK_DGRAM and SOCK_RAW share one implementation.
	}
	return key, true
}

// probeSocketTriples returns one (family, type, protocol) per socket
// implementation found with the candidate protocols.
func probeSocketTriples(task *kernel.Task) ([][3]int32, map[offTaskSocketKey]bool) {
	seen := map[offTaskSocketKey]bool{}
	var triples [][3]int32
	for family := int32(0); family < offTaskAFMax; family++ {
		protocols := offTaskCandidateProtocols
		if family == linux.AF_NETLINK {
			protocols = nil
			for p := int32(0); p < int32(offTaskNetlinkProtocols); p++ {
				protocols = append(protocols, p)
			}
		}
		for _, stype := range offTaskSockTypes {
			for _, p := range protocols {
				key, ok := probeSocket(task, family, stype, p)
				if !ok || seen[key] {
					continue
				}
				seen[key] = true
				triples = append(triples, [3]int32{family, stype, p})
			}
		}
	}
	return triples, seen
}

func socketKind(triple [3]int32) offTaskKind {
	t := triple
	return offTaskKind{
		name: fmt.Sprintf("socket(%d,%d,%d)", t[0], t[1], t[2]),
		open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := sysFD(Socket, task, uintptr(t[0]), uintptr(t[1]), uintptr(t[2]))
			return matrixFile{fd: fd, sockaddr: familySockaddr(t[0], t[2]), socket: &t}, err
		},
	}
}

func (e *offTaskEnv) sockAddrArg(task *kernel.Task, off uint64, sa []byte) (hostarch.Addr, error) {
	addr := e.argPage + hostarch.Addr(off)
	_, err := task.CopyOutBytes(addr, sa)
	return addr, err
}

// tcpPair returns a connected client, the accepted server end, and the
// listener for family.
func (e *offTaskEnv) tcpPair(task *kernel.Task, family int32) (client, server, listener int32, err error) {
	sa := inet4Addr(0)
	if family == linux.AF_INET6 {
		sa = inet6Addr(0)
	}
	listener, err = sysFD(Socket, task, uintptr(family), uintptr(linux.SOCK_STREAM), 0)
	if err != nil {
		return
	}
	addr, err := e.sockAddrArg(task, 0, sa)
	if err != nil {
		return
	}
	if _, err = sysFD(Bind, task, uintptr(listener), uintptr(addr), uintptr(len(sa))); err != nil {
		return
	}
	if _, err = sysFD(Listen, task, uintptr(listener), 128); err != nil {
		return
	}
	lenAddr := e.argPage + 128
	if err = putUserU32(task, lenAddr, uint32(len(sa))); err != nil {
		return
	}
	if _, err = sysFD(GetSockName, task, uintptr(listener), uintptr(addr), uintptr(lenAddr)); err != nil {
		return
	}
	client, err = sysFD(Socket, task, uintptr(family), uintptr(linux.SOCK_STREAM), 0)
	if err != nil {
		return
	}
	if _, err = sysFD(Connect, task, uintptr(client), uintptr(addr), uintptr(len(sa))); err != nil {
		return
	}
	server, err = sysFD(Accept4, task, uintptr(listener), 0, 0, 0)
	return
}

func (e *offTaskEnv) udpConnected(task *kernel.Task, family int32) (int32, error) {
	sa := inet4Addr(9)
	if family == linux.AF_INET6 {
		sa = inet6Addr(9)
	}
	fd, err := sysFD(Socket, task, uintptr(family), uintptr(linux.SOCK_DGRAM), 0)
	if err != nil {
		return -1, err
	}
	addr, err := e.sockAddrArg(task, 0, sa)
	if err != nil {
		return -1, err
	}
	_, err = sysFD(Connect, task, uintptr(fd), uintptr(addr), uintptr(len(sa)))
	return fd, err
}

func (e *offTaskEnv) socketPair(task *kernel.Task, stype int32) (int32, int32, error) {
	if _, err := sysFD(SocketPair, task, linux.AF_UNIX, uintptr(stype), 0, uintptr(e.argPage)); err != nil {
		return -1, -1, err
	}
	var b [8]byte
	if _, err := task.CopyInBytes(e.argPage, b[:]); err != nil {
		return -1, -1, err
	}
	return int32(binary.LittleEndian.Uint32(b[0:])), int32(binary.LittleEndian.Uint32(b[4:])), nil
}

func fdOnly(fd int32, err error) (matrixFile, error) { return matrixFile{fd: fd}, err }

// offTaskStaticKinds is the manual part of the kind axis: files that no
// registry enumerates.
func offTaskStaticKinds() []offTaskKind {
	sockTriple := func(f int32, t linux.SockType, p int32) *[3]int32 { v := [3]int32{f, int32(t), p}; return &v }
	return []offTaskKind{
		{"tmpfs-regular", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/r%d", mxTmp, e.next())
			if err := mxWriteFile(task, p, []byte("regular data\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"tmpfs-dir", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/d%d", mxTmp, e.next())
			if err := mxMkdirAll(task, p); err != nil {
				return matrixFile{}, err
			}
			if err := mxWriteFile(task, p+"/x", []byte("x\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_DIRECTORY, 0)
			return matrixFile{fd: fd, relPath: "x", mutableChild: true, absPath: p}, err
		}},
		{"tmpfs-opath", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/o%d", mxTmp, e.next())
			if err := mxWriteFile(task, p, []byte("opath\n")); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_PATH, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"tmpfs-symlink-opath", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/l%d", mxTmp, e.next())
			pop, done := mxPathOp(task, p)
			err := task.Kernel().VFS().SymlinkAt(task, task.Credentials(), pop, "/proc/self/mem")
			done()
			if err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_PATH|linux.O_NOFOLLOW, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"fifo-rdwr", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/f%d", mxTmp, e.next())
			if err := makeTmpfsFIFO(task, p); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"fifo-rdonly-nonblock", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/f%d", mxTmp, e.next())
			if err := makeTmpfsFIFO(task, p); err != nil {
				return matrixFile{}, err
			}
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_NONBLOCK, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"pipe-read", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			r, _, err := makeFileOpsPipeFDs(task, e.argPage, 0)
			return matrixFile{fd: r}, err
		}},
		{"pipe-write", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, w, err := makeFileOpsPipeFDs(task, e.argPage, 0)
			return matrixFile{fd: w}, err
		}},
		{"eventfd", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(Eventfd2, task, 0, 0))
		}},
		{"eventfd-semaphore-ready", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(Eventfd2, task, 3, linux.EFD_SEMAPHORE))
		}},
		{"timerfd", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(TimerfdCreate, task, linux.CLOCK_MONOTONIC, 0))
		}},
		{"signalfd", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			mask := linux.SignalSetOf(linux.SIGUSR1)
			if err := putUserU64(task, e.argPage, uint64(mask)); err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(Signalfd4, task, ^uintptr(0), uintptr(e.argPage), 8, 0))
		}},
		{"epoll-empty", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(EpollCreate1, task, 0))
		}},
		{"epoll-ready", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			ep, err := sysFD(EpollCreate1, task, 0)
			if err != nil {
				return matrixFile{}, err
			}
			efd, err := sysFD(Eventfd2, task, 1, 0)
			if err != nil {
				return matrixFile{}, err
			}
			ev := make([]byte, 12)
			binary.LittleEndian.PutUint32(ev, linux.EPOLLIN)
			if _, err := task.CopyOutBytes(e.argPage, ev); err != nil {
				return matrixFile{}, err
			}
			_, err = sysFD(EpollCtl, task, uintptr(ep), linux.EPOLL_CTL_ADD, uintptr(efd), uintptr(e.argPage))
			return matrixFile{fd: ep}, err
		}},
		{"inotify", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(InotifyInit1, task, 0))
		}},
		{"pidfd", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			return fdOnly(sysFD(PIDFDOpen, task, uintptr(task.ThreadGroup().ID()), 0))
		}},
		{"memfd", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, 0, "matrix")
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(MemfdCreate, task, uintptr(name), 0))
		}},
		{"io_uring", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, _, _, _, err := setupRingForTask(task, e.argPage, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
			return matrixFile{fd: fd}, err
		}},
		{"mqueue", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, 0, fmt.Sprintf("mx%d", e.next()))
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(MqOpen, task, uintptr(name), linux.O_RDWR|linux.O_CREAT, 0o600, 0))
		}},
		{"fsopen", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, 0, "tmpfs")
			if err != nil {
				return matrixFile{}, err
			}
			return fdOnly(sysFD(FSOpen, task, uintptr(name), 0))
		}},
		{"open_tree-clone", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			name, err := e.putString(task, 0, mxTmp)
			if err != nil {
				return matrixFile{}, err
			}
			fd, err := sysFD(OpenTree, task, ^uintptr(99), uintptr(name), linux.OPEN_TREE_CLONE)
			return matrixFile{fd: fd, relPath: "."}, err
		}},
		{"unix-stream-pair", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, _, err := e.socketPair(task, int32(linux.SOCK_STREAM))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_STREAM, 0)}, err
		}},
		{"unix-dgram-pair", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, _, err := e.socketPair(task, int32(linux.SOCK_DGRAM))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_DGRAM, 0)}, err
		}},
		{"unix-seqpacket-pair", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			a, _, err := e.socketPair(task, int32(linux.SOCK_SEQPACKET))
			return matrixFile{fd: a, socket: sockTriple(linux.AF_UNIX, linux.SOCK_SEQPACKET, 0)}, err
		}},
		{"tcp4-connected", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			c, _, _, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: c, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM, 0)}, err
		}},
		{"tcp4-accepted", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, s, _, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: s, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM, 0)}, err
		}},
		{"tcp4-listener", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			_, _, l, err := e.tcpPair(task, linux.AF_INET)
			return matrixFile{fd: l, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_STREAM, 0)}, err
		}},
		{"tcp6-connected", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			c, _, _, err := e.tcpPair(task, linux.AF_INET6)
			return matrixFile{fd: c, sockaddr: inet6Addr(0), socket: sockTriple(linux.AF_INET6, linux.SOCK_STREAM, 0)}, err
		}},
		{"udp4-connected", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := e.udpConnected(task, linux.AF_INET)
			return matrixFile{fd: fd, sockaddr: inet4Addr(0), socket: sockTriple(linux.AF_INET, linux.SOCK_DGRAM, 0)}, err
		}},
		{"udp6-connected", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := e.udpConnected(task, linux.AF_INET6)
			return matrixFile{fd: fd, sockaddr: inet6Addr(0), socket: sockTriple(linux.AF_INET6, linux.SOCK_DGRAM, 0)}, err
		}},
		{"pty-master", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			fd, err := mxOpen(task, "/dev/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY, 0)
			return matrixFile{fd: fd, absPath: "/dev/pts/ptmx"}, err
		}},
		{"pty-replica", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			m, err := mxOpen(task, "/dev/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY, 0)
			if err != nil {
				return matrixFile{}, err
			}
			// Ask the master for its replica number.
			if _, _, err := Ioctl(task, 0, arch.SyscallArguments{
				{Value: uintptr(m)}, {Value: linux.TIOCGPTN}, {Value: uintptr(e.argPage)},
			}); err != nil {
				return matrixFile{}, fmt.Errorf("TIOCGPTN: %w", err)
			}
			var n [4]byte
			if _, err := task.CopyInBytes(e.argPage, n[:]); err != nil {
				return matrixFile{}, err
			}
			best := hostarch.ByteOrder.Uint32(n[:])
			p := fmt.Sprintf("/dev/pts/%d", best)
			fd, err := mxOpen(task, p, linux.O_RDWR|linux.O_NOCTTY, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"overlay-lower-file", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/m/f%d", mxOvl, e.overlaySlot())
			fd, err := mxOpen(task, p, linux.O_RDWR, 0)
			return matrixFile{fd: fd, absPath: p}, err
		}},
		{"overlay-lower-dir", func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
			p := fmt.Sprintf("%s/m/d%d", mxOvl, e.overlaySlot())
			fd, err := mxOpen(task, p, linux.O_RDONLY|linux.O_DIRECTORY, 0)
			return matrixFile{fd: fd, relPath: "x", mutableChild: true, absPath: p}, err
		}},
	}
}

// overlaySlot returns the next unused overlay lower file or directory. The
// mount holds mxOvlFiles of each, and one batch uses at most
// offTaskMaxChains instances.
func (e *offTaskEnv) overlaySlot() int {
	return e.slot("overlay")
}

// slot returns the next slot file or directory of the mount that name
// identifies. Each mount holds mxOvlFiles of each, and one batch uses at
// most offTaskMaxChains instances of a kind.
func (e *offTaskEnv) slot(name string) int {
	n := e.slots[name]
	e.slots[name] = (n + 1) % mxOvlFiles
	return n
}

// pathKind returns a kind that opens one existing path.
func pathKind(name, path string, dir bool, relPath string) offTaskKind {
	return offTaskKind{name: name, open: func(e *offTaskEnv, task *kernel.Task) (matrixFile, error) {
		fd, err := mxOpenAny(task, path, dir)
		return matrixFile{fd: fd, absPath: path, relPath: relPath}, err
	}}
}

// dirKinds returns one kind for dir itself and one for each entry below it,
// down to depth levels. Entries that cannot be opened are skipped.
func dirKinds(task *kernel.Task, prefix, dir string, depth int, skip func(string) bool) []offTaskKind {
	ents, err := mxListDir(task, dir)
	if err != nil {
		return nil
	}
	rel := "x"
	for _, pref := range []string{"mem", "environ", "0", "null"} {
		for _, ent := range ents {
			if ent.name == pref {
				rel = pref
			}
		}
	}
	if rel == "x" && len(ents) > 0 {
		rel = ents[0].name
	}
	kinds := []offTaskKind{pathKind(prefix, dir, true, rel)}
	for _, ent := range ents {
		p := dir + "/" + ent.name
		if skip != nil && skip(ent.name) {
			continue
		}
		name := prefix + "/" + ent.name
		if ent.typ == linux.DT_DIR {
			if depth > 1 {
				kinds = append(kinds, dirKinds(task, name, p, depth-1, nil)...)
			} else {
				kinds = append(kinds, pathKind(name, p, true, "x"))
			}
			continue
		}
		fd, err := mxOpenAny(task, p, false)
		if err != nil {
			continue
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
		kinds = append(kinds, pathKind(name, p, false, ""))
	}
	return kinds
}

// kinds builds the full kind axis on the task.
func (e *offTaskEnv) kinds(t *testing.T) []offTaskKind {
	t.Helper()
	var kinds []offTaskKind
	e.h.run(t, func(task *kernel.Task) error {
		defer e.cleanupFDs(task)
		kinds = append(kinds, offTaskStaticKinds()...)
		kinds = append(kinds, offTaskHostFilesystemKinds()...)
		triples, _ := probeSocketTriples(task)
		for _, tr := range triples {
			kinds = append(kinds, socketKind(tr))
		}
		pid := fmt.Sprintf("/proc/%d", task.ThreadGroup().ID())
		isPID := func(name string) bool {
			var n int
			_, err := fmt.Sscanf(name, "%d", &n)
			return err == nil
		}
		skipProcTop := func(name string) bool { return isPID(name) || name == "self" || name == "thread-self" }
		kinds = append(kinds, dirKinds(task, "proc", "/proc", 4, skipProcTop)...)
		kinds = append(kinds, dirKinds(task, "proc/pid", pid, 2, func(n string) bool { return n == "task" })...)
		kinds = append(kinds, pathKind("proc/pid/task/tid", fmt.Sprintf("%s/task/%d", pid, task.ThreadID()), true, "mem"))
		kinds = append(kinds, dirKinds(task, "sys", "/sys", 3, nil)...)
		kinds = append(kinds, dirKinds(task, "dev", "/dev", 2, nil)...)
		kinds = append(kinds, dirKinds(task, "cgroup2", mxCgroup+"/mx", 1, nil)...)
		kinds = append(kinds, dirKinds(task, "bpf", mxBPF, 1, nil)...)
		return nil
	})
	return kinds
}

func putUserU64(task *kernel.Task, addr hostarch.Addr, v uint64) error {
	var b [8]byte
	hostarch.ByteOrder.PutUint64(b[:], v)
	_, err := task.CopyOutBytes(addr, b[:])
	return err
}

// TestIOUringOffTaskMatrixSocketGuard fails when the socket registry gains an
// implementation that the matrix does not probe. It scans every protocol
// below 256 and its byte-swapped form (htons of small ETH_P_* values) for
// every family and type, and every family from offTaskAFMax to 255.
func TestIOUringOffTaskMatrixSocketGuard(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-offtask-socket-guard", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		_, covered := probeSocketTriples(task)
		var missing []string
		for family := int32(0); family < 256; family++ {
			for _, stype := range offTaskSockTypes {
				for p := int32(0); p < 256; p++ {
					protocols := []int32{p}
					if p != 0 {
						protocols = append(protocols, p<<8)
					}
					for _, protocol := range protocols {
						key, ok := probeSocket(task, family, stype, protocol)
						if !ok {
							continue
						}
						if family >= offTaskAFMax {
							missing = append(missing, fmt.Sprintf("socket(%d, %d, %d) succeeds at or above offTaskAFMax", family, stype, protocol))
							continue
						}
						if !covered[key] {
							missing = append(missing, fmt.Sprintf("socket(%d, %d, %d) gives %+v", family, stype, protocol, key))
							covered[key] = true
						}
					}
				}
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("the matrix misses socket implementations; add their protocols to offTaskCandidateProtocols:\n%s", strings.Join(missing, "\n"))
		}
		return nil
	})
}
