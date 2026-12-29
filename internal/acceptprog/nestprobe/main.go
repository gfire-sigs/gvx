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

//go:build linux

// Command nestprobe checks what a container runtime and a nested runsc need from
// their kernel: nftables rules through a raw netlink socket and their effect on
// TCP connections, session keyrings, attributes of an open cgroup directory,
// replacing a device filter, packet sockets, and an overlay from fsconfig.
// Each check prints "PASS name" or "FAIL name: reason". The probe runs as root. The caller creates the network
// namespaces "client" (10.77.0.2) and "gateway" (10.77.0.1), joined by a veth
// pair, with a default route from client to gateway.
//
// The probe opens the netlink socket in gateway and sends the rules after it
// returned to its first namespace, as github.com/google/nftables does.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	proxyPort    = 15001
	batchBegin   = 0x10
	batchEnd     = 0x11
	nftSubsystem = 10 << 8
	newTable     = nftSubsystem | 0
	newChain     = nftSubsystem | 3
	newRule      = nftSubsystem | 6
	nested       = 0x8000
)

func attr(kind uint16, data []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(data)))
	b = append(binary.NativeEndian.AppendUint16(b, kind), data...)
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

func nest(kind uint16, parts ...[]byte) []byte {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return attr(kind|nested, all)
}

func str(kind uint16, s string) []byte { return attr(kind, append([]byte(s), 0)) }

func be32(kind uint16, v uint32) []byte { return attr(kind, binary.BigEndian.AppendUint32(nil, v)) }

// expr is one list element with an expression name and its attributes.
func expr(name string, attrs ...[]byte) []byte { return nest(1, str(1, name), nest(2, attrs...)) }

func message(kind, flags uint16, seq uint32, family uint8, resource uint16, attrs ...[]byte) []byte {
	body := binary.BigEndian.AppendUint16([]byte{family, 0}, resource)
	for _, a := range attrs {
		body = append(body, a...)
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	b = binary.NativeEndian.AppendUint16(b, flags|unix.NLM_F_REQUEST)
	b = binary.NativeEndian.AppendUint32(b, seq)
	return append(append(b, 0, 0, 0, 0), body...)
}

// rules returns a batch and the number of its messages that ask for an answer.
func rules() ([]byte, int) {
	const ack = unix.NLM_F_ACK | unix.NLM_F_CREATE
	chain := func(seq uint32, name, kind string, priority int32) []byte {
		return message(newChain, ack, seq, unix.AF_INET, 0, str(1, "probe"), str(3, name),
			nest(4, be32(1, unix.NF_INET_PRE_ROUTING), be32(2, uint32(priority))), str(7, kind))
	}
	equal := func(value ...byte) []byte { return expr("cmp", be32(1, 1), be32(2, 0), nest(3, attr(1, value))) }
	batch := message(batchBegin, 0, 0, unix.AF_UNSPEC, 10)
	for _, m := range [][]byte{
		message(newTable, ack, 1, unix.AF_INET, 0, str(1, "probe")),
		chain(2, "refuse", "filter", -300),
		chain(3, "redirect", "nat", -100),
		// ip daddr 10.99.0.1 reject with icmp type admin-prohibited
		message(newRule, ack|unix.NLM_F_APPEND, 4, unix.AF_INET, 0, str(1, "probe"), str(2, "refuse"), nest(4,
			expr("payload", be32(1, 1), be32(2, 1), be32(3, 16), be32(4, 4)), equal(10, 99, 0, 1),
			expr("reject", be32(1, 0), attr(2, []byte{13})))),
		// meta l4proto tcp redirect to :15001
		message(newRule, ack|unix.NLM_F_APPEND, 5, unix.AF_INET, 0, str(1, "probe"), str(2, "redirect"), nest(4,
			expr("meta", be32(2, 16), be32(1, 1)), equal(unix.IPPROTO_TCP),
			expr("immediate", be32(1, 1), nest(2, attr(1, binary.BigEndian.AppendUint16(nil, proxyPort)))),
			expr("redir", be32(1, 1)))),
	} {
		batch = append(batch, m...)
	}
	return append(batch, message(batchEnd, 0, 6, unix.AF_UNSPEC, 10)...), 5
}

// in calls f on a thread in the network namespace name, and returns that
// thread to its former namespace.
func in(name string, f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(own)
	other, err := unix.Open("/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(other)
	if err := unix.Setns(other, unix.CLONE_NEWNET); err != nil {
		return err
	}
	return errors.Join(f(), unix.Setns(own, unix.CLONE_NEWNET))
}

// install sends the rules and requires one datagram for each answer.
func install() error {
	var fd int
	if err := in("gateway", func() (err error) {
		fd, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
		return err
	}); err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		return err
	}
	batch, answers := rules()
	if err := unix.Sendto(fd, batch, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	for i := range answers {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("answer %d of %d: %w", i+1, answers, err)
		}
		if n < 20 || binary.NativeEndian.Uint16(buf[4:]) != unix.NLMSG_ERROR {
			return fmt.Errorf("answer %d has %d bytes and is no acknowledgement", i+1, n)
		}
		if code := int32(binary.NativeEndian.Uint32(buf[16:])); code != 0 {
			return fmt.Errorf("answer %d: %w", i+1, unix.Errno(-code))
		}
	}
	return nil
}

// originalDst returns the destination that the client of c asked for.
func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var addr unix.RawSockaddrInet4
	size := uint32(unsafe.Sizeof(addr))
	var errno unix.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_IP, unix.SO_ORIGINAL_DST,
			uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)), 0)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if errno != 0 {
		return netip.AddrPort{}, errno
	}
	port := (*[2]byte)(unsafe.Pointer(&addr.Port))
	return netip.AddrPortFrom(netip.AddrFrom4(addr.Addr), binary.BigEndian.Uint16(port[:])), nil
}

// serve answers every connection with its original destination.
func serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		dst, err := originalDst(c.(*net.TCPConn))
		if err != nil {
			fmt.Fprint(c, "SO_ORIGINAL_DST: ", err)
		} else {
			fmt.Fprint(c, dst)
		}
		c.Close()
	}
}

// dial connects from the client namespace and returns what the server sends.
func dial(address string) (reply string, err error) {
	err = in("client", func() error {
		c, err := net.DialTimeout("tcp4", address, 5*time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		reply = string(b)
		return err
	})
	return reply, err
}

func redirect() error {
	var l net.Listener
	if err := in("gateway", func() (err error) {
		l, err = net.Listen("tcp", fmt.Sprintf(":%d", proxyPort))
		return err
	}); err != nil {
		return err
	}
	defer l.Close()
	go serve(l)
	for _, want := range []string{"203.0.113.5:443", "198.51.100.7:80"} {
		if got, err := dial(want); err != nil || got != want {
			return fmt.Errorf("connection to %s reached %q, %v", want, got, err)
		}
	}
	return nil
}

func reject() error {
	start := time.Now()
	_, err := dial("10.99.0.1:443")
	if !errors.Is(err, unix.EHOSTUNREACH) || time.Since(start) > 2*time.Second {
		return fmt.Errorf("got %v after %v, want EHOSTUNREACH at once", err, time.Since(start))
	}
	return nil
}

// keyrings joins more session keyrings than one user namespace may hold, as
// a container runtime does for its containers.
func keyrings() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i := range 450 {
		if _, err := unix.KeyctlJoinSessionKeyring(fmt.Sprint("container-", i)); err != nil {
			return fmt.Errorf("keyring %d: %w", i, err)
		}
	}
	return nil
}

// attributes stores an attribute through an open cgroup directory, as runsc
// does.
func attributes() error {
	const dir, name = "/sys/fs/cgroup/probe", "trusted.probe"
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	defer os.Remove(dir)
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	fd, buf := int(f.Fd()), make([]byte, 16)
	if _, err := unix.Fgetxattr(fd, name, buf); err != unix.ENODATA {
		return fmt.Errorf("absent attribute: %v", err)
	}
	if err := unix.Fsetxattr(fd, name, []byte("value"), 0); err != nil {
		return err
	}
	if n, err := unix.Getxattr(dir, name, buf); err != nil || string(buf[:max(n, 0)]) != "value" {
		return fmt.Errorf("got %q, %v", buf[:max(n, 0)], err)
	}
	return unix.Fremovexattr(fd, name)
}

func bpf(cmd int, attr []uint64, size uintptr) (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(unsafe.Pointer(&attr[0])), size)
	if errno != 0 {
		return -1, errno
	}
	return int(r), nil
}

// words packs two 32-bit fields of an attribute.
func words(low, high int) uint64 { return uint64(uint32(low)) | uint64(high)<<32 }

// loadFilter loads a device filter that allows all.
func loadFilter() (int, error) {
	code := []uint64{0x1_0000_00b7, 0x95} // r0 = 1; exit
	license := []byte("GPL\x00")
	fd, err := bpf(unix.BPF_PROG_LOAD, []uint64{words(unix.BPF_PROG_TYPE_CGROUP_DEVICE, len(code)),
		uint64(uintptr(unsafe.Pointer(&code[0]))), uint64(uintptr(unsafe.Pointer(&license[0])))}, 24)
	runtime.KeepAlive(code)
	runtime.KeepAlive(license)
	return fd, err
}

// devices replaces the device filter of a cgroup, which it finds by its
// identifier, as runsc does.
func devices() error {
	const dir = "/sys/fs/cgroup/devices-probe"
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	defer os.Remove(dir)
	cgroup, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(cgroup)
	first, err := loadFilter()
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	second, err := loadFilter()
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	attach := func(prog, flags, replace int) error {
		_, err := bpf(unix.BPF_PROG_ATTACH, []uint64{words(cgroup, prog), words(unix.BPF_CGROUP_DEVICE, flags), words(replace, 0)}, 20)
		return err
	}
	if err := attach(first, unix.BPF_F_ALLOW_MULTI, 0); err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	info := make([]uint32, 2)
	if _, err := bpf(unix.BPF_OBJ_GET_INFO_BY_FD, []uint64{words(first, 8), uint64(uintptr(unsafe.Pointer(&info[0])))}, 16); err != nil {
		return fmt.Errorf("info: %w", err)
	}
	unix.Close(first) // the cgroup keeps it
	found, err := bpf(unix.BPF_PROG_GET_FD_BY_ID, []uint64{uint64(info[1])}, 4)
	if err != nil {
		return fmt.Errorf("program %d: %w", info[1], err)
	}
	if err := attach(second, unix.BPF_F_ALLOW_MULTI|unix.BPF_F_REPLACE, found); err != nil {
		return fmt.Errorf("replace: %w", err)
	}
	if err := attach(second, unix.BPF_F_ALLOW_MULTI|unix.BPF_F_REPLACE, found); err != unix.ENOENT {
		return fmt.Errorf("replacing a detached filter: %v", err)
	}
	return nil
}

func packetSocket(device string) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return -1, err
	}
	link, err := net.InterfaceByName(device)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: 0x0300, Ifindex: link.Index}); err != nil {
		return -1, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1); err != nil {
		return -1, fmt.Errorf("PACKET_VNET_HDR: %w", err)
	}
	return fd, unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
}

// gsoMaxSize returns the maximum segment size of the first link.
func gsoMaxSize() (uint32, error) {
	const gsoMaxSize = 41 // IFLA_GSO_MAX_SIZE
	rib, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return 0, err
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return 0, err
	}
	for _, m := range messages {
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil || m.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		for _, a := range attrs {
			if a.Attr.Type == gsoMaxSize {
				return binary.NativeEndian.Uint32(a.Value), nil
			}
		}
	}
	return 0, nil
}

// packets sends a TCP frame with a segment size over the veth pair, and checks
// that the other end gets the segments, each with a header of its own.
func packets() error {
	const mss, payload = 1000, 2500
	var from, to int
	if err := in("client", func() (err error) { from, err = packetSocket("v0"); return err }); err != nil {
		return err
	}
	if err := in("gateway", func() (err error) { to, err = packetSocket("v1"); return err }); err != nil {
		return err
	}
	if size, err := gsoMaxSize(); err != nil || size != 65536 {
		return fmt.Errorf("IFLA_GSO_MAX_SIZE of a link: %d, %v", size, err)
	}
	if err := unix.SetsockoptInt(from, unix.SOL_PACKET, unix.PACKET_FANOUT, 0x2000<<16); err != nil {
		return fmt.Errorf("PACKET_FANOUT: %w", err)
	}
	if _, err := unix.GetsockoptInt(from, unix.SOL_PACKET, unix.PACKET_FANOUT); err != nil {
		return fmt.Errorf("reading PACKET_FANOUT: %w", err)
	}
	frame := make([]byte, 10+14+40+payload)
	copy(frame, []byte{1, 1, 54, 0, mss & 255, mss >> 8, 34, 0, 16, 0}) // checksum needed, TCPv4
	copy(frame[10:], []byte{2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 8, 8, 0})  // Ethernet
	copy(frame[24:], []byte{0x45, 0, (40 + payload) >> 8, (40 + payload) & 255, 0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2})
	copy(frame[44:], []byte{0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x10})
	if _, err := unix.Write(from, frame); err != nil {
		return err
	}
	var sizes []int
	for got := 0; got < payload; {
		b := make([]byte, 65536)
		n, err := unix.Read(to, b)
		if err != nil {
			return fmt.Errorf("after segments %v: %w", sizes, err)
		}
		if n < 64 || b[22] != 8 || b[23] != 0 || string(b[36:44]) != string([]byte{192, 0, 2, 1, 192, 0, 2, 2}) {
			continue // another packet
		}
		sizes = append(sizes, n-64)
		got += n - 64
	}
	if fmt.Sprint(sizes) != "[1000 1000 500]" {
		return fmt.Errorf("got segments %v", sizes)
	}
	return nil
}

// overlay mounts an overlay whose lower directories come one by one.
func overlay() error {
	const dir = "/tmp/overlay-probe"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := unix.Mount("none", dir, "tmpfs", 0, ""); err != nil {
		return err
	}
	defer unix.Unmount(dir, unix.MNT_DETACH)
	for _, d := range []string{"a", "b", "upper", "work", "merged"} {
		if err := os.Mkdir(dir+"/"+d, 0o755); err != nil {
			return err
		}
	}
	for file, text := range map[string]string{"a/both": "top", "b/both": "bottom", "b/only": "bottom"} {
		if err := os.WriteFile(dir+"/"+file, []byte(text), 0o644); err != nil {
			return err
		}
	}
	fd, err := unix.Fsopen("overlay", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, o := range [][2]string{{"lowerdir+", "/a"}, {"lowerdir+", "/b"}, {"upperdir", "/upper"}, {"workdir", "/work"}} {
		if err := unix.FsconfigSetString(fd, o[0], dir+o[1]); err != nil {
			return fmt.Errorf("%s: %w", o[0], err)
		}
	}
	if err := unix.FsconfigSetFlag(fd, "volatile"); err != nil {
		return err
	}
	if err := unix.FsconfigCreate(fd); err != nil {
		return fmt.Errorf("create: %w", err)
	}
	mount, err := unix.Fsmount(fd, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(mount)
	if err := unix.MoveMount(mount, "", unix.AT_FDCWD, dir+"/merged", unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return err
	}
	defer unix.Unmount(dir+"/merged", unix.MNT_DETACH)
	for file, want := range map[string]string{"both": "top", "only": "bottom"} {
		if b, err := os.ReadFile(dir + "/merged/" + file); err != nil || string(b) != want {
			return fmt.Errorf("%s: %q, %v", file, b, err)
		}
	}
	return nil
}

func main() {
	failed := false
	for _, c := range []struct {
		name string
		f    func() error
	}{{"install", install}, {"redirect", redirect}, {"reject", reject}, {"keyrings", keyrings}, {"attributes", attributes}, {"devices", devices}, {"packets", packets}, {"overlay", overlay}} {
		if err := c.f(); err != nil {
			failed = true
			fmt.Printf("FAIL %s: %v\n", c.name, err)
			continue
		}
		fmt.Println("PASS", c.name)
	}
	if failed {
		os.Exit(1)
	}
}
