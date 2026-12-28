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
// TCP connections, session keyrings, and attributes of an open cgroup directory.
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
		l, err = net.Listen("tcp4", fmt.Sprintf(":%d", proxyPort))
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

func main() {
	failed := false
	for _, c := range []struct {
		name string
		f    func() error
	}{{"install", install}, {"redirect", redirect}, {"reject", reject}, {"keyrings", keyrings}, {"attributes", attributes}} {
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
