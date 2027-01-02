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

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket"
)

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
	for family := range int32(offTaskAFMax) {
		protocols := offTaskCandidateProtocols
		if family == linux.AF_NETLINK {
			protocols = nil
			for p := range int32(offTaskNetlinkProtocols) {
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

// socketPair returns one end of a socketpair(2). The batch closes both ends.
func (e *offTaskEnv) socketPair(task *kernel.Task, stype int32) (int32, error) {
	if _, err := sysFD(SocketPair, task, linux.AF_UNIX, uintptr(stype), 0, uintptr(e.argPage)); err != nil {
		return -1, err
	}
	fd, err := getUserU32(task, e.argPage)
	return int32(fd), err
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
		for family := range int32(256) {
			for _, stype := range offTaskSockTypes {
				missing = append(missing, uncoveredSockets(task, family, stype, covered)...)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("the matrix misses socket implementations; add their protocols to offTaskCandidateProtocols:\n%s", strings.Join(missing, "\n"))
		}
		return nil
	})
}

// uncoveredSockets describes each socket implementation of family and stype
// that covered omits, and adds it to covered.
func uncoveredSockets(task *kernel.Task, family, stype int32, covered map[offTaskSocketKey]bool) []string {
	var missing []string
	for i := range int32(2 * 256) {
		protocol := i & 0xff
		if i >= 256 {
			protocol <<= 8
		}
		key, ok := probeSocket(task, family, stype, protocol)
		if !ok || (covered[key] && family < offTaskAFMax) {
			continue
		}
		covered[key] = true
		missing = append(missing, fmt.Sprintf("socket(%d, %d, %d) gives %+v", family, stype, protocol, key))
	}
	return missing
}
