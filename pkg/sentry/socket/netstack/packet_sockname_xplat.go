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

package netstack

import (
	"encoding/binary"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// sockAddrLinkHeaderSize is offsetof(struct sockaddr_ll, sll_addr) on Linux.
// net/packet/af_packet.c:packet_getname() returns this offset plus sll_halen.
const sockAddrLinkHeaderSize = 12

func packetHtons(v uint16) uint16 {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return binary.NativeEndian.Uint16(buf[:])
}

func (s *sock) lookupNICInfo(id tcpip.NICID) (*stack.NICInfo, bool) {
	if id == 0 || s.namespace == nil {
		return nil, false
	}
	epStack, ok := s.namespace.Stack().(*Stack)
	if !ok || epStack == nil {
		return nil, false
	}
	return epStack.Stack.SingleNICInfo(id)
}

// packetSockName constructs the Linux sockaddr_ll and address length for
// getsockname(2) on an AF_PACKET socket, matching Linux packet_getname().
func (s *sock) packetSockName(addr tcpip.FullAddress) (*linux.SockAddrLink, uint32) {
	out := &linux.SockAddrLink{
		Family:         linux.AF_PACKET,
		Protocol:       packetHtons(addr.Port),
		InterfaceIndex: int32(addr.NIC),
	}
	info, ok := s.lookupNICInfo(addr.NIC)
	if !ok {
		return out, sockAddrLinkHeaderSize
	}
	out.ARPHardwareType = toLinuxARPHardwareType(info.ARPHardwareType)
	if len(info.LinkAddress) > 0 {
		n := copy(out.HardwareAddr[:], info.LinkAddress)
		out.HardwareAddrLen = byte(n)
	} else if info.ARPHardwareType == header.ARPHardwareLoopback {
		// Linux loopback devices report ARPHRD_LOOPBACK with a 6-byte
		// all-zero hardware address (ETH_ALEN).
		out.HardwareAddrLen = header.EthernetAddressSize
	}
	return out, uint32(sockAddrLinkHeaderSize + int(out.HardwareAddrLen))
}

// populatePacketRecvAddr fills sll_hatype and adjusts sll_halen on a
// sockaddr_ll returned by recvfrom(2)/recvmsg(2) on an AF_PACKET socket.
func (s *sock) populatePacketRecvAddr(out *linux.SockAddrLink, remote tcpip.FullAddress) uint32 {
	out.HardwareAddr = [8]byte{}
	out.HardwareAddrLen = 0
	if len(remote.LinkAddr) > 0 {
		n := copy(out.HardwareAddr[:], remote.LinkAddr)
		out.HardwareAddrLen = byte(n)
	}
	if info, ok := s.lookupNICInfo(remote.NIC); ok {
		out.ARPHardwareType = toLinuxARPHardwareType(info.ARPHardwareType)
		if out.HardwareAddrLen == 0 && info.ARPHardwareType == header.ARPHardwareLoopback {
			out.HardwareAddrLen = header.EthernetAddressSize
		}
	}
	return uint32(sockAddrLinkHeaderSize + int(out.HardwareAddrLen))
}
