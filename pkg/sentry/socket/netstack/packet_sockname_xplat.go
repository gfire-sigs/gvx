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
)

// Linux AF_PACKET getsockname(2) and recvfrom(2)/recvmsg(2) sockaddr_ll
// encoding matching net/packet/af_packet.c:packet_getname() and packet_rcv().

// sockAddrLinkHeaderSize is offsetof(struct sockaddr_ll, sll_addr) on Linux.
// net/packet/af_packet.c:packet_getname() and packet_rcv() return this offset
// plus sll_halen.
const sockAddrLinkHeaderSize = 12

// packetHtons converts a host-order 16-bit protocol number into network byte
// order using stdlib encoding/binary so Tier 2 netstack files stay within their
// import boundary and endian-safe.
func packetHtons(v uint16) uint16 {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return binary.NativeEndian.Uint16(buf[:])
}

func (s *sock) lookupNICLinkInfo(id tcpip.NICID) (header.ARPHardwareType, tcpip.LinkAddress, bool) {
	if id == 0 || s.namespace == nil {
		return header.ARPHardwareNone, "", false
	}
	epStack, ok := s.namespace.Stack().(*Stack)
	if !ok || epStack == nil || epStack.Stack == nil {
		return header.ARPHardwareNone, "", false
	}
	return epStack.Stack.NICLinkInfo(id)
}

// fillPacketHardwareAddr sets sll_hatype, sll_halen, and sll_addr on out.
// Linux struct sockaddr_ll.sll_addr has an 8-byte ceiling; longer addresses are
// clamped to len(out.HardwareAddr). ARPHRD_NONE devices never expose a
// link-layer address (sll_halen == 0). ARPHRD_ETHER and ARPHRD_LOOPBACK devices
// always report ETH_ALEN (6), zero-padded when linkAddr is empty (such as
// loopback or a fresh IFF_TAP device before RTM_SETLINK).
func fillPacketHardwareAddr(out *linux.SockAddrLink, arpType header.ARPHardwareType, linkAddr tcpip.LinkAddress) {
	out.ARPHardwareType = toLinuxARPHardwareType(arpType)
	out.HardwareAddr = [8]byte{}
	switch arpType {
	case header.ARPHardwareNone:
		out.HardwareAddrLen = 0
	case header.ARPHardwareEther, header.ARPHardwareLoopback:
		copy(out.HardwareAddr[:header.EthernetAddressSize], linkAddr)
		out.HardwareAddrLen = header.EthernetAddressSize
	default:
		n := copy(out.HardwareAddr[:], linkAddr)
		out.HardwareAddrLen = byte(n)
	}
}

// packetSockName constructs the Linux sockaddr_ll and address length for
// getsockname(2) on an AF_PACKET socket, matching Linux packet_getname().
func (s *sock) packetSockName(addr tcpip.FullAddress) (*linux.SockAddrLink, uint32) {
	out := &linux.SockAddrLink{
		Family:         linux.AF_PACKET,
		Protocol:       packetHtons(addr.Port),
		InterfaceIndex: int32(addr.NIC),
	}
	arpType, linkAddr, ok := s.lookupNICLinkInfo(addr.NIC)
	if !ok {
		return out, sockAddrLinkHeaderSize
	}
	fillPacketHardwareAddr(out, arpType, linkAddr)
	return out, uint32(sockAddrLinkHeaderSize + int(out.HardwareAddrLen))
}

// packetRecvAddr constructs the Linux sockaddr_ll and address length for
// recvfrom(2)/recvmsg(2) on an AF_PACKET socket, avoiding a redundant
// socket.ConvertAddress pass and handling deleted-NIC queued drains.
func (s *sock) packetRecvAddr(remote tcpip.FullAddress, info tcpip.LinkPacketInfo) (*linux.SockAddrLink, uint32) {
	out := &linux.SockAddrLink{
		Family:         linux.AF_PACKET,
		Protocol:       packetHtons(uint16(info.Protocol)),
		InterfaceIndex: int32(remote.NIC),
		PacketType:     toLinuxPacketType(info.PktType),
	}
	if arpType, _, ok := s.lookupNICLinkInfo(remote.NIC); ok {
		fillPacketHardwareAddr(out, arpType, remote.LinkAddr)
	} else if len(remote.LinkAddr) > 0 {
		// If the ingress NIC was removed while the packet waited in the receive
		// queue, preserve the queued source hardware address and report
		// ARPHRD_ETHER when a 6-byte Ethernet source address was captured.
		n := copy(out.HardwareAddr[:], remote.LinkAddr)
		out.HardwareAddrLen = byte(n)
		if n == header.EthernetAddressSize {
			out.ARPHardwareType = linux.ARPHRD_ETHER
		}
	}
	return out, uint32(sockAddrLinkHeaderSize + int(out.HardwareAddrLen))
}
