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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/waiter"
)

type stubLinkEndpoint struct {
	*channel.Endpoint
	arpType header.ARPHardwareType
}

func (e *stubLinkEndpoint) ARPHardwareType() header.ARPHardwareType {
	return e.arpType
}

func newPacketSockTestEnv(t *testing.T) (*Stack, *inet.Namespace) {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		RawFactory:               raw.EndpointFactory{},
		AllowPacketEndpointWrite: true,
	})
	nsStack := &Stack{Stack: st}
	ns := inet.NewRootNamespace(nsStack, nil, nil)
	t.Cleanup(func() {
		st.Close()
	})
	return nsStack, ns
}

func TestPacketGetSockName(t *testing.T) {
	nsStack, ns := newPacketSockTestEnv(t)

	ethMAC := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	const (
		loID   tcpip.NICID = 1
		ethID  tcpip.NICID = 2
		noneID tcpip.NICID = 3
		delID  tcpip.NICID = 4
	)

	if err := nsStack.Stack.CreateNIC(loID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(lo): %v", err)
	}
	ethEP := &stubLinkEndpoint{
		Endpoint: channel.New(4, 1500, ethMAC),
		arpType:  header.ARPHardwareEther,
	}
	if err := nsStack.Stack.CreateNIC(ethID, ethEP); err != nil {
		t.Fatalf("CreateNIC(eth): %v", err)
	}
	noneEP := &stubLinkEndpoint{
		Endpoint: channel.New(4, 1500, ""),
		arpType:  header.ARPHardwareNone,
	}
	if err := nsStack.Stack.CreateNIC(noneID, noneEP); err != nil {
		t.Fatalf("CreateNIC(none): %v", err)
	}
	delEP := &stubLinkEndpoint{
		Endpoint: channel.New(4, 1500, tcpip.LinkAddress("\x02\x11\x22\x33\x44\x55")),
		arpType:  header.ARPHardwareEther,
	}
	if err := nsStack.Stack.CreateNIC(delID, delEP); err != nil {
		t.Fatalf("CreateNIC(del): %v", err)
	}

	newPktSock := func(t *testing.T, netProto tcpip.NetworkProtocolNumber) *sock {
		t.Helper()
		wq := &waiter.Queue{}
		ep, err := nsStack.Stack.NewPacketEndpoint(false, netProto, wq)
		if err != nil {
			t.Fatalf("NewPacketEndpoint: %v", err)
		}
		t.Cleanup(ep.Close)
		return &sock{
			family:    linux.AF_PACKET,
			Endpoint:  ep,
			skType:    linux.SOCK_RAW,
			protocol:  int(packetHtons(uint16(netProto))),
			namespace: ns,
		}
	}

	t.Run("unbound", func(t *testing.T) {
		s := newPktSock(t, header.ARPProtocolNumber)
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize)
		}
		if sll.Family != linux.AF_PACKET ||
			sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) ||
			sll.InterfaceIndex != 0 ||
			sll.ARPHardwareType != 0 ||
			sll.PacketType != 0 ||
			sll.HardwareAddrLen != 0 ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("unbound sockaddr_ll = %+v", sll)
		}
	})

	t.Run("ethernet_arp", func(t *testing.T) {
		s := newPktSock(t, header.ARPProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize+header.EthernetAddressSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize+header.EthernetAddressSize)
		}
		wantAddr := [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b}
		if sll.Family != linux.AF_PACKET ||
			sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) ||
			sll.InterfaceIndex != int32(ethID) ||
			sll.ARPHardwareType != linux.ARPHRD_ETHER ||
			sll.PacketType != 0 ||
			sll.HardwareAddrLen != header.EthernetAddressSize ||
			sll.HardwareAddr != wantAddr {
			t.Fatalf("ethernet sockaddr_ll = %+v", sll)
		}
	})

	t.Run("ethernet_eth_p_all_and_zero_bind_preserves_protocol", func(t *testing.T) {
		const ethPAll uint16 = 0x0003
		s := newPktSock(t, tcpip.NetworkProtocolNumber(ethPAll))
		// Binding with Port == 0 keeps the socket's existing protocol.
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: 0}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize+header.EthernetAddressSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize+header.EthernetAddressSize)
		}
		if sll.Protocol != packetHtons(ethPAll) ||
			sll.ARPHardwareType != linux.ARPHRD_ETHER ||
			sll.HardwareAddrLen != header.EthernetAddressSize {
			t.Fatalf("ETH_P_ALL sockaddr_ll = %+v", sll)
		}
	})

	t.Run("loopback", func(t *testing.T) {
		s := newPktSock(t, header.IPv4ProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: loID, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize+header.EthernetAddressSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize+header.EthernetAddressSize)
		}
		if sll.InterfaceIndex != int32(loID) ||
			sll.Protocol != packetHtons(uint16(header.IPv4ProtocolNumber)) ||
			sll.ARPHardwareType != linux.ARPHRD_LOOPBACK ||
			sll.HardwareAddrLen != header.EthernetAddressSize ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("loopback sockaddr_ll = %+v", sll)
		}
	})

	t.Run("no_link_layer_arphrd_none", func(t *testing.T) {
		s := newPktSock(t, header.IPv4ProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: noneID, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize)
		}
		if sll.InterfaceIndex != int32(noneID) ||
			sll.ARPHardwareType != linux.ARPHRD_NONE ||
			sll.HardwareAddrLen != 0 ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("ARPHRD_NONE sockaddr_ll = %+v", sll)
		}
	})

	t.Run("deleted_nic_returns_zero_hatype_and_halen", func(t *testing.T) {
		s := newPktSock(t, header.ARPProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: delID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		if err := nsStack.Stack.RemoveNIC(delID); err != nil {
			t.Fatalf("RemoveNIC: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName after RemoveNIC: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != sockAddrLinkHeaderSize {
			t.Fatalf("addrLen = %d, want %d", gotLen, sockAddrLinkHeaderSize)
		}
		if sll.InterfaceIndex != int32(delID) ||
			sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) ||
			sll.ARPHardwareType != 0 ||
			sll.HardwareAddrLen != 0 ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("deleted NIC sockaddr_ll = %+v", sll)
		}
	})

	t.Run("recv_addr_hatype_and_halen", func(t *testing.T) {
		s := newPktSock(t, header.ARPProtocolNumber)
		senderMAC := tcpip.LinkAddress("\x02\xaa\xbb\xcc\xdd\xee")

		ethSLL := &linux.SockAddrLink{Family: linux.AF_PACKET, InterfaceIndex: int32(ethID)}
		gotLen := s.populatePacketRecvAddr(ethSLL, tcpip.FullAddress{NIC: ethID, LinkAddr: senderMAC})
		if gotLen != sockAddrLinkHeaderSize+header.EthernetAddressSize ||
			ethSLL.ARPHardwareType != linux.ARPHRD_ETHER ||
			ethSLL.HardwareAddrLen != header.EthernetAddressSize ||
			ethSLL.HardwareAddr != ([8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}) {
			t.Fatalf("ethernet recv sockaddr_ll = (%+v, len=%d)", ethSLL, gotLen)
		}

		noneSLL := &linux.SockAddrLink{Family: linux.AF_PACKET, InterfaceIndex: int32(noneID)}
		gotLen = s.populatePacketRecvAddr(noneSLL, tcpip.FullAddress{NIC: noneID})
		if gotLen != sockAddrLinkHeaderSize ||
			noneSLL.ARPHardwareType != linux.ARPHRD_NONE ||
			noneSLL.HardwareAddrLen != 0 {
			t.Fatalf("ARPHRD_NONE recv sockaddr_ll = (%+v, len=%d)", noneSLL, gotLen)
		}

		loSLL := &linux.SockAddrLink{Family: linux.AF_PACKET, InterfaceIndex: int32(loID)}
		gotLen = s.populatePacketRecvAddr(loSLL, tcpip.FullAddress{NIC: loID})
		if gotLen != sockAddrLinkHeaderSize+header.EthernetAddressSize ||
			loSLL.ARPHardwareType != linux.ARPHRD_LOOPBACK ||
			loSLL.HardwareAddrLen != header.EthernetAddressSize {
			t.Fatalf("loopback recv sockaddr_ll = (%+v, len=%d)", loSLL, gotLen)
		}
	})
}
