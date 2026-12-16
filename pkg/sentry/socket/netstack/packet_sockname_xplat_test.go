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
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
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

func TestPacketGetSockNameAndRecvAddr(t *testing.T) {
	nsStack, ns := newPacketSockTestEnv(t)

	ethMAC := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	const (
		loID          tcpip.NICID = 1
		ethID         tcpip.NICID = 2
		noneID        tcpip.NICID = 3
		delID         tcpip.NICID = 4
		emptyTapID    tcpip.NICID = 5
		noneWithMACID tcpip.NICID = 6
		rxDelID       tcpip.NICID = 7
	)

	if err := nsStack.Stack.CreateNIC(loID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(lo): %v", err)
	}
	ethChan := channel.New(8, 1500, ethMAC)
	if err := nsStack.Stack.CreateNIC(ethID, packetsocket.New(ethernet.New(ethChan))); err != nil {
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
	// Fresh IFF_TAP device: ARPHardwareEther with empty LinkAddress.
	emptyTapEP := &stubLinkEndpoint{
		Endpoint: channel.New(4, 1500, ""),
		arpType:  header.ARPHardwareEther,
	}
	if err := nsStack.Stack.CreateNIC(emptyTapID, emptyTapEP); err != nil {
		t.Fatalf("CreateNIC(emptyTap): %v", err)
	}
	// ARPHRD_NONE device with a user-configured link address must still report halen=0.
	noneWithMACEP := &stubLinkEndpoint{
		Endpoint: channel.New(4, 1500, ethMAC),
		arpType:  header.ARPHardwareNone,
	}
	if err := nsStack.Stack.CreateNIC(noneWithMACID, noneWithMACEP); err != nil {
		t.Fatalf("CreateNIC(noneWithMAC): %v", err)
	}
	rxDelChan := channel.New(4, 1500, tcpip.LinkAddress("\x02\x66\x77\x88\x99\xaa"))
	if err := nsStack.Stack.CreateNIC(rxDelID, packetsocket.New(ethernet.New(rxDelChan))); err != nil {
		t.Fatalf("CreateNIC(rxDel): %v", err)
	}

	newPktSock := func(t *testing.T, cooked bool, netProto tcpip.NetworkProtocolNumber) *sock {
		t.Helper()
		wq := &waiter.Queue{}
		ep, err := nsStack.Stack.NewPacketEndpoint(cooked, netProto, wq)
		if err != nil {
			t.Fatalf("NewPacketEndpoint(cooked=%v): %v", cooked, err)
		}
		t.Cleanup(ep.Close)
		skType := linux.SOCK_RAW
		if cooked {
			skType = linux.SOCK_DGRAM
		}
		return &sock{
			family:    linux.AF_PACKET,
			Endpoint:  ep,
			skType:    skType,
			protocol:  int(packetHtons(uint16(netProto))),
			namespace: ns,
		}
	}

	for _, mode := range []struct {
		name   string
		cooked bool
	}{
		{"SOCK_RAW", false},
		{"SOCK_DGRAM", true},
	} {
		t.Run(mode.name+"/unbound", func(t *testing.T) {
			s := newPktSock(t, mode.cooked, header.ARPProtocolNumber)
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

		t.Run(mode.name+"/ethernet_arp", func(t *testing.T) {
			s := newPktSock(t, mode.cooked, header.ARPProtocolNumber)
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

		t.Run(mode.name+"/protocol_zero_and_rebind_transitions", func(t *testing.T) {
			s := newPktSock(t, mode.cooked, 0)
			// Initial unbound protocol == 0.
			got, gotLen, err := s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(proto=0): %v", err)
			}
			sll := got.(*linux.SockAddrLink)
			if gotLen != sockAddrLinkHeaderSize || sll.Protocol != 0 || sll.InterfaceIndex != 0 {
				t.Fatalf("proto=0 sockaddr_ll = (%+v, len=%d)", sll, gotLen)
			}

			// Bind with protocol == 0 on ethID keeps protocol == 0.
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: 0}); err != nil {
				t.Fatalf("Bind(eth, 0): %v", err)
			}
			got, gotLen, err = s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(eth, 0): %v", err)
			}
			sll = got.(*linux.SockAddrLink)
			if gotLen != 18 || sll.Protocol != 0 || sll.InterfaceIndex != int32(ethID) || sll.ARPHardwareType != linux.ARPHRD_ETHER {
				t.Fatalf("bind(eth, 0) sockaddr_ll = (%+v, len=%d)", sll, gotLen)
			}

			// Re-bind to ETH_P_ARP updates protocol.
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
				t.Fatalf("Bind(eth, ARP): %v", err)
			}
			got, _, err = s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(eth, ARP): %v", err)
			}
			if sll := got.(*linux.SockAddrLink); sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) {
				t.Fatalf("rebind ARP protocol = %#x, want %#x", sll.Protocol, packetHtons(uint16(header.ARPProtocolNumber)))
			}

			// Re-bind with Port == 0 preserves ETH_P_ARP.
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: 0}); err != nil {
				t.Fatalf("Bind(eth, preserve): %v", err)
			}
			got, _, err = s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(eth, preserve): %v", err)
			}
			if sll := got.(*linux.SockAddrLink); sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) {
				t.Fatalf("preserve ARP protocol = %#x, want %#x", sll.Protocol, packetHtons(uint16(header.ARPProtocolNumber)))
			}

			// Re-bind changing protocol to ETH_P_IP.
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
				t.Fatalf("Bind(eth, IPv4): %v", err)
			}
			got, _, err = s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(eth, IPv4): %v", err)
			}
			if sll := got.(*linux.SockAddrLink); sll.Protocol != packetHtons(uint16(header.IPv4ProtocolNumber)) {
				t.Fatalf("rebind IPv4 protocol = %#x, want %#x", sll.Protocol, packetHtons(uint16(header.IPv4ProtocolNumber)))
			}

			// Re-bind back to ifindex == 0 resets hatype/halen to 0.
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: 0, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
				t.Fatalf("Bind(0, IPv4): %v", err)
			}
			got, gotLen, err = s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(0, IPv4): %v", err)
			}
			sll = got.(*linux.SockAddrLink)
			if gotLen != sockAddrLinkHeaderSize || sll.InterfaceIndex != 0 || sll.ARPHardwareType != 0 || sll.HardwareAddrLen != 0 {
				t.Fatalf("rebind ifindex=0 sockaddr_ll = (%+v, len=%d)", sll, gotLen)
			}
		})
	}

	t.Run("ethernet_eth_p_all", func(t *testing.T) {
		const ethPAll uint16 = 0x0003
		s := newPktSock(t, false, tcpip.NetworkProtocolNumber(ethPAll))
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: 0}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != 18 || sll.Protocol != packetHtons(ethPAll) ||
			sll.ARPHardwareType != linux.ARPHRD_ETHER || sll.HardwareAddrLen != 6 {
			t.Fatalf("ETH_P_ALL sockaddr_ll = (%+v, len=%d)", sll, gotLen)
		}
	})

	t.Run("loopback", func(t *testing.T) {
		s := newPktSock(t, false, header.IPv4ProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: loID, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != 18 || sll.InterfaceIndex != int32(loID) ||
			sll.Protocol != packetHtons(uint16(header.IPv4ProtocolNumber)) ||
			sll.ARPHardwareType != linux.ARPHRD_LOOPBACK ||
			sll.HardwareAddrLen != 6 ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("loopback sockaddr_ll = (%+v, len=%d)", sll, gotLen)
		}
	})

	t.Run("fresh_tap_empty_ether_reports_halen_6", func(t *testing.T) {
		s := newPktSock(t, false, header.ARPProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: emptyTapID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		got, gotLen, err := s.GetSockName(nil)
		if err != nil {
			t.Fatalf("GetSockName: %v", err)
		}
		sll := got.(*linux.SockAddrLink)
		if gotLen != 18 || sll.ARPHardwareType != linux.ARPHRD_ETHER ||
			sll.HardwareAddrLen != 6 || sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("fresh TAP sockaddr_ll = (%+v, len=%d)", sll, gotLen)
		}
	})

	t.Run("no_link_layer_arphrd_none_ignores_mac", func(t *testing.T) {
		for _, id := range []tcpip.NICID{noneID, noneWithMACID} {
			s := newPktSock(t, false, header.IPv4ProtocolNumber)
			if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: id, Port: uint16(header.IPv4ProtocolNumber)}); err != nil {
				t.Fatalf("Bind(%d): %v", id, err)
			}
			got, gotLen, err := s.GetSockName(nil)
			if err != nil {
				t.Fatalf("GetSockName(%d): %v", id, err)
			}
			sll := got.(*linux.SockAddrLink)
			if gotLen != sockAddrLinkHeaderSize ||
				sll.InterfaceIndex != int32(id) ||
				sll.ARPHardwareType != linux.ARPHRD_NONE ||
				sll.HardwareAddrLen != 0 ||
				sll.HardwareAddr != ([8]byte{}) {
				t.Fatalf("ARPHRD_NONE(%d) sockaddr_ll = (%+v, len=%d)", id, sll, gotLen)
			}
		}
	})

	t.Run("deleted_nic_returns_zero_hatype_and_halen", func(t *testing.T) {
		s := newPktSock(t, false, header.ARPProtocolNumber)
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
		if gotLen != sockAddrLinkHeaderSize ||
			sll.InterfaceIndex != int32(delID) ||
			sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) ||
			sll.ARPHardwareType != 0 ||
			sll.HardwareAddrLen != 0 ||
			sll.HardwareAddr != ([8]byte{}) {
			t.Fatalf("deleted NIC sockaddr_ll = (%+v, len=%d)", sll, gotLen)
		}
	})

	t.Run("nil_namespace_and_nil_inner_stack_safe", func(t *testing.T) {
		sNilNS := newPktSock(t, false, header.ARPProtocolNumber)
		if err := sNilNS.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		sNilNS.namespace = nil
		got, gotLen, err := sNilNS.GetSockName(nil)
		if err != nil || gotLen != sockAddrLinkHeaderSize || got.(*linux.SockAddrLink).ARPHardwareType != 0 {
			t.Fatalf("nil namespace GetSockName = (%+v, len=%d, err=%v)", got, gotLen, err)
		}

		sNilInner := newPktSock(t, false, header.ARPProtocolNumber)
		if err := sNilInner.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
		sNilInner.namespace = inet.NewRootNamespace(&Stack{}, nil, nil)
		got, gotLen, err = sNilInner.GetSockName(nil)
		if err != nil || gotLen != sockAddrLinkHeaderSize || got.(*linux.SockAddrLink).ARPHardwareType != 0 {
			t.Fatalf("nil inner stack GetSockName = (%+v, len=%d, err=%v)", got, gotLen, err)
		}
	})

	t.Run("handle_packet_recv_raw_dgram_and_deleted_nic_drain", func(t *testing.T) {
		senderMAC := tcpip.LinkAddress("\x02\xaa\xbb\xcc\xdd\xee")
		injectEthARP := func(ch *channel.Endpoint) {
			frame := make([]byte, header.EthernetMinimumSize+header.ARPSize)
			header.Ethernet(frame).Encode(&header.EthernetFields{
				SrcAddr: senderMAC,
				DstAddr: header.EthernetBroadcastAddress,
				Type:    header.ARPProtocolNumber,
			})
			a := header.ARP(frame[header.EthernetMinimumSize:])
			a.SetIPv4OverEthernet()
			a.SetOp(header.ARPRequest)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(frame),
			})
			ch.InjectInbound(0, pkt)
			pkt.DecRef()
		}

		for _, mode := range []struct {
			name   string
			cooked bool
		}{
			{"SOCK_RAW", false},
			{"SOCK_DGRAM", true},
		} {
			t.Run(mode.name, func(t *testing.T) {
				s := newPktSock(t, mode.cooked, header.ARPProtocolNumber)
				if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: ethID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
					t.Fatalf("Bind: %v", err)
				}
				injectEthARP(ethChan)

				res, rerr := s.Endpoint.Read(io.Discard, tcpip.ReadOptions{
					NeedRemoteAddr:     true,
					NeedLinkPacketInfo: true,
				})
				if rerr != nil {
					t.Fatalf("Read: %v", rerr)
				}
				sll, gotLen := s.packetRecvAddr(res.RemoteAddr, res.LinkPacketInfo)
				wantAddr := [8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
				if gotLen != 18 ||
					sll.Protocol != packetHtons(uint16(header.ARPProtocolNumber)) ||
					sll.InterfaceIndex != int32(ethID) ||
					sll.ARPHardwareType != linux.ARPHRD_ETHER ||
					sll.PacketType != linux.PACKET_BROADCAST ||
					sll.HardwareAddrLen != 6 ||
					sll.HardwareAddr != wantAddr {
					t.Fatalf("%s recv sockaddr_ll = (%+v, len=%d)", mode.name, sll, gotLen)
				}
			})
		}

		// Queue packet on rxDelID, remove the NIC, then drain and verify hatype/MAC preserved.
		s := newPktSock(t, false, header.ARPProtocolNumber)
		if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: rxDelID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
			t.Fatalf("Bind(rxDelID): %v", err)
		}
		injectEthARP(rxDelChan)
		if err := nsStack.Stack.RemoveNIC(rxDelID); err != nil {
			t.Fatalf("RemoveNIC(rxDelID): %v", err)
		}
		res, rerr := s.Endpoint.Read(io.Discard, tcpip.ReadOptions{
			NeedRemoteAddr:     true,
			NeedLinkPacketInfo: true,
		})
		if rerr != nil {
			t.Fatalf("Read after RemoveNIC: %v", rerr)
		}
		sll, gotLen := s.packetRecvAddr(res.RemoteAddr, res.LinkPacketInfo)
		wantAddr := [8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
		if gotLen != 18 || sll.ARPHardwareType != linux.ARPHRD_ETHER ||
			sll.HardwareAddrLen != 6 || sll.HardwareAddr != wantAddr {
			t.Fatalf("deleted NIC queued recv sockaddr_ll = (%+v, len=%d)", sll, gotLen)
		}
	})

	t.Run("recv_addr_tap_none_loopback", func(t *testing.T) {
		s := newPktSock(t, false, header.ARPProtocolNumber)
		info := tcpip.LinkPacketInfo{Protocol: header.ARPProtocolNumber, PktType: tcpip.PacketHost}

		tapSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: emptyTapID}, info)
		if gotLen != 18 || tapSLL.ARPHardwareType != linux.ARPHRD_ETHER ||
			tapSLL.HardwareAddrLen != 6 || tapSLL.HardwareAddr != ([8]byte{}) {
			t.Fatalf("fresh TAP recv sockaddr_ll = (%+v, len=%d)", tapSLL, gotLen)
		}

		noneSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: noneWithMACID, LinkAddr: ethMAC}, info)
		if gotLen != sockAddrLinkHeaderSize || noneSLL.ARPHardwareType != linux.ARPHRD_NONE ||
			noneSLL.HardwareAddrLen != 0 || noneSLL.HardwareAddr != ([8]byte{}) {
			t.Fatalf("ARPHRD_NONE recv sockaddr_ll = (%+v, len=%d)", noneSLL, gotLen)
		}

		loSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: loID}, info)
		if gotLen != 18 || loSLL.ARPHardwareType != linux.ARPHRD_LOOPBACK ||
			loSLL.HardwareAddrLen != 6 || loSLL.HardwareAddr != ([8]byte{}) {
			t.Fatalf("loopback recv sockaddr_ll = (%+v, len=%d)", loSLL, gotLen)
		}
	})

	t.Run("getsockname_bytes_accepted_by_address_parser", func(t *testing.T) {
		// Connect() passes sockaddr through socket.AddressAndFamily() before
		// hitting packet.Endpoint.Connect() (which returns ErrNotSupported).
		// Valid 18-byte and 12-byte GetSockName outputs must therefore reach
		// ErrNotSupported rather than failing parsing with ErrInvalidArgument.
		for _, tc := range []struct {
			name    string
			nicID   tcpip.NICID
			wantLen uint32
		}{
			{"ethernet_18", ethID, 18},
			{"arphrd_none_12", noneID, 12},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := newPktSock(t, false, header.ARPProtocolNumber)
				if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: tc.nicID, Port: uint16(header.ARPProtocolNumber)}); err != nil {
					t.Fatalf("Bind: %v", err)
				}
				got, gotLen, err := s.GetSockName(nil)
				if err != nil {
					t.Fatalf("GetSockName: %v", err)
				}
				if gotLen != tc.wantLen {
					t.Fatalf("gotLen = %d, want %d", gotLen, tc.wantLen)
				}
				buf := make([]byte, linux.SockAddrLinkSize)
				got.MarshalBytes(buf)
				if cerr := s.Connect(nil, buf[:gotLen], false); cerr != syserr.ErrNotSupported {
					t.Fatalf("Connect(GetSockName[:%d]) = %v, want ErrNotSupported (not EINVAL)", gotLen, cerr)
				}
			})
		}
	})
}
